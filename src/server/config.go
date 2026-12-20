// Package server provides the Personhood reference REST issuer.
//
// It wires together the method registry (src/registry), credential signer
// (src/credential), policy evaluator (src/policy), and the supplementary
// method plugins (src/methods/email, src/methods/sms) into HTTP endpoints
// exposed under the routes documented in README.md.
//
// One Server value owns the issuer-private signing key, the in-memory session
// store, and the method registry it was constructed with. It is safe to share
// across goroutines; net/http calls into Server's handlers concurrently.
//
// The v0.1 reference deployment is single-process and in-memory by default:
// sessions and method-store state vanish on restart. Set FIRESTORE_PROJECT_ID
// or REDIS_URL to swap SessionStore, email.TokenStore, sms.OTPStore, and
// government-id-liveness's ResultStore for Firestore- or Redis-backed
// implementations (see NewSessionStoreFromEnv / *.NewTokenStoreFromEnv /
// *.NewOTPStoreFromEnv / *.NewResultStoreFromEnv) so sessions survive
// restarts and are shared across horizontally scaled replicas.
// FIRESTORE_PROJECT_ID takes priority when both are set.
package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sagearbor/personhood/src/credential/pq"
)

// Config holds all runtime tunables the server needs to start.
//
// The zero value is NOT valid — call LoadConfigFromEnv (or construct one
// directly and call Validate) before passing to NewServer.
type Config struct {
	// Addr is the address net/http.ListenAndServe binds to. Example ":8080".
	Addr string

	// PublicURL is the absolute URL the server is reachable at from a browser.
	// Used to (a) construct magic-link URLs the email method emails out,
	// (b) build the issuer DID (did:web:<host-of-PublicURL>),
	// (c) build absolute URLs in DID document + status list responses.
	//
	// In local dev this is typically "http://localhost:8080"; in prod it is
	// the deploy URL such as "https://personhood.fly.dev".
	PublicURL string

	// IssuerPrivateKey is the Ed25519 private key the issuer signs credentials
	// with. Must be exactly ed25519.PrivateKeySize (64) bytes.
	IssuerPrivateKey ed25519.PrivateKey

	// CORSAllowedOrigins is the comma-split allowlist of browser origins the
	// web app may call from. Empty means "no CORS allowlist" (server only
	// answers same-origin requests, which is the strict default).
	CORSAllowedOrigins []string

	// SessionTTL is how long a single enrollment session is valid before its
	// state is garbage-collected.
	SessionTTL time.Duration

	// ExposeChallengeSecrets, when true, lets /v1/methods/{id}/begin return
	// secret-bearing challenge fields to the client — today that is the email
	// method's magic_link_url. It exists ONLY for local development and
	// automated tests (so a script can "click" the link without an inbox).
	//
	// It MUST be false in any deployment real users touch: with it on, a
	// client can complete the email ceremony for any address it never
	// controlled, which makes the method worthless as a signal. Env:
	// DEV_EXPOSE_CHALLENGE_SECRETS=1.
	ExposeChallengeSecrets bool

	// EnrollmentInviteCode, when non-empty, gates POST /enrollment/start: a
	// request must carry a matching invite_code field or it is rejected with
	// 403. Empty (the default) means no gate — anyone who can reach the
	// server can open an enrollment session.
	//
	// It is a shared secret handed out to a known, small group, NOT an
	// authentication mechanism: it identifies a cohort, not a person, and it
	// leaks the moment one holder shares it. Its job is to keep a deployment
	// that is intentionally running with ExposeChallengeSecrets=1 (magic
	// links returned to the caller, because no mail credential is wired yet)
	// from being usable by the entire internet that can reach its public URL.
	// Rotate it by changing the env var and restarting.
	//
	// Env: ENROLLMENT_INVITE_CODE. Never logged; compared in constant time.
	EnrollmentInviteCode string

	// AdminToken, when non-empty, enables POST /v1/admin/revoke for callers
	// that send it as "Authorization: Bearer <token>". Empty (the default)
	// leaves the admin routes unmounted (404). Deployed from Secret Manager,
	// never as a plain env value; never logged; compared in constant time.
	//
	// Env: ADMIN_TOKEN.
	AdminToken string

	// IdentifierHMACKey, when set, turns on per-identifier nullifier seeds:
	// each verified email or phone is normalized and keyed with
	// HMAC-SHA256 under this secret, and a second enrollment by the same
	// identifier gets the same nullifierBinding back (see identifier.go).
	// Empty leaves it off, and one inbox can enroll as many "people" as it
	// likes. Deployed from Secret Manager; never logged. Rotating it
	// forgets every existing binding, so don't.
	//
	// Env: IDENTIFIER_HMAC_KEY (base64, at least 32 bytes decoded).
	IdentifierHMACKey []byte

	// RequireHolderPoP makes POST /v1/credentials/issue refuse a session
	// whose declared holder key hasn't signed HolderPoPMessage (see
	// holderpop.go). Off (the default) still verifies a proof when one is
	// sent; it only stops requiring one, for clients that predate it.
	//
	// Env: REQUIRE_HOLDER_POP.
	RequireHolderPoP bool

	// RequireHolderPQ makes POST /enrollment/start refuse a request that
	// declares an Ed25519 holder key without an ML-DSA-44 holder key next
	// to it (holder_mldsa44_public_key_b64). Requests that declare no
	// holder key at all are unaffected. Sessions that do declare an
	// ML-DSA-44 key must prove both keys at issuance whether or not this is
	// on (see holderpop.go).
	//
	// Env: REQUIRE_HOLDER_PQ.
	RequireHolderPQ bool

	// HolderRevocation turns on holder revocation (holderrevoke.go): the
	// issuer records each issuance per holder, refuses issuance to revoked
	// holders and banned nullifier seeds, and mounts POST
	// /v1/revocations/equivocation (public) and, with AdminToken, POST
	// /v1/admin/revoke-holder. Required by the in-person-vouch anchor.
	//
	// Env: HOLDER_REVOCATION_ENABLED.
	HolderRevocation bool

	// NoFalseLockout turns on the "never false-lockout an honest person"
	// paths (nolockout.go): a selfie that matches an enrolled face is routed
	// (recover your own identity, or continue with another anchor) instead
	// of only refused; identity recovery onto a new holder key with a
	// second factor and a cancel window; and, with AdminToken, a manual
	// review queue, appeals and reinstatement. Needs HolderRevocation.
	//
	// Env: NO_FALSE_LOCKOUT. Tunables: see LockoutConfig.
	NoFalseLockout bool
	Lockout        LockoutConfig

	// IssuerPQSeed, when set, makes every credential also carry an ML-DSA-65
	// (FIPS 204) signature in proof.pqProof, and the DID document publish the
	// matching key as #key-pq-1. Experimental; see docs/POST_QUANTUM.md.
	// Empty leaves credentials Ed25519-only. Deployed from Secret Manager;
	// never logged.
	//
	// Env: ISSUER_MLDSA_SK (base64 32-byte seed; `openssl rand -base64 32`).
	IssuerPQSeed []byte

	// RateLimit bounds per-client request rates (see RateLimitConfig). The
	// zero value disables it; LoadConfigFromEnv enables
	// DefaultRateLimitConfig unless RATE_LIMIT=off.
	RateLimit RateLimitConfig
}

// LoadConfigFromEnv reads the canonical environment variables documented in
// env.example and returns a populated Config. Missing required variables
// return an error; missing optional variables fall back to sensible defaults.
//
// Required:
//   - ISSUER_ED25519_SK_B64 (base64-encoded 32-byte seed or 64-byte private
//     key; both forms are accepted)
//
// Optional with defaults:
//   - SERVER_ADDR                  default ":8080"
//   - SERVER_PUBLIC_URL            default "http://localhost:8080"
//   - CORS_ALLOWED_ORIGINS         default "http://localhost:3000"
//   - SESSION_TTL_MINUTES          default 60
//   - DEV_EXPOSE_CHALLENGE_SECRETS default off (dev/test only — see Config)
//   - ENROLLMENT_INVITE_CODE       default empty (no invite gate). When set,
//     POST /enrollment/start requires a matching invite_code in the request
//     body; GET /v1/config advertises that the gate is on (but never the
//     code). Pair it with DEV_EXPOSE_CHALLENGE_SECRETS on any deployment
//     that has a public URL but no mail credential yet.
//   - ADMIN_TOKEN                  default empty (admin routes off). Bearer
//     token for POST /v1/admin/revoke.
//   - IDENTIFIER_HMAC_KEY          default empty (per-identifier nullifier
//     seeds off). Base64 secret of at least 32 bytes; see
//     Config.IdentifierHMACKey.
//   - REQUIRE_HOLDER_POP           default off. When on, issuance needs a
//     holder_proof_b64 from any session that declared a holder key.
//   - REQUIRE_HOLDER_PQ            default off. When on, /enrollment/start
//     refuses a holder key without an ML-DSA-44 holder key.
//   - ISSUER_MLDSA_SK              default empty (Ed25519-only credentials).
//     Base64 32-byte seed; see Config.IssuerPQSeed.
//   - RATE_LIMIT                   default on (DefaultRateLimitConfig);
//     "off" disables per-client rate limiting (load tests only).
//   - TRUSTED_PROXY_HOPS           default 0. Set 1 behind Cloud Run so the
//     rate limiter keys on the real client IP (see RateLimitConfig).
func LoadConfigFromEnv() (Config, error) {
	cfg := Config{
		Addr:                   firstNonEmpty(os.Getenv("SERVER_ADDR"), ":8080"),
		PublicURL:              firstNonEmpty(os.Getenv("SERVER_PUBLIC_URL"), "http://localhost:8080"),
		CORSAllowedOrigins:     splitCSV(firstNonEmpty(os.Getenv("CORS_ALLOWED_ORIGINS"), "http://localhost:3000")),
		SessionTTL:             60 * time.Minute,
		ExposeChallengeSecrets: envBool(os.Getenv("DEV_EXPOSE_CHALLENGE_SECRETS")),
		EnrollmentInviteCode:   strings.TrimSpace(os.Getenv("ENROLLMENT_INVITE_CODE")),
		AdminToken:             strings.TrimSpace(os.Getenv("ADMIN_TOKEN")),
		RequireHolderPoP:       envBool(os.Getenv("REQUIRE_HOLDER_POP")),
		RequireHolderPQ:        envBool(os.Getenv("REQUIRE_HOLDER_PQ")),
		HolderRevocation:       envBool(os.Getenv("HOLDER_REVOCATION_ENABLED")),
		NoFalseLockout:         envBool(os.Getenv("NO_FALSE_LOCKOUT")),
	}
	if cfg.NoFalseLockout {
		lc, err := lockoutConfigFromEnv()
		if err != nil {
			return Config{}, err
		}
		cfg.Lockout = lc
	}

	if m := os.Getenv("SESSION_TTL_MINUTES"); m != "" {
		mins, err := time.ParseDuration(m + "m")
		if err != nil {
			return Config{}, fmt.Errorf("SESSION_TTL_MINUTES: %w", err)
		}
		cfg.SessionTTL = mins
	}

	if !strings.EqualFold(strings.TrimSpace(os.Getenv("RATE_LIMIT")), "off") {
		cfg.RateLimit = DefaultRateLimitConfig()
	}
	if h := strings.TrimSpace(os.Getenv("TRUSTED_PROXY_HOPS")); h != "" {
		n, err := strconv.Atoi(h)
		if err != nil || n < 0 {
			return Config{}, fmt.Errorf("TRUSTED_PROXY_HOPS: want a non-negative integer, got %q", h)
		}
		cfg.RateLimit.TrustedProxyHops = n
	}

	if k := strings.TrimSpace(os.Getenv(IdentifierKeyEnv)); k != "" {
		raw, err := decodeB64Tolerant(k)
		if err != nil {
			return Config{}, fmt.Errorf("%s: %w", IdentifierKeyEnv, err)
		}
		if len(raw) < minIdentifierKeyBytes {
			return Config{}, fmt.Errorf("%s: want at least %d bytes, got %d (generate with `openssl rand -base64 32`)", IdentifierKeyEnv, minIdentifierKeyBytes, len(raw))
		}
		cfg.IdentifierHMACKey = raw
	}

	if k := strings.TrimSpace(os.Getenv("ISSUER_MLDSA_SK")); k != "" {
		raw, err := decodeB64Tolerant(k)
		if err != nil {
			return Config{}, fmt.Errorf("ISSUER_MLDSA_SK: %w", err)
		}
		if len(raw) != pq.SeedSize {
			return Config{}, fmt.Errorf("ISSUER_MLDSA_SK: want a %d-byte seed, got %d bytes", pq.SeedSize, len(raw))
		}
		cfg.IssuerPQSeed = raw
	}

	skB64 := os.Getenv("ISSUER_ED25519_SK_B64")
	if skB64 == "" {
		return Config{}, errors.New("ISSUER_ED25519_SK_B64 is required (generate with `go run ./src/server/cmd/gen-key`)")
	}
	priv, err := DecodeIssuerKey(skB64)
	if err != nil {
		return Config{}, fmt.Errorf("ISSUER_ED25519_SK_B64: %w", err)
	}
	cfg.IssuerPrivateKey = priv

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate reports a non-nil error if cfg is missing required fields or has
// inconsistent values. NewServer calls Validate itself; callers may call it
// earlier to fail fast in init paths.
func (c *Config) Validate() error {
	if c.Addr == "" {
		return errors.New("server: Config.Addr is required")
	}
	if c.PublicURL == "" {
		return errors.New("server: Config.PublicURL is required")
	}
	if _, err := url.Parse(c.PublicURL); err != nil {
		return fmt.Errorf("server: Config.PublicURL is not a URL: %w", err)
	}
	if len(c.IssuerPrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("server: Config.IssuerPrivateKey must be %d bytes, got %d", ed25519.PrivateKeySize, len(c.IssuerPrivateKey))
	}
	if c.SessionTTL <= 0 {
		return errors.New("server: Config.SessionTTL must be positive")
	}
	if c.NoFalseLockout && !c.HolderRevocation {
		return errors.New("server: NO_FALSE_LOCKOUT needs HOLDER_REVOCATION_ENABLED: recovery and appeals work on the holder ledger")
	}
	return nil
}

// DecodeIssuerKey decodes a base64-encoded Ed25519 private key.
//
// It accepts both 32-byte seeds (the form gen-key writes) and 64-byte full
// private keys (the form ed25519.NewKeyFromSeed expands a seed into). Either
// padded or unpadded base64 is tolerated.
func DecodeIssuerKey(b64 string) (ed25519.PrivateKey, error) {
	raw, err := decodeB64Tolerant(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("expected %d (seed) or %d (full) bytes, got %d",
			ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// EncodeSeed returns the base64url (no padding) form of the 32-byte seed
// underlying priv. Useful for printing a freshly generated key to stdout.
func EncodeSeed(priv ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(priv.Seed())
}

func decodeB64Tolerant(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64 (tried url/std, padded/unpadded)")
}

// envBool interprets the usual truthy spellings of a boolean env var.
func envBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func firstNonEmpty(xs ...string) string {
	for _, s := range xs {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
