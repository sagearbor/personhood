package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sagearbor/personhood/pkg/types"
	"github.com/sagearbor/personhood/src/credential"
	"github.com/sagearbor/personhood/src/credential/pq"
	captchamethod "github.com/sagearbor/personhood/src/methods/captcha-turnstile"
	documentchip "github.com/sagearbor/personhood/src/methods/document-chip"
	emailmethod "github.com/sagearbor/personhood/src/methods/email"
	emailtiermethod "github.com/sagearbor/personhood/src/methods/email-tier"
	fuzzyextractorselfie "github.com/sagearbor/personhood/src/methods/fuzzy-extractor-selfie"
	govidmethod "github.com/sagearbor/personhood/src/methods/government-id-liveness"
	ipasnmethod "github.com/sagearbor/personhood/src/methods/ip-asn-reputation"
	paidcardmethod "github.com/sagearbor/personhood/src/methods/paid-billing-card"
	carriertiermethod "github.com/sagearbor/personhood/src/methods/phone-carrier-tier"
	plaidmethod "github.com/sagearbor/personhood/src/methods/plaid-bank-link"
	smsmethod "github.com/sagearbor/personhood/src/methods/sms"
	socialvouching "github.com/sagearbor/personhood/src/methods/social-vouching"
	"github.com/sagearbor/personhood/src/registry"
)

// Server is the Personhood reference issuer.
//
// It owns:
//   - the method Registry (built from injected method plugins),
//   - the credential Issuer (Ed25519 signing key),
//   - the in-memory SessionStore,
//   - the DID document material (issuer DID, verification method, public key),
//   - optional method-specific HTTP routes (e.g. Persona webhook).
//
// One Server value is constructed at startup and shared across handlers.
type Server struct {
	cfg Config

	issuerDID       types.DID
	issuerVMethodID string
	issuerPublicKey ed25519.PublicKey
	// issuerPQPublicKey is the packed ML-DSA-65 public key, or nil when
	// credentials are Ed25519-only (Config.IssuerPQSeed empty).
	issuerPQPublicKey []byte
	statusListURL     string

	registry    *registry.Registry
	issuer      *credential.Issuer
	sessions    SessionStore
	revocations RevocationStore

	// identifierKeys and identifiers implement per-identifier nullifier
	// seeds (identifier.go). Both nil when Config.IdentifierHMACKey is
	// empty, which turns the feature off.
	identifierKeys *identifierKeyer
	identifiers    IdentifierStore

	// identifierSends caps messages per email/phone (sendlimit.go); nil
	// when RateLimit.IdentifierSendsPerHour is 0.
	identifierSends *identifierSendLimiter

	// holders is the holder-revocation ledger (holderrevoke.go); nil unless
	// Config.HolderRevocation.
	holders HolderLedger

	// inPerson runs in-person vouching (inperson.go); nil unless
	// IN_PERSON_VOUCH_ENABLED. revokeHolder penalizes vouchers through it.
	inPerson *socialvouching.InPerson

	// documentReviews lists dual-document review cases (documentanchor.go);
	// nil unless DOCUMENT_CHIP_ANCHOR=1.
	documentReviews documentchip.ReviewQueue

	// methodPrerequisites maps a method id to methods the session must
	// already hold (any one of them) before it may complete. Set by the
	// in-person-vouch anchor policy.
	methodPrerequisites map[string][]string

	// lockout holds the no-false-lockout records (nolockout.go); nil
	// unless Config.NoFalseLockout.
	lockout *lockoutStore

	// methodRoutes carries additional HTTP handlers a method plugin needs
	// the server to host (e.g. third-party webhook receivers). Populated by
	// the registry-builder helpers; mounted under /v1/methods/{id}/<path>
	// in Router().
	methodRoutes []methodRoute

	// emailDelivery names the email backend the registered `email` method
	// sends through — one of email.SenderKind* ("log", "smtp", "sendgrid",
	// "unknown"). Reported by GET /v1/config so an operator (or the web app)
	// can see at a glance whether real mail is leaving the box.
	emailDelivery string

	// smsDelivery is emailDelivery's counterpart for SMS (see
	// Dependencies.SMSSenderKind).
	smsDelivery string

	// nowFunc is overridden in tests to make ceremony timestamps deterministic.
	// Default is time.Now.UTC.
	nowFunc func() time.Time

	// credentialLifetime governs how far in the future ExpirationDate is set
	// on each issued credential. v0.1 default: 365 days.
	credentialLifetime time.Duration
}

// methodRoute describes one HTTP handler a method plugin owns. The server
// mounts it at /v1/methods/{MethodID}/{Path}.
type methodRoute struct {
	MethodID string
	Path     string // e.g. "webhook"
	Method   string // "GET" or "POST"
	Handler  http.Handler
}

// Dependencies bundles the injectable services NewServer needs. Use the
// helpers BuildDefaultMethods + NewDefaultDependencies for a stock v0.1
// deployment; tests construct Dependencies directly with fakes.
type Dependencies struct {
	// Registry is the method registry the server consults. Required.
	Registry *registry.Registry

	// MethodRoutes carries any extra HTTP handlers method plugins own
	// (e.g. Persona's webhook receiver). Empty for a registry that only
	// holds email + sms.
	MethodRoutes []methodRoute

	// EmailSenderKind names the email delivery backend the Registry's email
	// method was built with — one of the email.SenderKind* constants.
	// BuildDependencies fills it in from the Sender it actually constructed.
	// Empty (the default, e.g. when a test injects its own Sender) is
	// reported as email.SenderKindUnknown on GET /v1/config.
	EmailSenderKind string

	// SMSSenderKind is EmailSenderKind's counterpart for the `sms` method:
	// SMSDeliveryLog when codes are only written to the server log (no
	// Twilio), so a client knows a phone number would get no message.
	// Surfaced on GET /v1/config as sms_delivery.
	SMSSenderKind string

	// VouchGraph is the trust graph social-vouching-graph was built with
	// (nil when it is not registered). In-person vouching records into it.
	VouchGraph socialvouching.GraphStore

	// InPersonVouch turns on in-person vouching (inperson.go); nil = off.
	InPersonVouch *InPersonVouchOptions

	// InPersonStore holds the in-person vouches and voucher standing
	// (vouch_store.go). BuildDependencies picks Firestore, Redis or memory
	// from the environment; nil means in memory.
	InPersonStore socialvouching.InPersonStore

	// DocumentAnchor connects the document methods (documentanchor.go) to
	// the server's identifier store; nil = off.
	DocumentAnchor *documentAnchorDeps

	// SelfieMatches relays the selfie method's face matches to the server
	// (NoFalseLockout routing). BuildDependencies sets it whenever it
	// registers the selfie method; nil means matches are not routed.
	SelfieMatches *SelfieMatchRelay
}

// NewServer constructs a Server from cfg and deps. It returns an error if cfg
// fails Validate() or if deps.Registry is nil.
//
// NewServer does NOT spin up the listener; call Server.Router() and pass to
// net/http yourself.
func NewServer(cfg Config, deps Dependencies) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.Registry == nil {
		return nil, errors.New("server: Dependencies.Registry is required")
	}

	issuerDID, err := IssuerDIDFromPublicURL(cfg.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("server: derive issuer DID: %w", err)
	}
	vMethod := IssuerVerificationMethod(issuerDID, "key-1")
	pub, ok := cfg.IssuerPrivateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("server: issuer key did not expose an Ed25519 public half")
	}

	statusListURL, err := absoluteURL(cfg.PublicURL, "/v1/status-list/default")
	if err != nil {
		return nil, fmt.Errorf("server: derive status list URL: %w", err)
	}

	issuer := credential.NewIssuer(issuerDID, "key-1", cfg.IssuerPrivateKey, statusListURL)
	var pqPub []byte
	if len(cfg.IssuerPQSeed) > 0 {
		pub, priv, err := pq.KeyFromSeed(cfg.IssuerPQSeed)
		if err != nil {
			return nil, fmt.Errorf("server: ISSUER_MLDSA_SK: %w", err)
		}
		issuer.PQ = pq.Signer{Key: priv, VerificationMethod: IssuerVerificationMethod(issuerDID, PQKeyFragment)}
		pqPub = pub.Bytes()
	}

	sessions, err := NewSessionStoreFromEnv(cfg.SessionTTL)
	if err != nil {
		return nil, fmt.Errorf("server: session store: %w", err)
	}

	revocations, err := NewRevocationStoreFromEnv()
	if err != nil {
		return nil, fmt.Errorf("server: revocation store: %w", err)
	}

	var sends *identifierSendLimiter
	if n := cfg.RateLimit.IdentifierSendsPerHour; n > 0 {
		sends = newIdentifierSendLimiter(n)
	}
	var keyer *identifierKeyer
	var identifiers IdentifierStore
	if len(cfg.IdentifierHMACKey) > 0 {
		if keyer, err = newIdentifierKeyer(cfg.IdentifierHMACKey); err != nil {
			return nil, err
		}
		if identifiers, err = NewIdentifierStoreFromEnv(); err != nil {
			return nil, fmt.Errorf("server: identifier store: %w", err)
		}
	} else if os.Getenv("FIRESTORE_PROJECT_ID") != "" || os.Getenv("REDIS_URL") != "" {
		log.Printf(`{"severity":"WARNING","message":"%s is not set: one email inbox or phone can enroll any number of times and get an independent credential each time"}`, IdentifierKeyEnv)
	}

	emailDelivery := deps.EmailSenderKind
	if emailDelivery == "" {
		emailDelivery = emailmethod.SenderKindUnknown
	}

	var holders HolderLedger
	if cfg.HolderRevocation {
		if holders, err = NewHolderLedgerFromEnv(); err != nil {
			return nil, fmt.Errorf("server: holder ledger: %w", err)
		}
	}

	s := &Server{
		cfg:                cfg,
		emailDelivery:      emailDelivery,
		smsDelivery:        firstNonEmpty(deps.SMSSenderKind, SMSDeliveryUnknown),
		issuerDID:          issuerDID,
		issuerVMethodID:    vMethod,
		issuerPublicKey:    pub,
		issuerPQPublicKey:  pqPub,
		statusListURL:      statusListURL,
		registry:           deps.Registry,
		issuer:             issuer,
		sessions:           sessions,
		revocations:        revocations,
		identifierKeys:     keyer,
		identifiers:        identifiers,
		identifierSends:    sends,
		holders:            holders,
		methodRoutes:       append([]methodRoute(nil), deps.MethodRoutes...),
		nowFunc:            func() time.Time { return time.Now().UTC() },
		credentialLifetime: 365 * 24 * time.Hour,
	}
	if deps.InPersonVouch != nil {
		if err := s.wireInPersonVouch(deps.InPersonVouch, deps.VouchGraph, deps.InPersonStore); err != nil {
			return nil, err
		}
	}
	if deps.DocumentAnchor != nil {
		if err := s.wireDocumentAnchor(deps.DocumentAnchor); err != nil {
			return nil, err
		}
	}
	if cfg.NoFalseLockout {
		if err := s.wireNoFalseLockout(deps.SelfieMatches); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// IssuerDID returns the issuer's did:web identifier. Exposed for tests and
// integrators that want to construct a MapResolver entry.
func (s *Server) IssuerDID() types.DID { return s.issuerDID }

// IssuerPublicKey returns the Ed25519 public key the issuer signs with.
func (s *Server) IssuerPublicKey() ed25519.PublicKey { return s.issuerPublicKey }

// StatusListURL returns the absolute URL of the issuer's default status list.
func (s *Server) StatusListURL() string { return s.statusListURL }

// Registry returns the method registry this server was constructed with.
// Handlers consult it; tests use it to inspect registered methods.
func (s *Server) Registry() *registry.Registry { return s.registry }

// SetNowFunc overrides time.Now for ceremonies that the server runs on
// behalf of methods. Only useful in tests.
func (s *Server) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

// SetCredentialLifetime overrides the default credential expiration window.
// Useful in tests; production should keep the 365-day default.
func (s *Server) SetCredentialLifetime(d time.Duration) {
	if d > 0 {
		s.credentialLifetime = d
	}
}

// ----------------------------------------------------------------------------
// Default plugin wiring
// ----------------------------------------------------------------------------

// DefaultMethods returns a Registry populated with the v0.1 supplementary
// methods (email + SMS), each pointed at LogSender so they run without
// vendor credentials.
//
// magicLinkBaseURL is the absolute URL the email method's magic links should
// land on (typically PublicURL + "/v1/methods/email/verify").
//
// Production callers should build their own registry with real Sender
// implementations (e.g. SendGrid for email, Twilio for SMS — see PR #3) and
// any extra anchor methods (e.g. government-id-liveness — see
// BuildDependencies).
func DefaultMethods(magicLinkBaseURL string) (*registry.Registry, error) {
	reg, _, _, err := defaultMethods(magicLinkBaseURL)
	return reg, err
}

// defaultMethods is DefaultMethods plus the one extra fact BuildDependencies
// needs: which email Sender the env-aware factory actually picked. Returned
// separately rather than calling NewSenderFromEnv a second time, so the
// reported kind can never disagree with the Sender in the registry.
func defaultMethods(magicLinkBaseURL string) (*registry.Registry, string, string, error) {
	reg := registry.New()

	// Sender selection is delegated to the method packages' env-aware
	// factories so build tags (`-tags sendgrid` / `-tags twilio`) and env
	// vars together decide between LogSender and the real vendor sender.
	// Store selection follows the same pattern: NewTokenStoreFromEnv /
	// NewOTPStoreFromEnv return a Redis-backed store when REDIS_URL is set,
	// an in-memory one (the default) otherwise.
	emailStore, err := emailmethod.NewTokenStoreFromEnv()
	if err != nil {
		return nil, "", "", fmt.Errorf("email: token store: %w", err)
	}
	emailSender := emailmethod.NewSenderFromEnv()
	emailMethod := emailmethod.NewMethod(
		emailSender,
		magicLinkBaseURL,
		emailStore,
	)
	if err := reg.Register(emailMethod); err != nil {
		return nil, "", "", fmt.Errorf("register email: %w", err)
	}

	smsStore, err := smsmethod.NewOTPStoreFromEnv()
	if err != nil {
		return nil, "", "", fmt.Errorf("sms: otp store: %w", err)
	}
	smsSender := smsmethod.NewSenderFromEnv()
	smsMethodPlugin := smsmethod.NewMethod(
		smsSender,
		smsStore,
	)
	if err := reg.Register(smsMethodPlugin); err != nil {
		return nil, "", "", fmt.Errorf("register sms: %w", err)
	}
	return reg, emailmethod.SenderKind(emailSender), smsSenderKind(smsSender), nil
}

// BuildDependencies assembles the full Dependencies struct for a v0.1
// deployment by:
//   - registering email + sms (always, with LogSender unless real-sender
//     PR #3 is applied),
//   - registering government-id-liveness when PERSONA_API_KEY +
//     PERSONA_TEMPLATE_ID + PERSONA_WEBHOOK_SECRET are all set, and
//     declaring its webhook route so Router() can mount it.
//
// magicLinkBaseURL is the absolute URL the email method's magic links should
// resolve to.
//
// returnURL, if non-empty, is appended to the Persona hosted flow as
// redirect-uri so the user lands back on the web app after completing
// verification. Pass "" to omit.
func BuildDependencies(magicLinkBaseURL, returnURL string) (Dependencies, error) {
	reg, emailSenderKind, smsKind, err := defaultMethods(magicLinkBaseURL)
	if err != nil {
		return Dependencies{}, err
	}
	deps := Dependencies{Registry: reg, EmailSenderKind: emailSenderKind, SMSSenderKind: smsKind}

	apiKey := os.Getenv("PERSONA_API_KEY")
	templateID := os.Getenv("PERSONA_TEMPLATE_ID")
	webhookSecret := os.Getenv("PERSONA_WEBHOOK_SECRET")
	envID := os.Getenv("PERSONA_ENVIRONMENT_ID")
	if apiKey != "" && templateID != "" && webhookSecret != "" {
		client, err := govidmethod.NewPersonaClient(apiKey, templateID, envID, nil)
		if err != nil {
			return Dependencies{}, fmt.Errorf("government-id-liveness: persona client: %w", err)
		}
		govStore, err := govidmethod.NewResultStoreFromEnv()
		if err != nil {
			return Dependencies{}, fmt.Errorf("government-id-liveness: result store: %w", err)
		}
		gov := govidmethod.NewMethod(govidmethod.Config{
			PersonaClient: client,
			Store:         govStore,
			ReturnURL:     returnURL,
		})
		if err := reg.Register(gov); err != nil {
			return Dependencies{}, fmt.Errorf("register government-id-liveness: %w", err)
		}
		deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
			MethodID: govidmethod.MethodID,
			Path:     "webhook",
			Method:   http.MethodPost,
			Handler:  gov.WebhookHandler(webhookSecret, nil),
		})
	}

	// Register plaid-bank-link (anchor #3) when PLAID_CLIENT_ID + PLAID_SECRET
	// + PLAID_WEBHOOK_SECRET are all set. PLAID_ENV selects sandbox (default)
	// vs production; PLAID_TEMPLATE_ID is optional.
	plaidClientID := os.Getenv("PLAID_CLIENT_ID")
	plaidSecret := os.Getenv("PLAID_SECRET")
	plaidWebhookSecret := os.Getenv("PLAID_WEBHOOK_SECRET")
	if plaidClientID != "" && plaidSecret != "" && plaidWebhookSecret != "" {
		baseURL := plaidmethod.PlaidBaseURLSandbox
		if os.Getenv("PLAID_ENV") == "production" {
			baseURL = plaidmethod.PlaidBaseURLProduction
		}
		client, err := plaidmethod.NewPlaidClient(plaidClientID, plaidSecret, baseURL, nil)
		if err != nil {
			return Dependencies{}, fmt.Errorf("plaid-bank-link: plaid client: %w", err)
		}
		client.TemplateID = os.Getenv("PLAID_TEMPLATE_ID")
		plaid := plaidmethod.NewMethod(plaidmethod.Config{
			PlaidClient: client,
			Store:       plaidmethod.NewInMemoryStore(),
		})
		if err := reg.Register(plaid); err != nil {
			return Dependencies{}, fmt.Errorf("register plaid-bank-link: %w", err)
		}
		deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
			MethodID: plaidmethod.MethodID,
			Path:     "webhook",
			Method:   http.MethodPost,
			Handler:  plaid.WebhookHandler(plaidWebhookSecret, nil),
		})
	}

	// Register the near-free "floor" supplementary methods (checklist #7). They
	// add recency/anti-bot signals to every credential but never substitute for
	// an anchor; integrators require them via docs/policies/default-floor.yaml.
	// None of these has a webhook (they're synchronous begin/complete), so no
	// MethodRoutes are added.

	// ip-asn-reputation: opt-in (IP_ASN_REPUTATION=static) until a real
	// provider (MaxMind / IPQualityScore) is wired. The only provider today is
	// the static one, which calls every IP clean, so the method would hand out
	// 10 supplementary points to anyone who calls complete, which is more than
	// round1-email's whole 8-point bar, with no email at all. Off by default.
	if strings.EqualFold(strings.TrimSpace(os.Getenv("IP_ASN_REPUTATION")), "static") {
		ipasn := ipasnmethod.NewMethod(ipasnmethod.DefaultConfig(ipasnmethod.NewStaticProvider(nil)))
		if err := reg.Register(ipasn); err != nil {
			return Dependencies{}, fmt.Errorf("register ip-asn-reputation: %w", err)
		}
	}

	// captcha-turnstile: registered when Cloudflare Turnstile keys are present.
	turnstileSiteKey := os.Getenv("TURNSTILE_SITE_KEY")
	turnstileSecret := os.Getenv("TURNSTILE_SECRET_KEY")
	if turnstileSiteKey != "" && turnstileSecret != "" {
		tc, err := captchamethod.NewTurnstileClient(turnstileSiteKey, turnstileSecret, nil)
		if err != nil {
			return Dependencies{}, fmt.Errorf("captcha-turnstile: client: %w", err)
		}
		if err := reg.Register(captchamethod.NewMethod(captchamethod.Config{TurnstileClient: tc})); err != nil {
			return Dependencies{}, fmt.Errorf("register captcha-turnstile: %w", err)
		}
	}

	// app-attest-device: registered when ANDROID_KEY_ATTESTATION_PACKAGE
	// (real Android Key Attestation) and/or APP_ATTEST_SECRET (the HMAC dev
	// stand-in) is set. See appattest.go.
	appAttest, err := appAttestFromEnv()
	if err != nil {
		return Dependencies{}, err
	}
	if appAttest != nil {
		if err := reg.Register(appAttest); err != nil {
			return Dependencies{}, fmt.Errorf("register app-attest-device: %w", err)
		}
	}

	// document-chip + document-signed-qr: government documents signed by
	// the issuing state, no vendor. DOCUMENT_CHIP_ANCHOR=1; see
	// documentanchor.go and docs/document-chip-anchor.md.
	chip, signedQR, docDeps, err := documentAnchorFromEnv()
	if err != nil {
		return Dependencies{}, fmt.Errorf("document anchor: %w", err)
	}
	if chip != nil {
		if err := reg.Register(chip); err != nil {
			return Dependencies{}, fmt.Errorf("register document-chip: %w", err)
		}
		if err := reg.Register(signedQR); err != nil {
			return Dependencies{}, fmt.Errorf("register document-signed-qr: %w", err)
		}
		if zk := docDeps.zk; zk != nil {
			if err := reg.Register(zk); err != nil {
				return Dependencies{}, fmt.Errorf("register document-chip-zk: %w", err)
			}
			for _, rt := range []struct {
				path string
				h    http.Handler
			}{{"registry", zk.RegistryHandler()}, {"circuits", zk.CircuitsHandler()}, {"artifacts/*", zk.ArtifactsHandler()}} {
				deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
					MethodID: documentchip.ZKMethodID, Path: rt.path, Method: http.MethodGet, Handler: rt.h,
				})
			}
		}
		if mid := docDeps.mobileID; mid != nil {
			if err := reg.Register(mid); err != nil {
				return Dependencies{}, fmt.Errorf("register mobile-id-zk: %w", err)
			}
			for _, rt := range []struct {
				path string
				h    http.Handler
			}{{"registry", mid.RegistryHandler()}, {"circuits", mid.CircuitsHandler()}, {"artifacts/*", mid.ArtifactsHandler()}} {
				deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
					MethodID: documentchip.MobileIDMethodID, Path: rt.path, Method: http.MethodGet, Handler: rt.h,
				})
			}
		}
	}

	// paid-billing-card (checklist #9): the strongest single supplementary
	// (strength 35) — a $0 Stripe SetupIntent with 3DS/SCA. Registered when
	// STRIPE_SECRET_KEY + STRIPE_WEBHOOK_SECRET are set; STRIPE_PUBLISHABLE_KEY
	// is passed through to the client so Stripe.js can confirm the card.
	// STRIPE_BASE_URL overrides the API root (default https://api.stripe.com).
	stripeSecret := os.Getenv("STRIPE_SECRET_KEY")
	stripeWebhookSecret := os.Getenv("STRIPE_WEBHOOK_SECRET")
	if stripeSecret != "" && stripeWebhookSecret != "" {
		baseURL := os.Getenv("STRIPE_BASE_URL")
		if baseURL == "" {
			baseURL = paidcardmethod.StripeBaseURL
		}
		stripeClient, err := paidcardmethod.NewStripeClient(stripeSecret, baseURL, nil)
		if err != nil {
			return Dependencies{}, fmt.Errorf("paid-billing-card: stripe client: %w", err)
		}
		paidCard := paidcardmethod.NewMethod(paidcardmethod.Config{
			StripeClient:   stripeClient,
			Store:          paidcardmethod.NewInMemoryStore(),
			PublishableKey: os.Getenv("STRIPE_PUBLISHABLE_KEY"),
		})
		if err := reg.Register(paidCard); err != nil {
			return Dependencies{}, fmt.Errorf("register paid-billing-card: %w", err)
		}
		deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
			MethodID: paidcardmethod.MethodID,
			Path:     "webhook",
			Method:   http.MethodPost,
			Handler:  paidCard.WebhookHandler(stripeWebhookSecret, nil),
		})
	}

	// phone-carrier-tier (checklist #8): the strength-28 upgrade for plain SMS
	// (line-type intelligence + SIM-swap/porting via Twilio Lookup). Registered
	// additively alongside `sms` when Twilio credentials are present, so the
	// strength-28 rating is only advertised when the real carrier provider is
	// wired. It reuses the env-aware sms sender (Twilio behind `-tags twilio`,
	// LogSender otherwise) via a thin interface adapter. app/web now prefers
	// this method over plain `sms` whenever the server advertises it (see
	// app/web/lib/tiering.ts); both methods use the same "otp" ceremony shape
	// over the already-parameterized /v1/methods/{id}/begin|complete routes,
	// so no server-side routing change is needed (contrast with email-tier's
	// shared magic-link landing route above).
	if os.Getenv("TWILIO_ACCOUNT_SID") != "" && os.Getenv("TWILIO_AUTH_TOKEN") != "" {
		carrierTier := carriertiermethod.NewMethod(carriertiermethod.Config{
			Sender:   smsTierSenderAdapter{inner: smsmethod.NewSenderFromEnv()},
			Store:    carriertiermethod.NewInMemoryStore(),
			Provider: carriertiermethod.NewProviderFromEnv(),
		})
		if err := reg.Register(carrierTier); err != nil {
			return Dependencies{}, fmt.Errorf("register phone-carrier-tier: %w", err)
		}
	}

	// email-tier (checklist #8): the strength-22 upgrade for plain email
	// (domain reputation + HaveIBeenPwned breach-presence). Registered
	// additively alongside `email` when HIBP_API_KEY is present, so the
	// strength-22 rating is only advertised when the real enrichment provider
	// is wired. It reuses the env-aware email sender (SendGrid behind
	// `-tags sendgrid`, LogSender otherwise) via a thin interface adapter.
	// app/web now prefers this method over plain `email` whenever the server
	// advertises it (see app/web/lib/tiering.ts); both stay registered so a
	// server without HIBP_API_KEY still issues on plain `email`.
	//
	// Magic links for BOTH methods land on the same GET
	// /v1/methods/email/verify route (handleEmailMagicLink), so email-tier's
	// base URL carries an explicit `method=email-tier` query parameter —
	// otherwise the shared handler would default to completing the ceremony
	// against the plain `email` method, and email-tier's token (stored in its
	// own in-memory store) would never be found.
	if os.Getenv("HIBP_API_KEY") != "" {
		emailTierBaseURL := magicLinkBaseURL
		if u, err := url.Parse(magicLinkBaseURL); err == nil {
			q := u.Query()
			q.Set("method", emailtiermethod.MethodID)
			u.RawQuery = q.Encode()
			emailTierBaseURL = u.String()
		}
		emailTier := emailtiermethod.NewMethod(emailtiermethod.Config{
			Sender:   emailTierSenderAdapter{inner: emailmethod.NewSenderFromEnv()},
			BaseURL:  emailTierBaseURL,
			Store:    emailtiermethod.NewInMemoryStore(),
			Provider: emailtiermethod.NewProviderFromEnv(),
		})
		if err := reg.Register(emailTier); err != nil {
			return Dependencies{}, fmt.Errorf("register email-tier: %w", err)
		}
	}

	// fuzzy-extractor-selfie (checklist #10a): the airdrop-test anchor for
	// users with no ID/bank/address. Unlike every other anchor, this wraps
	// NO third-party vendor (see the package doc comment) — there is no
	// vendor credential to gate on, so registration is instead an explicit
	// opt-in via FUZZY_EXTRACTOR_ENABLED, consistent with this repo's
	// pattern of not silently changing what a default deployment advertises.
	//
	// SELFIE_ANCHOR=1 is the version meant for real phones: the web app's
	// on-device face model plus an active-liveness ceremony (random head /
	// eye challenges, see the method's liveness.go), a durable accumulator,
	// and strength 50 instead of 70. docs/selfie-anchor.md says what it
	// does and does not prove. FUZZY_EXTRACTOR_ENABLED keeps the original
	// template-only dev ceremony; the two are exclusive.
	selfieAnchor := os.Getenv("SELFIE_ANCHOR") == "1"
	if selfieAnchor && os.Getenv("FUZZY_EXTRACTOR_ENABLED") != "" {
		return Dependencies{}, fmt.Errorf("fuzzy-extractor-selfie: set SELFIE_ANCHOR=1 or FUZZY_EXTRACTOR_ENABLED, not both")
	}
	if selfieAnchor {
		acc, durable, err := NewSelfieAccumulatorFromEnv()
		if err != nil {
			return Dependencies{}, fmt.Errorf("fuzzy-extractor-selfie: %w", err)
		}
		if !durable {
			log.Printf("WARNING: SELFIE_ANCHOR=1 without FIRESTORE_PROJECT_ID or REDIS_URL: enrolled faces are kept in memory and forgotten on restart, after which every face can enroll again")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return Dependencies{}, fmt.Errorf("fuzzy-extractor-selfie: liveness key: %w", err)
		}
		relay := &SelfieMatchRelay{}
		fuzzy := fuzzyextractorselfie.NewMethod(fuzzyextractorselfie.Config{
			Accumulator: acc,
			Liveness:    &fuzzyextractorselfie.LivenessConfig{Key: key},
			Strength:    SelfieAnchorStrength,
			OnMatch:     relay.OnMatch,
		})
		deps.SelfieMatches = relay
		if err := reg.Register(fuzzy); err != nil {
			return Dependencies{}, fmt.Errorf("register fuzzy-extractor-selfie: %w", err)
		}
		// SELFIE_NATIVE=1 adds the native-wallet ceremony: same faces,
		// same accumulator, plus Android Key Attestation over a signed
		// summary and camera/IMU/screen-light checks (the method's
		// native.go). It needs the Android attestation settings.
		if os.Getenv("SELFIE_NATIVE") == "1" {
			native, err := selfieNativeFromEnv(fuzzy)
			if err != nil {
				return Dependencies{}, err
			}
			if err := reg.Register(native); err != nil {
				return Dependencies{}, fmt.Errorf("register %s: %w", fuzzyextractorselfie.NativeMethodID, err)
			}
		}
	} else if os.Getenv("SELFIE_NATIVE") == "1" {
		return Dependencies{}, fmt.Errorf("SELFIE_NATIVE=1 needs SELFIE_ANCHOR=1")
	} else if os.Getenv("FUZZY_EXTRACTOR_ENABLED") != "" {
		relay := &SelfieMatchRelay{}
		fuzzy := fuzzyextractorselfie.NewMethod(fuzzyextractorselfie.Config{
			Accumulator: fuzzyextractorselfie.NewInMemoryAccumulator(),
			OnMatch:     relay.OnMatch,
		})
		deps.SelfieMatches = relay
		if err := reg.Register(fuzzy); err != nil {
			return Dependencies{}, fmt.Errorf("register fuzzy-extractor-selfie: %w", err)
		}
	}

	// social-vouching-graph (checklist #10b): the BrightID-style web-of-
	// trust supplementary method. Like fuzzy-extractor-selfie, no vendor is
	// involved; registration is opt-in via SOCIAL_VOUCHING_ENABLED (bootstrap
	// seeds in SOCIAL_VOUCHING_SEED_IDS, comma-separated, each at trust 1.0;
	// SOCIAL_VOUCHING_SECRET for the dev HMAC /vouch route), or implied by
	// IN_PERSON_VOUCH_ENABLED, whose ceremony records vouches into the same
	// graph and needs no secret (vouchers prove themselves with their own
	// credential). See src/methods/social-vouching/README.md.
	inPerson, err := inPersonOptionsFromEnv()
	if err != nil {
		return Dependencies{}, err
	}
	socialOn := os.Getenv("SOCIAL_VOUCHING_ENABLED") != ""
	if socialOn || inPerson != nil {
		secret := os.Getenv("SOCIAL_VOUCHING_SECRET")
		if socialOn && secret == "" && inPerson == nil {
			return Dependencies{}, fmt.Errorf("social-vouching-graph: SOCIAL_VOUCHING_ENABLED is set but SOCIAL_VOUCHING_SECRET is empty")
		}
		seeds := make(map[string]float64)
		for _, id := range strings.Split(os.Getenv("SOCIAL_VOUCHING_SEED_IDS"), ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				seeds[id] = 1.0
			}
		}
		graph, inPersonStore, err := vouchStoresFromEnv(seeds)
		if err != nil {
			return Dependencies{}, err
		}
		var auth socialvouching.VoucherAuthenticator = socialvouching.RejectAllAuthenticator{}
		devRoute := socialOn && secret != ""
		if devRoute {
			auth = socialvouching.NewHMACDevAuthenticator(secret)
		}
		vouching := socialvouching.NewMethod(socialvouching.Config{Store: graph, Authenticator: auth})
		if err := reg.Register(vouching); err != nil {
			return Dependencies{}, fmt.Errorf("register social-vouching-graph: %w", err)
		}
		if devRoute {
			deps.MethodRoutes = append(deps.MethodRoutes, methodRoute{
				MethodID: socialvouching.MethodID,
				Path:     "vouch",
				Method:   http.MethodPost,
				Handler:  vouching.VouchHandler(nil),
			})
		}
		deps.VouchGraph = graph
		deps.InPersonVouch = inPerson
		deps.InPersonStore = inPersonStore
	}
	deps.DocumentAnchor = docDeps

	return deps, nil
}

// SMSDelivery* are the values GET /v1/config reports as sms_delivery.
const (
	SMSDeliveryLog     = "log"
	SMSDeliveryTwilio  = "twilio"
	SMSDeliveryUnknown = "unknown"
)

func smsSenderKind(s smsmethod.Sender) string {
	if _, ok := s.(*smsmethod.LogSender); ok {
		return SMSDeliveryLog
	}
	return SMSDeliveryTwilio
}

// smsTierSenderAdapter bridges the sms module's Sender to the phone-carrier-tier
// module's Sender. The two interfaces are structurally identical; the adapter
// lets the issuer reuse the existing env-aware (Twilio / Log) SMS delivery for
// the tiered method without duplicating the vendor integration.
type smsTierSenderAdapter struct{ inner smsmethod.Sender }

// Send implements carriertiermethod.Sender.
func (a smsTierSenderAdapter) Send(ctx context.Context, toPhone, body string) error {
	return a.inner.Send(ctx, toPhone, body)
}

// emailTierSenderAdapter bridges the email module's Sender to the email-tier
// module's Sender. The two interfaces are structurally identical; the adapter
// lets the issuer reuse the existing env-aware (SendGrid / Log) email delivery
// for the tiered method without duplicating the vendor integration.
type emailTierSenderAdapter struct{ inner emailmethod.Sender }

// Send implements emailtiermethod.Sender.
func (a emailTierSenderAdapter) Send(ctx context.Context, to, subject, magicLinkURL string) error {
	return a.inner.Send(ctx, to, subject, magicLinkURL)
}

// absoluteURL joins base + path safely. Returns an error if base is not a
// valid URL.
func absoluteURL(base, p string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	relative, err := url.Parse(p)
	if err != nil {
		return "", err
	}
	return u.ResolveReference(relative).String(), nil
}
