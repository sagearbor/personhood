# src/server

Reference REST API for the Personhood issuer. Wires together
[`src/registry`](../registry), [`src/credential`](../credential),
[`src/policy`](../policy), and the v0.1 method plugins
([`src/methods/email`](../methods/email),
[`src/methods/sms`](../methods/sms)) into HTTP endpoints a web/mobile client
can drive an enrollment ceremony over.

The server is **stateless across restarts** by default: sessions and
per-method state live in memory. Set `REDIS_URL` (e.g.
`redis://localhost:6379`, or `redis://:password@host:6379/1` with auth and a
DB index) to switch `SessionStore`, `email.TokenStore`, `sms.OTPStore`, and
`government-id-liveness`'s `ResultStore` to Redis-backed implementations, so
sessions and ceremony state survive restarts and are shared across
horizontally scaled replicas. The status-list slots, revocations and
one-inbox-one-voter seeds move to Redis too (`revocation_redis.go`,
`identifier_redis.go`); those must outlive restarts, so the Redis server needs
disk persistence (the issuer kit, `scripts/issuer-kit/`, runs it with an
append-only file). `FIRESTORE_PROJECT_ID` takes priority over `REDIS_URL`.
Unset (the default) keeps everything in memory — no code change, no Redis
dependency for round-1-scale deployments.

To run an independent issuer on any server with Docker, see
[docs/RUN_AN_ISSUER.md](../../docs/RUN_AN_ISSUER.md).

## Run locally

```bash
# 1. Generate an issuer signing key (writes ISSUER_ED25519_SK_B64=... to stdout)
go run ./src/server/cmd/gen-key

# 2. Put that line in `.env.local` (gitignored) alongside any other vars from
#    `.example.env`, then source and start the server:
export ISSUER_ED25519_SK_B64=...  # from step 1
export SERVER_ADDR=":8080"
export SERVER_PUBLIC_URL="http://localhost:8080"
export CORS_ALLOWED_ORIGINS="http://localhost:3000"
go run ./src/server/cmd/server
```

By default the server registers the `email` and `sms` methods, both with the
`LogSender`: every ceremony's magic link / OTP is printed to stdout instead of
being sent. PR #3 swaps in real `SendGridSender` / `TwilioSender` behind
build tags. PR #2 registers the `government-id-liveness` Persona anchor.

## Endpoints (v0.1)

All requests/responses are JSON unless noted.

| Method | Path | Purpose |
|---|---|---|
| GET  | `/healthz` | Liveness probe; returns `{"status":"ok"}`. |
| GET  | `/health` | Alias of `/healthz`, same handler. Cloud Run's frontend intercepts `/healthz` on `*.run.app` and returns its own 404 before the request reaches the container (every other route gets through), so probes on Cloud Run must use `/health`. |
| GET  | `/.well-known/did.json` | Issuer DID document (Ed25519 public key as a JWK). |
| GET  | `/v1/config` | Public, unauthenticated deployment description: `{invite_code_required, challenge_secrets_exposed, email_delivery}`. Clients read it before `/enrollment/start` to decide whether to prompt for an invite code, and to warn the user when magic links are being returned over the wire rather than emailed. Never contains the invite code itself. |
| GET  | `/v1/methods` | List the registered methods (id, type, strength, friction, version). |
| POST | `/enrollment/start` | Create a session. Returns `{session_id, holder_did, issuer_did, expires_at, available_methods}`. Requires `invite_code` in the body when `ENROLLMENT_INVITE_CODE` is set — `403 invite_code_required` if absent, `403 invite_code_invalid` if wrong. |
| GET  | `/v1/sessions/{sessionId}` | Poll a session's progress (`verified_methods`, `anchor_method_id`, `issued_credential_id`). The web app polls this to notice the magic link was clicked in another tab/device. |
| POST | `/v1/methods/{methodId}/begin` | Body: `{session_id, user_input}`. Returns the method's `ChallengeData` with secret fields (`magic_link_url`) redacted unless `DEV_EXPOSE_CHALLENGE_SECRETS=1`. |
| POST | `/v1/methods/{methodId}/complete` | Body: `{session_id, response}`. Records the result on the session and returns `{result, session}`. |
| GET  | `/v1/methods/email/verify?session=...&token=...` | Magic-link landing for the email method; calls `CompleteCeremony` internally and renders an HTML success/failure page. |
| POST | `/v1/credentials/issue` (and `/credentials/issue` alias) | Body: `{session_id, holder_proof_b64?, holder_pq_proof_b64?}`. `holder_proof_b64` is the holder key's Ed25519 signature over the `holder_proof_message` that `/enrollment/start` returned; required with `REQUIRE_HOLDER_POP`, checked whenever sent. A session that declared an ML-DSA-44 key must send both proofs (`403 holder_proof_required` / `holder_pq_proof_required` / `holder_pq_proof_invalid`). Issues the W3C VC for the session's accumulated `VerifiedMethods`. Single-use per session. |
| GET  | `/v1/status-list/{listId}` | Public W3C Status List 2021 credential (v0.1 publishes an empty list). |

### Request flow

1. `POST /enrollment/start` — get a `session_id`.
2. `POST /v1/methods/email/begin` with `user_input: "alice@example.com"` — the server emails a magic link (or LogSender prints it to stdout).
3. User clicks the link, lands on `GET /v1/methods/email/verify?session=...&token=...`, sees a success page; the server has recorded the email `VerifiedMethod` on the session.
4. `POST /v1/methods/sms/begin` with `user_input: "+15551234567"` — SMS OTP is delivered (or logged).
5. `POST /v1/methods/sms/complete` with `response: {type: "otp", payload: {phone_number, code}}` — server records the SMS `VerifiedMethod`.
6. `POST /v1/credentials/issue` with the `session_id` — server returns the signed `PersonhoodCredential` JSON.

## Configuration

See `.example.env` at the repo root for the canonical env-var list. The server
itself only reads:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `ISSUER_ED25519_SK_B64` | yes | — | Base64url-encoded Ed25519 private key (seed OR full). |
| `SERVER_ADDR` | no | `:8080` | net/http bind address. |
| `SERVER_PUBLIC_URL` | no | `http://localhost:8080` | Used to construct magic-link URLs, the issuer DID, and the status list URL. |
| `CORS_ALLOWED_ORIGINS` | no | `http://localhost:3000` | Comma-separated browser origin allowlist. |
| `SESSION_TTL_MINUTES` | no | `60` | How long a session can sit between `start` and `issue`. |
| `DEV_EXPOSE_CHALLENGE_SECRETS` | no | off | Dev/test only. `1` makes `/v1/methods/{id}/begin` return the email `magic_link_url` to the caller, so a script (or a friend with no inbox access) can "click" the link. With it on, the email method proves nothing about address ownership. |
| `ENROLLMENT_INVITE_CODE` | no | — (no gate) | Shared invite code required in the `invite_code` field of `POST /enrollment/start`. Compared in constant time after trimming whitespace; never logged and never returned by `/v1/config`. |

### Preview deployments

A deployment with a public URL but no mail credential yet has to run with
`DEV_EXPOSE_CHALLENGE_SECRETS=1` so testers can see their own magic link. That
alone would let anyone on the internet mint a credential against any email
address. Set `ENROLLMENT_INVITE_CODE` at the same time: it is a cohort secret
(not authentication — it identifies "someone who was given the code", and it
leaks as soon as one holder shares it), but it keeps the front door shut
against drive-by traffic and scanners while the deployment is in this state.
`GET /v1/config` reports `challenge_secrets_exposed: true` so the web app can
show the user what mode they are in.

## v0.1 quirks worth knowing

- **Holder DID format**: this server emits `did:personhood:holder:<sha256-hex>`
  rather than `did:key:...`. Reason: avoids a base58 dependency until v0.2;
  see `did.go` for the derivation. A real flow accepts the holder's own
  public key via `holder_public_key_b64` in `/enrollment/start`.
- **Issuer DID is `did:web:<host>`**, derived from `SERVER_PUBLIC_URL`. The
  DID document at `/.well-known/did.json` advertises the public key as a JWK.
  Full did:web resolution (consumed by `credential.WebResolver`) is also v0.2;
  in v0.1 use `credential.MapResolver` for tests/integration.
- **CeremonyContext.UserID hand-off**: the v0.1 `email` and `sms` methods
  receive the user's email address / phone number through
  `CeremonyContext.UserID`. The server threads `user_input` from the request
  body straight into that field. A future revision will grow a dedicated
  `MethodInput` map.
- **Status list is unsigned**: `/v1/status-list/default` serves a Status List
  2021 credential with the real revoked bits (each issued credential owns a
  random slot; `POST /v1/admin/revoke` with the `ADMIN_TOKEN` bearer sets
  one), but the list itself carries no signature yet. v0.2 signs it the same
  way credentials are signed. Revocations persist in Firestore when
  `FIRESTORE_PROJECT_ID` is set; otherwise they live in memory.
- **One inbox or phone, one nullifier seed** (`identifier.go`): with
  `IDENTIFIER_HMAC_KEY` set, each verified email/phone is normalized and
  HMAC-keyed; the key indexes a random seed (Firestore
  `personhood-identifier-seeds`, or memory) and the credential's
  `nullifierBinding` derives from it, so re-enrolling the same inbox on a new
  device key is a re-issue. Throwaway inboxes are still Sybil-able; only an
  anchor method stops one person holding many.
- **Per-identifier send cap** (`sendlimit.go`): each email address or phone
  number gets at most 5 verification messages an hour, whoever asks (429
  `identifier_rate_limited`), keyed by a hash of the normalized identifier,
  in memory. Follows `RATE_LIMIT=off`.
- **Holder proof-of-possession** (`holderpop.go`): a declared holder key
  must sign `personhood-holder-pop:v1:<issuer DID>:<session id>` before the
  credential is bound to it, so nobody can get a credential bound to a key
  they don't hold. Checked whenever sent; required only with
  `REQUIRE_HOLDER_POP=1` (off until the OpenLine wallet sends it).
- **Post-quantum holder key** (`holderpop.go`): next to
  `holder_public_key_b64`, `/enrollment/start` accepts
  `holder_mldsa44_public_key_b64` (raw 1312-byte ML-DSA-44 key; refused
  alone with `400 holder_pq_key_without_holder_key`, or malformed with
  `400 invalid_holder_pq_key`). Such a session must send both
  `holder_proof_b64` and `holder_pq_proof_b64` (ML-DSA-44, FIPS 204, empty
  context, over the same `holder_proof_message`) at issuance, whatever
  `REQUIRE_HOLDER_POP` says, and its credential carries
  `credentialSubject.holderMlDsa44KeySha256`. `REQUIRE_HOLDER_PQ=1` (off by
  default; `/v1/config` reports `holder_pq_required`) refuses a holder key
  without an ML-DSA-44 key (`400 holder_pq_key_required`). Shared test
  vector: `tests/vectors/holder-pq-pop.json`.
- **Post-quantum companion signature (experimental, off by default)**: with
  `ISSUER_MLDSA_SK` (base64 32-byte seed) set, every credential also carries
  an ML-DSA-65 signature in `proof.pqProof`, the DID document publishes the
  key as `#key-pq-1` after the Ed25519 key, and `/v1/config` reports
  `pq_proof: true`. Verifiers that ignore `pqProof` are unaffected. See
  `docs/POST_QUANTUM.md`.

## Tests

```bash
go test ./src/server/...
go test -race ./src/server/...
```

Integration tests in `server_test.go` exercise the full ceremony flow:
`/enrollment/start` → email begin/complete → SMS begin/complete →
`/credentials/issue` → verify the returned VC via `credential.NewVerifier`.

## Layout

```
src/server/
├── go.mod
├── README.md            — this file
├── config.go            — Config + LoadConfigFromEnv
├── session.go           — SessionStore, in-memory
├── did.go               — issuer / holder DID + DID document
├── server.go            — Server type + DefaultMethods()
├── handlers.go          — HTTP handler methods
├── router.go            — chi route wiring + CORS / recover middleware
├── server_test.go       — httptest integration tests
└── cmd/
    ├── server/main.go   — entrypoint (`go run ./src/server/cmd/server`)
    └── gen-key/main.go  — Ed25519 seed generator
```
