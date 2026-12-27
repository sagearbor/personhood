# STATUS.md — Current State & Dev Checklist

> This file is the single source of truth for **what's done, what's stub, and what to work on next.** It changes often. Architecture and conventions live in `CLAUDE.md` (evergreen); the methods catalog lives in `docs/06-methods-catalog.md`. The last session wrapup with PR-by-PR detail is at `tmp/wrapups/` (gitignored).
>
> **For a new CC session in this repo:** read `CLAUDE.md`, then this file, then pick a task from the checklist below.

---

## Document anchor (2026-11-04, behind `DOCUMENT_CHIP_ANCHOR=1`, default off)

| Change | Path | What works |
|---|---|---|
| **ePassport / eID chip (ICAO 9303)** | `src/methods/document-chip/icao/`, `method.go` | Passive authentication: EF.SOD CMS signature, DSC to CSCA chain, DG hashes; RSA, RSA-PSS and ECDSA on any prime curve including brainpool and explicit parameters (stdlib only). Active Authentication (ISO 9796-2 RSA and ECDSA) over an issuer challenge, mandatory when the SOD lists DG15. Expired documents refused. Strength 80; 70 with `DOCUMENT_CHIP_ALLOW_PASSIVE_ONLY=1`. |
| **CSCA trust** | `trust/DE_ML_*.ml`, `trust.go` | BSI German master list (609 certs, ~120 states incl. US, IN) embedded; its signature is checked against the pinned csca-germany SHA-256 published by BSI. Extra PEM via `DOCUMENT_CHIP_CSCA_PEM`. CRLs not checked yet. |
| **Signed-QR IDs** | `signedqr/` | Data-driven formats (JSON + certs); Aadhaar Secure QR V1/V2 with UIDAI keys, key validity checked at the QR's signing time. Strength 60. UIDAI's post-2026-02 cert still to be added. |
| **Uniqueness, privacy, dual documents** | `src/server/documentanchor.go`, `identifier.go` (kind `document`) | One identity per document through `IDENTIFIER_HMAC_KEY` seeds (required). Raw number, name, DOB never stored. Face match to the document photo is done on the phone (`app/web/app/face-bind`, loaded in the wallet's WebView); a face matching an identity enrolled with another document is issued and queued for review (`GET /v1/admin/document-reviews`), never refused. |

Untested on a real chip yet (the vectors are openssl-generated ICAO-format files and the real German master list); see `docs/document-chip-anchor.md`.

**Zero-knowledge passport** (`document-chip-zk`, behind `DOCUMENT_CHIP_ZK=1`, needs `DOCUMENT_CHIP_ANCHOR=1`): the phone proves passive authentication in zero knowledge (zkPassport Noir circuits, UltraHonk) and sends five proofs bound to the session, including Active Authentication proved in zero knowledge (the chip signs the issuer's challenge; DG15 and the signature stay on the phone); the issuer learns one scoped per-passport number, not the name, number or country. Strength 80 with AA, 70 for a passport without DG15 (proved, never refused); a bundle without the AA sub-proof is refused. RSA ISO 9796-2 and P-256 AA covered, brainpool AA not. `src/methods/document-chip/zkmethod.go`, `zkregistry.go`, `zkproof/`, circuit build in `tools/zk-circuits/`, design and measurements in `docs/zk-passport.md`. RSA passports only until `noir_bigcurve` (ECDSA) has a license. Not yet tried with a real passport.

**Private mobile ID** (`mobile-id-zk`, behind `MOBILE_ID_ZK=1`, needs `DOCUMENT_CHIP_ANCHOR=1` and `MOBILE_ID_IACA_PEM`): a government ISO 18013-5 mdoc (US state mobile licences in Apple/Google/Samsung Wallet) proved in zero knowledge on the phone with personhood's own Noir circuit (one UltraHonk proof: IACA in registry -> DS -> MSO, validity, document_number digest, device-key signature over the session nonce, nullifier over jurisdiction + number). Nothing personal reaches the issuer; dedupe through the document identifier store, the shared face index/review queue and `RECOVERY_DOCUMENT_METHODS`. Strength 75. Specimen licences only so far; production needs Google Wallet relying-party onboarding. `src/methods/document-chip/mobileid.go`, `mdoczk/`, circuits `tools/zk-circuits/mdoc/`, design and measurements in `docs/mobile-id.md`.
## Never false-lockout (2026-11-04, behind `NO_FALSE_LOCKOUT=1`, default off)

Owner principle: a signal may route or add friction, never shut out an honest person with no alternative. Design and audit: [docs/08-no-false-lockout.md](docs/08-no-false-lockout.md); the owner's edge-case list mapped to tests: [docs/EDGE_CASES.md](docs/EDGE_CASES.md).

| Change | Path | What works |
|---|---|---|
| **Face-match routing** | `src/server/nolockout.go`, `fuzzy-extractor-selfie` `OnMatch` | A selfie that matches an enrolled face still returns `duplicate_person_detected`, plus `face_match` options: recover / not me (another anchor, K+2 in-person vouchers, at most 2 holders per face) / manual review. The same holder key is re-issued at once. The matched commitment stays server-side. |
| **Recovery** | `src/server/recovery.go` | Moves an identity (same nullifier) to a new key: face match + email/phone, K old vouchers, or the same document; 72 h window in which either key cancels (`/v1/recovery/pending` for the old wallet, optional webhook); then the old key's credentials are revoked and the key barred. One in progress per identity, 30-day cooldown, review after 3 cancels. |
| **Review, appeals, reinstatement** | `src/server/review.go`, `holderrevoke.go`, `social-vouching` `Reinstate` | `/v1/reviews`, `/v1/appeals`, admin queue + decide, `/v1/admin/reinstate`. Approval grants the `operator-review` anchor (50), opens an operator recovery, or reinstates: bans lifted, the equivocation proof pardoned (canonical digest), vouchers' strikes taken back. Ban refusals are worded neutrally and name the appeal. |
| **Web** | `app/web/components/FaceMatchPanel.tsx`, `app/recovery/page.tsx`, `lib/lockout.ts` | Selfie step shows the three choices, remembers a pending recovery per key and offers Finish; `/recovery` lets the old phone see and cancel a recovery. |
| **Edge-case harness** | `src/server/edge_cases_test.go` | 16 rows (twins, look-alikes, lost/stolen phone, family phone, old phone, wallet double-sign, vouch over video, no selfie, ...). |

Not done: OpenLine wallet polling `/v1/recovery/pending`; web UI for a `no_selfie` review (API only); proof of life.

### One person, one identity (2026-12-26)

A passport joins the identity its wallet already has; no anchor gives a new identity before the shared face check; a match is paused until settled; an email credential ends when its wallet is anchored. `src/server/oneidentity.go`, [docs/09-one-identity.md](docs/09-one-identity.md). Not done: the OpenLine wallet's selfie step after a passport scan; proof that two twins are two live people.

### Twin audit and durable vouch store (2026-12-20)

| Change | Path | What works |
|---|---|---|
| **"Not me" needs evidence of one's own** | `src/server/nolockout.go` (`declinedMatchEvidence`), `handlers.go` | A session that declined a face match and presents the document issued with the matched face gets `409 face_match_same_evidence` (recover / manual review), before any seed is bound. A real twin's own document is issued. |
| **Siblings never share a nullifier** | `handlers.go`, `identifier.go` (`resolveIdentifierSeed`) | After a declined match, and for an `operator-review` credential, the nullifier is the person's document or holder key, never an email/phone seed (a family shares an inbox). A new document always starts its own seed instead of adopting the seed of an email or phone verified beside it. |
| **Per-face cap is atomic and durable** | `nolockout.go` (`claimFaceMatchOther`) | The holder's place is claimed in one step at issuance; tested with 8 concurrent holders and across a restart on the memory kv and real Redis. |
| **Durable vouch store** | `src/server/vouch_store.go`, `server.go`, `inperson.go` | With `FIRESTORE_PROJECT_ID` or `REDIS_URL`, in-person vouches, voucher quotas, strikes, suspensions and the trust graph live on the same kv as the holder ledger and survive a restart; memory stays the default. Offers stay in memory (minutes-lived, hold IPs). Tested on the memory kv and real Redis (CI's Redis service); the Firestore path shares the code but has no emulator test here. |
| **Tests** | `src/server/edge_cases_twins_test.go`, `vouch_store_test.go` | `TestEdgeCases/twin_*` (6 rows), `no_selfie_shared_inbox`, `TestResolveIdentifierSeed_DocumentDecidesAlone`, `TestVouchStores_Memory`, `TestIntegration_Redis{VouchStores,InPersonVouch_SurvivesRestart,TwinCapAcrossRestart}`. |

Open (owner decisions): a person whose first identity has no document on file can still decline and enroll again with their own passport or K+2 vouchers, up to `FACE_MATCH_MAX_OTHERS` times (indistinguishable from a twin); vouchers shared with the matched identity count toward K+2; a person who upgrades an email-only identity with a document now gets a new nullifier for the document credential.

## Selfie anchor for phones (2026-11-03, behind `SELFIE_ANCHOR=1`, default off)

| Change | Path | What works |
|---|---|---|
| **On-device face model + active liveness (web)** | `app/web/lib/face/`, `components/steps/SelfieStep.tsx`, `scripts/fetch-face-models.mjs` | Camera via getUserMedia; MediaPipe Face Landmarker 1.1.1 (Apache-2.0) and dlib's face-recognition ResNet via @vladmandic/face-api 1.7.15 (MIT / public-domain weights), self-hosted in `public/face-models/` (fetched at build, landmarker model SHA-256 pinned, gitignored). Three of four challenges (turn left/right, blink, closer) in the issuer's random order with reaction-time windows, one face only, motion-parallax check on head turns, same-face check before/after. Only a 32-byte SimHash template leaves the phone. Replaces the aHash placeholder. |
| **Issuer side** | `src/methods/fuzzy-extractor-selfie/liveness.go`, `src/server/accumulator_store.go`, `server.go` | `SELFIE_ANCHOR=1` registers the method with an HMAC challenge token (session + time + order), order/timing checks, strength 50, and a Firestore/Redis accumulator (`pkg/firestoreclient.List`, Redis array replies added). Duplicate faces are refused. Exclusive with `FUZZY_EXTRACTOR_ENABLED`. |
| **Native ceremony** (2026-11-04, `SELFIE_NATIVE=1`, default off) | `src/methods/fuzzy-extractor-selfie/native.go`, `motion.go`, `src/server/selfienative.go` | `fuzzy-extractor-selfie-native`, strength 55: attested-key signature over the ceremony summary, issuer-side gyro/camera rotation, parallax and screen-flash checks, fallback to the web method on any native-only failure. Thresholds tuned on a simulator only; no real-phone traces yet. Client: OpenLine `mobile/modules/selfie-liveness`. Also: spoken prompts, tones, vibration and edge arrows in the web SelfieStep, and blink thresholds that adapt to glasses. |
| **Measurement** | `scripts/selfie-eval/`, `TestEvalTemplates`, `docs/selfie-anchor.md` | On the CC BY 4.0 London Set (102 people): FNMR 3.9%, FMR 0.23% per pair through the real Gen/Rep. FMR limits dedupe to a few hundred people. Recommended strength web-only 25-30; see the doc's threat table. |

## Round-11 (2026-10-29 overnight): enrollment hardening

| Change | Path | What works |
|---|---|---|
| **Holder proof-of-possession** | `src/server/holderpop.go`, `handlers.go`, `config.go`, `app/web/lib/holderkey.ts`, `CredentialStep.tsx`, `scripts/e2e-openline.sh` | `/enrollment/start` returns `holder_proof_message` when a holder key is declared; the client signs it and sends `holder_proof_b64` at issue. A wrong proof is always 403 `holder_proof_invalid`; a missing one is 403 `holder_proof_required` only with `REQUIRE_HOLDER_POP=1` (default off, because the OpenLine wallet doesn't send it yet). `/v1/config` reports `holder_pop_required`. The web app and e2e-openline sign it. Closes the round-9 review finding. |
| **A session issues exactly once** | `src/server/session_firestore.go`, `session_redis.go`, `issue_once_test.go` | `MarkIssued` now claims a create-only document (Firestore `personhood-session-issued/{session}`) or a `SET NX` key (Redis) before stamping the session, so concurrent `/v1/credentials/issue` calls for one session hand out one credential; the losers get 409 and their signed credential is discarded. In-memory was already atomic. Tested with 8 concurrent calls per store (emulator + real Redis) and through the handler. Closes the round-9 review finding. |
| **Email begin abuse** | `src/server/sendlimit.go`, `handlers.go`, `ratelimit.go`, `src/methods/email/body.go` | Each email address or phone number gets at most 5 verification messages an hour, whoever asks (429 `identifier_rate_limited` with Retry-After); keyed by the identifier HMAC when `IDENTIFIER_HMAC_KEY` is set, else SHA-256 of the normalized identifier, in memory only. Off with `RATE_LIMIT=off`. The SMTP and SendGrid emails now say someone asked this issuer (host) to confirm the address at a given UTC time, and that ignoring it is safe; no IP. Closes the round-9 review finding. |
| **Holder key can't leave the device; biometric lock** | `app/web/lib/holderkey.ts`, `storage.ts`, `webauthn.ts`, `CredentialStep.tsx` | The web app's holder key is now a non-extractable WebCrypto Ed25519 key stored as an opaque CryptoKey in IndexedDB: page script can sign with it but can't read or copy it. Keys saved earlier as base64 are re-imported non-extractable on first load (same public key, same DID). Once the visitor registers a device passkey at the save step, the key asks for that passkey's fingerprint / face / PIN check before it signs. That lock is local (the signature is plain Ed25519, which OpenLine verifies unchanged); a key cryptographically bound to the biometric needs a WebAuthn PRF-wrapped key or the OpenLine wallet's native keystore. Signatures and the wire format are unchanged. |

Live since 2026-10-30: issuer `personhood-issuer-00013-czk` (same signing
key; invite gate and test mode still ON; `holder_pop_required: false` until
the OpenLine wallet sends `holder_proof_b64`) and the web app rebuilt from
040aa02. The live e2e run (remote with revoke, OpenLine handshake with
holder proof, phone check with axe) passed.

## Issuer kit (2026-10-30): anyone can run an independent issuer

First step off a single Google Cloud issuer: a friend with a $5 VPS runs
`scripts/issuer-kit/up.sh --sslip` (or `--domain`) and gets their own issuer
with HTTPS, then hands integrators the DID + public key it prints.
Guide: [docs/RUN_AN_ISSUER.md](docs/RUN_AN_ISSUER.md).

| Change | Path | What works |
|---|---|---|
| **Issuer kit** | `scripts/issuer-kit/` (`docker-compose.yml`, `Caddyfile`, `up.sh`, `backup.sh`, `issuer.env.example`) | Issuer + Redis (append-only file on a volume) + Caddy (automatic Let's Encrypt; `--local` skips it). The first `up.sh` writes `issuer.env` (0600, gitignored, also kept out of the Docker build context) with a fresh signing key, `IDENTIFIER_HMAC_KEY` and `ADMIN_TOKEN`; it never prints a secret, and prints the DID + `x` to pin. `--test-mode` is rehearsal only. `backup.sh` bundles `issuer.env` + a Redis snapshot into a 0600 tarball. |
| **Redis revocation + identifier stores** | `src/server/revocation_redis.go`, `identifier_redis.go` | With `REDIS_URL` set (and no `FIRESTORE_PROJECT_ID`), status-list slots (`SET NX`), revocations and the one-inbox-one-voter seeds (`SET NX`) live in Redis instead of process memory, so a restart no longer forgets revocations, reuses slots, or lets every inbox enroll again. Firestore still wins when both are set. CI now runs the Redis integration tests against a Redis service. |
| **Native-arch image** | `Dockerfile` | `GOARCH` follows BuildKit's `TARGETARCH` (arm64 VPSes work); Cloud Build's legacy builder still gets amd64. |

Limit: the kit is email-only (`round1-email`), which OpenLine's value chain
does not accept for voting; it is for testnets and advisory polls until an
anchor method ships.

## Post-quantum companion signature (experimental, off)

| Change | Path | What works |
|---|---|---|
| **ML-DSA-65 + Ed25519 hybrid credentials** | `src/credential/pq` (own module, cloudflare/circl v1.6.3), `src/credential/pqhooks.go`, `pkg/types.PQProof`, `src/server` (`ISSUER_MLDSA_SK`) | With `ISSUER_MLDSA_SK` set, credentials also carry an ML-DSA-65 (FIPS 204) signature in `proof.pqProof` over the same signing input; the DID document lists the key after Ed25519; `/v1/config` reports `pq_proof`. Verifiers that ignore `pqProof` are unaffected; `Verifier.RequirePQ` rejects Ed25519-only credentials. Not deployed (no secret yet). Credential grows ~0.8 KB → ~5.4 KB. Plan and limits: `docs/POST_QUANTUM.md`. |
| **Post-quantum holder key (ML-DSA-44)** | `src/server/holderpop.go`, `handlers.go`, `session*.go`, `config.go`, `src/credential/pq/holder.go`, `pkg/types` (`CredentialSubject.HolderMLDSA44KeySHA256`), `tests/vectors/holder-pq-pop.json` | `/enrollment/start` accepts `holder_mldsa44_public_key_b64` next to the Ed25519 holder key (never alone). Such a session must send `holder_proof_b64` and `holder_pq_proof_b64` (ML-DSA-44, empty context, same `holder_proof_message`) at issue, regardless of `REQUIRE_HOLDER_POP`; 403 `holder_proof_required` / `holder_pq_proof_required` / `holder_pq_proof_invalid` otherwise. The credential then carries `credentialSubject.holderMlDsa44KeySha256` under the issuer signature. `REQUIRE_HOLDER_PQ=1` (default off; `/v1/config` `holder_pq_required`) refuses a holder key without one. Stored by all three session backends. Wallets: not yet sending it. |

## Round-10 (2026-10-29): one inbox, one voter

Owner decision: the launch includes real one-person-one-vote voting (UBI
payouts stay off), so the per-email uniqueness gap from round 9 is closed.
Paired with openline's presentation-only vote/claim/proposal change.

| Change | Path | What works |
|---|---|---|
| **Per-identifier nullifier seed** | `src/server/identifier.go`, `handlers.go`, `session*.go`, `config.go`, `pkg/types` (`MethodResult.VerifiedIdentifier`, `json:"-"`) | With `IDENTIFIER_HMAC_KEY` set (Secret Manager `personhood-identifier-hmac-key`, attached by `deploy-cloudrun.sh` when it exists), each email or phone a session verifies is normalized (lowercase; `+tag` dropped; gmail dots dropped and googlemail folded to gmail; phones must be E.164, refused at `/begin` otherwise) and keyed with HMAC-SHA256. The key indexes a random seed in Firestore `personhood-identifier-seeds` (create-only, so racing enrollments agree); the credential's `nullifierBinding` commitment is derived from that seed. A second enrollment by the same inbox, on any device key, gets the same commitment back, so OpenLine counts one voter. A session that verifies a known phone and a new email links the email to the phone's seed. Precedence: biometric anchor > identifier seed > device key. The raw address never reaches a store; `GET /v1/sessions` doesn't show the HMACs. `/v1/config` reports `identifier_dedup`. Sessions verified before the deploy get `409 reverify_required` at issue. Without the key nothing changes (a WARNING is logged on Firestore deployments). |
| **e2e-openline uses presentations** | `scripts/e2e-openline.sh` | Every OpenLine call is now a Verifiable Presentation: the script makes a holder key (node:crypto ed25519), enrolls with it, signs a fresh `/personhood/challenge`. The tampered check presents a tampered credential with a valid holder signature. With `identifier_dedup` on it enrolls the same email twice and requires the same commitment. With `OPENLINE_E2E_CLAIM=1` it also requires a bare credential to get 403, and the re-enrolled credential to get 409 (same person). Needs `node` (CI already has it). |

**Residual risk (documented, accepted):** this binds a credential to an inbox
or a phone line, not a human. Many throwaway inboxes (catch-all domains,
providers the disposable list misses) or many SIMs are still many voters; an
anchor method is what closes that. Rotating `IDENTIFIER_HMAC_KEY` forgets
every binding, so it must never be rotated.

Deployed 2026-10-29 as `personhood-issuer-00012-2x5` (same signing key; invite
gate and test mode still ON). `/v1/config` reports `identifier_dedup: true`;
the live e2e run (remote with revoke, OpenLine handshake incl. same-email
same-commitment, phone check) passed.

## Round-9 session summary (2026-10-21)

Live issuer revision after this round: `personhood-issuer-00011-fs5` (same
signing key; invite gate and test mode still ON). A self-run security review
found the ip-asn hole below; everything it confirmed is fixed except the
low-severity issue race and the per-email uniqueness gap, which is an owner
decision (it changes what OpenLine deduplicates on).

**Waiting on the owner (new this round):** ~~a per-email nullifier~~ (done
in round 10); how the live e2e works once test mode is off (a test-mode tagged revision
would be a standing backdoor, so it was not built); ~~Next.js 14 → 16~~ (done 2026-10-29).

| Change | Path | What works |
|---|---|---|
| **Security: ip-asn alone no longer passes round1** | `src/server/server.go`, `handlers.go`, `docs/policies/round1-email.yaml` (#55) | ip-asn-reputation read the IP to judge from the client's payload, and its static provider calls every IP clean, so start → ip-asn complete → issue gave 10 points, which passed round1-email with no email. The method is now opt-in (`IP_ASN_REPUTATION=static`); when on, the server fills in the caller's real IP; round1-email allows only `email`. Verified live: `/v1/methods` lists email and sms only. OpenLine's copy of the policy was updated to match (openline#105). |
| **Status-list bit order** | `src/credential/status.go`, `sdk/typescript/src/statuslist.ts` (#57) | MSB-first within each byte, as W3C Bitstring Status List §2.2 requires (index 0 is the left-most bit). It was LSB-first, so a standards-compliant verifier would read the wrong credential's bit. Revoked indices are stored, not bits, so no data migration was needed. |
| **Rate limiter and session ids** | `src/server/ratelimit.go`, `session*.go` (#58) | IPv6 is keyed per /64. The bucket map is capped at 100k (new clients get 429 beyond that). Session stores reject ids that aren't 43 base64url characters before calling Firestore/Redis. |
| **Accessibility scan** | `scripts/phone-check.mjs`, `app/web/app/layout.tsx` (#54) | The phone check runs axe-core (WCAG 2.x A/AA) on every step when `AXE` is set (CI pins axe-core 4.14.0); serious/critical violations fail. The first scan found pinch-zoom disabled (`maximumScale: 1`); removed. |
| **Dependencies** | (#56, #62) | chi v5.2.5. Web: Next.js 16.4.2, React 19.3.1, TypeScript 5.9.3, vitest 4 (`npm audit`: 0 vulnerabilities; `next lint` was removed upstream, so the `lint` script is gone and `typecheck` is the check; `app/manifest.ts` is now `force-static` as static export requires). json-canonicalization stays at its 2024-12 commit, because the newer commit was 10 days old and sits on the signing path. |
| **Real revocation** | `src/server/revocation.go`, `pkg/firestoreclient` (`Create`) | Every issued credential now carries a `credentialStatus` entry pointing at a **random** slot in `/v1/status-list/default` (random so slot numbers don't reveal issuance order). Slots are claimed with a create-only Firestore write, so two credentials never share one. `POST /v1/admin/revoke {"credential_id"}` with `Authorization: Bearer $ADMIN_TOKEN` sets the bit; the route is unmounted (404) without a token, and it shares the 6/min start bucket. The list is cached 30s, so a revocation reaches verifiers within about a minute. `GET /.well-known/did.json` and the status list are exempt from rate limiting, because OpenLine's node fetches them on every vote from one IP and fails closed. The list is still unsigned (v0.2). `deploy-cloudrun.sh` attaches the `personhood-admin-token` secret when it exists, and `e2e-remote.sh` revokes its own credential and expects `revoked` when `PERSONHOOD_ADMIN_TOKEN` is set. Credentials issued before this change have no status entry and can't be revoked. |

## Round-8 session summary (2026-10-20, launch hardening)

Launch-blocker pass, walking the path a phone user takes (enroll → verify →
credential → use it at OpenLine). The invite gate and test mode stay ON until
the owner picks launch day. The hub-facing readiness list lives in
`tmp/launch/readiness.yaml` (gitignored); launch-day steps are in
`docs/LAUNCH-RUNBOOK.md`. Live issuer revision after this round:
`personhood-issuer-00007-jb7` (00005 shipped the hardening; 00006 was the
openline session's hand-added wallet CORS origin; 00007 redeployed both
origins through the fixed script, #51).

**Waiting on the owner** (not done; each needs a yes): turning off test mode
and the invite gate (runbook §2); Firestore TTL deletion of expired records
(§5); a billing budget alert on `arborfam-hub`; raising `--max-instances`;
the privacy-notice wording (draft handed over, not committed).

| Change | Path | What works |
|---|---|---|
| **Per-client rate limiting** | `src/server/ratelimit.go` | Token bucket per client IP, three classes: `POST /enrollment/start` (6/min), `POST /v1/methods/{id}/begin` (6/min, burst 4 — this is the one that sends mail/SMS), everything else (120/min, burst 60, sized for session polling). `/health` is never limited. 429 + `Retry-After` + `{"error":{"code":"rate_limited"}}`. On by default from env (`RATE_LIMIT=off` disables it); Cloud Run sets `TRUSTED_PROXY_HOPS=1` so the key is the rightmost `X-Forwarded-For` entry, which the client can't forge. In-memory buckets are per instance, which is correct while `--max-instances 1`. |
| **Request body cap** | `src/server/ratelimit.go` (`limitBody`) | 256 KiB per request body via `http.MaxBytesReader`; larger bodies get 400. |
| **Deny-all Firestore rules** | `firestore.rules`, `pkg/firestoreclient` | `firebase.json` points the shared production `(default)` database at `firestore.rules`, which used to be allow-all, so a bare `firebase deploy` would have opened every personhood document to the internet. Rules are now deny-all (the issuer's service-account token bypasses rules), and the emulator client authenticates as `Bearer owner` so the emulator tests still pass under deny-all. No rules release exists on `arborfam-hub` today, which means clients are already denied there. |
| **Structured, redacted request logs** | `src/server/router.go` | One JSON line per request in Cloud Logging's shape (`severity` INFO/WARNING/ERROR, `httpRequest`, `trace` from `X-Cloud-Trace-Context`), so the console can filter or alert on 5xx. The log records the chi route pattern, never the raw path: `/v1/sessions/{sessionId}` would otherwise write bearer session IDs into the log. Cloud Run's own platform request log still records full URLs; see `docs/privacy-data-inventory.md`. |
| **PII masked in dev senders** | `src/methods/email/sender.go`, `src/methods/sms/sender.go` | The live deployment's `LogSender`s logged every enrolling email address and phone number in plain text. Recipients are now masked (`a***@example.com`, `***23`). The link and OTP are still logged because dev and e2e flows scrape them. |
| **`sms_delivery` on `/v1/config`** | `src/server/handlers.go`, `server.go` | `"log"` when no Twilio sender is wired (the live deployment), so the web app can hide an SMS step whose code would never arrive. CORS now exposes `Retry-After` so the web app can read 429 waits. |
| **Web app: phone-user launch UX** | `app/web` (PR #47) | The SMS step is hidden when `sms_delivery` is `log`. A config or start failure shows plain-language error + Retry instead of developer instructions or a stuck spinner, with a "waking up the issuer" notice after 3s and a 20s request timeout. Friendly copy for `rate_limited` (uses `Retry-After`), expired sessions (Start over), network errors, and 5xx. The credential can be saved as a `.json` file or shared via the share sheet. Accessibility: real `<label for>`, aria-live status, focus moves to each step heading, 44px tap targets, reduced motion honoured, and `--ink-faint` raised to pass WCAG AA. |
| **Live e2e, every 6 hours** | `.github/workflows/live-e2e.yml`, `scripts/e2e-openline.sh`, `scripts/phone-check.mjs` | Runs against the deployed services. `e2e-remote.sh` does API enrollment and the policy check; its session assertion was a no-op and now checks that `email` is in `verified_methods`. `e2e-openline.sh` checks the Personhood → OpenLine handshake: the pinned issuer key equals the live key, OpenLine trusts the issuer DID, and a tampered credential is refused (403). It does not write to OpenLine's ledger unless `OPENLINE_E2E_CLAIM=1`. `phone-check.mjs` drives the real web app through a full enrollment in headless Chrome at 390x844 over the DevTools protocol (no npm deps), asserting no horizontal scroll or page errors, and saves screenshots. A failed scheduled run emails the repo owner, which is the issuer's alerting for now. Needs the `PERSONHOOD_INVITE_CODE` repo secret (set) while the gate is on. |
| **Launch runbook, privacy inventory, load test** | `docs/LAUNCH-RUNBOOK.md`, `docs/privacy-data-inventory.md` | Launch-day order of switches (real SMTP → drop invite gate → privacy notice), verify-after-deploy, rollback by traffic split, retention TTL commands, and what to watch. Load test on one instance: 185 req/s, p95 216 ms, 0 failures. The limiter is verified live and can't be bypassed with a forged `X-Forwarded-For`. Worst-case cost under a month-long flood is about $250/mo, bounded by `max-instances 1`; normal use is $0. The privacy inventory lists every piece of personal data, where it lives and how long it stays, including the open gaps: no Firestore TTL policy yet, and full URLs in the Cloud Run platform log. |

## Round-7 session summary (2026-09-15, overnight)

**The live deployment's state now survives restarts.** Added
`pkg/firestoreclient` — a minimal, hand-rolled Firestore REST client (same
dependency-free philosophy as `pkg/redisclient`: no
`cloud.google.com/go/firestore`, no grpc/protobuf tree; auth via the Cloud
Run/GCE metadata server's OAuth2 token endpoint, or no auth at all against
`FIRESTORE_EMULATOR_HOST`) — plus `FirestoreSessionStore`,
`email.FirestoreTokenStore`, `sms.FirestoreOTPStore`, and
`government-id-liveness.FirestoreResultStore`, selected via
`FIRESTORE_PROJECT_ID` in each `New*FromEnv` factory (same shape as
round-5's Redis stores; `FIRESTORE_PROJECT_ID` takes priority over
`REDIS_URL` when both are set). Tests run against a real Firestore emulator
(`firebase emulators:exec --only firestore` — needs Java 21+; this machine's
default `java` is 17, use `JAVA_HOME=$(brew --prefix openjdk@21)`), not
mocks, and are green with `-race` across all five affected modules.

**Deployed live** with `FIRESTORE_PROJECT_ID=arborfam-hub` (the project
already had a free-tier Firestore Native `(default)` database from other
work in this GCP project — no `firestore databases create` needed; the
deploy script enables `firestore.googleapis.com` and grants the Cloud Run
service account `roles/datastore.user` idempotently either way). Proved
persistence for real: started an enrollment + verified email against
revision `personhood-issuer-00003-c2s`, redeployed (a fresh container,
revision `personhood-issuer-00004-5mx`), then resumed the *same* session ID
and issued a credential from it — impossible with the in-memory store, which
the round-6 deployment still ran (state died with the container in well
under the 15-minute scale-to-zero window `README.md` warns about). Test mode
(`DEV_EXPOSE_CHALLENGE_SECRETS=1`, `ENROLLMENT_INVITE_CODE`) is unchanged.
`scripts/e2e-remote.sh` against the live issuer and a real Chrome run of
`app/web` at a phone viewport both pass post-deploy.

Firestore documents store one opaque JSON blob per record (base64 in a
`blob` field) plus an `expires_at` timestamp field that only the *client*
checks on read (no server-side TTL policy is configured) — deliberately
identical to how `RedisSessionStore`/`Redis*Store` treat Redis TTLs, so the
two backends share the exact same `sessionRecord`/`redisTokenEntry`/etc.
serialization types and expiry semantics. `RedisResultStore` PR is
also the template for `store_firestore.go`'s shape in each method package.

| Module | Path | What works |
|---|---|---|
| **Firestore-backed stores** | `pkg/firestoreclient/`, `src/server/session_firestore.go`, `src/methods/{email,sms,government-id-liveness}/store_firestore.go` | Hand-rolled, dependency-free Firestore REST client (matches `pkg/redisclient`'s convention). `SessionStore`, `email.TokenStore`, `sms.OTPStore`, and `government-id-liveness.ResultStore` each gained a Firestore-backed implementation selected via `FIRESTORE_PROJECT_ID` (`NewSessionStoreFromEnv` / `*.NewTokenStoreFromEnv` / `*.NewOTPStoreFromEnv` / `*.NewResultStoreFromEnv`; priority over `REDIS_URL`, which itself remains priority over in-memory). Verified against a real Firestore emulator (unit + integration tests, `-race` green) and against production: an enrollment session survived a real Cloud Run revision restart end-to-end (resumed + issued a credential from the pre-restart session ID on the new revision). |
| **Live deploy: Firestore-backed persistence** | `scripts/deploy-cloudrun.sh` | Now accepts `FIRESTORE_PROJECT_ID` — enables `firestore.googleapis.com`, grants the compute service account `roles/datastore.user`, and passes the env var through. The round-7 live deployment runs with it set to `arborfam-hub`; round-6's in-memory-only deployment is superseded. |

---

## Round-6 session summary (2026-09-11, overnight)

**The first real deploy is live.** Personhood now runs on Google Cloud
instead of nothing:

- Web app: <https://personhood-web.web.app> (Firebase Hosting, static Next.js export)
- Issuer: <https://personhood-issuer-664594784582.us-central1.run.app> (Cloud Run, source build)

Shipped in three PRs: #41 (Cloud Run source-build compatibility — removed
Dockerfile cache mounts, since Cloud Build's legacy docker builder doesn't
support BuildKit), #42 (`.gcloudignore` for the source-build upload context,
plus a `GET /health` alias for `/healthz` — Cloud Run's frontend intercepts
`GET /healthz` on `*.run.app` and 404s before the container ever sees it),
and #43 (invite-code gate + `GET /v1/config`, on-screen magic link in test
mode, static export + Firebase Hosting config). The issuer signing key lives
only in Secret Manager (`personhood-issuer-key`) — never in a file, never in
git. `max-instances=1` is load-bearing, not a cost knob: sessions and
challenge tokens are in-memory with no Redis wired up for this deployment, so
two concurrent instances would silently drop each other's sessions.

**Test mode is on**, same shape as round-1's Fly path but with two additions
this session: an `ENROLLMENT_INVITE_CODE` gate (there's no mail credential
configured, so `DEV_EXPOSE_CHALLENGE_SECRETS=1` shows the magic link on
screen instead of emailing it — without an invite gate that would let anyone
enroll any email address as themselves) and `GET /v1/config` so the web app
can discover both facts before showing the enrollment UI. This is
appropriate for 5 trusted friends and nothing more; turning it off (real
SMTP + drop `DEV_EXPOSE_CHALLENGE_SECRETS`) is Sprint 1 follow-up 4b below.

Full deploy commands, the `/healthz` gotcha, the key-backup and
invite-code-rotation instructions, and the exact "turn test mode off" steps
are now in `RUNBOOK.md`'s "§6-alt / §7-alt — Google Cloud" section (the
Fly/Vercel path stays documented as a working alternative, just not what's
running). `scripts/deploy-cloudrun.sh` and `scripts/deploy-web-firebase.sh`
wrap the deploy commands idempotently for next time; `scripts/e2e-remote.sh`
re-proves the round-1 path against a live remote issuer (enroll by email →
issue → `verify-credential` accepts `round1-email.yaml`, rejects
`default-floor.yaml` with `anchor_missing`) and passed against the live
deployment this session. `FRIENDS.md`'s two placeholder URLs are filled in.

Everything below this paragraph documents earlier sessions, including the
now-stale "Nothing is deployed yet" note under Round-3.

## Current state — last updated 2026-09-10 (overnight round-5 session)

Since the round-4 session below: two gentle, self-contained follow-ups from
that session's `next_steps` shipped. (1) `fuzzy-extractor-selfie` finally
has client-side wiring in `app/web` — a new "Selfie anchor" enrollment step
(`components/steps/SelfieStep.tsx`) captures a selfie via the browser camera
(or accepts an uploaded image, both for browsers without camera access and
for automated testing), derives a deterministic feature vector client-side
(`lib/selfieTemplate.ts` — a 16x16 grayscale average-hash, explicitly
documented as a placeholder for a real on-device face-embedding model, not
one itself), and calls the method's begin/complete endpoints; gated by
`session.available_methods` advertising `fuzzy-extractor-selfie`, which is
itself driven by the server's `FUZZY_EXTRACTOR_ENABLED` flag (the same
pattern `IdStep` already used for Persona — no separate `NEXT_PUBLIC_*` flag
needed). Proven with 9 vitest unit tests on the feature derivation plus a
real headless-browser run (claude-in-chrome) against a locally built server
+ `next dev`, including the Sybil-dedup "DUPLICATE DETECTED" path. (2)
`social-vouching-graph`'s candidate identity key is now the session's
stable holder `did:key` (PR #35) instead of the bare enrollment `SessionID`
— `pkg/types.CeremonyContext` gained a `HolderDID` field, and the method's
new `candidateKey(cc)` helper prefers it (falling back to `SessionID` when
absent, e.g. the round-1 email-only flow). This means a graduate can now
vouch for someone else in a later, separate session, and a re-enrolling
candidate doesn't lose accumulated vouches — see that method's README
section "Candidate identity: holder `did:key`, not the enrollment
`SessionID`" for the full reasoning. `docker build .` also reverified
locally this session (colima + `docker-buildx` — a prior session's dev-
machine gap, now fixed). See PRs #38 and #39 for detail. Everything below
this paragraph documents earlier sessions.

## Round-4 session summary (2026-09-08, overnight)

Since the round-3 session below: STATUS.md checklist #10a and #10b (Sprint
4's airdrop-test anchors) are done — `src/methods/fuzzy-extractor-selfie/`
(anchor, strength 70) and `src/methods/social-vouching/` (supplementary,
strength 35 — see that section for why it's supplementary despite the
checklist item calling it "the ... anchor"). Both are self-hosted (no
vendor account, gated behind opt-in env vars) and both pass the airdrop
test. `fuzzy-extractor-selfie`'s biometric commitment now also drives
`nullifierBinding` (via `src/server/did.go`'s new
`NullifierBindingForBiometricCommitment`) in preference to the holder's
device keypair, closing the "regenerate a keypair, get a new nullifier"
loophole for OpenLine's UBI-claim / vote-eligibility policies. See the two
new "What's implemented" rows (plus the airdrop-anchor-example policy row)
for detail. Everything below this paragraph documents earlier sessions.

## Round-3 session summary (2026-09-08, overnight)

Since the round-1/round-2 sessions below: issued credentials now carry a real
`did:key` holder DID and a `nullifierBinding` when the web app supplies a
holder public key (#35), and `SessionStore` / `email.TokenStore` /
`sms.OTPStore` / `government-id-liveness.ResultStore` all gained Redis-backed
implementations selected via `REDIS_URL`, with in-memory remaining the
default. See the two new "What's implemented" rows above the "What's stub"
table for detail — both were this session's scope, carried over from the
round-2 wrapup's `next_steps`. Everything below this paragraph documents the
earlier round-1 session. `main` is green in CI again (it had been red since 2026-06-15: the Dockerfile
missed newly added go.work modules — fixed in #28, and the image now builds
with `GOWORK=off` so go.work changes cannot break it). The **round-1 path is
real**: a friend with only an email address enrolls, the web app notices the
magic-link click by polling `/v1/sessions/{id}`, the issuer signs an
email-only credential, and `tools/verify-credential` accepts it against
`docs/policies/round1-email.yaml`. That flow was driven through a real
browser and is pinned by `tests/TestE2E_EmailOnlyEnrollment` (real server
binary on a loopback port) plus `scripts/e2e-email.sh` in CI. The magic link
is no longer returned to the client that asked for it (#29). A verifier bug
that rejected ~1.5% of genuine credentials (base64url signatures beginning
with `z`) is fixed (#31). All open method PRs (#23 email-tier, #24
phone-carrier-tier, #25 paid-billing-card) and the README rewrite (#27) are
merged; the Capacitor scaffold (#26) is closed until the PWA has a live URL.

**Deployed as of the round-6 session (2026-09-11)** — see that summary at the
top of this file. Live URLs: web <https://personhood-web.web.app>, issuer
<https://personhood-issuer-664594784582.us-central1.run.app> (Google Cloud
Run + Firebase Hosting, not Fly/Vercel — `RUNBOOK.md`'s "§6-alt / §7-alt"
section has the exact commands; §2b below still describes the Fly/Vercel
path as a working alternative). `FRIENDS.md`'s two URLs are filled in.

```bash
bash scripts/test-all.sh      # every go.work module with -race (incl. tests/, tools/)
bash scripts/e2e-email.sh     # real server: enroll by email → issue → verify
cd app/web && npm run build   # 101 kB First Load JS
```

OpenLine consumes this via `openline/src/suffrage/personhood-verifier`
(sibling checkout, `replace` directives). Its vote/claim policies require an
anchor verified within 24h, so round-1 credentials are rejected there with
`anchor_missing` **by design**; for round 1 OpenLine must evaluate
`docs/policies/round1-email.yaml` and pin the issuer key from
`/.well-known/did.json`.

### What's implemented

| Module | Path | What works |
|---|---|---|
| Canonical types | `pkg/types/` | `PersonhoodCredential`, `Policy`, `MethodMetadata`, `EvaluationResult`, `NullifierBinding` + validation. JSON-LD context + JSON schemas in `pkg/proto/`. |
| Method registry | `src/registry/` | Thread-safe `Method` plugin registry; enforces anchor strength ≥50 / supplementary <50 at registration. |
| W3C VC issuer + verifier | `src/credential/` | Ed25519 over RFC 8785 (JCS) canonical JSON. `MapResolver` for DIDs in tests; `did:web` stub. W3C Status List 2021 fetcher. |
| Policy DSL | `src/policy/` | YAML + JSON parser; evaluator returns all 11 `EvaluationCode` outcomes. Refuses naive supplementary stacking when `anchor_required: true`. Pedersen-binding → nullifier (SHA-256 stub for v0.1). |
| Email method | `src/methods/email/` | Magic-link, 32-byte token, 15-min TTL, disposable-domain blocklist. `LogSender` default; **SendGridSender** behind `-tags sendgrid` (PR #9). |
| SMS method | `src/methods/sms/` | 6-digit OTP, 5-min TTL, 3-attempt lockout, constant-time compare, fictional-555/VOIP heuristic. `LogSender` default; **TwilioSender** behind `-tags twilio` (PR #9). |
| **Phone-carrier-tier method** | `src/methods/phone-carrier-tier/` | Strength-28 upgrade for `sms` (checklist #8). Same OTP ceremony + pluggable `CarrierProvider`: Twilio Lookup v2 line-type intelligence (rejects VOIP) + optional sim_swap (rejects recently-ported). `NeutralProvider` dev default (offline VOIP pre-check only); `TwilioLookupProvider` behind Twilio creds. Registered additively alongside `sms` when `TWILIO_ACCOUNT_SID`+`TWILIO_AUTH_TOKEN` set. 12 tests with `-race`. |
| **Email-tier method** | `src/methods/email-tier/` | Strength-22 upgrade for `email` (checklist #8). Same magic-link ceremony + pluggable `EnrichmentProvider`: offline `DomainReputation` classifier + HaveIBeenPwned breach-presence. `NeutralProvider` dev default; `HIBPProvider` behind `HIBP_API_KEY`. Signal folded into the attestation digest. Registered additively alongside `email` when `HIBP_API_KEY` set. 13 tests with `-race`. |
| **Government-ID + selfie anchor** | `src/methods/government-id-liveness/` | **Persona** hosted-flow wrapper (PR #8). Strength 90, anchor. HMAC-validated webhook handler, in-memory result store, status mapping (approved/declined/needs_review/expired). |
| **Bank-link anchor** | `src/methods/plaid-bank-link/` | **Plaid** Hosted Link wrapper (checklist #6). Strength 88, anchor, ~$1.50, med friction. Client (`/link/token/create` + `hosted_link_url`), in-memory store keyed by link token, HMAC-validated `LINK`/`SESSION_FINISHED` webhook, status mapping. Auto-registers in the server when `PLAID_*` env present. 14 tests with `-race`. Not airdrop-test compatible (requires a bank). |
| **Floor: device attestation** | `src/methods/app-attest-device/` | Supplementary (strength 18, free). **Android: real Android Key Attestation**, verified offline against Google's pinned roots (RSA root + 2025 ECDSA "Key Attestation CA1"): challenge = session nonce, TEE/StrongBox, verified boot + locked, generated key, app package + signer; optional cached revocation list (fail-open/closed); optional per-device (RKP) rate-limit hint. Proves "a real, unmodified Android phone holds this key", not "a unique human". Registers when `ANDROID_KEY_ATTESTATION_PACKAGE` (or the old HMAC `APP_ATTEST_SECRET`) is set. iOS is still the HMAC dev stand-in. |
| **Floor: IP/ASN reputation** | `src/methods/ip-asn-reputation/` | Supplementary (strength 10, ~$0.001). Flags datacenter/proxy/tor IPs (VPN allowed by default) via a pluggable `ReputationProvider` (default static/clean; wire MaxMind/IPQualityScore for prod). Always-on in the server. |
| **Floor: CAPTCHA** | `src/methods/captcha-turnstile/` | Supplementary (strength 4, free). Cloudflare Turnstile `siteverify`. Registers when `TURNSTILE_SITE_KEY`+`TURNSTILE_SECRET_KEY` set. |
| **Paid-billing-card method** | `src/methods/paid-billing-card/` | Strongest single supplementary (strength 35, ~$0.30, checklist #9). $0 **Stripe** SetupIntent with forced 3DS/SCA. Client (`/v1/setup_intents`), in-memory store keyed by SetupIntent id, genuine `Stripe-Signature` HMAC webhook (`setup_intent.succeeded`/`.setup_failed`/`.canceled`), card-fingerprint dedup folded into the attestation. Auto-registers with its webhook route when `STRIPE_SECRET_KEY`+`STRIPE_WEBHOOK_SECRET` set. 14 tests with `-race`. Not airdrop-test compatible. |
| **Default policies** | `docs/policies/` | `default-floor.yaml` — anchor + 32 floor supplementary points; the recommended baseline integrators apply via the SDK. `round1-email.yaml` — the deliberately weak email-only policy for the first friends cohort (no anchor registered yet); OpenLine's anchor policies reject round-1 credentials with `anchor_missing` by design. |
| **End-to-end tests** | `tests/`, `scripts/e2e-email.sh` | `TestE2E_EmailOnlyEnrollment` builds the real server + `verify-credential` binaries, starts the server on a loopback port with LogSender, enrolls via email (link scraped from the log, never from the client response), polls the session, issues, and verifies against `round1-email.yaml` (pass), `default-floor.yaml` (`anchor_missing`), and a tampered copy (`signature_invalid`). The bash script is the same flow for humans and runs in CI. |
| **Verifier CLI** | `tools/verify-credential/` | `go run ./tools/verify-credential -cred c.json -policy p.yaml -issuer-url https://issuer` — signature + Status List + policy via the Go SDK; trusts the issuer by fetching its `/.well-known/did.json` (or `-issuer-did`/`-issuer-pub` to pin). Exit 0/1/2 = ok/rejected/error. |
| **REST issuer** | `src/server/` | **Chi-based HTTP server (PR #7)**. `/enrollment/start`, `/v1/sessions/{id}` (poll progress), `/v1/methods/{id}/begin` (secret challenge fields such as the email `magic_link_url` are redacted unless `DEV_EXPOSE_CHALLENGE_SECRETS=1`) and `/complete`, `/v1/methods/email/verify` (magic-link landing), `/v1/credentials/issue`, `/v1/status-list/{id}`, `/.well-known/did.json`, `/healthz`. CORS allowlist + recover + request-log middleware. In-memory `SessionStore`. `BuildDependencies()` auto-registers gov-id when PERSONA_* env present and plaid-bank-link when PLAID_* env present. cmd/gen-key utility for issuer seed. 8 httptest integration tests pass with `-race`. |
| **End-user PWA** | `app/web/` | **Next.js App Router PWA (PR #10; Next 16 since 2026-10-29)**. Four screens (email → SMS → ID/selfie → credential). Email step polls `/v1/sessions/{id}` until the magic link is clicked (any tab/device); SMS and ID steps are skippable so an email-only server still issues. PWA manifest + service worker + apple-touch-icon → Add-to-Home-Screen installs a real app icon on Android + iOS. IndexedDB-backed credential vault with optional WebAuthn biometric gating. "Trusted terminal" aesthetic: JetBrains Mono + Plus Jakarta Sans, electric-lime accent on near-black. 100 kB First Load JS. |
| **Deploy infrastructure** | `Dockerfile`, `fly.toml`, `.dockerignore`, `app/web/vercel.json`, `.github/workflows/build.yml` | **PR #11**. Multi-stage Dockerfile (golang:1.22 → distroless/static-debian12:nonroot, built with sendgrid+twilio tags). Fly.io app config with /healthz, force_https, auto_stop_machines. vercel.json with security headers + camera permissions policy scoped to Persona. CI runs all 4 build configurations + production binary + Next build + Docker image. |
| **RUNBOOK** | `RUNBOOK.md` | **PR #12**. Clean-machine → verified-on-phone in 45-75 minutes wall clock, ~20 minutes hands-on. Twelve sections covering prereqs, vendor signups (Persona / SendGrid / Twilio / Fly / Vercel), local dev, real-delivery local test, server deploy, web deploy, Persona webhook registration, Add-to-Home-Screen install, on-phone enrollment, troubleshooting (10-row table), cost expectations. |
| **Integrator SDK (Go)** | `sdk/go/` | Drop-in verifier for services accepting Personhood credentials. `personhood.NewVerifier(TrustedIssuers{...})` + `Verify(ctx, cred, policy)` composes issuer-signature verification, Status List 2021 revocation, and policy evaluation + nullifier derivation into one `Result{OK, Code, Human, Details, Nullifier}`. Options for HTTP client, clock, and revocation-skip. `ParsePolicyYAML/JSON` + `ParseCredential` helpers. 9 tests (OK, unknown-issuer, tampered-sig, anchor-missing, revoked via httptest, bit-clear, resolver-required, parse) green with `-race`; standalone `go.sum` for external (OpenLine) consumption. |
| **Integrator SDK (TypeScript)** | `sdk/typescript/` | `@personhood/sdk` — `new Verifier(trustedIssuers).verify(vcJson, policy)`, same surface as the Go SDK, ESM with **zero runtime deps** (WebCrypto + `DecompressionStream` + `fetch`). Hand-rolled RFC 8785 JCS canonicalizer that preserves large integers, Ed25519 verify, Status List 2021, full policy evaluator port, SHA-256 nullifier. **Cross-language interop proven**: a fixture issued by the Go reference issuer (`tools/gen-ts-fixture`) verifies and reproduces the exact nullifier. 13 vitest tests green; `tsc` typecheck + build clean. |
| Design docs | `docs/` | 5 specs covering architecture, methods, credential format, policy DSL, OpenLine refactor. ~14k words. `docs/02-methods.md` now includes a delivery env-var matrix per vendor + a build-tag matrix. |
| Methods catalog | `docs/06-methods-catalog.md` | 3-agent brainstorm of ~40 additional methods with comparison table and prioritized roadmap. |
| **Holder did:key + nullifierBinding** | `app/web/lib/holderkey.ts`, `src/server/did.go`, `src/server/base58.go` | The web app generates a real Ed25519 keypair via WebCrypto on first boot (persisted in IndexedDB) and sends the public key on `POST /enrollment/start`; the server encodes it as a real `did:key:z...` (hand-rolled base58btc, no new dep) instead of the old opaque placeholder, and populates `credentialSubject.nullifierBinding` (stub Pedersen-shaped commitment, `bn254`/`pedersen-v1`) at `/v1/credentials/issue`. Sessions without a client key still get the v0.1 placeholder DID and no `nullifierBinding`, so `nullifier_required` policies fail closed. `tools/verify-credential` and `sdk/go` needed no changes — their nullifier derivation was already generic. Unblocks OpenLine's per-action nullifiers. `docs/policies/nullifier-example.yaml` fixture. Proven with a real Chrome browser run (WebCrypto keygen → issued credential → verified by the actual `verify-credential` binary) plus `tests/e2e_nullifier_test.go` (bound session → `nullifier_required` passes with a derived nullifier; unbound session → `nullifier_missing`). |
| **Redis-backed stores** | `pkg/redisclient/`, `src/server/session_redis.go`, `src/methods/{email,sms,government-id-liveness}/store_redis.go` | Hand-rolled, dependency-free RESP2 client (`pkg/redisclient` — matches every other vendor integration in this repo being a plain net client, not an SDK). `SessionStore`, `email.TokenStore`, `sms.OTPStore`, and `government-id-liveness.ResultStore` each gained a Redis-backed implementation selected via `REDIS_URL` (`NewSessionStoreFromEnv` / `*.NewTokenStoreFromEnv` / `*.NewOTPStoreFromEnv` / `*.NewResultStoreFromEnv`); in-memory remains the default when `REDIS_URL` is unset, so round-1-scale deployments are unaffected. `SessionStore` is now an interface (`InMemorySessionStore` + `RedisSessionStore`); all `SessionStore` methods return `SessionView` (a plain value) rather than a mutable pointer, so both backends share one call-site contract. Verified against a real local Redis (not just mocked): unit + integration tests for all four stores, plus a full curl-driven enrollment→issuance run against the actual server binary with `REDIS_URL` set, confirming real `personhood:session:*` / `personhood:email-token:*` keys in Redis. |
| **Fuzzy-extractor-selfie anchor** | `src/methods/fuzzy-extractor-selfie/`, `app/web/components/steps/SelfieStep.tsx` | **Airdrop-test anchor (checklist #10a).** (2026-11-03: the client now runs a real face model + active liveness under `SELFIE_ANCHOR=1`; the aHash placeholder below is gone. See docs/selfie-anchor.md.) Strength 70, anchor, $0.00, no vendor. From-scratch pure-Go fuzzy-extractor (Juels-Wattenberg fuzzy commitment over a repetition code — see the package's extractor.go doc comment) rather than an FFI wrap of the OpenLine Rust prototype (see the decision note in that doc comment). Server-side `Accumulator` does a Sybil-dedup membership scan (fuzzy-extractor `Rep` against every stored helper-data record — no raw biometric ever stored). `src/server/did.go`'s `NullifierBindingForBiometricCommitment` binds the issued credential's `nullifierBinding` to this method's biometric commitment (not the regenerable holder device keypair) whenever it's the anchor — closing the "mint a new keypair, get a new nullifier" loophole for OpenLine's UBI-claim / vote use cases. Registers when `FUZZY_EXTRACTOR_ENABLED=1` (no vendor credential to gate on otherwise). 20 unit tests + 6 server-integration tests + a real-server e2e test, all `-race` green. **Client wiring (round-5, PR #39):** a camera-or-upload enrollment step in `app/web` derives a deterministic feature vector on-device (`lib/selfieTemplate.ts` — a documented placeholder for a real face-embedding model) and drives begin/complete against the real server; 9 vitest unit tests + a real headless-browser run incl. the duplicate-detection path. |
| **Social-vouching-graph supplementary** | `src/methods/social-vouching/` | **Airdrop-test web of trust (checklist #10b).** Strength 35, **supplementary** (docs/06-methods-catalog.md scores it 35, below the registry's hard-enforced 50-point anchor floor — see that method's README for why it ships supplementary despite the checklist item's "anchor" wording). BrightID-style: an existing member vouches for a candidate via `POST /v1/methods/social-vouching-graph/vouch` (the same "extra method-owned HTTP route" mechanism every vendor webhook already uses); a simplified SybilRank-style weighted-vouch-with-decay score gates admission, and a newly-admitted member is enrolled at a decayed trust score so they can vouch for others afterwards (a chained-vouching test proves trust actually propagates, not just a fixed-seed allowlist). Registers when `SOCIAL_VOUCHING_ENABLED=1` + `SOCIAL_VOUCHING_SECRET` + operator-configured `SOCIAL_VOUCHING_SEED_IDS`. 27 unit tests + 4 server-integration tests, all `-race` green. |
| **In-person vouching + holder revocation** | `src/methods/social-vouching/{inperson,anchor,accountability}.go`, `src/server/{inperson,holderrevoke}.go`, `src/credential/equivocation.go`, `app/web/app/vouch/`, `app/web/components/steps/VouchStep.tsx` | **Off by default** (`IN_PERSON_VOUCH_ENABLED`, `IN_PERSON_VOUCH_ANCHOR`, `HOLDER_REVOCATION_ENABLED`). Document-free path to "one human": a QR round trip between two phones, mutual holder-key signatures, short deadlines; vouchers must hold an anchored credential (or a high graph score, supplementary only), 2 vouches per 30 days. The `in-person-vouch` anchor (55) needs K anchored vouchers plus a selfie dedupe in the same session (a server method prerequisite). Accountability: a revoked holder's vouchers get a strike, a 180-day suspension and halved weight. Equivocation hook: two conflicting `personhood-slot/v1` statements by one holder key revoke its credentials and ban every nullifier seed it touched. **Stub:** the vouch store (quotas, strikes) is in-memory. See `docs/07-in-person-vouch-and-holder-revocation.md`. |
| **Airdrop-anchor example policy** | `docs/policies/airdrop-anchor-example.yaml` | `anchor_required: true` + `nullifier_required: true`, `allowed_methods: [fuzzy-extractor-selfie, social-vouching-graph]`. Proven three ways against a real running server in `tests/e2e_airdrop_anchors_test.go`: fuzzy-extractor-selfie alone passes with a real nullifier; social-vouching-graph alone correctly fails `anchor_missing`; both together on one credential compose and pass. |
| **Google Cloud deploy (Cloud Run + Firebase Hosting)** | `scripts/deploy-cloudrun.sh`, `scripts/deploy-web-firebase.sh`, `scripts/e2e-remote.sh`, `.gcloudignore` | **Round-6 (PRs #41/#42/#43), updated round-7.** The live deployment: issuer on Cloud Run (source build), web app as a static Next.js export on Firebase Hosting. Issuer key lives only in Secret Manager, never in git. `scripts/deploy-cloudrun.sh` / `scripts/deploy-web-firebase.sh` are idempotent, parameterized wrappers around the exact `gcloud`/`firebase` commands (never overwrite an existing signing-key secret); `scripts/e2e-remote.sh` re-proves enroll → issue → verify against a live remote issuer. As of round-7 `deploy-cloudrun.sh` accepts `FIRESTORE_PROJECT_ID` (enables `firestore.googleapis.com` + grants `roles/datastore.user`) and the live deployment runs with it set, so `--max-instances 1` is now a cost knob rather than a correctness requirement — see the Firestore-backed stores row above. See `RUNBOOK.md`'s "§6-alt / §7-alt" section for the full command reference, the `/healthz`-vs-`/health` Cloud Run gotcha, and how to turn test mode off. |
| **Firestore-backed stores** | `pkg/firestoreclient/`, `src/server/session_firestore.go`, `src/methods/{email,sms,government-id-liveness}/store_firestore.go` | **Round-7.** Hand-rolled, dependency-free Firestore REST client (`pkg/firestoreclient` — same philosophy as `pkg/redisclient`: no `cloud.google.com/go/firestore` grpc/protobuf tree; OAuth2 access token from the Cloud Run/GCE metadata server, or unauthenticated against `FIRESTORE_EMULATOR_HOST`). `SessionStore`, `email.TokenStore`, `sms.OTPStore`, and `government-id-liveness.ResultStore` each gained a Firestore-backed implementation selected via `FIRESTORE_PROJECT_ID` (`NewSessionStoreFromEnv` / `*.NewTokenStoreFromEnv` / `*.NewOTPStoreFromEnv` / `*.NewResultStoreFromEnv`), which takes priority over `REDIS_URL` when both are set; in-memory remains the default when neither is set. Verified against a real Firestore emulator (`firebase emulators:exec --only firestore`, needs Java 21+) — unit + integration tests for all four stores, `-race` green — and against production: a session created and email-verified against one Cloud Run revision was resumed and issued a credential from a freshly deployed revision (a real container restart), proving the round-6 in-memory-loses-state-on-restart limitation is fixed for deployments that set `FIRESTORE_PROJECT_ID`. |
| **`/v1/config` + invite gate** | `src/server/handlers.go`, `src/server/config.go` | New public `GET /v1/config` endpoint reports `{invite_code_required, challenge_secrets_exposed, email_delivery}` so a client can decide whether to prompt for an invite code and whether to warn that magic links are shown on screen rather than emailed — never leaks the code itself. `ENROLLMENT_INVITE_CODE` (env), when set, requires a matching `invite_code` field on `POST /enrollment/start` (constant-time compare; `403 invite_code_required` / `403 invite_code_invalid` otherwise). This is what makes `DEV_EXPOSE_CHALLENGE_SECRETS=1` safe enough for a small trusted cohort in production — see `config_endpoint_test.go`. |

### What's stub

| Module | Path | What's needed | Effort |
|---|---|---|---|
| **Anchor method (App Attest)** | `src/methods/phone-liveness/` | Apple App Attest + Google Play Integrity server-side validators; client-side ceremony driver. Was the original v0.1 anchor; superseded for the demo by `government-id-liveness`. Useful for a future native shell that can attest in-app. | ~3–5 days |
| **Mobile app (Capacitor wrap)** | `app/mobile/` | Sprint 3 — see below. Wrap `app/web` in Capacitor; ship to Play Store internal track. | ~3–5 days incl. store paperwork |
| **Signed status list** | `src/credential/` + `src/server/` | The `/v1/status-list/{id}` endpoint currently returns an unsigned placeholder. v0.2 will sign it like a normal credential. | ~½ day |

---

## Dev checklist — what to work on next (ordered)

Tackle in order. Each item is sized to be one PR. Copy any of the **bold prompts** into a fresh CC session in this repo.

### Sprint 1 — get to "open URL on phone and complete a ceremony"

- [x] **1. Build the REST issuer (`src/server/`).** ✅ PR #7 (`feat/server`)
  > Chi router, 8 endpoints, 8 httptest integration tests covering full enrollment → issuance with signature verification through `credential.MapResolver`. `cmd/gen-key` utility. CORS + recover + request-log middleware.

- [x] **2. Build the end-user web app (`app/web/`).** ✅ PR #10 (`feat/web-pwa`)
  > Next.js 14 App Router PWA, 4 screens (email → SMS → ID/selfie → credential), PWA manifest + SW + apple-touch-icon, IndexedDB-backed credential vault with optional WebAuthn biometric gate. "Trusted terminal" aesthetic. 100 kB First Load JS.

- [x] **3. Wire real email + SMS delivery.** ✅ PR #9 (`feat/real-delivery`)
  > `SendGridSender` (`-tags sendgrid`) + `TwilioSender` (`-tags twilio`) with disabled twins so the default build still uses `LogSender`. `email.NewSenderFromEnv()` + `sms.NewSenderFromEnv()` dispatch on build tag AND env vars. Build-matrix tests across 4 configurations.

- [x] **4. Deploy server + web for phone testing.** ✅ PR #11 (`feat/deploy-config`) + PR #12 (`feat/runbook`)
  > `Dockerfile` (multi-stage, distroless/nonroot), `fly.toml`, `app/web/vercel.json`, CI workflow. `RUNBOOK.md` walks clean-machine → verified-on-phone in ~20 minutes hands-on.

- [ ] **4b. Turn test mode off: SMTP creds, remove DEV_EXPOSE_CHALLENGE_SECRETS.**
  > *The live round-6 deployment runs with `DEV_EXPOSE_CHALLENGE_SECRETS=1` (magic link shown on screen, no real mail credential configured). Set `SMTP_HOST`/`SMTP_PORT`/`SMTP_USER`/`SMTP_PASS`/`SMTP_FROM` (a Gmail app password works — RUNBOOK.md §3b-alt) on the Cloud Run service and remove `DEV_EXPOSE_CHALLENGE_SECRETS`; see RUNBOOK.md's "§6-alt / §7-alt" section for the exact `gcloud run services update` command. Confirm via `GET /v1/config` that `challenge_secrets_exposed` flips to `false`.*

**Sprint 1 outcome:** you can open `https://<your-app>.vercel.app` on your Android phone, Add to Home Screen, complete email + SMS + government-ID-selfie, and see your signed W3C credential. The credential satisfies `anchor_required: true` policies because the gov-id anchor is fully wired.

### Sprint 2 — add real anchors (per `docs/06-methods-catalog.md` v0.2 plan)

- [x] **5. Add `government-id-liveness` anchor.** ✅ PR #8 (`feat/government-id-liveness`)
  > `src/methods/government-id-liveness/` wraps Persona's hosted Inquiries API. Strength 90, anchor. HMAC-validated webhook, in-memory result store, status mapping (approved/declined/needs_review/expired), 11 tests covering signature verification + status mapping + full flow.

- [x] **6. Add `plaid-bank-link` anchor.** ✅ (`feat/plaid-bank-link`)
  > `src/methods/plaid-bank-link/` wraps Plaid Hosted Link (bank-account OAuth + identity). Strength 88, anchor, ~$1.50, med friction, 180-day freshness. Same shape as PR #5: client + in-memory store + HMAC-validated webhook + status mapping (SUCCESS→approved / EXITED→declined / REQUIRES_REVIEW→needs_review / expired). Auto-registers in the server when `PLAID_CLIENT_ID`+`PLAID_SECRET`+`PLAID_WEBHOOK_SECRET` are set. 14 tests green with `-race`. Note: not airdrop-test compatible (requires a bank).

- [x] **7. Add `app-attest-device` + `ip-asn-reputation` + `captcha-turnstile` as a mandatory floor.** ✅ (`feat/floor-methods`)
  > Built all three supplementary methods (`app-attest-device` 18, `ip-asn-reputation` 10, `captcha-turnstile` 4 = 32 floor points, ~$0.001 total). All auto-register in the server: ip-asn always-on (default clean provider), captcha when `TURNSTILE_*` set, app-attest when `APP_ATTEST_SECRET` set. Shipped `docs/policies/default-floor.yaml` (anchor_required + min_supplementary_points: 32) as the recommended default integrators apply via the SDK. NOTE: enforcement is integrator-side (policy DSL), consistent with the architecture — the server registers/runs the floor methods rather than hard-gating issuance (which has no policy layer today).

- [x] **8. Upgrade existing `email` → `email-tier` and `sms` → `phone-carrier-tier`.** ✅ PR #23 + PR #24
  > Both built additively (plain `email`/`sms` stay registered; the tiered variants register when their vendor env is present). **email-tier** (strength 22): domain reputation + HaveIBeenPwned breach-presence, `HIBPProvider` behind `HIBP_API_KEY`. **phone-carrier-tier** (strength 28): Twilio Lookup v2 line-type + optional SIM-swap, behind Twilio creds. `app/web` now picks the tiered variant whenever the server advertises it and falls back to plain `email`/`sms` otherwise (`app/web/lib/tiering.ts`; `EmailStep`/`SmsStep` no longer hardcode a method id) — this is the "retire plain email/sms" swap, done. Fixed alongside it: `GET /v1/methods/email/verify` used to hardcode the plain `email` method, so an email-tier magic link (token stored in email-tier's own store) would always fail with `invalid_or_expired_token`; the handler now reads an optional `method=` query param (defaulted to `email` for old links) and `BuildDependencies` sets it on email-tier's base URL. Regression test: `src/server/emailtier_routing_test.go`.

- [x] **9. Add `paid-billing-card` supplementary (strongest single supplementary).** ✅ PR #25
  > *`src/methods/paid-billing-card/` wraps Stripe SetupIntent ($0 pre-auth + forced 3DS/SCA). Strength 35, supplementary, ~$0.30. Same shape as plaid-bank-link: Stripe client + in-memory store + genuine Stripe-Signature HMAC webhook (setup_intent.succeeded/setup_failed/canceled) + card-fingerprint dedup folded into the attestation digest. Auto-registers with its webhook route when STRIPE_SECRET_KEY + STRIPE_WEBHOOK_SECRET set. 14 tests with `-race`.*

### Sprint 3 — mobile: Capacitor wrap → Play Store internal test

Once the PWA is live on a real domain (Sprint 1 outcome above), Sprint 3 ships it through the Play Store. The web app does the heavy lifting; Capacitor is just a native shell that loads it and adds the device APIs PWAs can't reach (FCM push, App Attest / Play Integrity).

- [ ] **3a. Scaffold Capacitor under `app/mobile/`.** (PR #26 closed 2026-09-08: unverifiable until the PWA has a live URL; branch `feat/mobile-capacitor-scaffold` kept — reopen after Sprint 1 deploy.)
  > *Initialise a Capacitor 6 project that loads `https://<your-web>.vercel.app` (the live PWA). Configure for both Android and iOS. Wire `capacitor.config.ts` with `server.url` so OTA updates of the web app reach the wrapped app without a store roll. Open a PR.*

- [ ] **3b. Wire Google Play Integrity + Apple App Attest as a second anchor.**
  > *Inside the Capacitor wrapper, call Play Integrity on launch and post the attestation token to `src/methods/phone-liveness/` (the existing stub). On iOS, do the same with App Attest. This re-enables the original v0.1 anchor — useful for issuers that want one-Sybil-defeating signal without ID upload. Open a PR.*

- [ ] **3c. Build Android release + upload to Play Console internal track.**
  > *Generate a signed AAB with `npx cap build android --release`. Create the Play Console app, fill in the privacy questionnaire (we collect: email, phone, ID document via Persona; we do NOT collect: location, contacts, biometrics on-device, persistent identifier). Submit to internal track for invite-only testing. Document the keystore password storage convention in `app/mobile/RELEASE.md`. Open a PR.*

- [ ] **3d. (optional) iOS TestFlight build.**
  > *Same as 3c but iOS. Requires a paid Apple Developer account ($99/year). Lower priority for the initial demo; the Android Play Console internal track is invite-only and free.*

**Sprint 3 outcome:** the Personhood app installs from the Play Store onto your phone via the Internal Test program. You can hand a friend an invite link and they get a real app, not a PWA shortcut. Same backend, same UX, same credential format — but the wrapped shell gives you per-device App Attest / Play Integrity attestation as a strong-anchor signal that does not require uploading a government ID.

### Sprint 4 — airdrop-test compatibility (OpenLine UBI integration)

For OpenLine's one-person-one-vote and UBI claim use cases, anchors must work for users with no docs, no bank, no fixed address. Pick at least one (numbering preserved from the original Sprint 3 below; these are independent of the new mobile sprint above):

- [x] **10a. Promote OpenLine's `fuzzy-extractor` prototype to a Personhood anchor.** ✅ (`feat/airdrop-test-anchors`)
  > *`src/methods/fuzzy-extractor-selfie/` — strength 70 anchor, $0.00, no vendor. Implements the fuzzy-extractor concept from scratch in pure Go (a Juels-Wattenberg fuzzy commitment over a repetition code — see the package doc comment) rather than FFI-binding the OpenLine Rust prototype: cgo-bridging a separate repo's crate into this repo's dependency-free-Go-client convention was judged disproportionate to one method, and this session's working rules scoped work to the personhood repo only (see the wrapup's decision record). Server-side `Accumulator` does the Sybil-dedup membership check STATUS.md asked for (scans stored helper data via the fuzzy-extractor `Rep` operation — no raw biometric ever stored). `src/server/did.go`'s new `NullifierBindingForBiometricCommitment` binds the credential's `nullifierBinding` to the biometric commitment (not the holder's regenerable device keypair) whenever this anchor is present — closing the "just make a new keypair" loophole for OpenLine's UBI-claim / vote use cases. Gated behind opt-in `FUZZY_EXTRACTOR_ENABLED=1` (no vendor credential to gate on otherwise). 20 unit tests + 6 server-integration tests + a 3-subtest real-server e2e test, all green with `-race`.*
  > *Round-5 follow-up ✅ (PR #39): client-side wiring in `app/web` — see the round-5 "Current state" summary above for detail.*

- [x] **10b. Add `social-vouching-graph` supplementary (BrightID model).** ✅ (`feat/airdrop-test-anchors`)
  > *`src/methods/social-vouching/` — members vouch for new members via an out-of-band `POST /v1/methods/social-vouching-graph/vouch` route (the same "extra HTTP route via MethodRoutes" mechanism every vendor webhook already uses); a simplified SybilRank-style weighted-vouch-with-decay score (distinct-voucher count + cumulative trust-weighted score, both configurable) decides whether a candidate passes, and passing enrolls them into the graph at a decayed trust score so they can vouch for others afterwards (proven with a chained-vouching test, not just fixed-seed admission). **Shipped as SUPPLEMENTARY (strength 35), not an anchor**, despite this checklist item's wording: `docs/06-methods-catalog.md` Table 2 scores `social-vouching-graph` at 35, below the registry's hard-enforced 50-point anchor floor (`pkg/types/validation.go`) — registering it as an anchor would fail at server startup, not just be a documentation mismatch. See the method's README for the full reasoning. Gated behind opt-in `SOCIAL_VOUCHING_ENABLED=1` + a required `SOCIAL_VOUCHING_SECRET` + operator-configured `SOCIAL_VOUCHING_SEED_IDS`. 27 unit tests + 4 server-integration tests, all green with `-race`.*
  > *Round-5 follow-up ✅ (PR #38): candidate identity keyed by holder `did:key` instead of `SessionID` — see the round-5 "Current state" summary above for detail.*

- [ ] **10c. Add `proof-of-address-document-ocr` supplementary (the Android dev console pattern).**
  > *Build `src/methods/document-address-match/`. User uploads utility bill / bank statement / lease showing claimed address. OCR + template tampering detection. Optional human-review queue. Open a PR.*

### Backlog — v0.4+ specialty methods

See `docs/06-methods-catalog.md` for the full ~40-method catalog with recommendations:
- `background-check` for gig-economy
- `live-video-review` for highest-trust regulated finance
- `eidas-national-eid` for EU/Nordic deployments
- `sim-possession-carrier-attestation` where carrier APIs exist
- `stamp-stacking-aggregator` for Gitcoin Passport interop
- `encointer-pseudonym-ceremony` for community-driven rollout

---

## OpenLine integration — when Personhood is ready to be consumed

Once Sprint 1 ships, OpenLine (sibling repo at `/Users/sophie.arborbot/PROJECTS/github_repos/openline/`) can start refactoring `src/suffrage/` and `src/commons/` to verify Personhood credentials. The detailed plan is at `docs/05-openline-refactor.md` — broadly:

1. OpenLine adds Go dependency on `github.com/sagearbor/personhood/sdk/go` (✅ Go SDK now shipped — see "What's implemented").
2. Suffrage vote-eligibility check refactors to: `personhood.Verify(vc, vote_policy)`.
3. Commons UBI claim refactors to: `personhood.Verify(vc, ubi_policy)` + nullifier check.
4. Move `openline/src/suffrage/accumulator/` → `personhood/` (identity-set-membership infra).
5. Voting-specific Circom circuits stay in OpenLine.

---

## When this file goes stale

If you finish a checklist item, **check the box and update the "What's implemented" / "What's stub" tables.** If you start a new sprint, add the new items below. If the recommendations in `docs/06-methods-catalog.md` change, update the dev-checklist roadmap to match. The wrapup HTML in `tmp/wrapups/` is a session snapshot — useful history but not the canonical state. STATUS.md is the canonical state.
