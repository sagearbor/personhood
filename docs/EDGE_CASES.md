# Edge cases: where each one is tested

The owner's edge-case list (2026-11-03), row by row. **Test** names a subtest
of `TestEdgeCases` in `src/server/edge_cases_test.go`
(`go test -run 'TestEdgeCases/<id>' -v ./src/server`), or another test.
**manual** means it needs a person or a real phone (steps in
[08-no-false-lockout.md](08-no-false-lockout.md) and the PR). **not yet**
means no code handles it. **OpenLine** means it lives in the chain or the
wallet, not in this repo.

All `TestEdgeCases` rows run with `NO_FALSE_LOCKOUT` on; `flag_off_unchanged`
checks that nothing changes with it off.

## Who you are

| Row | Expected outcome | Test |
|---|---|---|
| Identical twins | Second twin is routed, declines the match, gets their own credential with K+2 in-person vouchers or a manual review (a document alone does not settle it); the first twin is untouched; the second cannot recover the first's identity, from the declined session, from her enrolled key, or from a fresh key on a face alone | `identical_twin`, `twin_independent` |
| Identical twins: each one's life | One twin enrolling, recovering onto a new phone, or being revoked leaves the other's credential valid and re-issuable with the same nullifier | `twin_independent` |
| Identical twins sharing a family inbox | Each sibling gets their own nullifier: after a declined match the nullifier is the person's document or holder key, never the inbox's seed; a voucher shared with the first twin counts | `twin_shared_inbox` |
| Two siblings, each with a passport, sharing an inbox | Two identities: a new document never adopts an email's or phone's seed; the same passport again is the same identity | `twin_own_documents_shared_inbox`, `TestResolveIdentifierSeed_DocumentDecidesAlone` |
| Two people sharing an inbox, one revoked | The other renews with the same nullifier, also after a recovery; the revoked one cannot return on the inbox | `shared_inbox_revoked` |
| Lost phone, passport added after an email enrollment | Face + the original email still starts a recovery | `passport_added_keeps_email_recovery` |
| One person posing as their own twin | "Not me" plus the document that was issued with the matched face: `409 face_match_same_evidence`, with recover and manual review as next steps; nothing is bound by the refused attempt | `twin_same_document`, `twin_same_recovery_document` |
| One person posing as their own twin, first identity has no document | Their own passport alone is paused (`409 distinct_person_unproven`); K+2 vouchers still get through, bounded by the per-face cap | `TestOneIdentity`, `twin_cap`; vouchers: **not yet** (doc 09) |
| One person, several anchors (selfie then passport, two passports, passport then selfie) | Same wallet: one identity. New wallet: paused until settled as "it's me" or "not me" | `TestOneIdentity` (doc 09) |
| Email enrollment upgraded with a passport or selfie | The wallet's email credential is revoked and the anchored one replaces it | `TestOneIdentity` |
| Per-face cap on declined matches | At most `FACE_MATCH_MAX_OTHERS` holders, also under concurrent requests and after a restart on the same Firestore / Redis | `twin_cap`, `twin_cap_restart`, `TestIntegration_RedisTwinCapAcrossRestart` (real Redis) |
| Strangers who look alike | Routed, never refused on a face alone; a face match cannot move the enrolled person's identity; manual review gives the look-alike their own credential | `lookalike_cannot_take_over`, `lookalike_manual_review` |
| Same person, changed look | Same wallet or same document: same identity (`TestOneIdentity`). Otherwise a second identity at the selfie's false-non-match rate | **manual** (Pixel 10 re-enroll test in docs/selfie-anchor.md); other anchors bound it |
| Lost, stolen or broken phone | Face + one more factor starts a recovery; 72 h cancel window; same nullifier on the new key; old credential revoked, old key barred | `lost_phone_recovery`, `stolen_phone_old_key_cancels`, `recovery_by_vouchers`, `recovery_rate_limits`, `TestNoFalseLockout_DocumentFactor`, `TestNoFalseLockout_RecoveryReview` |
| (Lost credential, kept key) | Same key + same face is re-issued at once | `reenroll_same_key` |
| No ID documents | In-person vouch path | `TestIntegration_InPersonVouchAnchorAndEquivocation` (inperson_test.go). Bootstrapping a new village with no vouchers: **not yet** (manual review is the stopgap) |
| Shared family phone | 5 people, 1 phone, 1 inbox: 5 credentials, 5 nullifiers; the per-IP limiter only delays | `shared_family_phone`. `ANDROID_KEY_ATTESTATION_MAX_PER_DEVICE` must not be set below a household (doc 08, section 3) |
| Blind or low vision | Manual review leads to an `operator-review` anchor; siblings who share an inbox still get one identity each | `no_selfie_possible`, `no_selfie_shared_inbox`. Spoken prompts: **not yet** |
| Can't blink or turn head | Same | `no_selfie_possible` |
| Religious face covering | Same; an in-person vouch still needs a selfie today | `no_selfie_possible` |
| No camera / feature phone | Same (needs someone else's phone for the web app) | `no_selfie_possible`; feature phones: **not yet** |
| Very old phone (Android 6) | No attestation is "absent, not failed" | `old_phone_no_attestation`; the 12 MB face model on that phone: **manual** |
| Dual citizen with two passports | Same wallet: one identity. New wallet: paused on the face match | `TestOneIdentity`. On an OpenLine chain a second passport tied to the same identity by the face index is held for review there, not refused (**OpenLine** app version 15) |
| Passport used here and registered on an OpenLine chain | Counts once on the chain: the enrollment carries the passport's chain nullifier (`DOCUMENT_CHIP_ZK_LINK_CHAIN_ID`) | `TestZKLinkChain`, `zkproof.TestVerifyLink`; chain side **OpenLine** (`passport_dualbind_test.go`) |
| Renewed passport on an OpenLine chain | "I renewed my passport" from the old phone moves the registration; a renewal registered plainly is held for review when the issuer or reviewers tie it to the old one | **OpenLine** (app version 15); this side: the face index review queue (`TestZKRenewedPassportRoutesToReview`) |
| Refugee or stateless person | Vouching, NGO vouchers, manual review | `no_selfie_possible` covers the review path; NGO vouchers: **not yet** |
| Death | Proof of life for UBI | **not yet** (UBI is off at launch) |

## Cheaters

| Row | Expected outcome | Test |
|---|---|---|
| Same email many times | One inbox, one nullifier | `same_email_twice` |
| Many throwaway emails | Email-only gets through; official votes need an anchor | **OpenLine** (policy); `TestResolveIdentifierSeed` covers the seed |
| Emulator or VM farm | Blocked by device attestation | `src/methods/app-attest-device` tests; real device: **manual** |
| Farm of real phones | Each fake still needs a face or vouches | `twin_cap`, `twin_cap_restart` bound declined matches per face; otherwise **manual** |
| Deepfake or virtual camera | Not stopped in a browser | **not yet** (docs/selfie-anchor.md threat table) |
| Rented or sold identity | Mostly undetectable | **not yet** |
| Vouch ring of colluding friends | Strikes and suspension when caught | `TestInPerson_PenalizeCascade`; undoing a wrong strike: `wallet_double_sign_bug`, `TestInPerson_ReinstateUndoesPenalize` |
| Vouch over a video call | Accepted, recorded as `same_network: false` | `vouch_over_video` |
| Coercion | Cannot be stopped remotely | **not yet** (private ballots, 2027) |

## Money

| Row | Expected outcome | Test |
|---|---|---|
| Spend the same coins twice | Chain orders payments | **OpenLine** |
| Look-alike tries to spend your money | Payments need the key, not the face | **OpenLine**; on this side a look-alike cannot move the key's identity: `lookalike_cannot_take_over` |
| Thief with your unlocked phone | Fingerprint before sending, daily limit | **OpenLine**. Here: the thief can cancel the owner's recovery; the owner's way out is manual review (doc 08). On chain (app version 15) a repeated cancel no longer stops a passport rebind: the passport proof (with Active Authentication) wins after 7 days, or a reviewer group decides |
| Instant pay: same deposit at 10 shops | Bond covers it, identity frozen | **OpenLine**; the freeze is `/v1/revocations/equivocation` (`TestIntegration_InPersonVouchAnchorAndEquivocation`) |
| Wallet bug signs one payment twice | Banned, then appeal, review, reinstatement; the same proof cannot ban again; vouchers' strikes lifted | `wallet_double_sign_bug`. "The wallet never re-signs a slot": **OpenLine** |
| Offline payments that conflict | Instant tier only, capped by the bond | **OpenLine** |

## Voting

| Row | Expected outcome | Test |
|---|---|---|
| Vote twice with credentials from two issuers | One issuer per poll | **OpenLine** (#179) |
| Someone learns how you voted | Private ballots | **not yet** (2027) |

## Compatibility

| Row | Expected outcome | Test |
|---|---|---|
| `NO_FALSE_LOCKOUT` off | Duplicate face refused as before, no `face_match`, new routes absent | `flag_off_unchanged` |
