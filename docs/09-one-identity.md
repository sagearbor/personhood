# One person, one identity

Status: **implemented**, part of `NO_FALSE_LOCKOUT=1` (off by default).
Code: `src/server/oneidentity.go`. Tests: `TestOneIdentity`.

## The holes this closes

Each anchor had its own idea of who a person is, and the ideas were never
compared:

| One person... | Before | Now |
|---|---|---|
| takes a selfie, then adds a passport in the **same wallet** | 2 identities, both valid | The passport joins the wallet's identity |
| takes a selfie, then uses a passport in a **new wallet** | 2 identities | Paused until settled |
| enrolls by passport, then by selfie in a new wallet | 2 identities if the passport session had no selfie | Paused until settled |
| enrolls two passports | 2 identities and a review case | Same wallet: joins. New wallet: paused |
| shows the same passport, and the selfie check misses the face | 2 identities | The passport's identity |
| changes their look and renews in the same wallet | 2 identities | The wallet's identity |
| enrolls by email, then adds a passport in the same wallet | 2 identities, both valid | The anchored one; the email credential is revoked |

## Rules

1. **The shared face check.** An anchor that says nothing about faces across
   the issuer (documents, and any other anchor except selfie, in-person vouch
   and operator review) gives a new identity only after the selfie check ran
   in the same session. The face template that a document ceremony may send is
   not enough: it is optional and nothing about its capture is checked.
2. **A match pauses, never refuses.** `POST /v1/credentials/issue` answers
   `409` with `next_steps`:

   | Code | Meaning | Ways on |
   |---|---|---|
   | `face_check_required` | No selfie in this session yet | selfie, manual review |
   | `face_match_unresolved` | The face matched and the person has not answered | recover, not me, manual review |
   | `distinct_person_unproven` | "Not me", with only a document to show for it | in-person vouchers (K + `FACE_MATCH_EXTRA_VOUCHES`), manual review |

   Nothing is bound by a paused session, and an older credential stays valid.
3. **One wallet, one identity.** A holder key that has an anchored identity
   keeps it. New evidence is added to it and the response carries
   `identity_note`. Attaching evidence needs `holder_proof_b64`. A second
   person sharing a phone needs a wallet (key) of their own.
4. **Evidence points at one identity.** Faces and documents map to a canonical
   nullifier commitment, written create-only, so enrollments racing on one
   document end in one identity (`409 identity_race`: ask again).

**Why an email identity is replaced, not kept.** A family shares an inbox. If
the first member to add a passport took the inbox's nullifier with them, a
second member would share it, and revoking one would revoke both. So the
anchored credential has its own nullifier and the wallet's email credential is
revoked. A poll that is open to email credentials could still count both, once
each. Asking for an anchor in every vote is the fix, on the OpenLine side.

## What is still open

- **"Not me" plus K + 2 vouchers** still passes for one person with willing
  accomplices. Showing two live people together is the planned fix.
- **A missed face match** (about 4% in our small studio test, more in the
  field) in a new wallet, with no document seen before, is a second identity.
- **A selfie from a scripted client** (docs/selfie-anchor.md).
- **Email-only identities** are one per inbox, not one per person.
- **Existing duplicates** are not merged. A wallet that holds two is brought
  down to one at its next anchored issuance.
- The locks assume one issuer instance, like the rest of the server.

## Before turning this on for passports

The OpenLine wallet asks for the credential right after the passport scan. It
must first offer the selfie step, or act on `face_check_required`.
