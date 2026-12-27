package server

// Identical twins, audited (docs/EDGE_CASES.md "Who you are"): the rows of
// TestEdgeCases whose ids start with twin_. Each asks one question about
// the "not me" route: can it be used by ONE person to get a second
// identity, do TWO people always end up with two identities, and does the
// per-face cap survive a restart.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagearbor/personhood/pkg/types"
	documentchip "github.com/sagearbor/personhood/src/methods/document-chip"
	fuzzyextractorselfie "github.com/sagearbor/personhood/src/methods/fuzzy-extractor-selfie"
	socialvouching "github.com/sagearbor/personhood/src/methods/social-vouching"
)

// twinDocMethod stands in for a document anchor (it takes the signed-QR
// method's id, so the issuer keys its identifier as a document): the
// payload's "doc" names the document, and one name is always one
// identifier, as one passport is.
type twinDocMethod struct{}

func (twinDocMethod) Metadata() types.MethodMetadata {
	return types.MethodMetadata{ID: documentchip.QRMethodID, Type: types.MethodTypeAnchor, Strength: 60, UXFriction: types.FrictionMed, FreshnessLifetime: 24 * time.Hour, Version: "0"}
}
func (twinDocMethod) IsAvailableForUser(types.UserContext) (bool, string) { return true, "" }
func (twinDocMethod) HealthCheck(context.Context) error                   { return nil }
func (twinDocMethod) BeginCeremony(context.Context, types.CeremonyContext) (types.ChallengeData, error) {
	return types.ChallengeData{}, nil
}
func (twinDocMethod) CompleteCeremony(_ context.Context, cc types.CeremonyContext, r types.ResponseData) (types.MethodResult, error) {
	name, _ := r.Payload["doc"].(string)
	id := sha256.Sum256([]byte(name))
	// Like the real chip and QR methods, the digest differs per session.
	dg := sha256.Sum256([]byte(cc.SessionID + name))
	return types.MethodResult{Success: true, MethodID: documentchip.QRMethodID, VerifiedAt: time.Now(),
		AttestationDigest: hex.EncodeToString(dg[:]), VerifiedIdentifier: "qr:XX-test:" + hex.EncodeToString(id[:])}, nil
}

func (env *lockoutEnv) withDocuments(t *testing.T) {
	t.Helper()
	if err := env.srv.Registry().Register(twinDocMethod{}); err != nil {
		t.Fatal(err)
	}
}

func (env *lockoutEnv) document(t *testing.T, e enrollee, name string) {
	t.Helper()
	if r := e.complete(t, env.base, documentchip.QRMethodID, map[string]any{"doc": name}); !r.Result.Success {
		t.Fatalf("document %q: %+v", name, r.Result)
	}
}

// declined: a new key whose selfie matches face and who says "not me".
func (env *lockoutEnv) declined(t *testing.T, face []byte) enrollee {
	t.Helper()
	e := env.person(t)
	env.declineIn(t, e, face)
	return e
}

func (env *lockoutEnv) declineIn(t *testing.T, e enrollee, face []byte) {
	t.Helper()
	if ok, reason := resultOf(env.selfie(t, e, fuzzyextractorselfie.NoisyTemplateForTesting(face, 15))); ok || reason != fuzzyextractorselfie.ReasonDuplicate {
		t.Fatalf("selfie on an enrolled face: %v %s", ok, reason)
	}
	if st, o := do(t, http.MethodPost, env.base+"/v1/face-match/decline", map[string]any{"session_id": e.session.SessionID}, nil); st != 200 {
		t.Fatalf("decline: %d %v", st, o)
	}
}

func (env *lockoutEnv) vouchAnchor(t *testing.T, e enrollee, vs ...member) {
	t.Helper()
	for _, v := range vs {
		env.vouch(t, v, e)
	}
	if r := e.complete(t, env.base, socialvouching.InPersonMethodID, nil); !r.Result.Success {
		t.Fatalf("vouch anchor: %+v", r.Result)
	}
}

func (env *lockoutEnv) issueRaw(t *testing.T, e enrollee) (int, map[string]any) {
	t.Helper()
	return do(t, http.MethodPost, env.base+"/v1/credentials/issue", map[string]any{
		"session_id": e.session.SessionID, "holder_proof_b64": base64.StdEncoding.EncodeToString(ed25519.Sign(e.priv, []byte(e.session.HolderProofMessage))),
	}, nil)
}

// One person, the first identity's own document: refused, with a way on.
// A real twin holds a different document and is issued.
func edgeTwinSameDocument(t *testing.T) {
	env := newLockoutEnv(t, nil)
	env.withDocuments(t)
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	ann := env.person(t)
	env.document(t, ann, "passport-ann")
	if ok, reason := resultOf(env.selfie(t, ann, face)); !ok {
		t.Fatalf("selfie: %s", reason)
	}
	aCred := env.mustIssue(t, ann)

	// Ann again on a second key: "not me", then the same passport.
	again := env.declined(t, face)
	env.document(t, again, "passport-ann")
	st, out := env.issueRaw(t, again)
	if st != 409 || apiErrCode(out) != "face_match_same_evidence" || !hasNextAction(out, "recover") || !hasNextAction(out, "manual_review") {
		t.Fatalf("declined match + the matched identity's document: %d %v", st, out)
	}
	// Nor in the other order, nor with her own email added.
	again2 := env.person(t)
	env.document(t, again2, "passport-ann")
	env.verifyEmail(t, again2, "ann-second@example.com")
	env.declineIn(t, again2, face)
	if st, out := env.issueRaw(t, again2); st != 409 || apiErrCode(out) != "face_match_same_evidence" {
		t.Fatalf("document first, then declined: %d %v", st, out)
	}
	// The refusal bound nothing: that email, on its own, is still a fresh inbox.
	solo := env.person(t)
	env.verifyEmail(t, solo, "ann-second@example.com")
	if c := env.mustIssue(t, solo); nullifierOf(c) == nullifierOf(aCred) {
		t.Fatal("a refused declined session tied its email to the matched identity")
	}

	// Her twin, with her own passport.
	bea := env.declined(t, face)
	env.document(t, bea, "passport-bea")
	if st, out := env.issueRaw(t, bea); st != 409 || apiErrCode(out) != "distinct_person_unproven" || !hasNextAction(out, "vouchers") || !hasNextAction(out, "manual_review") {
		t.Fatalf("a second passport alone: %d %v", st, out)
	}
	env.vouchAnchor(t, bea, env.voucher(t), env.voucher(t), env.voucher(t))
	bCred := env.mustIssue(t, bea)
	if nullifierOf(bCred) == "" || nullifierOf(bCred) == nullifierOf(aCred) {
		t.Fatalf("twin nullifier %q must exist and differ from %q", nullifierOf(bCred), nullifierOf(aCred))
	}
	if a := bCred.CredentialSubject.AnchorMethodID; a == nil || (*a != documentchip.QRMethodID && *a != socialvouching.InPersonMethodID) {
		t.Fatalf("twin anchor = %v", a)
	}
	// Bea's passport on a new phone of hers is still Bea.
	bea2 := env.declined(t, face)
	env.document(t, bea2, "passport-bea")
	if c := env.mustIssue(t, bea2); nullifierOf(c) != nullifierOf(bCred) {
		t.Fatal("the twin's own document gave a different identity on her second key")
	}
	if !env.credentialStillGood(t, aCred) {
		t.Fatal("first twin's credential was affected")
	}
}

// A document that proves the matched identity (RECOVERY_DOCUMENT_METHODS)
// is refused on the "not me" route the same way.
func edgeTwinSameRecoveryDocument(t *testing.T) {
	env := newLockoutEnv(t, func(c *Config) { c.Lockout.RecoveryDocumentMethods = []string{"doc-test"} })
	if err := env.srv.Registry().Register(docTestMethod{digest: "passport-123"}); err != nil {
		t.Fatal(err)
	}
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	ann := env.person(t)
	ann.complete(t, env.base, "doc-test", nil)
	env.selfie(t, ann, face)
	env.mustIssue(t, ann)

	again := env.declined(t, face)
	again.complete(t, env.base, "doc-test", nil)
	if st, out := env.issueRaw(t, again); st != 409 || apiErrCode(out) != "face_match_same_evidence" {
		t.Fatalf("declined match + the matched identity's document: %d %v", st, out)
	}
}

// Three siblings with one face and one family inbox: three identities.
// The inbox is not a person, so after a declined match it never names one.
func edgeTwinSharedInbox(t *testing.T) {
	env := newLockoutEnv(t, nil)
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	// A voucher who vouched for Ann also knows her sisters.
	shared := env.voucher(t)
	ann := env.person(t)
	env.verifyEmail(t, ann, "family@example.com")
	env.vouch(t, shared, ann)
	if ok, reason := resultOf(env.selfie(t, ann, face)); !ok {
		t.Fatalf("selfie: %s", reason)
	}
	aCred := env.mustIssue(t, ann)

	vs := []member{env.voucher(t), env.voucher(t), env.voucher(t), env.voucher(t)}
	seen := map[string]string{nullifierOf(aCred): "ann"}
	var creds []types.PersonhoodCredential
	for i, name := range []string{"bea", "cat"} {
		e := env.person(t)
		env.verifyEmail(t, e, "family@example.com")
		env.declineIn(t, e, face)
		if i == 0 {
			env.vouchAnchor(t, e, shared, vs[0], vs[1])
		} else {
			env.vouchAnchor(t, e, vs[1], vs[2], vs[3])
		}
		c := env.mustIssue(t, e)
		n := nullifierOf(c)
		if n == "" || seen[n] != "" {
			t.Fatalf("%s: nullifier %q is empty or is %s's", name, n, seen[n])
		}
		seen[n] = name
		creds = append(creds, c)
	}
	for _, c := range append(creds, aCred) {
		if !env.credentialStillGood(t, c) {
			t.Fatal("a sibling's credential was affected by another's enrollment")
		}
	}
	// The inbox on its own is still one (unanchored) voter, and none of the
	// three sisters.
	solo := env.person(t)
	env.verifyEmail(t, solo, "family@example.com")
	if c := env.mustIssue(t, solo); seen[nullifierOf(c)] != "" {
		t.Fatalf("the family inbox alone is %s", seen[nullifierOf(c)])
	}
}

// Two siblings, each with their own passport, one family inbox: two
// identities.
func edgeTwinOwnDocumentsSharedInbox(t *testing.T) {
	env := newLockoutEnv(t, nil)
	env.withDocuments(t)
	enroll := func(doc string, face []byte) types.PersonhoodCredential {
		e := env.person(t)
		env.verifyEmail(t, e, "family@example.com")
		env.document(t, e, doc)
		if face != nil {
			env.selfie(t, e, face)
		}
		return env.mustIssue(t, e)
	}
	a, b := enroll("passport-ann", fuzzyextractorselfie.RandomTemplateForTesting()), enroll("passport-bea", fuzzyextractorselfie.RandomTemplateForTesting())
	if nullifierOf(a) == "" || nullifierOf(a) == nullifierOf(b) {
		t.Fatalf("two passports, one inbox: nullifiers %q and %q must differ", nullifierOf(a), nullifierOf(b))
	}
	if again := enroll("passport-ann", nil); nullifierOf(again) != nullifierOf(a) {
		t.Fatal("the same passport must stay the same identity")
	}
}

// Two siblings who cannot take a selfie, each approved by an operator,
// sharing the family inbox: two identities.
func edgeNoSelfieSharedInbox(t *testing.T) {
	env := newLockoutEnv(t, nil)
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		p := env.person(t)
		st, out := do(t, http.MethodPost, env.base+"/v1/reviews", map[string]any{"session_id": p.session.SessionID, "kind": ReviewNoSelfie, "message": "blind"}, nil)
		if st != 200 {
			t.Fatalf("review: %d %v", st, out)
		}
		if st, d := env.admin(t, http.MethodPost, "/v1/admin/reviews/"+out["review_id"].(string)+"/decide", map[string]any{"approve": true, "note": "met in person"}); st != 200 {
			t.Fatalf("decide: %d %v", st, d)
		}
		p2 := env.again(t, p)
		env.verifyEmail(t, p2, "family@example.com")
		if r := p2.complete(t, env.base, OperatorReviewMethodID, nil); !r.Result.Success {
			t.Fatalf("operator-review anchor: %+v", r.Result)
		}
		n := nullifierOf(env.mustIssue(t, p2))
		if n == "" || seen[n] {
			t.Fatalf("sibling %d: nullifier %q is empty or shared", i, n)
		}
		seen[n] = true
	}
}

// Two twins, two lives: neither one's recovery or revocation touches the
// other, and the second can never move the first's identity.
func edgeTwinIndependent(t *testing.T) {
	env := newLockoutEnv(t, func(c *Config) { c.Lockout.FaceMatchMaxOthers = 3 })
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	ann, aCred := env.enrolled(t, "ann@example.com", face)
	vs := []member{env.voucher(t), env.voucher(t), env.voucher(t)}

	bea := env.person(t)
	env.verifyEmail(t, bea, "bea@example.com")
	env.declineIn(t, bea, face)
	env.vouchAnchor(t, bea, vs...)
	bCred := env.mustIssue(t, bea)
	if nullifierOf(bCred) == nullifierOf(aCred) {
		t.Fatal("twins share a nullifier")
	}

	// Bea cannot take Ann's identity: not from her enrolled key (which
	// holds her own identity), and not from a fresh key on her face alone.
	b2 := env.again(t, bea)
	env.selfie(t, b2, face)
	if st, o := env.startRecovery(t, b2); st != 409 || apiErrCode(o) != "holder_has_credential" {
		t.Fatalf("enrolled twin recovering her sister: %d %v", st, o)
	}
	b3 := env.person(t)
	env.verifyEmail(t, b3, "bea@example.com")
	env.selfie(t, b3, face)
	if st, o := env.startRecovery(t, b3); st != 403 || apiErrCode(o) != "recovery_factor_missing" {
		t.Fatalf("twin on a fresh key recovering her sister: %d %v", st, o)
	}

	// Ann loses her phone and recovers: Bea is untouched.
	ann2 := env.person(t)
	env.verifyEmail(t, ann2, "ann@example.com")
	env.selfie(t, ann2, face)
	st, rec := env.startRecovery(t, ann2)
	if st != 200 {
		t.Fatalf("ann recovery start: %d %v", st, rec)
	}
	env.clock.advance(73 * time.Hour)
	ann3 := env.again(t, ann2)
	if st, o := do(t, http.MethodPost, env.base+"/v1/recovery/"+rec["recovery_id"].(string)+"/complete", map[string]any{"session_id": ann3.session.SessionID}, nil); st != 200 {
		t.Fatalf("ann recovery complete: %d %v", st, o)
	}
	aCred2 := env.mustIssue(t, ann3)
	if nullifierOf(aCred2) != nullifierOf(aCred) || env.credentialStillGood(t, aCred) {
		t.Fatal("ann's recovery did not move her identity")
	}
	if !env.credentialStillGood(t, bCred) {
		t.Fatal("ann's recovery affected her twin's credential")
	}

	// Bea is revoked: Ann is untouched and can still enroll again.
	if st, o := env.admin(t, http.MethodPost, "/v1/admin/revoke-holder", map[string]any{"holder_did": bea.session.HolderDID, "reason": "test"}); st != 200 {
		t.Fatalf("revoke bea: %d %v", st, o)
	}
	if env.credentialStillGood(t, bCred) {
		t.Fatal("bea's credential survived her revocation")
	}
	if !env.credentialStillGood(t, aCred2) {
		t.Fatal("bea's revocation affected ann's credential")
	}
	ann4 := env.again(t, ann3)
	if ok, reason := resultOf(env.selfie(t, ann4, face)); !ok {
		t.Fatalf("ann re-enroll after her twin's revocation: %s", reason)
	}
	if c := env.mustIssue(t, ann4); nullifierOf(c) != nullifierOf(aCred) {
		t.Fatal("ann's nullifier changed after her twin's revocation")
	}

	// And the other way round: a third sibling stays valid when Ann is
	// revoked.
	cat := env.person(t)
	env.declineIn(t, cat, face)
	// (Bea's vouchers were struck with her; Cat brings her own.)
	env.vouchAnchor(t, cat, env.voucher(t), env.voucher(t), env.voucher(t))
	cCred := env.mustIssue(t, cat)
	if st, o := env.admin(t, http.MethodPost, "/v1/admin/revoke-holder", map[string]any{"holder_did": ann3.session.HolderDID, "reason": "test"}); st != 200 {
		t.Fatalf("revoke ann: %d %v", st, o)
	}
	if !env.credentialStillGood(t, cCred) {
		t.Fatal("ann's revocation affected her sibling's credential")
	}
	_ = ann
}

// The per-face cap lives in the lockout store, so an issuer restarted on
// the same Firestore / Redis still enforces it; and concurrent issuances
// cannot overshoot it.
func edgeTwinCapRestart(t *testing.T) {
	testTwinCapAcrossRestart(t, newMemKV())
}

func TestIntegration_RedisTwinCapAcrossRestart(t *testing.T) {
	testTwinCapAcrossRestart(t, redisKV{redisTestClient(t)})
}

func testTwinCapAcrossRestart(t *testing.T, store kv) {
	ctx := context.Background()
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	// Unique per run: a real Redis keeps earlier runs' records.
	commitment := hex.EncodeToString(face) + uniqueSuffix()
	declinedView := func(env *lockoutEnv) SessionView {
		e := env.person(t)
		view, err := env.srv.sessions.Get(e.session.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.srv.lockout.putFaceMatch(ctx, view.ID, faceMatchDoc{Commitment: commitment, At: time.Now(), Declined: true}); err != nil {
			t.Fatal(err)
		}
		return view
	}
	check := func(env *lockoutEnv, v SessionView) string {
		_, code, _, _, err := env.srv.lockoutIssuanceCheck(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	first := newLockoutEnv(t, nil)
	first.srv.lockout = &lockoutStore{kv: store}
	// Eight different holders race for the two places.
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	views := make([]SessionView, 8)
	for i := range views {
		views[i] = declinedView(first)
	}
	for _, v := range views {
		wg.Add(1)
		go func(v SessionView) {
			defer wg.Done()
			if check(first, v) == "" {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		}(v)
	}
	wg.Wait()
	if passed != 2 {
		t.Fatalf("%d of 8 concurrent holders passed the cap of 2", passed)
	}

	// The "restarted" issuer: a new server, new memory, the same store.
	second := newLockoutEnv(t, nil)
	second.srv.lockout = &lockoutStore{kv: store}
	if code := check(second, declinedView(second)); code != "face_match_limit" {
		t.Fatalf("after a restart the next holder got %q, want face_match_limit", code)
	}
	// A holder who already has a place keeps it.
	held, err := second.srv.lockout.faceMatchOthers(ctx, commitment)
	if err != nil || len(held) != 2 {
		t.Fatalf("holders after restart = %v %v", held, err)
	}
	for _, v := range views {
		if v.HolderDID == held[0] {
			if code := check(second, v); code != "" {
				t.Fatalf("a holder with a place was refused after the restart: %s", code)
			}
		}
	}
}

// Ann and Bea are twins on one family inbox. Revoking either leaves the
// other able to renew; the revoked one cannot come back through the inbox.
func edgeSharedInboxRevoked(t *testing.T) {
	const inbox = "family@example.com"
	setup := func(t *testing.T) (env *lockoutEnv, face []byte, ann, bea enrollee, aCred, bCred types.PersonhoodCredential) {
		env = newLockoutEnv(t, nil)
		face = fuzzyextractorselfie.RandomTemplateForTesting()
		vs := []member{env.voucher(t), env.voucher(t), env.voucher(t)}
		ann, aCred = env.enrolled(t, inbox, face)
		bea = env.person(t)
		env.verifyEmail(t, bea, inbox)
		env.declineIn(t, bea, face)
		env.vouchAnchor(t, bea, vs...)
		return env, face, ann, bea, aCred, env.mustIssue(t, bea)
	}
	revoke := func(t *testing.T, env *lockoutEnv, e enrollee) {
		t.Helper()
		if st, o := env.admin(t, http.MethodPost, "/v1/admin/revoke-holder", map[string]any{"holder_did": e.session.HolderDID, "reason": "test"}); st != 200 {
			t.Fatalf("revoke: %d %v", st, o)
		}
	}
	refused := func(t *testing.T, env *lockoutEnv, e enrollee, want string) {
		t.Helper()
		if st, out := env.issueRaw(t, e); st != 403 || apiErrCode(out) != want || !hasNextAction(out, "appeal") {
			t.Fatalf("issue = %d %v, want 403 %s with an appeal step", st, out, want)
		}
	}

	t.Run("first revoked", func(t *testing.T) {
		env, face, ann, bea, _, bCred := setup(t)
		revoke(t, env, ann)
		b2 := env.again(t, bea)
		env.verifyEmail(t, b2, inbox)
		env.declineIn(t, b2, face)
		if c := env.mustIssue(t, b2); nullifierOf(c) != nullifierOf(bCred) {
			t.Fatal("bea's renewal changed her nullifier")
		}
		// Ann stays out: her key, her face, and a new key on the inbox,
		// whether the credential would carry the inbox or a new face.
		a2 := env.again(t, ann)
		env.verifyEmail(t, a2, inbox)
		refused(t, env, a2, "holder_revoked")
		a3 := env.person(t)
		env.verifyEmail(t, a3, inbox)
		refused(t, env, a3, "nullifier_revoked")
		a4 := env.person(t)
		env.verifyEmail(t, a4, inbox)
		if ok, reason := resultOf(env.selfie(t, a4, fuzzyextractorselfie.RandomTemplateForTesting())); !ok {
			t.Fatalf("selfie: %s", reason)
		}
		refused(t, env, a4, "nullifier_revoked")
	})

	t.Run("second revoked, first on a new phone", func(t *testing.T) {
		env, face, _, bea, aCred, _ := setup(t)
		a2 := env.person(t)
		env.verifyEmail(t, a2, inbox)
		env.selfie(t, a2, face)
		st, rec := env.startRecovery(t, a2)
		if st != 200 {
			t.Fatalf("recovery start: %d %v", st, rec)
		}
		env.clock.advance(73 * time.Hour)
		revoke(t, env, bea)
		// The new key has no issuance yet: only the identity index knows it.
		a3 := env.again(t, a2)
		env.verifyEmail(t, a3, inbox)
		if st, o := do(t, http.MethodPost, env.base+"/v1/recovery/"+rec["recovery_id"].(string)+"/complete", map[string]any{"session_id": a3.session.SessionID}, nil); st != 200 {
			t.Fatalf("recovery complete: %d %v", st, o)
		}
		if c := env.mustIssue(t, a3); nullifierOf(c) != nullifierOf(aCred) {
			t.Fatal("ann's nullifier changed")
		}
		// And a plain renewal on that key.
		a4 := env.again(t, a2)
		env.verifyEmail(t, a4, inbox)
		if ok, reason := resultOf(env.selfie(t, a4, face)); !ok {
			t.Fatalf("selfie: %s", reason)
		}
		if c := env.mustIssue(t, a4); nullifierOf(c) != nullifierOf(aCred) {
			t.Fatal("ann's renewal changed her nullifier")
		}
	})

	t.Run("a key that only touched the banned inbox", func(t *testing.T) {
		// The key once held an email-only credential on the inbox: its
		// holder-key nullifier was touched, never issued. Declining a match
		// must not turn that into an established identity.
		env, face, ann, _, _, _ := setup(t)
		k := env.person(t)
		env.verifyEmail(t, k, inbox)
		env.mustIssue(t, k)
		revoke(t, env, ann)
		k2 := env.again(t, k)
		env.verifyEmail(t, k2, inbox)
		env.declineIn(t, k2, face)
		refused(t, env, k2, "nullifier_revoked")
	})
}

// Ann enrolls by email, later adds a selfie and a passport, then loses her
// phone: the inbox she enrolled with is still a recovery factor.
func edgePassportAddedEmailRecovery(t *testing.T) {
	env := newLockoutEnv(t, nil)
	env.withDocuments(t)
	face := fuzzyextractorselfie.RandomTemplateForTesting()
	ann := env.person(t)
	env.verifyEmail(t, ann, "ann@example.com")
	env.mustIssue(t, ann)
	up := env.again(t, ann)
	env.verifyEmail(t, up, "ann@example.com")
	env.document(t, up, "passport-ann")
	if ok, reason := resultOf(env.selfie(t, up, face)); !ok {
		t.Fatalf("selfie: %s", reason)
	}
	cred := env.mustIssue(t, up)

	other := env.person(t)
	env.verifyEmail(t, other, "someone-else@example.com")
	env.selfie(t, other, face)
	if st, o := env.startRecovery(t, other); st != 403 || apiErrCode(o) != "recovery_factor_missing" {
		t.Fatalf("face + an unrelated inbox: %d %v", st, o)
	}

	n := env.person(t)
	env.verifyEmail(t, n, "ann@example.com")
	env.selfie(t, n, face)
	st, rec := env.startRecovery(t, n)
	if st != 200 || rec["factors"].([]any)[0] != FactorIdentifier {
		t.Fatalf("face + the original inbox: %d %v", st, rec)
	}
	env.clock.advance(73 * time.Hour)
	n2 := env.again(t, n)
	if st, o := do(t, http.MethodPost, env.base+"/v1/recovery/"+rec["recovery_id"].(string)+"/complete", map[string]any{"session_id": n2.session.SessionID}, nil); st != 200 {
		t.Fatalf("complete: %d %v", st, o)
	}
	if c := env.mustIssue(t, n2); nullifierOf(c) != nullifierOf(cred) {
		t.Fatal("recovery changed the nullifier")
	}
}
