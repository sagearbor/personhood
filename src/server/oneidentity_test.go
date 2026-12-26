package server

import (
	"net/http"
	"sync"
	"testing"
	"time"

	fes "github.com/sagearbor/personhood/src/methods/fuzzy-extractor-selfie"
)

// docs/09-one-identity.md: the ways one person used to end up with two
// identities, and the honest people who must still get through.
func TestOneIdentity(t *testing.T) {
	setup := func(t *testing.T) (*lockoutEnv, []byte) {
		env := newLockoutEnv(t, nil)
		env.withDocuments(t)
		return env, fes.RandomTemplateForTesting()
	}
	pausedWith := func(t *testing.T, env *lockoutEnv, e enrollee, code, action string) {
		t.Helper()
		if st, out := env.issueRaw(t, e); st != 409 || apiErrCode(out) != code || !hasNextAction(out, action) {
			t.Fatalf("issue = %d %v, want 409 %s offering %s", st, out, code, action)
		}
	}

	t.Run("selfie then passport, same wallet: one identity", func(t *testing.T) {
		env, face := setup(t)
		w, first := env.enrolled(t, "a@example.com", face)
		w2 := env.again(t, w)
		env.document(t, w2, "passport-a")
		st, out := env.issueRaw(t, w2)
		if st != 200 || out["identity_note"] == nil {
			t.Fatalf("adding a passport: %d %v", st, out)
		}
		w3 := env.again(t, w)
		env.document(t, w3, "passport-a")
		if nullifierOf(env.mustIssue(t, w3)) != nullifierOf(first) || !env.credentialStillGood(t, first) {
			t.Fatal("the passport did not join the wallet's identity")
		}
		// The passport on another phone is now that same identity.
		n := env.person(t)
		env.document(t, n, "passport-a")
		if nullifierOf(env.mustIssue(t, n)) != nullifierOf(first) {
			t.Fatal("the joined passport gave a new identity on a new phone")
		}
	})

	t.Run("selfie then passport, new wallet: paused", func(t *testing.T) {
		env, face := setup(t)
		_, first := env.enrolled(t, "a@example.com", face)
		n := env.person(t)
		env.document(t, n, "passport-a")
		pausedWith(t, env, n, "face_check_required", "selfie")
		env.selfie(t, n, face)
		pausedWith(t, env, n, "face_match_unresolved", "recover")
		do(t, http.MethodPost, env.base+"/v1/face-match/decline", map[string]any{"session_id": n.session.SessionID}, nil)
		pausedWith(t, env, n, "distinct_person_unproven", "manual_review")
		// "It's me" ends in the first identity.
		m := env.person(t)
		env.verifyEmail(t, m, "a@example.com")
		env.selfie(t, m, face)
		st, rec := env.startRecovery(t, m)
		if st != 200 {
			t.Fatalf("recovery: %d %v", st, rec)
		}
		env.clock.advance(73 * time.Hour)
		m2 := env.again(t, m)
		env.document(t, m2, "passport-a")
		if st, o := do(t, http.MethodPost, env.base+"/v1/recovery/"+rec["recovery_id"].(string)+"/complete", map[string]any{"session_id": m2.session.SessionID}, nil); st != 200 {
			t.Fatalf("complete: %d %v", st, o)
		}
		if nullifierOf(env.mustIssue(t, m2)) != nullifierOf(first) {
			t.Fatal("recovery changed the identity")
		}
	})

	t.Run("passport then selfie, new wallet: paused", func(t *testing.T) {
		env, face := setup(t)
		a := env.person(t)
		env.document(t, a, "passport-a")
		env.selfie(t, a, face)
		env.mustIssue(t, a)
		n := env.person(t)
		if ok, _ := resultOf(env.selfie(t, n, face)); ok {
			t.Fatal("the passport holder's face was accepted as new")
		}
	})

	t.Run("two passports", func(t *testing.T) {
		env, face := setup(t)
		a := env.person(t)
		env.document(t, a, "passport-1")
		env.selfie(t, a, face)
		first := env.mustIssue(t, a)
		n := env.person(t)
		env.document(t, n, "passport-2")
		env.selfie(t, n, face)
		pausedWith(t, env, n, "face_match_unresolved", "recover")
		// In her own wallet the renewed passport simply joins.
		a2 := env.again(t, a)
		env.document(t, a2, "passport-2")
		if nullifierOf(env.mustIssue(t, a2)) != nullifierOf(first) {
			t.Fatal("a renewed passport changed the identity")
		}
	})

	t.Run("same passport, face not recognised: same identity", func(t *testing.T) {
		env, face := setup(t)
		a := env.person(t)
		env.document(t, a, "passport-a")
		env.selfie(t, a, face)
		first := env.mustIssue(t, a)
		changed := fes.RandomTemplateForTesting()
		n := env.person(t)
		env.document(t, n, "passport-a")
		env.selfie(t, n, changed)
		if nullifierOf(env.mustIssue(t, n)) != nullifierOf(first) {
			t.Fatal("a missed face match gave a second identity")
		}
	})

	t.Run("changed look on renewal, same wallet", func(t *testing.T) {
		env, face := setup(t)
		w, first := env.enrolled(t, "", face)
		w2 := env.again(t, w)
		env.selfie(t, w2, fes.RandomTemplateForTesting())
		if nullifierOf(env.mustIssue(t, w2)) != nullifierOf(first) {
			t.Fatal("one wallet, two identities")
		}
	})

	t.Run("email then passport, same wallet: the email credential ends", func(t *testing.T) {
		env, face := setup(t)
		e := env.person(t)
		env.verifyEmail(t, e, "c@example.com")
		old := env.mustIssue(t, e)
		e2 := env.again(t, e)
		env.verifyEmail(t, e2, "c@example.com")
		env.document(t, e2, "passport-c")
		pausedWith(t, env, e2, "face_check_required", "selfie")
		if !env.credentialStillGood(t, old) {
			t.Fatal("a paused upgrade took the old credential away")
		}
		env.selfie(t, e2, face)
		up := env.mustIssue(t, e2)
		if env.credentialStillGood(t, old) || !env.credentialStillGood(t, up) {
			t.Fatal("the wallet must hold exactly the new credential")
		}
		// And email alone cannot bring a second one back into this wallet.
		e3 := env.again(t, e)
		env.verifyEmail(t, e3, "c@example.com")
		if nullifierOf(env.mustIssue(t, e3)) != nullifierOf(up) {
			t.Fatal("an email renewal split the wallet's identity")
		}
	})

	t.Run("a public key alone cannot attach evidence", func(t *testing.T) {
		env, face := setup(t)
		w, _ := env.enrolled(t, "", face)
		thief := env.again(t, w)
		env.document(t, thief, "passport-thief")
		if st, out := do(t, http.MethodPost, env.base+"/v1/credentials/issue", map[string]any{"session_id": thief.session.SessionID}, nil); st != 403 || apiErrCode(out) != errCodeHolderProofRequired {
			t.Fatalf("no proof of the key: %d %v", st, out)
		}
		own := env.person(t)
		env.document(t, own, "passport-thief")
		pausedWith(t, env, own, "face_check_required", "selfie")
	})

	t.Run("a refused passport does not leak through the inbox", func(t *testing.T) {
		env, _ := setup(t)
		a := env.person(t)
		env.verifyEmail(t, a, "x@example.com")
		env.document(t, a, "passport-x")
		pausedWith(t, env, a, "face_check_required", "selfie")
		b := env.person(t)
		env.verifyEmail(t, b, "x@example.com")
		env.mustIssue(t, b)
		c := env.person(t)
		env.document(t, c, "passport-x")
		pausedWith(t, env, c, "face_check_required", "selfie")
	})

	t.Run("selfie taken, app closed, back later", func(t *testing.T) {
		env, face := setup(t)
		a := env.person(t)
		env.selfie(t, a, face)
		a2 := env.again(t, a)
		if ok, reason := resultOf(env.selfie(t, a2, face)); !ok {
			t.Fatalf("own unfinished enrollment: %s", reason)
		}
		env.mustIssue(t, a2)
		if ok, _ := resultOf(env.selfie(t, env.person(t), face)); ok {
			t.Fatal("someone else's key was given the face")
		}
	})

	t.Run("passport added without a selfie is a recovery proof", func(t *testing.T) {
		env := newLockoutEnv(t, func(c *Config) { c.Lockout.RecoveryDocumentMethods = []string{"doc-test"} })
		if err := env.srv.Registry().Register(docTestMethod{digest: "passport-9"}); err != nil {
			t.Fatal(err)
		}
		face := fes.RandomTemplateForTesting()
		w, _ := env.enrolled(t, "", face)
		w2 := env.again(t, w)
		w2.complete(t, env.base, "doc-test", nil)
		env.mustIssue(t, w2)
		n := env.person(t)
		n.complete(t, env.base, "doc-test", nil)
		env.selfie(t, n, face)
		if st, o := env.startRecovery(t, n); st != 200 {
			t.Fatalf("face + the added passport: %d %v", st, o)
		}
	})

	t.Run("one new passport on several phones at once", func(t *testing.T) {
		env, _ := setup(t)
		var es []enrollee
		for i := 0; i < 6; i++ {
			e := env.person(t)
			env.document(t, e, "passport-race")
			env.selfie(t, e, fes.RandomTemplateForTesting())
			es = append(es, e)
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		seen, issued := map[string]bool{}, 0
		for _, e := range es {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if st, _, c := e.issue(t, env.base); st == 200 {
					mu.Lock()
					seen[nullifierOf(c)] = true
					issued++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		// A phone that lost the race asks again and gets the same identity.
		for _, e := range es {
			if st, _, c := e.issue(t, env.base); st == 200 {
				seen[nullifierOf(c)] = true
				issued++
			}
		}
		if issued != len(es) || len(seen) != 1 {
			t.Fatalf("%d issued with %d different identities, want one identity", issued, len(seen))
		}
	})
}
