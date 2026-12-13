package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/sagearbor/personhood/pkg/types"
	"github.com/sagearbor/personhood/src/credential"
	"github.com/sagearbor/personhood/src/credential/pq"
)

// holderKeys is a test holder with an Ed25519 key and, optionally, an
// ML-DSA-44 key.
type holderKeys struct {
	edPub   ed25519.PublicKey
	edPriv  ed25519.PrivateKey
	pqPub   []byte
	pqPriv  *mldsa44.PrivateKey
	withPQK bool
}

func newHolderKeys(t *testing.T, withPQ bool) holderKeys {
	t.Helper()
	pub, priv := newHolderKey(t)
	k := holderKeys{edPub: pub, edPriv: priv, withPQK: withPQ}
	if withPQ {
		pqPub, pqPriv, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k.pqPub, k.pqPriv = pqPub.Bytes(), pqPriv
	}
	return k
}

func (k holderKeys) startBody() map[string]any {
	body := map[string]any{
		"platform":              "web",
		"holder_public_key_b64": base64.StdEncoding.EncodeToString(k.edPub),
	}
	if k.withPQK {
		body["holder_mldsa44_public_key_b64"] = base64.StdEncoding.EncodeToString(k.pqPub)
	}
	return body
}

// edProof and pqProof sign msg with the holder's keys, base64-encoded.
func (k holderKeys) edProof(msg string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k.edPriv, []byte(msg)))
}

func (k holderKeys) pqProof(t *testing.T, msg string) string {
	t.Helper()
	sig, err := pq.SignHolderMLDSA44(k.pqPriv, []byte(msg), true)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// startEmailSessionWithKeys runs start (declaring k's keys) → email begin →
// click and returns the start response, ready for issuance.
func startEmailSessionWithKeys(t *testing.T, base string, emailSender *recordingEmailSender, k holderKeys) startEnrollmentResponse {
	t.Helper()
	var start startEnrollmentResponse
	mustPOST(t, base+"/enrollment/start", mustJSON(t, k.startBody()), &start)
	var begin beginMethodResponse
	mustPOST(t, base+"/v1/methods/email/begin", mustJSON(t, map[string]any{
		"session_id": start.SessionID,
		"user_input": "pq@example.com",
	}), &begin)
	_, link, _ := emailSender.lastSent()
	resp, err := http.Get(link)
	if err != nil {
		t.Fatalf("click magic link: %v", err)
	}
	resp.Body.Close()
	return start
}

// issueOK posts to /v1/credentials/issue, requires 200 and returns the
// credential.
func issueOK(t *testing.T, base string, body map[string]any) types.PersonhoodCredential {
	t.Helper()
	resp, err := http.Post(base+"/v1/credentials/issue", "application/json", bytes.NewReader(mustJSON(t, body)))
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("issue -> %d: %s", resp.StatusCode, raw)
	}
	var out issueCredentialResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode issue response: %v", err)
	}
	return out.Credential
}

func TestIntegration_HolderPQ_HappyPath(t *testing.T) {
	base, srv, emailSender, _, cleanup := newTestServer(t)
	defer cleanup()
	k := newHolderKeys(t, true)

	start := startEmailSessionWithKeys(t, base, emailSender, k)
	if want := HolderPoPMessage(srv.issuerDID, start.SessionID); start.HolderProofMessage != want {
		t.Fatalf("holder_proof_message = %q, want %q", start.HolderProofMessage, want)
	}
	var view SessionView
	mustGET(t, base+"/v1/sessions/"+start.SessionID, &view)
	if !bytes.Equal(view.HolderMLDSA44PublicKey, k.pqPub) {
		t.Fatal("GET /v1/sessions does not report the declared ML-DSA-44 key")
	}

	cred := issueOK(t, base, map[string]any{
		"session_id":          start.SessionID,
		"holder_proof_b64":    k.edProof(start.HolderProofMessage),
		"holder_pq_proof_b64": k.pqProof(t, start.HolderProofMessage),
	})
	if want := pq.HolderMLDSA44KeySHA256(k.pqPub); cred.CredentialSubject.HolderMLDSA44KeySHA256 != want {
		t.Fatalf("holderMlDsa44KeySha256 = %q, want %q", cred.CredentialSubject.HolderMLDSA44KeySHA256, want)
	}
	v := credential.NewVerifier(credential.MapResolver{srv.IssuerDID(): srv.IssuerPublicKey()})
	if err := v.Verify(context.Background(), cred); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// The commitment is covered by the issuer's signature.
	cred.CredentialSubject.HolderMLDSA44KeySHA256 = pq.HolderMLDSA44KeySHA256([]byte("someone else's key"))
	if err := v.Verify(context.Background(), cred); err == nil {
		t.Fatal("credential with a swapped ML-DSA-44 commitment still verifies")
	}
}

func TestEnrollmentStart_HolderPQKeyRefusals(t *testing.T) {
	base, _, _, _, cleanup := newTestServer(t)
	defer cleanup()
	k := newHolderKeys(t, true)
	edB64 := base64.StdEncoding.EncodeToString(k.edPub)
	pqB64 := base64.StdEncoding.EncodeToString(k.pqPub)

	cases := []struct {
		name string
		body map[string]any
		code string
	}{
		{"pq key without holder key", map[string]any{"holder_mldsa44_public_key_b64": pqB64}, errCodeHolderPQKeyWithoutHolderKey},
		{"short pq key", map[string]any{"holder_public_key_b64": edB64,
			"holder_mldsa44_public_key_b64": base64.StdEncoding.EncodeToString(k.pqPub[:len(k.pqPub)-1])}, errCodeInvalidHolderPQKey},
		{"long pq key", map[string]any{"holder_public_key_b64": edB64,
			"holder_mldsa44_public_key_b64": base64.StdEncoding.EncodeToString(append(append([]byte(nil), k.pqPub...), 0))}, errCodeInvalidHolderPQKey},
		{"ed25519-sized pq key", map[string]any{"holder_public_key_b64": edB64, "holder_mldsa44_public_key_b64": edB64}, errCodeInvalidHolderPQKey},
		{"not base64", map[string]any{"holder_public_key_b64": edB64, "holder_mldsa44_public_key_b64": "!!not base64!!"}, errCodeInvalidHolderPQKey},
	}
	for _, tc := range cases {
		status, body := postRaw(t, base+"/enrollment/start", mustJSON(t, tc.body))
		if status != http.StatusBadRequest || errorCode(t, body) != tc.code {
			t.Errorf("%s: got %d %v, want 400 %s", tc.name, status, body, tc.code)
		}
	}
}

func TestIntegration_HolderPQ_ProofRefusals(t *testing.T) {
	// RequireHolderPoP is off: a session with an ML-DSA-44 key needs both
	// proofs anyway.
	base, srv, emailSender, _, cleanup := newTestServer(t)
	defer cleanup()
	k := newHolderKeys(t, true)
	other := newHolderKeys(t, true)

	start := startEmailSessionWithKeys(t, base, emailSender, k)
	msg := start.HolderProofMessage
	otherSessionMsg := HolderPoPMessage(srv.issuerDID, "another-session")
	ctxSig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(k.pqPriv, []byte(msg), []byte("personhood-credential-v1"), true, ctxSig); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		ed, pq string
		code   string
	}{
		{"both missing", "", "", errCodeHolderProofRequired},
		{"ed25519 missing", "", k.pqProof(t, msg), errCodeHolderProofRequired},
		{"ed25519 wrong", other.edProof(msg), k.pqProof(t, msg), errCodeHolderProofInvalid},
		{"pq missing", k.edProof(msg), "", errCodeHolderPQProofRequired},
		{"pq by another key", k.edProof(msg), other.pqProof(t, msg), errCodeHolderPQProofInvalid},
		{"pq over another session's message", k.edProof(msg), k.pqProof(t, otherSessionMsg), errCodeHolderPQProofInvalid},
		{"pq with a non-empty context", k.edProof(msg), base64.StdEncoding.EncodeToString(ctxSig), errCodeHolderPQProofInvalid},
		{"pq truncated", k.edProof(msg), base64.StdEncoding.EncodeToString(ctxSig[:100]), errCodeHolderPQProofInvalid},
		{"pq not base64", k.edProof(msg), "!!", errCodeHolderPQProofInvalid},
		{"pq is the ed25519 proof", k.edProof(msg), k.edProof(msg), errCodeHolderPQProofInvalid},
	}
	for _, tc := range cases {
		body := map[string]any{"session_id": start.SessionID}
		if tc.ed != "" {
			body["holder_proof_b64"] = tc.ed
		}
		if tc.pq != "" {
			body["holder_pq_proof_b64"] = tc.pq
		}
		if code, ec := postIssue(t, base, body); code != http.StatusForbidden || ec != tc.code {
			t.Errorf("%s: got %d %q, want 403 %s", tc.name, code, ec, tc.code)
		}
	}

	// None of the refusals consumed the session.
	issueOK(t, base, map[string]any{
		"session_id":          start.SessionID,
		"holder_proof_b64":    k.edProof(msg),
		"holder_pq_proof_b64": k.pqProof(t, msg),
	})
}

func TestIntegration_HolderPQ_SessionWithoutPQKeyUnchanged(t *testing.T) {
	base, _, emailSender, _, cleanup := newTestServer(t)
	defer cleanup()
	k := newHolderKeys(t, false)

	// No proof at all still issues when REQUIRE_HOLDER_POP is off, and the
	// credential carries no ML-DSA-44 commitment.
	start := startEmailSessionWithKeys(t, base, emailSender, k)
	var view SessionView
	mustGET(t, base+"/v1/sessions/"+start.SessionID, &view)
	if view.HolderMLDSA44PublicKey != nil {
		t.Fatalf("session without a PQ key reports one: %x", view.HolderMLDSA44PublicKey)
	}
	cred := issueOK(t, base, map[string]any{"session_id": start.SessionID})
	if cred.CredentialSubject.HolderMLDSA44KeySHA256 != "" {
		t.Fatalf("holderMlDsa44KeySha256 = %q, want absent", cred.CredentialSubject.HolderMLDSA44KeySHA256)
	}
	raw, _ := json.Marshal(cred)
	if strings.Contains(string(raw), "holderMlDsa44KeySha256") {
		t.Fatalf("credential JSON mentions holderMlDsa44KeySha256: %s", raw)
	}

	// A holder_pq_proof_b64 sent for a session without a PQ key is ignored.
	start = startEmailSessionWithKeys(t, base, emailSender, k)
	issueOK(t, base, map[string]any{
		"session_id":          start.SessionID,
		"holder_proof_b64":    k.edProof(start.HolderProofMessage),
		"holder_pq_proof_b64": "ignored",
	})
}

func TestIntegration_RequireHolderPQ(t *testing.T) {
	base, _, emailSender, _, cleanup := newTestServerWith(t, func(c *Config) { c.RequireHolderPQ = true })
	defer cleanup()

	var cfg serverConfigResponse
	mustGET(t, base+"/v1/config", &cfg)
	if !cfg.HolderPQRequired {
		t.Error("/v1/config holder_pq_required = false, want true")
	}

	edOnly := newHolderKeys(t, false)
	status, body := postRaw(t, base+"/enrollment/start", mustJSON(t, edOnly.startBody()))
	if status != http.StatusBadRequest || errorCode(t, body) != errCodeHolderPQKeyRequired {
		t.Errorf("ed25519 key alone: got %d %v, want 400 %s", status, body, errCodeHolderPQKeyRequired)
	}
	// No holder key at all is unaffected (the email-only round-1 flow).
	if status, body := postRaw(t, base+"/enrollment/start", mustJSON(t, map[string]any{"platform": "web"})); status != http.StatusOK {
		t.Errorf("no holder key: got %d %v, want 200", status, body)
	}

	k := newHolderKeys(t, true)
	start := startEmailSessionWithKeys(t, base, emailSender, k)
	issueOK(t, base, map[string]any{
		"session_id":          start.SessionID,
		"holder_proof_b64":    k.edProof(start.HolderProofMessage),
		"holder_pq_proof_b64": k.pqProof(t, start.HolderProofMessage),
	})
}

func TestConfigEndpoint_HolderPQRequiredOffByDefault(t *testing.T) {
	base, _, _, _, cleanup := newTestServer(t)
	defer cleanup()
	var cfg serverConfigResponse
	mustGET(t, base+"/v1/config", &cfg)
	if cfg.HolderPQRequired {
		t.Error("/v1/config holder_pq_required = true by default")
	}
}

func TestLoadConfigFromEnv_RequireHolderPQ(t *testing.T) {
	t.Setenv("ISSUER_ED25519_SK_B64", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	t.Setenv("REQUIRE_HOLDER_PQ", "")
	cfg, err := LoadConfigFromEnv()
	if err != nil || cfg.RequireHolderPQ {
		t.Fatalf("unset: RequireHolderPQ=%v err=%v, want false", cfg.RequireHolderPQ, err)
	}
	t.Setenv("REQUIRE_HOLDER_PQ", "1")
	cfg, err = LoadConfigFromEnv()
	if err != nil || !cfg.RequireHolderPQ {
		t.Fatalf("REQUIRE_HOLDER_PQ=1: RequireHolderPQ=%v err=%v, want true", cfg.RequireHolderPQ, err)
	}
}

// ---------------------------------------------------------------------------
// Session stores
// ---------------------------------------------------------------------------

// checkStorePQRoundTrip creates a session with an ML-DSA-44 key and one
// without in store, and checks both read back as written.
func checkStorePQRoundTrip(t *testing.T, store SessionStore) {
	t.Helper()
	k := newHolderKeys(t, true)
	view, err := store.Create(k.edPub, k.pqPub, time.Now())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !bytes.Equal(view.HolderMLDSA44PublicKey, k.pqPub) {
		t.Fatal("Create: ML-DSA-44 key not in the returned view")
	}
	got, err := store.Get(view.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got.HolderMLDSA44PublicKey, k.pqPub) || !bytes.Equal(got.HolderPublicKey, k.edPub) {
		t.Fatalf("Get: holder keys did not round-trip (ed=%d bytes, pq=%d bytes)", len(got.HolderPublicKey), len(got.HolderMLDSA44PublicKey))
	}
	// The key survives later mutations of the record.
	if err := store.RecordMethodResult(view.ID, types.MethodResult{Success: true, MethodID: "email", VerifiedAt: time.Now()},
		types.MethodMetadata{ID: "email", Type: types.MethodTypeSupplementary, Strength: 8, FreshnessLifetime: time.Hour}); err != nil {
		t.Fatalf("RecordMethodResult: %v", err)
	}
	if got, _ := store.Get(view.ID); !bytes.Equal(got.HolderMLDSA44PublicKey, k.pqPub) {
		t.Fatal("ML-DSA-44 key lost after RecordMethodResult")
	}

	plain, err := store.Create(k.edPub, nil, time.Now())
	if err != nil {
		t.Fatalf("Create without PQ key: %v", err)
	}
	if got, err := store.Get(plain.ID); err != nil || got.HolderMLDSA44PublicKey != nil {
		t.Fatalf("session without a PQ key: key=%x err=%v, want nil", got.HolderMLDSA44PublicKey, err)
	}
}

func TestInMemorySessionStore_HolderPQKeyRoundTrip(t *testing.T) {
	checkStorePQRoundTrip(t, NewInMemorySessionStore(time.Hour))
}

func TestRedisSessionStore_HolderPQKeyRoundTrip_Fake(t *testing.T) {
	checkStorePQRoundTrip(t, NewRedisSessionStore(newFakeRedis(t), time.Hour))
}

func TestFirestoreSessionStore_HolderPQKeyRoundTrip_Fake(t *testing.T) {
	checkStorePQRoundTrip(t, NewFirestoreSessionStore(newFakeFirestore(t), time.Hour))
}

func TestIntegration_RedisSessionStore_HolderPQKeyRoundTrip(t *testing.T) {
	checkStorePQRoundTrip(t, NewRedisSessionStore(redisTestClient(t), time.Hour))
}

func TestIntegration_FirestoreSessionStore_HolderPQKeyRoundTrip(t *testing.T) {
	checkStorePQRoundTrip(t, NewFirestoreSessionStore(firestoreTestClient(t), time.Hour))
}

// A record written before holder ML-DSA-44 keys existed (no
// holder_mldsa44_public_key field) still reads, as a session without one.
func TestSessionRecord_OldRecordWithoutPQKeyReadable(t *testing.T) {
	pub, _ := newHolderKey(t)
	old := map[string]any{
		"id":                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"holder_did":        "did:key:z6Mkold",
		"holder_public_key": base64.StdEncoding.EncodeToString(pub),
		"created_at":        time.Now().UTC().Format(time.RFC3339Nano),
		"expires_at":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
		"verified_methods":  []any{},
	}
	var rec sessionRecord
	if err := json.Unmarshal(mustJSON(t, old), &rec); err != nil {
		t.Fatalf("unmarshal old record: %v", err)
	}
	view := rec.view()
	if view.HolderMLDSA44PublicKey != nil || !bytes.Equal(view.HolderPublicKey, pub) {
		t.Fatalf("old record view: ed=%x pq=%x", view.HolderPublicKey, view.HolderMLDSA44PublicKey)
	}

	// And a record with the key round-trips through the stored JSON.
	pqPub := newHolderKeys(t, true).pqPub
	rec.HolderMLDSA44PublicKey = pqPub
	var back sessionRecord
	if err := json.Unmarshal(mustJSON(t, rec), &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.view().HolderMLDSA44PublicKey, pqPub) {
		t.Fatal("ML-DSA-44 key did not round-trip through the stored record")
	}
}
