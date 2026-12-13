package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagearbor/personhood/pkg/types"
	"github.com/sagearbor/personhood/src/credential/pq"
)

// The shared holder-PQ proof-of-possession test vector. A wallet in another
// language (e.g. the TypeScript one) checks itself against the same file.
//
// Regenerate (only when the format deliberately changes) with:
//
//	cd src/server && go test -run TestHolderPQPoPVector -update-holder-pq-vector .
var updateHolderPQVector = flag.Bool("update-holder-pq-vector", false, "rewrite tests/vectors/holder-pq-pop.json")

var holderPQVectorPath = filepath.Join("..", "..", "tests", "vectors", "holder-pq-pop.json")

type holderPQVectorKey struct {
	Algorithm       string `json:"algorithm"`
	SeedHex         string `json:"seed_hex"`
	KeyDerivation   string `json:"key_derivation"`
	PublicKeyB64    string `json:"public_key_b64"`
	PublicKeySHA256 string `json:"public_key_sha256_hex,omitempty"`
	Context         string `json:"context,omitempty"`
	SignatureMode   string `json:"signature_mode"`
	SignatureB64    string `json:"signature_b64"`
	WireField       string `json:"wire_field_key"`
	WireFieldProof  string `json:"wire_field_proof"`
}

type holderPQVector struct {
	Description    string            `json:"description"`
	Encoding       string            `json:"encoding"`
	IssuerDID      types.DID         `json:"issuer_did"`
	SessionID      string            `json:"session_id"`
	MessageFormat  string            `json:"message_format"`
	Message        string            `json:"message"`
	MLDSA44        holderPQVectorKey `json:"ml_dsa_44"`
	Ed25519        holderPQVectorKey `json:"ed25519"`
	CredentialNote string            `json:"credential_field"`
}

// buildHolderPQVector derives the vector from its fixed inputs.
func buildHolderPQVector(t *testing.T) holderPQVector {
	t.Helper()
	const issuerDID = types.DID("did:web:issuer.personhood.example")
	pqSeed := make([]byte, pq.HolderMLDSA44SeedSize) // ξ = 00 01 02 … 1f
	edSeed := make([]byte, ed25519.SeedSize)         // 20 21 22 … 3f
	sid := make([]byte, 32)                          // 40 41 42 … 5f
	for i := range pqSeed {
		pqSeed[i] = byte(i)
		edSeed[i] = byte(0x20 + i)
		sid[i] = byte(0x40 + i)
	}
	sessionID := base64.RawURLEncoding.EncodeToString(sid)
	msg := HolderPoPMessage(issuerDID, sessionID)

	pqPub, pqPriv, err := pq.HolderMLDSA44KeyFromSeed(pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	pqRaw := pqPub.Bytes()
	pqSig, err := pq.SignHolderMLDSA44(pqPriv, []byte(msg), false)
	if err != nil {
		t.Fatal(err)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)

	b64 := base64.StdEncoding.EncodeToString
	return holderPQVector{
		Description: "Holder proof-of-possession for a session that declared both an Ed25519 and an ML-DSA-44 holder key. " +
			"The holder signs the same message bytes with both keys; the issuer requires both proofs at POST /v1/credentials/issue.",
		Encoding:      "Keys and signatures are standard base64 (RFC 4648 section 4, padded); the server also accepts base64url. message is the exact UTF-8 string that is signed, with no trailing newline.",
		IssuerDID:     issuerDID,
		SessionID:     sessionID,
		MessageFormat: "personhood-holder-pop:v1:<issuer_did>:<session_id> (holder_proof_message from POST /enrollment/start)",
		Message:       msg,
		MLDSA44: holderPQVectorKey{
			Algorithm: "ML-DSA-44 (FIPS 204)",
			SeedHex:   hex.EncodeToString(pqSeed),
			KeyDerivation: "ML-DSA-44 KeyGen from the 32-byte seed xi (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal(xi), " +
				"which expands H(xi || k || l) with k = 4, l = 4). public_key_b64 is the raw 1312-byte encoded public key.",
			PublicKeyB64:    b64(pqRaw),
			PublicKeySHA256: pq.HolderMLDSA44KeySHA256(pqRaw),
			Context:         "empty (zero-length ctx; M' = 0x00 || 0x00 || message)",
			SignatureMode: "deterministic (FIPS 204 Algorithm 2 with rnd = 32 zero bytes), so the vector is reproducible; " +
				"wallets should sign hedged in practice, and any valid signature verifies.",
			SignatureB64:   b64(pqSig),
			WireField:      "holder_mldsa44_public_key_b64 (POST /enrollment/start)",
			WireFieldProof: "holder_pq_proof_b64 (POST /v1/credentials/issue)",
		},
		Ed25519: holderPQVectorKey{
			Algorithm:      "Ed25519 (RFC 8032)",
			SeedHex:        hex.EncodeToString(edSeed),
			KeyDerivation:  "RFC 8032 key generation from the 32-byte private key seed. public_key_b64 is the raw 32-byte public key.",
			PublicKeyB64:   b64(edPriv.Public().(ed25519.PublicKey)),
			SignatureMode:  "deterministic (Ed25519 is always deterministic)",
			SignatureB64:   b64(ed25519.Sign(edPriv, []byte(msg))),
			WireField:      "holder_public_key_b64 (POST /enrollment/start)",
			WireFieldProof: "holder_proof_b64 (POST /v1/credentials/issue)",
		},
		CredentialNote: "credentialSubject.holderMlDsa44KeySha256 = ml_dsa_44.public_key_sha256_hex (lowercase hex SHA-256 of the raw ML-DSA-44 public key)",
	}
}

func TestHolderPQPoPVector(t *testing.T) {
	want := buildHolderPQVector(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "<issuer_did>" readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(want); err != nil {
		t.Fatal(err)
	}
	wantJSON := buf.Bytes()
	if *updateHolderPQVector {
		if err := os.MkdirAll(filepath.Dir(holderPQVectorPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(holderPQVectorPath, wantJSON, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(holderPQVectorPath)
	if err != nil {
		t.Fatalf("read vector (regenerate with -update-holder-pq-vector): %v", err)
	}
	if !bytes.Equal(raw, wantJSON) {
		t.Fatalf("%s is out of date with its derivation; regenerate with -update-holder-pq-vector", holderPQVectorPath)
	}

	// Verify the file as a wallet would see it, through the issuer's own
	// proof check.
	var v holderPQVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pqPub, err := base64.StdEncoding.DecodeString(v.MLDSA44.PublicKeyB64)
	if err != nil || len(pqPub) != pq.HolderMLDSA44PublicKeySize {
		t.Fatalf("ml_dsa_44.public_key_b64: %d bytes, err=%v", len(pqPub), err)
	}
	if got := pq.HolderMLDSA44KeySHA256(pqPub); got != v.MLDSA44.PublicKeySHA256 {
		t.Fatalf("public_key_sha256_hex = %s, recomputed %s", v.MLDSA44.PublicKeySHA256, got)
	}
	edPub, err := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	if v.Message != HolderPoPMessage(v.IssuerDID, v.SessionID) || !validSessionID(v.SessionID) {
		t.Fatalf("message %q does not match HolderPoPMessage(%s, %s)", v.Message, v.IssuerDID, v.SessionID)
	}

	srv := &Server{issuerDID: v.IssuerDID}
	view := SessionView{ID: v.SessionID, HolderPublicKey: edPub, HolderMLDSA44PublicKey: pqPub}
	if apiErr := srv.checkHolderPoP(view, v.Ed25519.SignatureB64, v.MLDSA44.SignatureB64); apiErr != nil {
		t.Fatalf("vector proofs refused: %s: %s", apiErr.code, apiErr.message)
	}
	// Same proofs, another session: refused.
	other := view
	other.ID = "A" + v.SessionID[1:]
	if apiErr := srv.checkHolderPoP(other, v.Ed25519.SignatureB64, v.MLDSA44.SignatureB64); apiErr == nil {
		t.Fatal("vector proofs accepted for another session id")
	}
	pqSig, _ := base64.StdEncoding.DecodeString(v.MLDSA44.SignatureB64)
	if pq.VerifyHolderMLDSA44(pqPub, []byte(HolderPoPMessage(v.IssuerDID, other.ID)), pqSig) {
		t.Fatal("ML-DSA-44 vector signature verified over another session's message")
	}
}
