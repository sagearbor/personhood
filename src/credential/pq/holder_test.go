package pq

import (
	"bytes"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func TestHolderMLDSA44_SignVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{3}, HolderMLDSA44SeedSize)
	pub, priv, err := HolderMLDSA44KeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	raw := pub.Bytes()
	if len(raw) != HolderMLDSA44PublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(raw), HolderMLDSA44PublicKeySize)
	}
	msg := []byte("personhood-holder-pop:v1:did:web:issuer.example:session")
	for _, randomized := range []bool{false, true} {
		sig, err := SignHolderMLDSA44(priv, msg, randomized)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyHolderMLDSA44(raw, msg, sig) {
			t.Fatalf("randomized=%v: valid signature rejected", randomized)
		}
		if VerifyHolderMLDSA44(raw, append([]byte("x"), msg...), sig) {
			t.Fatal("signature verified over another message")
		}
		if VerifyHolderMLDSA44(raw, msg, sig[:len(sig)-1]) {
			t.Fatal("truncated signature verified")
		}
		if VerifyHolderMLDSA44(raw[:len(raw)-1], msg, sig) {
			t.Fatal("truncated key verified")
		}
	}
	// The empty context is part of the scheme: the same key signing the same
	// message under any other context must not pass as a holder proof.
	withCtx := make([]byte, HolderMLDSA44SignatureSize)
	if err := mldsa44.SignTo(priv, msg, signingContext, false, withCtx); err != nil {
		t.Fatal(err)
	}
	if VerifyHolderMLDSA44(raw, msg, withCtx) {
		t.Fatal("signature under a non-empty context verified")
	}

	if _, _, err := HolderMLDSA44KeyFromSeed(seed[:31]); err == nil {
		t.Error("31-byte seed accepted")
	}
	if _, err := ParseHolderMLDSA44PublicKey(raw[:100]); err == nil {
		t.Error("short public key parsed")
	}
	if h := HolderMLDSA44KeySHA256(raw); len(h) != 64 {
		t.Errorf("key digest %q is not 64 hex characters", h)
	}
}
