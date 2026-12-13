package pq

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// Holder post-quantum key.
//
// A holder may declare an ML-DSA-44 (FIPS 204) public key next to its
// Ed25519 holder key and prove possession of both at issuance. The holder's
// proof is an ML-DSA-44 signature with an EMPTY context string over the same
// holder_proof_message bytes the Ed25519 proof signs. (The issuer's own
// ML-DSA-65 credential signature above uses a non-empty context; the two
// never share a key.)

const (
	// HolderMLDSA44PublicKeySize is the size of a raw ML-DSA-44 public key.
	HolderMLDSA44PublicKeySize = mldsa44.PublicKeySize
	// HolderMLDSA44SignatureSize is the size of an ML-DSA-44 signature.
	HolderMLDSA44SignatureSize = mldsa44.SignatureSize
	// HolderMLDSA44SeedSize is the size of the KeyGen seed ξ.
	HolderMLDSA44SeedSize = mldsa44.SeedSize
)

// ParseHolderMLDSA44PublicKey parses a raw ML-DSA-44 public key.
func ParseHolderMLDSA44PublicKey(raw []byte) (*mldsa44.PublicKey, error) {
	if len(raw) != mldsa44.PublicKeySize {
		return nil, fmt.Errorf("ML-DSA-44 public key must be %d bytes, got %d", mldsa44.PublicKeySize, len(raw))
	}
	var pub mldsa44.PublicKey
	if err := pub.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("ML-DSA-44 public key: %w", err)
	}
	return &pub, nil
}

// VerifyHolderMLDSA44 reports whether sig is a valid ML-DSA-44 signature,
// with an empty context string, over msg by the raw public key pubRaw.
func VerifyHolderMLDSA44(pubRaw, msg, sig []byte) bool {
	if len(sig) != mldsa44.SignatureSize {
		return false
	}
	pub, err := ParseHolderMLDSA44PublicKey(pubRaw)
	if err != nil {
		return false
	}
	return mldsa44.Verify(pub, msg, nil, sig)
}

// HolderMLDSA44KeySHA256 returns the lowercase hex SHA-256 of a raw
// ML-DSA-44 public key: the credentialSubject.holderMlDsa44KeySha256 value.
func HolderMLDSA44KeySHA256(pubRaw []byte) string {
	sum := sha256.Sum256(pubRaw)
	return hex.EncodeToString(sum[:])
}

// HolderMLDSA44KeyFromSeed runs ML-DSA-44 KeyGen (FIPS 204) from a 32-byte
// seed ξ. Holders normally generate their own keys; this is for test vectors.
func HolderMLDSA44KeyFromSeed(seed []byte) (*mldsa44.PublicKey, *mldsa44.PrivateKey, error) {
	if len(seed) != mldsa44.SeedSize {
		return nil, nil, fmt.Errorf("ML-DSA-44 seed must be %d bytes, got %d", mldsa44.SeedSize, len(seed))
	}
	var s [mldsa44.SeedSize]byte
	copy(s[:], seed)
	pub, priv := mldsa44.NewKeyFromSeed(&s)
	return pub, priv, nil
}

// SignHolderMLDSA44 signs msg with an empty context string. randomized
// selects hedged signing (FIPS 204's default); false gives the deterministic
// variant, for reproducible test vectors.
func SignHolderMLDSA44(priv *mldsa44.PrivateKey, msg []byte, randomized bool) ([]byte, error) {
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(priv, msg, nil, randomized, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
