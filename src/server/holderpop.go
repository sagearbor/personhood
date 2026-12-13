package server

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/sagearbor/personhood/pkg/types"
	"github.com/sagearbor/personhood/src/credential/pq"
)

// Holder proof-of-possession.
//
// A client declares a holder public key at POST /enrollment/start, and the
// credential is bound to it (did:key holder DID, nullifierBinding). Without
// a proof, anyone could declare someone else's public key and get a
// credential bound to a key they don't hold. So the start response carries
// holder_proof_message, the client signs it with the private key, and sends
// the signature as holder_proof_b64 at POST /v1/credentials/issue.
//
// The message names this issuer and the session, and the session id is a
// 256-bit random value the server chose, so a signature can't be replayed
// into another session or at another issuer.
//
// Post-quantum holder key. A client may also declare an ML-DSA-44 (FIPS 204)
// public key as holder_mldsa44_public_key_b64, but only next to its Ed25519
// key. Such a session must then send BOTH proofs at issuance, whatever
// RequireHolderPoP says: holder_proof_b64 (Ed25519) and holder_pq_proof_b64,
// an ML-DSA-44 signature with an empty context string over the same
// holder_proof_message bytes. The credential then carries
// credentialSubject.holderMlDsa44KeySha256, so an attacker who breaks the
// Ed25519 key alone can't present it to a verifier that also asks for an
// ML-DSA-44 proof by the committed key.

const (
	errCodeHolderProofRequired = "holder_proof_required"
	errCodeHolderProofInvalid  = "holder_proof_invalid"

	errCodeHolderPQProofRequired = "holder_pq_proof_required"
	errCodeHolderPQProofInvalid  = "holder_pq_proof_invalid"

	// Refusals at /enrollment/start.
	errCodeInvalidHolderPQKey          = "invalid_holder_pq_key"
	errCodeHolderPQKeyWithoutHolderKey = "holder_pq_key_without_holder_key"
	errCodeHolderPQKeyRequired         = "holder_pq_key_required"
)

// parseHolderPQKey validates the optional ML-DSA-44 holder key from
// /enrollment/start. holderPub is the already-validated Ed25519 holder key
// (nil if none). It returns the raw key, or nil when none was declared.
func (s *Server) parseHolderPQKey(holderPub ed25519.PublicKey, keyB64 string) ([]byte, *apiError) {
	if strings.TrimSpace(keyB64) == "" {
		if holderPub != nil && s.cfg.RequireHolderPQ {
			return nil, &apiError{errCodeHolderPQKeyRequired,
				"this issuer requires holder_mldsa44_public_key_b64 (an ML-DSA-44 public key) alongside holder_public_key_b64"}
		}
		return nil, nil
	}
	if holderPub == nil {
		return nil, &apiError{errCodeHolderPQKeyWithoutHolderKey,
			"holder_mldsa44_public_key_b64 is accepted only together with holder_public_key_b64"}
	}
	raw, err := decodeB64Tolerant(keyB64)
	if err != nil {
		return nil, &apiError{errCodeInvalidHolderPQKey, err.Error()}
	}
	if len(raw) != pq.HolderMLDSA44PublicKeySize {
		return nil, &apiError{errCodeInvalidHolderPQKey,
			fmt.Sprintf("ML-DSA-44 public key must be %d bytes, got %d", pq.HolderMLDSA44PublicKeySize, len(raw))}
	}
	if _, err := pq.ParseHolderMLDSA44PublicKey(raw); err != nil {
		return nil, &apiError{errCodeInvalidHolderPQKey, err.Error()}
	}
	return raw, nil
}

// HolderPoPMessage is the exact string a holder signs to prove it holds the
// key it declared for sessionID at the issuer issuerDID.
func HolderPoPMessage(issuerDID types.DID, sessionID string) string {
	return "personhood-holder-pop:v1:" + string(issuerDID) + ":" + sessionID
}

// checkHolderPoP verifies proofB64 (Ed25519) and pqProofB64 (ML-DSA-44)
// against the session's holder keys. A session without a holder key has
// nothing to prove. For a session with only an Ed25519 key, a missing proof
// is refused only under Config.RequireHolderPoP, a proof that is present but
// wrong is always refused, and pqProofB64 is ignored. A session that
// declared an ML-DSA-44 key must send both proofs, valid.
func (s *Server) checkHolderPoP(view SessionView, proofB64, pqProofB64 string) *apiError {
	hasPQ := len(view.HolderMLDSA44PublicKey) > 0
	if len(view.HolderPublicKey) != ed25519.PublicKeySize {
		if hasPQ {
			// /enrollment/start never creates this; refuse rather than
			// issue against half a key pair.
			return &apiError{errCodeHolderProofInvalid, "session has an ML-DSA-44 holder key without an Ed25519 holder key"}
		}
		return nil
	}
	msg := []byte(HolderPoPMessage(s.issuerDID, view.ID))
	if proofB64 == "" {
		if s.cfg.RequireHolderPoP || hasPQ {
			return &apiError{errCodeHolderProofRequired,
				"sign holder_proof_message from /enrollment/start with the holder key and send it as holder_proof_b64"}
		}
	} else {
		sig, err := decodeB64Tolerant(proofB64)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(view.HolderPublicKey, msg, sig) {
			return &apiError{errCodeHolderProofInvalid, "holder_proof_b64 is not a valid signature over holder_proof_message by the declared holder key"}
		}
	}
	if !hasPQ {
		return nil
	}
	if strings.TrimSpace(pqProofB64) == "" {
		return &apiError{errCodeHolderPQProofRequired,
			"this session declared an ML-DSA-44 holder key: sign holder_proof_message with it (FIPS 204, empty context) and send it as holder_pq_proof_b64"}
	}
	pqSig, err := decodeB64Tolerant(pqProofB64)
	if err != nil || !pq.VerifyHolderMLDSA44(view.HolderMLDSA44PublicKey, msg, pqSig) {
		return &apiError{errCodeHolderPQProofInvalid,
			"holder_pq_proof_b64 is not a valid ML-DSA-44 signature (empty context) over holder_proof_message by the declared ML-DSA-44 holder key"}
	}
	return nil
}
