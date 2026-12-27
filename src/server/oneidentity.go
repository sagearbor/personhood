package server

// One person, one identity across every anchor (part of NO_FALSE_LOCKOUT).
//
// Each anchor has its own evidence of who somebody is: a face, a document, a
// holder key. Taken one at a time they gave one person several identities: a
// selfie, then a passport alone, were two nullifiers. This file ties them
// together (docs/09-one-identity.md):
//
//   - Identity map. Every face and document an anchored credential was issued
//     on points at one canonical nullifier commitment, create-only.
//   - One wallet, one identity. A holder key that holds an anchored identity
//     keeps it, whatever it proves later. A key that only held an email or
//     phone credential gets that credential revoked when it is anchored.
//   - One face list. No anchor gives a NEW identity until the selfie check
//     has compared the person with everyone enrolled. A match pauses the
//     enrollment until it is settled: "it's me" (recovery), or "not me"
//     shown by in-person vouchers or a manual review. A document alone does
//     not settle it: one person can own a passport as easily as a twin can.
//
// Nothing here refuses for good: every pause names the ways on.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/sagearbor/personhood/pkg/types"
	fuzzyextractorselfie "github.com/sagearbor/personhood/src/methods/fuzzy-extractor-selfie"
	socialvouching "github.com/sagearbor/personhood/src/methods/social-vouching"
)

const (
	nsIdentityCanonical = "personhood-identity-canonical"
	nsWalletIdentity    = "personhood-wallet-identity"
	nsFaceClaims        = "personhood-face-claims"
)

// canonicalDoc points evidence (a nullifier commitment) or a wallet (a
// holder DID) at the identity it belongs to.
type canonicalDoc struct {
	Commitment string    `json:"commitment"`
	At         time.Time `json:"at"`
}

func (l *lockoutStore) pointer(ctx context.Context, ns, key string) (string, error) {
	var d canonicalDoc
	_, err := l.getJSON(ctx, ns, sha256Hex(key), &d)
	return d.Commitment, err
}

// claimPointer points key at commitment unless it already points somewhere,
// and returns where it points afterwards.
func (l *lockoutStore) claimPointer(ctx context.Context, ns, key, commitment string, at time.Time) (string, error) {
	b, err := json.Marshal(canonicalDoc{Commitment: commitment, At: at})
	if err != nil {
		return "", err
	}
	created, err := l.kv.create(ctx, ns, sha256Hex(key), b)
	if err != nil || created {
		return commitment, err
	}
	return l.pointer(ctx, ns, key)
}

// canonicalOf is the identity evidence c belongs to; c itself when it is not
// in the map.
func (l *lockoutStore) canonicalOf(ctx context.Context, c string) (string, error) {
	p, err := l.pointer(ctx, nsIdentityCanonical, c)
	if err != nil || p == "" {
		return c, err
	}
	return p, nil
}

// identityPlan is what an issuance will bind to. It is computed before
// anything is written and committed only once every check has passed.
type identityPlan struct {
	binding *types.NullifierBinding
	// evidence are the face and document commitments to tie to binding.
	evidence []string
	// unowned is the evidence no identity had when the plan was made.
	// Evidence that belongs to another identity stays there.
	unowned  []string
	anchored bool
	// walletHeld: the holder key already had this anchored identity.
	walletHeld bool
}

func hasHolderKey(view SessionView) bool {
	return strings.HasPrefix(string(view.HolderDID), "did:key:")
}

// sessionAnchored reports whether the session verified any anchor, and
// whether one of them needs the face check first. A selfie is that check;
// an in-person vouch already requires it; an operator review stands in for
// it (a person who cannot take a selfie).
func (s *Server) sessionAnchored(view SessionView) (anchored, needsFace bool) {
	for _, vm := range view.VerifiedMethods {
		m, ok := s.registry.Get(vm.MethodID)
		if !ok || m.Metadata().Type != types.MethodTypeAnchor {
			continue
		}
		anchored = true
		if !isSelfieMethod(vm.MethodID) && vm.MethodID != socialvouching.InPersonMethodID && vm.MethodID != OperatorReviewMethodID {
			needsFace = true
		}
	}
	return anchored, needsFace
}

func bindingWith(commitment string) *types.NullifierBinding {
	return &types.NullifierBinding{Commitment: commitment, Curve: "bn254", Scheme: "pedersen-v1"}
}

// documentCommitment is the commitment of the session's document seed, or ""
// when it has no document or the document was never seen. It creates nothing.
func (s *Server) documentCommitment(ctx context.Context, view SessionView) (string, error) {
	key := view.IdentifierKeys[identifierKindDocument]
	if key == "" || s.identifiers == nil {
		return "", nil
	}
	seed, found, err := s.identifiers.Lookup(ctx, key)
	if err != nil || !found {
		return "", err
	}
	return NullifierBindingForIdentifierSeed(seed).Commitment, nil
}

// checkOneIdentity runs before any seed is created. It returns the wallet's
// anchored identity ("" for none) and, when issuing now could give one
// person a second identity, the pause with its next steps.
func (s *Server) checkOneIdentity(ctx context.Context, view SessionView, proved bool) (string, *limitError, error) {
	anchored, needsFace := s.sessionAnchored(view)
	wallet := ""
	if hasHolderKey(view) {
		var err error
		if wallet, err = s.lockout.pointer(ctx, nsWalletIdentity, string(view.HolderDID)); err != nil {
			return "", nil, err
		}
		// Tying evidence to a wallet needs the wallet's key: a public key
		// alone must not attach a stranger's face to its owner's identity.
		if (anchored || wallet != "") && !proved {
			return "", &limitError{
				status: http.StatusForbidden, code: errCodeHolderProofRequired,
				message: "sign holder_proof_message from /enrollment/start with the holder key and send it as holder_proof_b64",
			}, nil
		}
	}
	if wallet != "" || !needsFace || selfieCommitment(view.VerifiedMethods) != "" || hasVerified(view, OperatorReviewMethodID) {
		return wallet, nil, nil
	}
	// No selfie result. Evidence already tied to an identity re-issues that
	// identity, which makes nobody new.
	docNB, err := s.documentCommitment(ctx, view)
	if err != nil {
		return "", nil, err
	}
	if docNB != "" {
		known, err := s.lockout.pointer(ctx, nsIdentityCanonical, docNB)
		if err != nil || known != "" {
			return "", nil, err
		}
	}
	if _, ok := s.registry.Get(fuzzyextractorselfie.MethodID); !ok {
		return "", nil, nil // this issuer has no face list to check against
	}
	fm, found, err := s.lockout.faceMatch(ctx, view.ID)
	if err != nil {
		return "", nil, err
	}
	review := s.reviewStep(ReviewFaceMatch)
	switch {
	case !found:
		return "", &limitError{
			status: http.StatusConflict, code: "face_check_required",
			message: "one more step: take the selfie check in this session, so nobody is counted twice",
			next: append([]nextStep{{Action: "selfie", Endpoint: "/v1/methods/" + fuzzyextractorselfie.MethodID + "/begin", Methods: s.selfieMethods(),
				Description: "Take the selfie check in this session, then ask for the credential again."}}, s.reviewStep(ReviewNoSelfie)...),
		}, nil
	case !fm.Declined:
		return "", &limitError{
			status: http.StatusConflict, code: "face_match_unresolved",
			message: "this face looks like someone who is already enrolled; say whether that is you before continuing",
			next:    s.faceMatchOptions().Options,
		}, nil
	case !hasVerified(view, socialvouching.InPersonMethodID):
		var next []nextStep
		if s.inPerson != nil {
			next = append(next, nextStep{Action: "vouchers", Endpoint: "/v1/methods/in-person-vouch/accept",
				Description: "People who know you both vouch for you in person, then ask for the credential again."})
		}
		return "", &limitError{
			status: http.StatusConflict, code: "distinct_person_unproven",
			message: "a document alone cannot show that you and the enrolled person are two people; in-person vouchers or a manual review can",
			next:    append(next, review...),
		}, nil
	}
	return "", nil, nil
}

func (s *Server) selfieMethods() []string {
	var out []string
	for _, m := range s.registry.List() {
		if id := m.Metadata().ID; isSelfieMethod(id) {
			out = append(out, id)
		}
	}
	return out
}

// planIdentity picks the identity the credential carries. own is the binding
// the session's evidence gives by itself. Order: the wallet's identity, then
// the face's, then the document's (the same passport with a face the selfie
// check failed to recognise is still the same person), then own.
func (s *Server) planIdentity(ctx context.Context, view SessionView, own *types.NullifierBinding, wallet string) (identityPlan, error) {
	anchored, _ := s.sessionAnchored(view)
	p := identityPlan{binding: own, anchored: anchored, walletHeld: wallet != ""}
	if anchored {
		if bio := selfieCommitment(view.VerifiedMethods); bio != "" {
			p.evidence = append(p.evidence, NullifierBindingForBiometricCommitment(bio).Commitment)
		}
		if view.IdentifierKeys[identifierKindDocument] != "" && s.identifiers != nil {
			// The checks have passed, so a new document may get its seed.
			seed, err := resolveIdentifierSeed(ctx, s.identifiers, view.IdentifierKeys)
			if err != nil {
				return p, err
			}
			p.evidence = append(p.evidence, NullifierBindingForIdentifierSeed(seed).Commitment)
		}
	}
	found := wallet
	for _, e := range p.evidence {
		c, err := s.lockout.pointer(ctx, nsIdentityCanonical, e)
		if err != nil {
			return p, err
		}
		if c == "" {
			p.unowned = append(p.unowned, e)
			// Issued before the identity map existed.
			if _, known, err := s.lockout.holderOf(ctx, identityKeyNullifier(e)); err != nil {
				return p, err
			} else if known {
				c = e
			}
		}
		if found == "" {
			found = c
		}
	}
	if found != "" {
		p.binding = bindingWith(found)
		return p, nil
	}
	if own != nil {
		c, err := s.lockout.canonicalOf(ctx, own.Commitment)
		if err != nil {
			return p, err
		}
		p.binding = bindingWith(c)
	}
	return p, nil
}

var errIdentityRace = errors.New("another enrollment with the same evidence finished first")

// commitIdentity writes the plan. Of two enrollments racing on one wallet,
// face or document, the second either agrees with the first or gets
// errIdentityRace having written nothing, and picks up the winner on a
// retry. mu covers one issuer process, like every read-modify-write here;
// the writes themselves are create-only.
func (s *Server) commitIdentity(ctx context.Context, view SessionView, p identityPlan) error {
	if !p.anchored || p.binding == nil {
		return nil
	}
	l, now, c := s.lockout, s.nowFunc(), p.binding.Commitment
	type claim struct{ ns, key string }
	var claims []claim
	for _, e := range append(p.unowned, c) {
		claims = append(claims, claim{nsIdentityCanonical, e})
	}
	if hasHolderKey(view) {
		claims = append(claims, claim{nsWalletIdentity, string(view.HolderDID)})
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range claims {
		if had, err := l.pointer(ctx, k.ns, k.key); err != nil {
			return err
		} else if had != "" && had != c {
			return errIdentityRace
		}
	}
	for _, k := range claims {
		if got, err := l.claimPointer(ctx, k.ns, k.key, c, now); err != nil {
			return err
		} else if got != c {
			return errIdentityRace
		}
	}
	return nil
}

// retireOtherIdentities revokes what this wallet was issued under any other
// identity (the email credential it had before it was anchored), so a
// wallet never holds two.
func (s *Server) retireOtherIdentities(ctx context.Context, view SessionView, p identityPlan) error {
	if !p.anchored || p.binding == nil || !hasHolderKey(view) {
		return nil
	}
	recs, err := s.holders.Issuances(ctx, view.HolderDID)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if len(r.NullifierCommitments) > 0 && r.NullifierCommitments[0] == p.binding.Commitment {
			continue
		}
		if _, _, err := s.revocations.Revoke(ctx, r.CredentialID); err != nil && !errors.Is(err, ErrCredentialNotFound) {
			return err
		}
	}
	return nil
}

// recordFaceClaim remembers which key enrolled a face, so a person who took
// the selfie and stopped before the credential can carry on later.
func (s *Server) recordFaceClaim(ctx context.Context, sess SessionView, commitment string) error {
	if commitment == "" || !hasHolderKey(sess) {
		return nil
	}
	_, err := s.lockout.claimPointer(ctx, nsFaceClaims, commitment, string(sess.HolderDID), s.nowFunc())
	return err
}

// ownFace reports whether the enrolled face belongs to sess's own key.
func (s *Server) ownFace(ctx context.Context, sess SessionView, face string) (bool, error) {
	if !hasHolderKey(sess) {
		return false, nil
	}
	nb := NullifierBindingForBiometricCommitment(face).Commitment
	holder, known, err := s.lockout.holderOf(ctx, identityKeyNullifier(nb))
	if err != nil {
		return false, err
	}
	if known && holder == sess.HolderDID {
		return true, nil
	}
	wallet, err := s.lockout.pointer(ctx, nsWalletIdentity, string(sess.HolderDID))
	if err != nil {
		return false, err
	}
	if wallet != "" {
		c, err := s.lockout.canonicalOf(ctx, nb)
		return c == wallet, err
	}
	if known {
		return false, nil
	}
	claimed, err := s.lockout.pointer(ctx, nsFaceClaims, face)
	return claimed == string(sess.HolderDID), err
}
