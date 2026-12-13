package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/sagearbor/personhood/pkg/firestoreclient"
	"github.com/sagearbor/personhood/pkg/redisclient"
	"github.com/sagearbor/personhood/pkg/types"
)

// ErrSessionNotFound is returned by SessionStore.Get when the requested
// session does not exist or has expired.
var ErrSessionNotFound = errors.New("server: session not found or expired")

// ErrSessionAlreadyIssued is returned when an issue-credential call is made
// on a session that already produced a credential. Sessions are single-use
// from the credential issuance side; clients must start a new session to
// reissue.
var ErrSessionAlreadyIssued = errors.New("server: session already issued a credential")

// SessionStore is the interface the server uses to persist per-enrollment
// state between /enrollment/start and /credentials/issue.
//
// InMemorySessionStore (this file) is the default, single-process backend.
// RedisSessionStore (session_redis.go) is selected instead when REDIS_URL is
// set (see NewSessionStoreFromEnv), so sessions survive process restarts and
// are shared across horizontally scaled issuer replicas.
//
// Every method returns SessionView, a plain, JSON-friendly value — never a
// mutable pointer — so both backends can share one call-site contract in
// handlers.go regardless of whether "the session" lives in a process-local
// map or a remote store.
//
// Implementations MUST be safe for concurrent use.
type SessionStore interface {
	// Create makes a fresh session bound to holderPublicKey (nil if the
	// client supplied none) and returns its view. holderMLDSA44PublicKey is
	// the holder's raw ML-DSA-44 public key, nil if none was declared (the
	// handler validates it; the store only keeps it). now is the creation
	// timestamp; the returned ExpiresAt is now plus the store's configured
	// TTL.
	Create(holderPublicKey ed25519.PublicKey, holderMLDSA44PublicKey []byte, now time.Time) (SessionView, error)

	// Get returns the current view of the session with the given ID, or
	// ErrSessionNotFound if it does not exist or has expired.
	Get(id string) (SessionView, error)

	// RecordMethodResult appends a successful MethodResult to the session as
	// a frozen VerifiedMethod entry. metadata supplies the strength +
	// freshness fields the credential needs.
	//
	// If metadata.Type is MethodTypeAnchor, the session's AnchorMethodID is
	// set (or replaced) so the next issuance call can record it on the
	// credential. Returns an error if result.Success is false, or
	// ErrSessionAlreadyIssued if the session already issued a credential.
	RecordMethodResult(sessionID string, result types.MethodResult, metadata types.MethodMetadata) error

	// MarkIssued stamps the session with the credential ID it produced,
	// blocking future RecordMethodResult / issue calls. Returns
	// ErrSessionAlreadyIssued if already marked.
	MarkIssued(sessionID, credentialID string) error

	// SetIdentifierKey records the keyed hash (see identifierKeyer) of an
	// identifier this session proved control of, under its kind ("email" or
	// "phone"). A later key of the same kind replaces the earlier one, the
	// same way a re-run ceremony replaces its VerifiedMethod. The raw
	// identifier never reaches the store. Returns ErrSessionAlreadyIssued
	// once the session has issued.
	SetIdentifierKey(sessionID, kind, key string) error
}

// SessionView is the lockless, JSON-friendly snapshot every SessionStore
// method returns. Mutating its fields has no effect on the underlying store.
type SessionView struct {
	ID        string    `json:"id"`
	HolderDID types.DID `json:"holder_did"`
	// HolderPublicKey is the client-supplied Ed25519 public key backing
	// HolderDID (nil when the client did not supply one). Marshals as
	// standard base64 under holder_public_key_b64; omitted entirely when nil.
	HolderPublicKey ed25519.PublicKey `json:"holder_public_key_b64,omitempty"`
	// HolderMLDSA44PublicKey is the holder's raw ML-DSA-44 public key,
	// declared next to HolderPublicKey (nil when none was declared). A
	// session with one must prove possession of both keys at issuance (see
	// holderpop.go). Marshals as standard base64; omitted when nil.
	HolderMLDSA44PublicKey []byte                 `json:"holder_mldsa44_public_key_b64,omitempty"`
	CreatedAt              time.Time              `json:"created_at"`
	ExpiresAt              time.Time              `json:"expires_at"`
	VerifiedMethods        []types.VerifiedMethod `json:"verified_methods"`
	AnchorMethodID         *string                `json:"anchor_method_id,omitempty"`
	IssuedCredentialID     string                 `json:"issued_credential_id,omitempty"`
	// IdentifierKeys maps identifier kind ("email", "phone") to the keyed
	// hash of the identifier verified in this session. Server-internal:
	// json:"-" keeps it out of every API response (the stores persist it
	// through sessionRecord).
	IdentifierKeys map[string]string `json:"-"`
}

// NewSessionStoreFromEnv returns a FirestoreSessionStore when
// FIRESTORE_PROJECT_ID is set, a RedisSessionStore when REDIS_URL is set (and
// FIRESTORE_PROJECT_ID is not), or an InMemorySessionStore (the default)
// otherwise. This mirrors the env-aware factory pattern already used for
// delivery (email.NewSenderFromEnv, sms.NewSenderFromEnv): the in-memory
// backend needs no configuration and stays the default so existing
// single-process deployments (including round-1) are unaffected; setting
// either FIRESTORE_PROJECT_ID or REDIS_URL is opt-in. FIRESTORE_PROJECT_ID
// takes priority when both are set — a deployment migrating from Redis to
// Firestore should not have to unset REDIS_URL first.
func NewSessionStoreFromEnv(ttl time.Duration) (SessionStore, error) {
	if projectID := os.Getenv("FIRESTORE_PROJECT_ID"); projectID != "" {
		client, err := firestoreclient.New(projectID)
		if err != nil {
			return nil, fmt.Errorf("server: FIRESTORE_PROJECT_ID: %w", err)
		}
		return NewFirestoreSessionStore(client, ttl), nil
	}
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		return NewInMemorySessionStore(ttl), nil
	}
	client, err := redisclient.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("server: REDIS_URL: %w", err)
	}
	return NewRedisSessionStore(client, ttl), nil
}

// ----------------------------------------------------------------------------
// InMemorySessionStore
// ----------------------------------------------------------------------------

// session is the per-enrollment state InMemorySessionStore tracks in process
// memory. All mutations MUST go through InMemorySessionStore's methods,
// which take the per-session lock.
type session struct {
	id                 string
	holderDID          types.DID
	holderPublicKey    ed25519.PublicKey
	holderMLDSA44Key   []byte
	createdAt          time.Time
	expiresAt          time.Time
	verifiedMethods    []types.VerifiedMethod
	anchorMethodID     *string
	issuedCredentialID string
	identifierKeys     map[string]string

	mu sync.Mutex
}

func (sess *session) view() SessionView {
	sess.mu.Lock()
	defer sess.mu.Unlock()

	methodsCopy := make([]types.VerifiedMethod, len(sess.verifiedMethods))
	copy(methodsCopy, sess.verifiedMethods)

	var anchor *string
	if sess.anchorMethodID != nil {
		v := *sess.anchorMethodID
		anchor = &v
	}

	var holderPub ed25519.PublicKey
	if len(sess.holderPublicKey) == ed25519.PublicKeySize {
		holderPub = append(ed25519.PublicKey(nil), sess.holderPublicKey...)
	}

	return SessionView{
		ID:                     sess.id,
		HolderDID:              sess.holderDID,
		HolderPublicKey:        holderPub,
		HolderMLDSA44PublicKey: copyBytes(sess.holderMLDSA44Key),
		CreatedAt:              sess.createdAt,
		ExpiresAt:              sess.expiresAt,
		VerifiedMethods:        methodsCopy,
		AnchorMethodID:         anchor,
		IssuedCredentialID:     sess.issuedCredentialID,
		IdentifierKeys:         copyStringMap(sess.identifierKeys),
	}
}

// InMemorySessionStore is the in-process catalogue of active enrollment
// sessions. Safe for concurrent use. Expired entries are evicted lazily on
// Get. Scoped to one process — see NewSessionStoreFromEnv for the
// Redis-backed alternative used when horizontally scaling.
type InMemorySessionStore struct {
	ttl time.Duration

	mu       sync.RWMutex
	sessions map[string]*session
}

// NewInMemorySessionStore constructs an InMemorySessionStore with the given
// session TTL.
func NewInMemorySessionStore(ttl time.Duration) *InMemorySessionStore {
	if ttl <= 0 {
		ttl = time.Hour
	}
	return &InMemorySessionStore{
		ttl:      ttl,
		sessions: make(map[string]*session),
	}
}

// Create implements SessionStore.
func (s *InMemorySessionStore) Create(holderPublicKey ed25519.PublicKey, holderMLDSA44PublicKey []byte, now time.Time) (SessionView, error) {
	id, err := randomSessionID()
	if err != nil {
		return SessionView{}, err
	}
	holderDID := HolderDIDForSession(id, holderPublicKey)
	var pubCopy ed25519.PublicKey
	if len(holderPublicKey) == ed25519.PublicKeySize {
		pubCopy = append(ed25519.PublicKey(nil), holderPublicKey...)
	}
	sess := &session{
		id:               id,
		holderDID:        holderDID,
		holderPublicKey:  pubCopy,
		holderMLDSA44Key: copyBytes(holderMLDSA44PublicKey),
		createdAt:        now,
		expiresAt:        now.Add(s.ttl),
	}
	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()
	return sess.view(), nil
}

// get returns the live *session for id, or ErrSessionNotFound.
func (s *InMemorySessionStore) get(id string) (*session, error) {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrSessionNotFound
	}
	if time.Now().After(sess.expiresAt) {
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	return sess, nil
}

// Get implements SessionStore.
func (s *InMemorySessionStore) Get(id string) (SessionView, error) {
	sess, err := s.get(id)
	if err != nil {
		return SessionView{}, err
	}
	return sess.view(), nil
}

// RecordMethodResult implements SessionStore.
func (s *InMemorySessionStore) RecordMethodResult(sessionID string, result types.MethodResult, metadata types.MethodMetadata) error {
	if !result.Success {
		return errors.New("server: cannot record a failed MethodResult")
	}
	sess, err := s.get(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.issuedCredentialID != "" {
		return ErrSessionAlreadyIssued
	}

	// Replace any previous entry for the same method ID rather than appending
	// duplicates; a user who re-runs a ceremony should overwrite, not stack.
	replaced := false
	for i, vm := range sess.verifiedMethods {
		if vm.MethodID == result.MethodID {
			sess.verifiedMethods[i] = types.VerifiedMethod{
				MethodID:          result.MethodID,
				Strength:          types.EffectiveStrength(metadata, result),
				VerifiedAt:        result.VerifiedAt,
				FreshnessLifetime: metadata.FreshnessLifetime,
				AttestationDigest: result.AttestationDigest,
			}
			replaced = true
			break
		}
	}
	if !replaced {
		sess.verifiedMethods = append(sess.verifiedMethods, types.VerifiedMethod{
			MethodID:          result.MethodID,
			Strength:          types.EffectiveStrength(metadata, result),
			VerifiedAt:        result.VerifiedAt,
			FreshnessLifetime: metadata.FreshnessLifetime,
			AttestationDigest: result.AttestationDigest,
		})
	}

	if metadata.Type == types.MethodTypeAnchor {
		id := result.MethodID
		sess.anchorMethodID = &id
	}
	return nil
}

// MarkIssued implements SessionStore.
func (s *InMemorySessionStore) MarkIssued(sessionID, credentialID string) error {
	sess, err := s.get(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.issuedCredentialID != "" {
		return ErrSessionAlreadyIssued
	}
	sess.issuedCredentialID = credentialID
	return nil
}

// SetIdentifierKey implements SessionStore.
func (s *InMemorySessionStore) SetIdentifierKey(sessionID, kind, key string) error {
	sess, err := s.get(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.issuedCredentialID != "" {
		return ErrSessionAlreadyIssued
	}
	if sess.identifierKeys == nil {
		sess.identifierKeys = map[string]string{}
	}
	sess.identifierKeys[kind] = key
	return nil
}

// copyBytes returns a copy of b, or nil when b is empty.
func copyBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return append([]byte(nil), b...)
}

// copyStringMap returns a copy of m, or nil when m is empty.
func copyStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// validSessionID reports whether id has the shape randomSessionID produces:
// 43 base64url characters. Stores check it before touching their backend.
func validSessionID(id string) bool {
	if len(id) != 43 {
		return false
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// randomSessionID returns a 32-byte base64url (no padding) random string.
func randomSessionID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
