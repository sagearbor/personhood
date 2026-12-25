package server

// Durable vouch storage. The social-vouching module ships in-memory stores
// only (it has no storage dependency); these keep the same records on the
// kv the holder ledger and the no-false-lockout store use, so Firestore
// (FIRESTORE_PROJECT_ID) or Redis (REDIS_URL) is selected the same way and
// memory stays the default.
//
// What survives a restart with a durable kv:
//
//   - confirmed in-person vouches, per candidate (personhood-vouch-vouches);
//   - each voucher's standing: vouches given in the period (the quota),
//     strikes, suspension, revocation, and which vouchers a revocation
//     struck (personhood-vouch-vouchers);
//   - the trust graph: members' trust and the vouches recorded for each
//     candidate (personhood-vouch-trust, personhood-vouch-graph).
//
// What does not: ceremony offers. An offer lives for minutes, between two
// phones in one room, and holds both phones' IP addresses; it stays in
// process memory. After a restart the two people show the QR again.
//
// Every record is keyed by sha256 of the DID, like the holder ledger.
// Read-modify-writes take a process mutex: atomic while the issuer runs as
// one instance, the assumption kvHolderLedger and lockoutStore make. A
// vouch is two writes (the candidate's list, then the voucher's quota); a
// crash between them leaves the vouch recorded and the quota one short,
// never a spent quota without a vouch.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	socialvouching "github.com/sagearbor/personhood/src/methods/social-vouching"
)

const (
	nsVouchVouches  = "personhood-vouch-vouches"
	nsVouchVouchers = "personhood-vouch-vouchers"
	nsVouchTrust    = "personhood-vouch-trust"
	nsVouchGraph    = "personhood-vouch-graph"
)

// vouchStoresFromEnv returns the trust graph and the in-person store:
// durable when Firestore or Redis is configured, in memory otherwise.
func vouchStoresFromEnv(seeds map[string]float64) (socialvouching.GraphStore, socialvouching.InPersonStore, error) {
	k, err := newKVFromEnv()
	if err != nil {
		return nil, nil, fmt.Errorf("server: vouch store: %w", err)
	}
	if _, mem := k.(*memKV); mem {
		return socialvouching.NewInMemoryGraphStore(seeds), socialvouching.NewInMemoryInPersonStore(), nil
	}
	return newKVGraphStore(k, seeds), newKVInPersonStore(k), nil
}

func kvGetJSON(ctx context.Context, k kv, ns, id string, dst any) (bool, error) {
	raw, found, err := k.get(ctx, ns, id)
	if err != nil || !found {
		return false, err
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return false, fmt.Errorf("server: corrupt %s record: %w", ns, err)
	}
	return true, nil
}

func kvSetJSON(ctx context.Context, k kv, ns, id string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return k.set(ctx, ns, id, b)
}

// ----------------------------------------------------------------------------
// In-person vouches and voucher standing
// ----------------------------------------------------------------------------

// kvInPersonStore is a socialvouching.InPersonStore whose vouches and
// voucher standing live in kv. Offers stay in the embedded in-memory store.
type kvInPersonStore struct {
	*socialvouching.InMemoryInPersonStore // offers only
	kv                                    kv
	mu                                    sync.Mutex
}

var _ socialvouching.InPersonStore = (*kvInPersonStore)(nil)

func newKVInPersonStore(k kv) *kvInPersonStore {
	return &kvInPersonStore{InMemoryInPersonStore: socialvouching.NewInMemoryInPersonStore(), kv: k}
}

func (s *kvInPersonStore) voucher(ctx context.Context, did string) (socialvouching.VoucherRecord, error) {
	var r socialvouching.VoucherRecord
	_, err := kvGetJSON(ctx, s.kv, nsVouchVouchers, sha256Hex(did), &r)
	return r, err
}

func (s *kvInPersonStore) putVoucher(ctx context.Context, did string, r socialvouching.VoucherRecord) error {
	return kvSetJSON(ctx, s.kv, nsVouchVouchers, sha256Hex(did), r)
}

func (s *kvInPersonStore) vouches(ctx context.Context, candidateDID string) ([]socialvouching.InPersonVouch, error) {
	var vs []socialvouching.InPersonVouch
	_, err := kvGetJSON(ctx, s.kv, nsVouchVouches, sha256Hex(candidateDID), &vs)
	return vs, err
}

func (s *kvInPersonStore) Voucher(ctx context.Context, did string) (socialvouching.VoucherRecord, error) {
	return s.voucher(ctx, did)
}

func (s *kvInPersonStore) CommitVouch(ctx context.Context, v socialvouching.InPersonVouch, maxPerPeriod int, period time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.voucher(ctx, v.CandidateDID)
	if err != nil {
		return err
	}
	if c.Revoked {
		return socialvouching.ErrCandidateRevoked
	}
	r, err := s.voucher(ctx, v.VoucherDID)
	if err != nil {
		return err
	}
	switch {
	case r.Revoked:
		return socialvouching.ErrVoucherRevoked
	case v.At.Before(r.SuspendedUntil):
		return socialvouching.ErrVoucherSuspended
	}
	have, err := s.vouches(ctx, v.CandidateDID)
	if err != nil {
		return err
	}
	for _, h := range have {
		if h.VoucherDID == v.VoucherDID {
			return socialvouching.ErrAlreadyVouched
		}
	}
	// Keep only the vouches inside the current period.
	var kept []time.Time
	for _, t := range r.VouchTimes {
		if v.At.Sub(t) < period {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxPerPeriod {
		return socialvouching.ErrQuotaExhausted
	}
	if err := kvSetJSON(ctx, s.kv, nsVouchVouches, sha256Hex(v.CandidateDID), append(have, v)); err != nil {
		return err
	}
	r.VouchTimes = append(kept, v.At)
	return s.putVoucher(ctx, v.VoucherDID, r)
}

func (s *kvInPersonStore) VouchesFor(ctx context.Context, candidateDID string) ([]socialvouching.InPersonVouch, error) {
	vs, err := s.vouches(ctx, candidateDID)
	if err != nil {
		return nil, err
	}
	if vs == nil {
		vs = []socialvouching.InPersonVouch{}
	}
	return vs, nil
}

func (s *kvInPersonStore) Penalize(ctx context.Context, candidateDID string, vouchers []string, now time.Time, suspendFor time.Duration) (map[string]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.voucher(ctx, candidateDID)
	if err != nil {
		return nil, err
	}
	if c.Revoked {
		return nil, nil
	}
	c.Revoked = true
	strikes := make(map[string]int, len(vouchers))
	for _, did := range vouchers {
		if did == candidateDID {
			continue
		}
		c.PenalizedVouchers = append(c.PenalizedVouchers, did)
	}
	// The candidate's record goes first: it lists who is struck, so a
	// crash part-way leaves strikes Reinstate can still find, and a repeat
	// report cannot strike anyone twice.
	if err := s.putVoucher(ctx, candidateDID, c); err != nil {
		return nil, err
	}
	for _, did := range c.PenalizedVouchers {
		r, err := s.voucher(ctx, did)
		if err != nil {
			return nil, err
		}
		r.Strikes++
		if until := now.Add(suspendFor * time.Duration(r.Strikes)); until.After(r.SuspendedUntil) {
			r.SuspendedUntil = until
		}
		if err := s.putVoucher(ctx, did, r); err != nil {
			return nil, err
		}
		strikes[did] = r.Strikes
	}
	return strikes, nil
}

func (s *kvInPersonStore) Reinstate(ctx context.Context, candidateDID string) (map[string]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.voucher(ctx, candidateDID)
	if err != nil {
		return nil, err
	}
	if !c.Revoked {
		return nil, nil
	}
	strikes := make(map[string]int, len(c.PenalizedVouchers))
	for _, did := range c.PenalizedVouchers {
		r, err := s.voucher(ctx, did)
		if err != nil {
			return nil, err
		}
		if r.Strikes > 0 {
			r.Strikes--
		}
		if r.Strikes == 0 {
			r.SuspendedUntil = time.Time{}
		}
		if err := s.putVoucher(ctx, did, r); err != nil {
			return nil, err
		}
		strikes[did] = r.Strikes
	}
	c.Revoked, c.PenalizedVouchers = false, nil
	return strikes, s.putVoucher(ctx, candidateDID, c)
}

// ----------------------------------------------------------------------------
// Trust graph
// ----------------------------------------------------------------------------

// trustDoc is one member's trust. Removed is a tombstone, so removing a
// configured seed sticks across restarts.
type trustDoc struct {
	Trust   float64 `json:"trust"`
	Removed bool    `json:"removed,omitempty"`
}

// kvGraphStore is a socialvouching.GraphStore on kv. Seeds come from the
// environment at every start and are not written; a stored record for the
// same id (a later Enroll, or a Remove) wins over the seed.
type kvGraphStore struct {
	kv    kv
	seeds map[string]float64
	mu    sync.Mutex
}

var _ socialvouching.GraphStore = (*kvGraphStore)(nil)

func newKVGraphStore(k kv, seeds map[string]float64) *kvGraphStore {
	cp := make(map[string]float64, len(seeds))
	for id, t := range seeds {
		cp[id] = t
	}
	return &kvGraphStore{kv: k, seeds: cp}
}

func (g *kvGraphStore) TrustOf(ctx context.Context, id string) (float64, bool, error) {
	var d trustDoc
	found, err := kvGetJSON(ctx, g.kv, nsVouchTrust, sha256Hex(id), &d)
	if err != nil {
		return 0, false, err
	}
	if found {
		if d.Removed {
			return 0, false, nil
		}
		return d.Trust, true, nil
	}
	t, ok := g.seeds[id]
	return t, ok, nil
}

func (g *kvGraphStore) RecordVouch(ctx context.Context, candidateID string, v socialvouching.Vouch) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var vs []socialvouching.Vouch
	if _, err := kvGetJSON(ctx, g.kv, nsVouchGraph, sha256Hex(candidateID), &vs); err != nil {
		return err
	}
	replaced := false
	for i := range vs {
		if vs[i].VoucherID == v.VoucherID {
			vs[i], replaced = v, true
		}
	}
	if !replaced {
		vs = append(vs, v)
	}
	return kvSetJSON(ctx, g.kv, nsVouchGraph, sha256Hex(candidateID), vs)
}

func (g *kvGraphStore) VouchesFor(ctx context.Context, candidateID string) ([]socialvouching.Vouch, error) {
	vs := []socialvouching.Vouch{}
	_, err := kvGetJSON(ctx, g.kv, nsVouchGraph, sha256Hex(candidateID), &vs)
	return vs, err
}

func (g *kvGraphStore) Enroll(ctx context.Context, id string, trust float64) error {
	return kvSetJSON(ctx, g.kv, nsVouchTrust, sha256Hex(id), trustDoc{Trust: trust})
}

func (g *kvGraphStore) Remove(ctx context.Context, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := kvSetJSON(ctx, g.kv, nsVouchTrust, sha256Hex(id), trustDoc{Removed: true}); err != nil {
		return err
	}
	return g.kv.del(ctx, nsVouchGraph, sha256Hex(id))
}
