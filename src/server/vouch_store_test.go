package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	socialvouching "github.com/sagearbor/personhood/src/methods/social-vouching"
)

// The same behaviour is asked of the module's in-memory stores and of the
// kv-backed ones, on the in-memory kv and (TestIntegration_Redis*) on a
// real Redis. "reopen" stands for an issuer restart: a new store object on
// the same backing kv.

func TestVouchStores_Memory(t *testing.T) {
	t.Run("in_person/module_in_memory", func(t *testing.T) {
		st := socialvouching.NewInMemoryInPersonStore()
		testInPersonStore(t, st, func() socialvouching.InPersonStore { return st })
	})
	t.Run("in_person/kv", func(t *testing.T) {
		k := newMemKV()
		testInPersonStore(t, newKVInPersonStore(k), func() socialvouching.InPersonStore { return newKVInPersonStore(k) })
	})
	t.Run("graph/module_in_memory", func(t *testing.T) {
		seed := "seed-" + uniqueSuffix()
		g := socialvouching.NewInMemoryGraphStore(map[string]float64{seed: 1})
		testGraphStore(t, seed, g, func() socialvouching.GraphStore { return g })
	})
	t.Run("graph/kv", func(t *testing.T) {
		k := newMemKV()
		seed := "seed-" + uniqueSuffix()
		seeds := map[string]float64{seed: 1}
		testGraphStore(t, seed, newKVGraphStore(k, seeds), func() socialvouching.GraphStore { return newKVGraphStore(k, seeds) })
	})
}

func TestIntegration_RedisVouchStores(t *testing.T) {
	k := redisKV{redisTestClient(t)}
	t.Run("in_person", func(t *testing.T) {
		testInPersonStore(t, newKVInPersonStore(k), func() socialvouching.InPersonStore { return newKVInPersonStore(redisKV{redisTestClient(t)}) })
	})
	t.Run("graph", func(t *testing.T) {
		seed := "seed-" + uniqueSuffix()
		seeds := map[string]float64{seed: 1}
		testGraphStore(t, seed, newKVGraphStore(k, seeds), func() socialvouching.GraphStore { return newKVGraphStore(redisKV{redisTestClient(t)}, seeds) })
	})
}

func testInPersonStore(t *testing.T, st socialvouching.InPersonStore, reopen func() socialvouching.InPersonStore) {
	ctx := context.Background()
	// Unique per run: a real Redis keeps earlier runs' records.
	did := func(name string) string { return "did:key:z" + name + "-" + t.Name() + "-" + uniqueSuffix() }
	v1, v2, ann, bob, cat := did("v1"), did("v2"), did("ann"), did("bob"), did("cat")
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const max, period = 2, 30 * 24 * time.Hour
	vouch := func(s socialvouching.InPersonStore, voucher, cand string, at time.Time) error {
		return s.CommitVouch(ctx, socialvouching.InPersonVouch{CandidateDID: cand, VoucherDID: voucher, VoucherAnchored: true, Weight: 1, At: at, RoundTrip: 3 * time.Second, SameNetwork: true}, max, period)
	}

	steps := []struct {
		name          string
		voucher, cand string
		at            time.Time
		want          error
	}{
		{"first vouch", v1, ann, t0, nil},
		{"same voucher, same candidate", v1, ann, t0.Add(time.Minute), socialvouching.ErrAlreadyVouched},
		{"second vouch uses the quota up", v1, bob, t0.Add(time.Hour), nil},
		{"third in the period", v1, cat, t0.Add(2 * time.Hour), socialvouching.ErrQuotaExhausted},
		{"another voucher is unaffected", v2, ann, t0.Add(time.Hour), nil},
	}
	for _, s := range steps {
		if err := vouch(st, s.voucher, s.cand, s.at); !errors.Is(err, s.want) {
			t.Fatalf("%s: err = %v, want %v", s.name, err, s.want)
		}
	}

	// Offers: the ceremony state machine's storage.
	code := "offer-" + uniqueSuffix()
	if err := st.PutOffer(ctx, socialvouching.Offer{Code: code, VoucherDID: v1, State: socialvouching.OfferOpen, CreatedAt: t0, ExpiresAt: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateOffer(ctx, code, func(o *socialvouching.Offer) error { o.State = socialvouching.OfferAccepted; return nil }); err != nil {
		t.Fatal(err)
	}
	if o, err := st.GetOffer(ctx, code); err != nil || o.State != socialvouching.OfferAccepted {
		t.Fatalf("offer after update: %+v %v", o, err)
	}
	if _, err := st.GetOffer(ctx, "no-such-offer"); !errors.Is(err, socialvouching.ErrOfferNotFound) {
		t.Fatalf("unknown offer: %v", err)
	}

	// After a restart: vouches, the quota and the evidence are still there.
	st = reopen()
	got, err := st.VouchesFor(ctx, ann)
	if err != nil || len(got) != 2 {
		t.Fatalf("vouches for ann after reopen: %v %v", got, err)
	}
	for _, v := range got {
		if !v.VoucherAnchored || !v.SameNetwork || v.RoundTrip != 3*time.Second || v.CandidateDID != ann {
			t.Fatalf("vouch lost its evidence: %+v", v)
		}
	}
	if err := vouch(st, v1, cat, t0.Add(3*time.Hour)); !errors.Is(err, socialvouching.ErrQuotaExhausted) {
		t.Fatalf("quota after reopen: %v", err)
	}
	if err := vouch(st, v1, ann, t0.Add(3*time.Hour)); !errors.Is(err, socialvouching.ErrAlreadyVouched) {
		t.Fatalf("duplicate after reopen: %v", err)
	}
	// The quota frees up when the period has passed.
	if err := vouch(st, v1, cat, t0.Add(period+time.Hour)); err != nil {
		t.Fatalf("vouch in the next period: %v", err)
	}

	// Ann is found fake: her vouchers are struck and suspended, once.
	now := t0.Add(period + 2*time.Hour)
	strikes, err := st.Penalize(ctx, ann, []string{v1, v2, ann}, now, 180*24*time.Hour)
	if err != nil || len(strikes) != 2 || strikes[v1] != 1 || strikes[v2] != 1 {
		t.Fatalf("penalize: %v %v", strikes, err)
	}
	if again, err := st.Penalize(ctx, ann, []string{v1, v2}, now, 180*24*time.Hour); err != nil || again != nil {
		t.Fatalf("penalize twice: %v %v", again, err)
	}
	st = reopen()
	rec, err := st.Voucher(ctx, v1)
	if err != nil || rec.Strikes != 1 || !rec.SuspendedUntil.Equal(now.Add(180*24*time.Hour)) || rec.Revoked {
		t.Fatalf("voucher standing after reopen: %+v %v", rec, err)
	}
	if c, _ := st.Voucher(ctx, ann); !c.Revoked || len(c.PenalizedVouchers) != 2 {
		t.Fatalf("revoked candidate after reopen: %+v", c)
	}
	if err := vouch(st, v2, bob, now.Add(time.Hour)); !errors.Is(err, socialvouching.ErrVoucherSuspended) {
		t.Fatalf("suspended voucher: %v", err)
	}
	if err := vouch(st, did("v3"), ann, now.Add(time.Hour)); !errors.Is(err, socialvouching.ErrCandidateRevoked) {
		t.Fatalf("vouch for a revoked candidate: %v", err)
	}
	if err := vouch(st, ann, bob, now.Add(time.Hour)); !errors.Is(err, socialvouching.ErrVoucherRevoked) {
		t.Fatalf("vouch by a revoked member: %v", err)
	}

	// She was honest after all: strikes taken back, suspension lifted.
	back, err := st.Reinstate(ctx, ann)
	if err != nil || back[v1] != 0 || back[v2] != 0 || len(back) != 2 {
		t.Fatalf("reinstate: %v %v", back, err)
	}
	if again, err := st.Reinstate(ctx, ann); err != nil || again != nil {
		t.Fatalf("reinstate twice: %v %v", again, err)
	}
	st = reopen()
	if rec, _ := st.Voucher(ctx, v2); rec.Strikes != 0 || !rec.SuspendedUntil.IsZero() {
		t.Fatalf("voucher after reinstate and reopen: %+v", rec)
	}
	if err := vouch(st, v2, bob, now.Add(time.Hour)); err != nil {
		t.Fatalf("voucher after reinstate: %v", err)
	}

	// Sixteen confirms race for one voucher's two vouches.
	racer := did("racer")
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 16; i++ {
		cand := did(fmt.Sprintf("racecand%d-", i)) // the clock in did can repeat in a tight loop
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := vouch(st, racer, cand, t0); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, socialvouching.ErrQuotaExhausted) {
				t.Errorf("racing vouch: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != max {
		t.Fatalf("%d racing vouches succeeded, want %d", ok, max)
	}
	if empty, err := st.VouchesFor(ctx, did("nobody")); err != nil || len(empty) != 0 {
		t.Fatalf("vouches for a stranger: %v %v", empty, err)
	}
}

func testGraphStore(t *testing.T, seed string, g socialvouching.GraphStore, reopen func() socialvouching.GraphStore) {
	ctx := context.Background()
	id := func(name string) string { return name + "-" + t.Name() + "-" + uniqueSuffix() }
	ann, bob := id("ann"), id("bob")
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	if tr, known, err := g.TrustOf(ctx, seed); err != nil || !known || tr != 1 {
		t.Fatalf("seed: %v %v %v", tr, known, err)
	}
	if _, known, _ := g.TrustOf(ctx, ann); known {
		t.Fatal("a stranger is known")
	}
	for _, v := range []socialvouching.Vouch{
		{VoucherID: seed, Weight: 1, At: at},
		{VoucherID: bob, Weight: 0.5, At: at},
		{VoucherID: seed, Weight: 0.75, At: at.Add(time.Hour)}, // a repeat overwrites
	} {
		if err := g.RecordVouch(ctx, ann, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Enroll(ctx, ann, 0.6); err != nil {
		t.Fatal(err)
	}

	g = reopen()
	vs, err := g.VouchesFor(ctx, ann)
	if err != nil || len(vs) != 2 {
		t.Fatalf("vouches after reopen: %v %v", vs, err)
	}
	for _, v := range vs {
		if v.VoucherID == seed && (v.Weight != 0.75 || !v.At.Equal(at.Add(time.Hour))) {
			t.Fatalf("repeat vouch did not overwrite: %+v", v)
		}
	}
	if tr, known, err := g.TrustOf(ctx, ann); err != nil || !known || tr != 0.6 {
		t.Fatalf("enrolled member after reopen: %v %v %v", tr, known, err)
	}

	// Removing a member, a configured seed included, sticks.
	for _, gone := range []string{ann, seed} {
		if err := g.Remove(ctx, gone); err != nil {
			t.Fatal(err)
		}
	}
	g = reopen()
	for _, gone := range []string{ann, seed} {
		if _, known, err := g.TrustOf(ctx, gone); err != nil || known {
			t.Fatalf("%s still known after Remove and reopen (%v)", gone, err)
		}
	}
	if vs, err := g.VouchesFor(ctx, ann); err != nil || len(vs) != 0 {
		t.Fatalf("vouches for a removed member: %v %v", vs, err)
	}
	// A reinstated member is enrolled again.
	if err := g.Enroll(ctx, ann, 0.3); err != nil {
		t.Fatal(err)
	}
	if tr, known, _ := reopen().TrustOf(ctx, ann); !known || tr != 0.3 {
		t.Fatalf("re-enrolled member: %v %v", tr, known)
	}
}

func TestVouchStoresFromEnv(t *testing.T) {
	t.Setenv("FIRESTORE_PROJECT_ID", "")
	t.Setenv("REDIS_URL", "")
	g, p, err := vouchStoresFromEnv(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.(*socialvouching.InMemoryGraphStore); !ok {
		t.Errorf("graph without a store configured: %T, want in-memory", g)
	}
	if _, ok := p.(*socialvouching.InMemoryInPersonStore); !ok {
		t.Errorf("in-person store without a store configured: %T, want in-memory", p)
	}

	t.Setenv("REDIS_URL", "redis://127.0.0.1:1") // never dialed by the factory
	g, p, err = vouchStoresFromEnv(map[string]float64{"seed": 1})
	if err != nil {
		t.Fatal(err)
	}
	kg, ok := g.(*kvGraphStore)
	if !ok {
		t.Fatalf("graph with REDIS_URL: %T, want *kvGraphStore", g)
	}
	if _, ok := kg.kv.(redisKV); !ok || kg.seeds["seed"] != 1 {
		t.Errorf("graph kv = %T seeds = %v", kg.kv, kg.seeds)
	}
	kp, ok := p.(*kvInPersonStore)
	if !ok {
		t.Fatalf("in-person store with REDIS_URL: %T, want *kvInPersonStore", p)
	}
	if _, ok := kp.kv.(redisKV); !ok {
		t.Errorf("in-person kv = %T", kp.kv)
	}
}

func TestBuildDependencies_VouchStoresFollowEnv(t *testing.T) {
	t.Setenv("FIRESTORE_PROJECT_ID", "")
	t.Setenv("IN_PERSON_VOUCH_ENABLED", "1")
	t.Setenv("REDIS_URL", "redis://127.0.0.1:1")
	deps, err := BuildDependencies("http://example.invalid/v1/methods/email/verify", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := deps.VouchGraph.(*kvGraphStore); !ok {
		t.Errorf("VouchGraph = %T, want *kvGraphStore", deps.VouchGraph)
	}
	if _, ok := deps.InPersonStore.(*kvInPersonStore); !ok {
		t.Errorf("InPersonStore = %T, want *kvInPersonStore", deps.InPersonStore)
	}
}

// Through the server: a vouch given before a restart still counts after
// it, for the anchor and against the voucher's quota.
func TestInPersonVouch_SurvivesRestart(t *testing.T) {
	testInPersonVouchSurvivesRestart(t, newMemKV())
}

func TestIntegration_RedisInPersonVouch_SurvivesRestart(t *testing.T) {
	testInPersonVouchSurvivesRestart(t, redisKV{redisTestClient(t)})
}

func testInPersonVouchSurvivesRestart(t *testing.T, k kv) {
	ctx := context.Background()
	withStores := func(d *Dependencies) {
		d.VouchGraph = newKVGraphStore(k, nil)
		d.InPersonStore = newKVInPersonStore(k)
	}
	first := newLockoutEnvDeps(t, nil, withStores)
	v := first.voucher(t)
	newcomer := first.person(t)
	first.vouch(t, v, newcomer)
	cand, voucher := string(newcomer.session.HolderDID), string(v.e.session.HolderDID)

	second := newLockoutEnvDeps(t, nil, withStores)
	got, err := second.srv.inPerson.AnchorVouchers(ctx, cand)
	if err != nil || len(got) != 1 || got[0] != voucher {
		t.Fatalf("anchor vouchers after a restart: %v %v, want [%s]", got, err, voucher)
	}
	rec, err := newKVInPersonStore(k).Voucher(ctx, voucher)
	if err != nil || len(rec.VouchTimes) != 1 {
		t.Fatalf("voucher quota after a restart: %+v %v", rec, err)
	}
	if vs, err := newKVGraphStore(k, nil).VouchesFor(ctx, cand); err != nil || len(vs) != 1 || vs[0].VoucherID != voucher {
		t.Fatalf("trust graph after a restart: %v %v", vs, err)
	}
}
