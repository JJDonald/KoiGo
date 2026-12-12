package command

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/store"
)

// TestV033_R01_AdmitReverifiesCurrentPolicyTightening reproduces Astra R01 directly:
// Prepare under Policy 1 (AllowedBackends=[beA,beB]), then hand the old PreparedPlan to a second
// Admitter whose TelegramAuthorizer tightened AllowedBackends=[beA] (without mutating SQLite grant revision).
// Verifies whole-plan rejection, zero dials on A and B, zero new tasks, and zero added quota,
// plus mode, thread, duration, node-cap, and non-blocking policy fingerprint tightening.
func TestV033_R01_AdmitReverifiesCurrentPolicyTightening(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, func(pol *access.TelegramPolicy) {
		pol.AllowSubscriptionImport = true
	})
	actorA := dmActor(m09UserAUID)

	fiveNodes := []byte(`dns:
  nameserver:
    - "9.9.9.9"
proxies:
  - name: "HK Alpha 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "p1"
  - name: "HK Relay 1"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "p2"
  - name: "HK Alpha 2"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "p3"
`)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fiveNodes)
	}))
	defer srv.Close()

	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := &countableLoopbackReader{
		svc:             impSvc,
		httpClient:      srv.Client(),
		routeHostToBase: map[string]string{"sub.example.invalid": srv.URL},
	}

	// Prepare dual-backend plan under Policy 1 (allows beA, beB, beC) with `/speed_ab?d=7&t=2 https://sub.example.invalid/feed Alpha Relay`
	// -> keeps 2 nodes (HK Alpha 1, HK Alpha 2), 4 node units / 56 work units!
	rp := h.resolver.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/speed_ab?d=7&t=2 https://sub.example.invalid/feed Alpha Relay",
	})
	if rp.Status() != StatusCandidateReady {
		t.Fatalf("Resolve failed: %+v", rp.Preview())
	}
	pp := h.resolver.Prepare(ctx, PrepareInput{
		Plan:   rp,
		Actor:  actorA,
		Reader: reader,
	})
	if pp.Status() != StatusReady {
		t.Fatalf("Prepare failed: %+v", pp.Preview())
	}

	// Baseline submit under Policy 1 succeeds with 4/56 quota.
	res1, err := h.admitter.Admit(ctx, AdmitPlanInput{
		Prepared:       pp,
		Actor:          actorA,
		IdempotencyKey: "r01-baseline-01",
	})
	if err != nil {
		t.Fatalf("baseline Admit failed: %v", err)
	}
	snap1 := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, res1.Task.ID, 5*time.Second)
	if snap1.Status != store.TaskSucceeded || res1.TotalNodeUnits != 4 || res1.TotalWorkUnits != 56 {
		t.Fatalf("unexpected baseline result: status=%s nodes=%d work=%d", snap1.Status, res1.TotalNodeUnits, res1.TotalWorkUnits)
	}
	dialsA1, dialsB1 := h.beA.dialCount(), h.beB.dialCount()
	utcDay := time.Now().UTC().Format("2006-01-02")

	basePol := access.TelegramPolicy{
		AllowedBackends:         []string{"beA", "beB", "beC"},
		AllowedModes:            []string{"ping", "speed"},
		MaxConcurrency:          3,
		MaxQueueDepth:           6,
		MaxNodesPerTask:         50,
		DailyNodeUnitLimit:      200,
		DailyWorkLimit:          2000,
		MaxDownloadDurationS:    30,
		MaxDownloadThreads:      8,
		AllowSubscriptionImport: true,
	}

	cases := []struct {
		name      string
		mutate    func(*access.TelegramPolicy)
		wantErrIs error
		wantDiag  string
	}{
		{
			name: "tighten_allowed_backends_to_beA_only",
			mutate: func(p *access.TelegramPolicy) {
				p.AllowedBackends = []string{"beA"}
			},
			wantErrIs: store.ErrAuthDenied,
			wantDiag:  "backend_unauthorized_by_current_policy",
		},
		{
			name: "tighten_allowed_modes_to_ping_only",
			mutate: func(p *access.TelegramPolicy) {
				p.AllowedModes = []string{"ping"}
			},
			wantErrIs: store.ErrAuthDenied,
			wantDiag:  "mode_unauthorized_by_current_policy",
		},
		{
			name: "tighten_max_download_threads_to_1",
			mutate: func(p *access.TelegramPolicy) {
				p.MaxDownloadThreads = 1
			},
			wantErrIs: store.ErrAuthDenied,
			wantDiag:  "threads_exceeds_current_policy_limit",
		},
		{
			name: "tighten_max_download_duration_to_5",
			mutate: func(p *access.TelegramPolicy) {
				p.MaxDownloadDurationS = 5
			},
			wantErrIs: store.ErrAuthDenied,
			wantDiag:  "duration_exceeds_current_policy_limit",
		},
		{
			name: "tighten_max_nodes_per_task_to_1",
			mutate: func(p *access.TelegramPolicy) {
				p.MaxNodesPerTask = 1
			},
			wantErrIs: ErrPlanStale,
			wantDiag:  "filtered_node_limit_exceeded",
		},
		{
			name: "disable_subscription_import",
			mutate: func(p *access.TelegramPolicy) {
				p.AllowSubscriptionImport = false
			},
			wantErrIs: store.ErrAuthDenied,
			wantDiag:  "subscription_import_forbidden_by_current_policy",
		},
		{
			name: "policy_fingerprint_drift_even_within_limits",
			mutate: func(p *access.TelegramPolicy) {
				p.DailyWorkLimit = 1500
			},
			wantErrIs: ErrPlanStale,
			wantDiag:  "policy_changed_plan_stale",
		},
	}

	idemSec := []byte("0123456789abcdef0123456789abcdef")
	admitPol := AdmitPolicy{
		ApprovedPingURLs:     []string{"https://ping.example.invalid/generate_204"},
		ApprovedSTUNURLs:     []string{"stun://stun.example.invalid:3478"},
		ApprovedDownloadURLs: []string{"https://dl.example.invalid/from-speedfiles.bin", "https://dl.example.invalid/beA-fixed.bin", "https://dl.example.invalid/beB-default.bin"},
		AllowDynamicAll:      true,
		DefaultPingURL:       "https://ping.example.invalid/generate_204",
		DefaultDownloadURL:   "https://dl.example.invalid/beB-default.bin",
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol2 := basePol
			tc.mutate(&pol2)
			tgAuth2, err := access.NewTelegramAuthorizer(h.st, h.keys, pol2)
			if err != nil {
				t.Fatal(err)
			}
			// Verify live check reflects tightened policy (DB grant revision untouched).
			sub2, err := tgAuth2.ResolveSubject(ctx, actorA, time.Time{})
			if err != nil || !sub2.Exists {
				t.Fatalf("ResolveSubject under pol2 failed: %v", err)
			}
			if tc.name == "tighten_allowed_backends_to_beA_only" {
				if !sub2.Principal.CanAccessBackend("beA") || sub2.Principal.CanAccessBackend("beB") {
					t.Fatalf("expected CanAccessBackend(beA)=true, CanAccessBackend(beB)=false")
				}
			}

			admitter2, err := NewAdmitter(h.catalog, tgAuth2, h.keys, h.sched, h.st, idemSec, admitPol)
			if err != nil {
				t.Fatal(err)
			}
			res, err := admitter2.Admit(ctx, AdmitPlanInput{
				Prepared:       pp,
				Actor:          actorA,
				IdempotencyKey: "r01-tight-" + tc.name,
			})
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("%s: got err=%v, want %v (diags=%+v)", tc.name, err, tc.wantErrIs, res.Diagnostics)
			}
			if !hasDiagCode(res.Diagnostics, tc.wantDiag) {
				t.Fatalf("%s: missing expected diag %q in %+v", tc.name, tc.wantDiag, res.Diagnostics)
			}
			// ZERO additional dials to either beA or beB, ZERO added quota!
			if h.beA.dialCount() != dialsA1 || h.beB.dialCount() != dialsB1 {
				t.Fatalf("%s: tightened policy must reject whole plan with 0 new dials; got A=%d->%d B=%d->%d",
					tc.name, dialsA1, h.beA.dialCount(), dialsB1, h.beB.dialCount())
			}
			qd, err := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, utcDay)
			if err != nil {
				t.Fatal(err)
			}
			if qd.NodesUsed != 4 || qd.NodesReserved != 0 || qd.WorkUsed != 56 || qd.WorkReserved != 0 {
				t.Fatalf("%s: rejected plan must leave quota untouched at 4/56 (0 reserved), got %+v", tc.name, qd)
			}
		})
	}
}

// TestV033_R02_PreReadyCompilationAndDriftRejection verifies Astra R02:
//  1. PreparedPlan.Preview() compiled BEFORE StatusReady matches Admit UnitPlans and actual signed wire packets 1:1
//     (including fixed download URL override on beA, speedFiles on beB, ConfiguredDNSCount vs effective DNSCount).
//  2. Policy/backend config drift after Prepare causes ErrPlanStale (never silent re-interpretation).
//  3. Uncompiled PreparedPlan whose preview diverges from live BackendSpec is rejected at Admit with ErrPlanStale.
func TestV033_R02_PreReadyCompilationAndDriftRejection(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, nil)
	actorA := dmActor(m09UserAUID)
	docYAML := threeSampleNodesYAML()

	// 1. Speed plan with fixed download URL on beA + speedFiles on template + DNS injection disabled (1/2) and enabled (2/3).
	ppSpeed := prepareDocPlan(t, h, actorA, "/speed_ab ×", docYAML)
	pvSpeed := ppSpeed.Preview()
	if pvSpeed.Status != StatusReady {
		t.Fatalf("expected StatusReady, got %s", pvSpeed.Status)
	}
	if len(pvSpeed.Backends.Selected) != 2 || len(pvSpeed.UnitPlans) != 2 {
		t.Fatalf("compiled preview must carry 2 selected backends and 2 UnitPlans: %+v", pvSpeed)
	}
	// BEFORE Admit, preview MUST already show beA=backend_fixed_url (NOT speed_files_pool!) and beB=speed_files_pool!
	if pvSpeed.Backends.Selected[0].DownloadTargetKind != "backend_fixed_url" || pvSpeed.UnitPlans[0].DownloadTargetKind != "backend_fixed_url" {
		t.Fatalf("R02: beA preview MUST reflect backend_fixed_url before Admit: sel=%+v unit=%+v", pvSpeed.Backends.Selected[0], pvSpeed.UnitPlans[0])
	}
	if pvSpeed.Backends.Selected[1].DownloadTargetKind != "speed_files_pool" || pvSpeed.UnitPlans[1].DownloadTargetKind != "speed_files_pool" {
		t.Fatalf("R02: beB preview MUST reflect speed_files_pool before Admit: sel=%+v unit=%+v", pvSpeed.Backends.Selected[1], pvSpeed.UnitPlans[1])
	}
	if pvSpeed.Quota.NodeUnits == nil || *pvSpeed.Quota.NodeUnits != 6 || pvSpeed.Quota.WorkUnits == nil || *pvSpeed.Quota.WorkUnits != 54 {
		t.Fatalf("R02: preview quota must be 6/54 before Admit: %+v", pvSpeed.Quota)
	}

	admitSpeed, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppSpeed, Actor: actorA, IdempotencyKey: "r02-speed-01"})
	if err != nil {
		t.Fatalf("Admit speed: %v", err)
	}
	_ = waitForTaskTerminal(t, h.st, pvSpeed.OwnerID, admitSpeed.Task.ID, 5*time.Second)

	// 2. Ping with DNS injection: preview MUST distinguish ConfiguredDNSCount (1/2) from effective DNSCount (2/3) BEFORE Admit!
	ppPing := prepareDocPlan(t, h, actorA, "/ping_dns_inj ×", docYAML)
	pvPing := ppPing.Preview()
	if pvPing.Backends.Selected[0].ConfiguredDNSCount != 1 || pvPing.Backends.Selected[0].DNSCount != 2 || !pvPing.Backends.Selected[0].DNSInjectionApplied {
		t.Fatalf("R02: beA ping preview must distinguish configured=1 vs effective=2: %+v", pvPing.Backends.Selected[0])
	}
	if pvPing.Backends.Selected[1].ConfiguredDNSCount != 2 || pvPing.Backends.Selected[1].DNSCount != 3 || !pvPing.Backends.Selected[1].DNSInjectionApplied {
		t.Fatalf("R02: beB ping preview must distinguish configured=2 vs effective=3: %+v", pvPing.Backends.Selected[1])
	}
	admitPing, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppPing, Actor: actorA, IdempotencyKey: "r02-ping-01"})
	if err != nil {
		t.Fatalf("Admit ping: %v", err)
	}
	_ = waitForTaskTerminal(t, h.st, pvPing.OwnerID, admitPing.Task.ID, 5*time.Second)

	reqsA := h.beA.requests()
	reqsB := h.beB.requests()
	if len(reqsA[1].DNSServers) != pvPing.Backends.Selected[0].DNSCount || len(reqsB[1].DNSServers) != pvPing.Backends.Selected[1].DNSCount {
		t.Fatalf("R02: wire DNS counts (%d/%d) must match compiled preview (%d/%d)",
			len(reqsA[1].DNSServers), len(reqsB[1].DNSServers), pvPing.Backends.Selected[0].DNSCount, pvPing.Backends.Selected[1].DNSCount)
	}

	// 3. AdmitPolicy drift after Prepare -> MUST return ErrPlanStale without dialing!
	dialsBeforeDrift := h.beA.dialCount() + h.beB.dialCount()
	driftedAdmitter, err := NewAdmitter(h.catalog, h.tgAuth, h.keys, h.sched, h.st, []byte("0123456789abcdef0123456789abcdef"), AdmitPolicy{
		ApprovedPingURLs:     []string{"https://ping.example.invalid/generate_204"},
		ApprovedSTUNURLs:     []string{"stun://stun.example.invalid:3478"},
		ApprovedDownloadURLs: []string{"https://dl.example.invalid/beA-fixed.bin"}, // removed speedFiles URL!
		DefaultPingURL:       "https://ping.example.invalid/generate_204",
		DefaultDownloadURL:   "https://dl.example.invalid/beB-default.bin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := driftedAdmitter.Admit(ctx, AdmitPlanInput{Prepared: ppSpeed, Actor: actorA, IdempotencyKey: "r02-drift-01"}); !errors.Is(err, ErrPlanStale) {
		t.Fatalf("R02: AdmitPolicy drift after Prepare must return ErrPlanStale, got %v", err)
	}
	if h.beA.dialCount()+h.beB.dialCount() != dialsBeforeDrift {
		t.Fatal("R02: drifted plan must produce 0 new dials")
	}

	// 4. Uncompiled PreparedPlan whose preview diverges from live BackendSpec (unbound Resolver) -> ErrPlanStale!
	unboundRes, err := NewResolver(h.catalog, h.tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	rpUnbound := unboundRes.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/speed_ab ×",
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#0", Kind: "document", HasContent: true}}},
	})
	ppUnbound := unboundRes.Prepare(ctx, PrepareInput{
		Plan:            rpUnbound,
		Actor:           actorA,
		Reader:          h.reader,
		DocumentContent: docYAML,
	})
	if ppUnbound.Status() != StatusReady {
		t.Fatalf("unbound Prepare failed: %+v", ppUnbound.Preview())
	}
	resUnbound, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppUnbound, Actor: actorA, IdempotencyKey: "r02-unbound-01"})
	if !errors.Is(err, ErrPlanStale) || !hasDiagCode(resUnbound.Diagnostics, "plan_preview_execution_mismatch") {
		t.Fatalf("R02: uncompiled plan with preview mismatch MUST fail with ErrPlanStale(plan_preview_execution_mismatch), got err=%v diags=%+v", err, resUnbound.Diagnostics)
	}
}

// TestV033_R03_PreFetchIdempotencySourceIdentityAndDisabledBackendReplay reproduces all 3 Astra R03 experiments:
//  1. Cleared snapshot retry of private rule & HTTPS URL -> returns original task BEFORE external GET (cumulative GET == 1!).
//  2. Same key + different HTTPS URL (/first vs /second) returning identical 5-node YAML -> ErrIdempotencyConflict (both with & without pre-fetch key).
//  3. Document task already completed + beB disabled -> same-key replay STILL returns original task; new key rejected as unavailable; revoked user denied.
func TestV033_R03_PreFetchIdempotencySourceIdentityAndDisabledBackendReplay(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, func(pol *access.TelegramPolicy) {
		pol.AllowSubscriptionImport = true
	})
	actorA := dmActor(m09UserAUID)
	docYAML := threeSampleNodesYAML()

	var httpHits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
		// /first, /second, and private rule URL all serve the EXACT SAME 3-node YAML!
		_, _ = w.Write(docYAML)
	}))
	defer srv.Close()

	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := &countableLoopbackReader{
		svc:             impSvc,
		httpClient:      srv.Client(),
		routeHostToBase: map[string]string{"sub.example.invalid": srv.URL},
	}

	// --- Experiment 1: Private rule task (first Prepare WITHOUT key -> Admit WITH key) -> ClearSensitive() -> retry Resolve -> Prepare(IdempotencyKey) -> Admit ---
	const privKey = "r03-priv-replay-01"
	rp1 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/ping_dns_inj probe"})
	if rp1.Status() != StatusCandidateReady {
		t.Fatalf("Resolve private rule failed: %+v", rp1.Preview())
	}
	pp1 := h.resolver.Prepare(ctx, PrepareInput{
		Plan:   rp1,
		Actor:  actorA,
		Reader: reader,
	})
	if pp1.Status() != StatusReady || pp1.IsReplayed() {
		t.Fatalf("first Prepare should fetch fresh snapshot: status=%s replayed=%v", pp1.Status(), pp1.IsReplayed())
	}
	if httpHits.Load() != 1 {
		t.Fatalf("expected 1 GET on first Prepare, got %d", httpHits.Load())
	}
	admit1, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp1, Actor: actorA, IdempotencyKey: privKey})
	if err != nil || admit1.Replayed {
		t.Fatalf("first Admit failed: res=%+v err=%v", admit1, err)
	}
	snap1 := waitForTaskTerminal(t, h.st, pp1.Preview().OwnerID, admit1.Task.ID, 5*time.Second)
	if snap1.Status != store.TaskSucceeded {
		t.Fatalf("first private rule task did not succeed: %+v", snap1)
	}
	pp1.ClearSensitive()

	// Retry full Resolve -> Prepare -> Admit with SAME command & SAME key AFTER snapshot cleared!
	rp1Retry := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/ping_dns_inj probe"})
	pp1Retry := h.resolver.Prepare(ctx, PrepareInput{
		Plan:           rp1Retry,
		Actor:          actorA,
		Reader:         reader,
		IdempotencyKey: privKey,
	})
	if pp1Retry.Status() != StatusReady || !pp1Retry.IsReplayed() {
		t.Fatalf("R03: retry Prepare MUST detect already-committed replay before external I/O: status=%s replayed=%v", pp1Retry.Status(), pp1Retry.IsReplayed())
	}
	if httpHits.Load() != 1 || reader.subHits.Load() != 1 {
		t.Fatalf("R03: retry after cleared snapshot MUST NOT re-fetch subscription! httpHits=%d subHits=%d", httpHits.Load(), reader.subHits.Load())
	}
	admit1Retry, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp1Retry, Actor: actorA, IdempotencyKey: privKey})
	if err != nil || !admit1Retry.Replayed || admit1Retry.Task.ID != admit1.Task.ID {
		t.Fatalf("R03: retry Admit must return original task: res=%+v err=%v", admit1Retry, err)
	}
	// Passing a DIFFERENT key to an unfetched pre-fetch-replayed plan MUST be rejected (ErrPlanNotReady)!
	if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp1Retry, Actor: actorA, IdempotencyKey: "r03-other-key"}); !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("replayed placeholder with mismatched key must return ErrPlanNotReady, got %v", err)
	}

	// --- Experiment 2: Same key, HTTPS source changes /first -> /second returning IDENTICAL YAML -> ErrIdempotencyConflict! ---
	const urlKey = "r03-url-identity-01"
	rpFirst := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/ping_dns_inj https://sub.example.invalid/first"})
	ppFirst := h.resolver.Prepare(ctx, PrepareInput{Plan: rpFirst, Actor: actorA, Reader: reader, IdempotencyKey: urlKey})
	if ppFirst.Status() != StatusReady {
		t.Fatalf("Prepare /first failed: %+v", ppFirst.Preview())
	}
	admitFirst, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppFirst, Actor: actorA, IdempotencyKey: urlKey})
	if err != nil {
		t.Fatalf("Admit /first failed: %v", err)
	}
	_ = waitForTaskTerminal(t, h.st, ppFirst.Preview().OwnerID, admitFirst.Task.ID, 5*time.Second)
	hitsAfterFirst := httpHits.Load()

	// 2a: With IdempotencyKey passed to Prepare -> blocked BEFORE fetching /second (0 extra GET)!
	rpSecond := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/ping_dns_inj https://sub.example.invalid/second"})
	ppSecondPre := h.resolver.Prepare(ctx, PrepareInput{Plan: rpSecond, Actor: actorA, Reader: reader, IdempotencyKey: urlKey})
	if ppSecondPre.Status() != StatusBlocked || !hasDiagCode(ppSecondPre.Preview().Diagnostics, "idempotency_conflict") {
		t.Fatalf("R03: /second with same key at Prepare MUST block with idempotency_conflict: %+v", ppSecondPre.Preview())
	}
	if httpHits.Load() != hitsAfterFirst {
		t.Fatalf("R03: conflicting key at Prepare must NOT fetch /second: hits %d -> %d", hitsAfterFirst, httpHits.Load())
	}
	if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppSecondPre, Actor: actorA, IdempotencyKey: urlKey}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("R03: Admit on conflict plan must return ErrIdempotencyConflict, got %v", err)
	}

	// 2b: Even WITHOUT IdempotencyKey passed to Prepare (so /second IS fetched and returns IDENTICAL YAML!) -> Admit MUST STILL return ErrIdempotencyConflict!
	ppSecondNoPre := h.resolver.Prepare(ctx, PrepareInput{Plan: rpSecond, Actor: actorA, Reader: reader})
	if ppSecondNoPre.Status() != StatusReady {
		t.Fatalf("Prepare /second without key failed: %+v", ppSecondNoPre.Preview())
	}
	if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppSecondNoPre, Actor: actorA, IdempotencyKey: urlKey}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("R03: /second returning identical nodes under same key MUST fail with ErrIdempotencyConflict (never Replayed=true), got %v", err)
	}

	// --- Experiment 3: Document task succeeds -> disable beB -> same-key replay STILL returns original task! ---
	const docKey = "r03-doc-disabled-beB-01"
	ppDoc := prepareDocPlan(t, h, actorA, "/ping_dns_inj ×", docYAML)
	admitDoc, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppDoc, Actor: actorA, IdempotencyKey: docKey})
	if err != nil {
		t.Fatalf("Admit doc failed: %v", err)
	}
	snapDoc := waitForTaskTerminal(t, h.st, ppDoc.Preview().OwnerID, admitDoc.Task.ID, 5*time.Second)
	if snapDoc.Status != store.TaskSucceeded {
		t.Fatalf("doc task failed: %+v", snapDoc)
	}

	// Temporarily disable beB!
	h.tracker.SetAdminEnabled("beB", false)
	replayDoc, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppDoc, Actor: actorA, IdempotencyKey: docKey})
	if err != nil || !replayDoc.Replayed || replayDoc.Task.ID != admitDoc.Task.ID {
		t.Fatalf("R03: replaying committed task while beB is disabled MUST return original task, got res=%+v err=%v", replayDoc, err)
	}
	// A NEW key while beB is disabled MUST still fail because beB cannot be newly scheduled!
	if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppDoc, Actor: actorA, IdempotencyKey: "r03-doc-new-while-disabled"}); err == nil {
		t.Fatal("new submission while beB is disabled must fail")
	}

	// Revoking User A's use grant MUST block replay (identity & result visibility verified first!).
	subA, _ := h.tgAuth.ResolveSubject(ctx, actorA, time.Time{})
	if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
		CallerID: "portal", IdempotencyKey: "r03-revoke-userA",
		TelegramUID: m09UserAUID, Permission: store.PermissionUse, Enabled: false,
		ExpectedRevision: subA.Revision,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppDoc, Actor: actorA, IdempotencyKey: docKey}); !errors.Is(err, store.ErrAuthDenied) {
		t.Fatalf("revoked user must be denied replay even for previously committed key, got %v", err)
	}
}

// TestV033_R04_RemoteHTTPSAndPrivateRuleSyncDNSParity verifies Astra R04:
// Valid, absent, and unsupported/invalid subscription DNS behave IDENTICALLY between reply_document
// and controlled HTTPS / encrypted private_rule in ONE single fetch (GET == 1), including DNS
// prepending order, deduplication against backend DNS, preview == wire parity, and fallback diagnostics.
func TestV033_R04_RemoteHTTPSAndPrivateRuleSyncDNSParity(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, func(pol *access.TelegramPolicy) {
		pol.AllowSubscriptionImport = true
	})
	actorA := dmActor(m09UserAUID)

	validDNSYAML := []byte(`dns:
  nameserver:
    - "9.9.9.9"
    - "1.1.1.1:53"
proxies:
  - name: "HK Node 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R04_PASS_1"
`)
	absentDNSYAML := []byte(`proxies:
  - name: "HK Node 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R04_PASS_2"
`)
	invalidDNSYAML := []byte(`dns:
  nameserver:
    - "dhcp://eth0"
    - "127.0.0.1"
    - "https://127.0.0.1/dns-query"
    - "8.8.8.8#eth0"
proxies:
  - name: "HK Node 1"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R04_PASS_3"
`)

	var currentBody []byte
	var srvHits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(currentBody)
	}))
	defer srv.Close()

	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  100,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader := &countableLoopbackReader{
		svc:             impSvc,
		httpClient:      srv.Client(),
		routeHostToBase: map[string]string{"sub.example.invalid": srv.URL},
	}

	scenarios := []struct {
		name         string
		body         []byte
		wantBeADNS   []string
		wantBeBDNS   []string
		wantInjected bool
		wantDiag     string
	}{
		{
			name:         "valid_dns_prepend_and_dedup",
			body:         validDNSYAML,
			wantBeADNS:   []string{"9.9.9.9:53", "1.1.1.1:53"},                             // dedups 1.1.1.1:53!
			wantBeBDNS:   []string{"9.9.9.9:53", "1.1.1.1:53", "8.8.8.8:53", "8.8.4.4:53"}, // preserves order + retains backend DNS!
			wantInjected: true,
		},
		{
			name:         "absent_dns_fallback",
			body:         absentDNSYAML,
			wantBeADNS:   []string{"1.1.1.1:53"},
			wantBeBDNS:   []string{"8.8.8.8:53", "8.8.4.4:53"},
			wantInjected: false,
			wantDiag:     "subscription_dns_missing_fallback_backend",
		},
		{
			name:         "unsupported_invalid_dns_fallback",
			body:         invalidDNSYAML,
			wantBeADNS:   []string{"1.1.1.1:53"},
			wantBeBDNS:   []string{"8.8.8.8:53", "8.8.4.4:53"},
			wantInjected: false,
			wantDiag:     "subscription_dns_encoding_unsupported",
		},
	}

	for idx, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			currentBody = sc.body

			// Run BOTH reply_document AND encrypted private_rule (via controlled HTTPS) and compare!
			sources := []struct {
				label string
				cmd   string
				isDoc bool
			}{
				{"reply_document", "/ping_dns_inj ×", true},
				{"private_rule_https", "/ping_dns_inj probe", false},
				{"direct_https", "/ping_dns_inj https://sub.example.invalid/r04-" + sc.name, false},
			}

			for sIdx, src := range sources {
				hitsBefore := srvHits.Load()
				aReqsBefore := len(h.beA.requests())
				bReqsBefore := len(h.beB.requests())

				var pp *PreparedPlan
				if src.isDoc {
					pp = prepareDocPlan(t, h, actorA, src.cmd, sc.body)
				} else {
					rp := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: src.cmd})
					if rp.Status() != StatusCandidateReady {
						t.Fatalf("%s/%s Resolve failed: %+v", sc.name, src.label, rp.Preview())
					}
					pp = h.resolver.Prepare(ctx, PrepareInput{
						Plan:   rp,
						Actor:  actorA,
						Reader: reader,
					})
					if pp.Status() != StatusReady {
						t.Fatalf("%s/%s Prepare failed: %+v", sc.name, src.label, pp.Preview())
					}
					if srvHits.Load()-hitsBefore != 1 {
						t.Fatalf("%s/%s MUST fetch strictly ONCE (no 2nd fetch for DNS), got %d", sc.name, src.label, srvHits.Load()-hitsBefore)
					}
				}

				pv := pp.Preview()
				if pv.Backends.Selected[0].DNSCount != len(sc.wantBeADNS) || pv.Backends.Selected[0].DNSInjectionApplied != sc.wantInjected ||
					pv.Backends.Selected[1].DNSCount != len(sc.wantBeBDNS) || pv.Backends.Selected[1].DNSInjectionApplied != sc.wantInjected {
					t.Fatalf("%s/%s preview DNS mismatch: beA=%+v beB=%+v", sc.name, src.label, pv.Backends.Selected[0], pv.Backends.Selected[1])
				}
				if sc.wantDiag != "" && !hasDiagCode(pv.Diagnostics, sc.wantDiag) {
					t.Fatalf("%s/%s missing fallback diagnostic %q in %+v", sc.name, src.label, sc.wantDiag, pv.Diagnostics)
				}
				for _, d := range pv.Diagnostics {
					if strings.Contains(d.Message, "127.0.0.1") || strings.Contains(d.Message, "dhcp://eth0") || strings.Contains(d.Message, "9.9.9.9") {
						t.Fatalf("%s/%s diagnostic must not echo raw DNS values: %+v", sc.name, src.label, d)
					}
				}

				res, err := h.admitter.Admit(ctx, AdmitPlanInput{
					Prepared:       pp,
					Actor:          actorA,
					IdempotencyKey: "r04-" + sc.name + "-" + src.label + "-" + string(rune('a'+idx)) + string(rune('0'+sIdx)),
				})
				if err != nil {
					t.Fatalf("%s/%s Admit failed: %v", sc.name, src.label, err)
				}
				snap := waitForTaskTerminal(t, h.st, pv.OwnerID, res.Task.ID, 5*time.Second)
				if snap.Status != store.TaskSucceeded {
					t.Fatalf("%s/%s task failed: %+v", sc.name, src.label, snap)
				}
				if !src.isDoc && srvHits.Load()-hitsBefore != 1 {
					t.Fatalf("%s/%s total GETs after Admit must remain 1, got %d", sc.name, src.label, srvHits.Load()-hitsBefore)
				}

				reqsA := h.beA.requests()
				reqsB := h.beB.requests()
				gotA := reqsA[aReqsBefore].DNSServers
				gotB := reqsB[bReqsBefore].DNSServers
				if !reflect.DeepEqual(gotA, sc.wantBeADNS) || !reflect.DeepEqual(gotB, sc.wantBeBDNS) {
					t.Fatalf("%s/%s wire DNS mismatch: got A=%v B=%v; want A=%v B=%v",
						sc.name, src.label, gotA, gotB, sc.wantBeADNS, sc.wantBeBDNS)
				}
			}
		})
	}
}
