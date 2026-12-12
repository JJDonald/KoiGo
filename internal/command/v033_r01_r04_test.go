package command

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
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

// TestV033_R2_R02Residual_BackendEndpointAndSecurityDriftInvalidatesPlan reproduces Astra Round-2 R02 residual:
// Even when backend ID, APIVersion, DNS, download URLs, and AdmitPolicy stay identical, changing ONLY
// Endpoint.Address (or Path, TLS, Proxy, Invoker, or Token) MUST invalidate the compiled plan with
// ErrPlanStale — zero dials on original A, new A, and B, zero tasks, zero added quota, zero secret leaks.
func TestV033_R2_R02Residual_BackendEndpointAndSecurityDriftInvalidatesPlan(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, nil)
	actorA := dmActor(m09UserAUID)
	docYAML := threeSampleNodesYAML()

	// Spin up an additional loopback backend representing a relocated destination for alias "beA".
	beANew := startLoopbackMiaospeed(t, "beA-new", "tok-a", miaospeed.APIV1, standardSuccessBehavior)

	admitPol := AdmitPolicy{
		ApprovedPingURLs:     []string{"https://ping.example.invalid/generate_204"},
		ApprovedSTUNURLs:     []string{"stun://stun.example.invalid:3478"},
		ApprovedDownloadURLs: []string{"https://dl.example.invalid/from-speedfiles.bin", "https://dl.example.invalid/beA-fixed.bin", "https://dl.example.invalid/beB-default.bin"},
		AllowDynamicAll:      true,
		DefaultPingURL:       "https://ping.example.invalid/generate_204",
		DefaultDownloadURL:   "https://dl.example.invalid/beB-default.bin",
	}
	idemSec := []byte("0123456789abcdef0123456789abcdef")

	baseSpecA := func() scheduler.BackendSpec {
		return scheduler.BackendSpec{
			ID:                   "beA",
			Name:                 "Backend A (API v1)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV1,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: h.beA.wsAddr, Path: "/ws", Token: "tok-a", TLS: false},
			MaxConcurrency:       1,
			PingAddress:          "https://ping.example.invalid/generate_204",
			PingAverageOver:      3,
			STUNURL:              "stun://stun.example.invalid:3478",
			DownloadURL:          "https://dl.example.invalid/beA-fixed.bin",
			HasFixedDownloadURL:  true,
			DNSServers:           []string{"1.1.1.1:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		}
	}
	baseSpecB := func() scheduler.BackendSpec {
		return scheduler.BackendSpec{
			ID:                   "beB",
			Name:                 "Backend B (API v2)",
			AdminEnabled:         true,
			AllowedModes:         []string{"ping", "speed"},
			APIVersion:           miaospeed.APIV2,
			Invoker:              "100001",
			Endpoint:             miaospeed.EndpointConfig{Address: h.beB.wsAddr, Path: "/ws", Token: "tok-b", TLS: false},
			MaxConcurrency:       1,
			PingAddress:          "https://ping.example.invalid/generate_204",
			PingAverageOver:      3,
			STUNURL:              "stun://stun.example.invalid:3478",
			DownloadURL:          "https://dl.example.invalid/beB-default.bin",
			HasFixedDownloadURL:  false,
			DNSServers:           []string{"8.8.8.8:53", "8.8.4.4:53"},
			SupportsUDP:          true,
			MaxDownloadDurationS: 30,
			MaxDownloadThreads:   8,
			TaskRetry:            2,
			TaskTimeoutMs:        4500,
		}
	}

	// Prepare plan compiled against Registry 1 (h.sched pointing beA -> h.beA).
	pp := prepareDocPlan(t, h, actorA, "/speed_ab ×", docYAML)
	utcDay := time.Now().UTC().Format("2006-01-02")

	driftCases := []struct {
		name   string
		mutate func(*scheduler.BackendSpec)
	}{
		{
			name: "only_endpoint_address_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Endpoint.Address = beANew.wsAddr
			},
		},
		{
			name: "only_endpoint_path_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Endpoint.Path = "/relocated/ws"
			},
		},
		{
			name: "only_tls_config_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Endpoint.TLS = true
				s.Endpoint.ServerName = "other.example.invalid"
			},
		},
		{
			name: "only_http_proxy_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Endpoint.HTTPProxy = "http://proxyuser:PROXY_SECRET_999@127.0.0.1:8888"
			},
		},
		{
			name: "only_invoker_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Invoker = "999999"
			},
		},
		{
			name: "only_token_changed",
			mutate: func(s *scheduler.BackendSpec) {
				s.Endpoint.Token = "tok-a-rotated-SECRET"
			},
		},
		{
			name: "only_dns_changed_control",
			mutate: func(s *scheduler.BackendSpec) {
				s.DNSServers = []string{"9.9.9.9:53"}
			},
		},
	}

	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			specA := baseSpecA()
			tc.mutate(&specA)
			sched2, err := scheduler.New(h.st, events.NewBroker(16), health.NewTracker(3, 2), 3, []scheduler.BackendSpec{specA, baseSpecB()})
			if err != nil {
				t.Fatalf("scheduler.New(%s): %v", tc.name, err)
			}
			sched2.Start()
			defer func() {
				shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = sched2.Shutdown(shCtx)
			}()

			admitter2, err := NewAdmitter(h.catalog, h.tgAuth, h.keys, sched2, h.st, idemSec, admitPol)
			if err != nil {
				t.Fatal(err)
			}
			res, err := admitter2.Admit(ctx, AdmitPlanInput{
				Prepared:       pp,
				Actor:          actorA,
				IdempotencyKey: "r2-r02-drift-" + tc.name,
			})
			if !errors.Is(err, ErrPlanStale) {
				t.Fatalf("%s: MUST return ErrPlanStale, got res=%+v err=%v", tc.name, res, err)
			}
			if !hasDiagCode(res.Diagnostics, "plan_stale_backend_config_changed") {
				t.Fatalf("%s: expected plan_stale_backend_config_changed diag, got %+v", tc.name, res.Diagnostics)
			}
			for _, d := range res.Diagnostics {
				for _, leak := range []string{beANew.wsAddr, "PROXY_SECRET_999", "tok-a-rotated-SECRET", "other.example.invalid"} {
					if strings.Contains(d.Message, leak) {
						t.Fatalf("%s: diagnostic leaked sensitive endpoint/secret %q: %+v", tc.name, leak, d)
					}
				}
			}
			if h.beA.dialCount() != 0 || beANew.dialCount() != 0 || h.beB.dialCount() != 0 {
				t.Fatalf("%s: stale plan must produce ZERO dials everywhere: origA=%d newA=%d B=%d",
					tc.name, h.beA.dialCount(), beANew.dialCount(), h.beB.dialCount())
			}
			qd, err := h.st.GetQuotaDaily(ctx, pp.Preview().OwnerID, utcDay)
			if err != nil {
				t.Fatal(err)
			}
			if qd.NodesUsed != 0 || qd.NodesReserved != 0 || qd.WorkUsed != 0 || qd.WorkReserved != 0 {
				t.Fatalf("%s: stale plan must reserve/use 0 quota, got %+v", tc.name, qd)
			}
		})
	}

	// Control: unchanged Registry 1 succeeds normally (6/54), AND replaying that already-committed task
	// even on a relocated Registry 2 still returns the original task without dialing beANew!
	const okKey = "r2-r02-unchanged-ok-01"
	okRes, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: okKey})
	if err != nil || okRes.TotalNodeUnits != 6 || okRes.TotalWorkUnits != 54 {
		t.Fatalf("unchanged registry Admit failed: res=%+v err=%v", okRes, err)
	}
	snap := waitForTaskTerminal(t, h.st, pp.Preview().OwnerID, okRes.Task.ID, 5*time.Second)
	if snap.Status != store.TaskSucceeded {
		t.Fatalf("unchanged task failed: %+v", snap)
	}
	specAReloc := baseSpecA()
	specAReloc.Endpoint.Address = beANew.wsAddr
	schedReloc, err := scheduler.New(h.st, events.NewBroker(16), health.NewTracker(3, 2), 3, []scheduler.BackendSpec{specAReloc, baseSpecB()})
	if err != nil {
		t.Fatal(err)
	}
	admitterReloc, err := NewAdmitter(h.catalog, h.tgAuth, h.keys, schedReloc, h.st, h.admitter.idemSecret, admitPol)
	if err != nil {
		t.Fatal(err)
	}
	replayRes, err := admitterReloc.Admit(ctx, AdmitPlanInput{Prepared: pp, Actor: actorA, IdempotencyKey: okKey})
	if err != nil || !replayRes.Replayed || replayRes.Task.ID != okRes.Task.ID || beANew.dialCount() != 0 {
		t.Fatalf("committed replay should succeed without dialing relocated endpoint: res=%+v err=%v newADials=%d", replayRes, err, beANew.dialCount())
	}
}

// TestV033_R2_R03Residual_CrossSnapshotReplayRecoversPersistedCostsAndHonestSummary reproduces Astra Round-2 R03 residual:
// Compares all 3 paths for the exact same private-rule `/speed_ab probe` task (6 node units / 54 work units):
//  1. Initial execution -> 6/54, 2 UnitPlans, fixed URL on beA, effective DNS 2/3.
//  2. Snapshot retained, beB disabled, replay -> 6/54, settled 6/54, replay_added 0/0, 2 UnitPlans, 0 dials.
//  3. Snapshot cleared via ClearSensitive(), re-run Resolve -> Admitter.Prepare -> Admit ->
//     MUST report consistent 6/54 planned, 6/54 settled, 0/0 replay_added, 2 historical UnitPlans (3/24 + 3/30),
//     Preview.Quota.Status == "replayed_committed" (NOT "unknown_before_prepare"), unpersisted download/DNS
//     explicitly marked HistoricalUnavailable (NEVER masquerading candidate speed_files_pool or DNS 1/2),
//     0 extra HTTP GETs, 0 extra dials, and unchanged SQLite quota_daily!
//
// Also verifies partial settlement separation (beA used 3/24, beB released 3/30 -> planned 6/54, settled 3/24, replay_added 0/0).
func TestV033_R2_R03Residual_CrossSnapshotReplayRecoversPersistedCostsAndHonestSummary(t *testing.T) {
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
    password: "SYNTH_R2_PASS_1"
  - name: "HK Relay 1"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R2_PASS_2"
  - name: "HK Alpha 2"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R2_PASS_3"
  - name: "JP Direct"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R2_PASS_4"
  - name: "HK Beta"
    type: ss
    server: 9.9.9.9
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R2_PASS_5"
`)

	var srvHits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvHits.Add(1)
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

	const key1 = "r2-r03-speed-priv-01"
	const cmd1 = "/speed_ab probe HK Relay"

	// --- Path 1: Initial execution ---
	rp1 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd1})
	if rp1.Status() != StatusCandidateReady {
		t.Fatalf("Resolve path 1 failed: %+v", rp1.Preview())
	}
	pp1 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{
		Plan:           rp1,
		Actor:          actorA,
		Reader:         reader,
		IdempotencyKey: key1,
	})
	if pp1.Status() != StatusReady || pp1.IsReplayed() || srvHits.Load() != 1 {
		t.Fatalf("Path 1 Prepare mismatch: status=%s replayed=%v hits=%d", pp1.Status(), pp1.IsReplayed(), srvHits.Load())
	}
	admit1, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp1, Actor: actorA, IdempotencyKey: key1})
	if err != nil || admit1.Replayed || admit1.TotalNodeUnits != 6 || admit1.TotalWorkUnits != 54 || len(admit1.UnitPlans) != 2 {
		t.Fatalf("Path 1 Admit mismatch: res=%+v err=%v", admit1, err)
	}
	snap1 := waitForTaskTerminal(t, h.st, pp1.Preview().OwnerID, admit1.Task.ID, 5*time.Second)
	if snap1.Status != store.TaskSucceeded {
		t.Fatalf("Path 1 task failed: %+v", snap1)
	}
	dialsA1, dialsB1 := h.beA.dialCount(), h.beB.dialCount()

	// --- Path 2: Snapshot retained, beB disabled, replay ---
	h.tracker.SetAdminEnabled("beB", false)
	admit2, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp1, Actor: actorA, IdempotencyKey: key1})
	if err != nil || !admit2.Replayed || admit2.Task.ID != admit1.Task.ID {
		t.Fatalf("Path 2 replay failed: res=%+v err=%v", admit2, err)
	}
	if admit2.TotalNodeUnits != 6 || admit2.TotalWorkUnits != 54 || len(admit2.UnitPlans) != 2 ||
		admit2.SettledNodeUnits == nil || *admit2.SettledNodeUnits != 6 ||
		admit2.SettledWorkUnits == nil || *admit2.SettledWorkUnits != 54 ||
		admit2.ReplayAddedNodeUnits == nil || *admit2.ReplayAddedNodeUnits != 0 ||
		admit2.ReplayAddedWorkUnits == nil || *admit2.ReplayAddedWorkUnits != 0 {
		t.Fatalf("Path 2 replay cost/summary mismatch: %+v", admit2)
	}
	if admit2.UnitPlans[0].DownloadTargetKind != "backend_fixed_url" || admit2.UnitPlans[0].HistoricalSummaryOnly {
		t.Fatalf("Path 2 in-memory replay should retain compiled unit plan: %+v", admit2.UnitPlans[0])
	}

	// --- Path 3: Restore beB, clear snapshot, re-run Resolve -> Admitter.Prepare -> Admit ---
	h.tracker.SetAdminEnabled("beB", true)
	pp1.ClearSensitive()

	rp3 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd1})
	if rp3.Status() != StatusCandidateReady {
		t.Fatalf("Resolve path 3 failed: %+v", rp3.Preview())
	}
	pp3 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{
		Plan:           rp3,
		Actor:          actorA,
		Reader:         reader,
		IdempotencyKey: key1,
	})
	if pp3.Status() != StatusReady || !pp3.IsReplayed() {
		t.Fatalf("Path 3 Prepare must recognize historical replay before fetch: status=%s replayed=%v", pp3.Status(), pp3.IsReplayed())
	}
	if srvHits.Load() != 1 {
		t.Fatalf("Path 3 MUST NOT re-fetch subscription: hits=%d", srvHits.Load())
	}

	// Inspect pp3.Preview() BEFORE Admit!
	pv3 := pp3.Preview()
	if pv3.Quota.Status != "replayed_committed" ||
		pv3.Quota.NodeCount == nil || *pv3.Quota.NodeCount != 3 ||
		pv3.Quota.NodeUnits == nil || *pv3.Quota.NodeUnits != 6 ||
		pv3.Quota.WorkUnits == nil || *pv3.Quota.WorkUnits != 54 ||
		pv3.Quota.SettledNodeUnits == nil || *pv3.Quota.SettledNodeUnits != 6 ||
		pv3.Quota.SettledWorkUnits == nil || *pv3.Quota.SettledWorkUnits != 54 ||
		pv3.Quota.ReplayAddedNodeUnits == nil || *pv3.Quota.ReplayAddedNodeUnits != 0 ||
		pv3.Quota.ReplayAddedWorkUnits == nil || *pv3.Quota.ReplayAddedWorkUnits != 0 {
		t.Fatalf("Path 3 Prepare Preview quota MUST recover exact 6/54 planned, 6/54 settled, 0/0 added: %+v", pv3.Quota)
	}
	if len(pv3.Backends.Selected) != 2 || len(pv3.UnitPlans) != 2 {
		t.Fatalf("Path 3 Preview must carry 2 historical backends & UnitPlans: sel=%d up=%d", len(pv3.Backends.Selected), len(pv3.UnitPlans))
	}
	for i, pb := range pv3.Backends.Selected {
		if pb.DownloadTargetKind != HistoricalUnavailable || pb.DNSSource != HistoricalUnavailable || pb.DNSCount != 0 || pb.ConfiguredDNSCount != 0 {
			t.Fatalf("Path 3 Preview backend[%d] MUST mark unpersisted download/DNS unavailable (never masquerade candidate): %+v", i, pb)
		}
	}

	admit3, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: pp3, Actor: actorA, IdempotencyKey: key1})
	if err != nil || !admit3.Replayed || admit3.Task.ID != admit1.Task.ID {
		t.Fatalf("Path 3 Admit failed: res=%+v err=%v", admit3, err)
	}
	if admit3.TotalNodeUnits != 6 || admit3.TotalWorkUnits != 54 ||
		admit3.SettledNodeUnits == nil || *admit3.SettledNodeUnits != 6 ||
		admit3.SettledWorkUnits == nil || *admit3.SettledWorkUnits != 54 ||
		admit3.ReplayAddedNodeUnits == nil || *admit3.ReplayAddedNodeUnits != 0 ||
		admit3.ReplayAddedWorkUnits == nil || *admit3.ReplayAddedWorkUnits != 0 {
		t.Fatalf("Path 3 Admit MUST match Path 1 & 2 exact 6/54 cost with 0/0 replay added: %+v", admit3)
	}
	if len(admit3.UnitPlans) != 2 ||
		admit3.UnitPlans[0].BackendAlias != "beA" || admit3.UnitPlans[0].NodeCost != 3 || admit3.UnitPlans[0].WorkCost != 24 || !admit3.UnitPlans[0].HistoricalSummaryOnly || admit3.UnitPlans[0].DownloadTargetKind != HistoricalUnavailable ||
		admit3.UnitPlans[1].BackendAlias != "beB" || admit3.UnitPlans[1].NodeCost != 3 || admit3.UnitPlans[1].WorkCost != 30 || !admit3.UnitPlans[1].HistoricalSummaryOnly || admit3.UnitPlans[1].DownloadTargetKind != HistoricalUnavailable {
		t.Fatalf("Path 3 Admit UnitPlans must recover persisted 3/24 + 3/30 with honest unavailable markers: %+v", admit3.UnitPlans)
	}
	if h.beA.dialCount() != dialsA1 || h.beB.dialCount() != dialsB1 || srvHits.Load() != 1 {
		t.Fatalf("Path 3 must perform 0 new dials and 0 new GETs: A=%d->%d B=%d->%d hits=%d",
			dialsA1, h.beA.dialCount(), dialsB1, h.beB.dialCount(), srvHits.Load())
	}
	utcDay := time.Now().UTC().Format("2006-01-02")
	qd, err := h.st.GetQuotaDaily(ctx, pv3.OwnerID, utcDay)
	if err != nil || qd.NodesUsed != 6 || qd.NodesReserved != 0 || qd.WorkUsed != 54 || qd.WorkReserved != 0 {
		t.Fatalf("SQLite quota_daily must remain exactly 6/54 with 0 reserved: %+v err=%v", qd, err)
	}

	// --- Bonus: Partial settlement distinction (beA used 3/24, beB disabled before Claim -> released 3/30) ---
	const keyPart = "r2-r03-partial-settle-01"
	h.beA.setBehavior(func(conn *websocket.Conn, _ []byte, reqObj map[string]any, _ int) {
		h.tracker.SetAdminEnabled("beB", false)
		standardSuccessBehavior(conn, nil, reqObj, 0)
	})
	rpPart := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd1})
	ppPart := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rpPart, Actor: actorA, Reader: reader, IdempotencyKey: keyPart})
	admitPart, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppPart, Actor: actorA, IdempotencyKey: keyPart})
	if err != nil {
		t.Fatalf("partial task Admit failed: %v", err)
	}
	snapPart := waitForTaskTerminal(t, h.st, ppPart.Preview().OwnerID, admitPart.Task.ID, 5*time.Second)
	if snapPart.Status != store.TaskPartial {
		t.Fatalf("expected partial task, got %+v", snapPart)
	}
	ppPart.ClearSensitive()
	h.tracker.SetAdminEnabled("beB", true)

	rpPartRetry := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd1})
	ppPartRetry := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rpPartRetry, Actor: actorA, Reader: reader, IdempotencyKey: keyPart})
	admitPartReplay, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: ppPartRetry, Actor: actorA, IdempotencyKey: keyPart})
	if err != nil || !admitPartReplay.Replayed {
		t.Fatalf("partial task cross-snapshot replay failed: res=%+v err=%v", admitPartReplay, err)
	}
	if admitPartReplay.TotalNodeUnits != 6 || admitPartReplay.TotalWorkUnits != 54 ||
		*admitPartReplay.SettledNodeUnits != 3 || *admitPartReplay.SettledWorkUnits != 24 ||
		*admitPartReplay.ReplayAddedNodeUnits != 0 || *admitPartReplay.ReplayAddedWorkUnits != 0 ||
		admitPartReplay.UnitPlans[0].QuotaState != "used" || admitPartReplay.UnitPlans[1].QuotaState != "released" {
		t.Fatalf("partial settlement replay MUST distinguish planned 6/54 vs settled 3/24 vs replay_added 0/0: %+v", admitPartReplay)
	}
}

// TestV033_R3_R03DualPreparedSnapshotsAndSubmitTaskTxReplay reproduces Astra Round-3 R03 residual:
//  1. Two plans P1 (3 nodes [0,2,4], 6/54, A DNS=2) and P2 (2 nodes [0,2], 4/36, A DNS=1) prepared
//     under the same key before first commit -> Admit(P1) then Admit(P2) MUST return P1's exact 6/54
//     in BOTH top-level and Preview, with zero P2 indices/DNS bleeding through.
//  2. Same node count & 6/54 cost, ONLY subscription DNS changed (A DNS=2 vs A DNS=1) -> Admit(P2)
//     MUST NOT misidentify P2 as P1 (SnapshotRef proof fails -> honest HistoricalUnavailable summary).
//  3. Concurrent Admit(P1) and Admit(P2) serialized on SQLite write lock so the loser hits
//     SubmitTask inside-transaction replay (`admitRes.Replayed == true`) -> loser's response unifies
//     through buildReplayedAdmitResult matching winner's exact persisted cost & SnapshotRef with zero loser data!
func TestV033_R3_R03DualPreparedSnapshotsAndSubmitTaskTxReplay(t *testing.T) {
	ctx := context.Background()
	h := newM11Harness(t, "pipeline", 3, 3, standardSuccessBehavior, standardSuccessBehavior, standardSuccessBehavior, func(pol *access.TelegramPolicy) {
		pol.AllowSubscriptionImport = true
	})
	actorA := dmActor(m09UserAUID)

	// Enable global DNS injection on SpeedAB via a dedicated harness rule? Even simpler:
	// use /speed_ab?d=8&t=1? Wait: let's test BOTH /speed_ab (6/54 vs 4/36) AND /ping_dns_inj (same node count, DNS 2 vs 1)!
	// Even better: embed a custom YAML with enableDNSInject: true on SpeedAB OR test both in one clean server!
	yamlP1ThreeNodesDNS2 := []byte(`dns:
  nameserver:
    - "9.9.9.9"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P1_1"
  - name: "HK Relay"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P1_2"
  - name: "HK Alpha"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P1_3"
  - name: "JP Direct"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P1_4"
  - name: "HK Beta"
    type: ss
    server: 9.9.9.9
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P1_5"
`)

	// Updated upstream: HK Beta -> JP Beta (only 2 HK nodes [0,2], 4/36) + DNS duplicates beA (1.1.1.1:53 -> A DNS=1).
	yamlP2TwoNodesDNS1 := []byte(`dns:
  nameserver:
    - "1.1.1.1:53"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P2_1"
  - name: "HK Relay"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P2_2"
  - name: "HK Alpha"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P2_3"
  - name: "JP Direct"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P2_4"
  - name: "JP Beta"
    type: ss
    server: 9.9.9.9
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_P2_5"
`)

	// Same 3 HK nodes ([0,2,4], same 6/54 cost), ONLY DNS changed from 9.9.9.9 -> 1.1.1.1:53 (A DNS=1 instead of 2)!
	yamlP2SameNodesDNS1 := []byte(`dns:
  nameserver:
    - "1.1.1.1:53"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_SAME_1"
  - name: "HK Relay"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_SAME_2"
  - name: "HK Alpha"
    type: ss
    server: 8.8.8.8
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_SAME_3"
  - name: "JP Direct"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_SAME_4"
  - name: "HK Beta"
    type: ss
    server: 9.9.9.9
    port: 443
    cipher: aes-128-gcm
    password: "SYNTH_R3_SAME_5"
`)

	var mu sync.Mutex
	var currentBody []byte
	setBody := func(b []byte) {
		mu.Lock()
		currentBody = b
		mu.Unlock()
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		b := currentBody
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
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

	// --- Scenario 1: P1 (3 nodes [0,2,4], 6/54) & P2 (2 nodes [0,2], 4/36) both prepared before first Admit ---
	t.Run("dual_prepared_different_nodes_and_cost", func(t *testing.T) {
		const key = "r3-dual-snap-diff-01"
		const cmd = "/speed_ab probe HK Relay"

		setBody(yamlP1ThreeNodesDNS2)
		rp1 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p1 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp1, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p1.Status() != StatusReady || *p1.Preview().Quota.WorkUnits != 54 {
			t.Fatalf("P1 prepare mismatch: %+v", p1.Preview())
		}
		p1SnapID := p1.SnapshotID()

		// Prepare P2 BEFORE admitting P1, after upstream content changed!
		setBody(yamlP2TwoNodesDNS1)
		rp2 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p2 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp2, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p2.Status() != StatusReady || *p2.Preview().Quota.WorkUnits != 36 {
			t.Fatalf("P2 prepare mismatch: %+v", p2.Preview())
		}

		dialsABefore, dialsBBefore := h.beA.dialCount(), h.beB.dialCount()
		res1, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p1, Actor: actorA, IdempotencyKey: key})
		if err != nil || res1.Replayed || res1.TotalNodeUnits != 6 || res1.TotalWorkUnits != 54 {
			t.Fatalf("Admit(P1) failed: res=%+v err=%v", res1, err)
		}
		snap1 := waitForTaskTerminal(t, h.st, p1.Preview().OwnerID, res1.Task.ID, 5*time.Second)
		if snap1.Status != store.TaskSucceeded {
			t.Fatalf("P1 task failed: %+v", snap1)
		}
		p1.ClearSensitive()

		// Now Admit(P2) under the SAME key!
		res2, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p2, Actor: actorA, IdempotencyKey: key})
		if err != nil || !res2.Replayed || res2.Task.ID != res1.Task.ID {
			t.Fatalf("Admit(P2) must replay P1's task: res=%+v err=%v", res2, err)
		}
		// Top-level AND Preview MUST BOTH report P1's exact 6/54 & 24+30, NEVER P2's 4/36, [0,2], or DNS!
		if res2.TotalNodeUnits != 6 || res2.TotalWorkUnits != 54 ||
			*res2.SettledNodeUnits != 6 || *res2.SettledWorkUnits != 54 ||
			*res2.ReplayAddedNodeUnits != 0 || *res2.ReplayAddedWorkUnits != 0 {
			t.Fatalf("R03: top-level replay cost mismatch: %+v", res2)
		}
		pv2 := res2.Preview
		if pv2.Quota.Status != "replayed_committed" ||
			pv2.Quota.NodeCount == nil || *pv2.Quota.NodeCount != 3 ||
			pv2.Quota.NodeUnits == nil || *pv2.Quota.NodeUnits != 6 ||
			pv2.Quota.WorkUnits == nil || *pv2.Quota.WorkUnits != 54 ||
			pv2.Quota.SettledNodeUnits == nil || *pv2.Quota.SettledNodeUnits != 6 ||
			pv2.Quota.SettledWorkUnits == nil || *pv2.Quota.SettledWorkUnits != 54 ||
			pv2.Quota.ReplayAddedNodeUnits == nil || *pv2.Quota.ReplayAddedNodeUnits != 0 ||
			pv2.Quota.ReplayAddedWorkUnits == nil || *pv2.Quota.ReplayAddedWorkUnits != 0 {
			t.Fatalf("R03: Preview.Quota MUST match P1's 6/54 (NOT P2's 4/36!): %+v", pv2.Quota)
		}
		if pv2.PreparedNodes != nil {
			t.Fatalf("R03: Preview.PreparedNodes MUST NOT carry P2's [0,2] indices: %+v", pv2.PreparedNodes)
		}
		if pv2.SnapshotRef != p1SnapID {
			t.Fatalf("R03: Preview.SnapshotRef must reference P1 (%q), not P2 (%q): got %q", p1SnapID, p2.SnapshotID(), pv2.SnapshotRef)
		}
		if len(res2.UnitPlans) != 2 || len(pv2.UnitPlans) != 2 ||
			res2.UnitPlans[0].WorkCost != 24 || res2.UnitPlans[1].WorkCost != 30 ||
			pv2.UnitPlans[0].WorkCost != 24 || pv2.UnitPlans[1].WorkCost != 30 ||
			!res2.UnitPlans[0].HistoricalSummaryOnly || !pv2.UnitPlans[0].HistoricalSummaryOnly {
			t.Fatalf("R03: both top-level & Preview UnitPlans must report P1's 24+30 historical summary: top=%+v pv=%+v", res2.UnitPlans, pv2.UnitPlans)
		}
		if pv2.Backends.Selected[0].DownloadTargetKind != HistoricalUnavailable || pv2.Backends.Selected[0].DNSSource != HistoricalUnavailable || pv2.Backends.Selected[0].DNSCount != 0 {
			t.Fatalf("R03: unpersisted P1 download/DNS must be marked unavailable (never P2 values): %+v", pv2.Backends.Selected[0])
		}
		if h.beA.dialCount() != dialsABefore+1 || h.beB.dialCount() != dialsBBefore+1 {
			t.Fatalf("R03: P2 replay must NOT dial A or B again: A=%d B=%d", h.beA.dialCount()-dialsABefore, h.beB.dialCount()-dialsBBefore)
		}
	})

	// --- Scenario 2: Same 3 nodes & same 6/0 cost, ONLY subscription DNS changed (A DNS=2 vs A DNS=1) ---
	t.Run("dual_prepared_same_node_count_only_dns_changed", func(t *testing.T) {
		const key = "r3-dual-snap-same-nodes-dns-01"
		const cmd = "/ping_dns_inj probe HK Relay"

		setBody(yamlP1ThreeNodesDNS2)
		rp1 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p1 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp1, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p1.Status() != StatusReady || p1.Preview().Backends.Selected[0].DNSCount != 2 {
			t.Fatalf("P1 ping_dns_inj expected A DNS=2: %+v", p1.Preview().Backends.Selected)
		}

		setBody(yamlP2SameNodesDNS1)
		rp2 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p2 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp2, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p2.Status() != StatusReady || p2.Preview().Backends.Selected[0].DNSCount != 1 {
			t.Fatalf("P2 ping_dns_inj expected A DNS=1: %+v", p2.Preview().Backends.Selected)
		}

		res1, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p1, Actor: actorA, IdempotencyKey: key})
		if err != nil || res1.Replayed {
			t.Fatalf("Admit(P1) failed: %v", err)
		}
		_ = waitForTaskTerminal(t, h.st, p1.Preview().OwnerID, res1.Task.ID, 5*time.Second)

		// Replay using P2 (SAME 3 nodes, SAME 2 units, SAME 6/0 cost, DIFFERENT DNS=1!) -> MUST NOT misidentify P2 as P1!
		res2, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p2, Actor: actorA, IdempotencyKey: key})
		if err != nil || !res2.Replayed || res2.Task.ID != res1.Task.ID {
			t.Fatalf("Admit(P2) replay failed: res=%+v err=%v", res2, err)
		}
		if !res2.UnitPlans[0].HistoricalSummaryOnly || res2.Preview.Backends.Selected[0].DNSSource != HistoricalUnavailable || res2.Preview.Backends.Selected[0].DNSCount != 0 {
			t.Fatalf("R03: same node count + different DNS MUST NOT reuse P2's DNS=1 as P1's result: unit=%+v sel=%+v",
				res2.UnitPlans[0], res2.Preview.Backends.Selected[0])
		}
		if res2.Preview.SnapshotRef != p1.SnapshotID() {
			t.Fatalf("expected SnapshotRef=%q (P1), got %q", p1.SnapshotID(), res2.Preview.SnapshotRef)
		}

		// Control: replaying using P1 itself (proven SnapshotRef match!) STILL retains P1's verified DNS=2!
		res1Again, err := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p1, Actor: actorA, IdempotencyKey: key})
		if err != nil || !res1Again.Replayed || res1Again.Task.ID != res1.Task.ID {
			t.Fatalf("Admit(P1) in-place replay failed: res=%+v err=%v", res1Again, err)
		}
		if res1Again.UnitPlans[0].HistoricalSummaryOnly || res1Again.Preview.Backends.Selected[0].DNSCount != 2 {
			t.Fatalf("in-place P1 replay should preserve verified P1 DNS=2: unit=%+v sel=%+v",
				res1Again.UnitPlans[0], res1Again.Preview.Backends.Selected[0])
		}
	})

	// --- Scenario 3: Concurrent SubmitTask inside-tx replay race (both P1 & P2 pass early LookupIdempotency!) ---
	t.Run("concurrent_submit_task_tx_replay_unifies_summary", func(t *testing.T) {
		const key = "r3-dual-snap-tx-race-01"
		const cmd = "/speed_ab probe HK Relay"

		setBody(yamlP1ThreeNodesDNS2)
		rp1 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p1 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp1, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p1.Status() != StatusReady || *p1.Preview().Quota.WorkUnits != 54 {
			t.Fatalf("P1 prepare failed: %+v", p1.Preview())
		}

		setBody(yamlP2TwoNodesDNS1)
		rp2 := h.resolver.Resolve(ctx, ResolveInput{Actor: actorA, RawText: cmd})
		p2 := h.admitter.Prepare(ctx, h.resolver, PrepareInput{Plan: rp2, Actor: actorA, Reader: reader, IdempotencyKey: key})
		if p2.Status() != StatusReady || *p2.Preview().Quota.WorkUnits != 36 {
			t.Fatalf("P2 prepare failed: %+v", p2.Preview())
		}

		// Hold SQLite Store write lock so BOTH Admit(P1) and Admit(P2) pass their read-only pre-check
		// LookupIdempotency (both see found==false) and serialize strictly inside SubmitTask/AdmitTask!
		lockHeld := make(chan struct{})
		releaseLock := make(chan struct{})
		blockerDone := make(chan error, 1)
		go func() {
			_, bErr := h.st.ChangeTelegramGrant(context.Background(), h.keys, store.GrantChangeInput{
				CallerID: "r3-tx-race-holder", IdempotencyKey: "r3-tx-race-blocker",
				TelegramUID: 999888779, Permission: store.PermissionUse, Enabled: true,
				ExpectedRevision: 0,
				CommitHook: func(tx *sql.Tx) error {
					close(lockHeld)
					<-releaseLock
					return tx.Commit()
				},
			})
			blockerDone <- bErr
		}()
		<-lockHeld

		type admitOut struct {
			res AdmitPlanResult
			err error
		}
		ch1 := make(chan admitOut, 1)
		ch2 := make(chan admitOut, 1)
		go func() {
			r, e := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p1, Actor: actorA, IdempotencyKey: key})
			ch1 <- admitOut{r, e}
		}()
		go func() {
			r, e := h.admitter.Admit(ctx, AdmitPlanInput{Prepared: p2, Actor: actorA, IdempotencyKey: key})
			ch2 <- admitOut{r, e}
		}()
		// Give both goroutines a moment to pass read-only LookupIdempotency and queue on Store.mu inside AdmitTask.
		time.Sleep(100 * time.Millisecond)
		close(releaseLock)
		if bErr := <-blockerDone; bErr != nil {
			t.Fatalf("blocker tx failed: %v", bErr)
		}

		o1, o2 := <-ch1, <-ch2
		if o1.err != nil || o2.err != nil {
			t.Fatalf("concurrent dual-snapshot Admit errors: o1=%v o2=%v", o1.err, o2.err)
		}
		if o1.res.Task.ID != o2.res.Task.ID {
			t.Fatalf("concurrent submits created 2 tasks: %s vs %s", o1.res.Task.ID, o2.res.Task.ID)
		}
		if o1.res.Replayed == o2.res.Replayed {
			t.Fatalf("expected exactly 1 winner (Replayed=false) and 1 tx-replay loser (Replayed=true): o1=%v o2=%v", o1.res.Replayed, o2.res.Replayed)
		}

		winner, loser := o1.res, o2.res
		winSnapID := p1.SnapshotID()
		if o2.res.Replayed == false {
			winner, loser = o2.res, o1.res
			winSnapID = p2.SnapshotID()
		}
		_ = waitForTaskTerminal(t, h.st, p1.Preview().OwnerID, winner.Task.ID, 5*time.Second)

		// Loser's response (returned via SubmitTask tx-replay!) MUST match winner's exact cost & SnapshotRef
		// and NEVER mix loser's PreparedNodes or Preview cost!
		if loser.TotalNodeUnits != winner.TotalNodeUnits || loser.TotalWorkUnits != winner.TotalWorkUnits ||
			loser.Preview.Quota.NodeUnits == nil || *loser.Preview.Quota.NodeUnits != winner.TotalNodeUnits ||
			loser.Preview.Quota.WorkUnits == nil || *loser.Preview.Quota.WorkUnits != int64(winner.TotalWorkUnits) ||
			loser.Preview.PreparedNodes != nil ||
			loser.Preview.SnapshotRef != winSnapID ||
			loser.ReplayAddedNodeUnits == nil || *loser.ReplayAddedNodeUnits != 0 ||
			loser.ReplayAddedWorkUnits == nil || *loser.ReplayAddedWorkUnits != 0 ||
			!loser.UnitPlans[0].HistoricalSummaryOnly {
			t.Fatalf("SubmitTask tx-replay loser mixed loser preview with winner task!\nwinner=%+v\nloser=%+v", winner, loser)
		}
	})
}
