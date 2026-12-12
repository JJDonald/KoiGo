package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
)

// countableLoopbackReader is a test-only stand-in SourceReader backed by local httptest.NewTLSServer
// endpoints so A09/A10 tests count exact external read & conversion requests WITHOUT weakening
// production importer.Service SSRF/public-IP checks (Spec §4.3).
type countableLoopbackReader struct {
	svc             *importer.Service
	httpClient      *http.Client
	routeHostToBase map[string]string // synthetic host (e.g. "sub.example.invalid") -> loopback httptest base URL
	subStoreYAML    map[string][]byte

	subHits      atomic.Int64
	cvtHits      atomic.Int64
	subStoreHits atomic.Int64
	docHits      atomic.Int64
	lastCvtQuery atomic.Value

	onBeforeHTTPSFetch func()
}

func (r *countableLoopbackReader) rewriteToLoopback(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	base, ok := r.routeHostToBase[strings.ToLower(u.Host)]
	if !ok {
		base, ok = r.routeHostToBase[strings.ToLower(u.Hostname())]
	}
	if !ok {
		return "", &api.ImportError{HTTPStatus: http.StatusForbidden, Code: "subscription_source_forbidden", Message: "unapproved test route"}
	}
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	bu.Path = u.Path
	bu.RawQuery = u.RawQuery
	return bu.String(), nil
}

func (r *countableLoopbackReader) FetchHTTPS(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchHTTPSSnapshot(ctx, principal, rawURL, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

func (r *countableLoopbackReader) FetchHTTPSSnapshot(ctx context.Context, principal *access.Principal, rawURL string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	if principal == nil || !principal.AllowSubscriptionImport {
		return importer.ImportedSnapshot{}, &api.ImportError{HTTPStatus: http.StatusForbidden, Code: "subscription_import_forbidden", Message: "principal not authorized for subscription import"}
	}
	if r.onBeforeHTTPSFetch != nil {
		r.onBeforeHTTPSFetch()
	}
	target, err := r.rewriteToLoopback(rawURL)
	if err != nil {
		return importer.ImportedSnapshot{}, err
	}
	r.subHits.Add(1)
	return r.doLoopbackGETSnapshot(ctx, target, hardMaxNodes)
}

func (r *countableLoopbackReader) FetchConvertedHTTPS(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchConvertedHTTPSSnapshot(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, renderedConverterURL, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

func (r *countableLoopbackReader) FetchConvertedHTTPSSnapshot(ctx context.Context, principal *access.Principal, policy importer.SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, renderedConverterURL string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	if principal == nil || !principal.AllowSubscriptionImport {
		return importer.ImportedSnapshot{}, &api.ImportError{HTTPStatus: http.StatusForbidden, Code: "subscription_import_forbidden", Message: "principal not authorized for subscription import"}
	}
	if _, err := importer.AuthorizeConversion(policy, ownerID, isPrivateRule, rawSourceURL); err != nil {
		return importer.ImportedSnapshot{}, err
	}
	target, err := r.rewriteToLoopback(renderedConverterURL)
	if err != nil {
		return importer.ImportedSnapshot{}, err
	}
	if pu, err := url.Parse(renderedConverterURL); err == nil {
		r.lastCvtQuery.Store(pu.RawQuery)
	}
	r.cvtHits.Add(1)
	return r.doLoopbackGETSnapshot(ctx, target, hardMaxNodes)
}

func (r *countableLoopbackReader) FetchSubStore(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchSubStoreSnapshot(ctx, principal, resourceID, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

func (r *countableLoopbackReader) FetchSubStoreSnapshot(ctx context.Context, principal *access.Principal, resourceID string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	if principal == nil || !principal.CanUseSubStoreResource(resourceID) {
		return importer.ImportedSnapshot{}, &api.ImportError{HTTPStatus: http.StatusForbidden, Code: "substore_resource_forbidden", Message: "substore alias forbidden"}
	}
	body, ok := r.subStoreYAML[resourceID]
	if !ok {
		return importer.ImportedSnapshot{}, &api.ImportError{HTTPStatus: http.StatusForbidden, Code: "substore_resource_forbidden", Message: "substore alias unknown"}
	}
	if err := ctx.Err(); err != nil {
		return importer.ImportedSnapshot{}, err
	}
	r.subStoreHits.Add(1)
	return r.svc.ParseAndValidateDocumentSnapshot(body, hardMaxNodes)
}

func (r *countableLoopbackReader) ValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := r.ValidateDocumentSnapshot(body, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

func (r *countableLoopbackReader) ValidateDocumentSnapshot(body []byte, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	r.docHits.Add(1)
	return r.svc.ParseAndValidateDocumentSnapshot(body, hardMaxNodes)
}

func (r *countableLoopbackReader) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	return r.svc.ValidateLocalNodes(nodes, hardMaxNodes)
}

func (r *countableLoopbackReader) MaxBodyBytes() int64 { return r.svc.MaxBodyBytes() }
func (r *countableLoopbackReader) InputHardMaxNodes() int {
	return r.svc.InputHardMaxNodes()
}

func (r *countableLoopbackReader) doLoopbackGETSnapshot(ctx context.Context, target string, hardMaxNodes int) (importer.ImportedSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return importer.ImportedSnapshot{}, err
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return importer.ImportedSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return importer.ImportedSnapshot{}, &api.ImportError{HTTPStatus: http.StatusBadGateway, Code: "subscription_fetch_failed", Message: "upstream non-200"}
	}
	body, err := importer.ReadBoundedHTTPBody(resp, r.svc.MaxBodyBytes())
	if err != nil {
		return importer.ImportedSnapshot{}, err
	}
	return r.svc.ParseAndValidateDocumentSnapshot(body, hardMaxNodes)
}

func sampleFiveNodeClashYAML(secretNodeMarker, secretPassMarker string) []byte {
	return []byte(fmt.Sprintf(`proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "JP Beta"
    type: ss
    server: 1.0.0.1
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "HK Alpha"
    type: vmess
    server: 8.8.8.8
    port: 443
    uuid: "00000000-0000-4000-8000-000000000001"
    alterId: 0
    cipher: auto
  - name: "HK Trial %s"
    type: ss
    server: 8.8.4.4
    port: 443
    cipher: aes-128-gcm
    password: "%s"
  - name: "US Gamma"
    type: trojan
    server: 9.9.9.9
    port: 443
    password: "%s"
`, secretPassMarker, secretPassMarker, secretNodeMarker, secretPassMarker, secretPassMarker))
}

func newM10Env(t *testing.T, maxNodesPerTask int, inputHardMax int, maxBodyBytes int64) (*m09TestEnv, *importer.Service) {
	t.Helper()
	ctx := context.Background()

	dk := make([]byte, 32)
	ik := make([]byte, 32)
	_, _ = rand.Read(dk)
	_, _ = rand.Read(ik)
	t.Setenv("TEST_M10_DK", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("TEST_M10_IK", base64.StdEncoding.EncodeToString(ik))
	keys, err := store.LoadCryptoKeyRingFromEnv("TEST_M10_DK", "TEST_M10_IK")
	if err != nil {
		t.Fatal(err)
	}

	staticYAML := `log-level: info
bot:
  bot-token: "9988776655:SYNTH_M10_BOT_TOKEN"
  commands:
    - name: scan
      rule: Probe
      enable: true
    - name: capped
      rule: CappedTpl
      enable: true
rules:
  - name: Probe
    slaveid: ["east", "west"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN", "SPEED_AVERAGE", "SPEED_MAX"]
    runtime:
      sort: "o"
  - name: CappedTpl
    slaveid: ["east"]
    script: ["TEST_PING_RTT", "TEST_PING_CONN"]
    runtime:
      sort: "o"
      speedNodes: 2
slaveConfig:
  speedScheduling: pipeline
  slaves:
    - id: "east"
      type: miaospeed
      address: "east.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "synth-m10-east-tok"
      option:
        apiVersion: 1
        downloadDuration: 8
        downloadThreading: 1
    - id: "west"
      type: miaospeed
      address: "west.example.invalid:443"
      tls: true
      invoker: "100001"
      token: "synth-m10-west-tok"
      option:
        apiVersion: 2
        downloadDuration: 5
        downloadThreading: 2
`
	cat, err := migrate.LoadStaticCatalogBytes([]byte(staticYAML), "")
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "private", "m10.db")
	dummyCfg := filepath.Join(tmpDir, "src.yaml")
	sortO := "o"
	if _, err := store.ApplyTrialMigration(ctx, dbPath, dummyCfg, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_m10_seed_0001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "m10-seed",
		CountsJSON:    `{"identities":2,"private_rules":2}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{
			{
				Key: "userA", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserAUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserAUIDStr},
				Source:  "koipy_yaml",
				Grants:  []store.TrialGrantInput{{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"}},
			},
			{
				Key: "userB", Kind: store.IdentityKindTelegramUID, LookupValue: m09UserBUIDStr,
				Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: m09UserBUIDStr},
				Source:  "koipy_yaml",
				Grants:  []store.TrialGrantInput{{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"}},
			},
		},
		PrivateRules: []store.TrialPrivateRuleInput{
			{
				OwnerKey: "userA", ExactName: "probe", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "probe",
					URL:            "https://sub.example.invalid/priv?token=SENSITIVE_URL_TOKEN_883&a=1",
					SlaveIDs:       []string{"east", "west"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortO},
				},
			},
			{
				OwnerKey: "userA", ExactName: "already_cvt", Status: store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "already_cvt",
					URL:            "https://sub.example.invalid/feed?target=clash&token=SENSITIVE_URL_TOKEN_883",
					SlaveIDs:       []string{"east"},
					Runtime:        &store.PrivateRuleRuntime{Sort: &sortO},
				},
			},
		},
	}); err != nil {
		t.Fatalf("ApplyTrialMigration: %v", err)
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if maxNodesPerTask <= 0 {
		maxNodesPerTask = 50
	}
	tgAuth, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
		AllowedBackends:            []string{"east", "west"},
		AllowedModes:               []string{"ping", "speed"},
		MaxConcurrency:             2,
		MaxQueueDepth:              4,
		MaxNodesPerTask:            maxNodesPerTask,
		DailyNodeUnitLimit:         1000,
		DailyWorkLimit:             10000,
		MaxDownloadDurationS:       30,
		MaxDownloadThreads:         4,
		AllowSubscriptionImport:    true,
		AllowedSubscriptionSources: []string{"sub.example.invalid"},
		AllowedSubStoreResources:   []string{"approved_pool"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResolver(cat, tgAuth)
	if err != nil {
		t.Fatal(err)
	}

	if inputHardMax <= 0 {
		inputHardMax = 200
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 1 << 20
	}
	impSvc, err := importer.New(importer.Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   true,
			ApprovedHosts:             []string{"sub.example.invalid", "cvt.example.invalid"},
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxBytes:                  maxBodyBytes,
			MaxNodes:                  inputHardMax,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return &m09TestEnv{
		t:       t,
		st:      st,
		keys:    keys,
		catalog: cat,
		tgAuth:  tgAuth,
		res:     res,
		now:     time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}, impSvc
}

func TestM10_A09_InputAdaptersConversionCountingSingleSnapshotAndRevocation(t *testing.T) {
	ctx := context.Background()
	env, impSvc := newM10Env(t, 50, 200, 1<<20)
	actorA := dmActor(m09UserAUID)
	actorB := dmActor(m09UserBUID)

	docYAML := sampleFiveNodeClashYAML("M10_NODE_A09", "SYNTH_PASS_A09")

	// Start two countable local TLS servers (direct subscription + external subconverter stand-in).
	var srvSubHits, srvCvtHits atomic.Int64
	subSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvSubHits.Add(1)
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(docYAML)
	}))
	defer subSrv.Close()

	cvtSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvCvtHits.Add(1)
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(docYAML)
	}))
	defer cvtSrv.Close()

	// Share both test server certs on one client.
	client := subSrv.Client()
	// Make a single transport trusting both test servers via custom RoundTripper dispatch.
	dualClient := &http.Client{
		Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasPrefix(req.URL.String(), cvtSrv.URL) {
				return cvtSrv.Client().Transport.RoundTrip(req)
			}
			return client.Transport.RoundTrip(req)
		}),
	}

	reader := &countableLoopbackReader{
		svc:        impSvc,
		httpClient: dualClient,
		routeHostToBase: map[string]string{
			"sub.example.invalid": subSrv.URL,
			"cvt.example.invalid": cvtSrv.URL,
		},
		subStoreYAML: map[string][]byte{
			"approved_pool": docYAML,
		},
	}

	// 1. All 4 input adapters (private rule, reply document, controlled HTTPS, approved Sub-Store alias) yield equivalent nodes!
	pRule := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan probe", Now: env.now})
	prepRule := env.res.Prepare(ctx, PrepareInput{Plan: pRule, Actor: actorA, Reader: reader, Now: env.now})
	if prepRule.Status() != StatusReady {
		t.Fatalf("private_rule Prepare failed: %+v", prepRule.Preview())
	}

	pDoc := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/scan ×",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#0", Kind: "document", Filename: "/etc/passwd", SizeBytes: int64(len(docYAML)), HasContent: true}},
		},
		Now: env.now,
	})
	prepDoc := env.res.Prepare(ctx, PrepareInput{Plan: pDoc, Actor: actorA, Reader: reader, DocumentReader: bytes.NewReader(docYAML), Now: env.now})
	if prepDoc.Status() != StatusReady {
		t.Fatalf("reply_document Prepare failed: %+v", prepDoc.Preview())
	}

	pHTTPS := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan https://sub.example.invalid/direct", Now: env.now})
	prepHTTPS := env.res.Prepare(ctx, PrepareInput{Plan: pHTTPS, Actor: actorA, Reader: reader, Now: env.now})
	if prepHTTPS.Status() != StatusReady {
		t.Fatalf("https_url Prepare failed: %+v", prepHTTPS.Preview())
	}

	pSS := env.res.Resolve(ctx, ResolveInput{
		Actor:     actorA,
		RawText:   "/scan",
		Selection: SelectionOverrides{SourceKind: "substore_alias", SourceRef: "approved_pool"},
		Now:       env.now,
	})
	prepSS := env.res.Prepare(ctx, PrepareInput{Plan: pSS, Actor: actorA, Reader: reader, Now: env.now})
	if prepSS.Status() != StatusReady {
		t.Fatalf("substore_alias Prepare failed: %+v", prepSS.Preview())
	}

	if !reflect.DeepEqual(prepRule.private.nodes, prepDoc.private.nodes) ||
		!reflect.DeepEqual(prepRule.private.nodes, prepHTTPS.private.nodes) ||
		!reflect.DeepEqual(prepRule.private.nodes, prepSS.private.nodes) {
		t.Fatal("all 4 input adapters must produce equivalent validated node lists")
	}
	// Verify accurate per-backend quota preview on 5 nodes across east (8s*1t) + west (5s*2t):
	// node_units = 5*2 = 10; work_units = 5*8*1 + 5*5*2 = 40 + 50 = 90!
	if *prepRule.Preview().Quota.NodeCount != 5 || *prepRule.Preview().Quota.NodeUnits != 10 || *prepRule.Preview().Quota.WorkUnits != 90 {
		t.Fatalf("unexpected prepared quota preview: %+v", prepRule.Preview().Quota)
	}

	// Verify single snapshot reuse: calling Preview() repeatedly NEVER triggers additional reads!
	beforeSub := srvSubHits.Load()
	_ = prepRule.Preview()
	_ = prepRule.Preview()
	if srvSubHits.Load() != beforeSub {
		t.Fatal("Preview() must reuse single immutable snapshot without re-fetching")
	}

	// 2. Countable gate checks: incomplete selection, unauthorized actor, cross-user plan reuse -> ZERO external reads!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	reader.subStoreHits.Store(0)

	pIncomplete := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/test", Now: env.now})
	if prep := env.res.Prepare(ctx, PrepareInput{Plan: pIncomplete, Actor: actorA, Reader: reader, Now: env.now}); prep.Status() != StatusBlocked {
		t.Fatalf("incomplete plan must block Prepare: %+v", prep.Preview())
	}
	if prep := env.res.Prepare(ctx, PrepareInput{Plan: pRule, Actor: actorB, Reader: reader, Now: env.now}); prep.Status() != StatusBlocked || !hasDiagCode(prep.Preview().Diagnostics, "plan_owner_mismatch") {
		t.Fatalf("cross-user plan reuse MUST block: %+v", prep.Preview())
	}
	if srvSubHits.Load() != 0 || srvCvtHits.Load() != 0 || reader.subStoreHits.Load() != 0 {
		t.Fatalf("blocked/incomplete/cross-user Prepare MUST make ZERO external reads: sub=%d cvt=%d ss=%d",
			srvSubHits.Load(), srvCvtHits.Load(), reader.subStoreHits.Load())
	}

	// 3. Controlled conversion counting:
	approvedCvt := importer.SubconverterPolicy{
		Enabled:                true,
		Template:               "https://$Host/sub?target=$Target&url=$EncodedURL",
		Host:                   "cvt.example.invalid",
		Target:                 "clash",
		AllowedConverterHosts:  []string{"cvt.example.invalid"},
		AllowedForwardSources:  []string{"sub.example.invalid"},
		AllowedOwners:          []string{prepRule.Preview().OwnerID},
		AllowForwardPrivateURL: false, // private_rule forwarding denied by default!
	}

	// 3a. `nocvt=true` skips conversion -> 0 cvt hits, 1 direct hit.
	pNoCvt := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan?nocvt=true https://sub.example.invalid/raw", Now: env.now})
	prepNoCvt := env.res.Prepare(ctx, PrepareInput{Plan: pNoCvt, Actor: actorA, Reader: reader, Subconverter: approvedCvt, Now: env.now})
	if prepNoCvt.Status() != StatusReady || prepNoCvt.Preview().PreparedNodes.Conversion.Action != "skipped_nocvt" || srvCvtHits.Load() != 0 || srvSubHits.Load() != 1 {
		t.Fatalf("nocvt=true must skip converter (cvt=0, sub=1): status=%s conv=%+v cvt=%d sub=%d",
			prepNoCvt.Status(), prepNoCvt.Preview().PreparedNodes, srvCvtHits.Load(), srvSubHits.Load())
	}

	// 3b. Already has real `?target=clash` query param -> 0 cvt hits, 1 direct hit!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	pHasTarget := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan already_cvt", Now: env.now})
	prepHasTarget := env.res.Prepare(ctx, PrepareInput{Plan: pHasTarget, Actor: actorA, Reader: reader, Subconverter: approvedCvt, Now: env.now})
	if prepHasTarget.Status() != StatusReady || prepHasTarget.Preview().PreparedNodes.Conversion.Action != "skipped_has_target" || srvCvtHits.Load() != 0 || srvSubHits.Load() != 1 {
		t.Fatalf("already-converted ?target= URL must skip converter: status=%s cvt=%d sub=%d", prepHasTarget.Status(), srvCvtHits.Load(), srvSubHits.Load())
	}

	// 3c. "target" ONLY in URL path `/target/sub` is NOT a `target` query key -> approved HTTPS URL IS converted ONCE!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	pPathTarget := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan https://sub.example.invalid/target/sub?k=1", Now: env.now})
	prepPathTarget := env.res.Prepare(ctx, PrepareInput{Plan: pPathTarget, Actor: actorA, Reader: reader, Subconverter: approvedCvt, Now: env.now})
	if prepPathTarget.Status() != StatusReady || prepPathTarget.Preview().PreparedNodes.Conversion.Action != "converted" || srvCvtHits.Load() != 1 || srvSubHits.Load() != 0 {
		t.Fatalf("path containing 'target' must still convert when approved: status=%s cvt=%d sub=%d", prepPathTarget.Status(), srvCvtHits.Load(), srvSubHits.Load())
	}

	// 3d. Private rule forwarding DENIED when AllowForwardPrivateURL=false -> ZERO hits!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	prepPrivDenied := env.res.Prepare(ctx, PrepareInput{Plan: pRule, Actor: actorA, Reader: reader, Subconverter: approvedCvt, Now: env.now})
	if prepPrivDenied.Status() != StatusBlocked || !hasDiagCode(prepPrivDenied.Preview().Diagnostics, "subconverter_private_forward_forbidden") || srvCvtHits.Load() != 0 || srvSubHits.Load() != 0 {
		t.Fatalf("private_rule forwarding without explicit approval must block with 0 hits: %+v cvt=%d sub=%d", prepPrivDenied.Preview(), srvCvtHits.Load(), srvSubHits.Load())
	}

	// 3e. `nocvt=false` CANNOT enable unapproved conversion (when converter disabled -> 0 cvt hits)!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	pNoCvtFalse := env.res.Resolve(ctx, ResolveInput{Actor: actorA, RawText: "/scan?nocvt=false https://sub.example.invalid/raw", Now: env.now})
	prepNoCvtFalse := env.res.Prepare(ctx, PrepareInput{Plan: pNoCvtFalse, Actor: actorA, Reader: reader, Subconverter: importer.SubconverterPolicy{Enabled: false}, Now: env.now})
	if prepNoCvtFalse.Status() != StatusReady || srvCvtHits.Load() != 0 || srvSubHits.Load() != 1 {
		t.Fatalf("nocvt=false must never enable disabled converter: cvt=%d sub=%d", srvCvtHits.Load(), srvSubHits.Load())
	}

	// 3f. Built-in converter mode -> StatusUnsupported with 0 hits!
	srvSubHits.Store(0)
	srvCvtHits.Store(0)
	prepBuiltin := env.res.Prepare(ctx, PrepareInput{Plan: pPathTarget, Actor: actorA, Reader: reader, Subconverter: importer.SubconverterPolicy{BuiltinMode: true}, Now: env.now})
	if prepBuiltin.Status() != StatusUnsupported || !hasDiagCode(prepBuiltin.Preview().Diagnostics, "subconverter_builtin_unsupported") || srvCvtHits.Load() != 0 || srvSubHits.Load() != 0 {
		t.Fatalf("builtin subconverter must return unsupported with 0 hits: %+v", prepBuiltin.Preview())
	}

	// 4. Mid-read revocation: revoke User A's `use` grant DURING the HTTPS fetch -> Prepare rejects & discards snapshot!
	var revokeOnce sync.Once
	reader.onBeforeHTTPSFetch = func() {
		revokeOnce.Do(func() {
			sub, _ := env.tgAuth.ResolveSubject(ctx, actorA, env.now)
			_, _ = env.st.ChangeTelegramGrant(ctx, env.keys, store.GrantChangeInput{
				CallerID: "portal", IdempotencyKey: "m10-midread-revoke",
				TelegramUID: m09UserAUID, Permission: store.PermissionUse, Enabled: false,
				ExpectedRevision: sub.Revision, Now: env.now,
			})
		})
	}
	prepMidRevoke := env.res.Prepare(ctx, PrepareInput{Plan: pHTTPS, Actor: actorA, Reader: reader, Now: env.now})
	reader.onBeforeHTTPSFetch = nil
	if prepMidRevoke.Status() != StatusBlocked || !hasDiagCode(prepMidRevoke.Preview().Diagnostics, "actor_use_revoked_mid_read") || !prepMidRevoke.IsCleared() {
		t.Fatalf("mid-read revocation MUST reject and wipe snapshot: %+v", prepMidRevoke.Preview())
	}

	// Cancelled context before Prepare -> ZERO hits!
	srvSubHits.Store(0)
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	prepCancel := env.res.Prepare(cancelCtx, PrepareInput{Plan: pHTTPS, Actor: actorA, Reader: reader, Now: env.now})
	if prepCancel.Status() != StatusBlocked || srvSubHits.Load() != 0 {
		t.Fatalf("cancelled Prepare must fail cleanly with 0 hits: status=%s hits=%d", prepCancel.Status(), srvSubHits.Load())
	}
}

func TestM10_A10_FilteringDuplicateOrderIndexMapLimitsAndZeroLeakage(t *testing.T) {
	ctx := context.Background()
	const (
		secretNodeMark = "SECRET_NODE_MARKER_A10_881"
		secretPassMark = "SECRET_PASS_MARKER_A10_882"
		secretRegex    = "SECRET_REGEX_A10_884"
	)

	// Case 1: 5 nodes with duplicate names ("HK Alpha" at orig 0 and orig 2), include HK, exclude Trial ->
	// keeps orig indices [0, 2] as input indices [0, 1], preserving duplicates & exact order!
	env, impSvc := newM10Env(t, 50, 200, 1<<20)
	actorA := dmActor(m09UserAUID)
	prodReader, err := NewImporterSourceReader(impSvc)
	if err != nil {
		t.Fatal(err)
	}
	docYAML := sampleFiveNodeClashYAML(secretNodeMark, secretPassMark)

	pFilt := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/scan × HK Trial",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#f", Kind: "document", Filename: "secret_filename_885.yaml", HasContent: true}},
		},
		Now: env.now,
	})
	prepFilt := env.res.Prepare(ctx, PrepareInput{Plan: pFilt, Actor: actorA, Reader: prodReader, DocumentContent: docYAML, Now: env.now})
	if prepFilt.Status() != StatusReady {
		t.Fatalf("expected ready after include=HK exclude=Trial: %+v", prepFilt.Preview())
	}
	wantMap := []NodeIndexMapping{{OriginalIndex: 0, InputIndex: 0}, {OriginalIndex: 2, InputIndex: 1}}
	if !reflect.DeepEqual(prepFilt.IndexMap(), wantMap) {
		t.Fatalf("original->input index map mismatch: got=%+v want=%+v", prepFilt.IndexMap(), wantMap)
	}
	if len(prepFilt.private.nodes) != 2 || prepFilt.private.nodes[0].Name != "HK Alpha" || prepFilt.private.nodes[1].Name != "HK Alpha" {
		t.Fatalf("duplicate node names must be preserved without merging: %+v", prepFilt.private.nodes)
	}
	if prepFilt.Preview().PreparedNodes.RawCount != 5 || prepFilt.Preview().PreparedNodes.FilteredCount != 2 ||
		!reflect.DeepEqual(prepFilt.Preview().PreparedNodes.OriginalIndices, []int{0, 2}) {
		t.Fatalf("unexpected prepared nodes preview: %+v", prepFilt.Preview().PreparedNodes)
	}

	// Case 2: Zero matches after filter -> rejected cleanly!
	pZero := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/scan × NOMATCH_ZZZ",
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#z", Kind: "document", HasContent: true}},
		},
		Now: env.now,
	})
	prepZero := env.res.Prepare(ctx, PrepareInput{Plan: pZero, Actor: actorA, Reader: prodReader, DocumentContent: docYAML, Now: env.now})
	if prepZero.Status() != StatusBlocked || !hasDiagCode(prepZero.Preview().Diagnostics, "filter_zero_matches") {
		t.Fatalf("zero matches after filter must reject: %+v", prepZero.Preview())
	}

	// Case 3: Post-filter limit (`CappedTpl` has `speedNodes: 2`) -> 2 matches pass, 3 matches REJECTED (never truncated!).
	pCapOK := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/capped × HK Trial",
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#c1", Kind: "document", HasContent: true}}},
		Now:     env.now,
	})
	if prep := env.res.Prepare(ctx, PrepareInput{Plan: pCapOK, Actor: actorA, Reader: prodReader, DocumentContent: docYAML, Now: env.now}); prep.Status() != StatusReady {
		t.Fatalf("2 filtered nodes <= speedNodes(2) must succeed: %+v", prep.Preview())
	}
	pCapOver := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/capped × HK", // matches 3 nodes (orig 0, 2, 3) > speedNodes(2)!
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#c2", Kind: "document", HasContent: true}}},
		Now:     env.now,
	})
	prepOver := env.res.Prepare(ctx, PrepareInput{Plan: pCapOver, Actor: actorA, Reader: prodReader, DocumentContent: docYAML, Now: env.now})
	if prepOver.Status() != StatusBlocked || !hasDiagCode(prepOver.Preview().Diagnostics, "filtered_node_limit_exceeded") {
		t.Fatalf("3 filtered nodes > speedNodes(2) MUST reject (never truncate): %+v", prepOver.Preview())
	}

	// Case 4: Input hard cap (4) MUST NOT be relaxed by post-filter even when filter would leave only 1 node!
	envHard, impHard := newM10Env(t, 50, 4, 1<<20)
	hardReader, _ := NewImporterSourceReader(impHard)
	pHard := envHard.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/scan × US", // would match only 1 node, but raw input has 5 > hard cap 4!
		Reply:   ReplyContext{Present: true, UseAsSource: true, Candidates: []ReplyAttachment{{ID: "att#h", Kind: "document", HasContent: true}}},
		Now:     envHard.now,
	})
	prepHard := envHard.res.Prepare(ctx, PrepareInput{Plan: pHard, Actor: actorA, Reader: hardReader, DocumentContent: docYAML, Now: envHard.now})
	if prepHard.Status() != StatusBlocked || !hasDiagCode(prepHard.Preview().Diagnostics, "input_node_limit_exceeded") {
		t.Fatalf("5 raw nodes > input hard cap 4 MUST reject BEFORE filtering: %+v", prepHard.Preview())
	}

	// Case 5: Dangerous node option inside document -> whole input rejected cleanly!
	badDoc := []byte("proxies:\n  - {name: Evil, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p, dialer-proxy: local}\n")
	prepBadNode := env.res.Prepare(ctx, PrepareInput{Plan: pFilt, Actor: actorA, Reader: prodReader, DocumentContent: badDoc, Now: env.now})
	if prepBadNode.Status() != StatusBlocked || !hasDiagCode(prepBadNode.Preview().Diagnostics, "forbidden_node_option") {
		t.Fatalf("dangerous node option must reject whole input: %+v", prepBadNode.Preview())
	}

	// Case 6: Privacy & Sanitization (PreparedPlan.MarshalJSON fails; Preview JSON leaks ZERO markers exact or lowercased!)
	pSens := env.res.Resolve(ctx, ResolveInput{
		Actor:   actorA,
		RawText: "/scan × " + secretNodeMark + "|" + secretRegex,
		Reply: ReplyContext{
			Present:     true,
			UseAsSource: true,
			Candidates:  []ReplyAttachment{{ID: "att#s", Kind: "document", Filename: "priv_file_secret_886.yaml", HasContent: true}},
		},
		Now: env.now,
	})
	prepSens := env.res.Prepare(ctx, PrepareInput{Plan: pSens, Actor: actorA, Reader: prodReader, DocumentContent: docYAML, Now: env.now})
	if prepSens.Status() != StatusReady {
		t.Fatalf("expected ready for sensitive marker node: %+v", prepSens.Preview())
	}
	if _, err := json.Marshal(prepSens); err == nil {
		t.Fatal("json.Marshal(PreparedPlan) MUST fail")
	}
	rawJSON, err := json.Marshal(prepSens.Preview())
	if err != nil {
		t.Fatal(err)
	}
	s := string(rawJSON)
	sLower := strings.ToLower(s)
	for _, m := range []string{m09UserAUIDStr, secretNodeMark, secretPassMark, secretRegex, "priv_file_secret_886.yaml", "8.8.4.4"} {
		if strings.Contains(s, m) || strings.Contains(sLower, strings.ToLower(m)) {
			t.Fatalf("PreparedPlan.Preview() leaked sensitive marker %q:\n%s", m, s)
		}
	}
	// Unsafe node display name must be sanitized to "node-0".
	if len(prepSens.Preview().PreparedNodes.DisplayAliases) != 1 || prepSens.Preview().PreparedNodes.DisplayAliases[0] != "node-0" {
		t.Fatalf("unsafe node name must be sanitized to node-0: %+v", prepSens.Preview().PreparedNodes.DisplayAliases)
	}
	prepSens.ClearSensitive()
	if !prepSens.IsCleared() || len(prepSens.private.nodes) != 0 {
		t.Fatal("ClearSensitive must wipe raw nodes and mark cleared")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
