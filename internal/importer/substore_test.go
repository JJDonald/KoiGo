package importer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
)

type fakeSubStoreAdapter struct {
	body []byte
	err  error
}

func (f *fakeSubStoreAdapter) FetchResource(_ context.Context, _ *access.Principal, _ string) ([]byte, error) {
	return f.body, f.err
}

func TestSubStoreAdapterAuthorizationOrderErrorsAndRedaction(t *testing.T) {
	const authSecret = "SUBSTORE_SUPER_SECRET_TOKEN_8842"
	const nodeSecret = "SUBSTORE_NODE_PASSWORD_7721"

	var hitCount atomic.Int32
	var lastMethod atomic.Value
	var lastAuth atomic.Value

	mux := http.NewServeMux()
	mux.HandleFunc("/download/demo", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		lastMethod.Store(r.Method)
		lastAuth.Store(r.Header.Get("X-SubStore-Auth"))
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(`proxies:
  - name: same-alias
    type: trojan
    server: s1.example.invalid
    port: 443
    password: ` + nodeSecret + `
  - name: same-alias
    type: ss
    server: s2.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: ` + nodeSecret + `
`))
	})
	mux.HandleFunc("/download/empty", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		_, _ = w.Write([]byte("proxies: []\n"))
	})
	mux.HandleFunc("/download/malformed", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		_, _ = w.Write([]byte("<html><body>error " + authSecret + " " + nodeSecret + "</body></html>"))
	})
	mux.HandleFunc("/download/badnode", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		_, _ = w.Write([]byte(`proxies:
  - name: ok
    type: trojan
    server: s1.example.invalid
    port: 443
  - name: evil
    type: trojan
    server: s2.example.invalid
    port: 443
    dialer-proxy: local-chain
`))
	})
	mux.HandleFunc("/download/slow", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/download/redirect", func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		http.Redirect(w, r, "/download/demo", http.StatusFound)
	})

	ssSrv := httptest.NewServer(mux)
	defer ssSrv.Close()

	// 1. Disabled by default: Sub-Store returns 403 while inline node validation works normally!
	disabledSvc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   false,
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
		},
		SubStore: config.SubStoreConfig{Enabled: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	alice := &access.Principal{
		ID:                       "alice",
		AllowedSubStoreResources: map[string]struct{}{"demo": {}, "empty": {}, "malformed": {}, "badnode": {}, "slow": {}, "redirect": {}, "bob-only": {}},
	}
	bob := &access.Principal{
		ID:                       "bob",
		AllowedSubStoreResources: map[string]struct{}{"bob-only": {}},
	}

	expectImportStatus(t, func() error {
		_, e := disabledSvc.ImportSubStore(context.Background(), alice, "demo", 10)
		return e
	}, http.StatusForbidden, authSecret)
	if err := disabledSvc.ValidateInlineNode("name: ok\ntype: trojan\nserver: ok.example.invalid\nport: 443\n"); err != nil {
		t.Fatalf("inline path must remain usable when substore is disabled: %v", err)
	}

	// 2. Enabled Sub-Store adapter with pre-authorized aliases & env-backed auth header.
	svc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   false,
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
		},
		SubStore: config.SubStoreConfig{
			Enabled:        true,
			BaseURL:        ssSrv.URL,
			AuthHeaderName: "X-SubStore-Auth",
			AuthScheme:     "Token",
			Timeout:        "150ms",
			MaxBytes:       65536,
			MaxNodes:       10,
			Resources: []config.SubStoreResourceConfig{
				{ID: "demo", Path: "/download/demo?target=ClashMeta", AllowedPrincipals: []string{"alice"}},
				{ID: "empty", Path: "/download/empty", AllowedPrincipals: []string{"alice"}},
				{ID: "malformed", Path: "/download/malformed", AllowedPrincipals: []string{"alice"}},
				{ID: "badnode", Path: "/download/badnode", AllowedPrincipals: []string{"alice"}},
				{ID: "slow", Path: "/download/slow", AllowedPrincipals: []string{"alice"}},
				{ID: "redirect", Path: "/download/redirect", AllowedPrincipals: []string{"alice"}},
				{ID: "bob-only", Path: "/download/demo", AllowedPrincipals: []string{"bob"}},
			},
		},
		SubStoreAuthToken: authSecret,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Valid authorized alias fetch: GET only, auth header sent, preserves order & duplicate names.
	nodes, err := svc.ImportSubStore(context.Background(), alice, "demo", 10)
	if err != nil {
		t.Fatalf("valid substore read failed: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "same-alias" || nodes[1].Name != "same-alias" ||
		!strings.Contains(nodes[0].Payload, "s1.example.invalid") || !strings.Contains(nodes[1].Payload, "s2.example.invalid") {
		t.Fatalf("unexpected substore nodes: %+v", nodes)
	}
	if gotM, _ := lastMethod.Load().(string); gotM != http.MethodGet {
		t.Fatalf("substore must only issue GET, got %q", gotM)
	}
	if gotAuth, _ := lastAuth.Load().(string); gotAuth != "Token "+authSecret {
		t.Fatalf("unexpected substore auth header: %q", gotAuth)
	}

	// Unauthorized alias / other principal's alias / path traversal -> 403 WITHOUT hitting upstream!
	beforeHits := hitCount.Load()
	for _, tc := range []struct {
		p   *access.Principal
		rid string
	}{
		{alice, "bob-only"},         // alice not in resource's AllowedPrincipals
		{bob, "demo"},               // bob lacks alias permission
		{alice, "nonexistent"},      // unknown alias
		{alice, "../api/admin"},     // traversal attempt
		{alice, "https://evil.com"}, // URL injection attempt
	} {
		expectImportStatus(t, func() error {
			_, e := svc.ImportSubStore(context.Background(), tc.p, tc.rid, 10)
			return e
		}, http.StatusForbidden, authSecret)
	}
	if hitCount.Load() != beforeHits {
		t.Fatalf("unauthorized substore requests must never hit upstream: delta=%d", hitCount.Load()-beforeHits)
	}

	// Empty list -> 422.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "empty", 10)
		return e
	}, http.StatusUnprocessableEntity, authSecret)

	// Malformed response -> 422, zero secret/body leakage!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "malformed", 10)
		return e
	}, http.StatusUnprocessableEntity, authSecret)
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "malformed", 10)
		return e
	}, http.StatusUnprocessableEntity, nodeSecret)

	// Node policy violation inside Sub-Store payload -> whole request rejected (422)!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "badnode", 10)
		return e
	}, http.StatusUnprocessableEntity, authSecret)

	// Timeout -> 502, zero secret leakage!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "slow", 10)
		return e
	}, http.StatusBadGateway, authSecret)

	// Redirect -> 502!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubStore(context.Background(), alice, "redirect", 10)
		return e
	}, http.StatusBadGateway, authSecret)

	// 3. Replaceable SubStoreAdapter interface works cleanly with unified node policy!
	customSvc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
		},
		CustomSubStoreAdapter: &fakeSubStoreAdapter{
			body: []byte("proxies:\n  - name: from-custom\n    type: ss\n    server: c1.example.invalid\n    port: 443\n"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	customNodes, err := customSvc.ImportSubStore(context.Background(), alice, "any", 5)
	if err != nil || len(customNodes) != 1 || customNodes[0].Name != "from-custom" {
		t.Fatalf("custom adapter failed: err=%v nodes=%+v", err, customNodes)
	}

	// Reject non-HTTPS non-loopback BaseURL at startup.
	if _, err := NewHTTPSubStoreAdapter(config.SubStoreConfig{
		Enabled: true,
		BaseURL: "http://substore.example.invalid",
	}, "", nil); err == nil {
		t.Fatalf("expected non-loopback http:// substore base_url to fail startup")
	}

	var _ error = (*api.ImportError)(nil)
	var _ = errors.New
}
