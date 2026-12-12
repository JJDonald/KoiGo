package importer

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/config"
)

func TestHasTargetQueryParam(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://sub.example.invalid/feed?target=clash", true},
		{"https://sub.example.invalid/feed?token=abc&TARGET=clash&ver=4", true},
		{"https://sub.example.invalid/feed?a=1&target=meta", true},
		// "target" in path, fragment, or inside another param's value MUST return false!
		{"https://sub.example.invalid/target/feed?token=abc", false},
		{"https://sub.example.invalid/feed?note=target", false},
		{"https://sub.example.invalid/feed?note=target%3Dclash", false},
		{"https://sub.example.invalid/feed#target=clash", false},
		{"https://sub.example.invalid/feed", false},
	}
	for _, tc := range cases {
		if got := HasTargetQueryParam(tc.raw); got != tc.want {
			t.Fatalf("HasTargetQueryParam(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestRenderSubconverterTemplateAndAuthorizeConversion(t *testing.T) {
	basePolicy := SubconverterPolicy{
		Enabled:               true,
		Template:              "https://$Host:$Port/sub?target=$Target&url=$EncodedURL",
		Host:                  "cvt.example.invalid",
		Port:                  8443,
		Target:                "clash",
		AllowedConverterHosts: []string{"cvt.example.invalid:8443"},
		AllowedForwardSources: []string{"sub.example.invalid"},
		AllowedOwners:         []string{"tg:id_owner_a"},
	}

	srcURL := "https://sub.example.invalid/feed?token=ABC+1&x=100%25"
	rendered, err := AuthorizeConversion(basePolicy, "tg:id_owner_a", false, srcURL)
	if err != nil {
		t.Fatalf("expected authorized conversion to succeed: %v", err)
	}
	parsed, err := url.Parse(rendered)
	if err != nil {
		t.Fatalf("parse rendered URL: %v", err)
	}
	if parsed.Host != "cvt.example.invalid:8443" || parsed.Query().Get("target") != "clash" {
		t.Fatalf("unexpected rendered converter URL: %s", rendered)
	}
	// Verify single-pass encoding: unescaping `url` ONCE yields exact verbatim srcURL!
	if got := parsed.Query().Get("url"); got != srcURL {
		t.Fatalf("nested URL must be encoded exactly once: got %q, want %q", got, srcURL)
	}

	// Private rule forwarding is DENIED by default unless AllowForwardPrivateURL=true!
	if _, err := AuthorizeConversion(basePolicy, "tg:id_owner_a", true, srcURL); err == nil {
		t.Fatal("private rule forwarding must fail closed by default")
	}
	privPolicy := basePolicy
	privPolicy.AllowForwardPrivateURL = true
	if _, err := AuthorizeConversion(privPolicy, "tg:id_owner_a", true, srcURL); err != nil {
		t.Fatalf("explicitly approved private rule forwarding should succeed: %v", err)
	}

	// Reject unknown placeholder, unapproved owner, unapproved source, unapproved destination, disabled, builtin.
	badCases := []struct {
		name     string
		mutate   func(p *SubconverterPolicy)
		owner    string
		src      string
		wantCode string
	}{
		{"disabled", func(p *SubconverterPolicy) { p.Enabled = false }, "tg:id_owner_a", srcURL, "subconverter_disabled"},
		{"builtin", func(p *SubconverterPolicy) { p.BuiltinMode = true }, "tg:id_owner_a", srcURL, "subconverter_builtin_unsupported"},
		{"owner_unauth", func(p *SubconverterPolicy) {}, "tg:id_owner_b", srcURL, "subconverter_owner_unauthorized"},
		{"src_unauth", func(p *SubconverterPolicy) {}, "tg:id_owner_a", "https://evil.example.invalid/sub", "subconverter_source_forward_forbidden"},
		{"dest_unauth", func(p *SubconverterPolicy) { p.AllowedConverterHosts = []string{"other.example.invalid"} }, "tg:id_owner_a", srcURL, "subconverter_destination_unapproved"},
		{"unknown_placeholder", func(p *SubconverterPolicy) { p.Template = "https://$Host/sub?x=$Evil&url=$EncodedURL" }, "tg:id_owner_a", srcURL, "subconverter_unknown_placeholder"},
		{"missing_encoded_url", func(p *SubconverterPolicy) { p.Template = "https://$Host/sub?target=$Target" }, "tg:id_owner_a", srcURL, "subconverter_template_missing_encoded_url"},
	}
	for _, tc := range badCases {
		p := basePolicy
		tc.mutate(&p)
		_, err := AuthorizeConversion(p, tc.owner, false, tc.src)
		if err == nil {
			t.Fatalf("%s: expected error %s, got nil", tc.name, tc.wantCode)
		}
		if code, _ := FormatSafeImportError(err); code != tc.wantCode {
			t.Fatalf("%s: got code=%q, want %q (err=%v)", tc.name, code, tc.wantCode, err)
		}
	}
}

func TestParseAndValidateDocumentAndProductionSSRFUntouched(t *testing.T) {
	svc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   true,
			ApprovedHosts:             []string{"127.0.0.1"},
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxBytes:                  4096,
			MaxNodes:                  10,
		},
	})
	if err != nil {
		t.Fatalf("New production importer.Service: %v", err)
	}

	// Age armor, plaintext HTTP, and direct proxy URI documents return distinct unsupported codes.
	for _, tc := range []struct {
		body     string
		wantCode string
	}{
		{"-----BEGIN AGE ENCRYPTED FILE-----\nabc\n-----END AGE ENCRYPTED FILE-----", "source_age_encrypted_unsupported"},
		{"http://plain.example.invalid/sub", "source_plaintext_http_unsupported"},
		{"vmess://eyJ2IjoiMiJ9", "source_direct_uri_unsupported"},
	} {
		_, err := svc.ParseAndValidateDocument([]byte(tc.body), 10)
		if code, _ := FormatSafeImportError(err); code != tc.wantCode {
			t.Fatalf("body %q: got code=%q, want %q", tc.body, code, tc.wantCode)
		}
	}

	// Oversized document rejected cleanly.
	big := strings.Repeat("a", 5000)
	if _, err := svc.ParseAndValidateDocument([]byte(big), 10); err == nil {
		t.Fatal("oversized document must be rejected")
	} else if code, _ := FormatSafeImportError(err); code != "import_payload_too_large" {
		t.Fatalf("oversized document expected import_payload_too_large, got %q", code)
	}

	// Production importer.Service MUST STILL reject loopback HTTPS even if host is listed in ApprovedHosts!
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxies:\n  - {name: n1, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p}\n"))
	}))
	defer srv.Close()

	principal := &access.Principal{ID: "tg:id_prod_check", AllowSubscriptionImport: true}
	if _, err := svc.ImportSubscription(context.Background(), principal, srv.URL+"/sub", 10); err == nil {
		t.Fatal("production importer.Service MUST reject loopback dial (SSRF policy must never be weakened)")
	} else if code, _ := FormatSafeImportError(err); code != "forbidden_subscription_target" {
		t.Fatalf("expected forbidden_subscription_target on loopback dial, got %q (%v)", code, err)
	}
}

type stubSubStoreAdapter struct {
	body []byte
	hits atomic.Int64
}

func (a *stubSubStoreAdapter) FetchResource(_ context.Context, _ *access.Principal, _ string) ([]byte, error) {
	a.hits.Add(1)
	return a.body, nil
}

func TestR04SingleFetchSnapshotSyncDNS(t *testing.T) {
	validYAML := []byte(`dns:
  nameserver:
    - "9.9.9.9"
    - "1.1.1.1:53"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "p1"
`)
	missingYAML := []byte(`proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "p1"
`)
	invalidYAML := []byte(`dns:
  nameserver:
    - "dhcp://eth0"
    - "127.0.0.1"
    - "https://127.0.0.1/dns-query"
proxies:
  - name: "HK Alpha"
    type: ss
    server: 1.1.1.1
    port: 443
    cipher: aes-128-gcm
    password: "p1"
`)

	var hits atomic.Int64
	var currentBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(currentBody)
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	ssAdapter := &stubSubStoreAdapter{body: validYAML}
	svc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   true,
			ApprovedURLPrefixes:       []string{srv.URL + "/"},
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			MaxNodes:                  20,
		},
		CustomSubStoreAdapter: ssAdapter,
		testExtraRootCAs:      pool,
		testAllowLoop:         true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	principal := &access.Principal{
		ID:                       "tg:id_r04_unit",
		AllowSubscriptionImport:  true,
		AllowedSubStoreResources: map[string]struct{}{"ss_alias": {}},
	}

	// 1. Valid DNS: Document, HTTPS direct, and SubStore all extract IDENTICAL DNS in 1 fetch.
	currentBody = validYAML
	docSnap, err := svc.ParseAndValidateDocumentSnapshot(validYAML, 10)
	if err != nil {
		t.Fatalf("ParseAndValidateDocumentSnapshot: %v", err)
	}
	httpsSnap, err := svc.ImportSubscriptionSnapshot(context.Background(), principal, srv.URL+"/valid", 10)
	if err != nil {
		t.Fatalf("ImportSubscriptionSnapshot(valid): %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected strictly 1 HTTP GET, got %d", hits.Load())
	}
	ssSnap, err := svc.ImportSubStoreSnapshot(context.Background(), principal, "ss_alias", 10)
	if err != nil {
		t.Fatalf("ImportSubStoreSnapshot(valid): %v", err)
	}
	if ssAdapter.hits.Load() != 1 {
		t.Fatalf("expected strictly 1 SubStore fetch, got %d", ssAdapter.hits.Load())
	}
	wantDNS := []string{"9.9.9.9:53", "1.1.1.1:53"}
	for label, snap := range map[string]ImportedSnapshot{"doc": docSnap, "https": httpsSnap, "substore": ssSnap} {
		if snap.DNS.Status != "valid" || !reflect.DeepEqual(snap.DNS.Servers, wantDNS) || len(snap.Nodes) != 1 {
			t.Fatalf("%s snapshot mismatch: %+v", label, snap)
		}
	}

	// 2. Absent DNS via HTTPS in 1 fetch.
	currentBody = missingYAML
	absSnap, err := svc.ImportSubscriptionSnapshot(context.Background(), principal, srv.URL+"/absent", 10)
	if err != nil || absSnap.DNS.Status != "absent" || len(absSnap.DNS.Servers) != 0 || hits.Load() != 2 {
		t.Fatalf("absent DNS HTTPS snapshot mismatch: snap=%+v hits=%d err=%v", absSnap, hits.Load(), err)
	}

	// 3. Unsupported/invalid DNS via HTTPS in 1 fetch.
	currentBody = invalidYAML
	badSnap, err := svc.ImportSubscriptionSnapshot(context.Background(), principal, srv.URL+"/bad", 10)
	if err != nil || badSnap.DNS.Status != "unsupported" || len(badSnap.DNS.Servers) != 0 || hits.Load() != 3 {
		t.Fatalf("unsupported DNS HTTPS snapshot mismatch: snap=%+v hits=%d err=%v", badSnap, hits.Load(), err)
	}

	// 4. External Subconverter path extracts nodes AND validated DNS synchronously in 1 fetch.
	currentBody = validYAML
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cvtPol := SubconverterPolicy{
		Enabled:                  true,
		Template:                 "https://$Host:$Port/sub?target=$Target&url=$EncodedURL",
		Host:                     srvURL.Hostname(),
		Port:                     mustAtoiPort(t, srvURL.Port()),
		Target:                   "clash",
		AllowedConverterPrefixes: []string{srv.URL + "/"},
		AllowedForwardSources:    []string{"https://origin.example.invalid/"},
		AllowedOwners:            []string{principal.ID},
	}
	cvtSnap, err := svc.ImportConvertedSubscriptionSnapshot(context.Background(), principal, cvtPol, principal.ID, false, "https://origin.example.invalid/feed", 10)
	if err != nil || cvtSnap.DNS.Status != "valid" || !reflect.DeepEqual(cvtSnap.DNS.Servers, wantDNS) || hits.Load() != 4 {
		t.Fatalf("converted HTTPS snapshot mismatch: snap=%+v hits=%d err=%v", cvtSnap, hits.Load(), err)
	}
}

func mustAtoiPort(t *testing.T, s string) int {
	t.Helper()
	var n int
	for _, ch := range s {
		n = n*10 + int(ch-'0')
	}
	return n
}
