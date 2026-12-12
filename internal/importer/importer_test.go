package importer

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
)

type staticResolver struct {
	records map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.records[strings.ToLower(host)]; ok {
		return ips, nil
	}
	return nil, errors.New("host not found")
}

func newTLSServerForHost(t *testing.T, dnsHost string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsHost},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsHost},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        cert,
		}},
	}
	srv.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return srv, pool
}

func TestIsPublicUnicastIP(t *testing.T) {
	rejected := []string{
		"0.0.0.0",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.5",
		"203.0.113.9",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"100::1",
		"64:ff9b::1",
		"2001:db8::1",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range rejected {
		addr := netip.MustParseAddr(s)
		if IsPublicUnicastIP(addr) {
			t.Fatalf("expected non-public IP %q to be rejected", s)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if !IsPublicUnicastIP(addr) {
			t.Fatalf("expected public IP %q to be allowed", s)
		}
	}
}

func TestNodePolicyValidation(t *testing.T) {
	policy := NewNodePolicy([]string{".example.invalid"})

	// Valid synthetic node using allowed domain suffix.
	validYAML := "name: ok\ntype: trojan\nserver: node-a.example.invalid\nport: 443\npassword: synthetic-only\n"
	if err := policy.ValidateNodeYAML(validYAML); err != nil {
		t.Fatalf("expected valid node to pass, got %v", err)
	}

	// Valid public IP literal node.
	validIPYAML := "name: ok-ip\ntype: ss\nserver: 93.184.216.34\nport: 443\ncipher: aes-128-gcm\npassword: synthetic-only\n"
	if err := policy.ValidateNodeYAML(validIPYAML); err != nil {
		t.Fatalf("expected public IP node to pass, got %v", err)
	}

	badPayloads := []struct {
		name    string
		payload string
	}{
		{"loopback IP", "name: x\ntype: ss\nserver: 127.0.0.1\nport: 443\n"},
		{"RFC1918 IP", "name: x\ntype: ss\nserver: 10.0.0.5\nport: 443\n"},
		{"metadata link-local", "name: x\ntype: ss\nserver: 169.254.169.254\nport: 80\n"},
		{"CGNAT IP", "name: x\ntype: ss\nserver: 100.64.1.1\nport: 443\n"},
		{"RFC5737 doc IP", "name: x\ntype: ss\nserver: 192.0.2.1\nport: 443\n"},
		{"IPv4-mapped IPv6 loopback", "name: x\ntype: ss\nserver: '::ffff:127.0.0.1'\nport: 443\n"},
		{"decimal obfuscated IP", "name: x\ntype: ss\nserver: '2130706433'\nport: 443\n"},
		{"localhost domain", "name: x\ntype: ss\nserver: localhost\nport: 443\n"},
		{"internal domain", "name: x\ntype: ss\nserver: svc.internal\nport: 443\n"},
		{"unconstrained external domain (remote DNS boundary)", "name: x\ntype: ss\nserver: unconstrained.example.org\nport: 443\n"},
		{"dialer-proxy traffic redirect", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\ndialer-proxy: evil\n"},
		{"interface-name traffic redirect", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\ninterface-name: eth0\n"},
		{"routing-mark traffic redirect", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\nrouting_mark: 255\n"},
		{"detour traffic redirect", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\ndetour: chain\n"},
		{"local file reference ca", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\nca: /etc/passwd\n"},
		{"local file URI in value", "name: x\ntype: trojan\nserver: node.example.invalid\nport: 443\nsni: file:///etc/hosts\n"},
		{"external plugin execution", "name: x\ntype: ss\nserver: node.example.invalid\nport: 443\nplugin: obfs-local\n"},
		{"external script option", "name: x\ntype: ss\nserver: node.example.invalid\nport: 443\nscript: evil.js\n"},
		{"forbidden direct proxy type", "name: x\ntype: direct\nserver: node.example.invalid\nport: 443\n"},
		{"unknown unsupported protocol type (R05)", "name: x\ntype: unsupported-test-only\nserver: node.example.invalid\nport: 443\n"},
		{"invalid port 0", "name: x\ntype: ss\nserver: node.example.invalid\nport: 0\n"},
		{"proxies list nested in single node", "proxies:\n  - name: a\n    type: ss\n    server: node.example.invalid\n    port: 443\n"},
	}

	for _, tc := range badPayloads {
		err := policy.ValidateNodeYAML(tc.payload)
		if err == nil {
			t.Fatalf("%s: expected policy rejection, got nil", tc.name)
		}
		var ie *api.ImportError
		if !errors.As(err, &ie) || ie.HTTPStatus != http.StatusUnprocessableEntity {
			t.Fatalf("%s: expected 422 ImportError, got %v", tc.name, err)
		}
	}
}

func TestSubscriptionImportValidAndSecurityControls(t *testing.T) {
	const secretMarker = "SYNTHETIC_SUB_SECRET_MARKER_9911"

	mux := http.NewServeMux()
	mux.HandleFunc("/feed/valid", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		// Intentionally duplicate display names to verify order & duplicate preservation!
		_, _ = w.Write([]byte(`proxies:
  - name: dup-node
    type: trojan
    server: n1.example.invalid
    port: 443
    password: ` + secretMarker + `
  - name: dup-node
    type: ss
    server: n2.example.invalid
    port: 8388
    cipher: aes-128-gcm
    password: ` + secretMarker + `
`))
	})
	mux.HandleFunc("/feed/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/feed/valid", http.StatusFound)
	})
	mux.HandleFunc("/feed/gzip-bomb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		// Compress 300 KB of zeros into ~400 bytes on wire, exceeding a 4 KiB decompressed cap!
		_, _ = gz.Write(bytes.Repeat([]byte("a"), 300*1024))
		_ = gz.Close()
		_, _ = w.Write(buf.Bytes())
	})
	mux.HandleFunc("/feed/mixed-bad-node", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`proxies:
  - name: good
    type: trojan
    server: n1.example.invalid
    port: 443
    password: ok
  - name: bad-ssrf
    type: trojan
    server: 127.0.0.1
    port: 443
    password: ` + secretMarker + `
`))
	})
	mux.HandleFunc("/feed/unsupported-format", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ss://YWVzLTEyOC1nY206cGFzc0AxLjEuMS4xOjQ0Mw==#" + secretMarker))
	})
	mux.HandleFunc("/feed/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(500 * time.Millisecond):
		case <-r.Context().Done():
		}
	})

	tlsSrv, certPool := newTLSServerForHost(t, "sub.example.invalid", mux)
	defer tlsSrv.Close()
	_, srvPort, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	approvedHost := "sub.example.invalid:" + srvPort

	resolver := staticResolver{
		records: map[string][]net.IPAddr{
			"sub.example.invalid": {{IP: net.ParseIP("127.0.0.1")}},
			"private.example.invalid": {
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("10.0.0.5")}, // mixed public + private must be rejected!
			},
		},
	}

	// 1. Disabled by default -> 403.
	disabledSvc, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	alice := &access.Principal{
		ID:                         "alice",
		AllowSubscriptionImport:    true,
		AllowedSubscriptionSources: []string{"https://" + approvedHost + "/feed/"},
	}
	if _, err := disabledSvc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/valid", 10); err == nil {
		t.Fatalf("disabled importer must reject")
	}

	// 2. Enabled importer (loopback permitted strictly via test-only option).
	svc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:                   true,
			ApprovedURLPrefixes:       []string{"https://" + approvedHost + "/feed/"},
			AllowedNodeDomainSuffixes: []string{"example.invalid"},
			Timeout:                   "200ms",
			MaxBytes:                  4096,
			MaxNodes:                  10,
			AllowRedirects:            false,
		},
		testResolver:     resolver,
		testExtraRootCAs: certPool,
		testAllowLoop:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Valid synthetic import preserves order and duplicate names!
	nodes, err := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/valid?token="+secretMarker, 10)
	if err != nil {
		t.Fatalf("valid subscription import failed: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "dup-node" || nodes[1].Name != "dup-node" ||
		!strings.Contains(nodes[0].Payload, "n1.example.invalid") || !strings.Contains(nodes[1].Payload, "n2.example.invalid") {
		t.Fatalf("unexpected imported nodes: %+v", nodes)
	}

	// Unauthorized principal (AllowSubscriptionImport=false) -> 403.
	bob := &access.Principal{ID: "bob", AllowSubscriptionImport: false}
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), bob, "https://"+approvedHost+"/feed/valid", 10)
		return e
	}, http.StatusForbidden, secretMarker)

	// Unapproved URL prefix / path outside /feed/ -> 403.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/other/"+secretMarker, 10)
		return e
	}, http.StatusForbidden, secretMarker)

	// HTTP (non-HTTPS) scheme -> 422.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "http://"+approvedHost+"/feed/valid?"+secretMarker, 10)
		return e
	}, http.StatusUnprocessableEntity, secretMarker)

	// Redirect blocked by default -> 502.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/redirect?"+secretMarker, 10)
		return e
	}, http.StatusBadGateway, secretMarker)

	// Gzip bomb exceeding decompressed MaxBytes -> 422.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/gzip-bomb?"+secretMarker, 10)
		return e
	}, http.StatusUnprocessableEntity, secretMarker)

	// Whole-request rejection if ANY node targets loopback/non-public IP -> 422, no secret leakage!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/mixed-bad-node?"+secretMarker, 10)
		return e
	}, http.StatusUnprocessableEntity, secretMarker)

	// Unsupported format (e.g., raw base64/URI list) -> 422, no secret leakage!
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/unsupported-format?"+secretMarker, 10)
		return e
	}, http.StatusUnprocessableEntity, secretMarker)

	// Node count cap exceeded -> 422.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/valid?"+secretMarker, 1)
		return e
	}, http.StatusUnprocessableEntity, secretMarker)

	// Timeout -> 502.
	expectImportStatus(t, func() error {
		_, e := svc.ImportSubscription(context.Background(), alice, "https://"+approvedHost+"/feed/slow?"+secretMarker, 10)
		return e
	}, http.StatusBadGateway, secretMarker)

	// 3. Real dialer without testAllowLoop MUST reject loopback & private/mixed DNS targets -> 403!
	strictSvc, err := New(Options{
		Subscription: config.SubscriptionImportConfig{
			Enabled:       true,
			ApprovedHosts: []string{"sub.example.invalid", "private.example.invalid"},
			Timeout:       "200ms",
		},
		testResolver:  resolver,
		testAllowLoop: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceAny := &access.Principal{ID: "alice", AllowSubscriptionImport: true}
	expectImportStatus(t, func() error {
		_, e := strictSvc.ImportSubscription(context.Background(), aliceAny, "https://sub.example.invalid:"+srvPort+"/feed/valid?"+secretMarker, 10)
		return e
	}, http.StatusForbidden, secretMarker)
	expectImportStatus(t, func() error {
		_, e := strictSvc.ImportSubscription(context.Background(), aliceAny, "https://private.example.invalid/feed/valid?"+secretMarker, 10)
		return e
	}, http.StatusForbidden, secretMarker)
}

func expectImportStatus(t *testing.T, fn func() error, wantStatus int, forbiddenSubstr string) {
	t.Helper()
	err := fn()
	if err == nil {
		t.Fatalf("expected error with status %d, got nil", wantStatus)
	}
	var ie *api.ImportError
	if !errors.As(err, &ie) {
		t.Fatalf("expected *api.ImportError, got %T: %v", err, err)
	}
	if ie.HTTPStatus != wantStatus {
		t.Fatalf("got HTTPStatus=%d (code=%s msg=%q), want %d", ie.HTTPStatus, ie.Code, ie.Message, wantStatus)
	}
	if forbiddenSubstr != "" && strings.Contains(ie.Error(), forbiddenSubstr) {
		t.Fatalf("import error leaked forbidden secret marker %q: %q", forbiddenSubstr, ie.Error())
	}
}
