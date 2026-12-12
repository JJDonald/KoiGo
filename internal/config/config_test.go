package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

func TestParseConfigEnvSecretsAndPublicSummary(t *testing.T) {
	t.Setenv("TEST_KOIGO_TOKEN", "ENV_SECRET_TOK")
	t.Setenv("TEST_KOIGO_BUILD", "segA|segB")
	t.Setenv("TEST_KOIGO_PROXY", "http://u:ENV_PROXY_PASS@127.0.0.1:8080")

	rawCfg := `
backend:
  id: demo-1
  name: Demo Backend
  address: slave.example.invalid:8443
  path: /miaospeed/ws
  api_version: 2
  invoker: "10001"
  token_env: TEST_KOIGO_TOKEN
  build_token_env: TEST_KOIGO_BUILD
  http_proxy_env: TEST_KOIGO_PROXY
  dial_timeout: 5s
  idle_timeout: 20s
defaults:
  mode: ping
  ping_average_over: 2
  task_timeout_ms: 4000
`
	cfg, err := ParseConfig([]byte(rawCfg), t.TempDir())
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if cfg.Endpoint.Token != "ENV_SECRET_TOK" || cfg.Endpoint.BuildToken != "segA|segB" {
		t.Fatalf("env secrets not resolved")
	}
	if !cfg.Endpoint.TLS || cfg.Endpoint.InsecureSkipVerify {
		t.Fatalf("expected TLS=true and InsecureSkipVerify=false by default")
	}
	if cfg.APIVer != miaospeed.APIV2 {
		t.Fatalf("APIVer = %d, want 2", cfg.APIVer)
	}

	summary := cfg.PublicSummary()
	if !summary.TokenPresent || !summary.BuildTokenPresent {
		t.Fatalf("expected token presence flags true: %+v", summary)
	}
	b, _ := MarshalJSONString(summary, false)
	s := string(b)
	for _, secret := range []string{"ENV_SECRET_TOK", "segA", "ENV_PROXY_PASS"} {
		if strings.Contains(s, secret) {
			t.Fatalf("PublicSummary leaked secret %q: %s", secret, s)
		}
	}
}

func TestParseNodesClashAndStructuredPreservesDuplicates(t *testing.T) {
	clashYAML := `
proxies:
  - name: 香港-01
    type: trojan
    server: 192.0.2.1
    port: 443
    password: fake-password-1
  - name: 香港-01
    type: ss
    server: 192.0.2.2
    port: 8388
    cipher: aes-128-gcm
    password: fake-password-2
`
	nodes, err := ParseNodes([]byte(clashYAML))
	if err != nil {
		t.Fatalf("ParseNodes clash: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("len(nodes) = %d, want 2", len(nodes))
	}
	if nodes[0].Name != "香港-01" || nodes[1].Name != "香港-01" {
		t.Fatalf("duplicate names not preserved: %+v", nodes)
	}
	if strings.Contains(nodes[0].Payload, "proxies:") || !strings.Contains(nodes[0].Payload, "192.0.2.1") {
		t.Fatalf("node 0 payload must be single-node YAML: %q", nodes[0].Payload)
	}
	if strings.Contains(nodes[1].Payload, "192.0.2.1") || !strings.Contains(nodes[1].Payload, "192.0.2.2") {
		t.Fatalf("node 1 payload mismatch: %q", nodes[1].Payload)
	}

	// Verify single-node payloads pass Miaospeed preflight validation!
	req := miaospeed.Request{
		Basics:         miaospeed.RequestBasics{ID: "x", Invoker: "1"},
		Options:        miaospeed.RequestOptions{Matrices: []miaospeed.MatrixEntry{{Type: miaospeed.MatrixRTTPing}}},
		Configs:        miaospeed.RequestConfigs{ApiVersion: miaospeed.APIV2},
		Vendor:         miaospeed.VendorClash,
		Nodes:          nodes,
		RandomSequence: "seq",
	}
	if res := miaospeed.ValidateRequest(req, "tok", miaospeed.PreflightPolicy{}); !res.OK() {
		t.Fatalf("parsed Clash nodes failed preflight: %v", res.Errors)
	}

	// Structured node list JSON.
	structuredJSON := `[{"name":"A","payload":"name: A\ntype: trojan\n"},{"name":"A","payload":"name: A\ntype: vmess\n"}]`
	nodes2, err := ParseNodes([]byte(structuredJSON))
	if err != nil || len(nodes2) != 2 || nodes2[1].Name != "A" {
		t.Fatalf("ParseNodes structured JSON failed: %v %+v", err, nodes2)
	}
}

func TestRejectRemoteSubscriptionURLInV01(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte("backend:\n  address: 127.0.0.1:8765\n  tls: false\n  invoker: '1'\n  token: t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.LoadNodes("https://example.invalid/sub"); err == nil {
		t.Fatal("expected remote subscription URL to be rejected in v0.1")
	}
}
