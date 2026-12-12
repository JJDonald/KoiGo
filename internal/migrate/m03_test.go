package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM03UsableAndBlockedBackendsCoexistAndSecurityPoliciesSeparate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m03-backends.yaml")
	content := `
admin:
  - 777001
slaveConfig:
  dispatchMode: pipeline
  health:
    numSamples: 3
    autoHideOnFailure: true
    showID: false
  slaves:
    - id: "east-v1"
      address: "wss://east.example.invalid:443"
      apiVersion: 1
      token: "SECRET_TOKEN_EAST_1"
      buildtoken: "SECRET_BUILD_A|SECRET_BUILD_B"
      invoker: "INVOKER_EXPLICIT_42"
      ca: "certs/ca.pem"
      clientCert: "certs/client.pem"
      clientKey: "certs/client.key"
      httpProxy: "http://proxyuser:PROXY_PASS_SECRET@proxy.example.invalid:8080"
      hidden: true
      upload: true
    - id: "west-no-token"
      address: "ws://west.example.invalid:8765"
      apiVersion: 2
      token: ""
      buildtoken: "SECRET_BUILD_ONLY_NO_TOKEN"
      skipCertVerify: true
    - id: "rev-msr"
      type: "msr-v1"
      address: "wss://rev.example.invalid:443"
      token: "SECRET_REV_TOKEN"
    - id: "bad-mtls"
      address: "wss://mtls.example.invalid:443"
      apiVersion: 2
      token: "SECRET_MTLS_TOKEN"
      clientCert: "certs/only-cert.pem"
    - id: "bad-socks"
      address: "wss://socks.example.invalid:443"
      apiVersion: 2
      token: "SECRET_SOCKS_TOKEN"
      socks5Proxy: "socks5://user:SOCKS_PASS_99@socks.example.invalid:1080"
    - id: "api-v3"
      address: "wss://v3.example.invalid:443"
      apiVersion: 3
      token: "SECRET_V3_TOKEN"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked, got %d", code)
	}

	// Usable (1) + Blocked (5) = 6 backends total; all must be counted and inspected.
	if rep.Counts.Backends != 6 || rep.Counts.BackendsSupported != 1 || rep.Counts.BackendsBlocked != 5 {
		t.Fatalf("expected Backends=6 Supported=1 Blocked=5, got %+v", rep.Counts)
	}
	if rep.Counts.BackendsHidden != 1 {
		t.Fatalf("expected BackendsHidden=1, got %d", rep.Counts.BackendsHidden)
	}

	// Check individual required diagnostics.
	checks := []struct {
		code string
		sev  Severity
		path string
	}{
		{"dispatch_mode_pipeline_v02_gap", SeverityWarning, "slaveConfig.speedScheduling"},
		{"backend_path_defaulted", SeverityInfo, "slaveConfig.slaves[0].path"},
		{"backend_tls_ca_configured", SeverityInfo, "slaveConfig.slaves[0].caCertFile"},
		{"backend_tls_mtls_configured", SeverityInfo, "slaveConfig.slaves[0].clientCertFile"},
		{"backend_http_proxy_configured", SeverityInfo, "slaveConfig.slaves[0].httpProxy"},
		{"backend_upload_capability_not_enabled", SeverityWarning, "slaveConfig.slaves[0].upload"},
		{"backend_token_empty", SeverityBlocker, "slaveConfig.slaves[1].token"},
		{"backend_buildtoken_cannot_replace_token", SeverityWarning, "slaveConfig.slaves[1].buildtoken"},
		{"backend_transport_plaintext", SeverityWarning, "slaveConfig.slaves[1].tls"},
		{"backend_tls_skip_verify", SeverityWarning, "slaveConfig.slaves[1].skipCertVerify"},
		{"backend_invoker_undetermined", SeverityWarning, "slaveConfig.slaves[1].invoker"},
		{"backend_reverse_unsupported", SeverityBlocker, "slaveConfig.slaves[2].type"},
		{"backend_mtls_incomplete", SeverityBlocker, "slaveConfig.slaves[3].clientCertFile"},
		{"backend_socks5_proxy_unsupported", SeverityBlocker, "slaveConfig.slaves[4].socks5Proxy"},
		{"backend_api_v3_unsupported", SeverityBlocker, "slaveConfig.slaves[5].apiVersion"},
	}
	for _, tc := range checks {
		if !hasFinding(rep.Findings, tc.code, tc.sev, tc.path) {
			t.Errorf("missing expected finding code=%s sev=%s path=%s", tc.code, tc.sev, tc.path)
		}
	}

	// Zero secret/address/identity leaks.
	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, secret := range []string{
		"777001", "INVOKER_EXPLICIT_42",
		"SECRET_TOKEN_EAST_1", "SECRET_BUILD_A", "SECRET_BUILD_ONLY_NO_TOKEN",
		"PROXY_PASS_SECRET", "SOCKS_PASS_99",
		"east.example.invalid", "west.example.invalid", "proxy.example.invalid",
		"east-v1", "west-no-token",
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M03 report leaked secret %q", secret)
		}
	}
}

func TestM03DownloadFixedVsSpeedFilesDynamicAllAPIV2AndMissingBackendSelection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m03-runtime.yaml")
	content := `
admin: []
runtime:
  duration: 12
  speedThreads: 3
  userMaxDuration: 10
  adminMaxDuration: 15
  userMaxThreads: 2
  adminMaxThreads: 4
  taskTimeout: 15000
  dnsServers:
    - "198.51.100.53"
    - "203.0.113.53"
  enableDNSInject: true
  stunURL: "stun://stun.example.invalid:3478"
  includeFilter: "^(?!exclude_me_SECRET_REGEX).*$"
  speedFiles:
    - "https://dl.example.invalid/SECRET_DL_1.bin"
    - "https://dl.example.invalid/SECRET_DL_2.bin"
rules:
  - name: missing_local
    slaveid: "local"
  - name: ordered_pair
    slaveid:
      - "b-v2-dyn"
      - "b-v1-fixed"
    runtime:
      downloadURL: "DYNAMIC:ALL"
slaveConfig:
  dispatchMode: sequential
  slaves:
    - id: "b-v1-fixed"
      address: "wss://b1.example.invalid:443"
      path: "/ws"
      apiVersion: 1
      token: "TOK_B1"
      option:
        downloadURL: "https://fixed.example.invalid/SECRET_FIXED_URL.bin"
    - id: "b-v2-dyn"
      address: "wss://b2.example.invalid:443"
      path: "/ws"
      apiVersion: 2
      token: "TOK_B2"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	col := NewCollector()
	root, ok := LoadYAMLRoot(cfgPath, col)
	if !ok {
		t.Fatalf("LoadYAMLRoot failed: %+v", col.Findings())
	}
	doc := ParseKoipyDoc(root, col)
	counts := Counts{}
	m02 := analyzeM02(doc, &counts, col)
	m03 := analyzeM03(doc, m02, &counts, col)

	// Rule 0 (`local` missing) must be marked `needs_selection` and NOT fall back to first or all backends.
	if m03.RuleMappings[0].SelectionStatus != "needs_selection" || len(m03.RuleMappings[0].BackendIndices) != 0 {
		t.Fatalf("expected rule[0] ('local') needs_selection with 0 resolved backends, got %+v", m03.RuleMappings[0])
	}

	// Rule 1 preserves explicit order: [b-v2-dyn (index 1), b-v1-fixed (index 0)].
	if len(m03.RuleMappings[1].BackendIndices) != 2 ||
		m03.RuleMappings[1].BackendIndices[0] != 1 || m03.RuleMappings[1].BackendIndices[1] != 0 {
		t.Fatalf("expected preserved backend order [1, 0], got %+v", m03.RuleMappings[1].BackendIndices)
	}

	// Both backends have no explicit invoker and admin is empty -> undetermined.
	if m03.Backends[0].InvokerStatus != "undetermined" {
		t.Fatalf("expected undetermined invoker when admin empty, got %s", m03.Backends[0].InvokerStatus)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked (DYNAMIC:ALL on API v2), got %d findings=%+v", code, rep.Findings)
	}

	checks := []struct {
		code string
		sev  Severity
		path string
	}{
		{"dispatch_mode_sequential_v02_gap", SeverityWarning, "slaveConfig.speedScheduling"},
		{"runtime_duration_exceeds_user_limit", SeverityWarning, "runtime.duration"},
		{"runtime_threads_exceeds_user_limit", SeverityWarning, "runtime.speedThreads"},
		{"runtime_task_timeout_exceeds_protocol_cap", SeverityWarning, "runtime.taskTimeout"},
		{"runtime_dns_configured", SeverityInfo, "runtime.dnsServer"},
		{"runtime_dns_inject_unsupported_in_v02", SeverityWarning, "runtime.enableDNSInject"},
		{"runtime_stun_configured", SeverityInfo, "runtime.stunURL"},
		{"runtime_regex_re2_incompatible", SeverityWarning, "runtime.includeFilter"},
		{"backend_invoker_undetermined", SeverityWarning, "slaveConfig.slaves[0].invoker"},
		{"download_backend_fixed_not_overridden_by_speedfiles", SeverityInfo, "slaveConfig.slaves[0].option.downloadURL"},
		{"rule_backend_not_found_needs_selection", SeverityWarning, "rules[0].slaveid"},
		{"download_dynamic_all_disallowed_api_v2", SeverityBlocker, "rules[1].runtime.speedFiles"},
	}
	for _, tc := range checks {
		if !hasFinding(rep.Findings, tc.code, tc.sev, tc.path) {
			t.Errorf("missing expected finding code=%s sev=%s path=%s\nfindings=%+v", tc.code, tc.sev, tc.path, rep.Findings)
		}
	}

	// Verify DNS count / zero leakage of DNS IPs, download URLs, STUN URL, regex text.
	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, secret := range []string{
		"198.51.100.53", "203.0.113.53", "stun.example.invalid",
		"SECRET_DL_1.bin", "SECRET_FIXED_URL.bin", "SECRET_REGEX",
		"b-v1-fixed", "b-v2-dyn", "missing_local",
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M03 runtime report leaked %q", secret)
		}
	}
}

func TestM03DynamicAllWithoutCandidatesInvertedLimitsAndDuplicateBackendIDs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m03-edge.yaml")
	content := `
admin:
  - 1001
runtime:
  userMaxDuration: 20
  adminMaxDuration: 10
  enableUpload: true
  downloadURL: "DYNAMIC:ALL"
slaveConfig:
  slaves:
    - id: "dup-id"
      address: "wss://a.example.invalid:443"
      apiVersion: 1
      token: "T1"
    - id: "dup-id"
      address: "wss://b.example.invalid:443"
      apiVersion: 1
      token: "T2"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked, got %d", code)
	}
	if !hasFinding(rep.Findings, "runtime_limit_inverted", SeverityBlocker, "runtime.adminMaxDuration") {
		t.Fatalf("expected runtime_limit_inverted blocker")
	}
	if !hasFinding(rep.Findings, "runtime_upload_api_v3_gated_off", SeverityBlocker, "runtime.enableUpload") {
		t.Fatalf("expected runtime_upload_api_v3_gated_off blocker")
	}
	if !hasFinding(rep.Findings, "download_dynamic_all_no_candidates", SeverityBlocker, "runtime.speedFiles") {
		t.Fatalf("expected download_dynamic_all_no_candidates blocker")
	}
	if !hasFinding(rep.Findings, "backend_id_duplicate", SeverityBlocker, "slaveConfig.slaves[1].id") {
		t.Fatalf("expected backend_id_duplicate blocker")
	}
	if rep.Counts.Backends != 2 || rep.Counts.BackendsBlocked != 2 || rep.Counts.BackendsSupported != 0 {
		t.Fatalf("duplicate backend IDs should block both entries, got %+v", rep.Counts)
	}
}
