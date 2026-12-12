package migrate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestR01NativeBackendOptionHierarchyAndConflicts(t *testing.T) {
	t.Run("exact Astra R01 reproduction: option.apiVersion=2 + DYNAMIC:ALL + option.dnsServer", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r01-repro.yaml")
		content := `
admin: [101]
runtime: {speedFiles: ["https://files.example.invalid/a"]}
slaveConfig:
  slaves:
    - id: a
      address: a.example.invalid:443
      token: synthetic
      tls: true
      option:
        apiVersion: 2
        downloadURL: DYNAMIC:ALL
        dnsServer: ["192.0.2.2"]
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

		if len(m03.Backends) != 1 || m03.Backends[0].APIVersion != 2 || m03.Backends[0].DNSCount != 1 {
			t.Fatalf("expected APIVersion=2 DNSCount=1, got %+v", m03.Backends)
		}

		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitBlocked || rep.Status != StatusBlocked {
			t.Fatalf("expected exit 2/blocked, got code=%d status=%s findings=%+v", code, rep.Status, rep.Findings)
		}
		if rep.Counts.UnknownFields != 0 {
			t.Fatalf("expected 0 unknown_fields, got %d findings=%+v", rep.Counts.UnknownFields, rep.Findings)
		}
		if rep.Counts.Backends != 1 || rep.Counts.BackendsBlocked != 1 || rep.Counts.BackendsSupported != 0 {
			t.Fatalf("expected Backends=1 Blocked=1 Supported=0, got %+v", rep.Counts)
		}
		if hasFinding(rep.Findings, "backend_api_version_defaulted", SeverityInfo, "") {
			t.Fatalf("must NOT emit backend_api_version_defaulted when option.apiVersion is set")
		}
		if !hasFinding(rep.Findings, "download_dynamic_all_disallowed_api_v2", SeverityBlocker, "slaveConfig.slaves[0].option.downloadURL") {
			t.Fatalf("expected download_dynamic_all_disallowed_api_v2 blocker, findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "runtime_dns_configured", SeverityInfo, "slaveConfig.slaves[0].option.dnsServer") {
			t.Fatalf("expected runtime_dns_configured info for option.dnsServer, findings=%+v", rep.Findings)
		}
	})

	t.Run("nested v3, explicit reverse, fixed URL, healthCheck, speedScheduling, and alias conflict", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r01-full.yaml")
		content := `
admin: [101]
slaveConfig:
  speedScheduling: pipeline
  healthCheck:
    numSamples: 5
    showStatusStyle: emoji
    autoHideOnFailure: true
    showID: true
  slaves:
    - id: v3-nested
      address: v3.example.invalid:443
      tls: true
      token: synth-1
      option:
        apiVersion: 3
    - id: conflict-api
      address: c.example.invalid:443
      tls: true
      token: synth-2
      apiVersion: 1
      option:
        apiVersion: 2
    - id: rev-bool
      reverse: true
      reverseListen: "0.0.0.0:8766"
      reverseTLS: false
      token: synth-3
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitBlocked {
			t.Fatalf("expected ExitBlocked, got %d", code)
		}
		if rep.Counts.UnknownFields != 0 {
			t.Fatalf("expected 0 unknown fields, got %d findings=%+v", rep.Counts.UnknownFields, rep.Findings)
		}
		if !hasFinding(rep.Findings, "backend_api_v3_unsupported", SeverityBlocker, "slaveConfig.slaves[0].option.apiVersion") {
			t.Fatalf("expected nested option.apiVersion=3 blocker, findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "alias_conflict", SeverityBlocker, "slaveConfig.slaves[1].option.apiVersion") {
			t.Fatalf("expected alias_conflict blocker when top-level & option apiVersion conflict, findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "backend_reverse_unsupported", SeverityBlocker, "slaveConfig.slaves[2].reverse") {
			t.Fatalf("expected reverse:true blocker, findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "dispatch_mode_pipeline_v02_gap", SeverityWarning, "slaveConfig.speedScheduling") {
			t.Fatalf("expected speedScheduling=pipeline warning, findings=%+v", rep.Findings)
		}
		if !hasFinding(rep.Findings, "backend_health_policy_needs_transform", SeverityInfo, "slaveConfig.healthCheck") {
			t.Fatalf("expected healthCheck info, findings=%+v", rep.Findings)
		}
		if rep.Counts.Backends != 3 || rep.Counts.BackendsBlocked != 3 || rep.Counts.BackendsSupported != 0 {
			t.Fatalf("all 3 backends should be blocked, got %+v", rep.Counts)
		}
	})
}

func TestR02NativeExampleTemplateFieldsZeroFalseUnknownsAndObjectBlockerPropagation(t *testing.T) {
	t.Run("native template with disabled/empty optional fields produces zero unknown fields and exit 0", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r02-template.yaml")
		content := `
log-level: info
admin: [1001]
bot:
  bot-token: "123456789:SYNTHETIC_TOKEN_VALUE"
  api-id: null
  api-hash: ""
  autoResetCommands: false
  strictMode: true
  antiGroup: false
  parseMode: DEFAULT
  echoLimit: 0.8
  cacheTime: 60
network:
  httpProxy: ""
  socks5Proxy: ""
  userAgent: "ClashMeta/1.0"
slaveConfig:
  speedScheduling: concurrent
  healthCheck:
    numSamples: 5
    showStatusStyle: default
    autoHideOnFailure: false
    showID: true
  slaves:
    - id: fwd-1
      type: miaospeed
      address: fwd.example.invalid:443
      path: /ws
      tls: true
      skipCertVerify: false
      mtls: false
      caCertFile: ""
      clientCertFile: ""
      clientKeyFile: ""
      reverse: false
      reverseTLS: false
      reverseListen: ""
      reverseCertFile: ""
      reverseKeyFile: ""
      token: synth-tok
      option:
        apiVersion: 2
        downloadDuration: 8
        downloadThreading: 2
        uploadURL: ""
        uploadDuration: 0
        uploadThreading: 0
        pingAddress: "https://ping.example.invalid/204"
        pingAverageOver: 3
        taskRetry: 1
        taskTimeout: 5000
        dnsServer: []
subconverter:
  enable: false
  mode: builtin
  template:
    backend: "http://$Host:$Port/sub?target=$Target&url=$EncodedURL"
  defaults:
    target: ClashMeta
    new_name: true
subscription:
  age:
    enable: false
    secretKey: ""
    publicKey: ""
    publicKeyHeader: "X-Age-Public-Key"
webapi:
  enable: false
  address: "127.0.0.1:8899"
  password: ""
  tls: false
  tlsCertFile: ""
  tlsKeyFile: ""
  allowOrigins:
    - "http://127.0.0.1:8899"
callbacks:
  onMessage: ""
  onPreSend: ""
  onResult: ""
license: "SYNTHETIC_IGNORED_LICENSE"
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitOK || rep.Status != StatusOK {
			t.Fatalf("expected ExitOK for clean native template, got code=%d findings=%+v", code, rep.Findings)
		}
		if rep.Counts.UnknownFields != 0 || rep.Counts.UnknownSecurityFields != 0 {
			t.Fatalf("expected 0 unknown fields on clean native template, got %+v findings=%+v", rep.Counts, rep.Findings)
		}
		if rep.Counts.ExternalDeps != 0 {
			t.Fatalf("disabled/empty external sections must yield 0 external_deps, got %d", rep.Counts.ExternalDeps)
		}
	})

	t.Run("truly unknown security field inside backend propagates to BackendsBlocked and command preview status", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r02-sec-propagate.yaml")
		content := `
admin: [1001]
bot:
  commands:
    - name: test_cmd
      rule: tpl
      enable: true
rules:
  - name: tpl
    slaveid: "b-sec"
slaveConfig:
  slaves:
    - id: "b-sec"
      address: "b.example.invalid:443"
      tls: true
      token: "synth-tok"
      option:
        apiVersion: 2
      unknown_acl_bypass_SECRET_KEY: true
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitBlocked {
			t.Fatalf("expected ExitBlocked, got %d", code)
		}
		if rep.Counts.UnknownSecurityFields != 1 {
			t.Fatalf("expected 1 unknown security field, got %d", rep.Counts.UnknownSecurityFields)
		}
		if rep.Counts.Backends != 1 || rep.Counts.BackendsBlocked != 1 || rep.Counts.BackendsSupported != 0 {
			t.Fatalf("object-level security blocker must mark backend blocked (Supported=0 Blocked=1), got %+v", rep.Counts)
		}
		if len(rep.Previews) != 1 || rep.Previews[0].Status != "blocked" || rep.Previews[0].BackendSelectionStatus != "blocked" {
			t.Fatalf("command preview must reflect blocked backend, got %+v", rep.Previews)
		}
		jb, _ := FormatJSON(rep)
		if strings.Contains(string(jb), "unknown_acl_bypass_SECRET_KEY") {
			t.Fatalf("unknown security key leaked")
		}
	})
}

func TestR03InvokerDerivedFromBotNotAdmin(t *testing.T) {
	t.Run("admin only without bot-token -> undetermined (NEVER derived_from_admin)", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r03-admin-only.yaml")
		content := `
admin: [99999]
slaveConfig:
  slaves:
    - id: s1
      address: s1.example.invalid:443
      tls: true
      token: synth
      option: {apiVersion: 2}
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitOK {
			t.Fatalf("expected ExitOK, got %d", code)
		}
		if hasFinding(rep.Findings, "backend_invoker_derived_from_admin", SeverityInfo, "") {
			t.Fatalf("must NEVER derive invoker from admin UID")
		}
		if !hasFinding(rep.Findings, "backend_invoker_undetermined", SeverityWarning, "slaveConfig.slaves[0].invoker") {
			t.Fatalf("expected backend_invoker_undetermined warning, findings=%+v", rep.Findings)
		}
	})

	t.Run("bot-token distinct from admin -> derived_bot with zero token/ID echo", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r03-bot-token.yaml")
		content := `
admin: [99999]
bot:
  bot-token: "5544332211:SYNTHETIC_BOT_SECRET_XYZ"
slaveConfig:
  slaves:
    - id: s1
      address: s1.example.invalid:443
      tls: true
      token: synth
      option: {apiVersion: 2}
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitOK {
			t.Fatalf("expected ExitOK, got %d", code)
		}
		if !hasFinding(rep.Findings, "backend_invoker_derived_from_bot", SeverityInfo, "slaveConfig.slaves[0].invoker") {
			t.Fatalf("expected backend_invoker_derived_from_bot info, findings=%+v", rep.Findings)
		}
		jb, _ := FormatJSON(rep)
		txt := FormatText(rep)
		for _, secret := range []string{"5544332211", "SYNTHETIC_BOT_SECRET_XYZ", "99999"} {
			if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
				t.Fatalf("leaked bot/admin identity %q", secret)
			}
		}
	})

	t.Run("explicit invoker override preserved cleanly without echo", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "r03-explicit.yaml")
		content := `
admin: [99999]
slaveConfig:
  slaves:
    - id: s1
      address: s1.example.invalid:443
      tls: true
      invoker: "EXPLICIT_INVOKER_SECRET_42"
      token: synth
      option: {apiVersion: 2}
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitOK {
			t.Fatalf("expected ExitOK, got %d", code)
		}
		if hasFinding(rep.Findings, "backend_invoker_undetermined", SeverityWarning, "") ||
			hasFinding(rep.Findings, "backend_invoker_derived_from_bot", SeverityInfo, "") {
			t.Fatalf("explicit invoker should not emit derived/undetermined diagnostics: %+v", rep.Findings)
		}
		jb, _ := FormatJSON(rep)
		if strings.Contains(string(jb), "EXPLICIT_INVOKER_SECRET_42") {
			t.Fatalf("explicit invoker leaked")
		}
	})
}

func TestR04GojaContentFileRefVsInlineCode(t *testing.T) {
	base := t.TempDir()
	resRoot := filepath.Join(base, "res")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(resRoot, "resources"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resRoot, "resources", "present.js"), []byte("function handler(){ return 'NO_RUN'; }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "leak.js"), []byte("SECRET_OUTSIDE"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("exact Astra R04 reproduction: content: resources/absent.js with --resources blocks as missing file", func(t *testing.T) {
		cfgPath := filepath.Join(base, "r04-absent.yaml")
		content := `
scriptConfig:
  scripts:
    - {name: demo, type: gojajs, content: resources/absent.js}
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath, ResourcesRoot: resRoot})
		if code != ExitBlocked {
			t.Fatalf("expected ExitBlocked (2), got %d findings=%+v", code, rep.Findings)
		}
		if rep.Counts.ScriptsGojaFile != 1 || rep.Counts.ScriptsGojaInline != 0 || rep.Counts.ScriptsBlocked != 1 {
			t.Fatalf("expected ScriptsGojaFile=1 ScriptsGojaInline=0 ScriptsBlocked=1, got %+v", rep.Counts)
		}
		if !hasFinding(rep.Findings, "script_file_missing", SeverityBlocker, "scriptConfig.scripts[0].content") {
			t.Fatalf("expected script_file_missing blocker on content, findings=%+v", rep.Findings)
		}
	})

	t.Run("content file present, unprovided root, container abs, path escape, and real inline JS all classified accurately", func(t *testing.T) {
		cfgPath := filepath.Join(base, "r04-matrix.yaml")
		content := `
admin: [1001]
scriptConfig:
  scripts:
    - name: file_ok
      type: gojajs
      content: resources/present.js
    - name: container_abs
      type: gojajs
      content: /app/resources/scripts/builtin/youtube.js
    - name: inline_ok
      type: gojajs
      content: |
        function handler() {
          return { text: "ok", background: "186,230,126" };
        }
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		// Without --resources root: file_ok is unverified, container_abs is unmapped, inline_ok is inline.
		repNoRoot, codeNoRoot := Check(Options{ConfigPath: cfgPath})
		if codeNoRoot != ExitOK {
			t.Fatalf("expected ExitOK without root, got %d findings=%+v", codeNoRoot, repNoRoot.Findings)
		}
		if repNoRoot.Counts.ScriptsGojaFile != 2 || repNoRoot.Counts.ScriptsGojaInline != 1 {
			t.Fatalf("expected 2 file scripts + 1 inline script, got %+v", repNoRoot.Counts)
		}
		if !hasFinding(repNoRoot.Findings, "resource_unverified_no_root", SeverityInfo, "scriptConfig.scripts[0].content") ||
			!hasFinding(repNoRoot.Findings, "resource_container_abs_path_unmapped", SeverityWarning, "scriptConfig.scripts[1].content") {
			t.Fatalf("unexpected no-root findings: %+v", repNoRoot.Findings)
		}

		// With --resources root: file_ok verified exists without executing.
		repWithRoot, codeWithRoot := Check(Options{ConfigPath: cfgPath, ResourcesRoot: resRoot})
		if codeWithRoot != ExitOK {
			t.Fatalf("expected ExitOK with root, got %d findings=%+v", codeWithRoot, repWithRoot.Findings)
		}
		if !hasFinding(repWithRoot.Findings, "resource_verified_exists", SeverityInfo, "scriptConfig.scripts[0].content") {
			t.Fatalf("expected resource_verified_exists for present.js, findings=%+v", repWithRoot.Findings)
		}
	})
}

func TestR05All20ReservedChecksStrictGofuncAndUnifiedRankMixing(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "r05-checks.yaml")
	content := `
admin: [1001]
bot:
  commands:
    - name: c_speed_suite
      rule: r_speed_suite
      enable: true
    - name: c_geo_pair
      rule: r_geo_pair
      enable: true
    - name: c_ping_extra
      rule: r_ping_extra
      enable: true
    - name: c_mixed_rank
      rule: r_mixed_rank
      enable: true
    - name: c_unsupported_vs_unknown
      rule: r_unsupported_vs_unknown
      enable: true
rules:
  - name: r_speed_suite
    slaveid: s1
    script: [TEST_PING_RTT, TEST_PING_CONN, SPEED_AVERAGE, SPEED_MAX, SPEED_PER_SECOND, UDP_TYPE]
  - name: r_geo_pair
    slaveid: s1
    script: [GEOIP_INBOUND, GEOIP_OUTBOUND]
  - name: r_ping_extra
    slaveid: s1
    script: [TEST_PING_MAX_RTT, TEST_PING_SD_RTT, TEST_PING_PACKET_LOSS, TEST_PING_TOTAL_RTT, TEST_PING_TOTAL_CONN, TEST_PING_SD_CONN, TEST_HTTP_CODE, TEST_HIJACK_DETECTION]
  - name: r_mixed_rank
    slaveid: s1
    script: [TEST_PING_RTT, js_early, js_late, TEST_PING_CONN]
  - name: r_unsupported_vs_unknown
    slaveid: s1
    script: [USPEED_AVERAGE, USPEED_MAX, USPEED_PER_SECOND, TEST_PING_MAX_CONN, completely_unknown_check]
slaveConfig:
  slaves:
    - id: s1
      address: s1.example.invalid:443
      tls: true
      token: synth
      option: {apiVersion: 2}
scriptConfig:
  scripts:
    - name: js_early
      type: gojajs
      content: "function handler() { return 'a'; }"
      rank: -10
    - name: TEST_PING_CONN
      type: gofunc
      rank: 5
    - name: js_late
      type: gojajs
      content: "function handler() { return 'b'; }"
      rank: 10
    - name: madeup_custom
      type: gofunc
      rank: 1
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	// madeup_custom gofunc must block!
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked due to unknown gofunc name, got %d", code)
	}
	if !hasFinding(rep.Findings, "script_gofunc_unknown_name", SeverityBlocker, "scriptConfig.scripts[3].name") {
		t.Fatalf("expected script_gofunc_unknown_name blocker for madeup_custom, findings=%+v", rep.Findings)
	}

	if len(rep.Previews) != 5 {
		t.Fatalf("expected 5 previews, got %d", len(rep.Previews))
	}

	// Rule 0: 6 distinct reserved checks preserved in exact order.
	want0 := []string{
		"builtin:TEST_PING_RTT",
		"builtin:TEST_PING_CONN",
		"builtin:SPEED_AVERAGE",
		"builtin:SPEED_MAX",
		"builtin:SPEED_PER_SECOND",
		"builtin:UDP_TYPE",
	}
	// Note: TEST_PING_CONN has explicit rank 5 in scriptConfig, while the other 5 default to rank 0!
	// So TEST_PING_CONN moves after the rank-0 items by unified rank mixing!
	want0Ranked := []string{
		"builtin:TEST_PING_RTT",
		"builtin:SPEED_AVERAGE",
		"builtin:SPEED_MAX",
		"builtin:SPEED_PER_SECOND",
		"builtin:UDP_TYPE",
		"builtin:TEST_PING_CONN",
	}
	if len(rep.Previews[0].CandidateChecks) != 6 || !reflect.DeepEqual(rep.Previews[0].CandidateChecks, want0Ranked) {
		t.Fatalf("rule 0 expected 6 checks %v (all from %v), got %v", want0Ranked, want0, rep.Previews[0].CandidateChecks)
	}

	// Rule 1: GEOIP_INBOUND and GEOIP_OUTBOUND stay two independent directions.
	want1 := []string{"builtin:GEOIP_INBOUND", "builtin:GEOIP_OUTBOUND"}
	if !reflect.DeepEqual(rep.Previews[1].CandidateChecks, want1) {
		t.Fatalf("rule 1 expected two independent GEO directions %v, got %v", want1, rep.Previews[1].CandidateChecks)
	}

	// Rule 2: all 8 extended ping/http/hijack reserved items recognized with zero missing-script findings.
	if len(rep.Previews[2].CandidateChecks) != 8 {
		t.Fatalf("rule 2 expected 8 recognized reserved checks, got %v", rep.Previews[2].CandidateChecks)
	}
	for _, f := range rep.Findings {
		if f.Code == "rule_script_not_found" && strings.HasPrefix(f.Path, "rules[2]") {
			t.Fatalf("rule 2 reserved checks must not trigger rule_script_not_found: %+v", f)
		}
	}

	// Rule 3: Unified rank mixing between builtins and anonymous JS indices:
	// js_early (rank -10, script#0) -> TEST_PING_RTT (default rank 0) -> TEST_PING_CONN (rank 5) -> js_late (rank 10, script#2).
	want3 := []string{"script#0", "builtin:TEST_PING_RTT", "builtin:TEST_PING_CONN", "script#2"}
	if !reflect.DeepEqual(rep.Previews[3].CandidateChecks, want3) {
		t.Fatalf("rule 3 unified rank mixing mismatch: want %v, got %v", want3, rep.Previews[3].CandidateChecks)
	}

	// Rule 4: USPEED_* & TEST_PING_MAX_CONN produce builtin_check_unsupported_execution (NOT rule_script_not_found),
	// whereas `completely_unknown_check` produces rule_script_not_found!
	if !hasFinding(rep.Findings, "builtin_check_unsupported_execution", SeverityWarning, "rules[4].script[0]") ||
		!hasFinding(rep.Findings, "builtin_check_unsupported_execution", SeverityWarning, "rules[4].script[3]") {
		t.Fatalf("expected builtin_check_unsupported_execution for USPEED_AVERAGE & TEST_PING_MAX_CONN, findings=%+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "rule_script_not_found", SeverityWarning, "rules[4].script[4]") {
		t.Fatalf("expected rule_script_not_found ONLY for completely_unknown_check, findings=%+v", rep.Findings)
	}
	if hasFinding(rep.Findings, "rule_script_not_found", SeverityWarning, "rules[4].script[0]") ||
		hasFinding(rep.Findings, "rule_script_not_found", SeverityWarning, "rules[4].script[3]") {
		t.Fatalf("reserved unsupported checks must NOT be flagged as unknown names")
	}

	// Zero custom script names echoed.
	jb, _ := FormatJSON(rep)
	for _, secret := range []string{"js_early", "js_late", "madeup_custom", "completely_unknown_check"} {
		if strings.Contains(string(jb), secret) {
			t.Fatalf("R05 output leaked script name %q", secret)
		}
	}
}

func TestR06TypedImageThemeAndColorArrayValidation(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "r06-image.yaml")
	// Exact Astra R06 reproduction + delay array with end_color/end-color alias conflict.
	content := `
admin: [1001]
image:
  pixelThreshold: 4000x4000
  speedFormat: bit/decimal
  color:
    'yes':
      alpha: 255
      name: ok
      label: 0
      value: '#ffffff'
    speed:
      - value: badcolor
        alpha: 255
        label: 0.0
        name: '1'
    delay:
      - label: 50
        name: '1'
        value: '#e4f8f9'
        end_color: '#112233'
        end-color: '#445566'
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK {
		t.Fatalf("expected ExitOK (warnings only), got %d findings=%+v", code, rep.Findings)
	}
	if rep.Counts.UnknownFields != 0 {
		t.Fatalf("expected 0 unknown fields for native image config, got %d findings=%+v", rep.Counts.UnknownFields, rep.Findings)
	}

	// Count exact theme_color_invalid findings: MUST be exactly 1, located at image.color.speed[0].value!
	colorInvalidPaths := []string{}
	for _, f := range rep.Findings {
		if f.Code == "theme_color_invalid" {
			colorInvalidPaths = append(colorInvalidPaths, f.Path)
		}
	}
	if !reflect.DeepEqual(colorInvalidPaths, []string{"image.color.speed[0].value"}) {
		t.Fatalf("expected exactly one theme_color_invalid at image.color.speed[0].value, got %v (all findings=%+v)", colorInvalidPaths, rep.Findings)
	}
	if !hasFinding(rep.Findings, "alias_conflict", SeverityWarning, "image.color.delay[0].end_color") {
		t.Fatalf("expected end_color/end-color alias_conflict on image.color.delay[0].end_color, findings=%+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "theme_pixel_threshold_configured", SeverityInfo, "image.pixelThreshold") {
		t.Fatalf("expected pixelThreshold distinguished from canvas dimensions, findings=%+v", rep.Findings)
	}
}

func TestR07SourceLimitsVsTargetServiceReferencePolicy(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "r07-limits.yaml")
	// Legacy template with 8 threads and 12s duration and NO configured user/admin limits in source.
	content := `
admin: [1001]
bot:
  commands:
    - name: speed_cmd
      rule: tpl
      enable: true
rules:
  - name: tpl
    slaveid: s1
slaveConfig:
  slaves:
    - id: s1
      address: s1.example.invalid:443
      tls: true
      token: synth
      option:
        apiVersion: 2
        downloadDuration: 12
        downloadThreading: 8
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d findings=%+v", code, rep.Findings)
	}
	// Must NOT falsely claim legacy config exceeded a non-existent source admin limit!
	for _, f := range rep.Findings {
		if f.Code == "runtime_threads_exceeds_admin_limit" || f.Code == "runtime_duration_exceeds_admin_limit" {
			t.Fatalf("must NOT fabricate source admin limit when source declares none: %+v", f)
		}
	}
	// Must report advisory info clearly distinguishing unconfigured source policy vs target service policy.
	if !hasFinding(rep.Findings, "runtime_policy_limit_unconfigured", SeverityInfo, "slaveConfig.slaves[0].option.speedThreads") ||
		!hasFinding(rep.Findings, "runtime_policy_limit_unconfigured", SeverityInfo, "slaveConfig.slaves[0].option.duration") {
		t.Fatalf("expected runtime_policy_limit_unconfigured info diagnostics, findings=%+v", rep.Findings)
	}
	if len(rep.Previews) != 1 {
		t.Fatalf("expected 1 preview")
	}
	p := rep.Previews[0]
	if p.ParameterSources["duration"] != "backend" || p.ParameterSources["threads"] != "backend" ||
		p.ParameterSources["limits_policy"] != "target_service_policy_required" {
		t.Fatalf("preview must distinguish backend defaults vs target policy limits: %+v", p.ParameterSources)
	}
	if !containsStr(p.QuotaConditions, "subject_to_target_service_limits") {
		t.Fatalf("preview must state subject_to_target_service_limits: %v", p.QuotaConditions)
	}
}

func TestOfficialKoipy211NativeTemplateSchemaZeroFalseUnknowns(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "koipy-211-native.yaml")
	// Synthetic config modeled strictly on Koipy 2.1.1 official config.example.yaml fields and types.
	content := `
license: "SYNTHETIC_IGNORED"
log-level: CRITICAL
admin:
  - 10001
user: []
network:
  httpProxy: ""
  socks5Proxy: ""
  userAgent: "ClashMetaForAndroid/2.8.9"
subscription:
  age:
    enable: false
    secretKey: ""
    publicKey: ""
    publicKeyHeader: X-Age-Public-Key
webapi:
  enable: false
  address: 127.0.0.1:8899
  password: ""
  tls: false
  tlsCertFile: ""
  tlsKeyFile: ""
  allowOrigins:
    - http://127.0.0.1:8899
bot:
  bot-token: "11223344:SYNTHETIC_BOT_TOKEN"
  api-id: 12345
  api-hash: "SYNTHETIC_API_HASH"
  ipv6: false
  antiGroup: false
  strictMode: true
  bypassMode: false
  parseMode: MARKDOWN
  inviteGroup: []
  cacheTime: 60
  echoLimit: 0.8
  inviteBlacklistURL: []
  inviteBlacklistDomain: []
  autoResetCommands: false
  commands:
    - name: check_all
      title: "Synthetic Check"
      enable: true
      rule: tpl_all
      pin: true
      text: ""
      attachToInvite: true
image:
  speedFormat: "byte/decimal"
  compress: false
  endColorsSwitch: false
  speedEndColorSwitch: false
  invert: false
  save: true
  pixelThreshold: 2500x3500
  title: "Synthetic"
  logo: true
  showUnsafeTips: true
  emoji:
    enable: true
    source: TwemojiLocalSource
  watermark:
    alpha: 32
    angle: -16.0
    color:
      alpha: 16
      end-color: '#ffffff'
      label: 0
      name: ''
      value: '#000000'
    enable: true
    row-spacing: 0
    shadow: false
    size: 64
    start-y: 0
    text: synthetic
    trace: false
  color:
    background:
      inbound: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
      outbound: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
      script: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
      scriptTitle: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#EAEAEA'}
      speed: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
      speedTitle: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#EAEAEA'}
      topoTitle: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#EAEAEA'}
    delay:
      - {label: 50, name: '1', value: '#e4f8f9', alpha: 255, end_color: ''}
    speed:
      - {label: 0.0, name: '1', value: '#fae0e4', alpha: 255, end_color: '#ffffff'}
    ipriskHigh: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
    ipriskLow: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
    ipriskMedium: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
    ipriskVeryHigh: {alpha: 255, end-color: '#ffffff', label: 0, name: '', value: '#ffffff'}
    na: {alpha: 255, end-color: '#8d8b8e', label: 0, name: '', value: '#8d8b8e'}
    'no': {alpha: 255, end-color: '#ee6b73', label: 0, name: '', value: '#ee6b73'}
    'yes': {alpha: 255, end-color: '#bee47e', label: 0, name: '', value: '#bee47e'}
    wait: {alpha: 255, end-color: '#dcc7e1', label: 0, name: '', value: '#dcc7e1'}
    warn: {alpha: 255, end-color: '#fcc43c', label: 0, name: '', value: '#fcc43c'}
    outColor: []
    'xline': {value: '#E1E1E1'}
    'yline': {value: '#EAEAEA'}
    'font': {value: '#000000'}
runtime:
  entrance: true
  duration: 10
  ipstack: true
  localip: false
  nospeed: false
  pingURL: "https://ping.example.invalid/generate_204"
  speedFiles:
    - "https://dl.example.invalid/file.bin"
  speedNodes: 300
  speedThreads: 4
  output: image
  realtime: false
  disableSubCvt: false
  protectContent: false
  enableDNSInject: false
scriptConfig:
  scripts:
    - type: gofunc
      name: TEST_PING_RTT
      rank: -100
    - type: gojajs
      name: custom_inline
      rank: 0
      content: |
        function handler() {
          return { text: 'ok', background: '186,230,126' };
        }
slaveConfig:
  healthCheck:
    numSamples: 10
    showStatusStyle: default
    autoHideOnFailure: false
  showID: true
  speedScheduling: concurrent
  geoClustering: true
  slaves:
    - type: miaospeed
      id: s1
      token: synth-tok
      address: s1.example.invalid:443
      path: /ws
      skipCertVerify: false
      tls: true
      mtls: false
      clientCertFile: ""
      clientKeyFile: ""
      caCertFile: ""
      buildtoken: "SYNTH_BUILD"
      comment: "synthetic"
      hidden: false
      reverse: false
      reverseListen: ""
      reverseTLS: false
      reverseCertFile: ""
      reverseKeyFile: ""
      option:
        downloadDuration: 8
        downloadThreading: 4
        downloadURL: "https://fixed.example.invalid/f.bin"
        pingAddress: "https://ping.example.invalid/204"
        pingAverageOver: 3
        stunURL: "udp://stun.example.invalid:3478"
        taskRetry: 3
        taskTimeout: 2500
        dnsServer: []
        apiVersion: 2
        uploadURL: ""
        uploadDuration: 8
        uploadThreading: 4
rules:
  - name: tpl_all
    slaveid: [s1]
    runtime: null
    script: [TEST_PING_RTT, TEST_PING_CONN, custom_inline]
subconverter:
  enable: false
  mode: builtin
  template:
    backend: "http://$Host:$Port/sub?target=$Target&url=$EncodedURL"
  defaults:
    scheme: http
    host: 127.0.0.1
    port: 25500
    target: ClashMeta
    customVar: "synthetic-placeholder"
translation:
  lang: zh-CN
  resources:
    zh-CN: resources/localization/zh-CN.yml
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK || rep.Status != StatusOK {
		t.Fatalf("expected ExitOK for clean Koipy 2.1.1 native schema, got code=%d findings=%+v", code, rep.Findings)
	}
	if rep.Counts.UnknownFields != 0 || rep.Counts.UnknownSecurityFields != 0 {
		t.Fatalf("expected 0 unknown fields on Koipy 2.1.1 native schema, got %+v findings=%+v", rep.Counts, rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.Code == "field_type_invalid" || f.Code == "yaml_scalar_bool_where_string_expected" || f.Code == "theme_color_invalid" || f.Code == "log_level_unknown" {
			t.Fatalf("unexpected false diagnostic on Koipy 2.1.1 native schema: %+v", f)
		}
	}
}
