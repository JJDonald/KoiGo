package migrate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestM05StaticCommandPreviewsOrderDeterminismAndNoFabrication(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "m05-preview.yaml")
	content := `
admin:
  - 10001
user:
  - 20001
bot:
  commands:
    - name: cmd_ready
      rule: tpl_ready
      enable: true
      pin: true
      attachToInvite: true
    - name: cmd_needs_sel
      rule: tpl_needs_sel
      enable: true
    - name: cmd_plain
      text: "static help"
      enable: true
    - name: cmd_invalid
      rule: missing_rule
      enable: true
    - name: cmd_disabled
      rule: tpl_ready
      enable: false
rules:
  - name: tpl_ready
    slaveid:
      - "west-fixed"
      - "east-v2"
    script:
      - TEST_PING_RTT
      - s_late
      - TEST_PING_CONN
    runtime:
      duration: 6
  - name: tpl_needs_sel
    slaveid: "local"
runtime:
  duration: 10
  speedThreads: 1
  pingURL: "https://ping.example.invalid/204"
  dnsServer:
    - "198.51.100.53"
    - "203.0.113.53"
  speedFiles:
    - "https://dl.example.invalid/a.bin"
slaveConfig:
  speedScheduling: sequential
  slaves:
    - id: "east-v2"
      address: "wss://east.example.invalid:443"
      token: "TOK_EAST"
      option:
        apiVersion: 2
    - id: "west-fixed"
      address: "wss://west.example.invalid:443"
      token: "TOK_WEST"
      option:
        apiVersion: 1
        downloadURL: "https://fixed.example.invalid/f.bin"
scriptConfig:
  scripts:
    - name: "s_late"
      type: gojajs
      content: "function a() {}"
      rank: 20
    - name: "TEST_PING_CONN"
      type: gofunc
      rank: -5
    - name: "GEOIP_INBOUND"
      type: gojajs
      content: "function g() {}"
      rank: 1
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked due to invalid rule ref on cmd_invalid, got %d", code)
	}
	if len(rep.Previews) != 5 {
		t.Fatalf("expected 5 command previews in order, got %d", len(rep.Previews))
	}

	// Preview 0: cmd_ready -> rule#0 (template), backends ordered [backend#1 (west-fixed), backend#0 (east-v2)],
	// checks ordered [builtin:rtt, script#1 (rank 5), script#0 (rank 20)] excluding GEO.
	p0 := rep.Previews[0]
	if p0.CommandIndex != 0 || p0.CommandRef != "cmd#0" || p0.Status != "ready_static" {
		t.Fatalf("unexpected preview[0]: %+v", p0)
	}
	if p0.OwnershipCategory != "template" || p0.SourceCategory != "template_runtime_input_required" {
		t.Fatalf("unexpected ownership/source on preview[0]: %+v", p0)
	}
	if p0.BackendSelectionStatus != "resolved" || !reflect.DeepEqual(p0.BackendRefs, []string{"backend#1", "backend#0"}) {
		t.Fatalf("expected ordered backend refs [backend#1, backend#0], got %+v", p0.BackendRefs)
	}
	// Unified rank mixing: TEST_PING_CONN (rank -5) -> TEST_PING_RTT (default rank 0) -> script#0 (rank 20).
	if !reflect.DeepEqual(p0.CandidateChecks, []string{"builtin:TEST_PING_CONN", "builtin:TEST_PING_RTT", "script#0"}) {
		t.Fatalf("expected unified rank-ordered checks [builtin:TEST_PING_CONN, builtin:TEST_PING_RTT, script#0], got %+v", p0.CandidateChecks)
	}
	if p0.ParameterSources["duration"] != "rule" || p0.ParameterSources["threads"] != "runtime" || p0.ParameterSources["download_target"] != "mixed_backends" {
		t.Fatalf("unexpected parameter sources on preview[0]: %+v", p0.ParameterSources)
	}
	if p0.DownloadTargetCategory != "mixed" {
		t.Fatalf("expected mixed download category (one fixed, one speed_files), got %s", p0.DownloadTargetCategory)
	}
	if p0.DNSCount != 2 {
		t.Fatalf("expected DNSCount=2, got %d", p0.DNSCount)
	}
	if !containsStr(p0.Unresolved, "runtime_subscription_required") || !containsStr(p0.Unresolved, "dispatch_mode_gap_in_v02") {
		t.Fatalf("expected runtime_subscription_required & dispatch_mode_gap_in_v02, got %v", p0.Unresolved)
	}
	if !containsStr(p0.QuotaConditions, "multi_backend_unit_fanout") || !containsStr(p0.QuotaConditions, "traffic_and_cost_unestimated_offline") {
		t.Fatalf("unexpected quota conditions: %v", p0.QuotaConditions)
	}

	// Preview 1: cmd_needs_sel -> backend unresolved (`local`), must NOT fabricate parameters/DNS/backends.
	p1 := rep.Previews[1]
	if p1.BackendSelectionStatus != "needs_selection" || len(p1.BackendRefs) != 0 || p1.Status != "needs_selection" {
		t.Fatalf("unexpected preview[1] for needs_selection: %+v", p1)
	}
	if p1.ParameterSources["duration"] != "undetermined" || p1.DownloadTargetCategory != "undetermined" || p1.DNSCount != 0 {
		t.Fatalf("undetermined backend must not fabricate params/download/DNS: %+v", p1)
	}
	// Unspecified scripts expose non-GEO selector candidate order anonymously while flagging script_selection_required.
	if !reflect.DeepEqual(p1.CandidateChecks, []string{"builtin:TEST_PING_CONN", "script#0"}) {
		t.Fatalf("expected non-GEO selector candidate checks [builtin:TEST_PING_CONN, script#0], got %v", p1.CandidateChecks)
	}
	if !containsStr(p1.Unresolved, "backend_selection_required") || !containsStr(p1.Unresolved, "script_selection_required") {
		t.Fatalf("expected backend_selection_required & script_selection_required, got %v", p1.Unresolved)
	}

	// Preview 2: plain command stays not_test.
	if rep.Previews[2].CommandKind != "plain" || rep.Previews[2].Status != "not_test" {
		t.Fatalf("unexpected preview[2]: %+v", rep.Previews[2])
	}

	// Preview 3: invalid rule ref is blocked with undetermined fields.
	if rep.Previews[3].CommandKind != "invalid_ref" || rep.Previews[3].Status != "blocked" {
		t.Fatalf("unexpected preview[3]: %+v", rep.Previews[3])
	}

	// Preview 4: disabled test command stays disabled.
	if rep.Previews[4].Enabled || rep.Previews[4].Status != "disabled" {
		t.Fatalf("unexpected preview[4]: %+v", rep.Previews[4])
	}

	// Determinism: 5 repeated runs must yield byte-for-byte identical JSON and text.
	baseJSON, err := FormatJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	baseText := FormatText(rep)
	for run := 0; run < 5; run++ {
		r2, c2 := Check(Options{ConfigPath: cfgPath})
		if c2 != code {
			t.Fatalf("non-deterministic exit code on run %d", run)
		}
		j2, _ := FormatJSON(r2)
		t2 := FormatText(r2)
		if string(j2) != string(baseJSON) {
			t.Fatalf("non-deterministic JSON output on run %d", run)
		}
		if t2 != baseText {
			t.Fatalf("non-deterministic text output on run %d", run)
		}
	}
}

func TestM05SyntheticExamplesContract(t *testing.T) {
	okExample := filepath.Join("..", "..", "examples", "koipy-check-ok.synthetic.yaml")
	blockedExample := filepath.Join("..", "..", "examples", "koipy-check-blocked.synthetic.yaml")

	repOK, codeOK := Check(Options{ConfigPath: okExample})
	if codeOK != ExitOK || repOK.Status != StatusOK {
		t.Fatalf("expected OK example exit 0/ok, got code=%d status=%s findings=%+v", codeOK, repOK.Status, repOK.Findings)
	}
	if len(repOK.Previews) == 0 {
		t.Fatalf("expected non-empty command previews for OK example")
	}

	repBlocked, codeBlocked := Check(Options{ConfigPath: blockedExample})
	if codeBlocked != ExitBlocked || repBlocked.Status != StatusBlocked {
		t.Fatalf("expected blocked example exit 2/blocked, got code=%d status=%s", codeBlocked, repBlocked.Status)
	}
	if repBlocked.Counts.FindingsBlocker == 0 {
		t.Fatalf("expected at least one blocker in blocked example")
	}
}

func TestM05ComprehensiveSensitiveMarkerLeakageSweep(t *testing.T) {
	markers := []string{
		"9007199254740998",
		"-1009988776655",
		"SENSITIVE_ADMIN_USER_M1",
		"SENSITIVE_SUB_URL_M2",
		"SENSITIVE_RULE_NAME_M3",
		"SENSITIVE_CMD_NAME_M4",
		"SENSITIVE_BACKEND_ID_M5",
		"SENSITIVE_BACKEND_TOKEN_M6",
		"SENSITIVE_BUILD_TOKEN_M7",
		"SENSITIVE_PROXY_PASS_M8",
		"SENSITIVE_SCRIPT_NAME_M9",
		"SENSITIVE_SCRIPT_BODY_M10",
		"SENSITIVE_WEBAPI_PASS_M11",
		"SENSITIVE_CALLBACK_URL_M12",
		"SENSITIVE_AGE_PRIVKEY_M13",
		"SENSITIVE_LICENSE_M14",
		"SENSITIVE_UNKNOWN_KEY_M15",
		"SENSITIVE_UNKNOWN_VAL_M16",
		"SENSITIVE_LANG_KEY_M17",
		"SENSITIVE_FONT_FILE_M18",
		"SENSITIVE_DNS_ADDR_M19",
		"SENSITIVE_REGEX_M20",
	}

	dir := t.TempDir()
	resRoot := filepath.Join(dir, "res")
	if err := os.MkdirAll(resRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "sweep.yaml")
	content := `
admin:
  - 9007199254740998
  - "@SENSITIVE_ADMIN_USER_M1"
bot:
  inviteGroup:
    - -1009988776655
  commands:
    - name: SENSITIVE_CMD_NAME_M4
      rule: SENSITIVE_RULE_NAME_M3
      enable: true
rules:
  - name: SENSITIVE_RULE_NAME_M3
    url: "https://sub.example.invalid/SENSITIVE_SUB_URL_M2"
    owner: 9007199254740998
    slaveid: "SENSITIVE_BACKEND_ID_M5"
    script:
      - SENSITIVE_SCRIPT_NAME_M9
runtime:
  dnsServers:
    - "198.51.100.19"
    - "SENSITIVE_DNS_ADDR_M19"
  includeFilter: "^(?!SENSITIVE_REGEX_M20).*$"
slaveConfig:
  slaves:
    - id: "SENSITIVE_BACKEND_ID_M5"
      address: "wss://node.example.invalid:443"
      apiVersion: 2
      token: "SENSITIVE_BACKEND_TOKEN_M6"
      buildtoken: "SENSITIVE_BUILD_TOKEN_M7"
      httpProxy: "http://u:SENSITIVE_PROXY_PASS_M8@proxy.example.invalid:8080"
scriptConfig:
  scripts:
    - name: "SENSITIVE_SCRIPT_NAME_M9"
      type: gojajs
      content: "const x = 'SENSITIVE_SCRIPT_BODY_M10';"
image:
  font: "../escape/SENSITIVE_FONT_FILE_M18.ttf"
translation:
  lang: "SENSITIVE_LANG_KEY_M17"
  resources:
    "SENSITIVE_LANG_KEY_M17": "i18n/SENSITIVE_FONT_FILE_M18.yaml"
subscription:
  age:
    enable: true
    privateKey: "SENSITIVE_AGE_PRIVKEY_M13"
webapi:
  enable: true
  password: "SENSITIVE_WEBAPI_PASS_M11"
callbacks:
  enable: true
  onMessage: "https://cb.example.invalid/SENSITIVE_CALLBACK_URL_M12"
license:
  code: "SENSITIVE_LICENSE_M14"
SENSITIVE_UNKNOWN_KEY_M15: "SENSITIVE_UNKNOWN_VAL_M16"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, _ := Check(Options{ConfigPath: cfgPath, ResourcesRoot: resRoot})
	jb, err := FormatJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	txt := FormatText(rep)
	for _, m := range markers {
		if strings.Contains(string(jb), m) {
			t.Errorf("JSON output leaked sensitive marker %q", m)
		}
		if strings.Contains(txt, m) {
			t.Errorf("text output leaked sensitive marker %q", m)
		}
	}
}

func TestM05NestedColorAliasConflictAndDynamicAllAPIV1Allowed(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "nested-color-and-v1-dyn.yaml")
	content := `
admin:
  - 1001
runtime:
  speedFiles:
    - "https://dl.example.invalid/c1.bin"
rules:
  - name: v1_dyn_tpl
    slaveid: "east-v1"
    runtime:
      downloadURL: "DYNAMIC:ALL"
slaveConfig:
  slaves:
    - id: "east-v1"
      address: "wss://east.example.invalid:443"
      apiVersion: 1
      token: "TOK_V1"
image:
  color:
    SECRET_SUBCOLOR_GROUP:
      end_color: "#112233"
      end-color: "#445566"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK {
		t.Fatalf("expected ExitOK for API v1 DYNAMIC:ALL with candidates and nested color warning, got %d findings=%+v", code, rep.Findings)
	}
	if !hasFinding(rep.Findings, "alias_conflict", SeverityWarning, "image.color[0].end_color") {
		t.Fatalf("expected nested image.color[0].end_color alias_conflict, findings=%+v", rep.Findings)
	}
	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	if strings.Contains(string(jb), "SECRET_SUBCOLOR_GROUP") || strings.Contains(txt, "SECRET_SUBCOLOR_GROUP") {
		t.Fatalf("nested color dynamic key leaked")
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
