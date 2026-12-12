package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM02ProbeCaseIsolationExplicitRuleBindingAndZeroEcho(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m02-case.yaml")

	// Exact acceptance scenario from docs/v0.3.1-spec.md M02:
	// - `probe` template and `Probe` private URL rule coexist
	// - command `latency` binds ONLY `probe` (exact match, no share-risk blocker)
	// - plain command `probe` has NO `rule` field -> must NOT upgrade to test command
	// - large int64 UIDs > 2^53 (9007199254740992 vs 9007199254740993) stay distinct
	// - negative group chat ID in user & inviteGroup handled separately
	content := `
admin:
  - 9007199254740992
  - "@AliceAdmin"
user:
  - 9007199254740992
  - 9007199254740993
  - "aliceadmin"
  - -1001234567890
bot:
  inviteGroup:
    - -1009876543210
  commands:
    - name: latency
      title: "Latency Check"
      rule: probe
      enable: true
      pin: true
      attachToInvite: false
    - name: probe
      title: "Plain Help"
      text: "static text SECRET_CMD_TEXT_99"
      enable: true
    - name: topo
      enable: true
    - name: analyze
      enable: true
rules:
  - name: probe
    slaveid: "east"
  - name: Probe
    url: "https://sub.example.invalid/SECRET_PRIVATE_SUB_1"
    owner: 9007199254740993
slaveConfig:
  slaves:
    - id: "east"
      address: "127.0.0.1:8765"
      token: "SYNTH_TOK_EAST"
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
	counts := Counts{Rules: len(doc.Rules), Commands: len(doc.Bot.Commands), Backends: len(doc.SlaveConfig.Slaves)}
	m02 := analyzeM02(doc, &counts, col)

	// Large int64 UIDs 9007199254740992 & 9007199254740993 must NOT collide;
	// @AliceAdmin and aliceadmin deduplicate across admin/user preserving admin role.
	if counts.Admins != 2 {
		t.Fatalf("expected 2 unique admins, got %d", counts.Admins)
	}
	if counts.Users != 4 {
		t.Fatalf("expected 4 unique users, got %d", counts.Users)
	}
	// Unique identities: 9007199254740992(admin+user), aliceadmin(admin+user), 9007199254740993(user), -1001234567890(user group) = 4.
	if counts.UniqueIdentities != 4 {
		t.Fatalf("expected 4 deduplicated identities, got %d", counts.UniqueIdentities)
	}
	if counts.GroupIdentities != 1 || counts.InviteGroups != 1 {
		t.Fatalf("expected GroupIdentities=1 InviteGroups=1, got %+v", counts)
	}

	// Rules: rule#0 (`probe`) is template, rule#1 (`Probe`) is private_url; case collision warned but NOT merged.
	if len(m02.Rules) != 2 || counts.RulesTemplate != 1 || counts.RulesPrivateURL != 1 {
		t.Fatalf("unexpected rule breakdown: %+v counts=%+v", m02.Rules, counts)
	}
	if !m02.Rules[0].CaseCollision || !m02.Rules[1].CaseCollision {
		t.Fatalf("expected CaseCollision=true on probe/Probe")
	}

	// Command 0 (`latency`) binds ONLY `probe` (index 0), NOT `Probe` (index 1).
	if m02.Commands[0].Kind != "test" || m02.Commands[0].RuleIndex != 0 || m02.Commands[0].Blocked {
		t.Fatalf("expected latency to bind rule#0 cleanly, got %+v", m02.Commands[0])
	}
	if !m02.Commands[0].InviteExplicitlyHidden || !m02.Commands[0].Pinned {
		t.Fatalf("expected invite hidden + pinned on latency, got %+v", m02.Commands[0])
	}

	// Command 1 (`probe` with no `rule`) must stay plain and NOT upgrade to test.
	if m02.Commands[1].Kind != "plain" || m02.Commands[1].RuleIndex != -1 {
		t.Fatalf("expected plain command named 'probe' not upgraded to test, got %+v", m02.Commands[1])
	}

	// Full Check must pass with ExitOK (only warnings/info, no blockers) and zero leaks.
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d findings=%+v", code, rep.Findings)
	}
	if !hasFinding(rep.Findings, "rule_name_case_collision", SeverityWarning, "rules[1].name") {
		t.Fatalf("expected rule_name_case_collision warning, got %+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "command_no_rule_not_upgraded", SeverityInfo, "bot.commands[1]") {
		t.Fatalf("expected command_no_rule_not_upgraded info, got %+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "command_topo_analyze_linked", SeverityInfo, "bot.commands[2]") {
		t.Fatalf("expected command_topo_analyze_linked info, got %+v", rep.Findings)
	}

	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, secret := range []string{
		"9007199254740992", "9007199254740993", "-1001234567890", "-1009876543210",
		"AliceAdmin", "aliceadmin", "latency", "Probe", "SECRET_PRIVATE_SUB_1", "SECRET_CMD_TEXT_99",
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M02 output leaked sensitive identifier %q", secret)
		}
	}
}

func TestM02OwnershipAnomaliesCrossOwnerURLAndBlockedBindings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m02-anomalies.yaml")
	content := `
admin: []
user:
  - 20001
  - 20002
bot:
  inviteGroup:
    - -1005555555555
  commands:
    - name: share_bad
      rule: priv_a
      enable: true
      attachToInvite: true
      title: "SameBtn"
    - name: missing_case
      rule: PRIV_A
      enable: true
      attachToInvite: true
      title: "SameBtn"
    - name: disabled_bad
      rule: does_not_exist
      enable: false
    - name: topo
      enable: false
    - name: analyze
      enable: true
rules:
  - name: priv_a
    url: "https://sub.example.invalid/SHARED_SUB_URL_XYZ"
    owner: 20001
  - name: priv_b
    url: "https://sub.example.invalid/SHARED_SUB_URL_XYZ"
    owner: 20002
  - name: unowned_sub
    url: "https://sub.example.invalid/UNOWNED_SUB_URL"
  - name: revoked_sub
    url: "https://sub.example.invalid/REVOKED_SUB_URL"
    owner: 99999
  - name: invite_only_owner_sub
    url: "https://sub.example.invalid/INVITE_ONLY_SUB"
    owner: -1005555555555
  - name: dup_exact
    slaveid: "east"
  - name: dup_exact
    slaveid: "west"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked, got %d status=%s", code, rep.Status)
	}

	// Empty admin must warn and NOT auto-claim any user.
	if !hasFinding(rep.Findings, "admin_list_empty", SeverityWarning, "admin") {
		t.Fatalf("expected admin_list_empty warning, got %+v", rep.Findings)
	}
	if rep.Counts.Admins != 0 {
		t.Fatalf("empty admin must not auto-claim users, got admins=%d", rep.Counts.Admins)
	}

	// Cross-owner identical URL must NOT be merged.
	if rep.Counts.RulesPrivateURL != 2 {
		t.Fatalf("expected 2 separate private URL rules (not merged), got %d", rep.Counts.RulesPrivateURL)
	}
	if !hasFinding(rep.Findings, "rule_cross_owner_same_url", SeverityWarning, "rules[1].url") {
		t.Fatalf("expected rule_cross_owner_same_url warning, got %+v", rep.Findings)
	}

	// Unowned URL blocked & isolated.
	if rep.Counts.RulesUnownedURL != 1 || !hasFinding(rep.Findings, "rule_url_owner_missing", SeverityBlocker, "rules[2].owner") {
		t.Fatalf("expected unowned URL blocker, counts=%+v findings=%+v", rep.Counts, rep.Findings)
	}

	// Revoked owner AND inviteGroup-only owner both blocked & isolated (inviteGroup grants NO general auth).
	if rep.Counts.RulesRevokedOwner != 2 {
		t.Fatalf("expected 2 revoked-owner URL rules, got %d", rep.Counts.RulesRevokedOwner)
	}
	if !hasFinding(rep.Findings, "rule_owner_unauthorized", SeverityBlocker, "rules[3].owner") ||
		!hasFinding(rep.Findings, "rule_owner_unauthorized", SeverityBlocker, "rules[4].owner") {
		t.Fatalf("expected rule_owner_unauthorized blockers for revoked and inviteGroup-only owners, got %+v", rep.Findings)
	}

	// Exact duplicate rule name blocked.
	if !hasFinding(rep.Findings, "rule_name_duplicate_exact", SeverityBlocker, "rules[6].name") {
		t.Fatalf("expected rule_name_duplicate_exact blocker, got %+v", rep.Findings)
	}

	// Command binding URL rule without approval -> blocked.
	if !hasFinding(rep.Findings, "command_binds_url_rule_unapproved", SeverityBlocker, "bot.commands[0].rule") {
		t.Fatalf("expected command_binds_url_rule_unapproved blocker, got %+v", rep.Findings)
	}

	// Command referencing wrong-case rule (`PRIV_A` vs `priv_a`) -> exact match fails -> blocked.
	if !hasFinding(rep.Findings, "command_rule_not_found", SeverityBlocker, "bot.commands[1].rule") {
		t.Fatalf("expected command_rule_not_found blocker for case mismatch, got %+v", rep.Findings)
	}

	// Disabled command referencing missing rule -> warning (not blocker) and counted disabled.
	if !hasFinding(rep.Findings, "command_disabled_rule_not_found", SeverityWarning, "bot.commands[2].rule") {
		t.Fatalf("expected command_disabled_rule_not_found warning, got %+v", rep.Findings)
	}

	// Duplicate invite button title overridden -> InviteButtons == 1 + warning.
	if rep.Counts.InviteButtons != 1 {
		t.Fatalf("expected 1 deduplicated invite button, got %d", rep.Counts.InviteButtons)
	}
	if !hasFinding(rep.Findings, "invite_button_duplicate_override", SeverityWarning, "bot.commands[1].attachToInvite") {
		t.Fatalf("expected invite_button_duplicate_override warning, got %+v", rep.Findings)
	}

	// topo/analyze mismatch warning.
	if !hasFinding(rep.Findings, "command_topo_analyze_mismatch", SeverityWarning, "bot.commands[4]") {
		t.Fatalf("expected command_topo_analyze_mismatch warning, got %+v", rep.Findings)
	}

	// Zero secret/name/UID/URL leaks.
	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, secret := range []string{
		"20001", "20002", "99999", "-1005555555555",
		"SHARED_SUB_URL_XYZ", "UNOWNED_SUB_URL", "REVOKED_SUB_URL", "INVITE_ONLY_SUB",
		"priv_a", "priv_b", "PRIV_A", "share_bad", "SameBtn", "dup_exact",
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M02 anomaly report leaked %q", secret)
		}
	}
}

func TestM02AdminNegativeChatIDBlockedAndUsernameSeparateFromRuleName(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "m02-admin-neg.yaml")
	content := `
admin:
  - -100111222333
  - "@sharedname"
rules:
  - name: sharedname
    url: "https://sub.example.invalid/SECRET_OWNER_CHECK"
    owner: "@sharedname"
bot:
  commands:
    - name: sharedname
      text: "hello"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked due to negative chat ID in admin, got %d", code)
	}
	if !hasFinding(rep.Findings, "admin_negative_chat_id", SeverityBlocker, "admin[0]") {
		t.Fatalf("expected admin_negative_chat_id blocker, got %+v", rep.Findings)
	}
	if rep.Counts.RulesPrivateURL != 1 {
		t.Fatalf("expected 1 private URL rule owned by @sharedname, got %d", rep.Counts.RulesPrivateURL)
	}
	if rep.Counts.CommandsPlain != 1 || rep.Counts.CommandsTest != 0 {
		t.Fatalf("plain command sharing name with rule/username must stay plain, got %+v", rep.Counts)
	}
}
