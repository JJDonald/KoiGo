package migrate

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestM01AllTopLevelSectionsPresenceAndLicenseIgnored(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "koipy-m01.yaml")
	const secretLicense = "SECRET_LICENSE_ACTIVATION_KEY_9988"
	content := `
admin:
  - 10001
user: []
bot:
  strictMode: false
  echoLimit: 0
  commands: []
callbacks: null
image:
  font: "fonts/demo.ttf"
  start_color: "#112233"
  end_color: "#445566"
  end-color: "#778899"
license:
  key: ` + secretLicense + `
log-level: info
network:
  timeout: 0
rules:
  - name: "yes"
    slaveid: "east,west"
  - name: "no"
    slaveid:
      - "west"
      - "east"
runtime:
  duration: 0
  realtime: false
  speedFiles: []
scriptConfig:
  scripts: []
slaveConfig:
  slaves:
    - id: "east,west"
      address: "127.0.0.1:8765"
      token: "SYNTH_TOK_1"
subconverter:
  enable: false
subscription:
  cacheTime: 0
translation:
  lang: "no"
  resources:
    "no": "i18n/no.yaml"
    "yes": "i18n/yes.yaml"
webapi:
  enable: false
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

	// Verify all 16 top-level sections accounted for.
	if len(doc.Sections) != 16 {
		t.Fatalf("expected 16 top-level sections, got %d", len(doc.Sections))
	}
	for _, s := range doc.Sections {
		if !s.Present {
			t.Fatalf("expected section %q present", s.Name)
		}
		if s.Name == "license" && s.Disposition != DispositionIgnored {
			t.Fatalf("expected license disposition=ignored, got %s", s.Disposition)
		}
	}

	// Verify presence distinction: null vs 0 vs false vs empty list vs absent.
	if !doc.Callbacks.Present || !doc.Callbacks.Null {
		t.Fatalf("expected callbacks present=true, null=true; got %+v", doc.Callbacks)
	}
	if !doc.Bot.StrictMode.Present || doc.Bot.StrictMode.Null || doc.Bot.StrictMode.Value != false {
		t.Fatalf("expected bot.strictMode present=true false; got %+v", doc.Bot.StrictMode)
	}
	if !doc.Bot.EchoLimit.Present || doc.Bot.EchoLimit.Null || doc.Bot.EchoLimit.Value != 0 {
		t.Fatalf("expected bot.echoLimit present=true 0; got %+v", doc.Bot.EchoLimit)
	}
	if doc.Bot.AntiGroup.Present {
		t.Fatalf("expected absent bot.antiGroup Present=false")
	}
	if !doc.Runtime.Duration.Present || doc.Runtime.Duration.Null || doc.Runtime.Duration.Value != 0 {
		t.Fatalf("expected runtime.duration present=true 0; got %+v", doc.Runtime.Duration)
	}
	if !doc.Runtime.SpeedFiles.Present || doc.Runtime.SpeedFiles.Null || len(doc.Runtime.SpeedFiles.Items) != 0 {
		t.Fatalf("expected runtime.speedFiles present=true empty list; got %+v", doc.Runtime.SpeedFiles)
	}

	// Verify quoted yes/no preserved as strings and dynamic language keys not coerced to bool.
	if len(doc.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(doc.Rules))
	}
	if doc.Rules[0].Name.Value != "yes" || !doc.Rules[0].Name.Quoted {
		t.Fatalf("expected rule[0] name quoted 'yes', got %+v", doc.Rules[0].Name)
	}
	if doc.Rules[1].Name.Value != "no" || !doc.Rules[1].Name.Quoted {
		t.Fatalf("expected rule[1] name quoted 'no', got %+v", doc.Rules[1].Name)
	}
	if !doc.Translation.Lang.Present || doc.Translation.Lang.Value != "no" || !doc.Translation.Lang.Quoted {
		t.Fatalf("expected translation.lang quoted 'no', got %+v", doc.Translation.Lang)
	}
	if len(doc.Translation.Resources) != 2 || doc.Translation.Resources[0].LangKey != "no" || doc.Translation.Resources[1].LangKey != "yes" {
		t.Fatalf("expected dynamic lang keys 'no' and 'yes', got %+v", doc.Translation.Resources)
	}

	// Verify slaveid single value preserves comma boundary and ordered array preserves order.
	if !doc.Rules[0].SlaveID.WasScalar || len(doc.Rules[0].SlaveID.Items) != 1 || doc.Rules[0].SlaveID.Items[0].Value != "east,west" {
		t.Fatalf("expected single scalar slaveid 'east,west' intact, got %+v", doc.Rules[0].SlaveID)
	}
	if doc.Rules[1].SlaveID.WasScalar || len(doc.Rules[1].SlaveID.Items) != 2 ||
		doc.Rules[1].SlaveID.Items[0].Value != "west" || doc.Rules[1].SlaveID.Items[1].Value != "east" {
		t.Fatalf("expected ordered slaveid [west, east], got %+v", doc.Rules[1].SlaveID)
	}

	// Verify end_color / end-color conflict reported, and license secret never leaked.
	rep, _ := Check(Options{ConfigPath: cfgPath})
	jb, err := FormatJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	txt := FormatText(rep)
	if strings.Contains(string(jb), secretLicense) || strings.Contains(txt, secretLicense) {
		t.Fatalf("license secret leaked into output")
	}
	if !hasFinding(rep.Findings, "alias_conflict", SeverityWarning, "image.end_color") {
		t.Fatalf("expected alias_conflict on image.end_color, findings=%+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "license_ignored", SeverityInfo, "license") {
		t.Fatalf("expected license_ignored info finding, findings=%+v", rep.Findings)
	}
}

func TestM01UnknownFieldsWarningVsSecurityBlockerAndNoEcho(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "unknowns.yaml")
	const normalKey = "custom_banner_MARK_NORMAL_91"
	const normalVal = "VAL_NORMAL_SECRET_92"
	const secKey = "custom_auth_policy_MARK_SEC_93"
	const secVal = "VAL_SEC_SECRET_94"

	content := "log-level: info\n" +
		normalKey + ": " + normalVal + "\n" +
		secKey + ": " + secVal + "\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked (2) due to security unknown field, got %d (status=%s)", code, rep.Status)
	}
	if rep.Counts.UnknownFields != 2 || rep.Counts.UnknownSecurityFields != 1 {
		t.Fatalf("expected UnknownFields=2 UnknownSecurityFields=1, got %+v", rep.Counts)
	}
	if !hasFinding(rep.Findings, "unknown_field", SeverityWarning, "$.__unknown[0]") {
		t.Fatalf("expected unknown_field warning, got %+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "unknown_security_or_permission_field", SeverityBlocker, "$.__unknown[1]") {
		t.Fatalf("expected unknown_security_or_permission_field blocker, got %+v", rep.Findings)
	}

	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, s := range []string{normalKey, normalVal, secKey, secVal} {
		if strings.Contains(string(jb), s) || strings.Contains(txt, s) {
			t.Fatalf("unknown field secret %q leaked into report", s)
		}
	}
}

func TestM01BadYAMLAndDuplicateKeyExit1WithZeroSecretLeak(t *testing.T) {
	t.Run("bad yaml syntax hides sensitive line content", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "bad-SECRET_FILE_MARKER.yaml")
		const badSecret = "SECRET_BAD_YAML_TOKEN_5566"
		content := "log-level: info\nbad: [unclosed, " + badSecret + "\n"
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitError || rep.Status != StatusError {
			t.Fatalf("expected ExitError/error, got code=%d status=%s", code, rep.Status)
		}
		if !hasFinding(rep.Findings, "yaml_parse_error", SeverityError, "$") {
			t.Fatalf("expected yaml_parse_error, got %+v", rep.Findings)
		}
		jb, _ := FormatJSON(rep)
		txt := FormatText(rep)
		for _, secret := range []string{badSecret, "SECRET_FILE_MARKER"} {
			if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
				t.Fatalf("bad yaml leaked %q", secret)
			}
		}
	})

	t.Run("duplicate mapping key exits 1 without echoing key name", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "dup.yaml")
		const dupSecretKey = "SECRET_DUP_KEY_7788"
		content := "translation:\n  resources:\n    " + dupSecretKey + ": a.yaml\n    " + dupSecretKey + ": b.yaml\n"
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitError || rep.Status != StatusError {
			t.Fatalf("expected ExitError/error for duplicate key, got code=%d status=%s", code, rep.Status)
		}
		if !hasFinding(rep.Findings, "yaml_duplicate_key", SeverityError, "translation.resources") {
			t.Fatalf("expected yaml_duplicate_key at translation.resources, got %+v", rep.Findings)
		}
		jb, _ := FormatJSON(rep)
		txt := FormatText(rep)
		if strings.Contains(string(jb), dupSecretKey) || strings.Contains(txt, dupSecretKey) {
			t.Fatalf("duplicate key leaked %q", dupSecretKey)
		}
	})
}

func TestM01ReadOnlyDirectoryNoSideEffectsAndNoEnvRequired(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rodir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "koipy.yaml")
	raw := []byte("log-level: info\nadmin:\n  - 10001\n")
	if err := os.WriteFile(cfgPath, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	beforeHash := sha256.Sum256(raw)
	beforeInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
	}

	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitOK || rep.Status != StatusOK {
		t.Fatalf("expected ExitOK in read-only dir, got code=%d status=%s findings=%+v", code, rep.Status, rep.Findings)
	}

	// Verify file untouched and zero side-effect files created.
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "koipy.yaml" {
		t.Fatalf("unexpected side-effect files in config dir: %+v", entries)
	}
	afterRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	afterHash := sha256.Sum256(afterRaw)
	if beforeHash != afterHash {
		t.Fatalf("input file content modified")
	}
	afterInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if beforeInfo.Mode() != afterInfo.Mode() {
		t.Fatalf("input file permissions modified: before=%v after=%v", beforeInfo.Mode(), afterInfo.Mode())
	}

	// Validate JSON schema contract fields.
	jb, err := FormatJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jb, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["schema_version"] != float64(1) {
		t.Fatalf("unexpected schema_version: %v", parsed["schema_version"])
	}
	if _, ok := parsed["findings"].([]any); !ok {
		t.Fatalf("findings must be JSON array")
	}
	if _, ok := parsed["previews"].([]any); !ok {
		t.Fatalf("previews must be JSON array")
	}
}

func TestM01QuotedAndAmbiguousBoolNotMisread(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bools.yaml")
	content := `
bot:
  strictMode: "false"
  ipv6: yes
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, code := Check(Options{ConfigPath: cfgPath})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked for quoted security bool strictMode, got %d", code)
	}
	if !hasFinding(rep.Findings, "yaml_quoted_bool_not_coerced", SeverityBlocker, "bot.strictMode") {
		t.Fatalf("expected yaml_quoted_bool_not_coerced blocker on bot.strictMode, got %+v", rep.Findings)
	}
	if !hasFinding(rep.Findings, "yaml_ambiguous_bool", SeverityWarning, "bot.ipv6") {
		t.Fatalf("expected yaml_ambiguous_bool warning on bot.ipv6, got %+v", rep.Findings)
	}
}

func hasFinding(list []Finding, code string, sev Severity, path string) bool {
	for _, f := range list {
		if f.Code == code && f.Severity == sev && (path == "" || f.Path == path) {
			return true
		}
	}
	return false
}
