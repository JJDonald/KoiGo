package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM04ScriptRegistrationStableRankTieBreakGeoSeparationAndNoExecution(t *testing.T) {
	resRoot := filepath.Join(t.TempDir(), "res")
	if err := os.MkdirAll(filepath.Join(resRoot, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Put a synthetic JS file that would panic/side-effect if ever executed (must NEVER execute).
	markerSideEffect := filepath.Join(resRoot, "MUST_NOT_EXIST")
	scriptBody := "const SECRET_SCRIPT_FILE_BODY = 'NEVER_RUN_999'; throw new Error('exec');"
	if err := os.WriteFile(filepath.Join(resRoot, "scripts", "s1.js"), []byte(scriptBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(t.TempDir(), "m04-scripts.yaml")
	content := `
admin:
  - 1001
scriptConfig:
  scripts:
    - name: "tie_first"
      type: gojajs
      path: "scripts/s1.js"
      rank: 10
    - name: "tie_second"
      type: gojajs
      content: "function handler() { return 'SECRET_INLINE_JS_BODY_77'; }"
      rank: 10
    - name: "TEST_PING_RTT"
      type: gofunc
      rank: 5
    - name: "GEOIP_OUTBOUND"
      type: gojajs
      content: "function geo() { return 'SECRET_GEO_BODY_88'; }"
      rank: 1
    - name: "TEST_PING_CONN"
      type: gofunc
      rank: 10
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
	m04 := analyzeM04(doc, resRoot, m02, m03, &counts, col)

	if counts.Scripts != 5 || counts.ScriptsGojaFile != 1 || counts.ScriptsGojaInline != 2 || counts.ScriptsGofunc != 2 || counts.ScriptsGeo != 1 {
		t.Fatalf("unexpected script counts: %+v", counts)
	}

	// Non-GEO scripts ordered stably by rank ascending:
	// index 2 (rank 5) -> index 0 (rank 10, first) -> index 1 (rank 10, second) -> index 4 (rank 10, third).
	wantSelector := []int{2, 0, 1, 4}
	if len(m04.OrderedSelectorScripts) != len(wantSelector) {
		t.Fatalf("expected selector scripts %v, got %v", wantSelector, m04.OrderedSelectorScripts)
	}
	for i, w := range wantSelector {
		if m04.OrderedSelectorScripts[i] != w {
			t.Fatalf("stable rank order mismatch at %d: want %v, got %v", i, wantSelector, m04.OrderedSelectorScripts)
		}
	}
	// GEO script separated from normal selector.
	if len(m04.OrderedGeoScripts) != 1 || m04.OrderedGeoScripts[0] != 3 {
		t.Fatalf("expected GEO script [3] separated, got %v", m04.OrderedGeoScripts)
	}

	// Ensure no file copied/created and zero secrets echoed.
	if _, err := os.Stat(markerSideEffect); !os.IsNotExist(err) {
		t.Fatalf("unexpected side effect file created")
	}
	rep, code := Check(Options{ConfigPath: cfgPath, ResourcesRoot: resRoot})
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d findings=%+v", code, rep.Findings)
	}
	jb, _ := FormatJSON(rep)
	txt := FormatText(rep)
	for _, secret := range []string{
		"tie_first", "tie_second", "top_builtin", "GEOIP_OUTBOUND",
		"SECRET_INLINE_JS_BODY_77", "SECRET_GEO_BODY_88", "SECRET_SCRIPT_FILE_BODY", "scripts/s1.js",
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M04 report leaked %q", secret)
		}
	}
}

func TestM04ResourcesExistsMissingUnprovidedEscapeSymlinkAndContainerAbsPath(t *testing.T) {
	base := t.TempDir()
	resRoot := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(resRoot, "fonts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(resRoot, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resRoot, "fonts", "ok.ttf"), []byte("ttf"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideSecret := filepath.Join(outside, "SECRET_OUTSIDE_FILE.js")
	if err := os.WriteFile(outsideSecret, []byte("SECRET_OUTSIDE_CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Attempt to create an escaping symlink (skip symlink assertion only if OS disallows creating symlinks).
	symlinkPath := filepath.Join(resRoot, "scripts", "escape_link.js")
	symlinkCreated := os.Symlink(outsideSecret, symlinkPath) == nil

	cfgPath := filepath.Join(base, "m04-res.yaml")
	var symEntry string
	if symlinkCreated {
		symEntry = `
    - name: "sym_escape"
      type: gojajs
      path: "scripts/escape_link.js"
`
	}
	content := `
admin:
  - 1001
image:
  font: "fonts/ok.ttf"
  emojiFont: "/app/container-only/SECRET_CONTAINER_FONT.ttf"
  watermark:
    font: "../outside/SECRET_OUTSIDE_FILE.js"
  width: 0
  background: "not-a-color-SECRET_COL"
  nightshift: true
  transparent: true
  showFullIP: true
  realtime: false
  video: false
translation:
  lang: "missing-lang-SECRET_LANG"
  resources:
    "no": "i18n/missing-no.yaml"
scriptConfig:
  scripts:
    - name: "missing_js"
      type: gojajs
      path: "scripts/does_not_exist.js"
    - name: "escape_js"
      type: gojajs
      path: "../outside/SECRET_OUTSIDE_FILE.js"
    - name: "bad_py"
      type: cpython
      path: "scripts/x.py"
    - name: "TEST_PING_RTT"
      type: gofunc
    - name: "TEST_PING_RTT"
      type: gofunc` + symEntry

	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Without --resources: relative files are unverified (not missing), container abs is unmapped.
	repNoRoot, _ := Check(Options{ConfigPath: cfgPath})
	if !hasFinding(repNoRoot.Findings, "resource_unverified_no_root", SeverityInfo, "image.font") {
		t.Fatalf("expected resource_unverified_no_root when --resources omitted, got %+v", repNoRoot.Findings)
	}
	if !hasFinding(repNoRoot.Findings, "resource_container_abs_path_unmapped", SeverityWarning, "image.emojiFont") {
		t.Fatalf("expected resource_container_abs_path_unmapped for /app/..., got %+v", repNoRoot.Findings)
	}

	// 2. With --resources: distinguish exists, missing, path_escape, symlink_escape, container_abs_unmapped.
	repWithRoot, code := Check(Options{ConfigPath: cfgPath, ResourcesRoot: resRoot})
	if code != ExitBlocked {
		t.Fatalf("expected ExitBlocked, got %d", code)
	}
	checks := []struct {
		code string
		sev  Severity
		path string
	}{
		{"resource_verified_exists", SeverityInfo, "image.font"},
		{"resource_container_abs_path_unmapped", SeverityWarning, "image.emojiFont"},
		{"resource_path_escape", SeverityBlocker, "image.watermark.font"},
		{"theme_dimension_non_positive", SeverityWarning, "image.width"},
		{"theme_color_invalid", SeverityWarning, "image.background"},
		{"theme_nightshift_transparency_conflict", SeverityWarning, "image.invert"},
		{"privacy_full_ip_requires_explicit_policy", SeverityWarning, "image.showFullIP"},
		{"image_realtime_explicitly_disabled", SeverityInfo, "image.realtime"},
		{"image_video_explicitly_disabled", SeverityInfo, "image.video"},
		{"translation_lang_unmatched", SeverityWarning, "translation.lang"},
		{"resource_file_missing", SeverityWarning, "translation.resources[0]"},
		{"script_file_missing", SeverityBlocker, "scriptConfig.scripts[0].path"},
		{"resource_path_escape", SeverityBlocker, "scriptConfig.scripts[1].path"},
		{"script_cpython_unsupported", SeverityBlocker, "scriptConfig.scripts[2].type"},
		{"script_name_duplicate", SeverityBlocker, "scriptConfig.scripts[4].name"},
	}
	for _, tc := range checks {
		if !hasFinding(repWithRoot.Findings, tc.code, tc.sev, tc.path) {
			t.Errorf("missing expected finding code=%s sev=%s path=%s\nfindings=%+v", tc.code, tc.sev, tc.path, repWithRoot.Findings)
		}
	}
	if symlinkCreated {
		if !hasFinding(repWithRoot.Findings, "resource_symlink_escape", SeverityBlocker, "scriptConfig.scripts[5].path") {
			t.Errorf("expected resource_symlink_escape blocker, findings=%+v", repWithRoot.Findings)
		}
	}

	// Ensure container absolute path never accesses an actually existing host file either.
	hostExistingFile := filepath.Join(base, "host-existing-SECRET.ttf")
	if err := os.WriteFile(hostExistingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := newResourceChecker(resRoot, NewCollector())
	if st := rc.checkPath(hostExistingFile); st != ResourceContainerAbsUnmapped {
		t.Fatalf("absolute host path must report container_abs_unmapped and never read host file, got %s", st)
	}

	// Zero secret leaks in both modes.
	jb, _ := FormatJSON(repWithRoot)
	txt := FormatText(repWithRoot)
	for _, secret := range []string{
		"SECRET_CONTAINER_FONT", "SECRET_OUTSIDE_FILE", "SECRET_OUTSIDE_CONTENT",
		"SECRET_COL", "SECRET_LANG", resRoot, base,
	} {
		if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
			t.Fatalf("M04 resource report leaked %q", secret)
		}
	}
}

func TestM04ExternalDepsExplicitDisableVsActiveAndAuthBoundaries(t *testing.T) {
	t.Run("explicitly disabled external blocks produce zero external_deps and zero blockers", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "disabled.yaml")
		content := `
admin:
  - 1001
subconverter:
  enable: false
  address: "https://subcvt.example.invalid/SECRET_DISABLED_CVT"
subscription:
  age:
    enable: false
    privateKey: "AGE-SECRET-KEY-DISABLED"
webapi:
  enable: false
  password: ""
callbacks:
  enable: false
  onMessage: "https://cb.example.invalid/SECRET_DISABLED_CB"
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitOK {
			t.Fatalf("expected ExitOK when external sections explicitly disabled, got %d findings=%+v", code, rep.Findings)
		}
		if rep.Counts.ExternalDeps != 0 {
			t.Fatalf("expected 0 external_deps when explicitly disabled, got %d", rep.Counts.ExternalDeps)
		}
		if !hasFinding(rep.Findings, "subconverter_explicitly_disabled", SeverityInfo, "subconverter") ||
			!hasFinding(rep.Findings, "age_encryption_explicitly_disabled", SeverityInfo, "subscription.age") ||
			!hasFinding(rep.Findings, "webapi_explicitly_disabled", SeverityInfo, "webapi.enable") ||
			!hasFinding(rep.Findings, "callbacks_explicitly_disabled", SeverityInfo, "callbacks.enable") {
			t.Fatalf("expected explicit disable info findings, got %+v", rep.Findings)
		}
	})

	t.Run("active external deps flag boundaries without network probes or secret echoes", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "active-ext.yaml")
		content := `
admin:
  - 1001
subconverter:
  enable: true
  address: "https://subcvt.example.invalid/SECRET_SUBCVT_URL"
  template: "https://tpl.example.invalid/SECRET_TPL.ini"
subscription:
  substore: "https://substore.example.invalid/SECRET_SUBSTORE_PATH"
  age:
    enable: true
    publicKey: "age1syntheticpubSECRET"
    privateKey: "AGE-SECRET-KEY-1SYNTHETICSECRET"
webapi:
  enable: true
  host: "0.0.0.0"
  port: 8080
  password: ""
  allowOrigins:
    - "*"
  portal:
    url: "https://portal.example.invalid/SECRET_PORTAL"
callbacks:
  enable: true
  onMessage: "https://cb.example.invalid/SECRET_ONMSG"
  onPreSend: "https://cb.example.invalid/SECRET_ONPRE"
  onResult: "https://cb.example.invalid/SECRET_ONRES"
  failOpen: true
  sendRawConfig: true
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Check(Options{ConfigPath: cfgPath})
		if code != ExitBlocked {
			t.Fatalf("expected ExitBlocked (empty webapi password + callbacks failOpen), got %d", code)
		}
		// external deps: subconverter(1) + subscription.substore(1) + age(1) + webapi(1) + 3 callbacks = 7.
		if rep.Counts.ExternalDeps != 7 {
			t.Fatalf("expected 7 external_deps, got %d", rep.Counts.ExternalDeps)
		}
		checks := []struct {
			code string
			sev  Severity
			path string
		}{
			{"external_dep_subconverter", SeverityWarning, "subconverter"},
			{"external_dep_substore", SeverityWarning, "subscription.substore"},
			{"external_dep_age_encryption", SeverityWarning, "subscription.age"},
			{"age_with_external_subconverter_risk", SeverityWarning, "subscription.age"},
			{"webapi_password_empty", SeverityBlocker, "webapi.password"},
			{"webapi_non_loopback_no_tls", SeverityWarning, "webapi.address"},
			{"webapi_cors_wildcard", SeverityWarning, "webapi.allowOrigins[0]"},
			{"external_dep_webapi_portal", SeverityWarning, "webapi"},
			{"external_dep_callback", SeverityWarning, "callbacks.onMessage"},
			{"external_dep_callback", SeverityWarning, "callbacks.onPreSend"},
			{"external_dep_callback", SeverityWarning, "callbacks.onResult"},
			{"callbacks_fail_open_unsafe", SeverityBlocker, "callbacks.failOpen"},
			{"callbacks_send_raw_config_risk", SeverityWarning, "callbacks.sendRawConfig"},
		}
		for _, tc := range checks {
			if !hasFinding(rep.Findings, tc.code, tc.sev, tc.path) {
				t.Errorf("missing expected finding code=%s sev=%s path=%s", tc.code, tc.sev, tc.path)
			}
		}

		jb, _ := FormatJSON(rep)
		txt := FormatText(rep)
		for _, secret := range []string{
			"SECRET_SUBCVT_URL", "SECRET_TPL", "SECRET_SUBSTORE_PATH",
			"age1syntheticpubSECRET", "AGE-SECRET-KEY-1SYNTHETICSECRET",
			"SECRET_PORTAL", "SECRET_ONMSG", "SECRET_ONPRE", "SECRET_ONRES",
		} {
			if strings.Contains(string(jb), secret) || strings.Contains(txt, secret) {
				t.Fatalf("external deps report leaked %q", secret)
			}
		}
	})
}
