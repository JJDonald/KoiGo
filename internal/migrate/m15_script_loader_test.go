package migrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM15UpstreamSyncedResourcesAndControlledLoad(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	resRoot := filepath.Join(repoRoot, "resources")

	// Verify synced license & all 15 builtin scripts + geo script exist.
	licensePath := filepath.Join(resRoot, "THIRD-PARTY-LICENSES.md")
	if st, err := os.Stat(licensePath); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		t.Fatalf("expected synced THIRD-PARTY-LICENSES.md at %s: err=%v", licensePath, err)
	}
	geoSyncedPath := filepath.Join(resRoot, "scripts", "geo", "geoip.js")
	if st, err := os.Stat(geoSyncedPath); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		t.Fatalf("expected synced geoip.js at %s: err=%v", geoSyncedPath, err)
	}

	builtins := []string{
		"Claude.js", "bilibili.js", "copilot.js", "disney+.js", "dns.js",
		"hijack.js", "iprisk.js", "netflix.js", "openai.js", "spotify.js",
		"ssh22.js", "tiktok.js", "viu.js", "wikipedia.js", "youtube.js",
	}
	for _, name := range builtins {
		p := filepath.Join(resRoot, "scripts", "builtin", name)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			t.Fatalf("missing synced builtin script %s: err=%v", name, err)
		}
	}

	// Verify controlled loading via relative path (both resources_root=./resources and resources_root=<repo>),
	// `/app/resources/...` container-prefix mapping, and inline JS.
	yamlCfg := `
admin: [1001]
scriptConfig:
  scripts:
    - name: YouTube
      type: gojajs
      rank: 10
      timeout: 6000
      content: "resources/scripts/builtin/youtube.js"
    - name: Netflix
      type: gojajs
      rank: 20
      content: "/app/resources/scripts/builtin/netflix.js"
    - name: OpenAI
      type: gojajs
      rank: 15
      content: "scripts/builtin/openai.js"
    - name: InlineProbe
      type: gojajs
      rank: 5
      content: "function handler() { return { text: '解锁(US)' }; }"
    - name: GEOIP_INBOUND
      type: gojajs
      rank: -100
      content: "function handler() { return { country_code: 'US' }; }"
    - name: GEOIP_OUTBOUND
      type: gojajs
      rank: -99
      content: "function handler() { return { country_code: 'JP' }; }"
`
	for _, rootCase := range []struct {
		name string
		root string
	}{
		{"resources_dir_root", resRoot},
		{"repo_root", repoRoot},
	} {
		t.Run(rootCase.name, func(t *testing.T) {
			cat, err := LoadStaticCatalogBytes([]byte(yamlCfg), rootCase.root)
			if err != nil {
				t.Fatalf("LoadStaticCatalogBytes: %v", err)
			}
			pol := ScriptLoadPolicy{ResourcesRoot: rootCase.root}

			// Verify GEO scripts are strictly separated from ordinary selector scripts.
			if len(cat.OrderedGeoScripts) != 2 {
				t.Fatalf("OrderedGeoScripts = %v, want 2", cat.OrderedGeoScripts)
			}
			for _, idx := range cat.OrderedGeoScripts {
				if CanSelectGojaScript(cat.Scripts[idx], pol) {
					t.Fatalf("GEO script %s MUST NOT be selectable in ordinary selector", cat.Scripts[idx].Ref)
				}
			}
			for _, idx := range cat.OrderedSelectorScripts {
				sc := cat.Scripts[idx]
				if sc.IsGeo {
					t.Fatalf("OrderedSelectorScripts leaked GEO script %s", sc.Ref)
				}
			}

			// Load YouTube, Netflix (/app/resources mapping), and InlineProbe in rank order.
			checks, unknown, blocked, unsup := cat.ResolveChecksWithOptions([]string{"Netflix", "YouTube", "InlineProbe"}, true)
			if len(unknown) != 0 || blocked || unsup || len(checks) != 3 {
				t.Fatalf("ResolveChecksWithOptions unexpected: checks=%+v unknown=%v blocked=%v unsup=%v", checks, unknown, blocked, unsup)
			}
			// Rank order: InlineProbe(5), YouTube(10), Netflix(20).
			if checks[0].RawName != "InlineProbe" || checks[1].RawName != "YouTube" || checks[2].RawName != "Netflix" {
				t.Fatalf("unexpected rank order: %+v", checks)
			}
			loaded, sErr := LoadTaskScripts(cat, checks, pol)
			if sErr != nil {
				t.Fatalf("LoadTaskScripts failed: %v", sErr)
			}
			if len(loaded) != 3 {
				t.Fatalf("loaded count = %d, want 3", len(loaded))
			}
			for _, ls := range loaded {
				if ls.ScriptType != "media" {
					t.Fatalf("expected media script type, got %+v", ls)
				}
				if ls.ContentBytes <= 0 || ls.ContentSHA256 == "" || !strings.Contains(ls.Content, "handler") {
					t.Fatalf("unexpected loaded script metadata: %+v", ls)
				}
			}
			if loaded[1].TimeoutMillis != 6000 {
				t.Fatalf("YouTube timeout = %d, want 6000", loaded[1].TimeoutMillis)
			}
			if loaded[0].TimeoutMillis != DefaultScriptTimeoutMs {
				t.Fatalf("default timeout = %d, want %d", loaded[0].TimeoutMillis, DefaultScriptTimeoutMs)
			}

			// Directional GEOIP injection: requesting ONLY GEOIP_INBOUND must inject ONLY GEOIP_INBOUND (ScriptTypeIP).
			geoChecks, _, gBlocked, gUnsup := cat.ResolveChecksWithOptions([]string{"GEOIP_INBOUND"}, true)
			if gBlocked || gUnsup || len(geoChecks) != 1 {
				t.Fatalf("GEOIP_INBOUND resolve failed: %+v blocked=%v unsup=%v", geoChecks, gBlocked, gUnsup)
			}
			geoLoaded, gErr := LoadTaskScripts(cat, geoChecks, pol)
			if gErr != nil {
				t.Fatalf("LoadTaskScripts(GEOIP_INBOUND): %v", gErr)
			}
			if len(geoLoaded) != 1 || geoLoaded[0].ScriptType != "ip" || geoLoaded[0].ScriptID != "GEOIP_INBOUND" {
				t.Fatalf("expected directional GEOIP_INBOUND ScriptTypeIP only, got %+v", geoLoaded)
			}
		})
	}
}

func TestM15ScriptLoaderFailClosedSecurityBoundaries(t *testing.T) {
	base := t.TempDir()
	resRoot := filepath.Join(base, "resources")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(resRoot, "scripts", "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	outsideFile := filepath.Join(outside, "SECRET_OUTSIDE_TOKEN_99.js")
	if err := os.WriteFile(outsideFile, []byte("function handler(){return {text:'SECRET_OUTSIDE_BODY'};}"), 0o600); err != nil {
		t.Fatal(err)
	}
	oversizedFile := filepath.Join(resRoot, "scripts", "huge.js")
	if err := os.WriteFile(oversizedFile, []byte("const x = '"+strings.Repeat("a", int(DefaultMaxSingleScriptBytes)+64)+"';"), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryFile := filepath.Join(resRoot, "scripts", "bin.js")
	if err := os.WriteFile(binaryFile, []byte{0xff, 0xfe, 0x00, 0x01, 0x02}, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(resRoot, "scripts", "empty.js")
	if err := os.WriteFile(emptyFile, []byte("   \n\t "), 0o600); err != nil {
		t.Fatal(err)
	}

	// Hardlink escape inside resources_root pointing to outsideFile.
	hardlinkPath := filepath.Join(resRoot, "scripts", "hardlink_escape.js")
	hardlinkCreated := os.Link(outsideFile, hardlinkPath) == nil

	// Symlink escape inside resources_root pointing to outsideFile.
	symlinkPath := filepath.Join(resRoot, "scripts", "symlink_escape.js")
	symlinkCreated := os.Symlink(outsideFile, symlinkPath) == nil

	pol := ScriptLoadPolicy{ResourcesRoot: resRoot}

	cases := []struct {
		name     string
		script   AnalyzedScript
		wantCode string
		skip     bool
	}{
		{
			name:     "missing_file",
			script:   AnalyzedScript{Index: 0, Ref: "script#0", Name: "missing", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/nope.js"},
			wantCode: "script_file_missing",
		},
		{
			name:     "dotdot_traversal",
			script:   AnalyzedScript{Index: 1, Ref: "script#1", Name: "dotdot", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "../outside/SECRET_OUTSIDE_TOKEN_99.js"},
			wantCode: "script_path_escape",
		},
		{
			name:     "container_prefix_traversal",
			script:   AnalyzedScript{Index: 2, Ref: "script#2", Name: "c_dotdot", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "/app/resources/../../outside/SECRET_OUTSIDE_TOKEN_99.js"},
			wantCode: "script_path_escape",
		},
		{
			name:     "unmapped_abs_path",
			script:   AnalyzedScript{Index: 3, Ref: "script#3", Name: "abs", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "/etc/passwd"},
			wantCode: "script_container_abs_unmapped",
		},
		{
			name:     "unmapped_app_other",
			script:   AnalyzedScript{Index: 4, Ref: "script#4", Name: "appother", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "/app/other/secret.js"},
			wantCode: "script_container_abs_unmapped",
		},
		{
			name:     "url_file_ref",
			script:   AnalyzedScript{Index: 5, Ref: "script#5", Name: "url", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "https://evil.example.invalid/s.js"},
			wantCode: "script_url_forbidden",
		},
		{
			name:     "url_inline",
			script:   AnalyzedScript{Index: 6, Ref: "script#6", Name: "url_inline", Engine: "gojajs", SourceKind: "inline", Enabled: true, InlineContent: "file:///etc/passwd"},
			wantCode: "script_url_forbidden",
		},
		{
			name:     "symlink_escape",
			script:   AnalyzedScript{Index: 7, Ref: "script#7", Name: "sym", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/symlink_escape.js"},
			wantCode: "script_symlink_escape",
			skip:     !symlinkCreated,
		},
		{
			name:     "hardlink_escape",
			script:   AnalyzedScript{Index: 8, Ref: "script#8", Name: "hl", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/hardlink_escape.js"},
			wantCode: "script_hardlink_forbidden",
			skip:     !hardlinkCreated,
		},
		{
			name:     "directory_not_regular",
			script:   AnalyzedScript{Index: 9, Ref: "script#9", Name: "dir", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/subdir"},
			wantCode: "script_not_regular_file",
		},
		{
			name:     "file_oversized",
			script:   AnalyzedScript{Index: 10, Ref: "script#10", Name: "huge", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/huge.js"},
			wantCode: "script_size_exceeded",
		},
		{
			name:     "inline_oversized",
			script:   AnalyzedScript{Index: 11, Ref: "script#11", Name: "huge_inline", Engine: "gojajs", SourceKind: "inline", Enabled: true, InlineContent: strings.Repeat("x", int(DefaultMaxSingleScriptBytes)+1)},
			wantCode: "script_size_exceeded",
		},
		{
			name:     "invalid_utf8_binary",
			script:   AnalyzedScript{Index: 12, Ref: "script#12", Name: "bin", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/bin.js"},
			wantCode: "script_content_invalid_utf8",
		},
		{
			name:     "empty_whitespace_file",
			script:   AnalyzedScript{Index: 13, Ref: "script#13", Name: "empty", Engine: "gojajs", SourceKind: "file", Enabled: true, RawFilePath: "scripts/empty.js"},
			wantCode: "script_content_empty",
		},
		{
			name:     "cpython_blocked",
			script:   AnalyzedScript{Index: 14, Ref: "script#14", Name: "py", Engine: "cpython", SourceKind: "missing", Enabled: true, Blocked: true},
			wantCode: "script_cpython_unsupported",
		},
		{
			name:     "timeout_too_small",
			script:   AnalyzedScript{Index: 15, Ref: "script#15", Name: "fast", Engine: "gojajs", SourceKind: "inline", Enabled: true, InlineContent: "function handler(){}", HasTimeout: true, TimeoutMillis: 500},
			wantCode: "script_timeout_invalid",
		},
		{
			name:     "timeout_too_large",
			script:   AnalyzedScript{Index: 16, Ref: "script#16", Name: "slow", Engine: "gojajs", SourceKind: "inline", Enabled: true, InlineContent: "function handler(){}", HasTimeout: true, TimeoutMillis: 60001},
			wantCode: "script_timeout_invalid",
		},
		{
			name:     "geo_unknown_direction",
			script:   AnalyzedScript{Index: 17, Ref: "script#17", Name: "custom_geo", Engine: "gojajs", SourceKind: "inline", Enabled: true, IsGeo: true, InlineContent: "function handler(){}"},
			wantCode: "script_geo_direction_invalid",
		},
	}

	for _, tc := range cases {
		if tc.skip {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			_, sErr := LoadScript(tc.script, pol)
			if sErr == nil {
				t.Fatalf("expected error %s, got nil", tc.wantCode)
			}
			if sErr.Code != tc.wantCode {
				t.Fatalf("error code = %q, want %q (err=%v)", sErr.Code, tc.wantCode, sErr)
			}
			// Verify zero host paths, secrets, or raw script bodies leak in error text.
			errStr := sErr.Error()
			for _, leak := range []string{base, resRoot, "SECRET_OUTSIDE_TOKEN_99", "SECRET_OUTSIDE_BODY", "/etc/passwd", "evil.example.invalid"} {
				if strings.Contains(errStr, leak) {
					t.Fatalf("ScriptLoadError leaked %q: %s", leak, errStr)
				}
			}
		})
	}

	// Verify URL inside Koipy YAML `content:` is NEVER misclassified as inline JS!
	urlYAML := `
admin: [1001]
scriptConfig:
  scripts:
    - name: remote_js
      type: gojajs
      content: "https://evil.example.invalid/remote.js"
`
	catURL, err := LoadStaticCatalogBytes([]byte(urlYAML), resRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(catURL.Scripts) != 1 || catURL.Scripts[0].SourceKind != "file" || !catURL.Scripts[0].Blocked || catURL.Scripts[0].ResourceStatus != ResourceURLForbidden {
		t.Fatalf("URL in content must be blocked as ResourceURLForbidden, got %+v", catURL.Scripts)
	}

	// Verify total per-task payload cap (> 1 MiB across multiple valid <= 256 KiB scripts).
	chunk := "/* " + strings.Repeat("A", 220*1024) + " */\nfunction handler(){return {text:'ok'};}"
	catTotal := &StaticCatalog{
		Scripts: make([]AnalyzedScript, 5),
	}
	checks := make([]ResolvedCheckItem, 5)
	for i := 0; i < 5; i++ {
		ref := "script#" + string(rune('0'+i))
		catTotal.Scripts[i] = AnalyzedScript{
			Index:         i,
			Ref:           ref,
			Name:          "big_" + ref,
			Engine:        "gojajs",
			SourceKind:    "inline",
			Enabled:       true,
			InlineContent: chunk,
		}
		checks[i] = ResolvedCheckItem{
			Identifier:      ref,
			Category:        "script",
			Engine:          "gojajs",
			SourceKind:      "inline",
			ConfigIndex:     i,
			ExecutionStatus: "supported",
		}
	}
	if _, sErr := LoadTaskScripts(catTotal, checks, pol); sErr == nil || sErr.Code != "script_total_size_exceeded" {
		t.Fatalf("expected script_total_size_exceeded for 5x220KiB payload, got %v", sErr)
	}

	// N01: Verify exact upstream timeout bounds [1000, 60000]ms succeed and error text matches 1000–60000ms.
	for _, okMs := range []int64{1000, 10000, 60000} {
		ls, sErr := LoadScript(AnalyzedScript{
			Index: 0, Ref: "script#0", Name: "bound_ok", Engine: "gojajs", SourceKind: "inline",
			Enabled: true, InlineContent: "function handler(){return {text:'ok'};}", HasTimeout: true, TimeoutMillis: okMs,
		}, pol)
		if sErr != nil || ls.TimeoutMillis != uint64(okMs) {
			t.Fatalf("timeout %dms should succeed, got ls=%+v err=%v", okMs, ls, sErr)
		}
	}
	if _, sErr := LoadScript(AnalyzedScript{
		Index: 0, Ref: "script#0", Name: "bound_bad", Engine: "gojajs", SourceKind: "inline",
		Enabled: true, InlineContent: "function handler(){}", HasTimeout: true, TimeoutMillis: 999,
	}, pol); sErr == nil || sErr.Code != "script_timeout_invalid" || !strings.Contains(sErr.Message, "1000–60000ms") {
		t.Fatalf("timeout 999ms expected script_timeout_invalid mentioning 1000–60000ms, got %v", sErr)
	}
}

func TestM15R3GeoSingleScriptSemanticsAndN02Notice(t *testing.T) {
	// N02: Verify KoiGo attribution notice exists alongside upstream THIRD-PARTY-LICENSES.md.
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	noticeRaw, err := os.ReadFile(filepath.Join(repoRoot, "resources", "scripts", "NOTICE.md"))
	if err != nil {
		t.Fatalf("resources/scripts/NOTICE.md missing: %v", err)
	}
	for _, want := range []string{"https://github.com/koipy-org/koipy", "a1b622bd78c0c5d74f19c7d3ebe015f31018ed75", "MIT", "resources/scripts/builtin/youtube.js"} {
		if !strings.Contains(string(noticeRaw), want) {
			t.Fatalf("NOTICE.md missing %q", want)
		}
	}

	sharedJS := "function handler() { return { country_code: 'US', ip: '198.51.100.1' }; }"
	otherJS := "function handler() { return { country_code: 'JP', ip: '198.51.100.2' }; }"

	// Case 1: Dual direction with IDENTICAL content SHA256 -> deduplicated to 1 ip script!
	catSame, err := LoadStaticCatalogBytes([]byte(`
admin: [1001]
scriptConfig:
  scripts:
    - name: GEOIP_INBOUND
      type: gojajs
      content: "`+sharedJS+`"
    - name: GEOIP_OUTBOUND
      type: gojajs
      content: "`+sharedJS+`"
`), "")
	if err != nil {
		t.Fatal(err)
	}
	itemsSame, _, _, _ := catSame.ResolveChecksWithOptions([]string{"GEOIP_INBOUND", "GEOIP_OUTBOUND"}, true)
	loadedSame, sErr := LoadTaskScripts(catSame, itemsSame, ScriptLoadPolicy{})
	if sErr != nil {
		t.Fatalf("dual GEO with identical SHA256 should succeed, got %v", sErr)
	}
	if len(loadedSame) != 1 || loadedSame[0].ScriptType != "ip" || loadedSame[0].Content != sharedJS {
		t.Fatalf("dual GEO with identical SHA256 must emit exactly 1 ip script, got %+v", loadedSame)
	}

	// Case 2: Dual direction with DIFFERENT content -> Fail-Closed script_geo_override_conflict!
	catDiff, err := LoadStaticCatalogBytes([]byte(`
admin: [1001]
scriptConfig:
  scripts:
    - name: GEOIP_INBOUND
      type: gojajs
      content: "`+sharedJS+`"
    - name: GEOIP_OUTBOUND
      type: gojajs
      content: "`+otherJS+`"
`), "")
	if err != nil {
		t.Fatal(err)
	}
	itemsDiff, _, _, _ := catDiff.ResolveChecksWithOptions([]string{"GEOIP_INBOUND", "GEOIP_OUTBOUND"}, true)
	if _, sErr := LoadTaskScripts(catDiff, itemsDiff, ScriptLoadPolicy{}); sErr == nil ||
		sErr.Code != "script_geo_override_conflict" ||
		!strings.Contains(sErr.Message, "后端对入口和出口共用同一个 GEO 脚本") {
		t.Fatalf("dual GEO with different overrides must fail with script_geo_override_conflict, got %v", sErr)
	}

	// Case 3: Only ONE direction configured override, BOTH directions requested -> Fail-Closed script_geo_override_conflict!
	catPartial, err := LoadStaticCatalogBytes([]byte(`
admin: [1001]
scriptConfig:
  scripts:
    - name: GEOIP_OUTBOUND
      type: gojajs
      content: "`+otherJS+`"
`), "")
	if err != nil {
		t.Fatal(err)
	}
	itemsPartial, _, _, _ := catPartial.ResolveChecksWithOptions([]string{"GEOIP_INBOUND", "GEOIP_OUTBOUND"}, true)
	if _, sErr := LoadTaskScripts(catPartial, itemsPartial, ScriptLoadPolicy{}); sErr == nil ||
		sErr.Code != "script_geo_override_conflict" ||
		!strings.Contains(sErr.Message, "后端对入口和出口共用同一个 GEO 脚本") {
		t.Fatalf("partial GEO override with dual directions must fail with script_geo_override_conflict, got %v", sErr)
	}

	// Case 4: Single direction requested with its own override -> allowed (1 ip script).
	itemsSingle, _, _, _ := catPartial.ResolveChecksWithOptions([]string{"GEOIP_OUTBOUND"}, true)
	loadedSingle, sErr := LoadTaskScripts(catPartial, itemsSingle, ScriptLoadPolicy{})
	if sErr != nil || len(loadedSingle) != 1 || loadedSingle[0].ScriptID != "GEOIP_OUTBOUND" || loadedSingle[0].ScriptType != "ip" {
		t.Fatalf("single GEO override should succeed, got loaded=%+v err=%v", loadedSingle, sErr)
	}
}
