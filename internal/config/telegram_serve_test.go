package config

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/store"
)

func testBase64Key32(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

type telegramTestEnv struct {
	HMAC       string
	BackendTok string
	AliceTok   string
	BotTok     string
	DataKey    string
	IndexKey   string
	MgmtTok    string
}

func setupTelegramTestEnv(t *testing.T) telegramTestEnv {
	t.Helper()
	env := telegramTestEnv{
		HMAC:       "synth-tg-hmac-secret-0123456789abcdef",
		BackendTok: "synth-tg-backend-token-001",
		AliceTok:   "synth-tg-alice-principal-token-001",
		BotTok:     "9007199254740993:SYNTHETIC_BOT_TOKEN_SECRET_VALUE",
		DataKey:    testBase64Key32(t),
		IndexKey:   testBase64Key32(t),
		MgmtTok:    "synth-tg-mgmt-caller-token-001",
	}
	t.Setenv("TEST_TG_HMAC", env.HMAC)
	t.Setenv("TEST_TG_BACKEND_TOK", env.BackendTok)
	t.Setenv("TEST_TG_ALICE_TOK", env.AliceTok)
	t.Setenv("TEST_TG_BOT_TOK", env.BotTok)
	t.Setenv("TEST_TG_DATA_KEY", env.DataKey)
	t.Setenv("TEST_TG_INDEX_KEY", env.IndexKey)
	t.Setenv("TEST_TG_MGMT_TOK", env.MgmtTok)
	return env
}

const baseServeYAMLPrefix = `
listen: "127.0.0.1:8787"
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
principals:
  - id: "alice"
    role: "user"
    token_env: "TEST_TG_ALICE_TOK"
    allowed_backends: ["beA"]
    allowed_modes: ["ping"]
backends:
  - id: "beA"
    name: "Synthetic A"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    allowed_modes: ["ping", "speed"]
  - id: "beB"
    name: "Synthetic B"
    address: "ws://127.0.0.1:9002/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    allowed_modes: ["ping"]
`

func TestTelegramConfigDefaultOffAndBackwardsCompat(t *testing.T) {
	t.Setenv("TEST_COMPAT_HMAC", "0123456789abcdef-compat-hmac")
	t.Setenv("TEST_COMPAT_BACKEND", "compat-backend-token")
	t.Setenv("TEST_COMPAT_ALICE", "compat-alice-token")

	baseDir := t.TempDir()

	// 1. Omitted telegram section requires zero new env vars or fields.
	omittedYAML := `
db_path: "./data/koigo.db"
hmac_secret_env: "TEST_COMPAT_HMAC"
principals:
  - id: "alice"
    role: "user"
    token_env: "TEST_COMPAT_ALICE"
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: "east"
    address: "ws://127.0.0.1:9999/ws"
    token_env: "TEST_COMPAT_BACKEND"
`
	cfg, err := ParseServeConfig([]byte(omittedYAML), baseDir)
	if err != nil {
		t.Fatalf("omitted telegram config failed: %v", err)
	}
	if cfg.Telegram.Enabled {
		t.Fatalf("expected Telegram.Enabled=false when omitted")
	}
	if cfg.Telegram.Token != "" || cfg.Telegram.Keys != nil || len(cfg.Telegram.HMACRoot) != 0 {
		t.Fatalf("disabled Telegram config must not populate token, keys, or HMACRoot: %s", cfg.Telegram)
	}
	capEast, ok := cfg.BackendCapabilities["east"]
	if !ok {
		t.Fatalf("missing BackendCapabilities for east")
	}
	if capEast.SupportsUDPConfigured || capEast.SupportsUDP ||
		capEast.FixedDownloadURLConfigured || capEast.FixedDownloadURL ||
		capEast.HasExplicitDNS || capEast.DNSServers != nil ||
		capEast.STUNURL != "" || capEast.Hidden {
		t.Fatalf("omitted backend capabilities must keep zero v0.2 values: %+v", capEast)
	}

	// 2. Explicit telegram.enabled: false ignores unset env vars and unvalidated placeholder fields.
	disabledYAML := omittedYAML + `
telegram:
  enabled: false
  transport: "polling"
  token_env: "UNSET_TELEGRAM_BOT_TOKEN"
  expected_bot_id: "900000001"
  catalog_path: "./nonexistent-koipy.yaml"
  data_key_env: "UNSET_TELEGRAM_DATA_KEY"
  index_key_env: "UNSET_TELEGRAM_INDEX_KEY"
  http_proxy_env: "UNSET_TELEGRAM_PROXY"
`
	cfgDisabled, err := ParseServeConfig([]byte(disabledYAML), baseDir)
	if err != nil {
		t.Fatalf("explicitly disabled telegram config failed: %v", err)
	}
	if cfgDisabled.Telegram.Enabled {
		t.Fatalf("expected Telegram.Enabled=false")
	}

	// 3. Existing v0.2 and M08 synthetic example files parse identically.
	t.Setenv("KOIGO_HMAC_SECRET", "example-compat-hmac-0123456789abcdef")
	t.Setenv("KOIGO_ALICE_TOKEN", "example-compat-alice-token-001")
	t.Setenv("KOIGO_BOB_TOKEN", "example-compat-bob-token-002")
	t.Setenv("KOIGO_BACKEND_EAST_TOKEN", "example-compat-east-token-001")
	t.Setenv("KOIGO_BACKEND_WEST_TOKEN", "example-compat-west-token-002")
	t.Setenv("KOIGO_TRIAL_DATA_KEY", testBase64Key32(t))
	t.Setenv("KOIGO_TRIAL_INDEX_KEY", testBase64Key32(t))
	t.Setenv("KOIGO_MGMT_PORTAL_REDEEM_TOKEN", "example-compat-mgmt-redeem-001")
	t.Setenv("KOIGO_MGMT_PORTAL_READONLY_TOKEN", "example-compat-mgmt-readonly-002")

	for _, rel := range []string{
		filepath.Join("..", "..", "examples", "serve.synthetic.yaml"),
		filepath.Join("..", "..", "examples", "serve-management.synthetic.yaml"),
	} {
		exCfg, err := LoadServeFile(rel)
		if err != nil {
			t.Fatalf("LoadServeFile(%s) failed: %v", rel, err)
		}
		if exCfg.Telegram.Enabled {
			t.Fatalf("%s unexpectedly enabled telegram", rel)
		}
	}
}

func TestTelegramConfigStrictUnknownFieldRejection(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	cases := []struct {
		name  string
		extra string
	}{
		{
			name: "raw token field rejected even when disabled",
			extra: `
telegram:
  enabled: false
  token: "123456:never-allow-raw-token"
`,
		},
		{
			name: "raw http_proxy field rejected",
			extra: `
telegram:
  enabled: false
  http_proxy: "http://127.0.0.1:8080"
`,
		},
		{
			name: "unknown field in telegram section",
			extra: `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  webhook_url: "https://example.invalid/hook"
`,
		},
		{
			name: "unknown field in telegram.policy",
			extra: `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    unknown_policy_knob: true
`,
		},
		{
			name: "unknown field in telegram.policy.render_limits",
			extra: `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    render_limits:
      unknown_render_knob: 10
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseServeConfig([]byte(baseServeYAMLPrefix+tc.extra), baseDir); err == nil {
				t.Fatalf("expected unknown field error for %s, got nil", tc.name)
			}
		})
	}
}

func TestTelegramConfigDefaultsAndFullValidConfig(t *testing.T) {
	env := setupTelegramTestEnv(t)
	proxySecret := "http://tguser:super-secret-proxy-pass@127.0.0.1:8888"
	t.Setenv("TEST_TG_PROXY", proxySecret)
	// Ensure unrelated process proxy env and backend http_proxy are never inherited when http_proxy_env is omitted.
	t.Setenv("HTTP_PROXY", "http://unrelated:pass@127.0.0.1:7777")
	t.Setenv("HTTPS_PROXY", "http://unrelated:pass@127.0.0.1:7778")
	t.Setenv("TEST_BACKEND_PROXY", "http://backendproxy:pass@127.0.0.1:7779")

	baseDir := t.TempDir()

	// Minimal enabled Telegram config (M08 disabled, incomplete policy allowed in M12).
	minimalYAML := `
listen: "127.0.0.1:8787"
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
principals:
  - id: "alice"
    role: "user"
    token_env: "TEST_TG_ALICE_TOK"
    allowed_backends: ["beA"]
    allowed_modes: ["ping"]
backends:
  - id: "beA"
    name: "Synthetic A"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    http_proxy_env: "TEST_BACKEND_PROXY"
    allowed_modes: ["ping", "speed"]
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.synthetic.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`
	cfgMin, err := ParseServeConfig([]byte(minimalYAML), baseDir)
	if err != nil {
		t.Fatalf("minimal telegram-on (M08-off) config failed: %v", err)
	}
	tg := cfgMin.Telegram
	if !tg.Enabled {
		t.Fatalf("expected Telegram.Enabled=true")
	}
	if cfgMin.Management.Enabled {
		t.Fatalf("expected Management.Enabled=false")
	}
	if tg.Transport != DefaultTelegramTransport {
		t.Fatalf("Transport = %q, want %q", tg.Transport, DefaultTelegramTransport)
	}
	if tg.ExpectedBotID != 9007199254740993 {
		t.Fatalf("ExpectedBotID = %d, want 9007199254740993", tg.ExpectedBotID)
	}
	if tg.CatalogPath != filepath.Join(baseDir, "koipy.synthetic.yaml") {
		t.Fatalf("CatalogPath = %q, want %q", tg.CatalogPath, filepath.Join(baseDir, "koipy.synthetic.yaml"))
	}
	if tg.ResourcesRoot != "" {
		t.Fatalf("ResourcesRoot = %q, want empty", tg.ResourcesRoot)
	}
	if tg.DBPath != cfgMin.DBPath {
		t.Fatalf("DBPath = %q, want main DBPath %q", tg.DBPath, cfgMin.DBPath)
	}
	if cfgMin.Backends[0].Endpoint.HTTPProxy == "" {
		t.Fatalf("expected backend proxy to be resolved independently")
	}
	if tg.HTTPProxy != "" {
		t.Fatalf("HTTPProxy must be empty when http_proxy_env omitted (must not inherit backend or process proxies), got %q", tg.HTTPProxy)
	}
	if tg.SessionTTL != DefaultTelegramSessionTTL ||
		tg.ConfirmTTL != DefaultTelegramConfirmTTL ||
		tg.DraftMaxTTL != DefaultTelegramDraftMaxTTL ||
		tg.PollTimeout != DefaultTelegramPollTimeout ||
		tg.ProgressMinInterval != DefaultTelegramProgressMinInterval {
		t.Fatalf("unexpected default durations: session=%s confirm=%s draft=%s poll=%s progress=%s",
			tg.SessionTTL, tg.ConfirmTTL, tg.DraftMaxTTL, tg.PollTimeout, tg.ProgressMinInterval)
	}
	if !tg.ProtectContent {
		t.Fatalf("ProtectContent must default to true")
	}
	if len(tg.AllowedGroupIDs) != 0 {
		t.Fatalf("AllowedGroupIDs must default to empty, got %v", tg.AllowedGroupIDs)
	}
	if tg.Keys == nil || tg.Keys.CombinedKeyCheck() == "" {
		t.Fatalf("expected loaded CryptoKeyRing")
	}
	if len(tg.HMACRoot) != 32 {
		t.Fatalf("expected 32-byte HMACRoot, got %d", len(tg.HMACRoot))
	}
	if tg.Policy.RenderLimits.RowsPerPage != DefaultTelegramRenderRowsPerPage ||
		tg.Policy.RenderLimits.MaxPixelsPerPage != DefaultTelegramRenderMaxPixelsPerPage ||
		tg.Policy.RenderLimits.MaxConcurrency != DefaultTelegramRenderMaxConcurrency ||
		tg.Policy.RenderLimits.MaxPagesPerTask != DefaultTelegramRenderMaxPagesPerTask {
		t.Fatalf("unexpected default render limits: %+v", tg.Policy.RenderLimits)
	}

	// Full enabled config with M08 enabled using identical keys, explicit protect_content: false, proxy, groups, and full policy.
	fullYAML := baseServeYAMLPrefix + `
management:
  enabled: true
  listen: "127.0.0.1:8788"
  db_path: "./private/trial.db"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  callers:
    - id: "portal-1"
      token_env: "TEST_TG_MGMT_TOK"
      scopes: ["grants:lookup"]
telegram:
  enabled: true
  transport: "polling"
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: 9007199254740993
  catalog_path: "./configs/koipy.yaml"
  resources_root: "./assets/fonts"
  db_path: "./private/../private/trial.db"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "TEST_TG_PROXY"
  session_ttl: "15m"
  confirm_ttl: "90s"
  draft_max_ttl: "45m"
  poll_timeout: "50s"
  progress_min_interval: "1s"
  allowed_group_ids: ["-100900719925474", "-1001234567890", "-100900719925474"]
  protect_content: false
  policy:
    allowed_backends: ["beA", "beB", "beA"]
    allowed_modes: ["PING", "speed", "ping"]
    max_concurrency: 2
    max_queue_depth: 6
    max_nodes_per_task: 50
    daily_node_unit_limit: 200
    daily_work_limit: 2000
    max_download_duration_s: 30
    max_download_threads: 8
    admin_full_ip_exempt: true
    allowed_full_ip_commands: ["topo", "analyze", "topo"]
    allow_subscription_import: true
    allowed_subscription_sources: ["https://sub.example.invalid/"]
    allowed_substore_resources: ["demo"]
    trusted_download_urls: ["https://dl.example.invalid/100m.bin"]
    trusted_ping_urls: ["https://ping.example.invalid/generate_204"]
    trusted_stun_urls: ["stun://stun.example.invalid:3478"]
    allow_dynamic_all: true
    allow_external_subconverter: false
    allow_private_rule_subconverter: true
    render_limits:
      rows_per_page: 24
      max_pixels_per_page: 8000000
      max_concurrency: 2
      max_pages_per_task: 4
`
	cfgFull, err := ParseServeConfig([]byte(fullYAML), baseDir)
	if err != nil {
		t.Fatalf("full M08-on + Telegram-on config failed: %v", err)
	}
	ftg := cfgFull.Telegram
	if !cfgFull.Management.Enabled || !ftg.Enabled {
		t.Fatalf("both management and telegram must be enabled")
	}
	if ftg.Keys.CombinedKeyCheck() != cfgFull.Management.Keys.CombinedKeyCheck() {
		t.Fatalf("combined key check mismatch")
	}
	if ftg.ExpectedBotID != 9007199254740993 {
		t.Fatalf("unquoted >2^53 ExpectedBotID lost precision: got %d", ftg.ExpectedBotID)
	}
	if ftg.ResourcesRoot != filepath.Join(baseDir, "assets", "fonts") {
		t.Fatalf("ResourcesRoot = %q", ftg.ResourcesRoot)
	}
	if ftg.HTTPProxy != proxySecret {
		t.Fatalf("HTTPProxy not resolved")
	}
	if ftg.ProtectContent {
		t.Fatalf("explicit protect_content: false was not preserved")
	}
	wantGroups := []int64{-100900719925474, -1001234567890}
	if !reflect.DeepEqual(ftg.AllowedGroupIDs, wantGroups) {
		t.Fatalf("AllowedGroupIDs = %v, want %v", ftg.AllowedGroupIDs, wantGroups)
	}
	if !ftg.IsGroupAllowed(-100900719925474) || ftg.IsGroupAllowed(-100999) || ftg.IsGroupAllowed(12345) {
		t.Fatalf("IsGroupAllowed returned unexpected results")
	}
	if ftg.SessionTTL != 15*time.Minute || ftg.ConfirmTTL != 90*time.Second ||
		ftg.DraftMaxTTL != 45*time.Minute || ftg.PollTimeout != 50*time.Second ||
		ftg.ProgressMinInterval != 1*time.Second {
		t.Fatalf("unexpected custom durations: %+v", ftg)
	}
	if !reflect.DeepEqual(ftg.Policy.Access.AllowedBackends, []string{"beA", "beB"}) {
		t.Fatalf("AllowedBackends = %v", ftg.Policy.Access.AllowedBackends)
	}
	if !reflect.DeepEqual(ftg.Policy.Access.AllowedModes, []string{"ping", "speed"}) {
		t.Fatalf("AllowedModes = %v", ftg.Policy.Access.AllowedModes)
	}
	if ftg.Policy.Access.MaxConcurrency != 2 || ftg.Policy.Access.MaxQueueDepth != 6 ||
		ftg.Policy.Access.MaxNodesPerTask != 50 || ftg.Policy.Access.DailyNodeUnitLimit != 200 ||
		ftg.Policy.Access.DailyWorkLimit != 2000 || ftg.Policy.Access.MaxDownloadDurationS != 30 ||
		ftg.Policy.Access.MaxDownloadThreads != 8 || !ftg.Policy.Access.AdminFullIPExempt ||
		!ftg.Policy.Access.AllowSubscriptionImport {
		t.Fatalf("unexpected resolved Access policy: %+v", ftg.Policy.Access)
	}
	if !reflect.DeepEqual(ftg.Policy.Access.AllowedFullIPCommands, []string{"topo", "analyze"}) {
		t.Fatalf("AllowedFullIPCommands = %v", ftg.Policy.Access.AllowedFullIPCommands)
	}
	if !ftg.Policy.AllowDynamicAll || ftg.Policy.AllowExternalSubconverter || !ftg.Policy.AllowPrivateRuleSubconverter {
		t.Fatalf("unexpected policy flags: %+v", ftg.Policy)
	}
	if ftg.Policy.RenderLimits.RowsPerPage != 24 || ftg.Policy.RenderLimits.MaxPixelsPerPage != 8000000 ||
		ftg.Policy.RenderLimits.MaxConcurrency != 2 || ftg.Policy.RenderLimits.MaxPagesPerTask != 4 {
		t.Fatalf("unexpected render limits: %+v", ftg.Policy.RenderLimits)
	}

	// Verify String() / GoString() NEVER leak raw token, keys, HMACRoot, or proxy URL/credentials.
	formatted := fmt.Sprintf("%v | %+v | %#v | %s", ftg, ftg, ftg, ftg.String())
	hmacHex := hex.EncodeToString(ftg.HMACRoot)
	for _, secret := range []string{
		env.BotTok,
		"SYNTHETIC_BOT_TOKEN_SECRET_VALUE",
		env.DataKey,
		env.IndexKey,
		env.HMAC,
		proxySecret,
		"super-secret-proxy-pass",
		"tguser",
		hmacHex,
	} {
		if strings.Contains(formatted, secret) {
			t.Fatalf("ResolvedTelegramConfig formatting leaked secret %q: %s", secret, formatted)
		}
	}
}

func TestTelegramConfigFieldValidation(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	t.Setenv("TEST_BAD_PROXY_SCHEME", "socks5://proxyuser:secret-proxy-pw-1@127.0.0.1:1080")
	t.Setenv("TEST_BAD_PROXY_MALFORMED", "http://proxyuser:secret-proxy-pw-2@bad host:8080")
	t.Setenv("TEST_BAD_PROXY_NOHOST", "http://proxyuser:secret-proxy-pw-3@")
	t.Setenv("TEST_BAD_TOKEN_NEWLINE", "123456:secret-tok-newline\nvalue")
	t.Setenv("TEST_EMPTY_ENV", "   ")

	cases := []struct {
		name            string
		tgYAML          string
		wantErrContains string
		forbidInErr     []string
	}{
		{
			name: "webhook transport rejected",
			tgYAML: `
  enabled: true
  transport: "webhook"
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "transport",
		},
		{
			name: "unknown transport rejected",
			tgYAML: `
  enabled: true
  transport: "mtproto"
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "transport",
		},
		{
			name: "missing expected_bot_id",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "expected_bot_id",
		},
		{
			name: "expected_bot_id zero rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "0"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "expected_bot_id",
		},
		{
			name: "expected_bot_id negative rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "-100123456"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "expected_bot_id",
		},
		{
			name: "expected_bot_id alpha rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "bot123"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "expected_bot_id",
		},
		{
			name: "missing catalog_path",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "catalog_path",
		},
		{
			name: "mismatched db_path rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  db_path: "./private/other.db"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "db_path",
		},
		{
			name: "missing token_env",
			tgYAML: `
  enabled: true
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "token_env",
		},
		{
			name: "unset token_env",
			tgYAML: `
  enabled: true
  token_env: "UNSET_TG_BOT_TOKEN_XYZ"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "UNSET_TG_BOT_TOKEN_XYZ",
		},
		{
			name: "token_env with newline rejected without leaking secret",
			tgYAML: `
  enabled: true
  token_env: "TEST_BAD_TOKEN_NEWLINE"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
			wantErrContains: "TEST_BAD_TOKEN_NEWLINE",
			forbidInErr:     []string{"secret-tok-newline"},
		},
		{
			name: "http_proxy_env unset rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "UNSET_TG_PROXY_ENV"
`,
			wantErrContains: "UNSET_TG_PROXY_ENV",
		},
		{
			name: "http_proxy_env empty rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "TEST_EMPTY_ENV"
`,
			wantErrContains: "TEST_EMPTY_ENV",
		},
		{
			name: "http_proxy_env socks5 scheme rejected without leaking creds",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "TEST_BAD_PROXY_SCHEME"
`,
			wantErrContains: "TEST_BAD_PROXY_SCHEME",
			forbidInErr:     []string{"proxyuser", "secret-proxy-pw-1", "127.0.0.1", "socks5"},
		},
		{
			name: "http_proxy_env malformed URL rejected without leaking creds",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "TEST_BAD_PROXY_MALFORMED"
`,
			wantErrContains: "TEST_BAD_PROXY_MALFORMED",
			forbidInErr:     []string{"proxyuser", "secret-proxy-pw-2", "bad host"},
		},
		{
			name: "http_proxy_env missing host rejected without leaking creds",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  http_proxy_env: "TEST_BAD_PROXY_NOHOST"
`,
			wantErrContains: "TEST_BAD_PROXY_NOHOST",
			forbidInErr:     []string{"proxyuser", "secret-proxy-pw-3"},
		},
		{
			name: "session_ttl zero rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  session_ttl: "0s"
`,
			wantErrContains: "session_ttl",
		},
		{
			name: "confirm_ttl zero rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  confirm_ttl: "0s"
`,
			wantErrContains: "confirm_ttl",
		},
		{
			name: "draft_max_ttl shorter than session_ttl rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  session_ttl: "15m"
  draft_max_ttl: "10m"
`,
			wantErrContains: "draft_max_ttl",
		},
		{
			name: "default draft_max_ttl shorter than large session_ttl rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  session_ttl: "45m"
`,
			wantErrContains: "draft_max_ttl",
		},
		{
			name: "poll_timeout below 1s rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  poll_timeout: "500ms"
`,
			wantErrContains: "poll_timeout",
		},
		{
			name: "poll_timeout above 50s rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  poll_timeout: "51s"
`,
			wantErrContains: "poll_timeout",
		},
		{
			name: "progress_min_interval below 1s rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  progress_min_interval: "900ms"
`,
			wantErrContains: "progress_min_interval",
		},
		{
			name: "allowed_group_ids positive rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  allowed_group_ids: ["123456"]
`,
			wantErrContains: "allowed_group_ids",
		},
		{
			name: "allowed_group_ids invalid text rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  allowed_group_ids: ["-abc"]
`,
			wantErrContains: "allowed_group_ids",
		},
		{
			name: "policy invalid mode rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    allowed_modes: ["ping", "topo"]
`,
			wantErrContains: "allowed_modes",
		},
		{
			name: "policy unknown backend id rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    allowed_backends: ["beA", "beMissing"]
`,
			wantErrContains: "beMissing",
		},
		{
			name: "policy negative limit rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    max_nodes_per_task: -1
`,
			wantErrContains: "max_nodes_per_task",
		},
		{
			name: "policy negative render limit rejected",
			tgYAML: `
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    render_limits:
      max_pixels_per_page: -5
`,
			wantErrContains: "max_pixels_per_page",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := baseServeYAMLPrefix + "\ntelegram:\n" + tc.tgYAML
			_, err := ParseServeConfig([]byte(raw), baseDir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrContains)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErrContains)
			}
			for _, forbid := range tc.forbidInErr {
				if strings.Contains(err.Error(), forbid) {
					t.Fatalf("error %q leaked forbidden sensitive string %q", err.Error(), forbid)
				}
			}
		})
	}
}

func TestTelegramSecretIsolationAndM08KeyRingMatch(t *testing.T) {
	env := setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	// Distinct env names containing duplicate secret values to test constant-time digest enforcement.
	t.Setenv("TEST_DUP_HMAC_VAL", env.HMAC)
	t.Setenv("TEST_DUP_ALICE_VAL", env.AliceTok)
	t.Setenv("TEST_DUP_MGMT_VAL", env.MgmtTok)
	t.Setenv("TEST_DUP_DATAKEY_VAL", env.DataKey)
	t.Setenv("TEST_DUP_INDEXKEY_VAL", env.IndexKey)
	t.Setenv("TEST_OTHER_DATA_KEY", testBase64Key32(t))
	t.Setenv("TEST_OTHER_INDEX_KEY", testBase64Key32(t))

	mgmtBlock := `
management:
  enabled: true
  listen: "127.0.0.1:8788"
  db_path: "./private/trial.db"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  callers:
    - id: "portal-1"
      token_env: "TEST_TG_MGMT_TOK"
      scopes: ["grants:lookup"]
`

	// Distinct env names holding identical 32-byte keys must SUCCEED when both M08 and Telegram are enabled.
	sameKeyDiffEnvYAML := baseServeYAMLPrefix + mgmtBlock + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_DUP_DATAKEY_VAL"
  index_key_env: "TEST_DUP_INDEXKEY_VAL"
`
	if _, err := ParseServeConfig([]byte(sameKeyDiffEnvYAML), baseDir); err != nil {
		t.Fatalf("expected matching keys in alias env vars to succeed, got: %v", err)
	}

	rejectCases := []struct {
		name string
		yaml string
	}{
		{
			name: "bot token reuses hmac_secret_env by name",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_HMAC"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses hmac_secret_env by digest",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_DUP_HMAC_VAL"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses data_key_env by name",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_DATA_KEY"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses index_key_env by digest",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_DUP_INDEXKEY_VAL"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses principal token_env by name",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_ALICE_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses principal token_env by digest",
			yaml: baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_DUP_ALICE_VAL"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses management caller token_env by name",
			yaml: baseServeYAMLPrefix + mgmtBlock + `
telegram:
  enabled: true
  token_env: "TEST_TG_MGMT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "bot token reuses management caller token_env by digest",
			yaml: baseServeYAMLPrefix + mgmtBlock + `
telegram:
  enabled: true
  token_env: "TEST_DUP_MGMT_VAL"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "telegram data_key_env reuses hmac_secret_env",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_DATA_KEY"
backends:
  - id: "beA"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "telegram data_key_env reuses hmac value by digest",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_DUP_DATAKEY_VAL"
backends:
  - id: "beA"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "telegram index_key_env reuses principal token by digest",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
principals:
  - id: "alice"
    role: "user"
    token_env: "TEST_DUP_INDEXKEY_VAL"
    allowed_backends: ["beA"]
    allowed_modes: ["ping"]
backends:
  - id: "beA"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "telegram data_key_env reuses management caller token by digest when mgmt disabled",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "beA"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
management:
  enabled: false
  callers:
    - id: "portal-disabled"
      token_env: "TEST_DUP_DATAKEY_VAL"
      scopes: ["grants:lookup"]
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`,
		},
		{
			name: "telegram keys mismatch management keys when both enabled",
			yaml: baseServeYAMLPrefix + mgmtBlock + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_OTHER_DATA_KEY"
  index_key_env: "TEST_OTHER_INDEX_KEY"
`,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseServeConfig([]byte(tc.yaml), baseDir)
			if err == nil {
				t.Fatalf("expected secret/key isolation failure for %s, got nil", tc.name)
			}
			// Verify no raw secret leaked into any rejection error.
			for _, sec := range []string{env.BotTok, env.HMAC, env.AliceTok, env.MgmtTok, env.DataKey, env.IndexKey} {
				if strings.Contains(err.Error(), sec) {
					t.Fatalf("error %q leaked raw secret", err.Error())
				}
			}
		})
	}
}

func TestTelegramDomainHMACStabilityAndTokenIndependence(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	cfgYAML := baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`
	cfg1, err := ParseServeConfig([]byte(cfgYAML), baseDir)
	if err != nil {
		t.Fatalf("first parse failed: %v", err)
	}
	cfg2, err := ParseServeConfig([]byte(cfgYAML), baseDir)
	if err != nil {
		t.Fatalf("second parse failed: %v", err)
	}
	if !bytes.Equal(cfg1.Telegram.HMACRoot, cfg2.Telegram.HMACRoot) {
		t.Fatalf("HMACRoot must be restart-stable across reloads")
	}
	if bytes.Equal(cfg1.Telegram.HMACRoot, cfg1.HMACSecret) {
		t.Fatalf("HMACRoot must be domain-derived, not equal to raw HMACSecret")
	}

	// Rotate Bot Token -> HMACRoot MUST remain identical (never derived from Bot Token!).
	t.Setenv("TEST_TG_BOT_TOK", "9007199254740993:COMPLETELY_DIFFERENT_ROTATED_BOT_TOKEN")
	cfgRotatedBot, err := ParseServeConfig([]byte(cfgYAML), baseDir)
	if err != nil {
		t.Fatalf("parse after bot token rotation failed: %v", err)
	}
	if !bytes.Equal(cfg1.Telegram.HMACRoot, cfgRotatedBot.Telegram.HMACRoot) {
		t.Fatalf("HMACRoot changed when Bot Token rotated; must be strictly independent of Bot Token")
	}

	// Change service HMAC secret -> HMACRoot MUST change.
	t.Setenv("TEST_TG_HMAC", "different-service-hmac-secret-9876543210")
	cfgRotatedHMAC, err := ParseServeConfig([]byte(cfgYAML), baseDir)
	if err != nil {
		t.Fatalf("parse after hmac secret rotation failed: %v", err)
	}
	if bytes.Equal(cfg1.Telegram.HMACRoot, cfgRotatedHMAC.Telegram.HMACRoot) {
		t.Fatalf("HMACRoot did not change when service HMAC secret changed")
	}

	// Distinct domains produce distinct 32-byte keys.
	dCallback := DeriveTelegramDomainSecret(cfg1.HMACSecret, TelegramHMACDomainCallback)
	dIdem := DeriveTelegramDomainSecret(cfg1.HMACSecret, TelegramHMACDomainIdempotency)
	if len(dCallback) != 32 || len(dIdem) != 32 {
		t.Fatalf("expected 32-byte derived keys, got %d and %d", len(dCallback), len(dIdem))
	}
	if bytes.Equal(dCallback, dIdem) || bytes.Equal(dCallback, cfg1.Telegram.HMACRoot) {
		t.Fatalf("domain-separated keys must be distinct")
	}
	sub1 := cfg1.Telegram.DeriveDomainSecret(TelegramHMACDomainCallback)
	sub2 := cfg1.Telegram.DeriveDomainSecret(TelegramHMACDomainSession)
	if len(sub1) != 32 || len(sub2) != 32 || bytes.Equal(sub1, sub2) {
		t.Fatalf("ResolvedTelegramConfig.DeriveDomainSecret must yield distinct 32-byte keys")
	}
}

func TestBackendCapabilityMetadataContract(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	yamlCfg := `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "omitted"
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
  - id: "explicit-empty-dns"
    address: "ws://127.0.0.1:9102/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    supports_udp: false
    fixed_download_url: false
    dns_servers: []
  - id: "full-cap"
    address: "ws://127.0.0.1:9103/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    download_url: "https://dl.example.invalid/fixed.bin"
    fixed_download_url: true
    supports_udp: true
    dns_servers: ["1.1.1.1:53", "8.8.8.8:53"]
    stun_url: "stun://stun.example.invalid:3478"
    hidden: true
`
	cfg, err := ParseServeConfig([]byte(yamlCfg), baseDir)
	if err != nil {
		t.Fatalf("ParseServeConfig with backend capabilities failed: %v", err)
	}

	// 1. Omitted backend: nil DNSServers, HasExplicitDNS=false, SupportsUDPConfigured=false, FixedDownloadURLConfigured=false.
	cOmit := cfg.BackendCapabilities["omitted"]
	if cOmit.SupportsUDPConfigured || cOmit.SupportsUDP ||
		cOmit.FixedDownloadURLConfigured || cOmit.FixedDownloadURL ||
		cOmit.HasExplicitDNS || cOmit.DNSServers != nil ||
		cOmit.STUNURL != "" || cOmit.Hidden {
		t.Fatalf("unexpected omitted capability: %+v", cOmit)
	}
	if cfg.Backends[0].HasExplicitDNS || cfg.Backends[0].DNSServers != nil ||
		cfg.Backends[0].SupportsUDP || cfg.Backends[0].HasFixedDownloadURL {
		t.Fatalf("omitted backend spec must keep v0.2 zero values: %+v", cfg.Backends[0])
	}

	// 2. Explicit empty dns_servers: [] -> non-nil empty slice AND HasExplicitDNS=true.
	cEmpty := cfg.BackendCapabilities["explicit-empty-dns"]
	if !cEmpty.SupportsUDPConfigured || cEmpty.SupportsUDP {
		t.Fatalf("expected SupportsUDPConfigured=true, SupportsUDP=false: %+v", cEmpty)
	}
	if !cEmpty.FixedDownloadURLConfigured || cEmpty.FixedDownloadURL {
		t.Fatalf("expected FixedDownloadURLConfigured=true, FixedDownloadURL=false: %+v", cEmpty)
	}
	if !cEmpty.HasExplicitDNS || cEmpty.DNSServers == nil || len(cEmpty.DNSServers) != 0 {
		t.Fatalf("explicit dns_servers: [] must be distinguished from omitted: %+v", cEmpty)
	}
	if !cfg.Backends[1].HasExplicitDNS || cfg.Backends[1].DNSServers == nil || len(cfg.Backends[1].DNSServers) != 0 {
		t.Fatalf("BackendSpec must also preserve explicit empty dns_servers: %+v", cfg.Backends[1])
	}

	// 3. Full capabilities.
	cFull := cfg.BackendCapabilities["full-cap"]
	if !cFull.SupportsUDPConfigured || !cFull.SupportsUDP ||
		!cFull.FixedDownloadURLConfigured || !cFull.FixedDownloadURL ||
		!cFull.HasExplicitDNS || !reflect.DeepEqual(cFull.DNSServers, []string{"1.1.1.1:53", "8.8.8.8:53"}) ||
		cFull.STUNURL != "stun://stun.example.invalid:3478" || !cFull.Hidden {
		t.Fatalf("unexpected full capability: %+v", cFull)
	}
	if !cfg.Backends[2].SupportsUDP || !cfg.Backends[2].HasFixedDownloadURL ||
		!cfg.Backends[2].HasExplicitDNS || !reflect.DeepEqual(cfg.Backends[2].DNSServers, []string{"1.1.1.1:53", "8.8.8.8:53"}) ||
		cfg.Backends[2].STUNURL != "stun://stun.example.invalid:3478" {
		t.Fatalf("unexpected full BackendSpec projection: %+v", cfg.Backends[2])
	}

	// 4. Conflict validations.
	conflictCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "fixed_download_url true with empty download_url",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "bad-fixed"
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    fixed_download_url: true
`,
			want: "fixed_download_url",
		},
		{
			name: "fixed_download_url true with DYNAMIC:ALL",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "bad-dyn"
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    download_url: "DYNAMIC:ALL"
    fixed_download_url: true
`,
			want: "DYNAMIC:ALL",
		},
		{
			name: "empty string inside dns_servers rejected",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "bad-dns"
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
    dns_servers: ["1.1.1.1:53", "  "]
`,
			want: "dns_servers",
		},
		{
			name: "duplicate backend id rejected",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "dup-be"
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
  - id: "dup-be"
    address: "ws://127.0.0.1:9102/ws"
    token_env: "TEST_TG_BACKEND_TOK"
`,
			want: "duplicate backend id",
		},
		{
			name: "empty backend id rejected",
			yaml: `
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "  "
    address: "ws://127.0.0.1:9101/ws"
    token_env: "TEST_TG_BACKEND_TOK"
`,
			want: "id is required",
		},
	}

	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseServeConfig([]byte(tc.yaml), baseDir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestTelegramDBPathCanonicalMatchWithExistingFile(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()
	privDir := filepath.Join(baseDir, "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbFile := filepath.Join(privDir, "trial.db")
	if err := os.WriteFile(dbFile, []byte{}, 0o600); err != nil {
		t.Fatalf("write dummy db: %v", err)
	}

	yamlCfg := fmt.Sprintf(`
db_path: "./private/trial.db"
hmac_secret_env: "TEST_TG_HMAC"
backends:
  - id: "beA"
    address: "ws://127.0.0.1:9001/ws"
    token_env: "TEST_TG_BACKEND_TOK"
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  db_path: %q
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
`, dbFile)
	cfg, err := ParseServeConfig([]byte(yamlCfg), baseDir)
	if err != nil {
		t.Fatalf("canonical absolute db_path match failed: %v", err)
	}
	if filepath.Clean(cfg.Telegram.DBPath) != filepath.Clean(dbFile) {
		t.Fatalf("Telegram.DBPath = %q, want %q", cfg.Telegram.DBPath, dbFile)
	}
}

func TestTelegramIncompletePolicyAllowedForM07HelpButDeniesExecution(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	yamlCfg := baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  session_ttl: "10m"
  draft_max_ttl: "10m"
  poll_timeout: "1s"
`
	cfg, err := ParseServeConfig([]byte(yamlCfg), baseDir)
	if err != nil {
		t.Fatalf("incomplete policy config should parse in M12: %v", err)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	auth, err := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer with incomplete policy failed: %v", err)
	}
	actor := access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   9007199254742001,
		ChatID:   9007199254742001,
		ChatType: access.ChatPrivate,
	}
	sub, err := auth.ResolveSubject(ctx, actor, time.Time{})
	if err != nil {
		t.Fatalf("ResolveSubject for guest failed: %v", err)
	}
	if sub.ExecutionPolicyReady || sub.Principal != nil {
		t.Fatalf("incomplete policy must not report ExecutionPolicyReady or grant Principal: %+v", sub)
	}
	dec := auth.CheckTaskEligibility(ctx, actor, "beA", "ping", time.Time{})
	if dec.Allowed {
		t.Fatalf("incomplete policy must deny task execution: %+v", dec)
	}
}

func TestTelegramRenderLimitsM14Validation(t *testing.T) {
	setupTelegramTestEnv(t)
	baseDir := t.TempDir()

	validYAML := baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  resources_root: "./resources"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    render_limits:
      rows_per_page: 24
      max_pixels_per_page: 12000000
      max_concurrency: 2
      max_pages_per_task: 8
      font_path: "fonts/NotoSansSC-Regular.otf"
      mono_font_path: "fonts/JetBrainsMono-Regular.ttf"
      max_encoded_bytes: 10485760
      photo_max_dimension: 4000
      speed_unit: "mbps"
      timezone: "Asia/Shanghai"
`
	cfg, err := ParseServeConfig([]byte(validYAML), baseDir)
	if err != nil {
		t.Fatalf("valid M14 render_limits failed: %v", err)
	}
	rl := cfg.Telegram.Policy.RenderLimits
	if rl.FontPath != "fonts/NotoSansSC-Regular.otf" || rl.MonoFontPath != "fonts/JetBrainsMono-Regular.ttf" ||
		rl.MaxEncodedBytes != 10485760 || rl.PhotoMaxDimension != 4000 ||
		rl.SpeedUnit != "mbps" || rl.Timezone != "Asia/Shanghai" {
		t.Fatalf("unexpected resolved render_limits: %+v", rl)
	}

	badCases := []struct {
		name  string
		block string
		want  string
	}{
		{"remote font url", `font_path: "https://cdn.example/font.ttf"`, "font_path"},
		{"traversal font path", `font_path: "../escape.ttf"`, "font_path"},
		{"abs font path", `font_path: "/usr/share/fonts/noto.ttf"`, "font_path"},
		{"bad font ext", `font_path: "fonts/icon.png"`, "font_path"},
		{"bad mono font", `mono_font_path: "../mono.ttf"`, "mono_font_path"},
		{"bad speed_unit", `speed_unit: "knots"`, "speed_unit"},
		{"bad timezone", `timezone: "Mars/Olympus"`, "timezone"},
		{"excess max_encoded_bytes", `max_encoded_bytes: 999999999`, "max_encoded_bytes"},
		{"negative photo_max_dimension", `photo_max_dimension: -1`, "photo_max_dimension"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := baseServeYAMLPrefix + `
telegram:
  enabled: true
  token_env: "TEST_TG_BOT_TOK"
  expected_bot_id: "9007199254740993"
  catalog_path: "./koipy.yaml"
  data_key_env: "TEST_TG_DATA_KEY"
  index_key_env: "TEST_TG_INDEX_KEY"
  policy:
    render_limits:
      ` + tc.block + "\n"
			if _, err := ParseServeConfig([]byte(raw), baseDir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: got err=%v, want containing %q", tc.name, err, tc.want)
			}
		})
	}
}
