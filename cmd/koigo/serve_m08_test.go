package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/store"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func randBase64Key32(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func waitForStderrMatch(t *testing.T, buf *lockedBuffer, re *regexp.Regexp, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if m := re.FindStringSubmatch(buf.String()); len(m) >= 2 {
			return m[1]
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in stderr:\n%s", re.String(), buf.String())
	return ""
}

func TestServeManagementDisabledByDefaultNoExtraListener(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "db", "v02.db")
	cfgPath := filepath.Join(dir, "serve-v02.yaml")

	t.Setenv("TEST_M08_HMAC_DISABLED", "synth-hmac-secret-disabled-case-0001")
	t.Setenv("TEST_M08_TASK_TOK_DISABLED", "synth-task-token-disabled-0001")

	cfgYAML := fmt.Sprintf(`listen: "127.0.0.1:0"
db_path: %q
hmac_secret_env: TEST_M08_HMAC_DISABLED
principals:
  - id: alice
    name: Alice
    role: user
    token_env: TEST_M08_TASK_TOK_DISABLED
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: east
    name: East
    api_version: 1
    invoker: "100001"
    address: "127.0.0.1:19999"
    tls: false
    token: "synth-backend-token"
`, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr lockedBuffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- serveCommand(ctx, []string{"--config", cfgPath}, &stdout, &stderr)
	}()

	mainAddr := waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

	// Confirm NO management listener was started.
	if strings.Contains(stderr.String(), "management listening") {
		t.Fatalf("management disabled by default must not start a management listener:\n%s", stderr.String())
	}

	// Main listener /healthz works (v0.2 intact).
	resp, err := http.Get("http://" + mainAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d, want 200", resp.StatusCode)
	}

	// Main listener must NOT mount /management/* routes (404).
	req, _ := http.NewRequest(http.MethodPost, "http://"+mainAddr+"/management/v1/grants/lookup", strings.NewReader(`{"telegram_uid":"9007199254740993"}`))
	req.Header.Set("Authorization", "Bearer synth-task-token-disabled-0001")
	req.Header.Set("Content-Type", "application/json")
	mResp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST /management on main listener: %v", err)
	}
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on main listener /management route, got %d", mResp.StatusCode)
	}

	cancel()
	if code := <-doneCh; code != exitOK {
		t.Fatalf("serveCommand exit=%d, want 0; stderr:\n%s", code, stderr.String())
	}
}

func TestServeManagementStartupRejections(t *testing.T) {
	dir := t.TempDir()
	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	wrongDataKey := randBase64Key32(t)

	t.Setenv("TEST_M08_REJ_HMAC", "synth-hmac-secret-rej-0123456789")
	t.Setenv("TEST_M08_REJ_TASK_TOK", "synth-task-token-rej-0001")
	t.Setenv("TEST_M08_REJ_MGMT_TOK", "synth-mgmt-token-rej-0001")
	t.Setenv("TEST_M08_REJ_DUP_VAL_TOK", "synth-task-token-rej-0001")
	t.Setenv("TEST_M08_REJ_DATA_KEY", dataKey)
	t.Setenv("TEST_M08_REJ_INDEX_KEY", indexKey)
	t.Setenv("TEST_M08_REJ_WRONG_DATA_KEY", wrongDataKey)

	// Prepare an uninitialized plain v0.2 DB (no db_metadata key checks) and an initialized DB.
	uninitDB := filepath.Join(dir, "uninit", "plain.db")
	stPlain, err := store.Open(context.Background(), uninitDB)
	if err != nil {
		t.Fatalf("open plain db: %v", err)
	}
	_ = stPlain.Close()

	initDB := filepath.Join(dir, "init", "trial.db")
	keys, err := store.LoadCryptoKeyRingFromEnv("TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_INDEX_KEY")
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
	}
	stInit, err := store.Open(context.Background(), initDB)
	if err != nil {
		t.Fatalf("open init db: %v", err)
	}
	if err := stInit.EnsureIdentityKeyMetadata(context.Background(), keys, store.DBPurposeTrialMigration); err != nil {
		t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
	}
	_ = stInit.Close()

	missingDB := filepath.Join(dir, "missing", "does-not-exist.db")

	makeCfg := func(mainListen, mainDB, mgmtListen, mgmtDB, dkEnv, tokEnv string) string {
		p := filepath.Join(t.TempDir(), "serve.yaml")
		body := fmt.Sprintf(`listen: %q
db_path: %q
hmac_secret_env: TEST_M08_REJ_HMAC
principals:
  - id: alice
    name: Alice
    role: user
    token_env: TEST_M08_REJ_TASK_TOK
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: east
    name: East
    api_version: 1
    invoker: "100001"
    address: "127.0.0.1:19999"
    tls: false
    token: "synth-backend-token"
management:
  enabled: true
  listen: %q
  db_path: %q
  data_key_env: %s
  index_key_env: TEST_M08_REJ_INDEX_KEY
  callers:
    - id: portal
      token_env: %s
      scopes: ["grants:lookup", "grants:change_use", "grants:receipt"]
`, mainListen, mainDB, mgmtListen, mgmtDB, dkEnv, tokEnv)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return p
	}

	cases := []struct {
		name string
		cfg  string
	}{
		{"non_loopback_0000", makeCfg("127.0.0.1:0", initDB, "0.0.0.0:8788", initDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
		{"same_port_collision", makeCfg("127.0.0.1:18787", initDB, "127.0.0.1:18787", initDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
		{"mismatched_db_path", makeCfg("127.0.0.1:0", initDB, "127.0.0.1:0", uninitDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
		{"reused_task_token_env", makeCfg("127.0.0.1:0", initDB, "127.0.0.1:0", initDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_TASK_TOK")},
		{"reused_task_token_same_value_diff_env", makeCfg("127.0.0.1:0", initDB, "127.0.0.1:0", initDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_DUP_VAL_TOK")},
		{"missing_db_not_created", makeCfg("127.0.0.1:0", missingDB, "127.0.0.1:0", missingDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
		{"uninitialized_v02_db", makeCfg("127.0.0.1:0", uninitDB, "127.0.0.1:0", uninitDB, "TEST_M08_REJ_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
		{"wrong_data_key", makeCfg("127.0.0.1:0", initDB, "127.0.0.1:0", initDB, "TEST_M08_REJ_WRONG_DATA_KEY", "TEST_M08_REJ_MGMT_TOK")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := serveCommand(context.Background(), []string{"--config", tc.cfg}, &out, &errBuf)
			if code != exitFailed {
				t.Fatalf("%s: expected exitFailed (1), got %d; stderr:\n%s", tc.name, code, errBuf.String())
			}
		})
	}

	// Confirm missingDB was NEVER created and no .lock file was created alongside it!
	if _, err := os.Lstat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("missing management DB should not have been created; stat err=%v", err)
	}
	if _, err := os.Lstat(missingDB + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("missing management DB .lock should not have been created; stat err=%v", err)
	}
}

func TestServeManagementLoopbackEndToEndSingleLockAndRestart(t *testing.T) {
	dir := t.TempDir()
	srcYAMLPath := filepath.Join(dir, "koipy-synth.yaml")
	trialDBPath := filepath.Join(dir, "isolated", "trial.db")
	serveCfgPath := filepath.Join(dir, "serve-mgmt.yaml")

	dataKey := randBase64Key32(t)
	indexKey := randBase64Key32(t)
	taskTok := "synth-e2e-task-bearer-token-9901"
	mgmtTok := "synth-e2e-mgmt-bearer-token-9902"
	hmacSecret := "synth-e2e-hmac-secret-0123456789"
	uidStr := "9007199254740997"
	idemKey := "idem-e2e-portal-grant-5512"

	t.Setenv("TEST_E2E_DATA_KEY", dataKey)
	t.Setenv("TEST_E2E_INDEX_KEY", indexKey)
	t.Setenv("TEST_E2E_TASK_TOK", taskTok)
	t.Setenv("TEST_E2E_MGMT_TOK", mgmtTok)
	t.Setenv("TEST_E2E_HMAC", hmacSecret)

	// Step 1: Initialize isolated SQLite DB via real M06 `migrate plan` + `migrate apply`.
	koipyYAML := `bot:
  bot-token: "123456:SYNTH_TOKEN_EXAMPLE"
admin:
  - 9007199254740991
user:
  - 9007199254740991
`
	if err := os.WriteFile(srcYAMLPath, []byte(koipyYAML), 0o600); err != nil {
		t.Fatalf("write koipy yaml: %v", err)
	}
	var planOut, planErr bytes.Buffer
	if code := migrateCommand(context.Background(), []string{
		"plan", "--config", srcYAMLPath, "--target", trialDBPath,
		"--key-env", "TEST_E2E_DATA_KEY", "--index-key-env", "TEST_E2E_INDEX_KEY", "--format", "json",
	}, &planOut, &planErr); code != exitOK {
		t.Fatalf("migrate plan failed (%d): %s %s", code, planOut.String(), planErr.String())
	}
	var planDoc map[string]any
	if err := json.Unmarshal(planOut.Bytes(), &planDoc); err != nil {
		t.Fatalf("parse plan json: %v", err)
	}
	planID, _ := planDoc["plan_id"].(string)
	if planID == "" {
		t.Fatalf("missing plan_id in %s", planOut.String())
	}
	var applyOut, applyErr bytes.Buffer
	if code := migrateCommand(context.Background(), []string{
		"apply", "--config", srcYAMLPath, "--target", trialDBPath,
		"--key-env", "TEST_E2E_DATA_KEY", "--index-key-env", "TEST_E2E_INDEX_KEY",
		"--expect-plan", planID, "--format", "json",
	}, &applyOut, &applyErr); code != exitOK {
		t.Fatalf("migrate apply failed (%d): %s %s", code, applyOut.String(), applyErr.String())
	}

	// Step 2: Write serve config enabling M08 management listener on independent loopback port.
	serveYAML := fmt.Sprintf(`listen: "127.0.0.1:0"
db_path: %q
hmac_secret_env: TEST_E2E_HMAC
principals:
  - id: alice
    name: Alice
    role: user
    token_env: TEST_E2E_TASK_TOK
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: east
    name: East
    api_version: 1
    invoker: "100001"
    address: "127.0.0.1:19999"
    tls: false
    token: "synth-backend-token"
management:
  enabled: true
  listen: "127.0.0.1:0"
  db_path: %q
  data_key_env: TEST_E2E_DATA_KEY
  index_key_env: TEST_E2E_INDEX_KEY
  callers:
    - id: portal-primary
      token_env: TEST_E2E_MGMT_TOK
      scopes:
        - grants:lookup
        - grants:change_use
        - grants:change_full_ip
        - grants:receipt
`, trialDBPath, trialDBPath)
	if err := os.WriteFile(serveCfgPath, []byte(serveYAML), 0o600); err != nil {
		t.Fatalf("write serve config: %v", err)
	}

	startInstance := func() (mainAddr, mgmtAddr string, stop func() string) {
		ctx, cancel := context.WithCancel(context.Background())
		var stdout, stderr lockedBuffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- serveCommand(ctx, []string{"--config", serveCfgPath}, &stdout, &stderr)
		}()
		mainAddr = waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)
		mgmtAddr = waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] management listening on (127\.0\.0\.1:\d+)`), 5*time.Second)
		stop = func() string {
			cancel()
			if code := <-doneCh; code != exitOK {
				t.Fatalf("serveCommand exit=%d, want 0; stderr:\n%s", code, stderr.String())
			}
			return stderr.String()
		}
		return mainAddr, mgmtAddr, stop
	}

	postJSON := func(url, bearer, idem, body string) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", url, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// Start Instance #1.
	mainAddr, mgmtAddr, stop1 := startInstance()

	// Verify single-instance exclusive lock: a second `serveCommand` pointing at the same DB MUST fail!
	var dupOut, dupErr bytes.Buffer
	if dupCode := serveCommand(context.Background(), []string{"--config", serveCfgPath}, &dupOut, &dupErr); dupCode != exitFailed {
		t.Fatalf("second concurrent serve instance must fail lock acquisition, got code=%d", dupCode)
	}

	// Verify listener isolation:
	// - Main listener returns 404 for /management/v1/grants/lookup
	// - Management listener returns 404 for /v1/tasks and 401 for ordinary task API Bearer token
	rMain, _ := postJSON("http://"+mainAddr+"/management/v1/grants/lookup", mgmtTok, "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
	if rMain.StatusCode != http.StatusNotFound {
		t.Fatalf("main listener must not serve /management routes, got %d", rMain.StatusCode)
	}
	rMgmtTask, _ := postJSON("http://"+mgmtAddr+"/v1/tasks", taskTok, "k1", `{}`)
	if rMgmtTask.StatusCode != http.StatusNotFound {
		t.Fatalf("management listener must not serve /v1/tasks, got %d", rMgmtTask.StatusCode)
	}
	rTaskOnMgmt, _ := postJSON("http://"+mgmtAddr+"/management/v1/grants/lookup", taskTok, "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
	if rTaskOnMgmt.StatusCode != http.StatusUnauthorized {
		t.Fatalf("management listener must reject ordinary task API token with 401, got %d", rTaskOnMgmt.StatusCode)
	}

	// Grant use=true then full_ip=true over real loopback management TCP listener.
	r1, b1 := postJSON("http://"+mgmtAddr+"/management/v1/grants/change", mgmtTok, idemKey,
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, uidStr))
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("grant use failed: %d %s", r1.StatusCode, string(b1))
	}
	r2, b2 := postJSON("http://"+mgmtAddr+"/management/v1/grants/change", mgmtTok, "idem-e2e-fullip-1",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1,"expires_at":"2099-01-01T08:00:00+08:00"}`, uidStr))
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("grant full_ip failed: %d %s", r2.StatusCode, string(b2))
	}

	// Shut down Instance #1 gracefully and verify ZERO secret/UID/key/idem leakage in stderr!
	stderr1 := stop1()
	for _, secret := range []string{uidStr, taskTok, mgmtTok, dataKey, indexKey, hmacSecret, idemKey} {
		if strings.Contains(stderr1, secret) {
			t.Fatalf("secret %q leaked into serve stderr:\n%s", secret, stderr1)
		}
	}

	// Start Instance #2 against the SAME isolated DB and read back persisted grants & receipts!
	_, mgmtAddr2, stop2 := startInstance()
	defer stop2()

	rLookup, bLookup := postJSON("http://"+mgmtAddr2+"/management/v1/grants/lookup", mgmtTok, "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
	if rLookup.StatusCode != http.StatusOK {
		t.Fatalf("post-restart lookup failed: %d %s", rLookup.StatusCode, string(bLookup))
	}
	var lDoc map[string]any
	if err := json.Unmarshal(bLookup, &lDoc); err != nil {
		t.Fatalf("unmarshal lookup: %v", err)
	}
	if lDoc["exists"] != true || lDoc["revision"] != float64(2) || lDoc["effective_use"] != true || lDoc["effective_full_ip"] != true {
		t.Fatalf("post-restart lookup mismatch: %s", string(bLookup))
	}
	fullIPMap := lDoc["full_ip"].(map[string]any)
	if fullIPMap["expires_at"] != "2099-01-01T00:00:00Z" {
		t.Fatalf("expected UTC normalized expires_at after restart, got %v", fullIPMap["expires_at"])
	}

	rReceipt, bReceipt := postJSON("http://"+mgmtAddr2+"/management/v1/grants/receipt", mgmtTok, idemKey, "")
	if rReceipt.StatusCode != http.StatusOK {
		t.Fatalf("post-restart receipt failed: %d %s", rReceipt.StatusCode, string(bReceipt))
	}
	var rcDoc map[string]any
	if err := json.Unmarshal(bReceipt, &rcDoc); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if rcDoc["found"] != true || rcDoc["is_live_state"] != false || rcDoc["revision"] != float64(1) {
		t.Fatalf("post-restart receipt mismatch: %s", string(bReceipt))
	}
}

func TestServeManagementSyntheticExampleParses(t *testing.T) {
	t.Setenv("KOIGO_TRIAL_DATA_KEY", randBase64Key32(t))
	t.Setenv("KOIGO_TRIAL_INDEX_KEY", randBase64Key32(t))
	t.Setenv("KOIGO_HMAC_SECRET", "synth-example-hmac-secret-0123456789")
	t.Setenv("KOIGO_ALICE_TOKEN", "synth-example-alice-task-token-001")
	t.Setenv("KOIGO_BACKEND_EAST_TOKEN", "synth-example-backend-east-token-001")
	t.Setenv("KOIGO_MGMT_PORTAL_REDEEM_TOKEN", "synth-example-mgmt-redeem-token-001")
	t.Setenv("KOIGO_MGMT_PORTAL_READONLY_TOKEN", "synth-example-mgmt-readonly-token-002")

	examplePath := filepath.Join("..", "..", "examples", "serve-management.synthetic.yaml")
	cfg, err := config.LoadServeFile(examplePath)
	if err != nil {
		t.Fatalf("LoadServeFile(%s): %v", examplePath, err)
	}
	if !cfg.Management.Enabled || cfg.Management.Listen != "127.0.0.1:8788" || cfg.Management.CallerCount != 2 {
		t.Fatalf("unexpected resolved management config: %+v", cfg.Management)
	}
}

func TestServeManagementDocsSyntheticWalkthroughEndToEnd(t *testing.T) {
	// Reproduces docs/v0.3.2-management-api.md §5 verbatim inside a clean temporary directory:
	// copies examples/koipy-trial-migrate.synthetic.yaml and examples/serve-management.synthetic.yaml,
	// runs migrate plan -> migrate apply -> serve -> lookup/change/receipt for both a brand-new UID
	// (expected_revision=0 -> 1 -> 2) and an already-migrated UID (expected_revision=1 -> 2).
	demoDir := t.TempDir()
	koipySrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-trial-migrate.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read koipy-trial-migrate example: %v", err)
	}
	serveSrc, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-management.synthetic.yaml"))
	if err != nil {
		t.Fatalf("read serve-management example: %v", err)
	}

	// Copy both into demoDir; swap fixed demo ports to ephemeral 127.0.0.1:0 to avoid host port collisions in tests.
	koipyDst := filepath.Join(demoDir, "koipy-trial.yaml")
	serveDst := filepath.Join(demoDir, "serve-management.yaml")
	if err := os.WriteFile(koipyDst, koipySrc, 0o600); err != nil {
		t.Fatalf("write koipy copy: %v", err)
	}
	serveAdjusted := strings.Replace(string(serveSrc), `"127.0.0.1:8787"`, `"127.0.0.1:0"`, 1)
	serveAdjusted = strings.Replace(serveAdjusted, `"127.0.0.1:8788"`, `"127.0.0.1:0"`, 1)
	if err := os.WriteFile(serveDst, []byte(serveAdjusted), 0o600); err != nil {
		t.Fatalf("write serve copy: %v", err)
	}

	const mgmtTok = "synth-docs-walkthrough-redeem-tok-001"
	t.Setenv("KOIGO_TRIAL_DATA_KEY", randBase64Key32(t))
	t.Setenv("KOIGO_TRIAL_INDEX_KEY", randBase64Key32(t))
	t.Setenv("KOIGO_HMAC_SECRET", "synth-docs-walkthrough-hmac-0123456789")
	t.Setenv("KOIGO_ALICE_TOKEN", "synth-docs-walkthrough-alice-tok-001")
	t.Setenv("KOIGO_BACKEND_EAST_TOKEN", "synth-docs-walkthrough-east-tok-001")
	t.Setenv("KOIGO_MGMT_PORTAL_REDEEM_TOKEN", mgmtTok)
	t.Setenv("KOIGO_MGMT_PORTAL_READONLY_TOKEN", "synth-docs-walkthrough-readonly-tok-002")

	trialDBPath := filepath.Join(demoDir, "private", "trial.db")

	// Confirm serve-management.yaml resolves ./private/trial.db to the EXACT same trialDBPath!
	resolvedCfg, err := config.LoadServeFile(serveDst)
	if err != nil {
		t.Fatalf("LoadServeFile(serveDst): %v", err)
	}
	if filepath.Clean(resolvedCfg.DBPath) != filepath.Clean(trialDBPath) || filepath.Clean(resolvedCfg.Management.DBPath) != filepath.Clean(trialDBPath) {
		t.Fatalf("relative db_path mismatch: serve=%q mgmt=%q want=%q", resolvedCfg.DBPath, resolvedCfg.Management.DBPath, trialDBPath)
	}

	// Step 2: migrate plan -> exit 0 with non-empty plan_id (no admin_identity_ambiguous blocker!).
	var planOut, planErr bytes.Buffer
	if code := migrateCommand(context.Background(), []string{
		"plan", "--config", koipyDst, "--target", trialDBPath,
		"--key-env", "KOIGO_TRIAL_DATA_KEY", "--index-key-env", "KOIGO_TRIAL_INDEX_KEY", "--format", "json",
	}, &planOut, &planErr); code != exitOK {
		t.Fatalf("docs walkthrough migrate plan failed (%d): out=%s err=%s", code, planOut.String(), planErr.String())
	}
	var planDoc map[string]any
	if err := json.Unmarshal(planOut.Bytes(), &planDoc); err != nil {
		t.Fatalf("decode plan json: %v", err)
	}
	planID, _ := planDoc["plan_id"].(string)
	if planID == "" {
		t.Fatalf("expected non-empty plan_id, got %s", planOut.String())
	}

	var applyOut, applyErr bytes.Buffer
	if code := migrateCommand(context.Background(), []string{
		"apply", "--config", koipyDst, "--target", trialDBPath,
		"--key-env", "KOIGO_TRIAL_DATA_KEY", "--index-key-env", "KOIGO_TRIAL_INDEX_KEY",
		"--expect-plan", planID, "--format", "json",
	}, &applyOut, &applyErr); code != exitOK {
		t.Fatalf("docs walkthrough migrate apply failed (%d): out=%s err=%s", code, applyOut.String(), applyErr.String())
	}

	// Step 3: start serve with copied serve-management.yaml.
	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr lockedBuffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- serveCommand(ctx, []string{"--config", serveDst}, &stdout, &stderr)
	}()
	defer func() {
		cancel()
		if code := <-doneCh; code != exitOK {
			t.Fatalf("serveCommand exit=%d; stderr:\n%s", code, stderr.String())
		}
	}()

	_ = waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] listening on (127\.0\.0\.1:\d+)`), 5*time.Second)
	mgmtAddr := waitForStderrMatch(t, &stderr, regexp.MustCompile(`\[serve\] management listening on (127\.0\.0\.1:\d+)`), 5*time.Second)

	postMgmt := func(path, idem, body string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+mgmtAddr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+mgmtTok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("unmarshal %s (%d): %v body=%s", path, resp.StatusCode, err, string(b))
		}
		return resp.StatusCode, doc
	}

	// Step 4a: Brand-new UID 9007199254740998 (exists=false, revision=0 -> 1 -> 2).
	stCode, doc := postMgmt("/management/v1/grants/lookup", "", `{"telegram_uid":"9007199254740998"}`)
	if stCode != http.StatusOK || doc["exists"] != false || doc["revision"] != float64(0) {
		t.Fatalf("4a lookup unknown: %d %+v", stCode, doc)
	}
	stCode, doc = postMgmt("/management/v1/grants/change", "synth-demo-new-use-001",
		`{"telegram_uid":"9007199254740998","permission":"use","enabled":true,"expected_revision":0}`)
	if stCode != http.StatusOK || doc["changed"] != true || doc["revision"] != float64(1) {
		t.Fatalf("4a grant use: %d %+v", stCode, doc)
	}
	stCode, doc = postMgmt("/management/v1/grants/change", "synth-demo-new-fullip-001",
		`{"telegram_uid":"9007199254740998","permission":"full_ip","enabled":true,"expected_revision":1,"expires_at":"2099-01-01T08:00:00+08:00"}`)
	if stCode != http.StatusOK || doc["changed"] != true || doc["revision"] != float64(2) {
		t.Fatalf("4a grant full_ip: %d %+v", stCode, doc)
	}
	stCode, doc = postMgmt("/management/v1/grants/receipt", "synth-demo-new-use-001", "")
	if stCode != http.StatusOK || doc["found"] != true || doc["is_live_state"] != false || doc["revision"] != float64(1) {
		t.Fatalf("4a receipt: %d %+v", stCode, doc)
	}

	// Step 4b: Migrated UID 9007199254740993 (exists=true, revision=1 -> 2).
	stCode, doc = postMgmt("/management/v1/grants/lookup", "", `{"telegram_uid":"9007199254740993"}`)
	if stCode != http.StatusOK || doc["exists"] != true || doc["revision"] != float64(1) || doc["effective_use"] != true {
		t.Fatalf("4b lookup migrated: %d %+v", stCode, doc)
	}
	stCode, doc = postMgmt("/management/v1/grants/change", "synth-demo-migrated-fullip-001",
		`{"telegram_uid":"9007199254740993","permission":"full_ip","enabled":true,"expected_revision":1}`)
	if stCode != http.StatusOK || doc["changed"] != true || doc["revision"] != float64(2) {
		t.Fatalf("4b grant migrated full_ip: %d %+v", stCode, doc)
	}
	stCode, doc = postMgmt("/management/v1/grants/receipt", "synth-demo-migrated-fullip-001", "")
	if stCode != http.StatusOK || doc["found"] != true || doc["is_live_state"] != false || doc["revision"] != float64(2) {
		t.Fatalf("4b receipt migrated: %d %+v", stCode, doc)
	}
}
