package management

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	a06BigUID      = "9007199254740993" // > 2^53, tests lossless 64-bit string handling
	a06SecondUID   = "9007199254740995"
	a06AdminUID    = "9007199254740999"
	a06SecretMark  = "SYNTH_A06_SECRET_MARKER_PRIVATE_RULE_9981"
	a06IdemKeyLeak = "idem-a06-leak-sentinel-7741"
)

type a06TestEnv struct {
	t           *testing.T
	dbPath      string
	keys        *store.CryptoKeyRing
	st          *store.Store
	srv         *Server
	httpSrv     *http.Server
	ln          net.Listener
	baseURL     string
	clockMu     sync.Mutex
	now         time.Time
	commitMu    sync.Mutex
	commitHook  func(tx *sql.Tx) error
	tokens      map[string]string
	taskToken   string
	rawDataKey  string
	rawIndexKey string
}

func newRandomBase64Key(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newA06Env(t *testing.T, seedAdmin bool) *a06TestEnv {
	t.Helper()
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbDir := filepath.Join(tmpDir, "private")
	dbPath := filepath.Join(dbDir, "a06-isolated.db")
	dummyCfg := filepath.Join(tmpDir, "synthetic-source.yaml")

	rawDataKey := newRandomBase64Key(t)
	rawIndexKey := newRandomBase64Key(t)
	t.Setenv("TEST_A06_DATA_KEY", rawDataKey)
	t.Setenv("TEST_A06_INDEX_KEY", rawIndexKey)
	keys, err := store.LoadCryptoKeyRingFromEnv("TEST_A06_DATA_KEY", "TEST_A06_INDEX_KEY")
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
	}

	taskToken := "synth-task-api-bearer-token-do-not-accept-on-mgmt"
	tokens := map[string]string{
		"portal-full":     "synth-mgmt-token-portal-full-001",
		"portal-other":    "synth-mgmt-token-portal-other-002",
		"lookup-use-only": "synth-mgmt-token-lookup-use-003",
		"lookup-ip-only":  "synth-mgmt-token-lookup-ip-004",
		"change-use-only": "synth-mgmt-token-change-use-005",
		"change-ip-only":  "synth-mgmt-token-change-ip-006",
		"receipt-only":    "synth-mgmt-token-receipt-only-007",
	}
	t.Setenv("TEST_A06_TOK_FULL", tokens["portal-full"])
	t.Setenv("TEST_A06_TOK_OTHER", tokens["portal-other"])
	t.Setenv("TEST_A06_TOK_LOOKUP_USE", tokens["lookup-use-only"])
	t.Setenv("TEST_A06_TOK_LOOKUP_IP", tokens["lookup-ip-only"])
	t.Setenv("TEST_A06_TOK_CHANGE_USE", tokens["change-use-only"])
	t.Setenv("TEST_A06_TOK_CHANGE_IP", tokens["change-ip-only"])
	t.Setenv("TEST_A06_TOK_RECEIPT", tokens["receipt-only"])

	env := &a06TestEnv{
		t:           t,
		dbPath:      dbPath,
		keys:        keys,
		now:         time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		tokens:      tokens,
		taskToken:   taskToken,
		rawDataKey:  rawDataKey,
		rawIndexKey: rawIndexKey,
	}

	if seedAdmin {
		seedMigrationBatch(t, dbPath, dummyCfg, keys)
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if !seedAdmin {
		if err := st.EnsureIdentityKeyMetadata(ctx, keys, store.DBPurposeTrialMigration); err != nil {
			_ = st.Close()
			t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
		}
	}
	env.st = st
	env.startServer()
	t.Cleanup(func() { env.closeAll() })
	return env
}

func (e *a06TestEnv) buildAuthorizer() *Authorizer {
	e.t.Helper()
	forbidden := [][32]byte{
		TokenDigest(e.taskToken),
		TokenDigest(e.rawDataKey),
		TokenDigest(e.rawIndexKey),
	}
	auth, err := NewAuthorizer([]CallerConfig{
		{
			ID:       "portal-full",
			TokenEnv: "TEST_A06_TOK_FULL",
			Scopes:   []string{ScopeGrantsLookup, ScopeGrantsChangeUse, ScopeGrantsChangeFullIP, ScopeGrantsReceipt},
		},
		{
			ID:       "portal-other",
			TokenEnv: "TEST_A06_TOK_OTHER",
			Scopes:   []string{ScopeGrantsLookup, ScopeGrantsChangeUse, ScopeGrantsChangeFullIP, ScopeGrantsReceipt},
		},
		{
			ID:       "lookup-use-only",
			TokenEnv: "TEST_A06_TOK_LOOKUP_USE",
			Scopes:   []string{ScopeGrantsLookupUse},
		},
		{
			ID:       "lookup-ip-only",
			TokenEnv: "TEST_A06_TOK_LOOKUP_IP",
			Scopes:   []string{ScopeGrantsLookupFullIP},
		},
		{
			ID:       "change-use-only",
			TokenEnv: "TEST_A06_TOK_CHANGE_USE",
			Scopes:   []string{ScopeGrantsChangeUse},
		},
		{
			ID:       "change-ip-only",
			TokenEnv: "TEST_A06_TOK_CHANGE_IP",
			Scopes:   []string{ScopeGrantsChangeFullIP},
		},
		{
			ID:       "receipt-only",
			TokenEnv: "TEST_A06_TOK_RECEIPT",
			Scopes:   []string{ScopeGrantsReceipt},
		},
	}, forbidden)
	if err != nil {
		e.t.Fatalf("NewAuthorizer: %v", err)
	}
	return auth
}

func (e *a06TestEnv) startServer() {
	e.t.Helper()
	e.srv = NewServer(Options{
		Store:        e.st,
		Keys:         e.keys,
		Authorizer:   e.buildAuthorizer(),
		MaxBodyBytes: 4096,
		Now: func() time.Time {
			e.clockMu.Lock()
			defer e.clockMu.Unlock()
			return e.now
		},
		ChangeCommitHook: func(tx *sql.Tx) error {
			e.commitMu.Lock()
			h := e.commitHook
			e.commitMu.Unlock()
			if h != nil {
				return h(tx)
			}
			return tx.Commit()
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatalf("net.Listen loopback: %v", err)
	}
	e.ln = ln
	e.baseURL = "http://" + ln.Addr().String()
	e.httpSrv = &http.Server{Handler: e.srv}
	go func() { _ = e.httpSrv.Serve(ln) }()
}

func (e *a06TestEnv) stopServerAndDB() {
	e.t.Helper()
	if e.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = e.httpSrv.Shutdown(ctx)
		cancel()
		e.httpSrv = nil
		e.ln = nil
	}
	if e.st != nil {
		if err := e.st.Close(); err != nil {
			e.t.Fatalf("store.Close: %v", err)
		}
		e.st = nil
	}
}

func (e *a06TestEnv) restart() {
	e.t.Helper()
	e.stopServerAndDB()
	ctx := context.Background()
	if err := store.PrecheckInitializedManagementDB(ctx, e.dbPath, e.keys); err != nil {
		e.t.Fatalf("PrecheckInitializedManagementDB on restart: %v", err)
	}
	st, err := store.Open(ctx, e.dbPath)
	if err != nil {
		e.t.Fatalf("reopen store: %v", err)
	}
	if err := st.VerifyCryptoKeyRing(ctx, e.keys); err != nil {
		_ = st.Close()
		e.t.Fatalf("VerifyCryptoKeyRing on restart: %v", err)
	}
	e.st = st
	e.startServer()
}

func (e *a06TestEnv) closeAll() {
	if e.httpSrv != nil {
		_ = e.httpSrv.Close()
		e.httpSrv = nil
	}
	if e.st != nil {
		_ = e.st.Close()
		e.st = nil
	}
}

func (e *a06TestEnv) setNow(t time.Time) {
	e.clockMu.Lock()
	e.now = t.UTC()
	e.clockMu.Unlock()
}

func (e *a06TestEnv) setCommitHook(fn func(tx *sql.Tx) error) {
	e.commitMu.Lock()
	e.commitHook = fn
	e.commitMu.Unlock()
}

func (e *a06TestEnv) doReq(method, path, rawBody string, headers map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.baseURL+path, strings.NewReader(rawBody))
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("client.Do %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("ReadAll: %v", err)
	}
	return resp, b
}

func mustDecodeMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal(%q): %v", string(raw), err)
	}
	return m
}

func errCodeOf(t *testing.T, raw []byte) string {
	t.Helper()
	m := mustDecodeMap(t, raw)
	eObj, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object in %q", string(raw))
	}
	code, _ := eObj["code"].(string)
	return code
}

func TestValidateLoopbackListenAddrAndAuthorizerSeparation(t *testing.T) {
	valid := []string{"127.0.0.1:8788", "127.0.0.1:0", "[::1]:8788", "localhost:8788", "LOCALHOST:9000", "127.0.0.2:8080"}
	for _, addr := range valid {
		if _, _, err := ValidateLoopbackListenAddr(addr); err != nil {
			t.Fatalf("expected valid loopback addr %q, got err=%v", addr, err)
		}
	}
	invalid := []string{"", ":8788", "0.0.0.0:8788", "[::]:8788", "192.0.2.10:8788", "example.com:8788", "127.0.0.1", "127.0.0.1:-1", "127.0.0.1:70000", "127.0.0.1:http"}
	for _, addr := range invalid {
		if _, _, err := ValidateLoopbackListenAddr(addr); err == nil {
			t.Fatalf("expected non-loopback/invalid addr %q to be rejected", addr)
		}
	}

	if !ListenAddrsConflict("127.0.0.1:8787", "127.0.0.1:8787") {
		t.Fatal("expected exact listen conflict")
	}
	if !ListenAddrsConflict(":8787", "127.0.0.1:8787") {
		t.Fatal("expected wildcard main port conflict")
	}
	if !ListenAddrsConflict("0.0.0.0:8787", "localhost:8787") {
		t.Fatal("expected 0.0.0.0 conflict with localhost")
	}
	if ListenAddrsConflict("127.0.0.1:8787", "127.0.0.1:8788") {
		t.Fatal("distinct ports should not conflict")
	}
	if ListenAddrsConflict("127.0.0.1:0", "127.0.0.1:0") {
		t.Fatal("ephemeral ports :0 should not conflict")
	}

	// Authorizer must reject reusing task API token and unknown scopes.
	t.Setenv("TEST_SEP_TOK", "shared-secret-value-123456")
	if _, err := NewAuthorizer([]CallerConfig{{
		ID:       "portal",
		TokenEnv: "TEST_SEP_TOK",
		Scopes:   []string{ScopeGrantsLookup},
	}}, [][32]byte{TokenDigest("shared-secret-value-123456")}); err == nil {
		t.Fatal("expected NewAuthorizer to reject reusing forbidden/task API token")
	}
	if _, err := NewAuthorizer([]CallerConfig{{
		ID:       "portal",
		TokenEnv: "TEST_SEP_TOK",
		Scopes:   []string{"grants:admin"},
	}}, nil); err == nil {
		t.Fatal("expected NewAuthorizer to reject unknown scope 'grants:admin'")
	}
}

func TestA06AuthScopesAndInvalidRequests(t *testing.T) {
	env := newA06Env(t, false)

	// 1. Auth failures (401): missing auth, wrong Bearer, task API token, legacy X-Access-Password, query token.
	authCases := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{"missing_auth", "/management/v1/grants/lookup", map[string]string{"Content-Type": "application/json"}},
		{"wrong_bearer", "/management/v1/grants/lookup", map[string]string{"Authorization": "Bearer wrong-token", "Content-Type": "application/json"}},
		{"task_api_token", "/management/v1/grants/lookup", map[string]string{"Authorization": "Bearer " + env.taskToken, "Content-Type": "application/json"}},
		{"legacy_x_access_password", "/management/v1/grants/lookup", map[string]string{"X-Access-Password": env.tokens["portal-full"], "Content-Type": "application/json"}},
		{"query_token_no_bearer", "/management/v1/grants/lookup?token=" + env.tokens["portal-full"], map[string]string{"Content-Type": "application/json"}},
		{"basic_scheme_rejected", "/management/v1/grants/change", map[string]string{"Authorization": "Basic dXNlcjpwYXNz", "Content-Type": "application/json"}},
	}
	for _, tc := range authCases {
		resp, body := env.doReq(http.MethodPost, tc.path, fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), tc.headers)
		if resp.StatusCode != http.StatusUnauthorized || errCodeOf(t, body) != "unauthorized" {
			t.Fatalf("%s: got status=%d body=%s, want 401 unauthorized", tc.name, resp.StatusCode, string(body))
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s: unexpected CORS header", tc.name)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected Cache-Control: no-store, got %q", tc.name, resp.Header.Get("Cache-Control"))
		}
	}

	// Valid Bearer + query parameter must be rejected (400 query_params_not_allowed).
	resp, body := env.doReq(http.MethodPost, "/management/v1/grants/lookup?uid=123", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), map[string]string{
		"Authorization": "Bearer " + env.tokens["portal-full"],
		"Content-Type":  "application/json",
	})
	if resp.StatusCode != http.StatusBadRequest || errCodeOf(t, body) != "query_params_not_allowed" {
		t.Fatalf("query param with valid bearer: got %d %s", resp.StatusCode, string(body))
	}

	// Legacy endpoints and methods must NOT exist on management listener.
	for _, legacy := range []struct{ m, p string }{
		{http.MethodGet, "/api/config"},
		{http.MethodPut, "/api/config"},
		{http.MethodPost, "/api/apply"},
		{http.MethodGet, "/v1/tasks"},
		{http.MethodGet, "/management/v1/private_rules"},
	} {
		resp, _ := env.doReq(legacy.m, legacy.p, "", map[string]string{"Authorization": "Bearer " + env.tokens["portal-full"]})
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("legacy route %s %s: got %d, want 404/405", legacy.m, legacy.p, resp.StatusCode)
		}
	}

	// 2. Scope isolation (403) + lookup scope field filtering.
	// lookup-use-only: lookup succeeds with ONLY use/effective_use; change & receipt -> 403.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), map[string]string{
		"Authorization": "Bearer " + env.tokens["lookup-use-only"],
		"Content-Type":  "application/json",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup-use-only: got %d %s", resp.StatusCode, string(body))
	}
	lu := mustDecodeMap(t, body)
	if _, hasUse := lu["use"]; !hasUse {
		t.Fatalf("lookup-use-only missing 'use' field: %s", string(body))
	}
	if _, hasFullIP := lu["full_ip"]; hasFullIP {
		t.Fatalf("lookup-use-only must NOT expose 'full_ip': %s", string(body))
	}
	if _, hasEffFullIP := lu["effective_full_ip"]; hasEffFullIP {
		t.Fatalf("lookup-use-only must NOT expose 'effective_full_ip': %s", string(body))
	}
	if strings.Contains(string(body), a06BigUID) {
		t.Fatalf("lookup response echoed raw telegram_uid: %s", string(body))
	}

	// lookup-ip-only: lookup succeeds with ONLY full_ip/effective_full_ip.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), map[string]string{
		"Authorization": "Bearer " + env.tokens["lookup-ip-only"],
		"Content-Type":  "application/json",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup-ip-only: got %d %s", resp.StatusCode, string(body))
	}
	li := mustDecodeMap(t, body)
	if _, hasFullIP := li["full_ip"]; !hasFullIP {
		t.Fatalf("lookup-ip-only missing 'full_ip': %s", string(body))
	}
	if _, hasUse := li["use"]; hasUse {
		t.Fatalf("lookup-ip-only must NOT expose 'use': %s", string(body))
	}

	// lookup-use-only calling /change or /receipt -> 403.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change", `{"telegram_uid":"9007199254740993","permission":"use","enabled":true,"expected_revision":0}`, map[string]string{
		"Authorization":   "Bearer " + env.tokens["lookup-use-only"],
		"Content-Type":    "application/json",
		"Idempotency-Key": "k-scope-1",
	})
	if resp.StatusCode != http.StatusForbidden || errCodeOf(t, body) != "forbidden" {
		t.Fatalf("lookup-only calling change: got %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", map[string]string{
		"Authorization":   "Bearer " + env.tokens["lookup-use-only"],
		"Idempotency-Key": "k-scope-1",
	})
	if resp.StatusCode != http.StatusForbidden || errCodeOf(t, body) != "forbidden" {
		t.Fatalf("lookup-only calling receipt: got %d %s", resp.StatusCode, string(body))
	}

	// change-use-only cannot mutate full_ip (403); change-ip-only cannot mutate use (403).
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change", fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":0}`, a06BigUID), map[string]string{
		"Authorization":   "Bearer " + env.tokens["change-use-only"],
		"Content-Type":    "application/json",
		"Idempotency-Key": "k-scope-ip",
	})
	if resp.StatusCode != http.StatusForbidden || errCodeOf(t, body) != "forbidden" {
		t.Fatalf("change-use-only trying full_ip: got %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06BigUID), map[string]string{
		"Authorization":   "Bearer " + env.tokens["change-ip-only"],
		"Content-Type":    "application/json",
		"Idempotency-Key": "k-scope-use",
	})
	if resp.StatusCode != http.StatusForbidden || errCodeOf(t, body) != "forbidden" {
		t.Fatalf("change-ip-only trying use: got %d %s", resp.StatusCode, string(body))
	}

	// 3. Invalid request validation (400 / 413 / 422), zero side effects.
	fullHdr := func(idem string) map[string]string {
		h := map[string]string{
			"Authorization": "Bearer " + env.tokens["portal-full"],
			"Content-Type":  "application/json",
		}
		if idem != "" {
			h["Idempotency-Key"] = idem
		}
		return h
	}
	badChangeCases := []struct {
		name       string
		body       string
		idem       string
		wantStatus int
		wantCode   string
	}{
		{"missing_idem_key", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06BigUID), "", http.StatusBadRequest, "invalid_idempotency_key"},
		{"whitespace_idem_key", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06BigUID), "bad key", http.StatusBadRequest, "invalid_idempotency_key"},
		{"unknown_field", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"role":"admin"}`, a06BigUID), "k-bad-1", http.StatusBadRequest, "invalid_json"},
		{"trailing_json", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}{}`, a06BigUID), "k-bad-2", http.StatusBadRequest, "invalid_json"},
		{"numeric_uid_not_string", `{"telegram_uid":9007199254740993,"permission":"use","enabled":true,"expected_revision":0}`, "k-bad-3", http.StatusBadRequest, "invalid_json"},
		{"username_uid", `{"telegram_uid":"@alice","permission":"use","enabled":true,"expected_revision":0}`, "k-bad-4", http.StatusBadRequest, "invalid_telegram_uid"},
		{"negative_group_uid", `{"telegram_uid":"-1001234567890","permission":"use","enabled":true,"expected_revision":0}`, "k-bad-5", http.StatusBadRequest, "invalid_telegram_uid"},
		{"zero_uid", `{"telegram_uid":"0","permission":"use","enabled":true,"expected_revision":0}`, "k-bad-6", http.StatusBadRequest, "invalid_telegram_uid"},
		{"admin_permission_rejected", fmt.Sprintf(`{"telegram_uid":%q,"permission":"admin","enabled":true,"expected_revision":0}`, a06BigUID), "k-bad-7", http.StatusBadRequest, "invalid_permission"},
		{"invite_group_permission_rejected", fmt.Sprintf(`{"telegram_uid":%q,"permission":"invite_group","enabled":true,"expected_revision":0}`, a06BigUID), "k-bad-8", http.StatusBadRequest, "invalid_permission"},
		{"missing_expected_revision", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true}`, a06BigUID), "k-bad-9", http.StatusBadRequest, "invalid_expected_revision"},
		{"negative_expected_revision", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":-1}`, a06BigUID), "k-bad-10", http.StatusBadRequest, "invalid_expected_revision"},
		{"naive_expires_at_no_tz", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":"2026-12-31T23:59:59"}`, a06BigUID), "k-bad-11", http.StatusBadRequest, "invalid_expires_at"},
		{"space_expires_at", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":"2026-12-31 23:59:59Z"}`, a06BigUID), "k-bad-12", http.StatusBadRequest, "invalid_expires_at"},
		{"expires_at_on_disable", fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":false,"expected_revision":0,"expires_at":"2026-12-31T23:59:59Z"}`, a06BigUID), "k-bad-13", http.StatusBadRequest, "invalid_expires_at"},
		{"full_ip_without_use_422", fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":0}`, a06BigUID), "k-bad-14", http.StatusUnprocessableEntity, "use_required_for_full_ip"},
		{"oversized_body_413", `{"telegram_uid":"` + strings.Repeat("9", 5000) + `"}`, "k-bad-15", http.StatusRequestEntityTooLarge, "payload_too_large"},
	}
	for _, tc := range badChangeCases {
		resp, body := env.doReq(http.MethodPost, "/management/v1/grants/change", tc.body, fullHdr(tc.idem))
		if resp.StatusCode != tc.wantStatus || errCodeOf(t, body) != tc.wantCode {
			t.Fatalf("%s: got status=%d body=%s, want %d %s", tc.name, resp.StatusCode, string(body), tc.wantStatus, tc.wantCode)
		}
	}

	// Receipt with unknown field must return 400.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", `{"caller_id":"portal-other"}`, fullHdr("k-bad-14"))
	if resp.StatusCode != http.StatusBadRequest || errCodeOf(t, body) != "invalid_json" {
		t.Fatalf("receipt unknown field: got %d %s", resp.StatusCode, string(body))
	}

	// Confirm ZERO identities and ZERO grant_operations were written by all failed/rejected calls!
	st, err := env.st.LookupTelegramGrantState(context.Background(), env.keys, 9007199254740993, env.now)
	if err != nil {
		t.Fatalf("LookupTelegramGrantState: %v", err)
	}
	if st.Exists || st.Revision != 0 {
		t.Fatalf("rejected requests must not create identity; got %+v", st)
	}
	if _, err := env.st.GetGrantOperationReceipt(context.Background(), env.keys, "portal-full", "k-bad-14"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("422 rejected request must not write receipt; got err=%v", err)
	}
}

func TestA06LifecycleReplayConflictConcurrencyLostResponseAndRestart(t *testing.T) {
	env := newA06Env(t, true)
	ctx := context.Background()

	fullHdr := func(caller, idem string) map[string]string {
		h := map[string]string{
			"Authorization": "Bearer " + env.tokens[caller],
			"Content-Type":  "application/json",
		}
		if idem != "" {
			h["Idempotency-Key"] = idem
		}
		return h
	}

	// 1. Lookup unknown subject -> 200 exists:false, revision:0 (read-only, no row created, no UID echo).
	resp, body := env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), fullHdr("portal-full", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup unknown: %d %s", resp.StatusCode, string(body))
	}
	m := mustDecodeMap(t, body)
	if m["exists"] != false || m["revision"] != float64(0) || m["effective_use"] != false || m["effective_full_ip"] != false {
		t.Fatalf("unexpected unknown lookup response: %s", string(body))
	}
	if strings.Contains(string(body), a06BigUID) {
		t.Fatalf("lookup echoed UID: %s", string(body))
	}

	// Disabling unknown subject must NOT create identity row (changed=false, revision=0).
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":false,"expected_revision":0}`, a06BigUID),
		fullHdr("portal-full", "k-noop-disable"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("noop disable unknown: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	if m["changed"] != false || m["revision"] != float64(0) || m["replayed"] != false {
		t.Fatalf("unexpected noop disable response: %s", string(body))
	}
	stCheck, err := env.st.LookupTelegramGrantState(ctx, env.keys, 9007199254740993, env.now)
	if err != nil || stCheck.Exists {
		t.Fatalf("disabling unknown subject created identity! state=%+v err=%v", stCheck, err)
	}

	// 2. First grant: use=true (expected_revision=0) -> 200 changed=true, revision=1.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06BigUID),
		fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first use grant: %d %s", resp.StatusCode, string(body))
	}
	firstGrant := mustDecodeMap(t, body)
	firstOpID, _ := firstGrant["operation_id"].(string)
	if firstOpID == "" || firstGrant["changed"] != true || firstGrant["revision"] != float64(1) || firstGrant["replayed"] != false {
		t.Fatalf("unexpected first grant response: %s", string(body))
	}

	// 3. Grant full_ip with explicit +08:00 timezone -> normalized to UTC in lookup & evaluated at boundary.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1,"expires_at":"2026-12-13T08:00:00+08:00"}`, a06BigUID),
		fullHdr("portal-full", "k-full-ip-1"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("grant full_ip: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	if m["changed"] != true || m["revision"] != float64(2) {
		t.Fatalf("unexpected full_ip grant response: %s", string(body))
	}

	// Verify lookup normalizes +08:00 to 2026-12-13T00:00:00Z and evaluates live UTC boundary.
	env.setNow(time.Date(2026, 12, 12, 23, 59, 59, 999_000_000, time.UTC))
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), fullHdr("portal-full", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup before expiry: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	fullIPObj := m["full_ip"].(map[string]any)
	if fullIPObj["expires_at"] != "2026-12-13T00:00:00Z" || m["effective_full_ip"] != true || fullIPObj["effective"] != true {
		t.Fatalf("expected active UTC full_ip before boundary: %s", string(body))
	}

	// At exact expires_at (now >= expires_at), live lookup immediately reports effective_full_ip=false!
	env.setNow(time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC))
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), fullHdr("portal-full", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup at expiry: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	fullIPObj = m["full_ip"].(map[string]any)
	if m["effective_full_ip"] != false || fullIPObj["effective"] != false || fullIPObj["enabled"] != true {
		t.Fatalf("expected expired full_ip at now == expires_at: %s", string(body))
	}

	// 4. Revoke use on migrated admin user (a06AdminUID): cascades full_ip off, keeps admin & private_rules intact, lookup hides admin & private_rules.
	env.setNow(time.Date(2026, 12, 12, 13, 0, 0, 0, time.UTC))
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06AdminUID), fullHdr("portal-full", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lookup admin user: %d %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "admin") || strings.Contains(string(body), a06SecretMark) || strings.Contains(string(body), a06AdminUID) {
		t.Fatalf("lookup leaked admin/private_rules/UID: %s", string(body))
	}
	adminLookup := mustDecodeMap(t, body)
	adminRev := int64(adminLookup["revision"].(float64))

	// Enable full_ip on admin user, then revoke use.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":%d}`, a06AdminUID, adminRev),
		fullHdr("portal-full", "k-admin-ip"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin full_ip enable: %d %s", resp.StatusCode, string(body))
	}
	adminRev++
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":false,"expected_revision":%d}`, a06AdminUID, adminRev),
		fullHdr("portal-full", "k-admin-revoke-use"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin revoke use: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	if m["reason_code"] != "revoked_use_and_cascaded_full_ip" {
		t.Fatalf("expected cascade reason_code, got %s", string(body))
	}
	// Verify directly in store: admin grant & private rule STILL exist intact, while use & full_ip are off.
	admState, err := env.st.LookupTelegramGrantState(ctx, env.keys, 9007199254740999, env.now)
	if err != nil {
		t.Fatalf("LookupTelegramGrantState admin: %v", err)
	}
	if !admState.Admin.Effective || admState.EffectiveUse || admState.FullIP.Enabled || admState.EffectiveFullIP {
		t.Fatalf("expected admin intact and use/full_ip disabled: %+v", admState)
	}
	rules, err := env.st.ListActivePrivateRulesByOwner(ctx, env.keys, admState.IdentityID)
	if err != nil || len(rules) != 1 || rules[0].Payload.URL != "https://example.invalid/"+a06SecretMark {
		t.Fatalf("revoking use must not delete private rules: rules=%+v err=%v", rules, err)
	}

	// 5. Same-caller same-key same-body replay AFTER subject revision advanced (from 1 to 3 via revoke).
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":false,"expected_revision":2}`, a06BigUID),
		fullHdr("portal-full", "k-revoke-big"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke big user: %d %s", resp.StatusCode, string(body))
	}
	// Now live revision of a06BigUID is 3 (revoked), replay original rev=0 -> rev=1 request with a06IdemKeyLeak:
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06BigUID),
		fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent replay after revision advance: %d %s", resp.StatusCode, string(body))
	}
	replay := mustDecodeMap(t, body)
	if replay["replayed"] != true || replay["operation_id"] != firstOpID || replay["revision"] != float64(1) {
		t.Fatalf("replay must return historical rev=1 receipt without rewriting: %s", string(body))
	}
	// Confirm live state is STILL revoked at revision 3 (replay did NOT resurrect use!).
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), fullHdr("portal-full", ""))
	m = mustDecodeMap(t, body)
	if m["revision"] != float64(3) || m["effective_use"] != false {
		t.Fatalf("replay must NOT resurrect revoked grant: %s", string(body))
	}

	// 6. Same-caller same-key different-body -> 409 idempotency_conflict.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":false,"expected_revision":0}`, a06BigUID),
		fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusConflict || errCodeOf(t, body) != "idempotency_conflict" {
		t.Fatalf("same-key diff-body: got %d %s, want 409 idempotency_conflict", resp.StatusCode, string(body))
	}

	// 7. Receipt query: same caller gets historical receipt (is_live_state=false), other caller gets 404.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("receipt query same caller: %d %s", resp.StatusCode, string(body))
	}
	rc := mustDecodeMap(t, body)
	if rc["found"] != true || rc["is_live_state"] != false || rc["operation_id"] != firstOpID || rc["revision"] != float64(1) {
		t.Fatalf("unexpected receipt response: %s", string(body))
	}
	if strings.Contains(string(body), a06BigUID) || strings.Contains(string(body), a06IdemKeyLeak) {
		t.Fatalf("receipt leaked UID or Idempotency-Key: %s", string(body))
	}
	// Empty JSON object `{}` body also accepted cleanly.
	resp, _ = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "{}", fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("receipt with {} body: got %d", resp.StatusCode)
	}
	// Cross-caller receipt isolation -> 404!
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-other", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusNotFound || errCodeOf(t, body) != "receipt_not_found" {
		t.Fatalf("cross-caller receipt must return 404: got %d %s", resp.StatusCode, string(body))
	}

	// 8. Concurrent different-key requests at same expected_revision -> exactly 1 succeeds, rest 409 revision_conflict.
	const workers = 12
	var okCount, conflictCount atomic.Int32
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			resp, body := env.doReq(http.MethodPost, "/management/v1/grants/change",
				fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, a06SecondUID),
				fullHdr("portal-full", fmt.Sprintf("k-race-diff-%d", idx)))
			if resp.StatusCode == http.StatusOK {
				okCount.Add(1)
			} else if resp.StatusCode == http.StatusConflict && errCodeOf(t, body) == "revision_conflict" {
				conflictCount.Add(1)
			} else {
				t.Errorf("concurrent worker %d unexpected status=%d body=%s", idx, resp.StatusCode, string(body))
			}
		}(i)
	}
	close(startCh)
	wg.Wait()
	if okCount.Load() != 1 || conflictCount.Load() != workers-1 {
		t.Fatalf("concurrent revision conflict: ok=%d conflict=%d, want ok=1 conflict=%d", okCount.Load(), conflictCount.Load(), workers-1)
	}

	// 8b. Concurrent SAME-key SAME-body requests -> all 200 with identical operation_id,
	// exactly 1 replayed=false and rest replayed=true, revision increments exactly once!
	const sameWorkers = 10
	const sameKeyUID = "9007199254741001"
	var freshCount, replayCount atomic.Int32
	var seenOpIDMu sync.Mutex
	seenOpIDs := map[string]struct{}{}
	sameStartCh := make(chan struct{})
	var sameWG sync.WaitGroup
	for i := 0; i < sameWorkers; i++ {
		sameWG.Add(1)
		go func(idx int) {
			defer sameWG.Done()
			<-sameStartCh
			resp, body := env.doReq(http.MethodPost, "/management/v1/grants/change",
				fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, sameKeyUID),
				fullHdr("portal-full", "k-race-same-key"))
			if resp.StatusCode != http.StatusOK {
				t.Errorf("concurrent same-key worker %d unexpected status=%d body=%s", idx, resp.StatusCode, string(body))
				return
			}
			dm := mustDecodeMap(t, body)
			opID, _ := dm["operation_id"].(string)
			seenOpIDMu.Lock()
			seenOpIDs[opID] = struct{}{}
			seenOpIDMu.Unlock()
			if dm["replayed"] == true {
				replayCount.Add(1)
			} else {
				freshCount.Add(1)
			}
			if dm["revision"] != float64(1) {
				t.Errorf("concurrent same-key worker %d got revision=%v, want 1", idx, dm["revision"])
			}
		}(i)
	}
	close(sameStartCh)
	sameWG.Wait()
	if freshCount.Load() != 1 || replayCount.Load() != sameWorkers-1 || len(seenOpIDs) != 1 {
		t.Fatalf("concurrent same-key replay: fresh=%d replay=%d uniqueOps=%d, want 1/%d/1",
			freshCount.Load(), replayCount.Load(), len(seenOpIDs), sameWorkers-1)
	}

	// 9. Simulated lost response / commit_unknown (BOTH committed-then-error AND rolled-back-then-error).
	// Case A: Commit ACTUALLY succeeds in SQLite, then post-commit error triggers 503 commit_unknown (NOT 4xx!).
	env.setCommitHook(func(tx *sql.Tx) error {
		if err := tx.Commit(); err != nil {
			return err
		}
		return errors.New("simulated post-commit I/O disconnect")
	})
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, a06SecondUID),
		fullHdr("portal-full", "k-lost-committed"))
	env.setCommitHook(nil)
	if resp.StatusCode != http.StatusServiceUnavailable || errCodeOf(t, body) != "commit_unknown" {
		t.Fatalf("committed-then-lost must return 503 commit_unknown: got %d %s", resp.StatusCode, string(body))
	}
	// Portal reconciles WITHOUT switching Idempotency-Key: receipt -> 200 (found!), lookup -> confirms persisted rev=2!
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", "k-lost-committed"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reconcile receipt after committed commit_unknown: got %d %s", resp.StatusCode, string(body))
	}
	rcLost := mustDecodeMap(t, body)
	if rcLost["changed"] != true || rcLost["revision"] != float64(2) || rcLost["is_live_state"] != false {
		t.Fatalf("unexpected receipt for committed commit_unknown: %s", string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06SecondUID), fullHdr("portal-full", ""))
	m = mustDecodeMap(t, body)
	if m["revision"] != float64(2) || m["effective_full_ip"] != true {
		t.Fatalf("lookup after committed commit_unknown did not confirm live persistence: %s", string(body))
	}
	// Replaying with the same Idempotency-Key returns replayed=true without mutating revision.
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, a06SecondUID),
		fullHdr("portal-full", "k-lost-committed"))
	if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["replayed"] != true {
		t.Fatalf("same-key replay after committed commit_unknown failed: %d %s", resp.StatusCode, string(body))
	}

	// Case B: Commit rolls back and returns error -> 503 commit_unknown; reconcile receipt -> 404, lookup -> unchanged rev=2!
	env.setCommitHook(func(tx *sql.Tx) error {
		_ = tx.Rollback()
		return errors.New("simulated pre-commit rollback I/O error")
	})
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
		fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":false,"expected_revision":2}`, a06SecondUID),
		fullHdr("portal-full", "k-lost-rolledback"))
	env.setCommitHook(nil)
	if resp.StatusCode != http.StatusServiceUnavailable || errCodeOf(t, body) != "commit_unknown" {
		t.Fatalf("rolled-back commit hook must return 503 commit_unknown: got %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", "k-lost-rolledback"))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("reconcile receipt after rollback must return 404: got %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06SecondUID), fullHdr("portal-full", ""))
	m = mustDecodeMap(t, body)
	if m["revision"] != float64(2) || m["effective_full_ip"] != true {
		t.Fatalf("rollback left partial mutation: %s", string(body))
	}

	// 10. Real TCP response drop after commit (client never receives HTTP 200):
	// Use a one-shot local TCP relay that forwards the client request to the real management server,
	// waits for the server to finish writing the response, and closes the client socket without forwarding it.
	droppedURL := startResponseDroppingRelay(t, env.ln.Addr().String())
	dropReq, err := http.NewRequest(http.MethodPost, droppedURL+"/management/v1/grants/change",
		strings.NewReader(fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":false,"expected_revision":2}`, a06SecondUID)))
	if err != nil {
		t.Fatalf("NewRequest drop: %v", err)
	}
	for k, v := range fullHdr("portal-full", "k-tcp-dropped-resp") {
		dropReq.Header.Set(k, v)
	}
	if _, dropErr := (&http.Client{Timeout: 5 * time.Second}).Do(dropReq); dropErr == nil {
		t.Fatal("expected dropped TCP relay to produce client transport error (no 200 received)")
	}
	// Portal reconciles via receipt + lookup without changing Idempotency-Key!
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", "k-tcp-dropped-resp"))
	if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["revision"] != float64(3) {
		t.Fatalf("reconcile after dropped TCP response expected rev=3 receipt: %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06SecondUID), fullHdr("portal-full", ""))
	m = mustDecodeMap(t, body)
	if m["revision"] != float64(3) || m["effective_full_ip"] != false || m["effective_use"] != true {
		t.Fatalf("lookup after dropped TCP response expected rev=3 use=true full_ip=false: %s", string(body))
	}

	// 11. Scan uncheckpointed WAL + DB file BEFORE restart for zero plaintext leakage!
	assertNoPlaintextInFiles(t, []string{env.dbPath, env.dbPath + "-wal"}, []string{
		a06BigUID,
		a06SecondUID,
		a06AdminUID,
		a06SecretMark,
		a06IdemKeyLeak,
		env.tokens["portal-full"],
		env.rawDataKey,
		env.rawIndexKey,
	})

	// 12. Full server stop + SQLite close + reopen + restart: verify persistence beyond trusting HTTP 200!
	env.restart()

	// Verify a06BigUID persisted state (rev=3, revoked).
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06BigUID), fullHdr("portal-full", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-restart lookup bigUID: %d %s", resp.StatusCode, string(body))
	}
	m = mustDecodeMap(t, body)
	if m["exists"] != true || m["revision"] != float64(3) || m["effective_use"] != false || m["effective_full_ip"] != false {
		t.Fatalf("post-restart bigUID state mismatch: %s", string(body))
	}

	// Verify a06SecondUID persisted state (rev=3, use=true, full_ip=false) and all receipts survive restart!
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup", fmt.Sprintf(`{"telegram_uid":%q}`, a06SecondUID), fullHdr("portal-full", ""))
	m = mustDecodeMap(t, body)
	if m["exists"] != true || m["revision"] != float64(3) || m["effective_use"] != true || m["effective_full_ip"] != false {
		t.Fatalf("post-restart secondUID state mismatch: %s", string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", "k-tcp-dropped-resp"))
	if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["revision"] != float64(3) {
		t.Fatalf("post-restart receipt lost: %d %s", resp.StatusCode, string(body))
	}
	resp, body = env.doReq(http.MethodPost, "/management/v1/grants/receipt", "", fullHdr("portal-full", a06IdemKeyLeak))
	if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["operation_id"] != firstOpID {
		t.Fatalf("post-restart first receipt lost: %d %s", resp.StatusCode, string(body))
	}

	// Verify DB file after clean shutdown + restart still has zero plaintext leakage.
	assertNoPlaintextInFiles(t, []string{env.dbPath, env.dbPath + "-wal"}, []string{
		a06BigUID, a06SecondUID, a06AdminUID, a06SecretMark, a06IdemKeyLeak, env.tokens["portal-full"],
	})
}

func seedMigrationBatch(t *testing.T, targetPath, dummyCfg string, keys *store.CryptoKeyRing) {
	t.Helper()
	ctx := context.Background()
	_, err := store.ApplyTrialMigration(ctx, targetPath, dummyCfg, keys, store.TrialMigrationBatch{
		PlanID:        "mp1_a06_seed_plan_0001",
		PolicyVersion: "m06-v2",
		SourceSHA256:  "seed-sha256",
		CountsJSON:    `{"identities":1,"private_rules":1}`,
		BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
			b, err := json.Marshal(map[string]any{
				"run_id":     runID,
				"applied_at": appliedAt.UTC().Format(time.RFC3339Nano),
				"audit_ops":  auditOps,
			})
			return string(b), err
		},
		Identities: []store.TrialIdentityInput{
			{
				Key:         "admin-1",
				Kind:        store.IdentityKindTelegramUID,
				LookupValue: a06AdminUID,
				Profile: store.IdentityProfile{
					Kind:        store.IdentityKindTelegramUID,
					TelegramUID: a06AdminUID,
				},
				Source: "koipy_yaml",
				Grants: []store.TrialGrantInput{
					{Permission: store.PermissionAdmin, Enabled: true, Source: "koipy_yaml:admin", ReasonCode: "seed_admin"},
					{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed_use"},
				},
			},
		},
		PrivateRules: []store.TrialPrivateRuleInput{
			{
				OwnerKey:  "admin-1",
				ExactName: "PrivateRule_" + a06SecretMark,
				Status:    store.PrivateRuleStatusActive,
				Payload: store.PrivateRulePayload{
					PayloadVersion: store.TrialPayloadFormatVersion,
					Name:           "PrivateRule_" + a06SecretMark,
					URL:            "https://example.invalid/" + a06SecretMark,
					SourceIndex:    0,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seedMigrationBatch: %v", err)
	}
}

func startResponseDroppingRelay(t *testing.T, upstreamAddr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = clientConn.Close() }()
		upConn, err := net.DialTimeout("tcp", upstreamAddr, 3*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = upConn.Close() }()

		// Forward HTTP request from client to upstream.
		go func() {
			_, _ = io.Copy(upConn, clientConn)
		}()
		// Read at least the upstream response status line (proving server committed and responded),
		// then drop the client connection WITHOUT forwarding any bytes back!
		buf := make([]byte, 512)
		_, _ = upConn.Read(buf)
	}()
	return "http://" + ln.Addr().String()
}

func assertNoPlaintextInFiles(t *testing.T, paths []string, needles []string) {
	t.Helper()
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("ReadFile %s: %v", p, err)
		}
		for _, needle := range needles {
			if needle != "" && bytes.Contains(data, []byte(needle)) {
				t.Fatalf("secret/UID plaintext %q leaked in file %s", needle, p)
			}
		}
	}
}

func TestR01NaturalExpiryNoIntermediateQueryRenewalReplayRestartAndFullIPDecision(t *testing.T) {
	ctx := context.Background()

	makeFullIPAuthorizer := func(t *testing.T, st *store.Store, keys *store.CryptoKeyRing) *access.TelegramAuthorizer {
		t.Helper()
		ta, err := access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
			AllowedBackends:       []string{"east"},
			AllowedModes:          []string{"ping"},
			MaxConcurrency:        1,
			MaxQueueDepth:         4,
			MaxNodesPerTask:       20,
			DailyNodeUnitLimit:    100,
			DailyWorkLimit:        200,
			AdminFullIPExempt:     false,
			AllowedFullIPCommands: []string{"topo", "analyze"},
		})
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer: %v", err)
		}
		return ta
	}

	dmReqFor := func(uid int64) access.FullIPRequest {
		return access.FullIPRequest{
			Actor: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorPersonal,
				UserID:   uid,
				ChatID:   uid,
				ChatType: access.ChatPrivate,
			},
			RawCommand: "/topo",
		}
	}

	t.Run("real_clock_natural_expiry_no_intermediate_query_replay_and_restart", func(t *testing.T) {
		tmpDir := t.TempDir()
		dbPath := filepath.Join(tmpDir, "private", "r01-realclock.db")

		rawDataKey := newRandomBase64Key(t)
		rawIndexKey := newRandomBase64Key(t)
		t.Setenv("TEST_R01_DATA_KEY", rawDataKey)
		t.Setenv("TEST_R01_INDEX_KEY", rawIndexKey)
		t.Setenv("TEST_R01_MGMT_TOK", "synth-r01-realclock-token-001")
		keys, err := store.LoadCryptoKeyRingFromEnv("TEST_R01_DATA_KEY", "TEST_R01_INDEX_KEY")
		if err != nil {
			t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
		}

		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		if err := st.EnsureIdentityKeyMetadata(ctx, keys, store.DBPurposeTrialMigration); err != nil {
			_ = st.Close()
			t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
		}

		startLoopback := func(s *store.Store) (string, func()) {
			auth, err := NewAuthorizer([]CallerConfig{{
				ID:       "portal-r01",
				TokenEnv: "TEST_R01_MGMT_TOK",
				Scopes:   []string{ScopeGrantsLookup, ScopeGrantsChangeUse, ScopeGrantsChangeFullIP, ScopeGrantsReceipt},
			}}, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			// Now: nil -> uses real system wall clock time.Now().UTC()!
			srv := NewServer(Options{Store: s, Keys: keys, Authorizer: auth})
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("net.Listen: %v", err)
			}
			hs := &http.Server{Handler: srv}
			go func() { _ = hs.Serve(ln) }()
			return "http://" + ln.Addr().String(), func() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = hs.Shutdown(shutCtx)
				cancel()
			}
		}

		baseURL, stopHTTP := startLoopback(st)
		post := func(url, path, idem, body string) (*http.Response, []byte) {
			req, err := http.NewRequest(http.MethodPost, url+path, strings.NewReader(body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer synth-r01-realclock-token-001")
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
			return resp, b
		}

		const uidStr = "9007199254741101"
		const uidInt int64 = 9007199254741101

		// 1. Grant short-lived `use` (600ms) + long-lived `full_ip` (no expiry).
		useExp := time.Now().UTC().Add(600 * time.Millisecond).Format(time.RFC3339Nano)
		resp, body := post(baseURL, "/management/v1/grants/change", "k-r01-use-1",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":%q}`, uidStr, useExp))
		if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["revision"] != float64(1) {
			t.Fatalf("grant short use: %d %s", resp.StatusCode, string(body))
		}
		resp, body = post(baseURL, "/management/v1/grants/change", "k-r01-old-fullip",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("grant full_ip: %d %s", resp.StatusCode, string(body))
		}
		oldFullIPResp := mustDecodeMap(t, body)
		oldFullIPOpID, _ := oldFullIPResp["operation_id"].(string)
		if oldFullIPResp["revision"] != float64(2) || oldFullIPOpID == "" {
			t.Fatalf("unexpected full_ip grant response: %s", string(body))
		}

		// Confirm full_ip is allowed BEFORE natural expiry.
		ta := makeFullIPAuthorizer(t, st, keys)
		if dec := ta.DecideFullIP(ctx, dmReqFor(uidInt), time.Now().UTC()); !dec.Allowed {
			t.Fatalf("expected full_ip allowed before expiry, got %+v", dec)
		}

		// 2. Wait past natural expiry of `use` with ZERO intermediate lookups or revokes!
		time.Sleep(850 * time.Millisecond)

		// 3. Re-grant `use` directly (permanent) at expected_revision=2 -> MUST atomically clear stale full_ip!
		resp, body = post(baseURL, "/management/v1/grants/change", "k-r01-regrant-use",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":2}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("re-grant use after natural expiry: %d %s", resp.StatusCode, string(body))
		}
		regrant := mustDecodeMap(t, body)
		if regrant["changed"] != true || regrant["revision"] != float64(3) || regrant["reason_code"] != "regranted_use_and_cleared_stale_full_ip" {
			t.Fatalf("expected stale full_ip to be cleared on re-grant after expiry, got %s", string(body))
		}

		// 4. Verify live HTTP lookup shows use active and full_ip DISABLED (never resurrected).
		resp, body = post(baseURL, "/management/v1/grants/lookup", "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("lookup after re-grant: %d %s", resp.StatusCode, string(body))
		}
		lu := mustDecodeMap(t, body)
		fullIPMap := lu["full_ip"].(map[string]any)
		if lu["revision"] != float64(3) || lu["effective_use"] != true || lu["effective_full_ip"] != false || fullIPMap["enabled"] != false || fullIPMap["effective"] != false {
			t.Fatalf("stale full_ip leaked after natural expiry re-grant: %s", string(body))
		}

		// 5. Verify live M07 DecideFullIP denies!
		if dec := ta.DecideFullIP(ctx, dmReqFor(uidInt), time.Now().UTC()); dec.Allowed || dec.ReasonCode != "full_ip_not_authorized" {
			t.Fatalf("DecideFullIP must deny after natural-expiry re-grant, got %+v", dec)
		}

		// 6. Replay OLD full_ip grant receipt (same Idempotency-Key + same body): returns historical rev=2
		// receipt with replayed=true, and MUST NOT resurrect full_ip!
		resp, body = post(baseURL, "/management/v1/grants/change", "k-r01-old-fullip",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("replay old full_ip grant: %d %s", resp.StatusCode, string(body))
		}
		repOld := mustDecodeMap(t, body)
		if repOld["replayed"] != true || repOld["operation_id"] != oldFullIPOpID || repOld["revision"] != float64(2) {
			t.Fatalf("unexpected old full_ip replay: %s", string(body))
		}
		// Verify receipt endpoint still reports is_live_state=false while live state stays disabled.
		resp, body = post(baseURL, "/management/v1/grants/receipt", "k-r01-old-fullip", "")
		if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["is_live_state"] != false {
			t.Fatalf("old full_ip receipt mismatch: %d %s", resp.StatusCode, string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReqFor(uidInt), time.Now().UTC()); dec.Allowed {
			t.Fatalf("replaying old full_ip grant must NOT resurrect full_ip: %+v", dec)
		}

		// 7. Full server stop + SQLite close + reopen + restart: verify persistence & DecideFullIP!
		stopHTTP()
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}
		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = st2.Close() }()
		baseURL2, stopHTTP2 := startLoopback(st2)
		defer stopHTTP2()

		resp, body = post(baseURL2, "/management/v1/grants/lookup", "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post-restart lookup: %d %s", resp.StatusCode, string(body))
		}
		lu2 := mustDecodeMap(t, body)
		fullIPMap2 := lu2["full_ip"].(map[string]any)
		if lu2["revision"] != float64(3) || lu2["effective_use"] != true || lu2["effective_full_ip"] != false || fullIPMap2["enabled"] != false {
			t.Fatalf("post-restart state mismatch: %s", string(body))
		}
		ta2 := makeFullIPAuthorizer(t, st2, keys)
		if dec := ta2.DecideFullIP(ctx, dmReqFor(uidInt), time.Now().UTC()); dec.Allowed || dec.ReasonCode != "full_ip_not_authorized" {
			t.Fatalf("post-restart DecideFullIP must still deny, got %+v", dec)
		}

		// 8. Only an explicit NEW full_ip grant at revision=3 restores full_ip!
		resp, body = post(baseURL2, "/management/v1/grants/change", "k-r01-explicit-new-fullip",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":3}`, uidStr))
		if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["revision"] != float64(4) {
			t.Fatalf("explicit re-grant full_ip: %d %s", resp.StatusCode, string(body))
		}
		if dec := ta2.DecideFullIP(ctx, dmReqFor(uidInt), time.Now().UTC()); !dec.Allowed {
			t.Fatalf("expected DecideFullIP allowed after explicit full_ip grant, got %+v", dec)
		}
	})

	t.Run("exact_boundary_and_in_validity_renewal_semantics", func(t *testing.T) {
		env := newA06Env(t, true)
		fullHdr := func(idem string) map[string]string {
			h := map[string]string{
				"Authorization": "Bearer " + env.tokens["portal-full"],
				"Content-Type":  "application/json",
			}
			if idem != "" {
				h["Idempotency-Key"] = idem
			}
			return h
		}
		ta := makeFullIPAuthorizer(t, env.st, env.keys)

		t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		env.setNow(t0)

		// Part A: In-validity `use` renewal preserves active `full_ip` WITHOUT extending full_ip's expiry.
		const renewUIDStr = "9007199254741102"
		const renewUIDInt int64 = 9007199254741102
		useExp1 := t0.Add(10 * time.Minute)
		fullIPExp := t0.Add(5 * time.Minute)
		useExpRenewed := t0.Add(60 * time.Minute)

		resp, body := env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":%q}`, renewUIDStr, useExp1.Format(time.RFC3339)),
			fullHdr("k-renew-use-0"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("grant initial use: %d %s", resp.StatusCode, string(body))
		}
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1,"expires_at":%q}`, renewUIDStr, fullIPExp.Format(time.RFC3339)),
			fullHdr("k-renew-ip-0"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("grant initial full_ip: %d %s", resp.StatusCode, string(body))
		}

		// Renew `use` at t0+2m (strictly within validity window!).
		env.setNow(t0.Add(2 * time.Minute))
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":2,"expires_at":%q}`, renewUIDStr, useExpRenewed.Format(time.RFC3339)),
			fullHdr("k-renew-use-1"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("in-validity renew use: %d %s", resp.StatusCode, string(body))
		}
		rm := mustDecodeMap(t, body)
		if rm["changed"] != true || rm["revision"] != float64(3) || rm["reason_code"] != "renewed_use" {
			t.Fatalf("unexpected renewal response: %s", string(body))
		}
		// Active full_ip MUST remain active with its ORIGINAL expiry (t0+5m), NOT extended!
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup",
			fmt.Sprintf(`{"telegram_uid":%q}`, renewUIDStr), fullHdr(""))
		lu := mustDecodeMap(t, body)
		fullIPMap := lu["full_ip"].(map[string]any)
		if lu["effective_use"] != true || lu["effective_full_ip"] != true || fullIPMap["expires_at"] != fullIPExp.Format(time.RFC3339) {
			t.Fatalf("in-validity renewal must preserve active full_ip & original expiry: %s", string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReqFor(renewUIDInt), t0.Add(2*time.Minute)); !dec.Allowed {
			t.Fatalf("DecideFullIP should stay allowed after in-validity use renewal: %+v", dec)
		}

		// At t0+5m, full_ip itself naturally expires while renewed use stays active; renewing use again does NOT revive full_ip.
		env.setNow(fullIPExp)
		if dec := ta.DecideFullIP(ctx, dmReqFor(renewUIDInt), fullIPExp); dec.Allowed || dec.ReasonCode != "full_ip_expired" {
			t.Fatalf("expected full_ip_expired at original full_ip expiry, got %+v", dec)
		}
		env.setNow(t0.Add(6 * time.Minute))
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":3,"expires_at":%q}`, renewUIDStr, t0.Add(90*time.Minute).Format(time.RFC3339)),
			fullHdr("k-renew-use-2"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("second renewal: %d %s", resp.StatusCode, string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReqFor(renewUIDInt), t0.Add(6*time.Minute)); dec.Allowed {
			t.Fatalf("renewing use must never revive already-expired full_ip: %+v", dec)
		}

		// Part B: Exact UTC boundary (`now == use.expires_at`) on migrated admin user (a06AdminUID):
		// Re-granting `use` at exact expiry clears stale `full_ip` while preserving `admin` & `private_rules`!
		env.setNow(t0)
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/lookup",
			fmt.Sprintf(`{"telegram_uid":%q}`, a06AdminUID), fullHdr(""))
		admRev := int64(mustDecodeMap(t, body)["revision"].(float64))

		admUseExp := t0.Add(15 * time.Minute)
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":%d,"expires_at":%q}`, a06AdminUID, admRev, admUseExp.Format(time.RFC3339)),
			fullHdr("k-adm-exp-use"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("set admin use expiry: %d %s", resp.StatusCode, string(body))
		}
		admRev++
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":%d,"expires_at":%q}`, a06AdminUID, admRev, t0.Add(2*time.Hour).Format(time.RFC3339)),
			fullHdr("k-adm-exp-ip"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("set admin full_ip: %d %s", resp.StatusCode, string(body))
		}
		admRev++

		// Jump to EXACT boundary `now == admUseExp` with NO intermediate lookup, then re-grant use!
		env.setNow(admUseExp)
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":%d}`, a06AdminUID, admRev),
			fullHdr("k-adm-regrant-at-boundary"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("re-grant admin use at exact boundary: %d %s", resp.StatusCode, string(body))
		}
		if mustDecodeMap(t, body)["reason_code"] != "regranted_use_and_cleared_stale_full_ip" {
			t.Fatalf("expected stale full_ip cleared at exact UTC boundary, got %s", string(body))
		}
		// AdminFullIPExempt=false -> DecideFullIP MUST deny; admin grant & private rules MUST remain intact!
		if dec := ta.DecideFullIP(ctx, dmReqFor(9007199254740999), admUseExp); dec.Allowed {
			t.Fatalf("admin without exemption must be denied full_ip after exact-boundary use expiry re-grant: %+v", dec)
		}
		admSt, err := env.st.LookupTelegramGrantState(ctx, env.keys, 9007199254740999, admUseExp)
		if err != nil || !admSt.Admin.Effective || !admSt.EffectiveUse || admSt.FullIP.Enabled || admSt.EffectiveFullIP {
			t.Fatalf("expected admin intact, use active, full_ip disabled: state=%+v err=%v", admSt, err)
		}
		rules, err := env.st.ListActivePrivateRulesByOwner(ctx, env.keys, admSt.IdentityID)
		if err != nil || len(rules) != 1 {
			t.Fatalf("expected admin private rule intact, rules=%+v err=%v", rules, err)
		}

		// Part C: Setting `use` to an already-past expires_at while full_ip is active clears full_ip immediately!
		const pastUIDStr = "9007199254741103"
		const pastUIDInt int64 = 9007199254741103
		env.setNow(t0)
		resp, _ = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0}`, pastUIDStr), fullHdr("k-past-1"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("past case grant use: %d", resp.StatusCode)
		}
		resp, _ = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, pastUIDStr), fullHdr("k-past-2"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("past case grant full_ip: %d", resp.StatusCode)
		}
		resp, body = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":2,"expires_at":%q}`, pastUIDStr, t0.Add(-1*time.Minute).Format(time.RFC3339)),
			fullHdr("k-past-3"))
		if resp.StatusCode != http.StatusOK || mustDecodeMap(t, body)["reason_code"] != "granted_use_and_cleared_full_ip" {
			t.Fatalf("setting already-expired use must clear active full_ip: %d %s", resp.StatusCode, string(body))
		}
		resp, _ = env.doReq(http.MethodPost, "/management/v1/grants/change",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":3}`, pastUIDStr), fullHdr("k-past-4"))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("re-grant after past expiry: %d", resp.StatusCode)
		}
		if dec := ta.DecideFullIP(ctx, dmReqFor(pastUIDInt), t0); dec.Allowed {
			t.Fatalf("past-expiry use + re-grant must not resurrect full_ip: %+v", dec)
		}
	})
}

func TestR01LockWaitCrossExpiryAndInValidityRenewalHTTP(t *testing.T) {
	ctx := context.Background()

	newRealClockHTTP := func(t *testing.T) (st *store.Store, keys *store.CryptoKeyRing, ta *access.TelegramAuthorizer, armEnter func() <-chan struct{}, post func(path, idem, body string) (*http.Response, []byte)) {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "private", "r01-lockwait-http.db")
		t.Setenv("TEST_LW_HTTP_DATA_KEY", newRandomBase64Key(t))
		t.Setenv("TEST_LW_HTTP_INDEX_KEY", newRandomBase64Key(t))
		t.Setenv("TEST_LW_HTTP_TOK", "synth-lw-http-token-001")
		var err error
		keys, err = store.LoadCryptoKeyRingFromEnv("TEST_LW_HTTP_DATA_KEY", "TEST_LW_HTTP_INDEX_KEY")
		if err != nil {
			t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
		}
		st, err = store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if err := st.EnsureIdentityKeyMetadata(ctx, keys, store.DBPurposeTrialMigration); err != nil {
			t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
		}
		ta, err = access.NewTelegramAuthorizer(st, keys, access.TelegramPolicy{
			AllowedBackends:       []string{"east"},
			AllowedModes:          []string{"ping"},
			MaxConcurrency:        1,
			MaxQueueDepth:         4,
			MaxNodesPerTask:       20,
			DailyNodeUnitLimit:    100,
			DailyWorkLimit:        200,
			AdminFullIPExempt:     false,
			AllowedFullIPCommands: []string{"topo"},
		})
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer: %v", err)
		}
		auth, err := NewAuthorizer([]CallerConfig{{
			ID:       "portal-lw",
			TokenEnv: "TEST_LW_HTTP_TOK",
			Scopes:   []string{ScopeGrantsLookup, ScopeGrantsChangeUse, ScopeGrantsChangeFullIP, ScopeGrantsReceipt},
		}}, nil)
		if err != nil {
			t.Fatalf("NewAuthorizer: %v", err)
		}
		// Production configuration: Now is nil -> server MUST NOT fix evaluation time before write lock!
		srv := NewServer(Options{Store: st, Keys: keys, Authorizer: auth})
		var enterMu sync.Mutex
		var enterCh chan struct{}
		armEnter = func() <-chan struct{} {
			ch := make(chan struct{})
			enterMu.Lock()
			enterCh = ch
			enterMu.Unlock()
			return ch
		}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			enterMu.Lock()
			ch := enterCh
			enterCh = nil
			enterMu.Unlock()
			if ch != nil {
				close(ch)
			}
			srv.ServeHTTP(w, r)
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		hs := &http.Server{Handler: handler}
		go func() { _ = hs.Serve(ln) }()
		t.Cleanup(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = hs.Shutdown(shutCtx)
			cancel()
		})
		baseURL := "http://" + ln.Addr().String()
		post = func(path, idem, body string) (*http.Response, []byte) {
			req, err := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(body))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer synth-lw-http-token-001")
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
			return resp, b
		}
		return st, keys, ta, armEnter, post
	}

	holdWriteLock := func(t *testing.T, st *store.Store, keys *store.CryptoKeyRing, blockerUID int64, idemKey string) func() {
		t.Helper()
		locked := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := st.ChangeTelegramGrant(ctx, keys, store.GrantChangeInput{
				CallerID:         "lock-blocker",
				IdempotencyKey:   idemKey,
				TelegramUID:      blockerUID,
				Permission:       store.PermissionUse,
				Enabled:          true,
				ExpectedRevision: 0,
				CommitHook: func(tx *sql.Tx) error {
					close(locked)
					<-release
					return tx.Commit()
				},
			})
			done <- err
		}()
		<-locked
		return func() {
			close(release)
			if err := <-done; err != nil {
				t.Fatalf("lock-blocker tx failed: %v", err)
			}
		}
	}

	dmReq := func(uid int64) access.FullIPRequest {
		return access.FullIPRequest{
			Actor: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorPersonal,
				UserID:   uid,
				ChatID:   uid,
				ChatType: access.ChatPrivate,
			},
			RawCommand: "/topo",
		}
	}

	// Scenario 1: Queued `use` renewal enters BEFORE expiry, write lock releases AFTER expiry -> clears stale full_ip!
	t.Run("http_queued_use_renewal_crosses_expiry_clears_full_ip", func(t *testing.T) {
		st, keys, ta, armEnter, post := newRealClockHTTP(t)
		const uidStr = "9007199254744001"
		const uidInt int64 = 9007199254744001

		useExp := time.Now().UTC().Add(650 * time.Millisecond).Truncate(time.Millisecond)
		resp, body := post("/management/v1/grants/change", "lw-http-1-use",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":%q}`, uidStr, useExp.Format(time.RFC3339Nano)))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed use: %d %s", resp.StatusCode, string(body))
		}
		resp, body = post("/management/v1/grants/change", "lw-http-1-ip",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, uidStr))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed full_ip: %d %s", resp.StatusCode, string(body))
		}

		// Acquire write lock well before expiry.
		release := holdWriteLock(t, st, keys, 9007199254744091, "lw-http-1-blocker")
		enteredCh := armEnter()

		type httpRes struct {
			status int
			body   []byte
		}
		resCh := make(chan httpRes, 1)
		go func() {
			r, b := post("/management/v1/grants/change", "lw-http-1-regrant",
				fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":2}`, uidStr))
			resCh <- httpRes{r.StatusCode, b}
		}()

		// Confirm the HTTP request genuinely entered the server handler strictly BEFORE useExp!
		<-enteredCh
		if !time.Now().UTC().Before(useExp) {
			release()
			t.Fatalf("HTTP request entered handler after useExp; cannot validate pre-expiry queue wait")
		}
		// Keep write lock held until strictly past useExp (+180ms), then release!
		time.Sleep(time.Until(useExp) + 180*time.Millisecond)
		release()

		got := <-resCh
		if got.status != http.StatusOK {
			t.Fatalf("queued use re-grant failed: %d %s", got.status, string(got.body))
		}
		m := mustDecodeMap(t, got.body)
		if m["changed"] != true || m["revision"] != float64(3) || m["reason_code"] != "regranted_use_and_cleared_stale_full_ip" {
			t.Fatalf("expected stale full_ip cleared after lock-wait cross-expiry, got %s", string(got.body))
		}
		resp, body = post("/management/v1/grants/lookup", "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
		lu := mustDecodeMap(t, body)
		fullIPMap := lu["full_ip"].(map[string]any)
		if lu["effective_use"] != true || lu["effective_full_ip"] != false || fullIPMap["enabled"] != false {
			t.Fatalf("lookup must show full_ip cleared: %s", string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReq(uidInt), time.Now().UTC()); dec.Allowed {
			t.Fatalf("DecideFullIP must deny after lock-wait cross-expiry re-grant: %+v", dec)
		}
	})

	// Scenario 2: Queued standalone `full_ip=true` enters BEFORE `use` expiry, write lock releases AFTER expiry -> 422!
	t.Run("http_queued_full_ip_grant_crosses_use_expiry_returns_422", func(t *testing.T) {
		st, keys, ta, armEnter, post := newRealClockHTTP(t)
		const uidStr = "9007199254744002"
		const uidInt int64 = 9007199254744002

		useExp := time.Now().UTC().Add(650 * time.Millisecond).Truncate(time.Millisecond)
		resp, body := post("/management/v1/grants/change", "lw-http-2-use",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":%q}`, uidStr, useExp.Format(time.RFC3339Nano)))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed use: %d %s", resp.StatusCode, string(body))
		}

		release := holdWriteLock(t, st, keys, 9007199254744092, "lw-http-2-blocker")
		enteredCh := armEnter()

		type httpRes struct {
			status int
			body   []byte
		}
		resCh := make(chan httpRes, 1)
		go func() {
			r, b := post("/management/v1/grants/change", "lw-http-2-ip",
				fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1}`, uidStr))
			resCh <- httpRes{r.StatusCode, b}
		}()

		<-enteredCh
		if !time.Now().UTC().Before(useExp) {
			release()
			t.Fatalf("HTTP full_ip request entered handler after useExp")
		}
		time.Sleep(time.Until(useExp) + 180*time.Millisecond)
		release()

		got := <-resCh
		if got.status != http.StatusUnprocessableEntity || errCodeOf(t, got.body) != "use_required_for_full_ip" {
			t.Fatalf("queued full_ip across use expiry must return 422 use_required_for_full_ip, got %d %s", got.status, string(got.body))
		}
		resp, body = post("/management/v1/grants/lookup", "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
		lu := mustDecodeMap(t, body)
		fullIPMap := lu["full_ip"].(map[string]any)
		if lu["revision"] != float64(1) || fullIPMap["enabled"] != false || lu["effective_full_ip"] != false {
			t.Fatalf("422 rejected full_ip must not mutate state: %s", string(body))
		}
		resp, body = post("/management/v1/grants/receipt", "lw-http-2-ip", "")
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("422 rejected full_ip must not persist receipt, got %d %s", resp.StatusCode, string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReq(uidInt), time.Now().UTC()); dec.Allowed {
			t.Fatalf("DecideFullIP must deny after 422 rejected full_ip: %+v", dec)
		}
	})

	// Scenario 3: Queued `use` renewal waits for write lock but executes strictly WITHIN validity -> preserves active full_ip!
	t.Run("http_queued_use_renewal_within_validity_preserves_full_ip", func(t *testing.T) {
		st, keys, ta, armEnter, post := newRealClockHTTP(t)
		const uidStr = "9007199254744003"
		const uidInt int64 = 9007199254744003

		useExp := time.Now().UTC().Add(10 * time.Second).Truncate(time.Millisecond)
		fullIPExp := time.Now().UTC().Add(5 * time.Second).Truncate(time.Millisecond)
		newUseExp := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Millisecond)

		resp, body := post("/management/v1/grants/change", "lw-http-3-use",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":0,"expires_at":%q}`, uidStr, useExp.Format(time.RFC3339Nano)))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed use: %d %s", resp.StatusCode, string(body))
		}
		resp, body = post("/management/v1/grants/change", "lw-http-3-ip",
			fmt.Sprintf(`{"telegram_uid":%q,"permission":"full_ip","enabled":true,"expected_revision":1,"expires_at":%q}`, uidStr, fullIPExp.Format(time.RFC3339Nano)))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed full_ip: %d %s", resp.StatusCode, string(body))
		}

		release := holdWriteLock(t, st, keys, 9007199254744093, "lw-http-3-blocker")
		enteredCh := armEnter()

		type httpRes struct {
			status int
			body   []byte
		}
		resCh := make(chan httpRes, 1)
		go func() {
			r, b := post("/management/v1/grants/change", "lw-http-3-renew",
				fmt.Sprintf(`{"telegram_uid":%q,"permission":"use","enabled":true,"expected_revision":2,"expires_at":%q}`, uidStr, newUseExp.Format(time.RFC3339Nano)))
			resCh <- httpRes{r.StatusCode, b}
		}()

		<-enteredCh
		time.Sleep(120 * time.Millisecond)
		release()

		got := <-resCh
		if got.status != http.StatusOK {
			t.Fatalf("in-validity queued renewal failed: %d %s", got.status, string(got.body))
		}
		m := mustDecodeMap(t, got.body)
		if m["changed"] != true || m["revision"] != float64(3) || m["reason_code"] != "renewed_use" {
			t.Fatalf("expected renewed_use within validity, got %s", string(got.body))
		}
		resp, body = post("/management/v1/grants/lookup", "", fmt.Sprintf(`{"telegram_uid":%q}`, uidStr))
		lu := mustDecodeMap(t, body)
		fullIPMap := lu["full_ip"].(map[string]any)
		if lu["effective_use"] != true || lu["effective_full_ip"] != true || fullIPMap["enabled"] != true || fullIPMap["expires_at"] != fullIPExp.Format(time.RFC3339Nano) {
			t.Fatalf("in-validity renewal must preserve active full_ip and its original expires_at: %s", string(body))
		}
		if dec := ta.DecideFullIP(ctx, dmReq(uidInt), time.Now().UTC()); !dec.Allowed {
			t.Fatalf("DecideFullIP must stay allowed after in-validity renewal: %+v", dec)
		}
	})
}
