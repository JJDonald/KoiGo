package telegram

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/migrate"
)

func randomKey32B64(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf[:])
}

func TestRuntimeAlignmentAndPolicyAssemblyFromM13Examples(t *testing.T) {
	koipyPath := filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml")
	servePath := filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml")

	// 1. Koipy M13 synthetic YAML must pass migrate.Check with 0 blockers and 0 unknown fields.
	chkRep, chkCode := migrate.Check(migrate.Options{ConfigPath: koipyPath})
	if chkCode != migrate.ExitOK || chkRep.Status != migrate.StatusOK {
		t.Fatalf("migrate.Check(%s) failed: code=%d status=%s findings=%+v", koipyPath, chkCode, chkRep.Status, chkRep.Findings)
	}
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath})
	if err != nil {
		t.Fatalf("LoadStaticCatalog(%s) failed: %v", koipyPath, err)
	}

	// 2. Formal serve config loads strictly and passes ValidateRuntimeAlignment with 0 blockers.
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m13-align-hmac-secret-1234567890")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m13-align-api-demo-token")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "m13-align-bea-token")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "m13-align-beb-token")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "m13-align-behidden-token")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", "900000001:SYNTH_M13_ALIGN_BOT_TOKEN")
	t.Setenv("KOIGO_TEST_DATA_KEY", randomKey32B64(t))
	t.Setenv("KOIGO_TEST_INDEX_KEY", randomKey32B64(t))

	rawServe, err := os.ReadFile(servePath)
	if err != nil {
		t.Fatal(err)
	}
	enabledServe := strings.Replace(string(rawServe), "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	cfg, err := config.ParseServeConfig([]byte(enabledServe), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig failed: %v", err)
	}

	diags, err := ValidateRuntimeAlignment(cfg, catalog)
	if err != nil {
		t.Fatalf("ValidateRuntimeAlignment failed unexpectedly: %v (diags=%+v)", err, diags)
	}
	foundLocalNotice := false
	for _, d := range diags {
		if d.Code == "template_local_backend_unmapped" {
			foundLocalNotice = true
		}
	}
	if !foundLocalNotice {
		t.Fatalf("expected template_local_backend_unmapped info diagnostic for LocalTemplate, got %+v", diags)
	}

	// Verify Invoker is NEVER auto-replaced by ExpectedBotID.
	for _, b := range cfg.Backends {
		if b.Invoker != "100001" {
			t.Fatalf("backend %s invoker=%q, want preserved \"100001\"", b.ID, b.Invoker)
		}
	}

	// Verify AdmitPolicy and SubconverterPolicy built strictly from formal serve config.
	admitPol := BuildAdmitPolicy(cfg)
	if len(admitPol.ApprovedDownloadURLs) != 4 || len(admitPol.ApprovedPingURLs) != 1 || admitPol.AllowDynamicAll {
		t.Fatalf("unexpected AdmitPolicy built from formal config: %+v", admitPol)
	}
	subCvtPol := BuildSubconverterPolicy(cfg, catalog)
	if subCvtPol.Enabled || subCvtPol.AllowForwardPrivateURL {
		t.Fatalf("expected external subconverter disabled by default: %+v", subCvtPol)
	}

	// 3. API version conflict MUST return ErrRuntimeAlignmentConflict (no silent fallback!).
	conflictYAML := strings.Replace(enabledServe, "api_version: 1", "api_version: 2", 1)
	cfgConflict, err := config.ParseServeConfig([]byte(conflictYAML), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(conflict) failed: %v", err)
	}
	cDiags, cErr := ValidateRuntimeAlignment(cfgConflict, catalog)
	if !errors.Is(cErr, ErrRuntimeAlignmentConflict) {
		t.Fatalf("expected ErrRuntimeAlignmentConflict on API version mismatch, got %v (diags=%+v)", cErr, cDiags)
	}

	// 4. Explicit fixed_download_url=false contradicting static catalog fixed URL MUST return ErrRuntimeAlignmentConflict.
	fixedConflictYAML := strings.Replace(enabledServe, "fixed_download_url: true", "fixed_download_url: false", 1)
	cfgFixed, err := config.ParseServeConfig([]byte(fixedConflictYAML), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(fixed conflict) failed: %v", err)
	}
	fDiags, fErr := ValidateRuntimeAlignment(cfgFixed, catalog)
	if !errors.Is(fErr, ErrRuntimeAlignmentConflict) {
		t.Fatalf("expected ErrRuntimeAlignmentConflict on fixed_download_url conflict, got %v (diags=%+v)", fErr, fDiags)
	}
}

func TestV034_R01_RuntimeAlignmentInvokerTLSSkipVerifyDiagnostics(t *testing.T) {
	koipyPath := filepath.Join("..", "..", "examples", "koipy-m14-bot.synthetic.yaml")
	servePath := filepath.Join("..", "..", "examples", "serve-telegram-m14.synthetic.yaml")

	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "v034-r01-hmac-secret-0123456789")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "v034-r01-api-demo-token")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "v034-r01-bea-token")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "v034-r01-beb-token")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "v034-r01-beh-token")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", "900000001:SYNTH_V034_R01_BOT_TOKEN")
	t.Setenv("KOIGO_TEST_DATA_KEY", randomKey32B64(t))
	t.Setenv("KOIGO_TEST_INDEX_KEY", randomKey32B64(t))

	rawKoipy, err := os.ReadFile(koipyPath)
	if err != nil {
		t.Fatal(err)
	}
	rawServe, err := os.ReadFile(servePath)
	if err != nil {
		t.Fatal(err)
	}
	baseServe := strings.Replace(string(rawServe), "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	baseServe = strings.Replace(baseServe, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)

	findDiag := func(diags []RuntimeDiagnostic, code, bid string) (RuntimeDiagnostic, bool) {
		for _, d := range diags {
			if d.Code == code && d.BackendID == bid {
				return d, true
			}
		}
		return RuntimeDiagnostic{}, false
	}

	assertNoSecretLeak := func(t *testing.T, diags []RuntimeDiagnostic, forbidden ...string) {
		t.Helper()
		for _, d := range diags {
			for _, bad := range forbidden {
				if bad != "" && strings.Contains(d.Message, bad) {
					t.Fatalf("diagnostic %s leaked forbidden value %q in message %q", d.Code, bad, d.Message)
				}
			}
		}
	}

	baseCatalog, err := migrate.LoadStaticCatalogBytes(rawKoipy, "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes(base): %v", err)
	}
	baseCfg, err := config.ParseServeConfig([]byte(baseServe), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(base): %v", err)
	}

	// 0. Unmodified M14 baseline MUST pass with zero invoker/tls/skipCertVerify mismatch warnings.
	baseDiags, err := ValidateRuntimeAlignment(baseCfg, baseCatalog)
	if err != nil {
		t.Fatalf("baseline ValidateRuntimeAlignment failed: %v (diags=%+v)", err, baseDiags)
	}
	for _, code := range []string{"backend_invoker_mismatch", "backend_tls_mismatch", "backend_skip_cert_verify_mismatch"} {
		if d, found := findDiag(baseDiags, code, "beA"); found {
			t.Fatalf("baseline should not emit %s on beA, got %+v", code, d)
		}
	}

	// 1. Astra Case 1: serve beA.invoker=100002 vs catalog 100001 -> non-blocking sanitized warning, serve stays authoritative.
	invServe := strings.Replace(baseServe, "    invoker: \"100001\"", "    invoker: \"100002\"", 1)
	cfgInv, err := config.ParseServeConfig([]byte(invServe), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(invoker mismatch): %v", err)
	}
	invDiags, err := ValidateRuntimeAlignment(cfgInv, baseCatalog)
	if err != nil {
		t.Fatalf("invoker mismatch should keep serve authoritative (non-blocking), got err=%v", err)
	}
	dInv, ok := findDiag(invDiags, "backend_invoker_mismatch", "beA")
	if !ok || dInv.Severity != "warning" {
		t.Fatalf("expected warning backend_invoker_mismatch on beA, got diags=%+v", invDiags)
	}
	assertNoSecretLeak(t, invDiags, "100001", "100002", "bea.example.invalid", "v034-r01-bea-token", "SYNTH_V034_R01_BOT_TOKEN")
	if cfgInv.Backends[0].Invoker != "100002" {
		t.Fatalf("serve explicit invoker must stay \"100002\" (never replaced by bot ID), got %q", cfgInv.Backends[0].Invoker)
	}

	// 2. Astra Case 2: catalog beA.tls=false vs serve tls=true -> non-blocking sanitized warning.
	koipyTLSFalse := strings.Replace(string(rawKoipy), "      tls: true", "      tls: false", 1)
	catTLSFalse, err := migrate.LoadStaticCatalogBytes([]byte(koipyTLSFalse), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes(tls=false): %v", err)
	}
	tlsDiags, err := ValidateRuntimeAlignment(baseCfg, catTLSFalse)
	if err != nil {
		t.Fatalf("tls mismatch should keep serve authoritative (non-blocking), got err=%v", err)
	}
	dTLS, ok := findDiag(tlsDiags, "backend_tls_mismatch", "beA")
	if !ok || dTLS.Severity != "warning" {
		t.Fatalf("expected warning backend_tls_mismatch on beA, got diags=%+v", tlsDiags)
	}
	assertNoSecretLeak(t, tlsDiags, "bea.example.invalid", "100001", "v034-r01-bea-token")

	// 3. Astra Case 3: catalog beA.skipCertVerify=true vs serve insecure_skip_verify=false -> non-blocking sanitized warning.
	koipySkipTrue := strings.Replace(string(rawKoipy), "      skipCertVerify: false", "      skipCertVerify: true", 1)
	catSkipTrue, err := migrate.LoadStaticCatalogBytes([]byte(koipySkipTrue), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes(skipCertVerify=true): %v", err)
	}
	skipDiags, err := ValidateRuntimeAlignment(baseCfg, catSkipTrue)
	if err != nil {
		t.Fatalf("skipCertVerify mismatch should keep serve authoritative (non-blocking), got err=%v", err)
	}
	dSkip, ok := findDiag(skipDiags, "backend_skip_cert_verify_mismatch", "beA")
	if !ok || dSkip.Severity != "warning" {
		t.Fatalf("expected warning backend_skip_cert_verify_mismatch on beA, got diags=%+v", skipDiags)
	}
	assertNoSecretLeak(t, skipDiags, "bea.example.invalid", "100001", "v034-r01-bea-token")

	// 4. Reverse direction: serve insecure_skip_verify=true vs catalog skipCertVerify=false -> warning.
	serveSkipTrue := strings.Replace(baseServe, "    tls: true", "    tls: true\n    insecure_skip_verify: true", 1)
	cfgServeSkip, err := config.ParseServeConfig([]byte(serveSkipTrue), filepath.Dir(servePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(serve insecure_skip_verify=true): %v", err)
	}
	revSkipDiags, err := ValidateRuntimeAlignment(cfgServeSkip, baseCatalog)
	if err != nil {
		t.Fatalf("serve insecure_skip_verify mismatch should be non-blocking, got err=%v", err)
	}
	if d, ok := findDiag(revSkipDiags, "backend_skip_cert_verify_mismatch", "beA"); !ok || d.Severity != "warning" {
		t.Fatalf("expected warning backend_skip_cert_verify_mismatch on beA, got diags=%+v", revSkipDiags)
	}

	// 5. Ambiguous catalog TLS (ws:// + tls: true) -> warning backend_tls_catalog_ambiguous.
	koipyTLSAmb := strings.Replace(string(rawKoipy), `      address: "bea.example.invalid:443"`, `      address: "ws://bea.example.invalid:443"`, 1)
	catTLSAmb, err := migrate.LoadStaticCatalogBytes([]byte(koipyTLSAmb), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes(tls ambiguous): %v", err)
	}
	ambDiags, err := ValidateRuntimeAlignment(baseCfg, catTLSAmb)
	if err != nil {
		t.Fatalf("ambiguous catalog TLS should keep serve authoritative, got err=%v", err)
	}
	if d, ok := findDiag(ambDiags, "backend_tls_catalog_ambiguous", "beA"); !ok || d.Severity != "warning" {
		t.Fatalf("expected warning backend_tls_catalog_ambiguous on beA, got diags=%+v", ambDiags)
	}

	// 6. Non-explicit catalog invoker (derived_bot) -> info backend_invoker_catalog_non_explicit (never derives bot token).
	koipyNoInv := strings.Replace(string(rawKoipy), "      invoker: \"100001\"\n", "", 1)
	koipyNoInv = strings.Replace(koipyNoInv, "      invoker: \"100001\"\r\n", "", 1)
	catNoInv, err := migrate.LoadStaticCatalogBytes([]byte(koipyNoInv), "")
	if err != nil {
		t.Fatalf("LoadStaticCatalogBytes(no invoker): %v", err)
	}
	noInvDiags, err := ValidateRuntimeAlignment(baseCfg, catNoInv)
	if err != nil {
		t.Fatalf("non-explicit catalog invoker should keep serve explicit invoker authoritative, got err=%v", err)
	}
	if d, ok := findDiag(noInvDiags, "backend_invoker_catalog_non_explicit", "beA"); !ok || d.Severity != "info" {
		t.Fatalf("expected info backend_invoker_catalog_non_explicit on beA, got diags=%+v", noInvDiags)
	}

	// 7. Existing blocking conflicts MUST remain Fail-Closed blockers.
	apiConflict := strings.Replace(baseServe, "    api_version: 1", "    api_version: 2", 1)
	cfgAPI, err := config.ParseServeConfig([]byte(apiConflict), filepath.Dir(servePath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRuntimeAlignment(cfgAPI, baseCatalog); !errors.Is(err, ErrRuntimeAlignmentConflict) {
		t.Fatalf("API version mismatch must still fail closed with ErrRuntimeAlignmentConflict, got %v", err)
	}
	fixedConflict := strings.Replace(baseServe, "    fixed_download_url: true", "    fixed_download_url: false", 1)
	cfgFixed, err := config.ParseServeConfig([]byte(fixedConflict), filepath.Dir(servePath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRuntimeAlignment(cfgFixed, baseCatalog); !errors.Is(err, ErrRuntimeAlignmentConflict) {
		t.Fatalf("fixed_download_url conflict must still fail closed with ErrRuntimeAlignmentConflict, got %v", err)
	}
}
