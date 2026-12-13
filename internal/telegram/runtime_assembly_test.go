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
