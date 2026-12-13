package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func m13TestRandomB64Key32(t *testing.T) string {
	t.Helper()
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf[:])
}

func TestM13SyntheticServeExampleDefaultOffAndStrictEnabled(t *testing.T) {
	examplePath := filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml")
	rawBytes, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read %s: %v", examplePath, err)
	}

	// Default-off mode must load WITHOUT any Telegram token or encryption key env vars.
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m13-example-hmac-secret-1234567890")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m13-example-api-demo-token-1234")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "m13-example-bea-token")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "m13-example-beb-token")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "m13-example-behidden-token")

	cfgOff, err := LoadServeFile(examplePath)
	if err != nil {
		t.Fatalf("LoadServeFile(m13 default-off) failed: %v", err)
	}
	if cfgOff.Telegram.Enabled {
		t.Fatalf("expected examples/serve-telegram-m13.synthetic.yaml telegram.enabled=false by default")
	}
	if cfgOff.Management.Enabled {
		t.Fatalf("expected management.enabled=false by default")
	}

	// Enable Telegram in an isolated copy and verify strict loading including M13 default URLs & subconverter bounds.
	t.Setenv("KOIGO_TEST_BOT_TOKEN", "900000001:SYNTH_M13_EXAMPLE_BOT_TOKEN_TEST")
	t.Setenv("KOIGO_TEST_DATA_KEY", m13TestRandomB64Key32(t))
	t.Setenv("KOIGO_TEST_INDEX_KEY", m13TestRandomB64Key32(t))

	enabledYAML := strings.Replace(string(rawBytes), "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	cfgOn, err := ParseServeConfig([]byte(enabledYAML), filepath.Dir(examplePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(m13 enabled) failed: %v", err)
	}
	if !cfgOn.Telegram.Enabled {
		t.Fatalf("expected telegram.enabled=true")
	}
	if cfgOn.Telegram.Policy.DefaultPingURL != "https://ping.example.invalid/generate_204" {
		t.Fatalf("unexpected default_ping_url: %q", cfgOn.Telegram.Policy.DefaultPingURL)
	}
	if cfgOn.Telegram.Policy.DefaultDownloadURL != "https://dl.example.invalid/default-synthetic.bin" {
		t.Fatalf("unexpected default_download_url: %q", cfgOn.Telegram.Policy.DefaultDownloadURL)
	}
	if cfgOn.Telegram.Policy.AllowExternalSubconverter {
		t.Fatalf("expected allow_external_subconverter=false by default")
	}

	// Verify strict rejection of raw numeric Telegram UID in subconverter.allowed_owners.
	badSubCvtYAML := strings.Replace(enabledYAML, "allowed_owners: []", "allowed_owners: [\"9007199254740993\"]", 1)
	if _, err := ParseServeConfig([]byte(badSubCvtYAML), filepath.Dir(examplePath)); err == nil {
		t.Fatalf("expected ParseServeConfig to reject raw numeric UID in telegram.policy.subconverter.allowed_owners")
	}

	// Verify strict rejection of untrusted default_ping_url when trusted_ping_urls is configured.
	badPingYAML := strings.Replace(enabledYAML,
		`default_ping_url: "https://ping.example.invalid/generate_204"`,
		`default_ping_url: "https://untrusted.example.invalid/ping"`, 1)
	if _, err := ParseServeConfig([]byte(badPingYAML), filepath.Dir(examplePath)); err == nil {
		t.Fatalf("expected ParseServeConfig to reject default_ping_url outside trusted_ping_urls")
	}
}
