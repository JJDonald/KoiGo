package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestM14SyntheticServeExampleDefaultOffAndStrictEnabled(t *testing.T) {
	examplePath := filepath.Join("..", "..", "examples", "serve-telegram-m14.synthetic.yaml")
	rawBytes, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read %s: %v", examplePath, err)
	}

	// Default-off mode must load WITHOUT any Telegram token or encryption key env vars.
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m14-example-hmac-secret-1234567890")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m14-example-api-demo-token-1234")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "m14-example-bea-token")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "m14-example-beb-token")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "m14-example-behidden-token")

	cfgOff, err := LoadServeFile(examplePath)
	if err != nil {
		t.Fatalf("LoadServeFile(m14 default-off) failed: %v", err)
	}
	if cfgOff.Telegram.Enabled {
		t.Fatalf("expected examples/serve-telegram-m14.synthetic.yaml telegram.enabled=false by default")
	}
	if cfgOff.Management.Enabled {
		t.Fatalf("expected management.enabled=false by default")
	}

	t.Setenv("KOIGO_TEST_BOT_TOKEN", "900000001:SYNTH_M14_EXAMPLE_BOT_TOKEN_TEST")
	t.Setenv("KOIGO_TEST_DATA_KEY", m13TestRandomB64Key32(t))
	t.Setenv("KOIGO_TEST_INDEX_KEY", m13TestRandomB64Key32(t))

	enabledYAML := strings.Replace(string(rawBytes), "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	cfgOn, err := ParseServeConfig([]byte(enabledYAML), filepath.Dir(examplePath))
	if err != nil {
		t.Fatalf("ParseServeConfig(m14 enabled) failed: %v", err)
	}
	if !cfgOn.Telegram.Enabled {
		t.Fatalf("expected telegram.enabled=true")
	}
	rl := cfgOn.Telegram.Policy.RenderLimits
	if rl.FontPath != "fonts/NotoSansSC-Regular.otf" || rl.PhotoMaxDimension != 4000 ||
		rl.MaxEncodedBytes != 20971520 || rl.SpeedUnit != "decimal_mbps" || rl.Timezone != "UTC" {
		t.Fatalf("unexpected M14 render_limits: %+v", rl)
	}
}
