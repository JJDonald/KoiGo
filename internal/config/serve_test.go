package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestParseServeConfigValidationAndDefaults(t *testing.T) {
	t.Setenv("SERVE_HMAC", "0123456789abcdef-hmac-secret")
	t.Setenv("SERVE_BACKEND_TOKEN", "backend-secret-token")
	t.Setenv("SERVE_ALICE_TOKEN", "alice-bearer-token")

	validYAML := `
db_path: data/koigo.db
hmac_secret_env: SERVE_HMAC
principals:
  - id: alice
    role: user
    token_env: SERVE_ALICE_TOKEN
    allowed_backends: ["east"]
    allowed_modes: ["ping"]
backends:
  - id: east
    name: East
    address: ws://127.0.0.1:9999/ws
    token_env: SERVE_BACKEND_TOKEN
    allowed_modes: ["ping"]
`
	baseDir := t.TempDir()
	cfg, err := ParseServeConfig([]byte(validYAML), baseDir)
	if err != nil {
		t.Fatalf("valid serve config failed: %v", err)
	}
	if cfg.Listen != DefaultServeListen {
		t.Fatalf("default listen = %q, want %q", cfg.Listen, DefaultServeListen)
	}
	wantDB := filepath.Join(baseDir, "data", "koigo.db")
	if cfg.DBPath != wantDB {
		t.Fatalf("db_path = %q, want %q", cfg.DBPath, wantDB)
	}
	if cfg.HealthEnabled {
		t.Fatalf("health check must be disabled by default")
	}
	if cfg.SubscriptionImport.Enabled || cfg.SubStore.Enabled {
		t.Fatalf("P1 importers must be disabled by default")
	}
	if len(cfg.Backends) != 1 || cfg.Backends[0].Endpoint.TLS {
		t.Fatalf("ws:// backend should default TLS=false: %+v", cfg.Backends)
	}

	// Missing hmac_secret_env must fail.
	_, err = ParseServeConfig([]byte(`
db_path: koigo.db
backends:
  - id: east
    address: ws://127.0.0.1:9999/ws
    token_env: SERVE_BACKEND_TOKEN
`), baseDir)
	if err == nil || !strings.Contains(err.Error(), "hmac_secret_env") {
		t.Fatalf("expected hmac_secret_env error, got %v", err)
	}

	// Short HMAC secret must fail.
	t.Setenv("SHORT_HMAC", "too-short")
	_, err = ParseServeConfig([]byte(`
db_path: koigo.db
hmac_secret_env: SHORT_HMAC
backends:
  - id: east
    address: ws://127.0.0.1:9999/ws
    token_env: SERVE_BACKEND_TOKEN
`), baseDir)
	if err == nil || !strings.Contains(err.Error(), "shorter than 16") {
		t.Fatalf("expected short hmac error, got %v", err)
	}

	// Unknown field must fail (KnownFields(true)).
	_, err = ParseServeConfig([]byte(`
db_path: koigo.db
hmac_secret_env: SERVE_HMAC
unknown_top_level: true
backends:
  - id: east
    address: ws://127.0.0.1:9999/ws
    token_env: SERVE_BACKEND_TOKEN
`), baseDir)
	if err == nil {
		t.Fatalf("unknown field in serve config must fail")
	}

	// Unset substore.auth_token_env when substore enabled must fail.
	_, err = ParseServeConfig([]byte(`
db_path: koigo.db
hmac_secret_env: SERVE_HMAC
substore:
  enabled: true
  base_url: https://substore.example.invalid
  auth_token_env: UNSET_SUBSTORE_TOKEN_ENV
backends:
  - id: east
    address: ws://127.0.0.1:9999/ws
    token_env: SERVE_BACKEND_TOKEN
`), baseDir)
	if err == nil || !strings.Contains(err.Error(), "UNSET_SUBSTORE_TOKEN_ENV") {
		t.Fatalf("expected unset substore token error, got %v", err)
	}
}
