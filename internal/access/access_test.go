package access

import (
	"errors"
	"testing"
)

func TestAuthorizerEnvLoadingAuthAndIsolation(t *testing.T) {
	t.Setenv("TEST_P1_TOK", "token-alpha-secret")
	t.Setenv("TEST_P2_TOK", "token-beta-secret")

	t.Run("missing token_env fails startup", func(t *testing.T) {
		_, err := NewAuthorizer([]PrincipalConfig{
			{ID: "p1", TokenEnv: "TEST_UNSET_PRINCIPAL_TOKEN"},
		})
		if err == nil {
			t.Fatal("expected error for unset token_env")
		}
	})

	t.Run("duplicate token fails startup", func(t *testing.T) {
		_, err := NewAuthorizer([]PrincipalConfig{
			{ID: "p1", TokenEnv: "TEST_P1_TOK"},
			{ID: "p2", TokenEnv: "TEST_P1_TOK"},
		})
		if err == nil {
			t.Fatal("expected error for duplicate Bearer token")
		}
	})

	t.Run("Bearer auth maps to stable principal and enforces allowlists", func(t *testing.T) {
		auth, err := NewAuthorizer([]PrincipalConfig{
			{
				ID:                 "alice",
				Role:               "user",
				TokenEnv:           "TEST_P1_TOK",
				AllowedBackends:    []string{"east"},
				AllowedModes:       []string{"ping"},
				MaxConcurrency:     1,
				MaxQueueDepth:      2,
				DailyNodeUnitLimit: 10,
			},
			{
				ID:                 "bob",
				Role:               "admin",
				TokenEnv:           "TEST_P2_TOK",
				AllowedBackends:    []string{"east", "west"},
				AllowedModes:       []string{"ping", "speed"},
				MaxConcurrency:     2,
				DailyNodeUnitLimit: 100,
				DailyWorkLimit:     500,
			},
		})
		if err != nil {
			t.Fatalf("NewAuthorizer: %v", err)
		}

		p, err := auth.AuthenticateBearer("Bearer token-alpha-secret")
		if err != nil || p.ID != "alice" {
			t.Fatalf("expected alice, got p=%+v err=%v", p, err)
		}
		if !p.CanAccessBackend("east") || p.CanAccessBackend("west") {
			t.Fatalf("backend allowlist mismatch for alice")
		}
		if !p.CanUseMode("ping") || p.CanUseMode("speed") {
			t.Fatalf("mode allowlist mismatch for alice")
		}

		// Reject empty/invalid/non-Bearer credentials.
		for _, bad := range []string{"", "Basic abc", "Bearer ", "Bearer wrong-token"} {
			if _, err := auth.AuthenticateBearer(bad); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("expected ErrUnauthenticated for %q, got %v", bad, err)
			}
		}
	})
}
