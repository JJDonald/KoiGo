package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/migrate"
)

func TestCLIMigrateCheckModesExitCodesAndSanitization(t *testing.T) {
	dir := t.TempDir()
	okFile := filepath.Join(dir, "ok.yaml")
	if err := os.WriteFile(okFile, []byte("log-level: info\nadmin:\n  - 10001\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("default text mode exit 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"migrate", "check", "--config", okFile}, &stdout, &stderr)
		if code != migrate.ExitOK {
			t.Fatalf("expected exit 0, got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr, got %q", stderr.String())
		}
		if !strings.Contains(stdout.String(), "Status: ok") {
			t.Fatalf("unexpected text output: %s", stdout.String())
		}
	})

	t.Run("json mode outputs single valid JSON document", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"migrate", "check", "--config", okFile, "--format", "json"}, &stdout, &stderr)
		if code != migrate.ExitOK {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr, got %q", stderr.String())
		}
		dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
		var rep migrate.Report
		if err := dec.Decode(&rep); err != nil {
			t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout.String())
		}
		if dec.More() {
			t.Fatalf("expected single JSON document on stdout")
		}
		if rep.SchemaVersion != 1 || rep.Status != migrate.StatusOK {
			t.Fatalf("unexpected report: %+v", rep)
		}
	})

	t.Run("json mode error on unreadable file with secret path leaks nothing", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		secretPath := filepath.Join(dir, "NONEXISTENT_SECRET_PATH_XYZ99.yaml")
		code := runMain(context.Background(), []string{"migrate", "check", "--config", secretPath, "--format", "json"}, &stdout, &stderr)
		if code != migrate.ExitError {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected empty stderr in json error mode, got %q", stderr.String())
		}
		if strings.Contains(stdout.String(), "NONEXISTENT_SECRET_PATH_XYZ99") || strings.Contains(stderr.String(), "NONEXISTENT_SECRET_PATH_XYZ99") {
			t.Fatalf("secret file path leaked")
		}
		var rep migrate.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("error output is not valid JSON: %v\n%s", err, stdout.String())
		}
		if rep.Status != migrate.StatusError {
			t.Fatalf("expected status=error, got %s", rep.Status)
		}
	})

	t.Run("missing --config exits 1 and honors json format", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"migrate", "check", "--format=json"}, &stdout, &stderr)
		if code != migrate.ExitError {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var rep migrate.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("expected JSON error report, got: %s", stdout.String())
		}
		if rep.Status != migrate.StatusError {
			t.Fatalf("expected status=error, got %s", rep.Status)
		}
	})

	t.Run("unknown flag containing secret marker never echoes flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runMain(context.Background(), []string{"migrate", "check", "--format", "json", "--SECRET_FLAG_MARKER=1"}, &stdout, &stderr)
		if code != migrate.ExitError {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if strings.Contains(stdout.String(), "SECRET_FLAG_MARKER") || strings.Contains(stderr.String(), "SECRET_FLAG_MARKER") {
			t.Fatalf("unknown flag leaked into output")
		}
	})

	t.Run("synthetic ok and blocked examples exit 0 and 2 deterministically in text and json", func(t *testing.T) {
		okPath := filepath.Join("..", "..", "examples", "koipy-check-ok.synthetic.yaml")
		blockedPath := filepath.Join("..", "..", "examples", "koipy-check-blocked.synthetic.yaml")

		for _, tc := range []struct {
			name     string
			path     string
			wantCode int
			wantStat migrate.ReportStatus
		}{
			{"ok", okPath, migrate.ExitOK, migrate.StatusOK},
			{"blocked", blockedPath, migrate.ExitBlocked, migrate.StatusBlocked},
		} {
			for _, format := range []string{"text", "json"} {
				var out1, err1, out2, err2 bytes.Buffer
				c1 := runMain(context.Background(), []string{"migrate", "check", "--config", tc.path, "--format", format}, &out1, &err1)
				c2 := runMain(context.Background(), []string{"migrate", "check", "--config", tc.path, "--format", format}, &out2, &err2)
				if c1 != tc.wantCode || c2 != tc.wantCode {
					t.Fatalf("%s/%s exit codes = (%d, %d), want %d\nstdout=%s", tc.name, format, c1, c2, tc.wantCode, out1.String())
				}
				if err1.Len() != 0 || err2.Len() != 0 {
					t.Fatalf("%s/%s expected empty stderr, got %q", tc.name, format, err1.String())
				}
				if out1.String() != out2.String() {
					t.Fatalf("%s/%s output not deterministic", tc.name, format)
				}
				if format == "json" {
					var rep migrate.Report
					if err := json.Unmarshal(out1.Bytes(), &rep); err != nil {
						t.Fatalf("%s/json invalid JSON: %v", tc.name, err)
					}
					if rep.Status != tc.wantStat || rep.SchemaVersion != 1 {
						t.Fatalf("%s/json unexpected report header: status=%s schema=%d", tc.name, rep.Status, rep.SchemaVersion)
					}
				}
			}
		}
	})

	t.Run("malformed and duplicate-key YAML with secret markers leak zero secrets in text and json and stderr", func(t *testing.T) {
		badYAML := filepath.Join(dir, "bad-SECRET_ERR_FILE_1.yaml")
		if err := os.WriteFile(badYAML, []byte("admin:\n  - [SECRET_BAD_LINE_TOKEN_2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dupYAML := filepath.Join(dir, "dup-SECRET_ERR_FILE_3.yaml")
		if err := os.WriteFile(dupYAML, []byte("SECRET_DUP_KEY_4: a\nSECRET_DUP_KEY_4: b\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		secrets := []string{"SECRET_ERR_FILE_1", "SECRET_BAD_LINE_TOKEN_2", "SECRET_ERR_FILE_3", "SECRET_DUP_KEY_4"}
		for _, p := range []string{badYAML, dupYAML} {
			for _, format := range []string{"text", "json"} {
				var stdout, stderr bytes.Buffer
				code := runMain(context.Background(), []string{"migrate", "check", "--config", p, "--format", format}, &stdout, &stderr)
				if code != migrate.ExitError {
					t.Fatalf("expected exit 1 for %s (%s), got %d", p, format, code)
				}
				for _, s := range secrets {
					if strings.Contains(stdout.String(), s) || strings.Contains(stderr.String(), s) {
						t.Fatalf("leaked error secret %q in %s mode", s, format)
					}
				}
			}
		}
	})
}
