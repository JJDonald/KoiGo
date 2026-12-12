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
}
