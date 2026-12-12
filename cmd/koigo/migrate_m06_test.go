package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/migrate"
)

func TestCLIMigratePlanAndApplyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "koipy-CLI_SECRET_PATH_99.yaml")
	cfgYAML := `log-level: INFO
admin:
  - 9007199254740993
user:
  - 9007199254740993
  - 9007199254740995
bot:
  inviteGroup:
    - -1002000300040
rules:
  - name: StaticTpl
    script: [TEST_PING_RTT]
  - name: CLI_SECRET_RULE_NAME_77
    url: "https://cli-sub.example.invalid/feed?k=CLI_SECRET_URL_88"
    owner: 9007199254740995
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	dk := make([]byte, 32)
	ik := make([]byte, 32)
	_, _ = rand.Read(dk)
	_, _ = rand.Read(ik)
	dkB64 := base64.StdEncoding.EncodeToString(dk)
	ikB64 := base64.StdEncoding.EncodeToString(ik)
	t.Setenv("KOIGO_CLI_DATA_KEY", dkB64)
	t.Setenv("KOIGO_CLI_INDEX_KEY", ikB64)

	targetDB := filepath.Join(dir, "private", "trial.db")

	// 1. `--force` MUST be rejected with exit 1 and zero raw echo.
	var fOut, fErr bytes.Buffer
	fCode := runMain(context.Background(), []string{
		"migrate", "apply", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY",
		"--expect-plan", "mp1_x", "--force", "--format", "json",
	}, &fOut, &fErr)
	if fCode != migrate.ExitError || fErr.Len() != 0 {
		t.Fatalf("expected --force exit 1 with clean JSON stdout, got code=%d stderr=%q stdout=%s", fCode, fErr.String(), fOut.String())
	}
	var fRep migrate.ApplyReport
	if err := json.Unmarshal(fOut.Bytes(), &fRep); err != nil || fRep.Findings[0].Code != "cli_force_prohibited" {
		t.Fatalf("unexpected --force report: %s err=%v", fOut.String(), err)
	}

	// 2. Passing raw Base64 key instead of env var name MUST fail exit 1 without echoing key!
	var rawOut, rawErr bytes.Buffer
	rawCode := runMain(context.Background(), []string{
		"migrate", "plan", "--config", cfgPath, "--target", targetDB,
		"--key-env", dkB64, "--index-key-env", "KOIGO_CLI_INDEX_KEY", "--format", "json",
	}, &rawOut, &rawErr)
	if rawCode != migrate.ExitError {
		t.Fatalf("expected raw key in --key-env to exit 1, got %d", rawCode)
	}
	if strings.Contains(rawOut.String(), dkB64) || strings.Contains(rawErr.String(), dkB64) {
		t.Fatalf("raw Base64 key leaked into CLI output!")
	}

	// 3. `koigo migrate plan --format json` exits 0, outputs single valid JSON, creates ZERO files.
	var pOut, pErr bytes.Buffer
	pCode := runMain(context.Background(), []string{
		"migrate", "plan", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY", "--format", "json",
	}, &pOut, &pErr)
	if pCode != migrate.ExitOK || pErr.Len() != 0 {
		t.Fatalf("plan failed: code=%d stderr=%q stdout=%s", pCode, pErr.String(), pOut.String())
	}
	if _, err := os.Lstat(filepath.Dir(targetDB)); !os.IsNotExist(err) {
		t.Fatalf("plan must not create private target directory")
	}
	var pRep migrate.PlanReport
	if err := json.Unmarshal(pOut.Bytes(), &pRep); err != nil || pRep.PlanID == "" || pRep.Status != migrate.StatusOK {
		t.Fatalf("invalid plan JSON: err=%v rep=%+v", err, pRep)
	}

	// Text mode plan also works cleanly and leaks zero secrets.
	var pTxtOut, pTxtErr bytes.Buffer
	pTxtCode := runMain(context.Background(), []string{
		"migrate", "plan", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY", "--format", "text",
	}, &pTxtOut, &pTxtErr)
	if pTxtCode != migrate.ExitOK || !strings.Contains(pTxtOut.String(), pRep.PlanID) {
		t.Fatalf("text plan failed: code=%d stdout=%s", pTxtCode, pTxtOut.String())
	}

	// 4. `koigo migrate apply` without --expect-plan -> exit 1.
	var noExpOut, noExpErr bytes.Buffer
	noExpCode := runMain(context.Background(), []string{
		"migrate", "apply", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY", "--format", "json",
	}, &noExpOut, &noExpErr)
	if noExpCode != migrate.ExitError {
		t.Fatalf("expected exit 1 without --expect-plan, got %d", noExpCode)
	}

	// 5. `koigo migrate apply --expect-plan <plan_id> --format json` -> exit 0, replayed=false.
	var aOut, aErr bytes.Buffer
	aCode := runMain(context.Background(), []string{
		"migrate", "apply", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY",
		"--expect-plan", pRep.PlanID, "--format", "json",
	}, &aOut, &aErr)
	if aCode != migrate.ExitOK || aErr.Len() != 0 {
		t.Fatalf("apply failed: code=%d stderr=%q stdout=%s", aCode, aErr.String(), aOut.String())
	}
	var aRep migrate.ApplyReport
	if err := json.Unmarshal(aOut.Bytes(), &aRep); err != nil || aRep.Status != migrate.ApplyStatusApplied || aRep.Replayed || aRep.Receipt == nil {
		t.Fatalf("unexpected apply JSON: err=%v stdout=%s", err, aOut.String())
	}

	// On Unix (Linux dual-umask tests!), verify created private directory is 0700 and DB/lock/wal/shm have 0600 (no group/other bits).
	if runtime.GOOS != "windows" {
		di, err := os.Lstat(filepath.Dir(targetDB))
		if err != nil || di.Mode().Perm() != 0o700 {
			t.Fatalf("created target dir mode = %04o (err=%v), want 0700", di.Mode().Perm(), err)
		}
		for _, f := range []string{targetDB, targetDB + ".lock", targetDB + "-wal", targetDB + "-shm"} {
			fi, err := os.Lstat(f)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				t.Fatalf("target/aux file %s has permissive mode %04o under current umask, want 0600", f, fi.Mode().Perm())
			}
		}
	}

	// 6. Replay exact same apply -> exit 0, replayed=true, identical RunID, text & json both clean.
	var rOut, rErr bytes.Buffer
	rCode := runMain(context.Background(), []string{
		"migrate", "apply", "--config", cfgPath, "--target", targetDB,
		"--key-env", "KOIGO_CLI_DATA_KEY", "--index-key-env", "KOIGO_CLI_INDEX_KEY",
		"--expect-plan", pRep.PlanID, "--format", "json",
	}, &rOut, &rErr)
	if rCode != migrate.ExitOK || rErr.Len() != 0 {
		t.Fatalf("replay failed: code=%d stderr=%q stdout=%s", rCode, rErr.String(), rOut.String())
	}
	var rRep migrate.ApplyReport
	if err := json.Unmarshal(rOut.Bytes(), &rRep); err != nil || rRep.Status != migrate.ApplyStatusReplayed || !rRep.Replayed || rRep.Receipt.RunID != aRep.Receipt.RunID {
		t.Fatalf("unexpected replay JSON: err=%v stdout=%s", err, rOut.String())
	}

	// 7. Zero secret leakage across ALL CLI stdout/stderr buffers.
	secrets := []string{
		"CLI_SECRET_PATH_99",
		"CLI_SECRET_RULE_NAME_77",
		"CLI_SECRET_URL_88",
		"9007199254740993",
		"9007199254740995",
		"-1002000300040",
		dkB64,
		ikB64,
	}
	for _, out := range []string{fOut.String(), rawOut.String(), pOut.String(), pTxtOut.String(), aOut.String(), rOut.String()} {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("CLI output leaked secret %q", s)
			}
		}
	}
}
