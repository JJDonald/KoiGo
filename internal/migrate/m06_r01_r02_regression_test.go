package migrate

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/store"
	_ "modernc.org/sqlite"
)

type fileInvarianceState struct {
	info    os.FileInfo
	id      fileIdentitySnapshot
	content []byte
}

func snapshotFileState(t *testing.T, p string) fileInvarianceState {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return fileInvarianceState{
		info:    info,
		id:      captureFileIdentity(t, info),
		content: b,
	}
}

func assertFileUnchanged(t *testing.T, p string, before fileInvarianceState) {
	t.Helper()
	afterInfo, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("file %s disappeared or unreadable: %v", p, err)
	}
	afterBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s after: %v", p, err)
	}
	if !bytes.Equal(before.content, afterBytes) {
		t.Fatalf("file %s content mutated", p)
	}
	if before.info.Mode() != afterInfo.Mode() {
		t.Fatalf("file %s mode mutated: before=%v after=%v", p, before.info.Mode(), afterInfo.Mode())
	}
	if !before.info.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatalf("file %s mtime mutated: before=%v after=%v", p, before.info.ModTime(), afterInfo.ModTime())
	}
	assertSameFileIdentity(t, before.id, captureFileIdentity(t, afterInfo), before.info, afterInfo)
}

func TestM06_R01_SQLiteDerivedFileConflictsAliasesAndStraySidecars(t *testing.T) {
	ctx := context.Background()
	dataEnv, indexEnv, _, _, _ := setupM06KeyEnvs(t)
	minimalYAML := "admin:\n  - 12345\nuser:\n  - 67890\n"

	// 1. Exact Astra reproducer: source YAML named `trial.db-journal` (and also .lock, -wal, -shm, trial.db)
	//    with target `trial.db` in the same private directory.
	for _, suffix := range []string{"-journal", "-wal", "-shm", ".lock", ""} {
		name := "source_is_target" + suffix
		if suffix == "" {
			name = "source_is_target_exact"
		}
		t.Run(name, func(t *testing.T) {
			privDir := filepath.Join(t.TempDir(), "priv")
			if err := os.Mkdir(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(privDir, 0o700)

			targetPath := filepath.Join(privDir, "trial.db")
			srcPath := targetPath + suffix
			if err := os.WriteFile(srcPath, []byte(minimalYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(srcPath, 0o600)

			beforeFile := snapshotFileState(t, srcPath)
			beforeTree := snapshotDirTree(t, privDir)

			pRep, pCode := Plan(PlanOptions{
				ConfigPath:  srcPath,
				TargetPath:  targetPath,
				KeyEnv:      dataEnv,
				IndexKeyEnv: indexEnv,
			})
			if pCode != ExitBlocked || pRep.Status != StatusBlocked || pRep.PlanID != "" {
				t.Fatalf("expected plan exit 2 blocked for %s, got code=%d status=%s plan_id=%q findings=%+v",
					suffix, pCode, pRep.Status, pRep.PlanID, pRep.Findings)
			}
			foundCode := false
			for _, f := range pRep.Findings {
				if f.Code == "target_same_as_source" {
					foundCode = true
				}
			}
			if !foundCode {
				t.Fatalf("expected target_same_as_source finding, got %+v", pRep.Findings)
			}

			aRep, aCode := Apply(ctx, ApplyOptions{
				ConfigPath:   srcPath,
				TargetPath:   targetPath,
				KeyEnv:       dataEnv,
				IndexKeyEnv:  indexEnv,
				ExpectPlanID: "mp1_cannot_proceed",
			})
			if aCode != ExitBlocked || aRep.Status != ApplyStatusBlocked {
				t.Fatalf("expected apply exit 2 blocked for %s, got code=%d status=%s", suffix, aCode, aRep.Status)
			}

			// Input file MUST still exist with identical content, inode, mode, mtime, and directory listing!
			assertFileUnchanged(t, srcPath, beforeFile)
			afterTree := snapshotDirTree(t, privDir)
			if strings.Join(beforeTree, "\n") != strings.Join(afterTree, "\n") {
				t.Fatalf("directory listing mutated!\nbefore=%v\nafter=%v", beforeTree, afterTree)
			}
		})
	}

	// 2. Hardlink and symlink aliases: input passed under a completely different filename
	//    that aliases `trial.db-journal` must STILL be caught via os.SameFile / symlink resolution!
	t.Run("hardlink_alias_to_target_journal_rejected", func(t *testing.T) {
		privDir := filepath.Join(t.TempDir(), "priv_hl")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(privDir, 0o700)

		targetPath := filepath.Join(privDir, "trial.db")
		journalPath := targetPath + "-journal"
		aliasPath := filepath.Join(privDir, "completely_different_name")
		if err := os.WriteFile(journalPath, []byte(minimalYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(journalPath, 0o600)
		if err := os.Link(journalPath, aliasPath); err != nil {
			t.Skipf("hardlink not supported in environment: %v", err)
		}

		beforeJournal := snapshotFileState(t, journalPath)
		beforeTree := snapshotDirTree(t, privDir)

		pRep, pCode := Plan(PlanOptions{ConfigPath: aliasPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pCode != ExitBlocked || pRep.PlanID != "" {
			t.Fatalf("expected hardlink alias plan exit 2, got code=%d rep=%+v", pCode, pRep)
		}
		aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: aliasPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: "mp1_x"})
		if aCode != ExitBlocked || aRep.Status != ApplyStatusBlocked {
			t.Fatalf("expected hardlink alias apply exit 2, got code=%d rep=%+v", aCode, aRep)
		}
		assertFileUnchanged(t, journalPath, beforeJournal)
		if strings.Join(beforeTree, "\n") != strings.Join(snapshotDirTree(t, privDir), "\n") {
			t.Fatalf("directory listing changed on hardlink alias rejection")
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("symlink_alias_to_target_journal_rejected", func(t *testing.T) {
			privDir := filepath.Join(t.TempDir(), "priv_sym")
			if err := os.Mkdir(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(privDir, 0o700)

			targetPath := filepath.Join(privDir, "trial.db")
			journalPath := targetPath + "-journal"
			symPath := filepath.Join(privDir, "sym_config")
			if err := os.WriteFile(journalPath, []byte(minimalYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(journalPath, 0o600)
			if err := os.Symlink(journalPath, symPath); err != nil {
				t.Fatal(err)
			}

			beforeJournal := snapshotFileState(t, journalPath)
			beforeTree := snapshotDirTree(t, privDir)

			pRep, pCode := Plan(PlanOptions{ConfigPath: symPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
			if pCode != ExitBlocked || pRep.PlanID != "" {
				t.Fatalf("expected symlink alias plan exit 2, got code=%d rep=%+v", pCode, pRep)
			}
			aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: symPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: "mp1_x"})
			if aCode != ExitBlocked || aRep.Status != ApplyStatusBlocked {
				t.Fatalf("expected symlink alias apply exit 2, got code=%d rep=%+v", aCode, aRep)
			}
			assertFileUnchanged(t, journalPath, beforeJournal)
			if strings.Join(beforeTree, "\n") != strings.Join(snapshotDirTree(t, privDir), "\n") {
				t.Fatalf("directory listing changed on symlink alias rejection")
			}
		})
	}

	// 3. Pre-existing non-source stray sidecars (-journal, -wal, -shm, .lock) next to a non-existent new DB target
	//    MUST be rejected without touching/deleting them, AND extensionless input files MUST still work cleanly!
	for _, straySuffix := range []string{"-journal", "-wal", "-shm", ".lock"} {
		t.Run("stray_non_source_sidecar_"+straySuffix, func(t *testing.T) {
			privDir := filepath.Join(t.TempDir(), "priv_stray")
			if err := os.Mkdir(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(privDir, 0o700)

			// Intentionally NO .yaml suffix on source input to prove we do NOT rely on filename extension hacks!
			srcPath := filepath.Join(privDir, "koipy_input_no_extension")
			targetPath := filepath.Join(privDir, "trial.db")
			strayPath := targetPath + straySuffix
			if err := os.WriteFile(srcPath, []byte(minimalYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(srcPath, 0o600)
			if err := os.WriteFile(strayPath, []byte("PREEXISTING_UNRELATED_FILE_CONTENT\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(strayPath, 0o600)

			beforeSrc := snapshotFileState(t, srcPath)
			beforeStray := snapshotFileState(t, strayPath)
			beforeTree := snapshotDirTree(t, privDir)

			// Plan rejects stray sidecar next to non-existent target.
			pRep, pCode := Plan(PlanOptions{ConfigPath: srcPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
			if pCode != ExitBlocked || pRep.PlanID != "" {
				t.Fatalf("expected plan exit 2 for stray %s, got code=%d rep=%+v", straySuffix, pCode, pRep)
			}

			// Even if caller computes a valid plan_id for a clean target first and a stray sidecar appears before apply,
			// apply MUST reject with target_sidecar_exists without deleting or touching the stray file!
			canonTgt, _ := store.CanonicalTargetPath(targetPath)
			keys, _ := store.LoadCryptoKeyRingFromEnv(dataEnv, indexEnv)
			validPlanID := ComputePlanID([]byte(minimalYAML), canonTgt, keys)

			aRep, aCode := Apply(ctx, ApplyOptions{
				ConfigPath:   srcPath,
				TargetPath:   targetPath,
				KeyEnv:       dataEnv,
				IndexKeyEnv:  indexEnv,
				ExpectPlanID: validPlanID,
			})
			if aCode != ExitBlocked || aRep.Status != ApplyStatusBlocked || len(aRep.Findings) == 0 || aRep.Findings[0].Code != "target_sidecar_exists" {
				t.Fatalf("expected apply target_sidecar_exists exit 2 for stray %s, got code=%d rep=%+v", straySuffix, aCode, aRep)
			}

			assertFileUnchanged(t, srcPath, beforeSrc)
			assertFileUnchanged(t, strayPath, beforeStray)
			if strings.Join(beforeTree, "\n") != strings.Join(snapshotDirTree(t, privDir), "\n") {
				t.Fatalf("directory listing mutated on stray %s rejection", straySuffix)
			}
		})
	}

	// 4. Verify extensionless source input works normally on a clean target (plan -> apply -> replay)!
	t.Run("extensionless_source_normal_plan_apply_replay_still_works", func(t *testing.T) {
		workDir := t.TempDir()
		srcPath := filepath.Join(workDir, "koipy_plain_no_ext")
		if err := os.WriteFile(srcPath, []byte(minimalYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		targetPath := filepath.Join(workDir, "clean_priv", "trial.db")

		pRep, pCode := Plan(PlanOptions{ConfigPath: srcPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pCode != ExitOK || pRep.PlanID == "" {
			t.Fatalf("extensionless source plan failed: code=%d rep=%+v", pCode, pRep)
		}
		a1, c1 := Apply(ctx, ApplyOptions{ConfigPath: srcPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: pRep.PlanID})
		if c1 != ExitOK || a1.Replayed {
			t.Fatalf("extensionless source apply failed: code=%d rep=%+v", c1, a1)
		}
		a2, c2 := Apply(ctx, ApplyOptions{ConfigPath: srcPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: pRep.PlanID})
		if c2 != ExitOK || !a2.Replayed || a2.Receipt.RunID != a1.Receipt.RunID {
			t.Fatalf("extensionless source replay failed: code=%d rep=%+v", c2, a2)
		}
	})
}

// independentDecryptAESGCM independently implements the documented AES-256-GCM + length-prefixed AAD
// verification directly against raw SQLite ciphertext (mirroring Astra's independent Python decryptor).
func independentDecryptAESGCM(t *testing.T, rawDataKey []byte, envelopeJSON, objKind, recordID, ownerID, field string) []byte {
	t.Helper()
	var env struct {
		V     int    `json:"v"`
		Alg   string `json:"alg"`
		KID   string `json:"kid"`
		Nonce string `json:"nonce"`
		CT    string `json:"ct"`
	}
	if err := json.Unmarshal([]byte(envelopeJSON), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.V != 1 || env.Alg != "AES-256-GCM" {
		t.Fatalf("unexpected envelope header: %+v", env)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.CT)
	if err != nil {
		t.Fatal(err)
	}
	var aad bytes.Buffer
	aad.WriteString("koigo-aad-v1\x00")
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], 4)
	aad.Write(cnt[:])
	var lb [8]byte
	for _, s := range []string{objKind, recordID, ownerID, field} {
		binary.BigEndian.PutUint64(lb[:], uint64(len(s)))
		aad.Write(lb[:])
		aad.WriteString(s)
	}
	block, err := aes.NewCipher(rawDataKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := gcm.Open(nil, nonce, ct, aad.Bytes())
	if err != nil {
		t.Fatalf("independent AES-GCM decrypt failed: %v", err)
	}
	return pt
}

func TestM06_R02_LosslessRuntimeMappingIndependentDecryptAndVersionIsolation(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	dataEnv, indexEnv, dataB64, _, keys := setupM06KeyEnvs(t)
	rawDataKey, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Exact Astra reproducer + full semantic matrix covering:
	//    - all 4 explicit limits (userMaxDuration, adminMaxDuration, userMaxThreads, adminMaxThreads) separated under legacy_limits
	//    - default request values (duration, downloadThreading/speedThreads, speedNodes, pingAverageOver, taskRetry, taskTimeout)
	//    - explicit false vs absent on booleans
	//    - explicit empty list vs populated list
	//    - upload fields, entrance/ipstack bool & string, localip/nospeed, allowSharedCommand explicit false vs absent
	r02YAML := `admin: [12345]
user: [67890]
rules:
  - name: demo
    owner: 67890
    url: https://example.invalid/demo
    runtime:
      userMaxThreads: 2
      adminMaxThreads: 4
      downloadThreading: 1
  - name: full_matrix
    owner: 67890
    url: https://example.invalid/full
    allowSharedCommand: false
    script: [TEST_PING_RTT, SPEED_AVERAGE]
    slaveid: [node-a]
    runtime:
      pingAddress: "https://ping.example.invalid/204"
      speedFiles: []
      downloadURL: "https://dl.example.invalid/100m"
      uploadURL: "https://ul.example.invalid/put"
      uploadDuration: 6
      uploadThreading: 3
      speedNodes: 50
      downloadThreading: 2
      downloadDuration: 10
      userMaxDuration: 12
      adminMaxDuration: 20
      userMaxThreads: 3
      adminMaxThreads: 6
      entrance: false
      ipstack: false
      localip: false
      nospeed: false
      sort: "HTTP倒序"
      includeFilter: "HK"
      excludeFilter: "EXP"
      output: "png"
      realtime: false
      disableSubCvt: false
      protectContent: false
      enableDNSInject: false
      dnsServer: ["1.1.1.1", "8.8.8.8"]
      stunURL: "stun:stun.example.invalid:3478"
      pingAverageOver: 3
      taskRetry: 2
      taskTimeout: 5000
      enableUpload: false
      geoClustering: false
      useClashPing: false
  - name: str_topology
    owner: 67890
    url: https://example.invalid/topo
    runtime:
      entrance: "inbound"
      ipstack: "dual"
      protectContent: true
      speedFiles: ["https://sf1.example.invalid/a", "https://sf2.example.invalid/b"]
`
	cfgPath := filepath.Join(workDir, "r02_full.yaml")
	if err := os.WriteFile(cfgPath, []byte(r02YAML), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDB := filepath.Join(workDir, "r02_priv", "r02.db")

	pRep, pCode := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: targetDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
	if pCode != ExitOK || pRep.PolicyVersion != "m06-v2" || pRep.PlanID == "" {
		t.Fatalf("R02 plan failed: code=%d policy=%s rep=%+v", pCode, pRep.PolicyVersion, pRep)
	}
	aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: targetDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: pRep.PlanID})
	if aCode != ExitOK || aRep.Receipt == nil || aRep.Receipt.PolicyVersion != "m06-v2" || aRep.Receipt.FormatVersion != store.TrialPayloadFormatVersion {
		t.Fatalf("R02 apply failed: code=%d rep=%+v", aCode, aRep)
	}

	// Independently open SQLite read-only and verify raw decrypted JSON for ALL 3 rules!
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(targetDB)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()

	rows, err := rawDB.Query(`SELECT id, owner_identity_id, payload_enc FROM private_rules`)
	if err != nil {
		t.Fatal(err)
	}
	decryptedByName := make(map[string]map[string]any)
	structByName := make(map[string]store.PrivateRulePayload)
	for rows.Next() {
		var id, ownerID, enc string
		if err := rows.Scan(&id, &ownerID, &enc); err != nil {
			t.Fatal(err)
		}
		pt := independentDecryptAESGCM(t, rawDataKey, enc, "private_rule", id, ownerID, "payload_enc")
		var m map[string]any
		if err := json.Unmarshal(pt, &m); err != nil {
			t.Fatal(err)
		}
		var sp store.PrivateRulePayload
		if err := json.Unmarshal(pt, &sp); err != nil {
			t.Fatal(err)
		}
		decryptedByName[sp.Name] = m
		structByName[sp.Name] = sp
	}
	_ = rows.Close()

	// Check Rule 1: Exact Astra reproducer (`demo`).
	demoRaw := decryptedByName["demo"]
	demoStruct := structByName["demo"]
	if demoStruct.PayloadVersion != 2 || demoStruct.Runtime == nil || demoStruct.Runtime.LegacyLimits == nil {
		t.Fatalf("demo rule missing payload_version=2 or legacy_limits: %+v", demoRaw)
	}
	if demoStruct.Runtime.SpeedThreads == nil || *demoStruct.Runtime.SpeedThreads != 1 ||
		demoStruct.Runtime.LegacyLimits.UserMaxThreads == nil || *demoStruct.Runtime.LegacyLimits.UserMaxThreads != 2 ||
		demoStruct.Runtime.LegacyLimits.AdminMaxThreads == nil || *demoStruct.Runtime.LegacyLimits.AdminMaxThreads != 4 {
		t.Fatalf("demo rule runtime mismatch: %+v", demoRaw)
	}
	// Absent fields MUST be omitted (not defaulted to 0/false)!
	demoRTMap := demoRaw["runtime"].(map[string]any)
	for _, absentKey := range []string{"duration", "protect_content", "realtime", "enable_upload", "speed_files"} {
		if _, exists := demoRTMap[absentKey]; exists {
			t.Fatalf("absent runtime key %q unexpectedly serialized in demo: %+v", absentKey, demoRTMap)
		}
	}
	demoLimitsMap := demoRTMap["legacy_limits"].(map[string]any)
	if _, exists := demoLimitsMap["user_max_duration"]; exists {
		t.Fatalf("absent user_max_duration unexpectedly serialized in demo")
	}
	if _, exists := demoRaw["allow_shared_command"]; exists {
		t.Fatalf("absent allow_shared_command unexpectedly serialized in demo")
	}

	// Check Rule 2: Full matrix (all 4 limits, request defaults, explicit false on EVERY bool, explicit empty speedFiles []).
	fullRaw := decryptedByName["full_matrix"]
	fullStruct := structByName["full_matrix"]
	if fullStruct.AllowSharedCommand == nil || *fullStruct.AllowSharedCommand != false || fullStruct.ShareApproved {
		t.Fatalf("full_matrix explicit allowSharedCommand=false not preserved: %+v", fullRaw)
	}
	frt := fullStruct.Runtime
	if frt == nil || frt.LegacyLimits == nil {
		t.Fatalf("full_matrix runtime missing")
	}
	if *frt.PingURL != "https://ping.example.invalid/204" ||
		frt.SpeedFiles == nil || len(*frt.SpeedFiles) != 0 ||
		*frt.DownloadURL != "https://dl.example.invalid/100m" ||
		*frt.UploadURL != "https://ul.example.invalid/put" ||
		*frt.UploadDuration != 6 || *frt.UploadThreading != 3 ||
		*frt.SpeedNodes != 50 || *frt.SpeedThreads != 2 || *frt.Duration != 10 ||
		*frt.LegacyLimits.UserMaxDuration != 12 || *frt.LegacyLimits.AdminMaxDuration != 20 ||
		*frt.LegacyLimits.UserMaxThreads != 3 || *frt.LegacyLimits.AdminMaxThreads != 6 ||
		*frt.Sort != "HTTP倒序" || *frt.IncludeFilter != "HK" || *frt.ExcludeFilter != "EXP" ||
		*frt.Output != "png" || frt.DNSServers == nil || len(*frt.DNSServers) != 2 ||
		*frt.STUNURL != "stun:stun.example.invalid:3478" ||
		*frt.PingAverageOver != 3 || *frt.TaskRetry != 2 || *frt.TaskTimeout != 5000 {
		t.Fatalf("full_matrix scalar/limit/list fields mismatch: %+v", fullRaw)
	}
	// Verify EVERY explicit false boolean is present and strictly false in decrypted JSON!
	fullRTMap := fullRaw["runtime"].(map[string]any)
	for _, boolKey := range []string{
		"entrance_bool", "ipstack_bool", "local_ip", "no_speed",
		"realtime", "disable_subconverter", "protect_content", "enable_dns_inject",
		"enable_upload", "geo_clustering", "use_clash_ping",
	} {
		v, exists := fullRTMap[boolKey]
		if !exists || v != false {
			t.Fatalf("explicit false boolean %q not preserved (exists=%v val=%v)", boolKey, exists, v)
		}
	}
	// Verify explicit empty list speed_files: [] is present!
	if sfVal, exists := fullRTMap["speed_files"]; !exists {
		t.Fatalf("explicit empty speed_files: [] was dropped")
	} else if arr, ok := sfVal.([]any); !ok || len(arr) != 0 {
		t.Fatalf("expected empty array for speed_files, got %#v", sfVal)
	}

	// Check Rule 3: string entrance/ipstack + explicit true + non-empty speedFiles.
	topoStruct := structByName["str_topology"]
	if topoStruct.Runtime == nil || *topoStruct.Runtime.Entrance != "inbound" || *topoStruct.Runtime.IPStack != "dual" ||
		*topoStruct.Runtime.ProtectContent != true || topoStruct.Runtime.SpeedFiles == nil || len(*topoStruct.Runtime.SpeedFiles) != 2 {
		t.Fatalf("str_topology runtime mismatch: %+v", decryptedByName["str_topology"])
	}

	// 2. Unlossless / permission-contradicting private rule cases MUST block (exit 2), NEVER silently drop!
	blockCases := []struct {
		name     string
		yaml     string
		wantCode string
	}{
		{
			name:     "runtime_non_mapping",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: broken_scalar\n",
			wantCode: "rule_runtime_unlossless",
		},
		{
			name:     "limit_invalid_string",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {userMaxThreads: \"not-an-int\"}\n",
			wantCode: "rule_runtime_field_unlossless",
		},
		{
			name:     "limit_float_truncation",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {userMaxDuration: 3.5}\n",
			wantCode: "rule_runtime_field_unlossless",
		},
		{
			name:     "bool_ambiguous_quoted",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {protectContent: \"yes\"}\n",
			wantCode: "rule_runtime_field_unlossless",
		},
		{
			name:     "inverted_limits_on_private_rule",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {userMaxThreads: 4, adminMaxThreads: 2}\n",
			wantCode: "runtime_limit_inverted",
		},
		{
			name:     "limit_alias_conflict",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {userMaxThreads: 2, maxThreads: 6}\n",
			wantCode: "alias_conflict",
		},
		{
			name:     "unknown_quota_limit_field_in_private_rule",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {customQuotaMax: 99}\n",
			wantCode: "private_rule_unknown_policy_field",
		},
		{
			name:     "unknown_security_field_in_private_rule",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {customAuthPolicy: true}\n",
			wantCode: "unknown_security_or_permission_field",
		},
		{
			name:     "invalid_rule_url_type",
			yaml:     "admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: [a, b]\n",
			wantCode: "rule_url_unlossless",
		},
	}
	for _, tc := range blockCases {
		t.Run("block_"+tc.name, func(t *testing.T) {
			p := filepath.Join(workDir, tc.name+".yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, code := Plan(PlanOptions{ConfigPath: p, TargetPath: filepath.Join(workDir, tc.name+".db"), KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
			if code != ExitBlocked || rep.Status != StatusBlocked || rep.PlanID != "" {
				t.Fatalf("%s expected exit 2 blocked with empty plan_id, got code=%d status=%s plan_id=%q findings=%+v",
					tc.name, code, rep.Status, rep.PlanID, rep.Findings)
			}
			found := false
			for _, f := range rep.Findings {
				if f.Code == tc.wantCode && f.Impact == ImpactDynamicBlock {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s expected dynamic_block finding %q, got %+v", tc.name, tc.wantCode, rep.Findings)
			}
		})
	}

	// Non-security unknown extension field inside a private rule MUST emit explicit not-persisted warning.
	t.Run("unknown_non_security_field_in_private_rule_explicitly_warned", func(t *testing.T) {
		p := filepath.Join(workDir, "ext_warn.yaml")
		if err := os.WriteFile(p, []byte("admin: [12345]\nrules:\n  - name: r1\n    owner: 12345\n    url: https://e.invalid/a\n    runtime: {xCustomNote: hello}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, code := Plan(PlanOptions{ConfigPath: p, TargetPath: filepath.Join(workDir, "ext_warn.db"), KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if code != ExitOK {
			t.Fatalf("expected exit 0 with explicit warning, got code=%d rep=%+v", code, rep)
		}
		foundWarn := false
		for _, f := range rep.Findings {
			if f.Code == "private_rule_unknown_field_not_persisted" {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected explicit private_rule_unknown_field_not_persisted warning, got %+v", rep.Findings)
		}
	})

	// 3. Version isolation against old lossy m06-v1 / format_version=1 plans and trial DBs!
	t.Run("legacy_m06_v1_lossy_batch_isolated_never_replayed_or_overwritten", func(t *testing.T) {
		legacyDBPath := filepath.Join(workDir, "legacy_v1_priv", "legacy_m06_v1.db")
		// First create a valid trial DB with m06-v2, then downgrade its migration_runs row in-place
		// to simulate a synthetic legacy DB written by commit e59be88 (policy_version='m06-v1', format_version=1).
		pV2, pV2Code := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: legacyDBPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pV2Code != ExitOK {
			t.Fatalf("plan v2 failed: %+v", pV2)
		}
		if _, c := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: legacyDBPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: pV2.PlanID}); c != ExitOK {
			t.Fatalf("seed synthetic trial DB failed")
		}

		// Compute what the old m06-v1 plan_id would have been for the exact same input/target/keys.
		rawInput, _ := os.ReadFile(cfgPath)
		canonTarget, _ := store.CanonicalTargetPath(legacyDBPath)
		oldV1PlanID := keys.PlanHMAC(
			PlanHMACPurpose,
			rawInput,
			[]byte(canonTarget),
			[]byte("m06-v1"),
			[]byte(strconv.Itoa(store.CurrentSchemaVersion)),
			[]byte(keys.DataKeyID()),
			[]byte(keys.IndexKeyID()),
		)
		if oldV1PlanID == pV2.PlanID {
			t.Fatalf("m06-v2 plan_id collided with legacy m06-v1 plan_id!")
		}

		// Rewrite migration_runs to simulate a legacy m06-v1 / format_version=1 lossy DB.
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(legacyDBPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE migration_runs SET plan_id = ?, policy_version = 'm06-v1', format_version = 1`, oldV1PlanID); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		beforeLegacyBytes, _ := os.ReadFile(legacyDBPath)

		// (a) Passing old m06-v1 plan_id to new apply -> rejected with plan_mismatch (exit 2), DB untouched!
		repOldPlan, codeOldPlan := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   legacyDBPath,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: oldV1PlanID,
		})
		if codeOldPlan != ExitBlocked || repOldPlan.Findings[0].Code != "plan_mismatch" {
			t.Fatalf("expected plan_mismatch for old m06-v1 plan_id, got code=%d rep=%+v", codeOldPlan, repOldPlan)
		}

		// (b) Passing new m06-v2 plan_id against legacy m06-v1 DB -> rejected with target_legacy_policy_version (exit 2)!
		//     MUST NOT return replayed=true or overwrite the legacy DB!
		repNewPlanOnOldDB, codeNewPlanOnOldDB := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   legacyDBPath,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pV2.PlanID,
		})
		if codeNewPlanOnOldDB != ExitBlocked || repNewPlanOnOldDB.Replayed ||
			repNewPlanOnOldDB.Findings[0].Code != "target_legacy_policy_version" {
			t.Fatalf("expected target_legacy_policy_version exit 2 on legacy m06-v1 DB, got code=%d rep=%+v",
				codeNewPlanOnOldDB, repNewPlanOnOldDB)
		}

		afterLegacyBytes, _ := os.ReadFile(legacyDBPath)
		if !bytes.Equal(beforeLegacyBytes, afterLegacyBytes) {
			t.Fatalf("legacy m06-v1 DB bytes were modified by rejected apply!")
		}

		// (c) Even if a legacy DB had matching plan_id with format_version=1, it MUST STILL reject (never replay as lossless)!
		db2, err := sql.Open("sqlite", "file:"+filepath.ToSlash(legacyDBPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db2.Exec(`UPDATE migration_runs SET plan_id = ?, policy_version = 'm06-v1', format_version = 1`, pV2.PlanID); err != nil {
			t.Fatal(err)
		}
		_ = db2.Close()

		repForgedMatch, codeForgedMatch := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   legacyDBPath,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pV2.PlanID,
		})
		if codeForgedMatch != ExitBlocked || repForgedMatch.Replayed ||
			repForgedMatch.Findings[0].Code != "target_legacy_policy_version" {
			t.Fatalf("legacy format_version=1 DB must NEVER replay as lossless success, got code=%d rep=%+v",
				codeForgedMatch, repForgedMatch)
		}
	})
}

// TestM06_R02_RuntimeConfigFieldCoverageExhaustive uses reflection over RuntimeConfig so that
// every single field is explicitly accounted for (mapped to PrivateRuleRuntime, backend-option-only,
// or parser metadata) and future additions can never be silently dropped.
func TestM06_R02_RuntimeConfigFieldCoverageExhaustive(t *testing.T) {
	accounted := map[string]string{
		// Parser metadata (not data fields)
		"Present":     "meta",
		"Null":        "meta",
		"InvalidType": "meta",
		"Pos":         "meta",

		// Backend slave option only (never parsed inside rules[i].runtime; treated as unknown if placed there)
		"APIVersion":    "slave_option_only",
		"APIVersionRaw": "slave_option_only",

		// Persisted in PrivateRuleRuntime (35/35 rule-applicable fields)
		"PingURL":          "PrivateRuleRuntime.PingURL",
		"SpeedFiles":       "PrivateRuleRuntime.SpeedFiles",
		"DownloadURL":      "PrivateRuleRuntime.DownloadURL",
		"UploadURL":        "PrivateRuleRuntime.UploadURL",
		"UploadDuration":   "PrivateRuleRuntime.UploadDuration",
		"UploadThreading":  "PrivateRuleRuntime.UploadThreading",
		"SpeedNodes":       "PrivateRuleRuntime.SpeedNodes",
		"SpeedThreads":     "PrivateRuleRuntime.SpeedThreads",
		"Duration":         "PrivateRuleRuntime.Duration",
		"UserMaxDuration":  "PrivateRuleRuntime.LegacyLimits.UserMaxDuration",
		"AdminMaxDuration": "PrivateRuleRuntime.LegacyLimits.AdminMaxDuration",
		"UserMaxThreads":   "PrivateRuleRuntime.LegacyLimits.UserMaxThreads",
		"AdminMaxThreads":  "PrivateRuleRuntime.LegacyLimits.AdminMaxThreads",
		"Entrance":         "PrivateRuleRuntime.Entrance",
		"EntranceBool":     "PrivateRuleRuntime.EntranceBool",
		"IPStack":          "PrivateRuleRuntime.IPStack",
		"IPStackBool":      "PrivateRuleRuntime.IPStackBool",
		"LocalIP":          "PrivateRuleRuntime.LocalIP",
		"NoSpeed":          "PrivateRuleRuntime.NoSpeed",
		"Sort":             "PrivateRuleRuntime.Sort",
		"IncludeFilter":    "PrivateRuleRuntime.IncludeFilter",
		"ExcludeFilter":    "PrivateRuleRuntime.ExcludeFilter",
		"Output":           "PrivateRuleRuntime.Output",
		"Realtime":         "PrivateRuleRuntime.Realtime",
		"DisableSubCvt":    "PrivateRuleRuntime.DisableSubCvt",
		"ProtectContent":   "PrivateRuleRuntime.ProtectContent",
		"EnableDNSInject":  "PrivateRuleRuntime.EnableDNSInject",
		"DNSServers":       "PrivateRuleRuntime.DNSServers",
		"STUNURL":          "PrivateRuleRuntime.STUNURL",
		"PingAverageOver":  "PrivateRuleRuntime.PingAverageOver",
		"TaskRetry":        "PrivateRuleRuntime.TaskRetry",
		"TaskTimeout":      "PrivateRuleRuntime.TaskTimeout",
		"EnableUpload":     "PrivateRuleRuntime.EnableUpload",
		"GeoClustering":    "PrivateRuleRuntime.GeoClustering",
		"UseClashPing":     "PrivateRuleRuntime.UseClashPing",
	}

	rtType := reflect.TypeOf(RuntimeConfig{})
	for i := 0; i < rtType.NumField(); i++ {
		f := rtType.Field(i)
		if _, ok := accounted[f.Name]; !ok {
			t.Errorf("RuntimeConfig.%s is NOT accounted for in PrivateRuleRuntime extraction/policy audit!", f.Name)
		}
	}
	if rtType.NumField() != len(accounted) {
		t.Errorf("RuntimeConfig field count (%d) != accounted audit map size (%d)", rtType.NumField(), len(accounted))
	}
}
