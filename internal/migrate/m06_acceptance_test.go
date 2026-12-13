package migrate

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
	_ "modernc.org/sqlite"
)

func setupM06KeyEnvs(t *testing.T) (dataEnv, indexEnv, dataB64, indexB64 string, keys *store.CryptoKeyRing) {
	t.Helper()
	db := make([]byte, 32)
	ib := make([]byte, 32)
	if _, err := rand.Read(db); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ib); err != nil {
		t.Fatal(err)
	}
	dataB64 = base64.StdEncoding.EncodeToString(db)
	indexB64 = base64.StdEncoding.EncodeToString(ib)
	dataEnv = "KOIGO_TEST_M06_DATA_KEY"
	indexEnv = "KOIGO_TEST_M06_INDEX_KEY"
	t.Setenv(dataEnv, dataB64)
	t.Setenv(indexEnv, indexB64)
	var err error
	keys, err = store.LoadCryptoKeyRingFromEnv(dataEnv, indexEnv)
	if err != nil {
		t.Fatal(err)
	}
	return dataEnv, indexEnv, dataB64, indexB64, keys
}

func snapshotDirTree(t *testing.T, root string) []string {
	t.Helper()
	var entries []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		entries = append(entries, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(entries)
	return entries
}

// syntheticA02KoipyYAML exercises every M06 A02/A04 condition in Koipy 2.1.1 native syntax.
const syntheticA02KoipyYAML = `log-level: INFO
admin:
  - 9007199254740993
  - "9007199254740993"
user:
  - 9007199254740993
  - 9007199254740995
  - -1001999888777
  - "@canary_pending_handle_7733"
bot:
  bot-token: "1234567890:CANARY_BOT_TOKEN_SECRET_4411"
  api-id: 112233
  api-hash: "CANARY_API_HASH_SECRET_5522"
  strictMode: true
  inviteGroup:
    - -1002000300040
  commands:
    - name: ping
      title: Ping
      rule: Alpha
      enable: true
    - name: leak
      title: LeakCmd
      rule: alpha
      enable: true
slaveConfig:
  speedScheduling: sequential
  slaves:
    - id: node-empty-tok
      address: "198.51.100.10:8765"
      token: ""
      option:
        apiVersion: 2
    - id: node-ok
      address: "198.51.100.20:8765"
      token: "CANARY_BACKEND_TOKEN_6633"
      tls: true
      option:
        apiVersion: 2
scriptConfig:
  scripts:
    - name: TEST_PING_RTT
      type: gofunc
      rank: 1
      enable: true
    - name: CANARY_SCRIPT_NF
      type: gojajs
      content: "function handler() { return {}; }"
      rank: 2
      enable: true
rules:
  - name: Alpha
    script:
      - TEST_PING_RTT
    slaveid:
      - node-ok
  - name: alpha
    url: "https://sub-a.example.invalid/feed?secret=CANARY_SUB_URL_SECRET_9911"
    owner: 9007199254740993
    script:
      - TEST_PING_RTT
      - CANARY_SCRIPT_NF
    slaveid:
      - node-ok
      - node-empty-tok
    runtime:
      sort: "HTTP倒序"
      duration: 8
      speedThreads: 2
      includeFilter: "HK|SG"
  - name: CANARY_PRIVATE_RULE_SECRET_8822
    url: "https://sub-a.example.invalid/feed?secret=CANARY_SUB_URL_SECRET_9911"
    owner: 9007199254740995
    script:
      - TEST_PING_RTT
    slaveid:
      - node-ok
  - name: CANARY_REVOKED_RULE_SECRET_9933
    url: "https://sub-revoked.example.invalid/feed?tok=CANARY_REVOKED_URL_SECRET_1144"
    owner: 9007199254740999
    script:
      - TEST_PING_RTT
    slaveid:
      - node-ok
webapi:
  enable: false
  password: "CANARY_WEBAPI_PASSWORD_3399"
`

func TestM06_A01_OfflineCheckPlanNoSideEffectsAndTargetRejections(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "demo.yaml")
	if err := os.WriteFile(cfgPath, []byte(syntheticA02KoipyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Original `check` remains strictly offline with ZERO key env vars required.
	checkRep, checkCode := Check(Options{ConfigPath: cfgPath})
	if checkCode != ExitBlocked || checkRep.Status != StatusBlocked {
		t.Fatalf("expected check to return exit 2 blocked on empty backend token / revoked owner, got code=%d status=%s", checkCode, checkRep.Status)
	}

	// 2. Missing keys -> exit 1, zero files created.
	targetPath := filepath.Join(workDir, "nested_private", "trial.db")
	treeBefore := snapshotDirTree(t, workDir)
	pErr, pErrCode := Plan(PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  targetPath,
		KeyEnv:      "UNSET_DATA_KEY_ENV_A01",
		IndexKeyEnv: "UNSET_INDEX_KEY_ENV_A01",
	})
	if pErrCode != ExitError || pErr.Status != StatusError || pErr.PlanID != "" {
		t.Fatalf("expected plan exit 1 on missing keys, got code=%d status=%s plan_id=%q", pErrCode, pErr.Status, pErr.PlanID)
	}
	if !bytes.Equal([]byte(strings.Join(treeBefore, "\n")), []byte(strings.Join(snapshotDirTree(t, workDir), "\n"))) {
		t.Fatalf("failed plan created side-effect files!")
	}

	// 3. Valid `plan` produces plan_id and creates ZERO files, dirs, locks, WAL, or reports.
	dataEnv, indexEnv, _, _, _ := setupM06KeyEnvs(t)
	planRep, planCode := Plan(PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  targetPath,
		KeyEnv:      dataEnv,
		IndexKeyEnv: indexEnv,
	})
	if planCode != ExitOK || planRep.Status != StatusOK || !strings.HasPrefix(planRep.PlanID, "mp1_") {
		t.Fatalf("expected valid plan exit 0 with mp1_ plan_id, got code=%d status=%s plan_id=%q findings=%+v", planCode, planRep.Status, planRep.PlanID, planRep.Findings)
	}
	treeAfterPlan := snapshotDirTree(t, workDir)
	if strings.Join(treeBefore, "\n") != strings.Join(treeAfterPlan, "\n") {
		t.Fatalf("plan created unexpected files!\nbefore=%v\nafter=%v", treeBefore, treeAfterPlan)
	}
	// Source file must be byte-identical and unmodified.
	afterInfo, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !afterInfo.ModTime().Equal(origInfo.ModTime()) || afterInfo.Mode() != origInfo.Mode() {
		t.Fatalf("source config metadata changed after plan")
	}

	// 4. Input drift after `plan` -> `apply` rejects with exit 2 (`plan_mismatch`), zero files created.
	driftedCfgPath := filepath.Join(workDir, "drifted.yaml")
	if err := os.WriteFile(driftedCfgPath, []byte(syntheticA02KoipyYAML+"\n# 1-byte drift\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	driftPlan, driftCode := Plan(PlanOptions{
		ConfigPath:  driftedCfgPath,
		TargetPath:  targetPath,
		KeyEnv:      dataEnv,
		IndexKeyEnv: indexEnv,
	})
	if driftCode != ExitOK || driftPlan.PlanID == planRep.PlanID {
		t.Fatalf("expected drifted input to yield a different plan_id")
	}
	applyDrift, applyDriftCode := Apply(ctx, ApplyOptions{
		ConfigPath:   driftedCfgPath,
		TargetPath:   targetPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyDriftCode != ExitBlocked || applyDrift.Status != ApplyStatusBlocked || len(applyDrift.Findings) == 0 || applyDrift.Findings[0].Code != "plan_mismatch" {
		t.Fatalf("expected plan_mismatch exit 2, got code=%d rep=%+v", applyDriftCode, applyDrift)
	}
	if _, err := os.Lstat(filepath.Dir(targetPath)); !os.IsNotExist(err) {
		t.Fatalf("plan_mismatch must not create target directory")
	}

	// 5. Unknown permission/security field -> blocked in both plan and apply (exit 2), zero writes.
	unknownPermCfg := filepath.Join(workDir, "unknown_perm.yaml")
	if err := os.WriteFile(unknownPermCfg, []byte("admin:\n  - 10001\ncustomPermissionPolicy:\n  allowAll: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uPlan, uPlanCode := Plan(PlanOptions{
		ConfigPath:  unknownPermCfg,
		TargetPath:  targetPath,
		KeyEnv:      dataEnv,
		IndexKeyEnv: indexEnv,
	})
	if uPlanCode != ExitBlocked || uPlan.Status != StatusBlocked || uPlan.PlanID != "" {
		t.Fatalf("expected unknown permission field to block plan with empty plan_id, got code=%d status=%s plan_id=%q", uPlanCode, uPlan.Status, uPlan.PlanID)
	}
	uApply, uApplyCode := Apply(ctx, ApplyOptions{
		ConfigPath:   unknownPermCfg,
		TargetPath:   targetPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: "mp1_cannot_bypass",
	})
	if uApplyCode != ExitBlocked || uApply.Status != ApplyStatusBlocked {
		t.Fatalf("expected unknown permission field to block apply, got code=%d status=%s", uApplyCode, uApply.Status)
	}
	if _, err := os.Lstat(filepath.Dir(targetPath)); !os.IsNotExist(err) {
		t.Fatalf("blocked apply must not create target directory")
	}

	// 6. Non-target rejections without mutating content, permissions, or leaving sidecar .lock/.wal files.
	t.Run("reject target same as source config", func(t *testing.T) {
		samePlan, sameCode := Plan(PlanOptions{
			ConfigPath:  cfgPath,
			TargetPath:  cfgPath,
			KeyEnv:      dataEnv,
			IndexKeyEnv: indexEnv,
		})
		if sameCode != ExitBlocked || samePlan.PlanID != "" {
			t.Fatalf("expected target==source to block plan, got code=%d", sameCode)
		}
		gotBytes, _ := os.ReadFile(cfgPath)
		if string(gotBytes) != syntheticA02KoipyYAML {
			t.Fatalf("source config was altered")
		}
	})

	t.Run("reject arbitrary existing file without touching content/perms/lock", func(t *testing.T) {
		privDir := filepath.Join(workDir, "priv_foreign_txt")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(privDir, 0o700)
		foreignTxt := filepath.Join(privDir, "notes.txt")
		origContent := "DO NOT MODIFY THIS FOREIGN FILE\n"
		if err := os.WriteFile(foreignTxt, []byte(origContent), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(foreignTxt, 0o600)
		p, pCode := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: foreignTxt, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pCode != ExitOK {
			t.Fatalf("plan on existing regular file should compute plan_id, got %d", pCode)
		}
		aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: foreignTxt, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p.PlanID})
		if aCode != ExitBlocked || aRep.Findings[0].Code != "target_not_trial_db" {
			t.Fatalf("expected target_not_trial_db exit 2, got code=%d rep=%+v", aCode, aRep)
		}
		afterContent, _ := os.ReadFile(foreignTxt)
		if string(afterContent) != origContent {
			t.Fatalf("foreign file content mutated!")
		}
		if _, err := os.Lstat(foreignTxt + ".lock"); !os.IsNotExist(err) {
			t.Fatalf("rejected foreign file must not leave .lock file")
		}
	})

	t.Run("reject foreign application SQLite DB without touching it", func(t *testing.T) {
		privDir := filepath.Join(workDir, "priv_foreign_db")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(privDir, 0o700)
		foreignDB := filepath.Join(privDir, "otherapp.db")
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(foreignDB))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE other_app(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO other_app VALUES(1, 'keep');`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		_ = os.Chmod(foreignDB, 0o600)
		origBytes, _ := os.ReadFile(foreignDB)

		p, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: foreignDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: foreignDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p.PlanID})
		if aCode != ExitBlocked || aRep.Findings[0].Code != "target_foreign_db" {
			t.Fatalf("expected target_foreign_db exit 2, got code=%d rep=%+v", aCode, aRep)
		}
		afterBytes, _ := os.ReadFile(foreignDB)
		if !bytes.Equal(origBytes, afterBytes) {
			t.Fatalf("foreign SQLite DB bytes were modified!")
		}
		for _, aux := range []string{".lock", "-wal", "-shm"} {
			if _, err := os.Lstat(foreignDB + aux); !os.IsNotExist(err) {
				t.Fatalf("rejected foreign DB must not create %s", aux)
			}
		}
	})

	t.Run("reject higher schema v99 DB and running serve DB", func(t *testing.T) {
		// Higher schema v99 DB
		privDir := filepath.Join(workDir, "priv_v99")
		if err := os.Mkdir(privDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(privDir, 0o700)
		v99DB := filepath.Join(privDir, "future.db")
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(v99DB))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL); INSERT INTO schema_migrations VALUES(99, 1);`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		_ = os.Chmod(v99DB, 0o600)
		p, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: v99DB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: v99DB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p.PlanID})
		if aCode != ExitBlocked || aRep.Findings[0].Code != "target_schema_too_new" {
			t.Fatalf("expected target_schema_too_new exit 2, got code=%d rep=%+v", aCode, aRep)
		}

		// Running serve DB (locked by store.Open)
		serveDB := filepath.Join(workDir, "running_serve", "serve.db")
		st, err := store.Open(ctx, serveDB)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		p2, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: serveDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		aRep2, aCode2 := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: serveDB, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p2.PlanID})
		if aCode2 != ExitBlocked || aRep2.Findings[0].Code != "target_locked" {
			t.Fatalf("expected target_locked exit 2 on running serve DB, got code=%d rep=%+v", aCode2, aRep2)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("reject permissive existing 0755 dir and 0644 file without chmod", func(t *testing.T) {
			permDir := filepath.Join(workDir, "shared_0755")
			if err := os.Mkdir(permDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(permDir, 0o755); err != nil {
				t.Fatal(err)
			}
			tgtIn0755 := filepath.Join(permDir, "trial.db")
			p, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: tgtIn0755, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
			aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: tgtIn0755, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p.PlanID})
			if aCode != ExitBlocked || aRep.Findings[0].Code != "target_permissions_invalid" {
				t.Fatalf("expected target_permissions_invalid on 0755 dir, got code=%d rep=%+v", aCode, aRep)
			}
			info, err := os.Lstat(permDir)
			if err != nil || info.Mode().Perm() != 0o755 {
				t.Fatalf("0755 dir mode was mutated to %04o", info.Mode().Perm())
			}

			privDir := filepath.Join(workDir, "priv_0644_file")
			if err := os.Mkdir(privDir, 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(privDir, 0o700)
			looseFile := filepath.Join(privDir, "loose.db")
			if err := os.WriteFile(looseFile, []byte("existing"), 0o644); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(looseFile, 0o644)
			p2, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: looseFile, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
			aRep2, aCode2 := Apply(ctx, ApplyOptions{ConfigPath: cfgPath, TargetPath: looseFile, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p2.PlanID})
			if aCode2 != ExitBlocked || aRep2.Findings[0].Code != "target_permissions_invalid" {
				t.Fatalf("expected target_permissions_invalid on 0644 file, got code=%d rep=%+v", aCode2, aRep2)
			}
			fi, err := os.Lstat(looseFile)
			if err != nil || fi.Mode().Perm() != 0o644 {
				t.Fatalf("0644 file mode was mutated to %04o", fi.Mode().Perm())
			}
		})
	}
}

func TestM06_A02_ComplexKoipyNativeScopeAndClosedAccounting(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "a02.yaml")
	if err := os.WriteFile(cfgPath, []byte(syntheticA02KoipyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(workDir, "isolated", "a02.db")
	dataEnv, indexEnv, _, _, keys := setupM06KeyEnvs(t)

	planRep, planCode := Plan(PlanOptions{
		ConfigPath:  cfgPath,
		TargetPath:  targetPath,
		KeyEnv:      dataEnv,
		IndexKeyEnv: indexEnv,
	})
	if planCode != ExitOK || planRep.Status != StatusOK {
		t.Fatalf("expected A02 plan exit 0, got code=%d status=%s findings=%+v", planCode, planRep.Status, planRep.Findings)
	}

	// Verify global vs dynamic blocker separation.
	s := planRep.SourceSummary
	if s.GlobalCheckStatus != StatusBlocked || s.StaticOnlyBlockers == 0 || s.DynamicBlockers != 0 {
		t.Fatalf("expected global=blocked, static_only_blockers>0, dynamic_blockers=0, got %+v", s)
	}
	// Verify closed accounting across all source items.
	dc := s.DecisionCounts
	if dc.Total != len(planRep.Decisions) || dc.Total != dc.Import+dc.Quarantine+dc.StaticOnly+dc.Block || dc.Block != 0 {
		t.Fatalf("decision accounting not closed: %+v len=%d", dc, len(planRep.Decisions))
	}
	// Verify exact planned counts:
	// Identities: 9007199254740993 (admin+user), 9007199254740995 (user), -1001999888777 (pending group),
	//             canary_pending_handle_7733 (pending username), -1002000300040 (inviteGroup), 9007199254740999 (revoked owner) = 6
	if s.PlannedIdentities != 6 {
		t.Fatalf("PlannedIdentities = %d, want 6", s.PlannedIdentities)
	}
	if s.PlannedAdminGrants != 1 || s.PlannedUseGrants != 2 || s.PlannedInviteGrants != 1 || s.PlannedRevokedGrants != 1 || s.PlannedQuarantinedIDs != 3 {
		t.Fatalf("unexpected planned grant/quarantine counts: %+v", s)
	}
	if s.PlannedActiveRules != 2 || s.PlannedQuarantinedRules != 1 || s.PlannedStaticTemplates != 1 {
		t.Fatalf("unexpected planned rule/template counts: %+v", s)
	}

	// Execute apply and inspect every persisted object.
	applyRep, applyCode := Apply(ctx, ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   targetPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != ExitOK || applyRep.Status != ApplyStatusApplied || applyRep.Replayed || applyRep.Receipt == nil {
		t.Fatalf("expected applied exit 0, got code=%d rep=%+v", applyCode, applyRep)
	}

	st, err := store.Open(ctx, targetPath)
	if err != nil {
		t.Fatalf("open migrated trial DB: %v", err)
	}
	defer func() { _ = st.Close() }()

	// 1. Overlapping admin+user large 64-bit UID -> 1 identity row with BOTH admin=1 and use=1, namespace "tg:id_...".
	idAdminUser, profAdminUser, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740993)
	if err != nil {
		t.Fatalf("lookup admin+user UID: %v", err)
	}
	if profAdminUser.TelegramUID != "9007199254740993" || !strings.HasPrefix(idAdminUser.OwnerNamespaceID, "tg:id_") {
		t.Fatalf("unexpected admin+user profile/namespace: id=%+v prof=%+v", idAdminUser, profAdminUser)
	}
	grantsAU, err := st.ListGrantsByIdentity(ctx, idAdminUser.ID)
	if err != nil || len(grantsAU) != 2 {
		t.Fatalf("expected 2 grants (admin, use) on overlapping UID, got %+v err=%v", grantsAU, err)
	}
	if grantsAU[0].Permission != store.PermissionAdmin || !grantsAU[0].Enabled || grantsAU[1].Permission != store.PermissionUse || !grantsAU[1].Enabled {
		t.Fatalf("unexpected admin+user grants: %+v", grantsAU)
	}

	// 2. Negative group in `user` -> quarantined pending review, ZERO grants!
	idPendingGrp, profPendingGrp, err := st.LookupIdentityByGroupID(ctx, keys, -1001999888777)
	if err != nil || profPendingGrp.ChatID != "-1001999888777" {
		t.Fatalf("lookup pending group failed: err=%v prof=%+v", err, profPendingGrp)
	}
	grantsPG, err := st.ListGrantsByIdentity(ctx, idPendingGrp.ID)
	if err != nil || len(grantsPG) != 0 {
		t.Fatalf("pending group in user must have 0 grants, got %+v", grantsPG)
	}

	// 3. Username in `user` -> quarantined pending review, ZERO grants!
	idPendingUser, profPendingUser, err := st.LookupPendingUsername(ctx, keys, "@canary_pending_handle_7733")
	if err != nil || profPendingUser.Username != "canary_pending_handle_7733" {
		t.Fatalf("lookup pending username failed: err=%v prof=%+v", err, profPendingUser)
	}
	grantsPU, err := st.ListGrantsByIdentity(ctx, idPendingUser.ID)
	if err != nil || len(grantsPU) != 0 {
		t.Fatalf("pending username must have 0 grants, got %+v", grantsPU)
	}

	// 4. Invite group -> ONLY invite_group=1 grant (NO use/admin/full_ip).
	idInviteGrp, profInviteGrp, err := st.LookupIdentityByGroupID(ctx, keys, -1002000300040)
	if err != nil || profInviteGrp.ChatID != "-1002000300040" {
		t.Fatalf("lookup invite group failed: err=%v", err)
	}
	grantsIG, err := st.ListGrantsByIdentity(ctx, idInviteGrp.ID)
	if err != nil || len(grantsIG) != 1 || grantsIG[0].Permission != store.PermissionInviteGroup || !grantsIG[0].Enabled {
		t.Fatalf("inviteGroup must have ONLY invite_group=1 grant, got %+v", grantsIG)
	}

	// 5. Case-only difference: static template "Alpha" reserved in static_name_reservations (NOT in private_rules),
	//    while private rule "alpha" is active in private_rules!
	hasAlphaUpper, err := st.HasStaticTemplateNameConflict(ctx, keys, "Alpha")
	if err != nil || !hasAlphaUpper {
		t.Fatalf("expected static template conflict for exact 'Alpha', got %v err=%v", hasAlphaUpper, err)
	}
	hasAlphaLower, err := st.HasStaticTemplateNameConflict(ctx, keys, "alpha")
	if err != nil || hasAlphaLower {
		t.Fatalf("expected NO static template conflict for case-different 'alpha', got %v err=%v", hasAlphaLower, err)
	}
	// Exact case-sensitive lookup for private rule: "alpha" succeeds, "Alpha" fails!
	rAlpha, pAlpha, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, idAdminUser.ID, "alpha", false)
	if err != nil {
		t.Fatalf("lookup active private rule 'alpha': %v", err)
	}
	if _, _, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, idAdminUser.ID, "Alpha", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for case-different 'Alpha' in private_rules, got %v", err)
	}
	if pAlpha.Name != "alpha" || pAlpha.URL != "https://sub-a.example.invalid/feed?secret=CANARY_SUB_URL_SECRET_9911" ||
		len(pAlpha.Scripts) != 2 || pAlpha.Scripts[0] != "TEST_PING_RTT" || pAlpha.Scripts[1] != "CANARY_SCRIPT_NF" ||
		len(pAlpha.SlaveIDs) != 2 || pAlpha.SlaveIDs[0] != "node-ok" || pAlpha.SlaveIDs[1] != "node-empty-tok" ||
		pAlpha.Runtime == nil || *pAlpha.Runtime.Duration != 8 || *pAlpha.Runtime.SpeedThreads != 2 || *pAlpha.Runtime.Sort != "HTTP倒序" {
		t.Fatalf("decrypted private rule 'alpha' payload mismatch: %+v", pAlpha)
	}

	// 6. Same URL, different owner -> separate independent row with distinct ID and distinct nonce!
	idUser2, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740995)
	if err != nil {
		t.Fatal(err)
	}
	rSharedB, pSharedB, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, idUser2.ID, "CANARY_PRIVATE_RULE_SECRET_8822", false)
	if err != nil {
		t.Fatalf("lookup second owner same-URL rule: %v", err)
	}
	if rSharedB.ID == rAlpha.ID || rSharedB.PayloadEnc == rAlpha.PayloadEnc || pSharedB.URL != pAlpha.URL {
		t.Fatalf("same-URL rules across owners must have independent encrypted rows")
	}

	// 7. Revoked owner numeric UID -> 0 enabled grants (explicit use=0), private rule quarantined (invisible to active lookup, preserved encrypted).
	idRevoked, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740999)
	if err != nil {
		t.Fatalf("lookup revoked owner identity: %v", err)
	}
	grantsRev, err := st.ListGrantsByIdentity(ctx, idRevoked.ID)
	if err != nil || len(grantsRev) != 1 || grantsRev[0].Permission != store.PermissionUse || grantsRev[0].Enabled {
		t.Fatalf("revoked owner must have NO active grants (only enabled=false record), got %+v", grantsRev)
	}
	if _, _, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, idRevoked.ID, "CANARY_REVOKED_RULE_SECRET_9933", false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("quarantined rule must NOT be returned by active query, got err=%v", err)
	}
	rRev, pRev, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, idRevoked.ID, "CANARY_REVOKED_RULE_SECRET_9933", true)
	if err != nil || rRev.Status != store.PrivateRuleStatusQuarantined || rRev.QuarantineReason != "rule_owner_unauthorized" ||
		pRev.URL != "https://sub-revoked.example.invalid/feed?tok=CANARY_REVOKED_URL_SECRET_1144" {
		t.Fatalf("quarantined rule inspection failed: rec=%+v payload=%+v err=%v", rRev, pRev, err)
	}

	// 8. Verify dynamic-scope blockers: admin username ambiguity, unowned URL, username-owned URL, exact duplicate rule name.
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"admin_username_ambiguous", "admin:\n  - \"@alice_admin\"\n"},
		{"unowned_url_rule", "admin:\n  - 10001\nrules:\n  - name: leak\n    url: \"https://x.example.invalid/s\"\n"},
		{"username_owned_url_rule", "admin:\n  - 10001\nuser:\n  - \"@bob\"\nrules:\n  - name: bobsub\n    url: \"https://x.example.invalid/s\"\n    owner: \"@bob\"\n"},
		{"exact_dup_rule_name", "admin:\n  - 10001\nrules:\n  - name: Dup\n    url: \"https://a.example.invalid/1\"\n    owner: 10001\n  - name: Dup\n    url: \"https://b.example.invalid/2\"\n    owner: 10001\n"},
	} {
		t.Run("dynamic_block_"+tc.name, func(t *testing.T) {
			pFile := filepath.Join(workDir, tc.name+".yaml")
			if err := os.WriteFile(pFile, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, code := Plan(PlanOptions{
				ConfigPath:  pFile,
				TargetPath:  filepath.Join(workDir, tc.name+".db"),
				KeyEnv:      dataEnv,
				IndexKeyEnv: indexEnv,
			})
			if code != ExitBlocked || rep.Status != StatusBlocked || rep.PlanID != "" || rep.SourceSummary.DynamicBlockers == 0 {
				t.Fatalf("%s expected exit 2 dynamic block with empty plan_id, got code=%d status=%s plan_id=%q summary=%+v",
					tc.name, code, rep.Status, rep.PlanID, rep.SourceSummary)
			}
		})
	}

	// 9. Verify same-owner + same-URL + case-only different rule names ("MySub" vs "mysub") persist independently
	//    AND plan_id remains identical for clean/non-clean relative target paths before and after apply.
	t.Run("same_owner_case_only_and_same_url_plus_plan_id_stability", func(t *testing.T) {
		caseCfg := filepath.Join(workDir, "case_same_owner.yaml")
		caseYAML := `admin:
  - 9007199254740993
rules:
  - name: MySub
    url: "https://same-owner.example.invalid/feed"
    owner: 9007199254740993
  - name: mysub
    url: "https://same-owner.example.invalid/feed"
    owner: 9007199254740993
`
		if err := os.WriteFile(caseCfg, []byte(caseYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		tgtClean := filepath.Join(workDir, "case_priv", "case.db")
		tgtUnclean := filepath.Join(workDir, "case_priv", ".", "..", "case_priv", "case.db")

		p1, c1 := Plan(PlanOptions{ConfigPath: caseCfg, TargetPath: tgtClean, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		p2, c2 := Plan(PlanOptions{ConfigPath: caseCfg, TargetPath: tgtUnclean, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if c1 != ExitOK || c2 != ExitOK || p1.PlanID != p2.PlanID {
			t.Fatalf("expected identical plan_id for equivalent target paths: (%d,%q) vs (%d,%q)", c1, p1.PlanID, c2, p2.PlanID)
		}
		aRep, aCode := Apply(ctx, ApplyOptions{ConfigPath: caseCfg, TargetPath: tgtClean, KeyEnv: dataEnv, IndexKeyEnv: indexEnv, ExpectPlanID: p1.PlanID})
		if aCode != ExitOK || aRep.Receipt.PrivateRulesActive != 2 {
			t.Fatalf("expected 2 active private rules for same-owner case-different names, got code=%d rep=%+v", aCode, aRep)
		}
		// Plan again AFTER target exists must still yield exact same plan_id.
		pAfter, cAfter := Plan(PlanOptions{ConfigPath: caseCfg, TargetPath: tgtClean, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if cAfter != ExitOK || pAfter.PlanID != p1.PlanID {
			t.Fatalf("plan_id drifted after target creation: before=%q after=%q (code=%d)", p1.PlanID, pAfter.PlanID, cAfter)
		}

		stCase, err := store.Open(ctx, tgtClean)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stCase.Close() }()
		idOwner, _, err := stCase.LookupIdentityByTelegramUID(ctx, keys, 9007199254740993)
		if err != nil {
			t.Fatal(err)
		}
		r1, d1, err := stCase.GetPrivateRuleByOwnerAndExactName(ctx, keys, idOwner.ID, "MySub", false)
		if err != nil || d1.Name != "MySub" {
			t.Fatalf("lookup MySub failed: err=%v d=%+v", err, d1)
		}
		r2, d2, err := stCase.GetPrivateRuleByOwnerAndExactName(ctx, keys, idOwner.ID, "mysub", false)
		if err != nil || d2.Name != "mysub" {
			t.Fatalf("lookup mysub failed: err=%v d=%+v", err, d2)
		}
		if r1.ID == r2.ID || r1.NameHMAC == r2.NameHMAC || r1.PayloadEnc == r2.PayloadEnc {
			t.Fatalf("case-only distinct rules must have distinct IDs, name_hmacs, and ciphertexts")
		}
	})
}

func TestM06_A03_IdempotencyConcurrencyRollbackRecoveryAndRevocationReplay(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "a03.yaml")
	if err := os.WriteFile(cfgPath, []byte(syntheticA02KoipyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	dataEnv, indexEnv, _, _, keys := setupM06KeyEnvs(t)

	// 1. Mid-batch SQL failure -> atomic rollback (zero partial rows) + recognizable empty trial DB -> safe retry succeeds!
	t.Run("mid_batch_rollback_and_safe_recovery", func(t *testing.T) {
		rbTarget := filepath.Join(workDir, "rb_priv", "rollback.db")
		pRep, pCode := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: rbTarget, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pCode != ExitOK {
			t.Fatalf("plan failed: %+v", pRep)
		}

		failRep, failCode := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   rbTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
			BeforeCommitHook: func(tx *sql.Tx) error {
				// Execute an invalid SQL statement mid-transaction after all inserts to verify full SQL rollback.
				_, err := tx.Exec(`INSERT INTO nonexistent_table_trigger_rollback VALUES(1)`)
				return err
			},
		})
		if failCode != ExitError || failRep.Status != ApplyStatusError || failRep.Findings[0].Code != "db_transaction_rolled_back" || failRep.Guidance == "" {
			t.Fatalf("expected exit 1 rollback with guidance, got code=%d rep=%+v", failCode, failRep)
		}

		// Confirm zero business/run/audit rows were left behind AND db_metadata identifies it as empty trial_migration DB.
		raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(rbTarget)+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		for _, tbl := range []string{"migration_runs", "identities", "grants", "private_rules", "static_name_reservations", "grant_operations"} {
			var cnt int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&cnt); err != nil || cnt != 0 {
				t.Fatalf("table %s has %d rows after rollback (err=%v), want 0", tbl, cnt, err)
			}
		}
		var purpose string
		if err := raw.QueryRow(`SELECT value FROM db_metadata WHERE key='purpose'`).Scan(&purpose); err != nil || purpose != store.DBPurposeTrialMigration {
			t.Fatalf("expected recognizable empty trial DB purpose, got %q err=%v", purpose, err)
		}
		_ = raw.Close()

		// Safe retry WITHOUT deleting the empty trial DB succeeds cleanly!
		retryRep, retryCode := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   rbTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
		})
		if retryCode != ExitOK || retryRep.Status != ApplyStatusApplied || retryRep.Replayed || retryRep.Receipt == nil {
			t.Fatalf("safe retry after rollback failed: code=%d rep=%+v", retryCode, retryRep)
		}
	})

	// 2. Commit outcome unknown -> exit 1, status=commit_unknown, code=commit_unknown, guidance present.
	t.Run("commit_unknown_reports_guidance", func(t *testing.T) {
		cuTarget := filepath.Join(workDir, "cu_priv", "commit_unknown.db")
		pRep, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: cuTarget, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		cuRep, cuCode := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   cuTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
			CommitHook: func(tx *sql.Tx) error {
				_ = tx.Rollback()
				return errors.New("simulated I/O timeout during commit")
			},
		})
		if cuCode != ExitError || cuRep.Status != ApplyStatusCommitUnknown || cuRep.Findings[0].Code != "commit_unknown" || cuRep.Guidance == "" {
			t.Fatalf("expected commit_unknown exit 1 with guidance, got code=%d rep=%+v", cuCode, cuRep)
		}
	})

	// 3. Concurrent identical apply -> at most ONE commit; all callers get applied, replayed, or target_locked.
	t.Run("concurrent_apply_at_most_one_commit", func(t *testing.T) {
		concTarget := filepath.Join(workDir, "conc_priv", "concurrent.db")
		pRep, pCode := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: concTarget, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if pCode != ExitOK {
			t.Fatalf("plan failed: %+v", pRep)
		}

		const workers = 8
		var wg sync.WaitGroup
		reps := make([]ApplyReport, workers)
		codes := make([]int, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				reps[idx], codes[idx] = Apply(ctx, ApplyOptions{
					ConfigPath:   cfgPath,
					TargetPath:   concTarget,
					KeyEnv:       dataEnv,
					IndexKeyEnv:  indexEnv,
					ExpectPlanID: pRep.PlanID,
				})
			}(i)
		}
		close(start)
		wg.Wait()

		appliedCount := 0
		replayedCount := 0
		lockedCount := 0
		var committedRunID string
		for i := 0; i < workers; i++ {
			switch reps[i].Status {
			case ApplyStatusApplied:
				appliedCount++
				committedRunID = reps[i].Receipt.RunID
			case ApplyStatusReplayed:
				replayedCount++
			case ApplyStatusBlocked:
				hasTargetLocked := false
				var unexpectedBlockers []PlanFinding
				for _, f := range reps[i].Findings {
					if f.Impact == ImpactDynamicBlock || f.Impact == ImpactError || f.Severity == SeverityError {
						if f.Code == "target_locked" && f.Impact == ImpactDynamicBlock && f.Severity == SeverityBlocker {
							hasTargetLocked = true
						} else {
							unexpectedBlockers = append(unexpectedBlockers, f)
						}
					} else if f.Severity == SeverityBlocker && f.Impact != ImpactStaticOnlyBlock && f.Impact != ImpactDynamicQuarantine {
						unexpectedBlockers = append(unexpectedBlockers, f)
					}
				}
				if codes[i] == ExitBlocked && hasTargetLocked && len(unexpectedBlockers) == 0 {
					lockedCount++
				} else {
					t.Fatalf("worker %d unexpected blocked reason (code=%d hasTargetLocked=%v unexpectedBlockers=%+v): %+v",
						i, codes[i], hasTargetLocked, unexpectedBlockers, reps[i])
				}
			default:
				t.Fatalf("worker %d unexpected status=%s code=%d rep=%+v", i, reps[i].Status, codes[i], reps[i])
			}
		}
		if appliedCount != 1 || appliedCount+replayedCount+lockedCount != workers {
			t.Fatalf("expected exactly 1 applied and rest replayed/locked, got applied=%d replayed=%d locked=%d", appliedCount, replayedCount, lockedCount)
		}

		// Subsequent serial replay must return exact same RunID with replayed=true.
		rep2, code2 := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   concTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
		})
		if code2 != ExitOK || !rep2.Replayed || rep2.Status != ApplyStatusReplayed || rep2.Receipt.RunID != committedRunID {
			t.Fatalf("replay mismatch: code=%d rep=%+v wantRun=%s", code2, rep2, committedRunID)
		}
	})

	// 4. Revocation + old-plan replay MUST NOT resurrect revoked grants, reset revision, or un-quarantine rules;
	//    AND drifted input against same target MUST be rejected as target_already_migrated_different_plan.
	t.Run("revocation_replay_does_not_resurrect_and_drift_rejected", func(t *testing.T) {
		revTarget := filepath.Join(workDir, "rev_priv", "revocation.db")
		pRep, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: revTarget, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		firstRep, firstCode := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   revTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
		})
		if firstCode != ExitOK || firstRep.Replayed {
			t.Fatalf("initial apply failed: code=%d rep=%+v", firstCode, firstRep)
		}

		// Synthetically revoke user 9007199254740995 (enabled=0, revision=2) AND re-grant revoked owner 9007199254740999 (use=1, revision=2).
		st, err := store.Open(ctx, revTarget)
		if err != nil {
			t.Fatal(err)
		}
		idUser2, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740995)
		if err != nil {
			t.Fatal(err)
		}
		idRevOwner, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740999)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}

		raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(revTarget))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`UPDATE identities SET revision = 2 WHERE id = ?; UPDATE grants SET enabled = 0, revision = 2 WHERE identity_id = ? AND permission = 'use';`, idUser2.ID, idUser2.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`UPDATE identities SET revision = 2 WHERE id = ?; UPDATE grants SET enabled = 1, revision = 2 WHERE identity_id = ? AND permission = 'use';`, idRevOwner.ID, idRevOwner.ID); err != nil {
			t.Fatal(err)
		}
		_ = raw.Close()

		// Replay original plan against the post-revocation DB!
		replayRep, replayCode := Apply(ctx, ApplyOptions{
			ConfigPath:   cfgPath,
			TargetPath:   revTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: pRep.PlanID,
		})
		if replayCode != ExitOK || !replayRep.Replayed || replayRep.Status != ApplyStatusReplayed || replayRep.Receipt.RunID != firstRep.Receipt.RunID {
			t.Fatalf("expected safe replay exit 0 with original receipt, got code=%d rep=%+v", replayCode, replayRep)
		}

		// Verify revoked user STILL has enabled=0 and revision=2 (NOT resurrected, NOT reset to revision 1!).
		st2, err := store.Open(ctx, revTarget)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		idAfter, _, err := st2.LookupIdentityByTelegramUID(ctx, keys, 9007199254740995)
		if err != nil || idAfter.Revision != 2 {
			t.Fatalf("revoked user revision was altered: %+v err=%v", idAfter, err)
		}
		gAfter, err := st2.ListGrantsByIdentity(ctx, idAfter.ID)
		if err != nil || len(gAfter) != 1 || gAfter[0].Enabled || gAfter[0].Revision != 2 {
			t.Fatalf("revoked user grant was resurrected by replay! grants=%+v", gAfter)
		}
		// Verify re-granted revoked owner's quarantined rule is STILL quarantined (never auto-unquarantined!).
		if _, _, err := st2.GetPrivateRuleByOwnerAndExactName(ctx, keys, idRevOwner.ID, "CANARY_REVOKED_RULE_SECRET_9933", false); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("re-granted owner's quarantined rule must remain quarantined, got err=%v", err)
		}
		_ = st2.Close()

		// Drifted config with a NEW plan_id against the SAME already-migrated target -> rejected exit 2!
		cfg2 := filepath.Join(workDir, "a03_drifted.yaml")
		if err := os.WriteFile(cfg2, []byte(syntheticA02KoipyYAML+"\n# drifted batch\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p2, p2Code := Plan(PlanOptions{ConfigPath: cfg2, TargetPath: revTarget, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
		if p2Code != ExitOK || p2.PlanID == pRep.PlanID {
			t.Fatalf("expected distinct plan_id for drifted config")
		}
		a2Rep, a2Code := Apply(ctx, ApplyOptions{
			ConfigPath:   cfg2,
			TargetPath:   revTarget,
			KeyEnv:       dataEnv,
			IndexKeyEnv:  indexEnv,
			ExpectPlanID: p2.PlanID,
		})
		if a2Code != ExitBlocked || a2Rep.Findings[0].Code != "target_already_migrated_different_plan" {
			t.Fatalf("expected target_already_migrated_different_plan exit 2, got code=%d rep=%+v", a2Code, a2Rep)
		}
	})
}

func TestM06_A04_EncryptionSwapTamperCanariesAndUncheckpointedWAL(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	cfgPath := filepath.Join(workDir, "a04.yaml")
	if err := os.WriteFile(cfgPath, []byte(syntheticA02KoipyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(workDir, "a04_priv", "a04.db")
	dataEnv, indexEnv, dataB64, indexB64, keys := setupM06KeyEnvs(t)

	planRep, planCode := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: targetPath, KeyEnv: dataEnv, IndexKeyEnv: indexEnv})
	if planCode != ExitOK {
		t.Fatalf("plan failed: %+v", planRep)
	}

	var walBytes []byte
	applyRep, applyCode := Apply(ctx, ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   targetPath,
		KeyEnv:       dataEnv,
		IndexKeyEnv:  indexEnv,
		ExpectPlanID: planRep.PlanID,
		Now:          time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC),
		AfterCommitBeforeClose: func(dbPath string) error {
			// Inspect the LIVE un-checkpointed WAL file BEFORE db.Close() checkpoints it!
			b, err := os.ReadFile(dbPath + "-wal")
			if err != nil {
				return err
			}
			walBytes = b
			return nil
		},
	})
	if applyCode != ExitOK || applyRep.Status != ApplyStatusApplied {
		t.Fatalf("apply failed: code=%d rep=%+v", applyCode, applyRep)
	}
	if len(walBytes) == 0 {
		t.Fatalf("expected non-empty un-checkpointed -wal file right after commit")
	}

	dbBytes, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}

	planJSON, _ := FormatPlanJSON(planRep)
	planText := FormatPlanText(planRep)
	applyJSON, _ := FormatApplyJSON(applyRep)
	applyText := FormatApplyText(applyRep)

	// 1. Scan raw DB bytes, LIVE un-checkpointed WAL bytes, and all plan/apply text+JSON outputs for ZERO canary leaks!
	canaries := []string{
		"CANARY_SUB_URL_SECRET_9911",
		"CANARY_REVOKED_URL_SECRET_1144",
		"CANARY_PRIVATE_RULE_SECRET_8822",
		"CANARY_REVOKED_RULE_SECRET_9933",
		"sub-a.example.invalid",
		"sub-revoked.example.invalid",
		"9007199254740993",
		"9007199254740995",
		"9007199254740999",
		"-1001999888777",
		"-1002000300040",
		"canary_pending_handle_7733",
		"CANARY_BOT_TOKEN_SECRET_4411",
		"CANARY_API_HASH_SECRET_5522",
		"CANARY_BACKEND_TOKEN_6633",
		"CANARY_WEBAPI_PASSWORD_3399",
		"CANARY_SCRIPT_NF",
		dataB64,
		indexB64,
	}
	artifacts := map[string][]byte{
		"sqlite_db_raw":  dbBytes,
		"sqlite_wal_raw": walBytes,
		"plan_json":      planJSON,
		"plan_text":      []byte(planText),
		"apply_json":     applyJSON,
		"apply_text":     []byte(applyText),
	}
	for name, blob := range artifacts {
		for _, c := range canaries {
			if bytes.Contains(blob, []byte(c)) {
				t.Fatalf("CANARY LEAK in %s: found %q", name, c)
			}
		}
	}

	// 2. Wrong data key fails decryption AND wrong keys on apply fail with target_key_mismatch.
	wrongDataB := make([]byte, 32)
	_, _ = rand.Read(wrongDataB)
	wrongIdxB := make([]byte, 32)
	_, _ = rand.Read(wrongIdxB)
	wrongDataEnv := "KOIGO_TEST_M06_WRONG_DATA"
	wrongIdxEnv := "KOIGO_TEST_M06_WRONG_IDX"
	t.Setenv(wrongDataEnv, base64.StdEncoding.EncodeToString(wrongDataB))
	t.Setenv(wrongIdxEnv, base64.StdEncoding.EncodeToString(wrongIdxB))
	wrongKeys, err := store.LoadCryptoKeyRingFromEnv(wrongDataEnv, indexEnv)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(ctx, targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.LookupIdentityByTelegramUID(ctx, wrongKeys, 9007199254740993); !errors.Is(err, store.ErrWrongKey) {
		t.Fatalf("expected ErrWrongKey decrypting identity with wrong data key, got %v", err)
	}
	id1, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740993)
	if err != nil {
		t.Fatal(err)
	}
	id2, _, err := st.LookupIdentityByTelegramUID(ctx, keys, 9007199254740995)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetPrivateRuleByOwnerAndExactName(ctx, wrongKeys, id1.ID, "alpha", false); !errors.Is(err, store.ErrWrongKey) {
		t.Fatalf("expected ErrWrongKey decrypting private rule with wrong data key, got %v", err)
	}
	rule1, _, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, id1.ID, "alpha", false)
	if err != nil {
		t.Fatal(err)
	}
	rule2, _, err := st.GetPrivateRuleByOwnerAndExactName(ctx, keys, id2.ID, "CANARY_PRIVATE_RULE_SECRET_8822", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Wrong keys + recomputed plan against same target -> rejected as target_key_mismatch!
	wrongPlan, _ := Plan(PlanOptions{ConfigPath: cfgPath, TargetPath: targetPath, KeyEnv: wrongDataEnv, IndexKeyEnv: wrongIdxEnv})
	wrongApply, wrongApplyCode := Apply(ctx, ApplyOptions{
		ConfigPath:   cfgPath,
		TargetPath:   targetPath,
		KeyEnv:       wrongDataEnv,
		IndexKeyEnv:  wrongIdxEnv,
		ExpectPlanID: wrongPlan.PlanID,
	})
	if wrongApplyCode != ExitBlocked || wrongApply.Findings[0].Code != "target_key_mismatch" {
		t.Fatalf("expected target_key_mismatch exit 2, got code=%d rep=%+v", wrongApplyCode, wrongApply)
	}

	// 3. Cross-record ciphertext swap in SQLite MUST fail authenticated decryption due to AAD binding!
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(targetPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE private_rules SET payload_enc = ? WHERE id = ?`, rule2.PayloadEnc, rule1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE identities SET profile_enc = ? WHERE id = ?`, id2.ProfileEnc, id1.ID); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	st2, err := store.Open(ctx, targetPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	if _, _, err := st2.GetPrivateRuleByOwnerAndExactName(ctx, keys, id1.ID, "alpha", false); !errors.Is(err, store.ErrDecryptFailed) {
		t.Fatalf("cross-record private_rules ciphertext swap MUST fail with ErrDecryptFailed, got %v", err)
	}
	if _, _, err := st2.LookupIdentityByTelegramUID(ctx, keys, 9007199254740993); !errors.Is(err, store.ErrDecryptFailed) {
		t.Fatalf("cross-record identities ciphertext swap MUST fail with ErrDecryptFailed, got %v", err)
	}

	// 4. Bit-flip tampering of rule2 ciphertext MUST fail decryption!
	var env store.EncryptedEnvelope
	if err := json.Unmarshal([]byte(rule2.PayloadEnc), &env); err != nil {
		t.Fatal(err)
	}
	ct, _ := base64.StdEncoding.DecodeString(env.CT)
	ct[len(ct)-1] ^= 0x80
	env.CT = base64.StdEncoding.EncodeToString(ct)
	tampered, _ := json.Marshal(env)
	tamperedRec := *rule2
	tamperedRec.PayloadEnc = string(tampered)
	if _, err := store.DecryptPrivateRulePayload(keys, tamperedRec); !errors.Is(err, store.ErrDecryptFailed) {
		t.Fatalf("tampered ciphertext MUST fail with ErrDecryptFailed, got %v", err)
	}
}
