package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
)

func TestM15SchemaV8ToV9DeduplicatedScriptProjectionAndRecovery(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	privDir := filepath.Join(t.TempDir(), "v8_to_v9")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(privDir, 0o700)
	dbPath := filepath.Join(privDir, "koigo.db")

	// Build a synthetic v8 database first and seed legacy rows.
	rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `PRAGMA foreign_keys = ON;`); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationSet(ctx, rawDB, schemaMigrations[:8]); err != nil {
		t.Fatalf("apply v8: %v", err)
	}
	seedLegacyV02Rows(t, ctx, rawDB, now)
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dbPath, 0o600)

	// Open upgrades v8 -> v9 atomically.
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open v8->v9: %v", err)
	}
	defer st.Close()

	ver, err := st.SchemaVersion(ctx)
	if err != nil || ver != 9 {
		t.Fatalf("SchemaVersion = %d (err=%v), want 9", ver, err)
	}

	// Legacy v0.2 task snapshot stays intact with nil/empty Scripts.
	legSnap, err := st.GetTaskSnapshot(ctx, "alice", "t_leg_1")
	if err != nil || len(legSnap.Units) != 1 || len(legSnap.Units[0].Scripts) != 0 {
		t.Fatalf("legacy task snapshot damaged: snap=%+v err=%v", legSnap, err)
	}

	// Admit a 2-backend x 3-node task with 2 scripts (1 media + 1 ip); verify deduplication!
	manifests := []TaskScriptManifest{
		{
			ScriptID:      "script#0",
			ScriptType:    "media",
			DisplayName:   "YouTube",
			SourceKind:    "file",
			ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ContentBytes:  6134,
			TimeoutMs:     6000,
			Rank:          10,
		},
		{
			ScriptID:      "GEOIP_INBOUND",
			ScriptType:    "ip",
			DisplayName:   "GEOIP_INBOUND",
			SourceKind:    "inline",
			ContentSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			ContentBytes:  128,
			TimeoutMs:     5000,
			Rank:          -100,
		},
	}
	admitRes, err := st.AdmitTask(ctx, AdmitInput{
		OwnerID:     "tg:owner1",
		IdemHash:    "idem-m15-v9",
		RequestHash: "req-m15-v9",
		Mode:        task.ModePing,
		BackendIDs:  []string{"beA", "beB"},
		UnitSpecs: []AdmitUnitSpec{
			{BackendID: "beA", Mode: task.ModePing, NodeCost: 3, WorkCost: 0, Scripts: manifests},
			{BackendID: "beB", Mode: task.ModePing, NodeCost: 3, WorkCost: 0, Scripts: manifests},
		},
		DisplayAliases: []string{"HK 01", "JP 02", "US 03"},
		PublicOptions:  PublicTaskOptions{BackendIDs: []string{"beA", "beB"}, NodeCount: 3, SourceKind: "local"},
		Now:            now,
	})
	if err != nil {
		t.Fatalf("AdmitTask: %v", err)
	}

	// Verify task_scripts stores exactly 2 deduplicated rows (NOT 6 per slot or 4 per unit!),
	// while unit_scripts projects 4 unit-level rows (2 per unit).
	var tsCount, usCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM task_scripts WHERE task_id = ?`, admitRes.Task.ID).Scan(&tsCount); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM unit_scripts WHERE task_id = ?`, admitRes.Task.ID).Scan(&usCount); err != nil {
		t.Fatal(err)
	}
	if tsCount != 2 || usCount != 4 {
		t.Fatalf("expected task_scripts=2 unit_scripts=4, got task_scripts=%d unit_scripts=%d", tsCount, usCount)
	}

	// Record a slot with TEST_SCRIPT valid + missing + GEOIP redacted and verify GetTaskSnapshot projection.
	slot0 := task.SlotResult{
		InputIndex: 0,
		InputName:  "HK 01",
		Status:     task.SlotCompleted,
		Usable:     true,
		Matrices: []miaospeed.DecodedMatrix{
			{
				Type:    miaospeed.MatrixScriptTest,
				Status:  miaospeed.MatrixStatusOK,
				Quality: miaospeed.MatrixQualityValid,
				Script:  &miaospeed.ScriptResult{Key: "script#0", Text: "不解锁", Background: "239,107,115", TimeElapsed: 80},
			},
			miaospeed.MissingScriptMatrix("script#9"),
			{
				Type:    miaospeed.MatrixInboundGeoIP,
				Status:  miaospeed.MatrixStatusOK,
				Quality: miaospeed.MatrixQualityValid,
				GeoIP: &miaospeed.MultiStacks{
					MainStack: &miaospeed.GeoInfo{CountryCode: "US", ASN: 13335, IP: "203.0.113.42"},
				},
			},
		},
	}
	pms := SanitizeSlotMetrics(slot0)
	if len(pms) != 3 {
		t.Fatalf("SanitizeSlotMetrics len = %d, want 3", len(pms))
	}
	// Missing script must preserve its script key for column alignment!
	mMiss, ok := pms[1].Value.(map[string]any)
	if !ok || mMiss["key"] != "script#9" || pms[1].Quality != string(miaospeed.MatrixQualityMissing) {
		t.Fatalf("missing script metric lost key: %+v", pms[1])
	}
	// GEO IP must be masked!
	geoRed, ok := pms[2].Value.(*miaospeed.MultiStacks)
	if !ok || geoRed == nil || geoRed.MainStack == nil || geoRed.MainStack.IP != "203.0.*.*" {
		t.Fatalf("GEO metric IP not masked: %+v", pms[2])
	}

	// Verify GetTaskSnapshot returns ordered unit Scripts on both units.
	snap, err := st.GetTaskSnapshot(ctx, "tg:owner1", admitRes.Task.ID)
	if err != nil {
		t.Fatalf("GetTaskSnapshot: %v", err)
	}
	if len(snap.Units) != 2 || len(snap.Units[0].Scripts) != 2 || len(snap.Units[1].Scripts) != 2 {
		t.Fatalf("expected 2 units x 2 scripts in snapshot: %+v", snap.Units)
	}
	if snap.Units[0].Scripts[0].ScriptID != "script#0" || snap.Units[0].Scripts[0].DisplayName != "YouTube" ||
		snap.Units[0].Scripts[1].ScriptID != "GEOIP_INBOUND" || snap.Units[0].Scripts[1].ScriptType != "ip" {
		t.Fatalf("unexpected unit scripts order/content: %+v", snap.Units[0].Scripts)
	}

	// RecoverOnStartup must remain idempotent with schema v9 tables present.
	rep1, err := st.RecoverOnStartup(ctx, now.Add(time.Minute))
	if err != nil || rep1.RecoveredTasks != 1 || rep1.InterruptedUnits != 2 || rep1.ReleasedQuotaRows != 2 {
		t.Fatalf("first RecoverOnStartup unexpected: rep=%+v err=%v", rep1, err)
	}
	rep2, err := st.RecoverOnStartup(ctx, now.Add(2*time.Minute))
	if err != nil || rep2.RecoveredTasks != 0 || rep2.CancelledUnits != 0 {
		t.Fatalf("second RecoverOnStartup not idempotent: rep=%+v err=%v", rep2, err)
	}

	// After recovery, script manifests remain readable and raw DB bytes contain zero raw JS / raw IP.
	snapAfter, err := st.GetTaskSnapshot(ctx, "tg:owner1", admitRes.Task.ID)
	if err != nil || len(snapAfter.Units[0].Scripts) != 2 {
		t.Fatalf("scripts damaged after RecoverOnStartup: snap=%+v err=%v", snapAfter, err)
	}
	rawBytes, _ := os.ReadFile(dbPath)
	if strings.Contains(string(rawBytes), "203.0.113.42") || strings.Contains(string(rawBytes), "function handler") {
		t.Fatalf("DB file leaked unmasked IP or raw JS source")
	}
}
