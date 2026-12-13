package render

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/render/testfont"
	"github.com/JJDonald/KoiGo/internal/store"
)

func mustLoadSyntheticFontBundle(t *testing.T) *FontBundle {
	t.Helper()
	root := t.TempDir()
	fontsDir := filepath.Join(root, "fonts")
	if err := os.MkdirAll(fontsDir, 0o700); err != nil {
		t.Fatalf("mkdir fonts: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fontsDir, "synthetic-cjk.ttf"), testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
		t.Fatalf("write synthetic font: %v", err)
	}
	fb, err := LoadFontBundle(FontConfig{ResourcesRoot: root})
	if err != nil {
		t.Fatalf("LoadFontBundle synthetic: %v", err)
	}
	return fb
}

func sampleDownloadSnapshot(t *testing.T) (*store.TaskSnapshot, store.UnitSnapshot, *store.TaskCostSummary) {
	t.Helper()
	fin := time.Date(2026, 12, 13, 12, 34, 56, 0, time.UTC)
	// Deliberately provide out-of-order SlotSnapshots to verify alignment by (unit_id, input_index)!
	unit := store.UnitSnapshot{
		ID:         "unit_beA",
		BackendID:  "beA",
		Status:     store.TaskPartial,
		ReasonCode: "partial",
		Stats:      store.UnitPublicStats{TotalNodes: 7},
		Slots: []store.SlotSnapshot{
			{
				InputIndex: 6,
				Name:       "冲突节点",
				Status:     "conflict",
				Usable:     false,
				ReasonCode: "conflict",
			},
			{
				InputIndex: 2,
				Name:       "香港 BGP", // duplicate name!
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(42), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(88), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(12_500_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(25_000_000), Quality: "valid"},
					// Real gap at second 3 (0) -> must stay broken in sparkline, never plotted as valid!
					{Type: string(miaospeed.MatrixPerSecondSpeed), Value: uint64(12_500_000), Values: []uint64{8_000_000, 15_000_000, 0, 14_000_000, 25_000_000}, Quality: "valid"},
				},
			},
			{
				InputIndex: 0,
				Name:       "香港 BGP", // duplicate name, same speed -> tie must preserve original order!
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(35), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(70), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(12_500_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(28_000_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixPerSecondSpeed), Value: uint64(12_500_000), Values: []uint64{10_000_000, 12_000_000, 16_000_000, 28_000_000, 22_000_000}, Quality: "valid"},
				},
			},
			{
				InputIndex: 1,
				Name:       "🚀🇭🇰 超长中文节点名称测试_带有控制符\x1b[31m和双向覆盖\u202e以及私有字形\uE123_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_尾部校验",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(18), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(45), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(32_000_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(48_000_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixPerSecondSpeed), Value: uint64(32_000_000), Values: []uint64{25_000_000, 35_000_000, 48_000_000, 30_000_000, 22_000_000}, Quality: "valid"},
				},
			},
			{
				InputIndex: 3,
				Name:       "零速无效节点",
				Status:     "completed",
				Usable:     false,
				ReasonCode: miaospeed.ReasonZeroDownload,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(0), Quality: "no_data", Reason: miaospeed.ReasonZeroLatency},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(0), Quality: "no_data", Reason: miaospeed.ReasonZeroLatency},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(0), Quality: "no_data", Reason: miaospeed.ReasonZeroDownload},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(0), Quality: "no_data", Reason: miaospeed.ReasonZeroDownload},
				},
			},
			{
				InputIndex: 4,
				Name:       "超时节点",
				Status:     "node_failed",
				Usable:     false,
				ReasonCode: "timeout",
			},
			{
				InputIndex: 5,
				Name:       "缺失节点",
				Status:     "missing",
				Usable:     false,
				ReasonCode: "missing",
			},
		},
	}
	// Round-trip through JSON to verify []any / float64 behavior matching SQLite recovery!
	rawJSON, err := json.Marshal(unit)
	if err != nil {
		t.Fatalf("marshal unit: %v", err)
	}
	var rtUnit store.UnitSnapshot
	if err := json.Unmarshal(rawJSON, &rtUnit); err != nil {
		t.Fatalf("unmarshal unit: %v", err)
	}

	snap := &store.TaskSnapshot{
		ID:         "task_m14_demo_001",
		Status:     store.TaskPartial,
		Mode:       "speed",
		CreatedAt:  fin.Add(-10 * time.Second),
		FinishedAt: &fin,
		Units:      []store.UnitSnapshot{rtUnit},
	}
	cost := &store.TaskCostSummary{
		TaskID:           snap.ID,
		PlannedNodeUnits: 7,
		PlannedWorkUnits: 56,
		SettledNodeUnits: 7,
		SettledWorkUnits: 56,
		Units: []store.TaskQuotaUnitRecord{
			{UnitID: rtUnit.ID, BackendID: rtUnit.BackendID, NodeCost: 7, WorkCost: 56, QuotaState: "used"},
		},
	}
	return snap, rtUnit, cost
}

func TestBuildUnitViewOrderingUnitsGapsAndFallbacks(t *testing.T) {
	snap, unit, cost := sampleDownloadSnapshot(t)
	origMap := map[int]int{0: 0, 1: 2, 2: 4, 3: 6, 4: 8, 5: 10, 6: 12} // 0-based -> displayed as 1-based #1, #3, #5...
	unitPlan := &command.UnitPlanSummary{
		DurationS: 8,
		Threads:   1,
	}

	view := BuildUnitView(BuildUnitViewInput{
		Snapshot:              snap,
		Unit:                  unit,
		BackendAlias:          "香港专线-A",
		UnitPlan:              unitPlan,
		ProvenOriginalByInput: origMap,
		SortMode:              command.SortAvgSpeedDesc,
		SortProven:            true,
		SpeedUnit:             SpeedUnitDecimalMBps,
		CostSummary:           cost,
	})

	if !view.HasDisplayableData {
		t.Fatalf("expected HasDisplayableData=true")
	}
	if !view.HasSpeedSeries {
		t.Fatalf("expected HasSpeedSeries=true from JSON-roundtripped SPEED_PER_SECOND Values")
	}
	if view.IndexLabel != "原序号" {
		t.Fatalf("IndexLabel = %q, want 原序号", view.IndexLabel)
	}
	if len(view.Rows) != 7 {
		t.Fatalf("len(Rows) = %d, want 7", len(view.Rows))
	}

	// Expected order under AvgSpeedDesc:
	// 0: input 1 (32 MB/s, origIdx 2 -> #3)
	// 1: input 0 (12.50 MB/s, origIdx 0 -> #1, duplicate "香港 BGP" first!)
	// 2: input 2 (12.50 MB/s, origIdx 4 -> #5, duplicate "香港 BGP" second — tie preserves input/orig order!)
	// Tail (non-positive / failed / missing / conflict) in input order:
	// 3: input 3 (zero_download -> 0.00 MB/s(无效), RTT 0ms(无效))
	// 4: input 4 (timeout)
	// 5: input 5 (missing)
	// 6: input 6 (conflict)
	wantInputs := []int{1, 0, 2, 3, 4, 5, 6}
	wantDispIdx := []int{3, 1, 5, 7, 9, 11, 13}
	for i := range wantInputs {
		if view.Rows[i].InputIndex != wantInputs[i] || view.Rows[i].DisplayIndex != wantDispIdx[i] {
			t.Fatalf("row[%d] got (input=%d, disp=#%d), want (input=%d, disp=#%d)",
				i, view.Rows[i].InputIndex, view.Rows[i].DisplayIndex, wantInputs[i], wantDispIdx[i])
		}
	}

	// Verify decimal MB/s conversion: 12,500,000 B/s = 12.50 MB/s (NOT 11.92 MiB/s!).
	if view.Rows[1].AvgSpeed.Display != "12.50 MB/s" {
		t.Fatalf("row[1].AvgSpeed = %q, want 12.50 MB/s", view.Rows[1].AvgSpeed.Display)
	}
	// Verify gap preservation in SPEED_PER_SECOND (input 2 had [8M, 15M, 0, 14M, 25M]).
	if len(view.Rows[2].SpeedSeries) != 5 || view.Rows[2].SpeedSeries[2].Valid {
		t.Fatalf("row[2] sparkline gap not preserved: %+v", view.Rows[2].SpeedSeries)
	}
	// Verify zero invalid semantics vs missing/timeout/conflict.
	if view.Rows[3].RTT.Display != "0ms(无效)" || view.Rows[3].AvgSpeed.Display != "0.00 MB/s(无效)" {
		t.Fatalf("zero row = rtt:%q avg:%q", view.Rows[3].RTT.Display, view.Rows[3].AvgSpeed.Display)
	}
	if view.Rows[4].AvgSpeed.Display != "超时" || view.Rows[5].AvgSpeed.Display != "缺失" || view.Rows[6].AvgSpeed.Display != "冲突" {
		t.Fatalf("tail displays = timeout:%q missing:%q conflict:%q",
			view.Rows[4].AvgSpeed.Display, view.Rows[5].AvgSpeed.Display, view.Rows[6].AvgSpeed.Display)
	}
	// Verify control & bidi override stripped from node name.
	if strings.Contains(view.Rows[0].Name, "\x1b") || strings.Contains(view.Rows[0].Name, "\u202e") {
		t.Fatalf("unsafe control/bidi leaked into view name: %q", view.Rows[0].Name)
	}

	// Verify explicit Mbps & MiB/s units.
	viewMbps := BuildUnitView(BuildUnitViewInput{
		Snapshot: snap, Unit: unit, SpeedUnit: SpeedUnitMbps, SortMode: command.SortAvgSpeedDesc, SortProven: true,
	})
	if viewMbps.Rows[1].AvgSpeed.Display != "100.00 Mbps" {
		t.Fatalf("Mbps display = %q, want 100.00 Mbps", viewMbps.Rows[1].AvgSpeed.Display)
	}
	viewMiB := BuildUnitView(BuildUnitViewInput{
		Snapshot: snap, Unit: unit, SpeedUnit: SpeedUnitBinaryMiBps, SortMode: command.SortAvgSpeedDesc, SortProven: true,
	})
	if viewMiB.Rows[1].AvgSpeed.Display != "11.92 MiB/s" {
		t.Fatalf("MiB/s display = %q, want 11.92 MiB/s", viewMiB.Rows[1].AvgSpeed.Display)
	}

	// Verify latency RTTAsc NEVER puts 0ms(无效) first!
	pingSnap := *snap
	pingSnap.Mode = "ping"
	viewPing := BuildUnitView(BuildUnitViewInput{
		Snapshot: &pingSnap, Unit: unit, SortMode: command.SortRTTAsc, SortProven: true,
	})
	if viewPing.Rows[0].InputIndex != 1 || viewPing.Rows[0].RTT.Display != "18ms" {
		t.Fatalf("RTTAsc fastest = input %d (%q), want input 1 (18ms)", viewPing.Rows[0].InputIndex, viewPing.Rows[0].RTT.Display)
	}
	if viewPing.Rows[3].InputIndex != 3 || viewPing.Rows[3].RTT.Display != "0ms(无效)" {
		t.Fatalf("RTTAsc 0ms row should be placed at tail after valid positive rows, got pos 3 = input %d (%q)", viewPing.Rows[3].InputIndex, viewPing.Rows[3].RTT.Display)
	}

	// Verify historical/restart fallback when OrigIndices & SortMode & PlanProven are absent.
	viewHist := BuildUnitView(BuildUnitViewInput{Snapshot: snap, Unit: unit})
	if viewHist.IndexLabel != "输入序号" || viewHist.SortMode != string(command.SortOrigin) || viewHist.PlanProven {
		t.Fatalf("historical fallback mismatch: idx=%q sort=%q proven=%v", viewHist.IndexLabel, viewHist.SortMode, viewHist.PlanProven)
	}

	// Verify planned vs settled cost mismatch detection (e.g. cancelled unit with quota released).
	costMismatch := &store.TaskCostSummary{
		TaskID: snap.ID, PlannedNodeUnits: 7, PlannedWorkUnits: 56, SettledNodeUnits: 0, SettledWorkUnits: 0,
		Units: []store.TaskQuotaUnitRecord{
			{UnitID: unit.ID, BackendID: unit.BackendID, NodeCost: 7, WorkCost: 56, QuotaState: "released"},
		},
	}
	viewCost := BuildUnitView(BuildUnitViewInput{Snapshot: snap, Unit: unit, CostSummary: costMismatch})
	if !viewCost.CostMismatch || viewCost.PlannedNodes != 7 || viewCost.SettledNodes != 0 {
		t.Fatalf("expected CostMismatch=true, planned=7, settled=0; got %+v", viewCost.Summary())
	}

	// Verify desensitized summary matches text pages.
	sum := view.Summary()
	if len(sum.Rows) != 7 || sum.Rows[2].SparkGapPts != 1 || sum.Rows[2].SparkValidPts != 4 {
		t.Fatalf("desensitized summary spark mismatch: %+v", sum.Rows[2])
	}
	txtPages := FormatUnitTextPages(view, 32, 4096)
	if len(txtPages) != 1 || !strings.Contains(txtPages[0], "12.50 MB/s") || !strings.Contains(txtPages[0], "0ms(无效)") {
		t.Fatalf("unexpected text page: %v", txtPages)
	}
}

func TestBuildUnitViewAllFailedRejectsPNG(t *testing.T) {
	unit := store.UnitSnapshot{
		ID:        "u_fail",
		BackendID: "beA",
		Status:    store.TaskFailed,
		Stats:     store.UnitPublicStats{TotalNodes: 2},
		Slots: []store.SlotSnapshot{
			{InputIndex: 0, Name: "节点A", Status: "node_failed", Usable: false, ReasonCode: "timeout"},
			{InputIndex: 1, Name: "节点B", Status: "missing", Usable: false, ReasonCode: "missing"},
		},
	}
	snap := &store.TaskSnapshot{ID: "t_fail", Mode: "ping", Status: store.TaskFailed, Units: []store.UnitSnapshot{unit}}
	view := BuildUnitView(BuildUnitViewInput{Snapshot: snap, Unit: unit})
	if view.HasDisplayableData {
		t.Fatalf("all-failed unit MUST have HasDisplayableData=false")
	}
	if _, err := PlanPagination(view, DefaultRenderOptions()); !errors.Is(err, ErrNoDisplayableUnitData) {
		t.Fatalf("expected ErrNoDisplayableUnitData, got %v", err)
	}

	// All-zero unusable completed slots (no_usable_results) MUST ALSO reject PNG (no fake green PNG!).
	unitZero := store.UnitSnapshot{
		ID:         "u_zero",
		BackendID:  "beA",
		Status:     store.TaskFailed,
		ReasonCode: "no_usable_results",
		Stats:      store.UnitPublicStats{TotalNodes: 2, CompletedSlots: 2, UsableSlots: 0},
		Slots: []store.SlotSnapshot{
			{InputIndex: 0, Name: "零延迟A", Status: "completed", Usable: false, Metrics: []store.PublicMetric{{Type: string(miaospeed.MatrixRTTPing), Value: uint16(0), Quality: "no_data", Reason: miaospeed.ReasonZeroLatency}}},
			{InputIndex: 1, Name: "零延迟B", Status: "completed", Usable: false, Metrics: []store.PublicMetric{{Type: string(miaospeed.MatrixRTTPing), Value: uint16(0), Quality: "no_data", Reason: miaospeed.ReasonZeroLatency}}},
		},
	}
	viewZero := BuildUnitView(BuildUnitViewInput{Snapshot: snap, Unit: unitZero})
	if viewZero.HasDisplayableData {
		t.Fatalf("all-zero unusable unit MUST have HasDisplayableData=false")
	}
}

func TestLoadFontBundleSecurityAndCoverage(t *testing.T) {
	// 1. Missing resources_root
	if _, err := LoadFontBundle(FontConfig{}); !errors.Is(err, ErrMissingResourcesRoot) {
		t.Fatalf("empty root: got %v, want ErrMissingResourcesRoot", err)
	}
	// 2. Remote URL root
	if _, err := LoadFontBundle(FontConfig{ResourcesRoot: "https://evil.example/fonts"}); !errors.Is(err, ErrFontPathInvalid) {
		t.Fatalf("remote root: got %v, want ErrFontPathInvalid", err)
	}

	root := t.TempDir()
	fontsDir := filepath.Join(root, "fonts")
	if err := os.MkdirAll(fontsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// 3. Empty dir -> ErrFontNotFound
	if _, err := LoadFontBundle(FontConfig{ResourcesRoot: root}); !errors.Is(err, ErrFontNotFound) {
		t.Fatalf("empty dir: got %v, want ErrFontNotFound", err)
	}
	// 4. Latin-only font -> ErrInsufficientCJKFont (A23!)
	latinPath := filepath.Join(fontsDir, "latin-only.ttf")
	if err := os.WriteFile(latinPath, testfont.BuildLatinOnlyTTF(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFontBundle(FontConfig{ResourcesRoot: root}); !errors.Is(err, ErrInsufficientCJKFont) {
		t.Fatalf("latin-only scan: got %v, want ErrInsufficientCJKFont", err)
	}
	if _, err := LoadFontBundle(FontConfig{ResourcesRoot: root, FontPath: "fonts/latin-only.ttf"}); !errors.Is(err, ErrInsufficientCJKFont) {
		t.Fatalf("latin-only explicit: got %v, want ErrInsufficientCJKFont", err)
	}

	// 5. Path traversal, abs path, URL, wrong extension, symlink escape
	outsideDir := t.TempDir()
	outsideFont := filepath.Join(outsideDir, "outside-cjk.ttf")
	if err := os.WriteFile(outsideFont, testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
		t.Fatal(err)
	}
	badPaths := []string{
		"../outside-cjk.ttf",
		"fonts/../../outside-cjk.ttf",
		outsideFont,
		"https://cdn.example/font.ttf",
		"file:///etc/passwd.ttf",
		"fonts/not-a-font.png",
	}
	for _, bp := range badPaths {
		if _, err := LoadFontBundle(FontConfig{ResourcesRoot: root, FontPath: bp}); !errors.Is(err, ErrFontPathInvalid) {
			t.Fatalf("bad font_path %q: got %v, want ErrFontPathInvalid", bp, err)
		}
	}

	// Symlink escape test (skip only if OS denies unprivileged symlink creation on Windows).
	symPath := filepath.Join(fontsDir, "escape.ttf")
	if err := os.Symlink(outsideFont, symPath); err == nil {
		if _, lErr := LoadFontBundle(FontConfig{ResourcesRoot: root, FontPath: "fonts/escape.ttf"}); !errors.Is(lErr, ErrFontPathInvalid) {
			t.Fatalf("symlink escape: got %v, want ErrFontPathInvalid", lErr)
		}
		_ = os.Remove(symPath)
	} else if runtime.GOOS != "windows" {
		t.Fatalf("symlink failed on non-windows: %v", err)
	}

	// 6. Valid CJK font inside resources_root/fonts/ succeeds and only exposes basename!
	cjkPath := filepath.Join(fontsDir, "cjk-valid.ttf")
	if err := os.WriteFile(cjkPath, testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
		t.Fatal(err)
	}
	fb, err := LoadFontBundle(FontConfig{ResourcesRoot: root, FontPath: "fonts/cjk-valid.ttf", MonoFontPath: "fonts/latin-only.ttf"})
	if err != nil {
		t.Fatalf("valid CJK + mono font failed: %v", err)
	}
	if fb.PrimaryLabel != "cjk-valid.ttf" || strings.Contains(fb.PrimaryLabel, string(filepath.Separator)) {
		t.Fatalf("PrimaryLabel leaked path: %q", fb.PrimaryLabel)
	}
	if fb.NumericLabel != "latin-only.ttf" {
		t.Fatalf("NumericLabel = %q, want latin-only.ttf", fb.NumericLabel)
	}

	// 7. When running on Windows with local C:\Windows\Fonts\msyh.ttc, verify real .ttc parsing too.
	if winTTC := `C:\Windows\Fonts\msyh.ttc`; runtime.GOOS == "windows" {
		if data, rErr := os.ReadFile(winTTC); rErr == nil && len(data) > 0 && int64(len(data)) <= MaxLocalFontFileBytes {
			ttcDst := filepath.Join(fontsDir, "msyh-copy.ttc")
			if wErr := os.WriteFile(ttcDst, data, 0o600); wErr == nil {
				if ttcFB, tErr := LoadFontBundle(FontConfig{ResourcesRoot: root, FontPath: "fonts/msyh-copy.ttc"}); tErr != nil {
					t.Fatalf("real .ttc parse failed: %v", tErr)
				} else if ttcFB.Primary == nil {
					t.Fatalf("expected non-nil Primary from .ttc")
				}
			}
		}
	}
}

func TestSelectMediaRouteBoundaries(t *testing.T) {
	lim := DefaultMediaRouteLimits()

	// Exact 3999 vs 4000 threshold (non-cropping §4.3, A23)
	r3999 := SelectMediaRoute(3999, 3999, 512*1024, lim)
	if r3999.Route != RoutePhoto || r3999.NeedsRepagination {
		t.Fatalf("3999x3999 got %+v, want photo", r3999)
	}
	r4000H := SelectMediaRoute(1040, 4000, 512*1024, lim)
	if r4000H.Route != RouteDocument || r4000H.NeedsRepagination {
		t.Fatalf("1040x4000 got %+v, want document", r4000H)
	}
	r4000W := SelectMediaRoute(4000, 1040, 512*1024, lim)
	if r4000W.Route != RouteDocument {
		t.Fatalf("4000x1040 got %+v, want document", r4000W)
	}

	// W + H > 10000 even if photo_max_dimension were higher
	hiLim := lim
	hiLim.PhotoMaxDimension = 6000
	rSum := SelectMediaRoute(5000, 5001, 512*1024, hiLim)
	if rSum.Route != RouteDocument {
		t.Fatalf("5000+5001 > 10000 got %+v, want document", rSum)
	}

	// Aspect ratio > 20
	rAspectOK := SelectMediaRoute(100, 2000, 50*1024, lim)
	if rAspectOK.Route != RoutePhoto {
		t.Fatalf("aspect 20.0 got %+v, want photo", rAspectOK)
	}
	rAspectOver := SelectMediaRoute(100, 2001, 50*1024, lim)
	if rAspectOver.Route != RouteDocument {
		t.Fatalf("aspect 20.01 got %+v, want document", rAspectOver)
	}

	// Size caps: >10 MiB photo -> document; >20 MiB -> NeedsRepagination
	rBigPhoto := SelectMediaRoute(1200, 800, DefaultPhotoMaxBytes+1, lim)
	if rBigPhoto.Route != RouteDocument || rBigPhoto.NeedsRepagination {
		t.Fatalf("10MiB+1 got %+v, want document without repagination", rBigPhoto)
	}
	rTooBig := SelectMediaRoute(1200, 800, DefaultDocumentMaxBytes+1, lim)
	if !rTooBig.NeedsRepagination {
		t.Fatalf("20MiB+1 got %+v, want NeedsRepagination=true", rTooBig)
	}

	// Safe filename never contains user-controlled text
	if fn := SafeResultFilename("speed", 1, 2); fn != "koigo-speed-01-p02.png" {
		t.Fatalf("SafeResultFilename = %q", fn)
	}
	if fn := SafeResultFilename("ping", 3, 1); fn != "koigo-ping-03-p01.png" {
		t.Fatalf("SafeResultFilename ping = %q", fn)
	}

	// Caption bounded <= 1024 runes
	longView := UnitResultView{
		Brand:        "KoiGo",
		BackendAlias: strings.Repeat("长别名", 400),
		ModeLabel:    "下载测速",
		StatusLabel:  "已完成",
		SortLabel:    "平均速度降序",
		UsableCount:  3,
		TotalCount:   3,
	}
	capText := FormatResultCaption(longView, 1, 2)
	if utf8.RuneCountInString(capText) > 1024 || !utf8.ValidString(capText) {
		t.Fatalf("caption exceeded limit or invalid utf8: runes=%d", utf8.RuneCountInString(capText))
	}
}

func assertPNGCleanAndDecodable(t *testing.T, data []byte, forbidden ...string) (int, int) {
	t.Helper()
	if len(data) < 24 || !bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("missing PNG signature (len=%d)", len(data))
	}
	// Walk PNG chunks to verify zero ancillary text/metadata chunks (tEXt, zTXt, iTXt)!
	off := 8
	for off+12 <= len(data) {
		chunkLen := int(binary.BigEndian.Uint32(data[off : off+4]))
		chunkType := string(data[off+4 : off+8])
		if chunkType == "tEXt" || chunkType == "zTXt" || chunkType == "iTXt" {
			t.Fatalf("unexpected PNG metadata text chunk %q", chunkType)
		}
		off += 12 + chunkLen
		if chunkType == "IEND" {
			break
		}
	}
	for _, secret := range forbidden {
		if secret != "" && bytes.Contains(data, []byte(secret)) {
			t.Fatalf("forbidden secret %q leaked into PNG bytes", secret)
		}
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("png.DecodeConfig: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if img.Bounds().Dx() != cfg.Width || img.Bounds().Dy() != cfg.Height {
		t.Fatalf("decoded bounds mismatch")
	}
	return cfg.Width, cfg.Height
}

func TestRenderPNGDecodeTruncationPaginationLimitsAndPool(t *testing.T) {
	fb := mustLoadSyntheticFontBundle(t)
	pool := NewPool(1)
	r, err := NewRenderer(fb, pool)
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}

	snap, unit, cost := sampleDownloadSnapshot(t)
	origMap := map[int]int{0: 0, 1: 2, 2: 4, 3: 6, 4: 8, 5: 10, 6: 12}
	view := BuildUnitView(BuildUnitViewInput{
		Snapshot:              snap,
		Unit:                  unit,
		BackendAlias:          "香港专线-A",
		UnitPlan:              &command.UnitPlanSummary{DurationS: 8, Threads: 1},
		ProvenOriginalByInput: origMap,
		SortMode:              command.SortAvgSpeedDesc,
		SortProven:            true,
		SpeedUnit:             SpeedUnitDecimalMBps,
		CostSummary:           cost,
	})

	// 1. Single-page download PNG (with sparklines + gaps + CJK + duplicate + long name + emoji + controls)
	pages, err := r.RenderAllPages(context.Background(), view, DefaultRenderOptions())
	if err != nil {
		t.Fatalf("RenderAllPages download: %v", err)
	}
	if len(pages) != 1 {
		t.Fatalf("expected 1 page, got %d", len(pages))
	}
	w, h := assertPNGCleanAndDecodable(t, pages[0].PNG, "bot_token_secret", "https://private.sub")
	if w != pages[0].Width || h != pages[0].Height || pages[0].Route.Route != RoutePhoto {
		t.Fatalf("unexpected page[0] dims/route: %dx%d route=%+v", w, h, pages[0].Route)
	}

	// 2. Latency PNG (independent width, no speed columns)
	pingSnap := *snap
	pingSnap.Mode = "ping"
	pingView := BuildUnitView(BuildUnitViewInput{
		Snapshot:     &pingSnap,
		Unit:         unit,
		BackendAlias: "东京节点-B",
		UnitPlan:     &command.UnitPlanSummary{},
		SortMode:     command.SortRTTAsc,
		SortProven:   true,
	})
	pingPages, err := r.RenderAllPages(context.Background(), pingView, DefaultRenderOptions())
	if err != nil {
		t.Fatalf("RenderAllPages ping: %v", err)
	}
	pw, _ := assertPNGCleanAndDecodable(t, pingPages[0].PNG)
	if pw >= w {
		t.Fatalf("expected ping width (%d) < speed-with-sparkline width (%d)", pw, w)
	}

	// 3. Multi-page pagination (7 rows, 3 per page -> 3 pages; each decodable and distinct)
	mpOpts := DefaultRenderOptions()
	mpOpts.RowsPerPage = 3
	mpPages, err := r.RenderAllPages(context.Background(), view, mpOpts)
	if err != nil {
		t.Fatalf("RenderAllPages multi-page: %v", err)
	}
	if len(mpPages) != 3 {
		t.Fatalf("expected 3 pages, got %d", len(mpPages))
	}
	if mpPages[0].RowStart != 0 || mpPages[0].RowEnd != 3 ||
		mpPages[1].RowStart != 3 || mpPages[1].RowEnd != 6 ||
		mpPages[2].RowStart != 6 || mpPages[2].RowEnd != 7 {
		t.Fatalf("unexpected row slices: %+v %+v %+v", mpPages[0], mpPages[1], mpPages[2])
	}
	for i, pg := range mpPages {
		assertPNGCleanAndDecodable(t, pg.PNG)
		if pg.PageNum != i+1 || pg.TotalPages != 3 {
			t.Fatalf("page[%d] numbering = %d/%d", i, pg.PageNum, pg.TotalPages)
		}
	}
	if bytes.Equal(mpPages[0].PNG, mpPages[1].PNG) {
		t.Fatalf("page 1 and page 2 PNGs must differ")
	}

	// 4. Exact 3999 vs 4000 px route via CanvasHeight override (pre-allocation validated!)
	o3999 := DefaultRenderOptions()
	o3999.CanvasHeight = 3999
	p3999, err := r.RenderAllPages(context.Background(), pingView, o3999)
	if err != nil || p3999[0].Height != 3999 || p3999[0].Route.Route != RoutePhoto {
		t.Fatalf("3999px failed: err=%v page=%+v", err, p3999)
	}
	o4000 := DefaultRenderOptions()
	o4000.CanvasHeight = 4000
	p4000, err := r.RenderAllPages(context.Background(), pingView, o4000)
	if err != nil || p4000[0].Height != 4000 || p4000[0].Route.Route != RouteDocument {
		t.Fatalf("4000px failed: err=%v page=%+v", err, p4000)
	}

	// 5. Pre-allocation MaxPixelsPerPage & MaxWidth rejection
	tinyPix := DefaultRenderOptions()
	tinyPix.MaxPixelsPerPage = 1000
	if _, err := PlanPagination(view, tinyPix); !errors.Is(err, ErrPixelLimitExceeded) {
		t.Fatalf("expected ErrPixelLimitExceeded, got %v", err)
	}
	tinyW := DefaultRenderOptions()
	tinyW.MaxWidth = 200
	if _, err := PlanPagination(view, tinyW); !errors.Is(err, ErrDimensionExceeded) {
		t.Fatalf("expected ErrDimensionExceeded, got %v", err)
	}

	// 6. Auto re-pagination on encoded byte cap & 1-row ErrEncodedBytesExceeded
	tightOpts := DefaultRenderOptions()
	tightOpts.MaxEncodedBytes = int64(pages[0].ByteSize - 50) // forces splitting 7 rows into smaller pages!
	rePages, err := r.RenderAllPages(context.Background(), view, tightOpts)
	if err != nil {
		t.Fatalf("expected auto re-pagination to succeed, got %v", err)
	}
	if len(rePages) <= 1 {
		t.Fatalf("expected >1 pages after byte re-pagination, got %d", len(rePages))
	}
	for i, pg := range rePages {
		if int64(pg.ByteSize) > tightOpts.MaxEncodedBytes {
			t.Fatalf("re-paginated page %d still exceeds limit (%d > %d)", i+1, pg.ByteSize, tightOpts.MaxEncodedBytes)
		}
	}

	impossibleOpts := DefaultRenderOptions()
	impossibleOpts.MaxEncodedBytes = 100
	if _, err := r.RenderAllPages(context.Background(), view, impossibleOpts); !errors.Is(err, ErrEncodedBytesExceeded) {
		t.Fatalf("expected ErrEncodedBytesExceeded, got %v", err)
	}

	// 7. Pixel-exact UTF-8-safe truncation
	face, err := newOpenTypeFace(fb.Primary, 14.5)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = face.Close() }()
	longCJK := "🚀🇭🇰超长中文节点名称测试_不会半个UTF8字符截断_0123456789"
	trunc := TruncateToPixelWidth(face, fb.Primary, longCJK, 120)
	if !utf8.ValidString(trunc) {
		t.Fatalf("truncated string is invalid UTF-8: %q", trunc)
	}
	if gotPx := measureTextPx(face, trunc); gotPx > 120 {
		t.Fatalf("truncated pixel width %d > 120 (%q)", gotPx, trunc)
	}

	// 8. Dedicated Pool(1) concurrency bound & ctx cancellation
	p1 := NewPool(1)
	if err := p1.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := p1.Acquire(cancelCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on full pool, got %v", err)
	}
	p1.Release()

	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p1.Acquire(context.Background()); err != nil {
				t.Errorf("Acquire: %v", err)
				return
			}
			c := cur.Add(1)
			for {
				old := peak.Load()
				if c <= old || peak.CompareAndSwap(old, c) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			cur.Add(-1)
			p1.Release()
		}()
	}
	wg.Wait()
	if peak.Load() != 1 {
		t.Fatalf("pool(1) peak concurrency = %d, want 1", peak.Load())
	}
}

func TestM14_R05_UnusableZeroDownloadSortedToTailOnRTTSort(t *testing.T) {
	fin := time.Date(2026, 12, 13, 12, 40, 0, 0, time.UTC)
	// Exact Astra M14-R05 counterexample:
	// Download task sorted by RTT ascending; node 0 has usable=false, zero_download, RTT=22ms
	// while normal usable nodes have RTT=45ms and RTT=70ms.
	unit := store.UnitSnapshot{
		ID:         "unit_r05",
		BackendID:  "beA",
		Status:     store.TaskSucceeded,
		ReasonCode: "",
		Stats:      store.UnitPublicStats{TotalNodes: 3, CompletedSlots: 3, UsableSlots: 2},
		Slots: []store.SlotSnapshot{
			{
				InputIndex: 0,
				Name:       "零下载快RTT节点",
				Status:     "completed",
				Usable:     false,
				ReasonCode: miaospeed.ReasonZeroDownload,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(22), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(40), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(0), Quality: "no_data", Reason: miaospeed.ReasonZeroDownload},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(0), Quality: "no_data", Reason: miaospeed.ReasonZeroDownload},
				},
			},
			{
				InputIndex: 1,
				Name:       "可用慢节点",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(70), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(120), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(15_000_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(22_000_000), Quality: "valid"},
				},
			},
			{
				InputIndex: 2,
				Name:       "可用快节点",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(45), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(85), Quality: "valid"},
					{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(20_000_000), Quality: "valid"},
					{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(30_000_000), Quality: "valid"},
				},
			},
		},
	}
	snap := &store.TaskSnapshot{
		ID:         "task_r05",
		Status:     store.TaskSucceeded,
		Mode:       "speed",
		CreatedAt:  fin.Add(-5 * time.Second),
		FinishedAt: &fin,
		Units:      []store.UnitSnapshot{unit},
	}

	view := BuildUnitView(BuildUnitViewInput{
		Snapshot:   snap,
		Unit:       unit,
		SortMode:   command.SortRTTAsc,
		SortProven: true,
	})
	if len(view.Rows) != 3 {
		t.Fatalf("len(Rows) = %d, want 3", len(view.Rows))
	}
	wantInputs := []int{2, 1, 0}
	for i, want := range wantInputs {
		if view.Rows[i].InputIndex != want {
			t.Fatalf("row[%d] got input=%d (%s, usable=%v, rtt=%s), want input=%d; full rows=%+v",
				i, view.Rows[i].InputIndex, view.Rows[i].Name, view.Rows[i].Usable, view.Rows[i].RTT.Display, want, view.Summary().Rows)
		}
	}
	if view.Rows[2].Usable || view.Rows[2].RTT.Display != "22ms" || view.Rows[2].AvgSpeed.Display != "0.00 MB/s(无效)" {
		t.Fatalf("tail unusable row unexpected: %+v", view.Rows[2])
	}

	// Verify HTTP ascending also keeps overall unusable zero_download node strictly at tail.
	viewHTTP := BuildUnitView(BuildUnitViewInput{
		Snapshot:   snap,
		Unit:       unit,
		SortMode:   command.SortHTTPAsc,
		SortProven: true,
	})
	if viewHTTP.Rows[0].InputIndex != 2 || viewHTTP.Rows[1].InputIndex != 1 || viewHTTP.Rows[2].InputIndex != 0 {
		t.Fatalf("HTTP sort placed unusable zero_download ahead of usable nodes: %+v", viewHTTP.Summary().Rows)
	}

	// Verify ping task where a slot is usable (HTTP=50ms valid) even with RTT=0 still ranks properly on HTTP sort,
	// while going to tail on RTT sort (because RTT metric itself is non-positive).
	pingUnit := store.UnitSnapshot{
		ID:        "unit_r05_ping",
		BackendID: "beA",
		Status:    store.TaskSucceeded,
		Stats:     store.UnitPublicStats{TotalNodes: 2, CompletedSlots: 2, UsableSlots: 2},
		Slots: []store.SlotSnapshot{
			{
				InputIndex: 0,
				Name:       "仅HTTP可用节点",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(0), Quality: "no_data", Reason: miaospeed.ReasonZeroLatency},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(50), Quality: "valid"},
				},
			},
			{
				InputIndex: 1,
				Name:       "双延迟可用节点",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixRTTPing), Value: uint16(35), Quality: "valid"},
					{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(90), Quality: "valid"},
				},
			},
		},
	}
	pingSnap := *snap
	pingSnap.Mode = "ping"
	pingSnap.Units = []store.UnitSnapshot{pingUnit}
	vpHTTP := BuildUnitView(BuildUnitViewInput{Snapshot: &pingSnap, Unit: pingUnit, SortMode: command.SortHTTPAsc, SortProven: true})
	if vpHTTP.Rows[0].InputIndex != 0 || vpHTTP.Rows[1].InputIndex != 1 {
		t.Fatalf("ping HTTP sort failed: %+v", vpHTTP.Summary().Rows)
	}
	vpRTT := BuildUnitView(BuildUnitViewInput{Snapshot: &pingSnap, Unit: pingUnit, SortMode: command.SortRTTAsc, SortProven: true})
	if vpRTT.Rows[0].InputIndex != 1 || vpRTT.Rows[1].InputIndex != 0 {
		t.Fatalf("ping RTT sort failed: %+v", vpRTT.Summary().Rows)
	}
}

func TestM14_R01_RepaginateFromIndexAndCompleteLineTextSplit(t *testing.T) {
	fin := time.Date(2026, 12, 13, 12, 45, 0, 0, time.UTC)
	slots := make([]store.SlotSnapshot, 100)
	for i := 0; i < 100; i++ {
		slots[i] = store.SlotSnapshot{
			InputIndex: i,
			Name:       strings.Repeat("中文测速节点标签", 4) + "_" + string(rune('A'+(i%26))) + "_" + strings.Repeat("0123456789", 2),
			Status:     "completed",
			Usable:     true,
			Metrics: []store.PublicMetric{
				{Type: string(miaospeed.MatrixRTTPing), Value: uint16(20 + i), Quality: "valid"},
				{Type: string(miaospeed.MatrixHTTPPing), Value: uint16(50 + i), Quality: "valid"},
				{Type: string(miaospeed.MatrixAverageSpeed), Value: uint64(10_000_000 + i*100_000), Quality: "valid"},
				{Type: string(miaospeed.MatrixMaxSpeed), Value: uint64(20_000_000 + i*100_000), Quality: "valid"},
			},
		}
	}
	unit := store.UnitSnapshot{
		ID:        "unit_100",
		BackendID: "beA",
		Status:    store.TaskSucceeded,
		Stats:     store.UnitPublicStats{TotalNodes: 100, CompletedSlots: 100, UsableSlots: 100},
		Slots:     slots,
	}
	snap := &store.TaskSnapshot{
		ID:         "task_r01_100",
		Status:     store.TaskSucceeded,
		Mode:       "speed",
		CreatedAt:  fin.Add(-10 * time.Second),
		FinishedAt: &fin,
		Units:      []store.UnitSnapshot{unit},
	}
	view := BuildUnitView(BuildUnitViewInput{
		Snapshot:   snap,
		Unit:       unit,
		SortMode:   command.SortOrigin,
		SortProven: true,
	})

	// 1. RepaginateFromIndex on page 2 (curIdx=1) preserves page 1 [0..50) and splits [50..100) into [50..75) and [75..100).
	opts := DefaultRenderOptions()
	opts.RowsPerPage = 50
	plans, err := PlanPagination(view, opts)
	if err != nil || len(plans) != 2 {
		t.Fatalf("initial PlanPagination(50): err=%v len=%d", err, len(plans))
	}
	rep, err := RepaginateFromIndex(view, plans, 1, 25, opts)
	if err != nil {
		t.Fatalf("RepaginateFromIndex: %v", err)
	}
	if len(rep) != 3 {
		t.Fatalf("len(rep) = %d, want 3", len(rep))
	}
	if rep[0].RowStart != 0 || rep[0].RowEnd != 50 ||
		rep[1].RowStart != 50 || rep[1].RowEnd != 75 || rep[1].PageNum != 2 || rep[1].TotalPages != 3 ||
		rep[2].RowStart != 75 || rep[2].RowEnd != 100 || rep[2].PageNum != 3 || rep[2].TotalPages != 3 {
		t.Fatalf("unexpected repaginated plans: %+v", rep)
	}

	// 2. FormatUnitTextSliceChunks on 50 long rows [50..100) MUST split along COMPLETE ROW boundaries
	// into >= 2 sequential logical pages (PageNum 2, 3...), each <= 4096 runes, with exact [RowStart, RowEnd)
	// and ZERO truncated lines and ZERO missing rows #51..#100 (M14-R01-A, M14-R08-B)!
	chunks := FormatUnitTextSliceChunks(view, 2, true, 50, 100, 4096)
	if len(chunks) < 2 {
		t.Fatalf("expected >= 2 text chunks for 50 long rows, got %d", len(chunks))
	}
	seenRows := make(map[int]bool, 50)
	prevEnd := 50
	for ci, ch := range chunks {
		if ch.PageNum != 2+ci || ch.TotalPages != 2+len(chunks)-1 {
			t.Fatalf("chunk[%d] page numbering = %d/%d, want %d/%d", ci, ch.PageNum, ch.TotalPages, 2+ci, 2+len(chunks)-1)
		}
		if ch.RowStart != prevEnd || ch.RowEnd <= ch.RowStart {
			t.Fatalf("chunk[%d] non-contiguous row range [%d,%d), expected start=%d", ci, ch.RowStart, ch.RowEnd, prevEnd)
		}
		prevEnd = ch.RowEnd
		if rc := utf8.RuneCountInString(ch.Text); rc > 4096 {
			t.Fatalf("chunk[%d] exceeded 4096 runes: %d", ci, rc)
		}
		wantLbl := FormatPageLabel(ch.PageNum, ch.TotalPages, ch.RowStart, ch.RowEnd, 100, false)
		if !strings.Contains(ch.Text, wantLbl) {
			t.Fatalf("chunk[%d] missing unified page label %q in:\n%s", ci, wantLbl, ch.Text)
		}
		for _, line := range strings.Split(ch.Text, "\n") {
			if !strings.HasPrefix(line, "#") {
				continue
			}
			// Every row line MUST be complete (end with "| 可用", NEVER cut mid-line!).
			if !strings.HasSuffix(line, "| 可用") {
				t.Fatalf("chunk[%d] contains truncated row line: %q", ci, line)
			}
			fields := strings.Fields(line[1:])
			if len(fields) > 0 {
				idx := 0
				for _, chNum := range fields[0] {
					idx = idx*10 + int(chNum-'0')
				}
				seenRows[idx] = true
			}
		}
	}
	if prevEnd != 100 {
		t.Fatalf("final chunk RowEnd = %d, want 100", prevEnd)
	}
	for wantIdx := 51; wantIdx <= 100; wantIdx++ {
		if !seenRows[wantIdx] {
			t.Fatalf("row #%d missing after FormatUnitTextSliceChunks (seen %d/50 rows)", wantIdx, len(seenRows))
		}
	}
}

func TestM14_R08_DynamicPageLabelNonMisleading(t *testing.T) {
	// Uncertain total (e.g. page 1 of 100 rows before page 2 is encoded) MUST NOT print "/2"!
	lbl1 := FormatPageLabel(1, 0, 0, 50, 100, true)
	if lbl1 != "第 1 页（行 1-50/100）" || strings.Contains(lbl1, "1/2") {
		t.Fatalf("uncertain page 1 label = %q", lbl1)
	}
	lbl2 := FormatPageLabel(2, 0, 50, 75, 100, true)
	if lbl2 != "第 2 页（行 51-75/100）" || strings.Contains(lbl2, "2/3") {
		t.Fatalf("uncertain page 2 label = %q", lbl2)
	}
	// Finalized last page (all 100 rows finished on page 3) shows exact 3/3!
	lbl3 := FormatPageLabel(3, 3, 75, 100, 100, false)
	if lbl3 != "第 3/3 页（行 76-100/100）" {
		t.Fatalf("finalized page 3 label = %q", lbl3)
	}

	view := UnitResultView{
		Brand: "KoiGo", BackendAlias: "beA", Mode: "ping", ModeLabel: "延迟测试",
		StatusLabel: "已完成", SortLabel: "原始顺序", IndexLabel: "原序号",
		UsableCount: 100, TotalCount: 100, Rows: make([]ResultRowView, 100),
	}
	cap1 := FormatResultCaptionForPage(view, RenderedPage{PageNum: 1, TotalPages: 0, TotalUncertain: true, RowStart: 0, RowEnd: 50})
	if strings.Contains(cap1, "1/2") || !strings.Contains(cap1, "第 1 页（行 1-50/100）") {
		t.Fatalf("uncertain page 1 caption misleading: %q", cap1)
	}
	cap3 := FormatResultCaptionForPage(view, RenderedPage{PageNum: 3, TotalPages: 3, TotalUncertain: false, RowStart: 75, RowEnd: 100})
	if !strings.Contains(cap3, "第 3/3 页（行 76-100/100）") {
		t.Fatalf("finalized page 3 caption unexpected: %q", cap3)
	}
}
