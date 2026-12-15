package render

import (
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
)

func TestM15UnitViewAndTextFormattingForScriptsAndRedactedGeo(t *testing.T) {
	now := time.Date(2026, 12, 15, 11, 30, 0, 0, time.UTC)
	snap := &store.TaskSnapshot{
		ID:         "t_m15_view",
		Mode:       "ping",
		Status:     store.TaskPartial,
		CreatedAt:  now,
		FinishedAt: &now,
	}
	unit := store.UnitSnapshot{
		ID:        "u_m15_1",
		BackendID: "beA",
		Status:    store.TaskPartial,
		Stats: store.UnitPublicStats{
			TotalNodes:     4,
			CompletedSlots: 3,
			UsableSlots:    2,
			FailedSlots:    0,
			MissingSlots:   1,
		},
		Scripts: []store.TaskScriptManifest{
			{ScriptID: "script#0", ScriptType: "media", DisplayName: "YouTube", SourceKind: "file", Ordinal: 0},
			{ScriptID: "script#1", ScriptType: "media", DisplayName: "Netflix", SourceKind: "inline", Ordinal: 1},
			{ScriptID: "GEOIP_INBOUND", ScriptType: "ip", DisplayName: "GEOIP_INBOUND", SourceKind: "inline", Ordinal: 2},
		},
		Slots: []store.SlotSnapshot{
			{
				InputIndex: 0,
				Name:       "HK 01",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixScriptTest), Quality: "valid", Value: map[string]any{"key": "script#0", "text": "解锁(US)", "time_elapsed": 55}},
					{Type: string(miaospeed.MatrixScriptTest), Quality: "valid", Value: map[string]any{"key": "script#1", "text": "不解锁", "time_elapsed": 40}},
					{
						Type:    string(miaospeed.MatrixInboundGeoIP),
						Quality: "valid",
						Value: &miaospeed.MultiStacks{
							MainStack: &miaospeed.GeoInfo{CountryCode: "US", ASN: 13335, IP: "203.0.113.42"},
							IPv4Stack: []*miaospeed.GeoInfo{{CountryCode: "US", IP: "203.0.113.42"}},
							IPv6Stack: []*miaospeed.GeoInfo{{CountryCode: "US", IP: "2001:db8::1"}},
						},
					},
				},
			},
			{
				InputIndex: 1,
				Name:       "JP 02",
				Status:     "completed",
				Usable:     true,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixScriptTest), Quality: "valid", Value: map[string]any{"key": "script#0", "text": "送中(CN)"}},
					{Type: string(miaospeed.MatrixScriptTest), Quality: "failed", Reason: miaospeed.ReasonScriptTimeout, Value: map[string]any{"key": "script#1", "text": "超时"}},
				},
			},
			{
				InputIndex: 2,
				Name:       "SG 03",
				Status:     "completed",
				Usable:     false,
				ReasonCode: miaospeed.ReasonScriptError,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixScriptTest), Quality: "failed", Reason: miaospeed.ReasonScriptError, Value: map[string]any{"key": "script#0", "text": "脚本出错"}},
					{Type: string(miaospeed.MatrixScriptTest), Quality: "missing", Reason: miaospeed.ReasonMissingMatrix, Value: map[string]any{"key": "script#1", "text": ""}},
				},
			},
			{
				InputIndex: 3,
				Name:       "US 04",
				Status:     "missing",
				Usable:     false,
				ReasonCode: miaospeed.ReasonMissing,
			},
		},
	}

	view := BuildUnitView(BuildUnitViewInput{
		Snapshot:    snap,
		Unit:        unit,
		SortMode:    command.SortOrigin,
		SortProven:  true,
		Location:    time.UTC,
		GeneratedAt: now,
	})

	// Only ScriptTypeMedia columns appear in ScriptColumns (GEOIP_INBOUND ScriptTypeIP stays excluded from script columns!).
	if len(view.ScriptColumns) != 2 || view.ScriptColumns[0].DisplayName != "YouTube" || view.ScriptColumns[1].DisplayName != "Netflix" {
		t.Fatalf("unexpected ScriptColumns: %+v", view.ScriptColumns)
	}
	if view.HasPingMetrics || !view.HasGeoRaw || !view.HasDisplayableData {
		t.Fatalf("unexpected flags: HasPingMetrics=%v HasGeoRaw=%v HasDisplayable=%v", view.HasPingMetrics, view.HasGeoRaw, view.HasDisplayableData)
	}

	// Row 0: valid conclusions + redacted GEO (never raw IP!).
	r0 := view.Rows[0]
	if r0.ScriptCells[0].Display != "解锁(US)" || r0.ScriptCells[0].State != MetricOK ||
		r0.ScriptCells[1].Display != "不解锁" || r0.ScriptCells[1].State != MetricOK {
		t.Fatalf("row 0 script cells mismatch: %+v", r0.ScriptCells)
	}
	if !strings.Contains(r0.GeoInbound, "203.0.*.*") || strings.Contains(r0.GeoInbound, "203.0.113.42") || !strings.Contains(r0.GeoInbound, "(46)") {
		t.Fatalf("row 0 GeoInbound not properly redacted: %q", r0.GeoInbound)
	}

	// Row 1: script#1 timeout distinguished.
	if view.Rows[1].ScriptCells[1].State != MetricTimeout || view.Rows[1].ScriptCells[1].Display != "超时" {
		t.Fatalf("row 1 timeout cell mismatch: %+v", view.Rows[1].ScriptCells[1])
	}
	// Row 2: script#0 engine error & script#1 missing distinguished.
	if view.Rows[2].ScriptCells[0].State != MetricFailed || view.Rows[2].ScriptCells[0].Display != "脚本异常" ||
		view.Rows[2].ScriptCells[1].State != MetricMissing || view.Rows[2].ScriptCells[1].Display != "缺失" {
		t.Fatalf("row 2 error/missing cells mismatch: %+v", view.Rows[2].ScriptCells)
	}
	// Row 3: slot missing.
	if view.Rows[3].ScriptCells[0].State != MetricMissing || view.Rows[3].ScriptCells[0].Display != "缺失" {
		t.Fatalf("row 3 missing slot cells mismatch: %+v", view.Rows[3].ScriptCells)
	}

	// Verify formatted text pages omit bogus RTT/HTTP on pure-script tasks and never leak raw IP.
	pages := FormatUnitTextPages(view, 16, 4096)
	if len(pages) != 1 {
		t.Fatalf("expected 1 text page, got %d", len(pages))
	}
	txt := pages[0]
	for _, want := range []string{"YouTube:解锁(US)", "Netflix:不解锁", "Netflix:超时", "YouTube:脚本异常", "Netflix:缺失", "入GEO:US/AS13335/203.0.*.*(46)"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q in text output:\n%s", want, txt)
		}
	}
	for _, forbidden := range []string{"RTT 无数据", "203.0.113.42", "2001:db8::1"} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("forbidden string %q leaked in text output:\n%s", forbidden, txt)
		}
	}

	// Verify DesensitizedViewSummary exposes script cells and redacted GEO.
	sum := view.Summary()
	if sum.Rows[0].ScriptCells["script#0"] != "解锁(US)" || sum.Rows[0].ScriptCells["script#1"] != "不解锁" {
		t.Fatalf("summary script cells mismatch: %+v", sum.Rows[0])
	}

	// M15-R1: N/A / N/A1 script cells with Quality=no_data, Reason=script_no_response MUST display verbatim in text view.
	naUnit := store.UnitSnapshot{
		ID:         "u_m15_na",
		BackendID:  "beA",
		Status:     store.TaskFailed,
		ReasonCode: miaospeed.ReasonScriptNoResponse,
		Stats: store.UnitPublicStats{
			TotalNodes:     1,
			CompletedSlots: 1,
			UsableSlots:    0,
		},
		Scripts: []store.TaskScriptManifest{
			{ScriptID: "script#0", ScriptType: "media", DisplayName: "Disney+", SourceKind: "file", Ordinal: 0},
			{ScriptID: "script#1", ScriptType: "media", DisplayName: "Netflix", SourceKind: "file", Ordinal: 1},
		},
		Slots: []store.SlotSnapshot{
			{
				InputIndex: 0,
				Name:       "DeadNode",
				Status:     "completed",
				Usable:     false,
				ReasonCode: miaospeed.ReasonScriptNoResponse,
				Metrics: []store.PublicMetric{
					{Type: string(miaospeed.MatrixScriptTest), Quality: "no_data", Reason: miaospeed.ReasonScriptNoResponse, Value: map[string]any{"key": "script#0", "text": "N/A1", "background": "142,140,142", "time_elapsed": 15000}},
					{Type: string(miaospeed.MatrixScriptTest), Quality: "no_data", Reason: miaospeed.ReasonScriptNoResponse, Value: map[string]any{"key": "script#1", "text": "N/A", "background": "142,140,142", "time_elapsed": 15000}},
				},
			},
		},
	}
	naView := BuildUnitView(BuildUnitViewInput{
		Snapshot:    snap,
		Unit:        naUnit,
		SortMode:    command.SortOrigin,
		SortProven:  true,
		Location:    time.UTC,
		GeneratedAt: now,
	})
	if naView.Rows[0].ScriptCells[0].State != MetricNoData || naView.Rows[0].ScriptCells[0].Display != "N/A1" ||
		naView.Rows[0].ScriptCells[1].State != MetricNoData || naView.Rows[0].ScriptCells[1].Display != "N/A" {
		t.Fatalf("N/A script cells must preserve N/A1 / N/A verbatim, got %+v", naView.Rows[0].ScriptCells)
	}
	naPages := FormatUnitTextPages(naView, 16, 4096)
	if len(naPages) != 1 || !strings.Contains(naPages[0], "Disney+:N/A1") || !strings.Contains(naPages[0], "Netflix:N/A") {
		t.Fatalf("text view must display N/A1 and N/A verbatim:\n%v", naPages)
	}
	if FormatSafeReasonCodeCN(miaospeed.ReasonScriptNoResponse) != "脚本无响应" {
		t.Fatalf("unexpected reason label for script_no_response: %q", FormatSafeReasonCodeCN(miaospeed.ReasonScriptNoResponse))
	}
}
