package render

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
)

// SpeedUnit identifies the explicit display unit converted from internal B/s metrics (§4.1).
type SpeedUnit string

const (
	// SpeedUnitDecimalMBps divides B/s by 1,000,000 (e.g. 12,500,000 B/s = 12.50 MB/s). Default.
	SpeedUnitDecimalMBps SpeedUnit = "decimal_mbps"
	// SpeedUnitMbps converts B/s to decimal megabits/s (B/s * 8 / 1,000,000 = 100.00 Mbps).
	SpeedUnitMbps SpeedUnit = "mbps"
	// SpeedUnitBinaryMiBps divides B/s by 1,048,576 (1024*1024).
	SpeedUnitBinaryMiBps SpeedUnit = "binary_mibps"
)

// ParseSpeedUnit normalizes and validates a configured speed display unit.
func ParseSpeedUnit(raw string) (SpeedUnit, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "decimal_mbps", "mb/s", "mbs":
		return SpeedUnitDecimalMBps, true
	case "mbps", "bit", "mbit/s":
		return SpeedUnitMbps, true
	case "binary_mibps", "binary", "mib/s":
		return SpeedUnitBinaryMiBps, true
	default:
		return "", false
	}
}

// Label returns the short column unit label (e.g. "MB/s", "Mbps", "MiB/s").
func (u SpeedUnit) Label() string {
	switch u {
	case SpeedUnitMbps:
		return "Mbps"
	case SpeedUnitBinaryMiBps:
		return "MiB/s"
	default:
		return "MB/s"
	}
}

// Description returns the unambiguous Chinese footer description for u.
func (u SpeedUnit) Description() string {
	switch u {
	case SpeedUnitMbps:
		return "十进制 Mbps (1e6 bit/s)"
	case SpeedUnitBinaryMiBps:
		return "二进制 MiB/s (1024² B/s)"
	default:
		return "十进制 MB/s (1e6 B/s)"
	}
}

// ConvertBps converts raw internal B/s into u's numeric scale without rounding.
func (u SpeedUnit) ConvertBps(bps float64) float64 {
	switch u {
	case SpeedUnitMbps:
		return bps * 8.0 / 1_000_000.0
	case SpeedUnitBinaryMiBps:
		return bps / 1_048_576.0
	default:
		return bps / 1_000_000.0
	}
}

// MetricState captures the exact semantic state of one presented cell (§4.1).
type MetricState string

const (
	MetricOK          MetricState = "ok"
	MetricZeroInvalid MetricState = "zero_invalid"
	MetricNoData      MetricState = "no_data"
	MetricTimeout     MetricState = "timeout"
	MetricFailed      MetricState = "failed"
	MetricConflict    MetricState = "conflict"
	MetricMissing     MetricState = "missing"
)

// MetricCellView carries both raw unrounded numeric value and formatted sanitized text.
type MetricCellView struct {
	Raw     *float64    `json:"raw,omitempty"` // raw ms for latency, raw B/s for speed
	State   MetricState `json:"state"`
	Display string      `json:"display"`
}

// SpeedSample represents one per-second sample from SPEED_PER_SECOND.
// Missing/null/non-positive gaps stay Valid=false and MUST NEVER be zero-filled (§4.1).
type SpeedSample struct {
	Second int     `json:"second"`
	Valid  bool    `json:"valid"`
	Bps    float64 `json:"bps,omitempty"`
}

// RowStatusKind classifies a row's presentation badge color & text semantics.
type RowStatusKind string

const (
	RowStatusOK       RowStatusKind = "ok"
	RowStatusUnusable RowStatusKind = "unusable"
	RowStatusFailed   RowStatusKind = "failed"
	RowStatusConflict RowStatusKind = "conflict"
	RowStatusMissing  RowStatusKind = "missing"
)

// ScriptColumnView describes one ordered TEST_SCRIPT column in UnitResultView (M15).
type ScriptColumnView struct {
	ScriptID    string `json:"script_id"`
	DisplayName string `json:"display_name"`
}

// ScriptCellView captures the sanitized display result and semantic state of one TEST_SCRIPT cell (M15).
type ScriptCellView struct {
	ScriptID string      `json:"script_id"`
	Label    string      `json:"label"`
	State    MetricState `json:"state"`
	Display  string      `json:"display"`
	Color    string      `json:"color,omitempty"`
	BgColor  string      `json:"background,omitempty"`
}

// ResultRowView is one globally sorted, sanitized presentation row aligned strictly by InputIndex.
type ResultRowView struct {
	DisplayIndex  int              `json:"display_index"`            // 1-based: proven original_index+1, else input_index+1
	InputIndex    int              `json:"input_index"`              // 0-based authoritative alignment key
	OriginalIndex *int             `json:"original_index,omitempty"` // 0-based ONLY when SnapshotRef provenance is proven
	Name          string           `json:"name"`                     // sanitized store display alias (duplicates preserved)
	SlotStatus    string           `json:"slot_status"`
	Usable        bool             `json:"usable"`
	ReasonCode    string           `json:"reason_code,omitempty"`
	StatusKind    RowStatusKind    `json:"status_kind"`
	StatusText    string           `json:"status_text"`
	RTT           MetricCellView   `json:"rtt"`
	HTTP          MetricCellView   `json:"http"`
	AvgSpeed      MetricCellView   `json:"avg_speed,omitempty"`
	MaxSpeed      MetricCellView   `json:"max_speed,omitempty"`
	SpeedSeries   []SpeedSample    `json:"speed_series,omitempty"`
	ScriptCells   []ScriptCellView `json:"script_cells,omitempty"`
	GeoInbound    string           `json:"geo_inbound,omitempty"`
	GeoOutbound   string           `json:"geo_outbound,omitempty"`
}

// UnitResultView is the single read-only, sanitized presentation model shared by BOTH PNG rendering
// and text rendering for ONE backend unit (§4.1). It contains zero raw subscriptions, raw frames,
// private rule names, full IPs, DNS servers, UIDs, or secrets.
type UnitResultView struct {
	Brand              string             `json:"brand"`
	TaskID             string             `json:"task_id"`
	UnitID             string             `json:"unit_id"`
	BackendAlias       string             `json:"backend_alias"`
	Mode               string             `json:"mode"` // "ping" | "speed"
	ModeLabel          string             `json:"mode_label"`
	Status             store.TaskStatus   `json:"status"`
	StatusLabel        string             `json:"status_label"`
	ReasonCode         string             `json:"reason_code,omitempty"`
	ReasonLabel        string             `json:"reason_label,omitempty"`
	UsableCount        int                `json:"usable_count"`
	CompletedCount     int                `json:"completed_count"`
	FailedCount        int                `json:"failed_count"`
	ConflictCount      int                `json:"conflict_count"`
	MissingCount       int                `json:"missing_count"`
	TotalCount         int                `json:"total_count"`
	SortMode           string             `json:"sort_mode"`
	SortLabel          string             `json:"sort_label"`
	SortProven         bool               `json:"sort_proven"`
	IndexProven        bool               `json:"index_proven"`
	IndexLabel         string             `json:"index_label"` // "原序号" | "输入序号"
	DurationS          int64              `json:"duration_s,omitempty"`
	Threads            uint               `json:"threads,omitempty"`
	PlanProven         bool               `json:"plan_proven"`
	HasUDP             bool               `json:"has_udp,omitempty"`
	UDPNote            string             `json:"udp_note,omitempty"`
	SpeedUnit          SpeedUnit          `json:"speed_unit"`
	SpeedUnitLabel     string             `json:"speed_unit_label"`
	SpeedUnitDesc      string             `json:"speed_unit_desc"`
	HasSpeedSeries     bool               `json:"has_speed_series"`
	HasPingMetrics     bool               `json:"has_ping_metrics,omitempty"`
	HasGeoRaw          bool               `json:"has_geo_raw,omitempty"`
	ScriptColumns      []ScriptColumnView `json:"script_columns,omitempty"`
	HasDisplayableData bool               `json:"has_displayable_data"`
	PlannedNodes       int                `json:"planned_nodes,omitempty"`
	PlannedWork        int                `json:"planned_work,omitempty"`
	SettledNodes       int                `json:"settled_nodes,omitempty"`
	SettledWork        int                `json:"settled_work,omitempty"`
	QuotaState         string             `json:"quota_state,omitempty"`
	HasCostSummary     bool               `json:"has_cost_summary"`
	CostMismatch       bool               `json:"cost_mismatch"`
	TimestampText      string             `json:"timestamp_text"`
	TimezoneName       string             `json:"timezone_name"`
	Rows               []ResultRowView    `json:"rows"`
}

// BuildUnitViewInput supplies ONLY authorized persisted snapshots and proven display metadata (§4.1).
type BuildUnitViewInput struct {
	Snapshot              *store.TaskSnapshot
	Unit                  store.UnitSnapshot
	BackendAlias          string // optional friendly display alias; defaults to unit.BackendID
	CostSummary           *store.TaskCostSummary
	UnitPlan              *command.UnitPlanSummary // nil unless SnapshotRef provenance is proven
	SortMode              command.SortMode
	SortProven            bool
	ProvenOriginalByInput map[int]int // nil/empty unless SnapshotRef provenance is proven
	SpeedUnit             SpeedUnit
	Location              *time.Location
	GeneratedAt           time.Time
}

// BuildUnitView constructs ONE deterministic, globally sorted UnitResultView shared across
// PNG rendering and text fallback (§4.1).
func BuildUnitView(in BuildUnitViewInput) UnitResultView {
	unit := in.Unit
	snap := in.Snapshot

	speedUnit := in.SpeedUnit
	if speedUnit == "" {
		speedUnit = SpeedUnitDecimalMBps
	}
	loc := in.Location
	if loc == nil {
		loc = time.UTC
	}
	genAt := in.GeneratedAt
	if genAt.IsZero() {
		if snap != nil && snap.FinishedAt != nil && !snap.FinishedAt.IsZero() {
			genAt = *snap.FinishedAt
		} else if snap != nil && snap.StartedAt != nil && !snap.StartedAt.IsZero() {
			genAt = *snap.StartedAt
		} else if snap != nil && !snap.CreatedAt.IsZero() {
			genAt = snap.CreatedAt
		} else {
			genAt = time.Now().UTC()
		}
	}
	localAt := genAt.In(loc)
	tzName, _ := localAt.Zone()
	if strings.TrimSpace(tzName) == "" {
		tzName = loc.String()
	}

	mode := "ping"
	taskID := ""
	if snap != nil {
		if snap.Mode != "" {
			mode = snap.Mode
		}
		taskID = snap.ID
	}
	isSpeed := mode == "speed"
	modeLabel := "延迟测试"
	if isSpeed {
		modeLabel = "下载测速"
	}

	// Historical sort fallback: if sort provenance is unproven, explicitly use SortOrigin ("输入序").
	effectiveSort := in.SortMode
	sortProven := in.SortProven
	if effectiveSort == "" || !sortProven {
		effectiveSort = command.SortOrigin
	}
	sortLabel := FormatSortModeCN(string(effectiveSort))
	if !sortProven {
		sortLabel = "输入序（历史默认）"
	}

	indexProven := len(in.ProvenOriginalByInput) > 0
	indexLabel := "输入序号"
	if indexProven {
		indexLabel = "原序号"
	}

	// Build SortSlotView strictly aligned by SlotSnapshot.InputIndex, NEVER by node name or arrival order!
	// First copy slots and normalize tie-break order by InputIndex so out-of-order slice input is still deterministic!
	slots := append([]store.SlotSnapshot(nil), unit.Slots...)
	// Stable sort by InputIndex before computing SortViewIndices so SortOrigin and tie-breaks strictly follow InputIndex!
	for i := 1; i < len(slots); i++ {
		for j := i; j > 0 && slots[j].InputIndex < slots[j-1].InputIndex; j-- {
			slots[j], slots[j-1] = slots[j-1], slots[j]
		}
	}

	sortViews := make([]command.SortSlotView, len(slots))
	for i, sl := range slots {
		v := command.SortSlotView{InputIndex: sl.InputIndex}
		// M14-R05 / Spec §4.1: Overall unusable slots (e.g. zero_download on a speed task even with
		// a positive RTT) MUST sort strictly to the tail after all usable slots regardless of sort key!
		if sl.Status == "completed" && sl.Usable {
			if rtt, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixRTTPing)); ok && rtt > 0 {
				v.RTTMs = &rtt
			}
			if httpMs, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixHTTPPing)); ok && httpMs > 0 {
				v.HTTPMs = &httpMs
			}
			if avg, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixAverageSpeed)); ok && avg > 0 {
				v.AvgSpeedBps = &avg
			}
			if mx, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixMaxSpeed)); ok && mx > 0 {
				v.MaxSpeedBps = &mx
			}
		}
		sortViews[i] = v
	}
	sortedOrder := command.SortViewIndices(sortViews, effectiveSort)

	// Discover ordered TEST_SCRIPT columns (preferring persisted schema v9 unit.Scripts manifests)
	// and whether RTT/HTTP or raw redacted GEO metrics are present on this unit.
	scriptCols := discoverScriptColumns(unit.Scripts, slots)
	hasPingMetrics := false
	hasGeoRaw := false
	for _, sl := range slots {
		for _, m := range sl.Metrics {
			switch m.Type {
			case string(miaospeed.MatrixRTTPing), string(miaospeed.MatrixHTTPPing):
				hasPingMetrics = true
			case string(miaospeed.MatrixInboundGeoIP), string(miaospeed.MatrixOutboundGeoIP):
				hasGeoRaw = true
			}
		}
	}
	if len(scriptCols) == 0 && !hasGeoRaw {
		hasPingMetrics = true
	} else if !isSpeed {
		switch {
		case hasPingMetrics && len(scriptCols) > 0:
			modeLabel = "延迟与脚本检测"
		case len(scriptCols) > 0 && hasGeoRaw:
			modeLabel = "脚本与基础 GEO 检测"
		case hasGeoRaw:
			modeLabel = "基础 GEO 检测"
		case len(scriptCols) > 0:
			modeLabel = "脚本检测"
		}
	} else if len(scriptCols) > 0 {
		modeLabel = "下载测速·脚本"
	}

	rows := make([]ResultRowView, 0, len(sortedOrder))
	hasSpeedSeries := false
	completedSlots := 0
	usableSlots := 0
	failedSlots := 0
	conflictSlots := 0
	missingSlots := 0

	for _, slotPos := range sortedOrder {
		sl := slots[slotPos]
		switch sl.Status {
		case "completed":
			completedSlots++
			if sl.Usable {
				usableSlots++
			}
		case "node_failed":
			failedSlots++
		case "conflict":
			conflictSlots++
		case "missing":
			missingSlots++
		}

		dispIdx := sl.InputIndex + 1
		var origIdxPtr *int
		if indexProven {
			if orig, ok := in.ProvenOriginalByInput[sl.InputIndex]; ok {
				dispIdx = orig + 1
				origCopy := orig
				origIdxPtr = &origCopy
			}
		}

		alias := SanitizeDisplayText(sl.Name)
		if alias == "" {
			alias = fmt.Sprintf("node#%d", sl.InputIndex)
		}

		statusKind, statusText := classifySlotStatus(sl)
		row := ResultRowView{
			DisplayIndex:  dispIdx,
			InputIndex:    sl.InputIndex,
			OriginalIndex: origIdxPtr,
			Name:          alias,
			SlotStatus:    sl.Status,
			Usable:        sl.Usable,
			ReasonCode:    sl.ReasonCode,
			StatusKind:    statusKind,
			StatusText:    statusText,
			RTT:           buildLatencyCell(sl, string(miaospeed.MatrixRTTPing)),
			HTTP:          buildLatencyCell(sl, string(miaospeed.MatrixHTTPPing)),
		}
		if isSpeed {
			row.AvgSpeed = buildSpeedCell(sl, string(miaospeed.MatrixAverageSpeed), speedUnit)
			row.MaxSpeed = buildSpeedCell(sl, string(miaospeed.MatrixMaxSpeed), speedUnit)
			series := extractSpeedPerSecond(sl.Metrics, sl.Status)
			if countValidSamples(series) >= 2 {
				row.SpeedSeries = series
				hasSpeedSeries = true
			}
		}
		if len(scriptCols) > 0 {
			row.ScriptCells = make([]ScriptCellView, len(scriptCols))
			for ci, col := range scriptCols {
				row.ScriptCells[ci] = buildScriptCell(sl, col)
			}
		}
		if hasGeoRaw {
			row.GeoInbound = buildRedactedGeoSummary(sl, string(miaospeed.MatrixInboundGeoIP))
			row.GeoOutbound = buildRedactedGeoSummary(sl, string(miaospeed.MatrixOutboundGeoIP))
		}
		rows = append(rows, row)
	}

	totalCount := unit.Stats.TotalNodes
	if totalCount == 0 {
		totalCount = len(slots)
	}
	if unit.Stats.UsableSlots > 0 || len(slots) == 0 {
		usableSlots = unit.Stats.UsableSlots
	}
	if unit.Stats.CompletedSlots > 0 || len(slots) == 0 {
		completedSlots = unit.Stats.CompletedSlots
	}
	if unit.Stats.FailedSlots > 0 || len(slots) == 0 {
		failedSlots = unit.Stats.FailedSlots
	}
	if unit.Stats.ConflictSlots > 0 || len(slots) == 0 {
		conflictSlots = unit.Stats.ConflictSlots
	}
	if unit.Stats.MissingSlots > 0 || len(slots) == 0 {
		missingSlots = unit.Stats.MissingSlots
	}

	backendAlias := SanitizeDisplayText(in.BackendAlias)
	if backendAlias == "" {
		backendAlias = SanitizeDisplayText(unit.BackendID)
	}
	view := UnitResultView{
		Brand:              "KoiGo",
		TaskID:             taskID,
		UnitID:             unit.ID,
		BackendAlias:       backendAlias,
		Mode:               mode,
		ModeLabel:          modeLabel,
		Status:             unit.Status,
		StatusLabel:        FormatTaskStatusCN(unit.Status),
		ReasonCode:         unit.ReasonCode,
		UsableCount:        usableSlots,
		CompletedCount:     completedSlots,
		FailedCount:        failedSlots,
		ConflictCount:      conflictSlots,
		MissingCount:       missingSlots,
		TotalCount:         totalCount,
		SortMode:           string(effectiveSort),
		SortLabel:          sortLabel,
		SortProven:         sortProven,
		IndexProven:        indexProven,
		IndexLabel:         indexLabel,
		SpeedUnit:          speedUnit,
		SpeedUnitLabel:     speedUnit.Label(),
		SpeedUnitDesc:      speedUnit.Description(),
		HasSpeedSeries:     hasSpeedSeries,
		HasPingMetrics:     hasPingMetrics,
		HasGeoRaw:          hasGeoRaw,
		ScriptColumns:      scriptCols,
		HasDisplayableData: len(rows) > 0 && usableSlots > 0,
		TimestampText:      localAt.Format("2006-01-02 15:04:05"),
		TimezoneName:       tzName,
		Rows:               rows,
	}

	if unit.ReasonCode != "" && unit.Status != store.TaskSucceeded {
		view.ReasonLabel = FormatSafeReasonCodeCN(unit.ReasonCode)
	}

	// Only populate download duration/threads & UDP note from PROVEN actual execution plan!
	if in.UnitPlan != nil {
		view.PlanProven = true
		if isSpeed && in.UnitPlan.DurationS > 0 && in.UnitPlan.Threads > 0 {
			view.DurationS = in.UnitPlan.DurationS
			view.Threads = in.UnitPlan.Threads
		}
		for _, m := range in.UnitPlan.Matrices {
			if m == string(miaospeed.MatrixUDPType) {
				view.HasUDP = true
				view.UDPNote = "UDP 仅下发，暂不展示"
				break
			}
		}
	}

	// Reconcile unit-level planned vs settled cost strictly from persisted CostSummary (§4.1).
	if in.CostSummary != nil {
		for _, qu := range in.CostSummary.Units {
			if qu.UnitID == unit.ID {
				view.HasCostSummary = true
				view.PlannedNodes = qu.NodeCost
				view.PlannedWork = qu.WorkCost
				view.QuotaState = qu.QuotaState
				if qu.QuotaState == "used" {
					view.SettledNodes = qu.NodeCost
					view.SettledWork = qu.WorkCost
				} else {
					view.SettledNodes = 0
					view.SettledWork = 0
				}
				view.CostMismatch = view.PlannedNodes != view.SettledNodes || view.PlannedWork != view.SettledWork
				break
			}
		}
		// Also mark mismatch if overall task planned != settled (e.g. cancelled/partial task).
		if view.HasCostSummary && !view.CostMismatch &&
			(in.CostSummary.PlannedNodeUnits != in.CostSummary.SettledNodeUnits ||
				in.CostSummary.PlannedWorkUnits != in.CostSummary.SettledWorkUnits) {
			view.CostMismatch = true
		}
	}

	return view
}

// SanitizeDisplayText strips ASCII/C1 control characters and Unicode bidi-override/zero-width
// spoofing characters while preserving valid UTF-8 CJK, Latin, symbols, and duplicate names (§4.2).
func SanitizeDisplayText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for len(s) > 0 {
		r, sz := utf8.DecodeRuneInString(s)
		s = s[sz:]
		if r == utf8.RuneError && sz == 1 {
			continue // drop invalid UTF-8 byte sequences cleanly
		}
		if r == '\t' || r == '\n' || r == '\r' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if isUnsafeControlOrBidi(r) {
			continue
		}
		b.WriteRune(r)
		lastSpace = (r == ' ')
	}
	return strings.TrimSpace(b.String())
}

func isUnsafeControlOrBidi(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	// Zero-width, BOM, and Unicode Bidirectional Override/Isolate characters (Trojan Source / spoofing).
	switch {
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0xfeff:
		return true
	}
	return unicode.Is(unicode.Cc, r)
}

func classifySlotStatus(sl store.SlotSnapshot) (RowStatusKind, string) {
	switch sl.Status {
	case "completed":
		if sl.Usable {
			return RowStatusOK, "可用"
		}
		return RowStatusUnusable, "不可用"
	case "node_failed":
		if sl.ReasonCode != "" {
			return RowStatusFailed, "失败(" + FormatSafeReasonCodeCN(sl.ReasonCode) + ")"
		}
		return RowStatusFailed, "失败"
	case "conflict":
		return RowStatusConflict, "冲突"
	case "missing":
		return RowStatusMissing, "缺失"
	default:
		return RowStatusUnusable, SanitizeDisplayText(sl.Status)
	}
}

func buildLatencyCell(sl store.SlotSnapshot, metricType string) MetricCellView {
	if sl.Status == "missing" {
		return MetricCellView{State: MetricMissing, Display: "缺失"}
	}
	if sl.Status == "conflict" {
		return MetricCellView{State: MetricConflict, Display: "冲突"}
	}
	m, ok := findMetric(sl.Metrics, metricType)
	if !ok {
		if sl.Status == "node_failed" {
			if sl.ReasonCode == "timeout" || sl.ReasonCode == "deadline_exceeded" {
				return MetricCellView{State: MetricTimeout, Display: "超时"}
			}
			return MetricCellView{State: MetricFailed, Display: "失败"}
		}
		return MetricCellView{State: MetricNoData, Display: "无数据"}
	}
	if m.Quality == "failed" || m.Quality == "decode_error" || m.Quality == "unsupported" {
		if m.Reason == "timeout" || m.Reason == "deadline_exceeded" {
			return MetricCellView{State: MetricTimeout, Display: "超时"}
		}
		return MetricCellView{State: MetricFailed, Display: "失败"}
	}
	if m.Value != nil {
		if v, okNum := metricValueToFloat(m.Value); okNum {
			raw := v
			if v <= 0 || m.Reason == miaospeed.ReasonZeroLatency {
				return MetricCellView{Raw: &raw, State: MetricZeroInvalid, Display: "0ms(无效)"}
			}
			if m.Quality == "" || m.Quality == string(miaospeed.MatrixQualityValid) {
				return MetricCellView{Raw: &raw, State: MetricOK, Display: fmt.Sprintf("%.0fms", math.Round(v))}
			}
		}
	}
	if m.Reason == miaospeed.ReasonZeroLatency {
		z := 0.0
		return MetricCellView{Raw: &z, State: MetricZeroInvalid, Display: "0ms(无效)"}
	}
	return MetricCellView{State: MetricNoData, Display: "无数据"}
}

func buildSpeedCell(sl store.SlotSnapshot, metricType string, unit SpeedUnit) MetricCellView {
	if sl.Status == "missing" {
		return MetricCellView{State: MetricMissing, Display: "缺失"}
	}
	if sl.Status == "conflict" {
		return MetricCellView{State: MetricConflict, Display: "冲突"}
	}
	m, ok := findMetric(sl.Metrics, metricType)
	if !ok {
		if sl.Status == "node_failed" {
			if sl.ReasonCode == "timeout" || sl.ReasonCode == "deadline_exceeded" {
				return MetricCellView{State: MetricTimeout, Display: "超时"}
			}
			return MetricCellView{State: MetricFailed, Display: "失败"}
		}
		return MetricCellView{State: MetricNoData, Display: "无数据"}
	}
	if m.Quality == "failed" || m.Quality == "decode_error" || m.Quality == "unsupported" {
		if m.Reason == "timeout" || m.Reason == "deadline_exceeded" {
			return MetricCellView{State: MetricTimeout, Display: "超时"}
		}
		return MetricCellView{State: MetricFailed, Display: "失败"}
	}
	if m.Value != nil {
		if bps, okNum := metricValueToFloat(m.Value); okNum {
			raw := bps
			if bps <= 0 || m.Reason == miaospeed.ReasonZeroDownload {
				return MetricCellView{Raw: &raw, State: MetricZeroInvalid, Display: fmt.Sprintf("0.00 %s(无效)", unit.Label())}
			}
			if m.Quality == "" || m.Quality == string(miaospeed.MatrixQualityValid) {
				return MetricCellView{
					Raw:     &raw,
					State:   MetricOK,
					Display: fmt.Sprintf("%.2f %s", unit.ConvertBps(bps), unit.Label()),
				}
			}
		}
	}
	if m.Reason == miaospeed.ReasonZeroDownload {
		z := 0.0
		return MetricCellView{Raw: &z, State: MetricZeroInvalid, Display: fmt.Sprintf("0.00 %s(无效)", unit.Label())}
	}
	return MetricCellView{State: MetricNoData, Display: "无数据"}
}

func extractSpeedPerSecond(metrics []store.PublicMetric, slotStatus string) []SpeedSample {
	if slotStatus != "completed" {
		return nil
	}
	m, ok := findMetric(metrics, string(miaospeed.MatrixPerSecondSpeed))
	if !ok || m.Quality == "failed" || m.Quality == "missing" || m.Quality == "decode_error" || m.Quality == "unsupported" {
		return nil
	}
	// store.SanitizeSlotMetrics writes PerSecondSpeed.Speeds into pm.Values (uint64 slice or JSON []any).
	src := m.Values
	if src == nil {
		src = m.Value
	}
	if src == nil {
		return nil
	}
	var samples []SpeedSample
	switch arr := src.(type) {
	case []any:
		samples = make([]SpeedSample, 0, len(arr))
		for i, item := range arr {
			if item == nil {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			v, okNum := metricValueToFloat(item)
			if !okNum || v <= 0 {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			samples = append(samples, SpeedSample{Second: i + 1, Valid: true, Bps: v})
		}
	case []uint64:
		samples = make([]SpeedSample, 0, len(arr))
		for i, v := range arr {
			if v == 0 {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			samples = append(samples, SpeedSample{Second: i + 1, Valid: true, Bps: float64(v)})
		}
	case []float64:
		samples = make([]SpeedSample, 0, len(arr))
		for i, v := range arr {
			if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			samples = append(samples, SpeedSample{Second: i + 1, Valid: true, Bps: v})
		}
	case []int64:
		samples = make([]SpeedSample, 0, len(arr))
		for i, v := range arr {
			if v <= 0 {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			samples = append(samples, SpeedSample{Second: i + 1, Valid: true, Bps: float64(v)})
		}
	case []int:
		samples = make([]SpeedSample, 0, len(arr))
		for i, v := range arr {
			if v <= 0 {
				samples = append(samples, SpeedSample{Second: i + 1, Valid: false})
				continue
			}
			samples = append(samples, SpeedSample{Second: i + 1, Valid: true, Bps: float64(v)})
		}
	}
	return samples
}

func countValidSamples(samples []SpeedSample) int {
	n := 0
	for _, s := range samples {
		if s.Valid {
			n++
		}
	}
	return n
}

func findMetric(metrics []store.PublicMetric, metricType string) (store.PublicMetric, bool) {
	for _, m := range metrics {
		if m.Type == metricType {
			return m, true
		}
	}
	return store.PublicMetric{}, false
}

func discoverScriptColumns(manifests []store.TaskScriptManifest, slots []store.SlotSnapshot) []ScriptColumnView {
	var cols []ScriptColumnView
	seen := make(map[string]struct{})
	for _, sm := range manifests {
		if sm.ScriptType != "media" || strings.TrimSpace(sm.ScriptID) == "" {
			continue
		}
		if _, dup := seen[sm.ScriptID]; dup {
			continue
		}
		seen[sm.ScriptID] = struct{}{}
		disp := SanitizeDisplayText(sm.DisplayName)
		if disp == "" {
			disp = sm.ScriptID
		}
		cols = append(cols, ScriptColumnView{
			ScriptID:    sm.ScriptID,
			DisplayName: disp,
		})
	}
	for _, sl := range slots {
		for _, m := range sl.Metrics {
			if m.Type != string(miaospeed.MatrixScriptTest) {
				continue
			}
			key, _, _, _ := extractScriptMetricFields(m.Value)
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			cols = append(cols, ScriptColumnView{
				ScriptID:    key,
				DisplayName: key,
			})
		}
	}
	return cols
}

func extractScriptMetricFields(val any) (key, text, color, bg string) {
	if val == nil {
		return "", "", "", ""
	}
	switch v := val.(type) {
	case map[string]any:
		if s, ok := v["key"].(string); ok {
			key = SanitizeDisplayText(s)
		}
		if s, ok := v["text"].(string); ok {
			text = SanitizeDisplayText(s)
		}
		if s, ok := v["color"].(string); ok {
			color = SanitizeDisplayText(s)
		}
		if s, ok := v["background"].(string); ok {
			bg = SanitizeDisplayText(s)
		}
	case miaospeed.ScriptResult:
		key = SanitizeDisplayText(v.Key)
		text = SanitizeDisplayText(v.Text)
		color = SanitizeDisplayText(v.Color)
		bg = SanitizeDisplayText(v.Background)
	case *miaospeed.ScriptResult:
		if v != nil {
			key = SanitizeDisplayText(v.Key)
			text = SanitizeDisplayText(v.Text)
			color = SanitizeDisplayText(v.Color)
			bg = SanitizeDisplayText(v.Background)
		}
	}
	return key, text, color, bg
}

func buildScriptCell(sl store.SlotSnapshot, col ScriptColumnView) ScriptCellView {
	base := ScriptCellView{
		ScriptID: col.ScriptID,
		Label:    col.DisplayName,
	}
	switch sl.Status {
	case "missing":
		base.State = MetricMissing
		base.Display = "缺失"
		return base
	case "conflict":
		base.State = MetricConflict
		base.Display = "冲突"
		return base
	case "node_failed":
		if sl.ReasonCode == "timeout" || sl.ReasonCode == "deadline_exceeded" {
			base.State = MetricTimeout
			base.Display = "超时"
			return base
		}
		base.State = MetricFailed
		base.Display = "失败"
		return base
	}
	var matched *store.PublicMetric
	for i := range sl.Metrics {
		m := &sl.Metrics[i]
		if m.Type != string(miaospeed.MatrixScriptTest) {
			continue
		}
		k, _, _, _ := extractScriptMetricFields(m.Value)
		if k == col.ScriptID {
			matched = m
			break
		}
	}
	if matched == nil {
		base.State = MetricNoData
		base.Display = "无数据"
		return base
	}
	_, text, color, bg := extractScriptMetricFields(matched.Value)
	base.Color = color
	base.BgColor = bg
	switch matched.Quality {
	case string(miaospeed.MatrixQualityMissing):
		base.State = MetricMissing
		base.Display = "缺失"
		return base
	case string(miaospeed.MatrixQualityFailed), string(miaospeed.MatrixQualityDecodeError), string(miaospeed.MatrixQualityUnsupported):
		switch matched.Reason {
		case miaospeed.ReasonScriptTimeout, "timeout", "deadline_exceeded":
			base.State = MetricTimeout
			base.Display = "超时"
		case miaospeed.ReasonScriptError:
			base.State = MetricFailed
			base.Display = "脚本异常"
		case miaospeed.ReasonScriptMissing:
			base.State = MetricFailed
			base.Display = "脚本缺失"
		default:
			base.State = MetricFailed
			base.Display = "失败"
		}
		return base
	case string(miaospeed.MatrixQualityNoData):
		base.State = MetricNoData
		if matched.Reason == miaospeed.ReasonScriptNoResponse && text != "" {
			// M15-R1: Display "N/A" (or "N/A1"-"N/A5") verbatim in text views.
			base.Display = truncateRunes(text, miaospeed.MaxScriptTextRunes)
		} else {
			base.Display = "无数据"
		}
		return base
	case string(miaospeed.MatrixQualityValid), "":
		if text == "" {
			base.State = MetricNoData
			base.Display = "无数据"
			return base
		}
		base.State = MetricOK
		base.Display = truncateRunes(text, miaospeed.MaxScriptTextRunes)
		return base
	default:
		base.State = MetricNoData
		base.Display = "无数据"
		return base
	}
}

func buildRedactedGeoSummary(sl store.SlotSnapshot, metricType string) string {
	m, ok := findMetric(sl.Metrics, metricType)
	if !ok {
		return ""
	}
	switch sl.Status {
	case "missing":
		return "缺失"
	case "conflict":
		return "冲突"
	case "node_failed":
		return "失败"
	}
	switch m.Quality {
	case string(miaospeed.MatrixQualityMissing):
		return "缺失"
	case string(miaospeed.MatrixQualityFailed), string(miaospeed.MatrixQualityDecodeError), string(miaospeed.MatrixQualityUnsupported):
		return "失败"
	case string(miaospeed.MatrixQualityNoData):
		return "无数据"
	}
	ms := decodeMultiStacksFromAny(m.Value)
	if ms == nil {
		return "无数据"
	}
	redacted := ms.RedactedCopy()
	var parts []string
	var primary *miaospeed.GeoInfo
	if redacted.MainStack != nil {
		primary = redacted.MainStack
	} else if len(redacted.IPv4Stack) > 0 && redacted.IPv4Stack[0] != nil {
		primary = redacted.IPv4Stack[0]
	} else if len(redacted.IPv6Stack) > 0 && redacted.IPv6Stack[0] != nil {
		primary = redacted.IPv6Stack[0]
	}
	if primary != nil {
		cc := SanitizeDisplayText(primary.CountryCode)
		if cc == "" {
			cc = SanitizeDisplayText(primary.Country)
		}
		if cc != "" {
			parts = append(parts, cc)
		}
		if primary.ASN > 0 {
			parts = append(parts, fmt.Sprintf("AS%d", primary.ASN))
		}
		if primary.IP != "" {
			parts = append(parts, SanitizeDisplayText(primary.IP))
		}
	}
	stackTag := ""
	hasV4 := len(redacted.IPv4Stack) > 0
	hasV6 := len(redacted.IPv6Stack) > 0
	switch {
	case hasV4 && hasV6:
		stackTag = "46"
	case hasV4:
		stackTag = "4"
	case hasV6:
		stackTag = "6"
	}
	if len(parts) == 0 && stackTag == "" {
		return "无数据"
	}
	summary := strings.Join(parts, "/")
	if stackTag != "" {
		if summary != "" {
			summary += "(" + stackTag + ")"
		} else {
			summary = "(" + stackTag + ")"
		}
	}
	return truncateRunes(summary, 64)
}

func decodeMultiStacksFromAny(val any) *miaospeed.MultiStacks {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case *miaospeed.MultiStacks:
		return v
	case miaospeed.MultiStacks:
		cp := v
		return &cp
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		var ms miaospeed.MultiStacks
		if err := json.Unmarshal(raw, &ms); err != nil {
			return nil
		}
		return &ms
	}
}

func formatViewRowText(view UnitResultView, r ResultRowView) string {
	isSpeed := view.Mode == "speed"
	if len(view.ScriptColumns) == 0 && !view.HasGeoRaw {
		if isSpeed {
			return fmt.Sprintf("#%d %s | RTT %s | HTTP %s | 均速 %s | 峰值 %s | %s",
				r.DisplayIndex, r.Name, r.RTT.Display, r.HTTP.Display, r.AvgSpeed.Display, r.MaxSpeed.Display, r.StatusText)
		}
		return fmt.Sprintf("#%d %s | RTT %s | HTTP %s | %s",
			r.DisplayIndex, r.Name, r.RTT.Display, r.HTTP.Display, r.StatusText)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s", r.DisplayIndex, r.Name)
	if view.HasPingMetrics || isSpeed {
		fmt.Fprintf(&b, " | RTT %s | HTTP %s", r.RTT.Display, r.HTTP.Display)
	}
	if isSpeed {
		fmt.Fprintf(&b, " | 均速 %s | 峰值 %s", r.AvgSpeed.Display, r.MaxSpeed.Display)
	}
	for _, sc := range r.ScriptCells {
		fmt.Fprintf(&b, " | %s:%s", sc.Label, sc.Display)
	}
	if r.GeoInbound != "" {
		fmt.Fprintf(&b, " | 入GEO:%s", r.GeoInbound)
	}
	if r.GeoOutbound != "" {
		fmt.Fprintf(&b, " | 出GEO:%s", r.GeoOutbound)
	}
	fmt.Fprintf(&b, " | %s", r.StatusText)
	return b.String()
}

func extractMetricFloat(metrics []store.PublicMetric, metricType string) (float64, bool) {
	m, ok := findMetric(metrics, metricType)
	if !ok || m.Value == nil {
		return 0, false
	}
	return metricValueToFloat(m.Value)
}

func metricValueToFloat(val any) (float64, bool) {
	if val == nil {
		return 0, false
	}
	switch v := val.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case int16:
		return float64(v), true
	case int:
		return float64(v), true
	case uint64:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint16:
		return float64(v), true
	case uint:
		return float64(v), true
	case json.Number:
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

// TextPageSlice represents one complete-line text result page carrying its exact 0-based row range
// [RowStart, RowEnd) within UnitResultView.Rows and its logical page numbering (M14-R08-B).
type TextPageSlice struct {
	PageNum    int
	TotalPages int // 0 when total pages are not yet finalized
	RowStart   int
	RowEnd     int
	Text       string
}

// FormatUnitTextPages formats a UnitResultView into bounded sanitized Chinese text pages.
// PNG rendering and text fallback share the EXACT same UnitResultView (single sort & summary pass).
func FormatUnitTextPages(view UnitResultView, rowsPerPage, maxRunesPerPage int) []string {
	slices := FormatUnitTextPageSlices(view, rowsPerPage, maxRunesPerPage)
	pages := make([]string, len(slices))
	for i, sl := range slices {
		pages[i] = sl.Text
	}
	return pages
}

// FormatUnitTextPageSlices formats a UnitResultView into bounded sanitized Chinese text pages
// preserving each page's exact [RowStart, RowEnd) row range (M14-R08-B).
func FormatUnitTextPageSlices(view UnitResultView, rowsPerPage, maxRunesPerPage int) []TextPageSlice {
	if rowsPerPage <= 0 {
		rowsPerPage = 32
	}
	if maxRunesPerPage <= 0 {
		maxRunesPerPage = 4096
	}
	isSpeed := view.Mode == "speed"

	formattedRows := make([]string, 0, len(view.Rows))
	for _, r := range view.Rows {
		formattedRows = append(formattedRows, formatViewRowText(view, r))
	}

	buildHeader := func(pageNum, totalPages, cStart, cEnd int) string {
		var h strings.Builder
		fmt.Fprintf(&h, "【%s · %s · %s · %s】\n", view.Brand, view.BackendAlias, view.ModeLabel, view.StatusLabel)
		fmt.Fprintf(&h, "任务：%s · 有效 %d/%d · 排序：%s · 序号口径：%s",
			view.TaskID, view.UsableCount, view.TotalCount, view.SortLabel, view.IndexLabel)
		if totalPages > 1 {
			fmt.Fprintf(&h, " · %s", FormatPageLabel(pageNum, totalPages, cStart, cEnd, len(view.Rows), false))
		}
		h.WriteByte('\n')
		if isSpeed && view.PlanProven && view.DurationS > 0 && view.Threads > 0 {
			fmt.Fprintf(&h, "执行参数：%d 秒 × %d 线程 · 单位：延迟 ms / 速度 %s\n", view.DurationS, view.Threads, view.SpeedUnitDesc)
		} else if isSpeed {
			fmt.Fprintf(&h, "单位：延迟 ms / 速度 %s\n", view.SpeedUnitDesc)
		} else if !view.HasPingMetrics && (len(view.ScriptColumns) > 0 || view.HasGeoRaw) {
			h.WriteString("模式：脚本/基础 GEO 检测（不下载，工作量 0；明确检测结论计为有效）\n")
		} else {
			h.WriteString("单位：RTT / HTTP 均为 ms（不下载，工作量 0）\n")
		}
		if view.ReasonLabel != "" {
			fmt.Fprintf(&h, "后端终态说明：%s\n", view.ReasonLabel)
		}
		return h.String()
	}

	var footerB strings.Builder
	if view.HasCostSummary {
		if view.CostMismatch {
			fmt.Fprintf(&footerB, "本后端账目：计划 %d 节点 / %d 工作 · 结算 %d 节点 / %d 工作（%s）\n",
				view.PlannedNodes, view.PlannedWork, view.SettledNodes, view.SettledWork, view.QuotaState)
		} else {
			fmt.Fprintf(&footerB, "本后端账目：计划 %d 节点 / %d 工作 · 状态 %s\n",
				view.PlannedNodes, view.PlannedWork, view.QuotaState)
		}
	}
	if view.HasUDP && view.UDPNote != "" {
		footerB.WriteString("注：" + view.UDPNote + "。\n")
	}
	fmt.Fprintf(&footerB, "统计时间：%s %s", view.TimestampText, view.TimezoneName)
	footer := strings.TrimSpace(footerB.String())

	if len(formattedRows) == 0 {
		body := buildHeader(1, 1, 0, 0) + "（本后端无可展示节点记录）"
		if footer != "" {
			body += "\n" + footer
		}
		return []TextPageSlice{{
			PageNum:    1,
			TotalPages: 1,
			RowStart:   0,
			RowEnd:     0,
			Text:       truncateRunes(body, maxRunesPerPage),
		}}
	}

	// Compute exact header/footer rune overhead dynamically so complete lines NEVER silently truncate!
	sampleHdrRunes := utf8.RuneCountInString(buildHeader(999, 999, 999, 999))
	footerRunes := utf8.RuneCountInString(footer)
	rowBudget := maxRunesPerPage - sampleHdrRunes - footerRunes - 16
	if rowBudget < 200 {
		rowBudget = 200
	}
	type rawChunk struct {
		start int
		end   int
		lines []string
	}
	var chunks []rawChunk
	var cur []string
	curStart := 0
	curRunes := 0
	for i, row := range formattedRows {
		rowText := row
		rowLen := utf8.RuneCountInString(rowText) + 1
		if rowLen > rowBudget {
			rowText = truncateRunes(rowText, rowBudget-1)
			rowLen = utf8.RuneCountInString(rowText) + 1
		}
		if len(cur) > 0 && (len(cur) >= rowsPerPage || curRunes+rowLen > rowBudget) {
			chunks = append(chunks, rawChunk{start: curStart, end: i, lines: cur})
			cur = nil
			curStart = i
			curRunes = 0
		}
		cur = append(cur, rowText)
		curRunes += rowLen
	}
	if len(cur) > 0 {
		chunks = append(chunks, rawChunk{start: curStart, end: len(formattedRows), lines: cur})
	}

	totalPages := len(chunks)
	pages := make([]TextPageSlice, 0, totalPages)
	for i, ch := range chunks {
		var b strings.Builder
		b.WriteString(buildHeader(i+1, totalPages, ch.start, ch.end))
		for _, row := range ch.lines {
			b.WriteString(row)
			b.WriteByte('\n')
		}
		if footer != "" {
			b.WriteString(footer)
		}
		pages = append(pages, TextPageSlice{
			PageNum:    i + 1,
			TotalPages: totalPages,
			RowStart:   ch.start,
			RowEnd:     ch.end,
			Text:       strings.TrimSpace(b.String()),
		})
	}
	return pages
}

// FormatUnitTextSlice formats a specific row range [rowStart, rowEnd) of view as one fallback text page.
// Prefer FormatUnitTextSliceChunks / FormatUnitTextSlicePages whenever the slice may exceed maxRunes so rows are NEVER truncated (M14-R01-A).
func FormatUnitTextSlice(view UnitResultView, pageNum, totalPages, rowStart, rowEnd, maxRunes int) string {
	pages := FormatUnitTextSlicePages(view, pageNum, totalPages, rowStart, rowEnd, maxRunes)
	if len(pages) == 0 {
		return ""
	}
	return pages[0]
}

// FormatUnitTextSlicePages splits view.Rows[rowStart:rowEnd] strictly along COMPLETE ROW boundaries
// into 1..K sanitized text pages each <= maxRunes, guaranteeing ZERO truncated lines and ZERO
// silently dropped rows even when 50+ rows fall back to text (M14-R01-A, M14-R08-B).
func FormatUnitTextSlicePages(view UnitResultView, startPageNum, totalPages, rowStart, rowEnd, maxRunes int) []string {
	totalFinalized := totalPages > 0 && rowEnd >= len(view.Rows)
	chunks := FormatUnitTextSliceChunks(view, startPageNum, totalFinalized, rowStart, rowEnd, maxRunes)
	out := make([]string, len(chunks))
	for i, ch := range chunks {
		out[i] = ch.Text
	}
	return out
}

// FormatUnitTextSliceChunks splits view.Rows[rowStart:rowEnd] strictly along COMPLETE ROW boundaries
// into 1..K sequential logical text pages (PageNum = startPageNum + i), preserving each chunk's exact
// covered row range [RowStart, RowEnd) so pagination headers, buttons, and remaining node counts stay
// 100% consistent (M14-R01-A, M14-R08-B).
func FormatUnitTextSliceChunks(view UnitResultView, startPageNum int, totalFinalized bool, rowStart, rowEnd, maxRunes int) []TextPageSlice {
	if maxRunes <= 0 {
		maxRunes = 4096
	}
	if startPageNum < 1 {
		startPageNum = 1
	}
	if rowStart < 0 {
		rowStart = 0
	}
	if rowEnd > len(view.Rows) {
		rowEnd = len(view.Rows)
	}
	if rowStart > rowEnd {
		rowStart = rowEnd
	}
	sliceRows := view.Rows[rowStart:rowEnd]
	isSpeed := view.Mode == "speed"

	buildHeader := func(curPageNum, finalTotalPages, cStart, cEnd int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "【%s · %s · %s · %s】\n", view.Brand, view.BackendAlias, view.ModeLabel, view.StatusLabel)
		fmt.Fprintf(&b, "任务：%s · 有效 %d/%d · 排序：%s · 序号口径：%s",
			view.TaskID, view.UsableCount, view.TotalCount, view.SortLabel, view.IndexLabel)
		uncertain := !totalFinalized || finalTotalPages <= 0
		if uncertain || finalTotalPages > 1 {
			fmt.Fprintf(&b, " · %s", FormatPageLabel(curPageNum, finalTotalPages, cStart, cEnd, len(view.Rows), uncertain))
		}
		b.WriteByte('\n')
		if isSpeed && view.PlanProven && view.DurationS > 0 && view.Threads > 0 {
			fmt.Fprintf(&b, "执行参数：%d 秒 × %d 线程 · 单位：延迟 ms / 速度 %s\n", view.DurationS, view.Threads, view.SpeedUnitDesc)
		} else if isSpeed {
			fmt.Fprintf(&b, "单位：延迟 ms / 速度 %s\n", view.SpeedUnitDesc)
		} else if !view.HasPingMetrics && (len(view.ScriptColumns) > 0 || view.HasGeoRaw) {
			b.WriteString("模式：脚本/基础 GEO 检测（不下载，工作量 0；明确检测结论计为有效）\n")
		} else {
			b.WriteString("单位：RTT / HTTP 均为 ms（不下载，工作量 0）\n")
		}
		if view.ReasonLabel != "" {
			fmt.Fprintf(&b, "后端终态说明：%s\n", view.ReasonLabel)
		}
		return b.String()
	}

	var footerB strings.Builder
	if view.HasCostSummary {
		if view.CostMismatch {
			fmt.Fprintf(&footerB, "本后端账目：计划 %d 节点 / %d 工作 · 结算 %d 节点 / %d 工作（%s）\n",
				view.PlannedNodes, view.PlannedWork, view.SettledNodes, view.SettledWork, view.QuotaState)
		} else {
			fmt.Fprintf(&footerB, "本后端账目：计划 %d 节点 / %d 工作 · 状态 %s\n",
				view.PlannedNodes, view.PlannedWork, view.QuotaState)
		}
	}
	if view.HasUDP && view.UDPNote != "" {
		footerB.WriteString("注：" + view.UDPNote + "。\n")
	}
	fmt.Fprintf(&footerB, "统计时间：%s %s", view.TimestampText, view.TimezoneName)
	footer := strings.TrimSpace(footerB.String())

	if len(sliceRows) == 0 {
		finalTotal := 0
		if totalFinalized {
			finalTotal = startPageNum
		}
		body := buildHeader(startPageNum, finalTotal, rowStart, rowEnd) + "（本页无可展示节点记录）"
		if footer != "" {
			body += "\n" + footer
		}
		return []TextPageSlice{{
			PageNum:    startPageNum,
			TotalPages: finalTotal,
			RowStart:   rowStart,
			RowEnd:     rowEnd,
			Text:       truncateRunes(strings.TrimSpace(body), maxRunes),
		}}
	}

	formatted := make([]string, 0, len(sliceRows))
	for _, r := range sliceRows {
		formatted = append(formatted, formatViewRowText(view, r))
	}

	// Calculate exact overhead using worst-case header + footer so every assembled page <= maxRunes.
	sampleHdrRunes := utf8.RuneCountInString(buildHeader(999, 999, 999, 999))
	footerRunes := utf8.RuneCountInString(footer)
	rowBudget := maxRunes - sampleHdrRunes - footerRunes - 16
	if rowBudget < 200 {
		rowBudget = 200
	}

	type rawChunk struct {
		start int
		end   int
		lines []string
	}
	var chunks []rawChunk
	var cur []string
	curStart := rowStart
	curRunes := 0
	for i, row := range formatted {
		rowText := row
		rowLen := utf8.RuneCountInString(rowText) + 1
		if rowLen > rowBudget {
			rowText = truncateRunes(rowText, rowBudget-1)
			rowLen = utf8.RuneCountInString(rowText) + 1
		}
		if len(cur) > 0 && curRunes+rowLen > rowBudget {
			chunks = append(chunks, rawChunk{start: curStart, end: rowStart + i, lines: cur})
			cur = nil
			curStart = rowStart + i
			curRunes = 0
		}
		cur = append(cur, rowText)
		curRunes += rowLen
	}
	if len(cur) > 0 {
		chunks = append(chunks, rawChunk{start: curStart, end: rowEnd, lines: cur})
	}

	finalTotal := 0
	if totalFinalized {
		finalTotal = startPageNum + len(chunks) - 1
	}
	out := make([]TextPageSlice, 0, len(chunks))
	for i, ch := range chunks {
		pNum := startPageNum + i
		var b strings.Builder
		b.WriteString(buildHeader(pNum, finalTotal, ch.start, ch.end))
		for _, row := range ch.lines {
			b.WriteString(row)
			b.WriteByte('\n')
		}
		if footer != "" {
			b.WriteString(footer)
		}
		out = append(out, TextPageSlice{
			PageNum:    pNum,
			TotalPages: finalTotal,
			RowStart:   ch.start,
			RowEnd:     ch.end,
			Text:       strings.TrimSpace(b.String()),
		})
	}
	return out
}

// FormatTaskStatusCN returns the localized Chinese label for a store.TaskStatus.
func FormatTaskStatusCN(st store.TaskStatus) string {
	switch st {
	case store.TaskQueued:
		return "排队中"
	case store.TaskRunning:
		return "运行中"
	case store.TaskSucceeded:
		return "已完成"
	case store.TaskPartial:
		return "部分完成"
	case store.TaskFailed:
		return "已失败"
	case store.TaskCancelled:
		return "已取消"
	case store.TaskInterrupted:
		return "已中断"
	default:
		return string(st)
	}
}

// FormatSafeReasonCodeCN maps safe persisted reason codes to sanitized Chinese phrases (§4.1).
func FormatSafeReasonCodeCN(code string) string {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "":
		return ""
	case "cancelled", "user_cancelled":
		return "用户取消"
	case "interrupted", "restart_interrupted":
		return "服务重启中断"
	case "missing", "missing_slot":
		return "缺失"
	case "timeout", "deadline_exceeded":
		return "超时"
	case "dial_failed", "connect_failed":
		return "连接失败"
	case "parse_failed", "decode_failed":
		return "解析失败"
	case "partial", "partial_completed":
		return "部分节点未完成"
	case "init_failed", "backend_init_failed":
		return "初始化失败"
	case "zero_latency":
		return "零延迟无效"
	case "zero_download":
		return "零速度无效"
	case "missing_matrix":
		return "缺少指标"
	case "decode_error":
		return "解码异常"
	case "script_timeout":
		return "脚本超时"
	case "script_error":
		return "脚本异常"
	case "script_missing":
		return "脚本缺失"
	case "script_no_response":
		return "脚本无响应"
	case "empty_result":
		return "无检测结果"
	case "auth_revoked", "auth_denied", "auth_expired":
		return "授权失效中止"
	case "conflict":
		return "槽位冲突"
	case "node_failed":
		return "节点失败"
	default:
		return "执行异常"
	}
}

// FormatSortModeCN returns the localized Chinese display label for canonical sort modes.
func FormatSortModeCN(mode string) string {
	switch command.SortMode(mode) {
	case command.SortOrigin:
		return "原始顺序"
	case command.SortHTTPAsc:
		return "HTTP 延迟升序"
	case command.SortHTTPDesc:
		return "HTTP 延迟降序"
	case command.SortRTTAsc:
		return "RTT 延迟升序"
	case command.SortRTTDesc:
		return "RTT 延迟降序"
	case command.SortAvgSpeedAsc:
		return "平均速度升序"
	case command.SortAvgSpeedDesc:
		return "平均速度降序"
	case command.SortMaxSpeedAsc:
		return "峰值速度升序"
	case command.SortMaxSpeedDesc:
		return "峰值速度降序"
	default:
		return mode
	}
}

// DesensitizedRowSummary is a safe non-secret snapshot of one rendered row for A22 verification.
type DesensitizedRowSummary struct {
	DisplayIndex  int               `json:"display_index"`
	InputIndex    int               `json:"input_index"`
	OriginalIndex *int              `json:"original_index,omitempty"`
	Usable        bool              `json:"usable"`
	SlotStatus    string            `json:"slot_status"`
	Name          string            `json:"name"`
	RTT           string            `json:"rtt"`
	RawRTTMs      *float64          `json:"raw_rtt_ms,omitempty"`
	HTTP          string            `json:"http"`
	RawHTTPMs     *float64          `json:"raw_http_ms,omitempty"`
	AvgSpeed      string            `json:"avg_speed,omitempty"`
	RawAvgBps     *float64          `json:"raw_avg_bps,omitempty"`
	MaxSpeed      string            `json:"max_speed,omitempty"`
	RawMaxBps     *float64          `json:"raw_max_bps,omitempty"`
	SparkValidPts int               `json:"spark_valid_pts,omitempty"`
	SparkGapPts   int               `json:"spark_gap_pts,omitempty"`
	ScriptCells   map[string]string `json:"script_cells,omitempty"`
	GeoInbound    string            `json:"geo_inbound,omitempty"`
	GeoOutbound   string            `json:"geo_outbound,omitempty"`
	Status        string            `json:"status"`
}

// DesensitizedViewSummary exposes the exact desensitized rendering input for A22/M14-R06 verification
// (never relying solely on PNG byte hashes to verify rendered content).
type DesensitizedViewSummary struct {
	TaskID         string                   `json:"task_id"`
	UnitID         string                   `json:"unit_id,omitempty"`
	BackendAlias   string                   `json:"backend_alias"`
	Mode           string                   `json:"mode"`
	Status         string                   `json:"status"`
	SortMode       string                   `json:"sort_mode"`
	SortProven     bool                     `json:"sort_proven"`
	IndexProven    bool                     `json:"index_proven"`
	IndexLabel     string                   `json:"index_label"`
	PlanProven     bool                     `json:"plan_proven"`
	SpeedUnit      string                   `json:"speed_unit,omitempty"`
	UsableCount    int                      `json:"usable_count"`
	TotalCount     int                      `json:"total_count"`
	HasDisplayable bool                     `json:"has_displayable"`
	HasSpeedSeries bool                     `json:"has_speed_series"`
	PlannedNodes   int                      `json:"planned_nodes,omitempty"`
	PlannedWork    int                      `json:"planned_work,omitempty"`
	SettledNodes   int                      `json:"settled_nodes,omitempty"`
	SettledWork    int                      `json:"settled_work,omitempty"`
	Rows           []DesensitizedRowSummary `json:"rows"`
}

// Summary produces a desensitized structured summary of the exact view input handed to PNG/text rendering.
func (v UnitResultView) Summary() DesensitizedViewSummary {
	rows := make([]DesensitizedRowSummary, 0, len(v.Rows))
	for _, r := range v.Rows {
		validPts := countValidSamples(r.SpeedSeries)
		gapPts := len(r.SpeedSeries) - validPts
		var origCopy *int
		if r.OriginalIndex != nil {
			o := *r.OriginalIndex
			origCopy = &o
		}
		copyFloat := func(p *float64) *float64 {
			if p == nil {
				return nil
			}
			f := *p
			return &f
		}
		row := DesensitizedRowSummary{
			DisplayIndex:  r.DisplayIndex,
			InputIndex:    r.InputIndex,
			OriginalIndex: origCopy,
			Usable:        r.Usable,
			SlotStatus:    r.SlotStatus,
			Name:          r.Name,
			RTT:           r.RTT.Display,
			RawRTTMs:      copyFloat(r.RTT.Raw),
			HTTP:          r.HTTP.Display,
			RawHTTPMs:     copyFloat(r.HTTP.Raw),
			SparkValidPts: validPts,
			SparkGapPts:   gapPts,
			Status:        r.StatusText,
		}
		if v.Mode == "speed" {
			row.AvgSpeed = r.AvgSpeed.Display
			row.RawAvgBps = copyFloat(r.AvgSpeed.Raw)
			row.MaxSpeed = r.MaxSpeed.Display
			row.RawMaxBps = copyFloat(r.MaxSpeed.Raw)
		}
		if len(r.ScriptCells) > 0 {
			scMap := make(map[string]string, len(r.ScriptCells))
			for _, sc := range r.ScriptCells {
				scMap[sc.ScriptID] = sc.Display
			}
			row.ScriptCells = scMap
		}
		row.GeoInbound = r.GeoInbound
		row.GeoOutbound = r.GeoOutbound
		rows = append(rows, row)
	}
	out := DesensitizedViewSummary{
		TaskID:         v.TaskID,
		UnitID:         v.UnitID,
		BackendAlias:   v.BackendAlias,
		Mode:           v.Mode,
		Status:         string(v.Status),
		SortMode:       v.SortMode,
		SortProven:     v.SortProven,
		IndexProven:    v.IndexProven,
		IndexLabel:     v.IndexLabel,
		PlanProven:     v.PlanProven,
		UsableCount:    v.UsableCount,
		TotalCount:     v.TotalCount,
		HasDisplayable: v.HasDisplayableData,
		HasSpeedSeries: v.HasSpeedSeries,
		Rows:           rows,
	}
	if v.Mode == "speed" {
		out.SpeedUnit = v.SpeedUnitLabel
	}
	if v.HasCostSummary {
		out.PlannedNodes = v.PlannedNodes
		out.PlannedWork = v.PlannedWork
		out.SettledNodes = v.SettledNodes
		out.SettledWork = v.SettledWork
	}
	return out
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	rs := []rune(s)
	if maxRunes <= 1 {
		return string(rs[:maxRunes])
	}
	return string(rs[:maxRunes-1]) + "…"
}
