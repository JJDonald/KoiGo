package command

import (
	"sort"
	"strings"

	"github.com/JJDonald/KoiGo/internal/migrate"
)

// SortMode identifies a canonical Koipy result-view sort order (Spec §3.2).
// Sorting affects ONLY the presentation view and NEVER changes task slot ownership or alignment indices.
type SortMode string

const (
	SortOrigin       SortMode = "origin"
	SortHTTPAsc      SortMode = "http_asc"
	SortHTTPDesc     SortMode = "http_desc"
	SortRTTAsc       SortMode = "rtt_asc"
	SortRTTDesc      SortMode = "rtt_desc"
	SortAvgSpeedAsc  SortMode = "avg_speed_asc"
	SortAvgSpeedDesc SortMode = "avg_speed_desc"
	SortMaxSpeedAsc  SortMode = "max_speed_asc"
	SortMaxSpeedDesc SortMode = "max_speed_desc"
	SortTopoInternal SortMode = "topo_internal"
)

// SortSpec describes a canonical sort mode and the metric check it requires.
type SortSpec struct {
	Mode          SortMode
	RequiredCheck string // empty when always compatible (e.g. origin)
	Descending    bool
}

var canonicalSortOrder = []SortSpec{
	{Mode: SortOrigin, RequiredCheck: "", Descending: false},
	{Mode: SortHTTPAsc, RequiredCheck: "TEST_PING_CONN", Descending: false},
	{Mode: SortHTTPDesc, RequiredCheck: "TEST_PING_CONN", Descending: true},
	{Mode: SortRTTAsc, RequiredCheck: "TEST_PING_RTT", Descending: false},
	{Mode: SortRTTDesc, RequiredCheck: "TEST_PING_RTT", Descending: true},
	{Mode: SortAvgSpeedAsc, RequiredCheck: "SPEED_AVERAGE", Descending: false},
	{Mode: SortAvgSpeedDesc, RequiredCheck: "SPEED_AVERAGE", Descending: true},
	{Mode: SortMaxSpeedAsc, RequiredCheck: "SPEED_MAX", Descending: false},
	{Mode: SortMaxSpeedDesc, RequiredCheck: "SPEED_MAX", Descending: true},
}

var sortSpecByMode = func() map[SortMode]SortSpec {
	m := make(map[SortMode]SortSpec, len(canonicalSortOrder))
	for _, s := range canonicalSortOrder {
		m[s.Mode] = s
	}
	return m
}()

// sortAliasMap covers all Koipy short aliases, canonical names, and Chinese full names from v0.3.3 Spec §3.2.
var sortAliasMap = map[string]SortMode{
	// Origin
	"origin": SortOrigin,
	"o":      SortOrigin,
	"订阅原序":   SortOrigin,
	"原序":     SortOrigin,
	"默认":     SortOrigin,
	"默认排序":   SortOrigin,

	// HTTP ascending / descending
	"h":        SortHTTPAsc,
	"http":     SortHTTPAsc,
	"http_asc": SortHTTPAsc,
	"http升序":   SortHTTPAsc,
	"http延迟升序": SortHTTPAsc,
	"延迟升序":     SortHTTPAsc,

	"rh":        SortHTTPDesc,
	"rhttp":     SortHTTPDesc,
	"http_desc": SortHTTPDesc,
	"http降序":    SortHTTPDesc,
	"http延迟降序":  SortHTTPDesc,
	"延迟降序":      SortHTTPDesc,

	// RTT ascending / descending
	"rtt":     SortRTTAsc,
	"rtt_asc": SortRTTAsc,
	"rtt升序":   SortRTTAsc,
	"rtt延迟升序": SortRTTAsc,

	"rrtt":     SortRTTDesc,
	"rtt_desc": SortRTTDesc,
	"rtt降序":    SortRTTDesc,
	"rtt延迟降序":  SortRTTDesc,

	// Average speed ascending / descending
	"as":            SortAvgSpeedAsc,
	"aspeed":        SortAvgSpeedAsc,
	"avg_speed_asc": SortAvgSpeedAsc,
	"平均速度升序":        SortAvgSpeedAsc,
	"均速升序":          SortAvgSpeedAsc,
	"速度升序":          SortAvgSpeedAsc,

	"ras":            SortAvgSpeedDesc,
	"arspeed":        SortAvgSpeedDesc,
	"raspeed":        SortAvgSpeedDesc,
	"avg_speed_desc": SortAvgSpeedDesc,
	"平均速度降序":         SortAvgSpeedDesc,
	"均速降序":           SortAvgSpeedDesc,
	"速度降序":           SortAvgSpeedDesc,

	// Max speed ascending / descending
	"ms":            SortMaxSpeedAsc,
	"mspeed":        SortMaxSpeedAsc,
	"max_speed_asc": SortMaxSpeedAsc,
	"最大速度升序":        SortMaxSpeedAsc,
	"峰值速度升序":        SortMaxSpeedAsc,
	"峰值升序":          SortMaxSpeedAsc,

	"rms":            SortMaxSpeedDesc,
	"rmspeed":        SortMaxSpeedDesc,
	"mrspeed":        SortMaxSpeedDesc,
	"max_speed_desc": SortMaxSpeedDesc,
	"最大速度降序":         SortMaxSpeedDesc,
	"峰值速度降序":         SortMaxSpeedDesc,
	"峰值降序":           SortMaxSpeedDesc,
}

// ParseSort resolves a Koipy sort alias or Chinese full name into its canonical SortSpec.
func ParseSort(raw string) (SortSpec, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return SortSpec{}, false
	}
	mode, ok := sortAliasMap[norm]
	if !ok {
		return SortSpec{}, false
	}
	return sortSpecByMode[mode], true
}

// SortCompatibleWithChecks reports whether mode's required metric is present in checks.
func SortCompatibleWithChecks(mode SortMode, checks []migrate.ResolvedCheckItem) bool {
	if mode == SortOrigin || mode == SortTopoInternal {
		return true
	}
	spec, ok := sortSpecByMode[mode]
	if !ok {
		return false
	}
	if spec.RequiredCheck == "" {
		return true
	}
	for _, c := range checks {
		if c.CanonicalName == spec.RequiredCheck {
			return true
		}
	}
	return false
}

// CompatibleSortsForChecks returns all canonical sort modes compatible with checks in deterministic order.
func CompatibleSortsForChecks(checks []migrate.ResolvedCheckItem) []string {
	has := make(map[string]bool, len(checks))
	for _, c := range checks {
		if c.CanonicalName != "" {
			has[c.CanonicalName] = true
		}
	}
	out := make([]string, 0, len(canonicalSortOrder))
	for _, s := range canonicalSortOrder {
		if s.RequiredCheck == "" || has[s.RequiredCheck] {
			out = append(out, string(s.Mode))
		}
	}
	return out
}

// SortSlotView carries per-slot scalar metrics used solely to compute a sorted presentation index list.
// Zero latency or zero speed values are treated as missing/unusable per v0.2/v0.3.3 quality semantics.
type SortSlotView struct {
	InputIndex  int // original 0-based input node index (tie-breaker & stable alignment identity)
	HTTPMs      *float64
	RTTMs       *float64
	AvgSpeedBps *float64
	MaxSpeedBps *float64
}

// SortViewIndices returns a NEW slice of indices into views ordered by mode without mutating views:
//   - Ties preserve original InputIndex order (stable sort).
//   - Missing, unusable, or zero/non-positive latency/speed entries are ALWAYS placed at the tail,
//     even when sorting in descending order (Spec §3.2).
func SortViewIndices(views []SortSlotView, mode SortMode) []int {
	indices := make([]int, len(views))
	for i := range views {
		indices[i] = i
	}
	if mode == SortOrigin || mode == SortTopoInternal || len(views) <= 1 {
		return indices
	}
	spec, ok := sortSpecByMode[mode]
	if !ok {
		return indices
	}

	metricOf := func(v SortSlotView) (float64, bool) {
		var p *float64
		switch mode {
		case SortHTTPAsc, SortHTTPDesc:
			p = v.HTTPMs
		case SortRTTAsc, SortRTTDesc:
			p = v.RTTMs
		case SortAvgSpeedAsc, SortAvgSpeedDesc:
			p = v.AvgSpeedBps
		case SortMaxSpeedAsc, SortMaxSpeedDesc:
			p = v.MaxSpeedBps
		}
		if p == nil || *p <= 0 {
			return 0, false
		}
		return *p, true
	}

	sort.SliceStable(indices, func(i, j int) bool {
		vi := views[indices[i]]
		vj := views[indices[j]]
		mi, oki := metricOf(vi)
		mj, okj := metricOf(vj)
		switch {
		case oki && !okj:
			return true // valid always precedes missing/zero, even in descending sort
		case !oki && okj:
			return false
		case !oki && !okj:
			return vi.InputIndex < vj.InputIndex
		case mi == mj:
			return vi.InputIndex < vj.InputIndex
		case spec.Descending:
			return mi > mj
		default:
			return mi < mj
		}
	})
	return indices
}
