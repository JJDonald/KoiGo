package task

import (
	"sort"
	"strings"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

const (
	ModePing   = "ping"
	ModeSpeed  = "speed"
	ModeCustom = "custom"
)

// RankedLatencySlot is one valid positive latency entry in a sorted latency ranking.
type RankedLatencySlot struct {
	InputIndex int    `json:"input_index"`
	InputName  string `json:"input_name"`
	ValueMs    uint16 `json:"value_ms"`
}

// LatencyAggregate holds effective latency statistics across valid positive measurements only.
// Mean, Min, and Max are nil (JSON null) when ValidCount == 0.
type LatencyAggregate struct {
	ValidCount int                 `json:"valid_count"`
	MeanMs     *float64            `json:"mean_ms"`
	MinMs      *uint16             `json:"min_ms"`
	MaxMs      *uint16             `json:"max_ms"`
	Ranking    []RankedLatencySlot `json:"ranking"`
}

// RankedSpeedSlot is one valid positive download speed entry in a sorted throughput ranking.
type RankedSpeedSlot struct {
	InputIndex int    `json:"input_index"`
	InputName  string `json:"input_name"`
	ValueBps   uint64 `json:"value_bps"`
}

// SpeedAggregate holds effective download speed statistics across positive SPEED_AVERAGE values only.
// MeanBps and MaxBps are nil (JSON null) when ValidCount == 0.
type SpeedAggregate struct {
	ValidCount int               `json:"valid_count"`
	MeanBps    *float64          `json:"mean_bps"`
	MaxBps     *uint64           `json:"max_bps"`
	Ranking    []RankedSpeedSlot `json:"ranking"`
}

// EffectiveMetricsSummary provides T10 independent effective averages and rankings for RTT, HTTP, and Download.
type EffectiveMetricsSummary struct {
	RTT      LatencyAggregate `json:"rtt"`
	HTTP     LatencyAggregate `json:"http"`
	Download SpeedAggregate   `json:"download"`
}

// InferMode resolves the evaluation mode ("ping", "speed", or "custom") from an explicit mode or requested matrices.
func InferMode(explicit string, matrices []miaospeed.MatrixEntry) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case ModePing:
		return ModePing
	case ModeSpeed:
		return ModeSpeed
	case ModeCustom:
		return ModeCustom
	}
	hasSpeed := false
	hasPing := false
	for _, m := range matrices {
		switch m.Type {
		case miaospeed.MatrixAverageSpeed, miaospeed.MatrixMaxSpeed, miaospeed.MatrixPerSecondSpeed:
			hasSpeed = true
		case miaospeed.MatrixRTTPing, miaospeed.MatrixHTTPPing:
			hasPing = true
		}
	}
	if hasSpeed {
		return ModeSpeed
	}
	if hasPing {
		return ModePing
	}
	return ModeCustom
}

// EvaluateSlotUsability computes mode-specific usability and an enumerable reason code without modifying SlotStatus.
//
// Rules (per T10):
//   - Conflict, missing, node_failed, and pending slots are never usable.
//   - ping mode: usable iff TEST_PING_RTT or TEST_PING_CONN has quality == valid (positive ms).
//     Dual zero latencies produce reason "zero_latency" without guessing root causes.
//   - speed mode: usable iff SPEED_AVERAGE has quality == valid (positive B/s); ping cannot substitute.
//     Zero download speed produces reason "zero_download".
//   - custom mode: usable iff at least one returned matrix has quality == valid.
func EvaluateSlotUsability(mode string, slot SlotResult) (bool, string) {
	switch slot.Status {
	case SlotPending:
		return false, ""
	case SlotMissing:
		return false, miaospeed.ReasonMissing
	case SlotConflict:
		return false, miaospeed.ReasonConflict
	case SlotNodeFailed:
		if slot.NodeFailureReason != "" {
			return false, slot.NodeFailureReason
		}
		return false, miaospeed.ReasonBackendInitFailed
	case SlotCompleted:
		// Evaluated by mode below.
	default:
		return false, miaospeed.ReasonMissing
	}

	switch mode {
	case ModePing:
		return evaluatePingUsability(slot.Matrices)
	case ModeSpeed:
		return evaluateSpeedUsability(slot.Matrices)
	default:
		return evaluateCustomUsability(slot.Matrices)
	}
}

func evaluatePingUsability(matrices []miaospeed.DecodedMatrix) (bool, string) {
	var rtt, http *miaospeed.DecodedMatrix
	for i := range matrices {
		switch matrices[i].Type {
		case miaospeed.MatrixRTTPing:
			if rtt == nil || matrices[i].Quality == miaospeed.MatrixQualityValid {
				rtt = &matrices[i]
			}
		case miaospeed.MatrixHTTPPing:
			if http == nil || matrices[i].Quality == miaospeed.MatrixQualityValid {
				http = &matrices[i]
			}
		}
	}
	if (rtt != nil && rtt.Quality == miaospeed.MatrixQualityValid) ||
		(http != nil && http.Quality == miaospeed.MatrixQualityValid) {
		return true, ""
	}
	if rtt == nil && http == nil {
		// Pure script / GEO / non-latency tasks running under non-download SQLite mode "ping"
		// evaluate usability across returned matrices so valid conclusions (including "不解锁") count as usable.
		if len(matrices) > 0 {
			return evaluateCustomUsability(matrices)
		}
		return false, miaospeed.ReasonMissingMatrix
	}
	// Classify why neither RTT nor HTTP produced a valid positive measurement.
	if hasQualityReason(rtt, miaospeed.ReasonZeroLatency) || hasQualityReason(http, miaospeed.ReasonZeroLatency) {
		return false, miaospeed.ReasonZeroLatency
	}
	if hasQuality(rtt, miaospeed.MatrixQualityDecodeError) || hasQuality(http, miaospeed.MatrixQualityDecodeError) {
		return false, miaospeed.ReasonDecodeError
	}
	if hasQuality(rtt, miaospeed.MatrixQualityUnsupported) || hasQuality(http, miaospeed.MatrixQualityUnsupported) {
		return false, miaospeed.ReasonInvalidMatrix
	}
	return false, firstNonEmptyReason(rtt, http, miaospeed.ReasonZeroLatency)
}

func evaluateSpeedUsability(matrices []miaospeed.DecodedMatrix) (bool, string) {
	var avg, maxSpd, perSec *miaospeed.DecodedMatrix
	for i := range matrices {
		switch matrices[i].Type {
		case miaospeed.MatrixAverageSpeed:
			if avg == nil || matrices[i].Quality == miaospeed.MatrixQualityValid {
				avg = &matrices[i]
			}
		case miaospeed.MatrixMaxSpeed:
			if maxSpd == nil {
				maxSpd = &matrices[i]
			}
		case miaospeed.MatrixPerSecondSpeed:
			if perSec == nil {
				perSec = &matrices[i]
			}
		}
	}
	// T10: speed usability requires positive SPEED_AVERAGE; ping cannot substitute.
	if avg != nil && avg.Quality == miaospeed.MatrixQualityValid {
		return true, ""
	}
	if avg == nil {
		if hasQualityReason(perSec, miaospeed.ReasonZeroDownload) || hasQualityReason(maxSpd, miaospeed.ReasonZeroDownload) {
			return false, miaospeed.ReasonMissingMatrix
		}
		return false, miaospeed.ReasonMissingMatrix
	}
	if avg.QualityReason != "" {
		return false, avg.QualityReason
	}
	if avg.Quality == miaospeed.MatrixQualityDecodeError {
		return false, miaospeed.ReasonDecodeError
	}
	if avg.Quality == miaospeed.MatrixQualityUnsupported {
		return false, miaospeed.ReasonInvalidMatrix
	}
	return false, miaospeed.ReasonZeroDownload
}

func evaluateCustomUsability(matrices []miaospeed.DecodedMatrix) (bool, string) {
	if len(matrices) == 0 {
		return false, miaospeed.ReasonMissingMatrix
	}
	for i := range matrices {
		if matrices[i].Quality == miaospeed.MatrixQualityValid {
			return true, ""
		}
	}
	priorityReasons := []string{
		miaospeed.ReasonScriptTimeout,
		miaospeed.ReasonScriptError,
		miaospeed.ReasonScriptMissing,
		miaospeed.ReasonScriptNoResponse,
		miaospeed.ReasonDecodeError,
		miaospeed.ReasonMissingMatrix,
		miaospeed.ReasonEmptyResult,
	}
	for _, want := range priorityReasons {
		for i := range matrices {
			if matrices[i].QualityReason == want {
				return false, want
			}
		}
	}
	for i := range matrices {
		if matrices[i].QualityReason != "" {
			return false, matrices[i].QualityReason
		}
	}
	return false, string(matrices[0].Quality)
}

func hasQuality(m *miaospeed.DecodedMatrix, q miaospeed.MatrixQuality) bool {
	return m != nil && m.Quality == q
}

func hasQualityReason(m *miaospeed.DecodedMatrix, reason string) bool {
	return m != nil && m.QualityReason == reason
}

func firstNonEmptyReason(a, b *miaospeed.DecodedMatrix, fallback string) string {
	if a != nil && a.QualityReason != "" {
		return a.QualityReason
	}
	if b != nil && b.QualityReason != "" {
		return b.QualityReason
	}
	return fallback
}

// ComputeEffectiveMetrics calculates independent positive-only effective averages and rankings
// for RTT, HTTP, and Download speed, strictly excluding unusable, conflict, failed, missing,
// and non-positive slots (R09). Raw valid per-slot measurements remain inspectable on each slot.
func ComputeEffectiveMetrics(slots []SlotResult) EffectiveMetricsSummary {
	rttRank := make([]RankedLatencySlot, 0)
	httpRank := make([]RankedLatencySlot, 0)
	dlRank := make([]RankedSpeedSlot, 0)

	var rttSum, httpSum uint64
	var dlSum uint64

	for _, s := range slots {
		if s.Status != SlotCompleted || !s.Usable {
			continue
		}
		for _, m := range s.Matrices {
			if m.Quality != miaospeed.MatrixQualityValid {
				continue
			}
			switch m.Type {
			case miaospeed.MatrixRTTPing:
				if m.Uint16Value != nil && *m.Uint16Value > 0 {
					v := *m.Uint16Value
					rttSum += uint64(v)
					rttRank = append(rttRank, RankedLatencySlot{
						InputIndex: s.InputIndex,
						InputName:  s.InputName,
						ValueMs:    v,
					})
				}
			case miaospeed.MatrixHTTPPing:
				if m.Uint16Value != nil && *m.Uint16Value > 0 {
					v := *m.Uint16Value
					httpSum += uint64(v)
					httpRank = append(httpRank, RankedLatencySlot{
						InputIndex: s.InputIndex,
						InputName:  s.InputName,
						ValueMs:    v,
					})
				}
			case miaospeed.MatrixAverageSpeed:
				if m.Uint64Value != nil && *m.Uint64Value > 0 {
					v := *m.Uint64Value
					dlSum += v
					dlRank = append(dlRank, RankedSpeedSlot{
						InputIndex: s.InputIndex,
						InputName:  s.InputName,
						ValueBps:   v,
					})
				}
			}
		}
	}

	return EffectiveMetricsSummary{
		RTT:      buildLatencyAggregate(rttRank, rttSum),
		HTTP:     buildLatencyAggregate(httpRank, httpSum),
		Download: buildSpeedAggregate(dlRank, dlSum),
	}
}

func buildLatencyAggregate(items []RankedLatencySlot, sum uint64) LatencyAggregate {
	sort.Slice(items, func(i, j int) bool {
		if items[i].ValueMs != items[j].ValueMs {
			return items[i].ValueMs < items[j].ValueMs
		}
		return items[i].InputIndex < items[j].InputIndex
	})
	agg := LatencyAggregate{
		ValidCount: len(items),
		Ranking:    items,
	}
	if len(items) > 0 {
		mean := float64(sum) / float64(len(items))
		minV := items[0].ValueMs
		maxV := items[len(items)-1].ValueMs
		agg.MeanMs = &mean
		agg.MinMs = &minV
		agg.MaxMs = &maxV
	}
	return agg
}

func buildSpeedAggregate(items []RankedSpeedSlot, sum uint64) SpeedAggregate {
	sort.Slice(items, func(i, j int) bool {
		if items[i].ValueBps != items[j].ValueBps {
			return items[i].ValueBps > items[j].ValueBps
		}
		return items[i].InputIndex < items[j].InputIndex
	})
	agg := SpeedAggregate{
		ValidCount: len(items),
		Ranking:    items,
	}
	if len(items) > 0 {
		mean := float64(sum) / float64(len(items))
		maxV := items[0].ValueBps
		agg.MeanBps = &mean
		agg.MaxBps = &maxV
	}
	return agg
}
