package store

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
)

var (
	ErrNotFound            = errors.New("store: not found")
	ErrIdempotencyConflict = errors.New("store: idempotency key conflict")
	ErrQuotaExceeded       = errors.New("store: daily quota exceeded")
	ErrQueueFull           = errors.New("store: queue depth limit exceeded")
	ErrSchemaVersionTooNew = errors.New("store: database schema version is newer than supported")
	ErrDatabaseLocked      = errors.New("store: database is already locked by another instance")
)

// TaskStatus is the external service lifecycle status (T02).
type TaskStatus string

const (
	TaskQueued      TaskStatus = "queued"
	TaskRunning     TaskStatus = "running"
	TaskSucceeded   TaskStatus = "succeeded"
	TaskPartial     TaskStatus = "partial"
	TaskFailed      TaskStatus = "failed"
	TaskCancelled   TaskStatus = "cancelled"
	TaskInterrupted TaskStatus = "interrupted"
)

// IsTerminal reports whether s is a terminal task or unit status.
func (s TaskStatus) IsTerminal() bool {
	switch s {
	case TaskSucceeded, TaskPartial, TaskFailed, TaskCancelled, TaskInterrupted:
		return true
	default:
		return false
	}
}

// PublicMetric is the strictly whitelisted JSON representation of one matrix measurement
// stored in SQLite and exposed by HTTP/SSE APIs (docs/v0.2-api.md).
type PublicMetric struct {
	Type    string `json:"type"`
	Value   any    `json:"value,omitempty"`
	Values  any    `json:"values,omitempty"`
	Unit    string `json:"unit,omitempty"`
	Quality string `json:"quality"`
	Reason  string `json:"reason,omitempty"`
}

// TaskSummary aggregates slot counts across all units (total = backends * nodes).
type TaskSummary struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
	Usable    int `json:"usable"`
	Missing   int `json:"missing"`
	Failed    int `json:"failed"`
}

// UnitPublicStats stores non-sensitive unit counters in SQLite units.stats_json.
type UnitPublicStats struct {
	TotalNodes            int `json:"total_nodes"`
	CompletedSlots        int `json:"completed_slots"`
	UsableSlots           int `json:"usable_slots"`
	MissingSlots          int `json:"missing_slots"`
	FailedSlots           int `json:"failed_slots"`
	ConflictSlots         int `json:"conflict_slots"`
	DuplicateFrames       int `json:"duplicate_frames"`
	OutOfBoundsFrames     int `json:"out_of_bounds_frames"`
	MissingFinalRecords   int `json:"missing_final_records"`
	UnmatchedFinalRecords int `json:"unmatched_final_records"`
}

// SlotSnapshot is the public whitelisted view of one slot inside a unit.
type SlotSnapshot struct {
	InputIndex int            `json:"input_index"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Usable     bool           `json:"usable"`
	ReasonCode string         `json:"reason_code,omitempty"`
	Metrics    []PublicMetric `json:"metrics"`
}

// UnitSnapshot is the public whitelisted view of one backend execution unit.
type UnitSnapshot struct {
	ID                    string          `json:"id"`
	BackendID             string          `json:"backend_id"`
	Ordinal               int             `json:"ordinal,omitempty"`
	Status                TaskStatus      `json:"status"`
	ProtocolStatus        *string         `json:"protocol_status"`
	FinalFrameReceived    bool            `json:"final_frame_received"`
	FinalFrameIncomplete  bool            `json:"final_frame_incomplete"`
	RemoteCancelConfirmed bool            `json:"remote_cancel_confirmed"`
	ReasonCode            string          `json:"reason_code,omitempty"`
	StartedAt             *time.Time      `json:"started_at,omitempty"`
	FinishedAt            *time.Time      `json:"finished_at,omitempty"`
	Stats                 UnitPublicStats `json:"stats,omitempty"`
	Slots                 []SlotSnapshot  `json:"slots"`
}

// TaskSnapshot is the consistent single-read-transaction detail view returned by GET /v1/tasks/{id}.
type TaskSnapshot struct {
	ID              string         `json:"id"`
	OwnerID         string         `json:"-"`
	Status          TaskStatus     `json:"status"`
	Seq             int64          `json:"seq"`
	Mode            string         `json:"mode"`
	CancelRequested bool           `json:"cancel_requested"`
	ReasonCode      string         `json:"reason_code,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	StartedAt       *time.Time     `json:"started_at,omitempty"`
	FinishedAt      *time.Time     `json:"finished_at,omitempty"`
	Summary         TaskSummary    `json:"summary"`
	Units           []UnitSnapshot `json:"units"`
}

// TaskBrief is the compact task summary returned on POST /v1/tasks and POST /v1/tasks/{id}/cancel.
type TaskBrief struct {
	ID     string     `json:"id"`
	Status TaskStatus `json:"status"`
	Seq    int64      `json:"seq"`
}

// TaskListItem is the owner-scoped list summary (no slot details).
type TaskListItem struct {
	ID              string      `json:"id"`
	Status          TaskStatus  `json:"status"`
	Seq             int64       `json:"seq"`
	Mode            string      `json:"mode"`
	CancelRequested bool        `json:"cancel_requested"`
	ReasonCode      string      `json:"reason_code,omitempty"`
	CreatedAt       time.Time   `json:"created_at"`
	StartedAt       *time.Time  `json:"started_at,omitempty"`
	FinishedAt      *time.Time  `json:"finished_at,omitempty"`
	Summary         TaskSummary `json:"summary"`
}

// EventRecord is one committed task event row from the events table.
type EventRecord struct {
	TaskID          string
	Seq             int64
	Kind            string
	PublicDeltaJSON string
	CreatedAtMs     int64
}

// QuotaLimits defines principal admission constraints enforced atomically inside AdmitTask.
type QuotaLimits struct {
	MaxQueueDepth      int
	DailyNodeUnitLimit int
	DailyWorkLimit     int
}

// QuotaDaily is one row of quota_daily.
type QuotaDaily struct {
	OwnerID       string
	UTCDay        string
	NodesReserved int
	NodesUsed     int
	WorkReserved  int
	WorkUsed      int
}

// PublicTaskOptions holds safe non-secret request options persisted on tasks.public_options_json.
type PublicTaskOptions struct {
	BackendIDs       []string `json:"backend_ids"`
	NodeCount        int      `json:"node_count"`
	SourceKind       string   `json:"source_kind"`
	DownloadDuration int64    `json:"download_duration_s,omitempty"`
	DownloadThreads  uint     `json:"download_threads,omitempty"`
}

// AdmitInput carries all validated parameters for atomic task admission.
type AdmitInput struct {
	OwnerID          string
	IdemHash         string
	RequestHash      string
	Mode             string
	BackendIDs       []string
	DisplayAliases   []string
	PublicOptions    PublicTaskOptions
	DownloadDuration int64
	DownloadThreads  uint
	Limits           QuotaLimits
	Now              time.Time
}

// AdmitResult is returned after AdmitTask commits (either new creation or idempotent replay).
type AdmitResult struct {
	Replayed bool
	Task     TaskBrief
	UnitIDs  []string
	Events   []EventRecord
}

// ClaimResult is returned by ClaimUnit.
type ClaimResult struct {
	Claimed bool
	TaskID  string
	UnitID  string
	Events  []EventRecord
}

// FinishUnitInput carries the sanitized outcome of one finished execution unit.
type FinishUnitInput struct {
	TaskID                string
	UnitID                string
	Mode                  string
	Status                TaskStatus
	ProtocolStatus        *string
	FinalFrameReceived    bool
	FinalFrameIncomplete  bool
	RemoteCancelConfirmed bool
	ReasonCode            string
	Stats                 UnitPublicStats
	// FinalSlots optionally supplies any reconciled/finalized slots (e.g., single-residual backfill)
	// not already persisted during incremental progress updates.
	FinalSlots []task.SlotResult
	Now        time.Time
}

// CancelResult is returned by RequestCancel.
type CancelResult struct {
	AlreadyTerminal bool
	Task            TaskBrief
	Events          []EventRecord
	RunningUnitIDs  []string
	CancelledQueued int
	TaskNowTerminal bool
}

// RecoveryReport summarizes startup crash-recovery state transitions.
type RecoveryReport struct {
	RecoveredTasks    int
	InterruptedUnits  int
	CancelledUnits    int
	ReleasedQuotaRows int
}

var (
	unsafeAliasPattern = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://|(?:password|token|secret|auth|key)\s*[:=])`)
)

// SanitizeDisplayAlias produces a safe, non-credential display alias for SQLite and public APIs.
// Raw URIs, embedded credentials, control characters, and overly long strings are replaced safely.
func SanitizeDisplayAlias(raw string, index int) string {
	s := strings.TrimSpace(raw)
	if s == "" || unsafeAliasPattern.MatchString(s) {
		return fmt.Sprintf("node-%d", index)
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
		if count >= 64 {
			break
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return fmt.Sprintf("node-%d", index)
	}
	return cleaned
}

// SanitizeSlotMetrics converts decoded Miaospeed matrices into strictly whitelisted PublicMetric items.
// Missing or failed values stay nil (JSON null); speed curves keep all integer samples in values;
// GeoIP/Hijack IPs are always redacted; script content is never persisted.
func SanitizeSlotMetrics(slot task.SlotResult) []PublicMetric {
	if len(slot.Matrices) == 0 {
		return []PublicMetric{}
	}
	out := make([]PublicMetric, 0, len(slot.Matrices))
	for _, m := range slot.Matrices {
		pm := PublicMetric{
			Type:    string(m.Type),
			Unit:    m.Unit,
			Quality: string(m.Quality),
			Reason:  m.QualityReason,
		}
		if pm.Quality == "" {
			pm.Quality = string(miaospeed.MatrixQualityNoData)
		}
		if m.Status == miaospeed.MatrixStatusOK {
			switch m.Type {
			case miaospeed.MatrixRTTPing, miaospeed.MatrixHTTPPing, miaospeed.MatrixMaxRTTPing, miaospeed.MatrixMaxHTTPPing:
				if m.Uint16Value != nil {
					pm.Value = *m.Uint16Value
				}
			case miaospeed.MatrixTotalRTTPing, miaospeed.MatrixTotalHTTPPing:
				if m.Uint16Values != nil {
					pm.Values = append([]uint16(nil), m.Uint16Values...)
				}
			case miaospeed.MatrixSDRTT, miaospeed.MatrixSDHTTP, miaospeed.MatrixPacketLoss:
				if m.FloatValue != nil {
					pm.Value = *m.FloatValue
				}
			case miaospeed.MatrixHTTPCode:
				if m.IntValues != nil {
					pm.Values = append([]int(nil), m.IntValues...)
				}
			case miaospeed.MatrixAverageSpeed, miaospeed.MatrixMaxSpeed, miaospeed.MatrixAverageUploadSpeed, miaospeed.MatrixMaxUploadSpeed:
				if m.Uint64Value != nil {
					pm.Value = *m.Uint64Value
				}
			case miaospeed.MatrixPerSecondSpeed, miaospeed.MatrixPerSecondUploadSpeed:
				if m.PerSecondSpeed != nil {
					pm.Value = m.PerSecondSpeed.Average
					pm.Values = append([]uint64(nil), m.PerSecondSpeed.Speeds...)
				}
			case miaospeed.MatrixUDPType:
				if m.StringValue != nil {
					pm.Value = *m.StringValue
				}
			case miaospeed.MatrixInboundGeoIP, miaospeed.MatrixOutboundGeoIP:
				if m.GeoIP != nil {
					pm.Value = m.GeoIP.RedactedCopy()
				}
			case miaospeed.MatrixHijack:
				if m.Hijack != nil {
					pm.Value = m.Hijack.RedactedCopy()
				}
			case miaospeed.MatrixScriptTest:
				if m.Script != nil {
					pm.Value = map[string]any{
						"key":          m.Script.Key,
						"text":         m.Script.Text,
						"time_elapsed": m.Script.TimeElapsed,
					}
				}
			}
		}
		out = append(out, pm)
	}
	return out
}

// ComputeUnitBusinessStatus computes the v0.2 unit status from a v0.1 task.Report per T02.
func ComputeUnitBusinessStatus(rep task.Report, cancelRequested bool, interrupted bool) (TaskStatus, string) {
	if cancelRequested {
		return TaskCancelled, "cancelled"
	}
	if interrupted {
		return TaskInterrupted, "interrupted"
	}
	if rep.Status == task.StatusCancelled {
		return TaskCancelled, "cancelled"
	}
	protocolComplete := rep.Status == task.StatusSucceeded &&
		rep.FinalFrameReceived &&
		!rep.FinalFrameIncomplete &&
		!rep.FinalFrameMissing &&
		rep.BackendError == "" &&
		rep.TransportError == "" &&
		rep.Stats.ConflictSlots == 0 &&
		rep.Stats.MissingSlots == 0 &&
		rep.Stats.NodeFailedSlots == 0 &&
		rep.Stats.OutOfBoundsFrames == 0 &&
		rep.Stats.UnmatchedFinalRecords == 0 &&
		rep.Stats.MissingFinalRecords == 0

	allUsable := rep.Stats.TotalNodes > 0 && rep.Stats.UsableSlots == rep.Stats.TotalNodes
	if protocolComplete && allUsable {
		return TaskSucceeded, ""
	}
	if rep.Stats.UsableSlots > 0 {
		switch {
		case rep.BackendError != "":
			return TaskPartial, "backend_error"
		case rep.FinalFrameMissing:
			return TaskPartial, "final_frame_missing"
		case rep.FinalFrameIncomplete:
			return TaskPartial, "final_frame_incomplete"
		case rep.TransportError != "":
			return TaskPartial, "transport_error"
		case rep.Stats.ConflictSlots > 0:
			return TaskPartial, "slot_conflict"
		case rep.Stats.MissingSlots > 0:
			return TaskPartial, "missing_slots"
		default:
			return TaskPartial, "partial_usable"
		}
	}
	switch {
	case rep.BackendError != "":
		return TaskFailed, "backend_error"
	case rep.TransportError != "":
		return TaskFailed, "transport_error"
	case rep.Stats.NodeFailedSlots > 0:
		return TaskFailed, "node_failed"
	case rep.Stats.ConflictSlots > 0:
		return TaskFailed, "slot_conflict"
	case rep.Stats.MissingSlots > 0:
		return TaskFailed, "missing_slots"
	default:
		return TaskFailed, "no_usable_results"
	}
}

// StatsToPublic converts task.Stats to UnitPublicStats.
func StatsToPublic(s task.Stats) UnitPublicStats {
	return UnitPublicStats{
		TotalNodes:            s.TotalNodes,
		CompletedSlots:        s.CompletedSlots,
		UsableSlots:           s.UsableSlots,
		MissingSlots:          s.MissingSlots,
		FailedSlots:           s.NodeFailedSlots + s.ConflictSlots,
		ConflictSlots:         s.ConflictSlots,
		DuplicateFrames:       s.DuplicateFrames,
		OutOfBoundsFrames:     s.OutOfBoundsFrames,
		MissingFinalRecords:   s.MissingFinalRecords,
		UnmatchedFinalRecords: s.UnmatchedFinalRecords,
	}
}
