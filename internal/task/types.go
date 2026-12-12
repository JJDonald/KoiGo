package task

import (
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

// Status represents the lifecycle state of a KoiGo task execution unit.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusPartial   Status = "partial"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// SlotStatus represents the outcome of one input node slot.
type SlotStatus string

const (
	SlotPending    SlotStatus = "pending"
	SlotCompleted  SlotStatus = "completed"
	SlotNodeFailed SlotStatus = "node_failed"
	SlotConflict   SlotStatus = "conflict"
	SlotMissing    SlotStatus = "missing"
)

// SlotSource indicates how a slot's canonical record was obtained.
type SlotSource string

const (
	SlotSourceNone            SlotSource = ""
	SlotSourceProgress        SlotSource = "progress"
	SlotSourceFinalReconciled SlotSource = "final_reconciled"
)

// ConflictRecord retains an additional non-identical record received for the same slot index.
type ConflictRecord struct {
	Grouping         string                    `json:"grouping,omitempty"`
	ObservedProxy    miaospeed.ProxyInfo       `json:"observed_proxy"`
	InvokeDurationMs int64                     `json:"invoke_duration_ms"`
	Matrices         []miaospeed.DecodedMatrix `json:"matrices"`
	DecodeErrors     []string                  `json:"decode_errors,omitempty"`
	ReceivedAt       time.Time                 `json:"received_at"`
}

// SlotResult holds the merged result for a single input node keyed by (UnitID, InputIndex).
// Original display names are preserved and never deduplicated or merged.
type SlotResult struct {
	UnitID            string                    `json:"unit_id"`
	InputIndex        int                       `json:"input_index"`
	InputName         string                    `json:"input_name"`
	Status            SlotStatus                `json:"status"`
	Usable            bool                      `json:"usable"`
	ReasonCode        string                    `json:"reason_code,omitempty"`
	Source            SlotSource                `json:"source,omitempty"`
	Grouping          string                    `json:"grouping,omitempty"`
	ObservedProxy     miaospeed.ProxyInfo       `json:"observed_proxy"`
	InvokeDurationMs  int64                     `json:"invoke_duration_ms"`
	Matrices          []miaospeed.DecodedMatrix `json:"matrices,omitempty"`
	DecodeErrors      []string                  `json:"decode_errors,omitempty"`
	NodeFailureReason string                    `json:"node_failure_reason,omitempty"`
	DuplicateCount    int                       `json:"duplicate_count,omitempty"`
	ConflictRecords   []ConflictRecord          `json:"conflict_records,omitempty"`
	ReceivedAt        *time.Time                `json:"received_at,omitempty"`
}

// Clone returns a deep copy of SlotResult safe for immutable callbacks and persistence.
func (s SlotResult) Clone() SlotResult {
	cp := s
	if s.ReceivedAt != nil {
		ts := *s.ReceivedAt
		cp.ReceivedAt = &ts
	}
	if len(s.DecodeErrors) > 0 {
		cp.DecodeErrors = append([]string(nil), s.DecodeErrors...)
	}
	if len(s.Matrices) > 0 {
		cp.Matrices = make([]miaospeed.DecodedMatrix, len(s.Matrices))
		for i, m := range s.Matrices {
			dm := m
			if m.Uint16Value != nil {
				v := *m.Uint16Value
				dm.Uint16Value = &v
			}
			if m.Uint64Value != nil {
				v := *m.Uint64Value
				dm.Uint64Value = &v
			}
			if m.FloatValue != nil {
				v := *m.FloatValue
				dm.FloatValue = &v
			}
			if m.StringValue != nil {
				v := *m.StringValue
				dm.StringValue = &v
			}
			if len(m.Uint16Values) > 0 {
				dm.Uint16Values = append([]uint16(nil), m.Uint16Values...)
			}
			if len(m.IntValues) > 0 {
				dm.IntValues = append([]int(nil), m.IntValues...)
			}
			if m.PerSecondSpeed != nil {
				ps := *m.PerSecondSpeed
				if len(ps.Speeds) > 0 {
					ps.Speeds = append([]uint64(nil), ps.Speeds...)
				}
				dm.PerSecondSpeed = &ps
			}
			if m.GeoIP != nil {
				g := *m.GeoIP
				if g.MainStack != nil {
					ms := *g.MainStack
					g.MainStack = &ms
				}
				if len(g.IPv4Stack) > 0 {
					g.IPv4Stack = make([]*miaospeed.GeoInfo, len(m.GeoIP.IPv4Stack))
					for j, gi := range m.GeoIP.IPv4Stack {
						if gi != nil {
							gc := *gi
							g.IPv4Stack[j] = &gc
						}
					}
				}
				if len(g.IPv6Stack) > 0 {
					g.IPv6Stack = make([]*miaospeed.GeoInfo, len(m.GeoIP.IPv6Stack))
					for j, gi := range m.GeoIP.IPv6Stack {
						if gi != nil {
							gc := *gi
							g.IPv6Stack[j] = &gc
						}
					}
				}
				dm.GeoIP = &g
			}
			if m.Hijack != nil {
				h := *m.Hijack
				dm.Hijack = &h
			}
			if m.Script != nil {
				sc := *m.Script
				dm.Script = &sc
			}
			cp.Matrices[i] = dm
		}
	}
	if len(s.ConflictRecords) > 0 {
		cp.ConflictRecords = append([]ConflictRecord(nil), s.ConflictRecords...)
	}
	return cp
}

// EventType identifies incremental lifecycle and progress events emitted during execution.
type EventType string

const (
	EventQueued           EventType = "queued"
	EventPreflightWarning EventType = "preflight_warning"
	EventStarted          EventType = "started"
	EventQueueUpdate      EventType = "queue_update"
	EventSlotCompleted    EventType = "slot_completed"
	EventSlotFailed       EventType = "slot_node_failed"
	EventSlotDuplicate    EventType = "slot_duplicate"
	EventSlotConflict     EventType = "slot_conflict"
	EventOutOfBounds      EventType = "out_of_bounds"
	EventBackendError     EventType = "backend_error"
	EventFinalReceived    EventType = "final_received"
	EventCancelled        EventType = "cancelled"
	EventFinished         EventType = "finished"
)

// Event is a structured progress/lifecycle notification emitted to CLI stderr or future SSE streams.
type Event struct {
	Type                  EventType                   `json:"type"`
	Timestamp             time.Time                   `json:"timestamp"`
	TaskID                string                      `json:"task_id"`
	UnitID                string                      `json:"unit_id"`
	RemoteTaskID          string                      `json:"remote_task_id,omitempty"`
	Status                Status                      `json:"status,omitempty"`
	SlotIndex             *int                        `json:"slot_index,omitempty"`
	InputName             string                      `json:"input_name,omitempty"`
	SlotStatus            SlotStatus                  `json:"slot_status,omitempty"`
	CompletedCount        int                         `json:"completed_count"`
	TotalNodes            int                         `json:"total_nodes"`
	Queuing               int                         `json:"queuing,omitempty"`
	RemoteCancelConfirmed bool                        `json:"remote_cancel_confirmed,omitempty"`
	Warning               *miaospeed.PreflightWarning `json:"warning,omitempty"`
	Message               string                      `json:"message,omitempty"`
}

// EventHandler receives real-time task events synchronously during execution.
type EventHandler func(Event)

// Stats aggregates counters across the task execution unit.
type Stats struct {
	TotalNodes             int `json:"total_nodes"`
	CompletedSlots         int `json:"completed_slots"`
	UsableSlots            int `json:"usable_slots"`
	UnusableCompletedSlots int `json:"unusable_completed_slots"`
	NodeFailedSlots        int `json:"node_failed_slots"`
	ConflictSlots          int `json:"conflict_slots"`
	MissingSlots           int `json:"missing_slots"`
	DuplicateFrames        int `json:"duplicate_frames"`
	OutOfBoundsFrames      int `json:"out_of_bounds_frames"`
	QueuingFrames          int `json:"queuing_frames"`
	LastQueuingCount       int `json:"last_queuing_count"`
	FinalResultRecords     int `json:"final_result_records"`
	MissingFinalRecords    int `json:"missing_final_records"`
	UnmatchedFinalRecords  int `json:"unmatched_final_records"`
	FinalReconciledSlots   int `json:"final_reconciled_slots"`
	MatrixDecodeErrors     int `json:"matrix_decode_errors"`
}

// ConfigAudit captures requested parameters alongside preflight warnings (without secrets).
type ConfigAudit struct {
	APIVersion        miaospeed.APIVersion         `json:"api_version"`
	Vendor            miaospeed.VendorType         `json:"vendor"`
	Matrices          []miaospeed.MatrixEntry      `json:"matrices"`
	DownloadURL       string                       `json:"download_url,omitempty"`
	DownloadDuration  int64                        `json:"download_duration,omitempty"`
	DownloadThreading uint                         `json:"download_threading,omitempty"`
	PingAddress       string                       `json:"ping_address,omitempty"`
	PingAverageOver   uint16                       `json:"ping_average_over,omitempty"`
	TaskRetry         uint                         `json:"task_retry,omitempty"`
	TaskTimeoutMs     uint                         `json:"task_timeout_ms,omitempty"`
	Warnings          []miaospeed.PreflightWarning `json:"warnings,omitempty"`
}

// Report is the structured machine-readable JSON result produced by a single-backend task execution.
type Report struct {
	TaskID                string                    `json:"task_id"`
	UnitID                string                    `json:"unit_id"`
	Mode                  string                    `json:"mode,omitempty"`
	BackendID             string                    `json:"backend_id,omitempty"`
	BackendName           string                    `json:"backend_name,omitempty"`
	Endpoint              string                    `json:"endpoint,omitempty"`
	RemoteTaskID          string                    `json:"remote_task_id,omitempty"`
	MiaoSpeedVersion      string                    `json:"miaospeed_version,omitempty"`
	Status                Status                    `json:"status"`
	FinalFrameReceived    bool                      `json:"final_frame_received"`
	FinalFrameMissing     bool                      `json:"final_frame_missing"`
	FinalFrameIncomplete  bool                      `json:"final_frame_incomplete"`
	RemoteCancelConfirmed bool                      `json:"remote_cancel_confirmed"`
	FirstRealNodeReceived bool                      `json:"first_real_node_received"`
	DialDurationMs        int64                     `json:"dial_duration_ms,omitempty"`
	BackendError          string                    `json:"backend_error,omitempty"`
	TransportError        string                    `json:"transport_error,omitempty"`
	TransportHTTPStatus   int                       `json:"transport_http_status,omitempty"`
	Warnings              []string                  `json:"warnings,omitempty"`
	ConfigAudit           ConfigAudit               `json:"config_audit"`
	ResultSummary         *miaospeed.RequestSummary `json:"result_summary,omitempty"`
	Stats                 Stats                     `json:"stats"`
	EffectiveMetrics      EffectiveMetricsSummary   `json:"effective_metrics"`
	Slots                 []SlotResult              `json:"slots"`
	StartedAt             time.Time                 `json:"started_at"`
	FinishedAt            time.Time                 `json:"finished_at"`
	DurationMs            int64                     `json:"duration_ms"`
}

// RedactedCopy returns a privacy-safe copy of Report with IP addresses masked in GeoIP, Hijack, and ProxyInfo.
func (r Report) RedactedCopy() Report {
	cp := r
	if len(r.Warnings) > 0 {
		cp.Warnings = append([]string(nil), r.Warnings...)
	}
	if len(r.Slots) > 0 {
		cp.Slots = make([]SlotResult, len(r.Slots))
		for i, slot := range r.Slots {
			s := slot
			if s.ObservedProxy.Address != "" {
				s.ObservedProxy.Address = miaospeed.MaskIP(s.ObservedProxy.Address)
			}
			if len(s.Matrices) > 0 {
				s.Matrices = make([]miaospeed.DecodedMatrix, len(slot.Matrices))
				for j, m := range slot.Matrices {
					dm := m
					if dm.GeoIP != nil {
						dm.GeoIP = dm.GeoIP.RedactedCopy()
					}
					if dm.Hijack != nil {
						dm.Hijack = dm.Hijack.RedactedCopy()
					}
					s.Matrices[j] = dm
				}
			}
			if len(s.ConflictRecords) > 0 {
				s.ConflictRecords = make([]ConflictRecord, len(slot.ConflictRecords))
				for j, cr := range slot.ConflictRecords {
					c := cr
					if c.ObservedProxy.Address != "" {
						c.ObservedProxy.Address = miaospeed.MaskIP(c.ObservedProxy.Address)
					}
					if len(c.Matrices) > 0 {
						c.Matrices = make([]miaospeed.DecodedMatrix, len(cr.Matrices))
						for k, m := range cr.Matrices {
							dm := m
							if dm.GeoIP != nil {
								dm.GeoIP = dm.GeoIP.RedactedCopy()
							}
							if dm.Hijack != nil {
								dm.Hijack = dm.Hijack.RedactedCopy()
							}
							c.Matrices[k] = dm
						}
					}
					s.ConflictRecords[j] = c
				}
			}
			cp.Slots[i] = s
		}
	}
	return cp
}
