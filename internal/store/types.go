package store

import (
	"context"
	"encoding/json"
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
	ErrAuthDenied          = errors.New("store: live telegram authorization denied")
	ErrAuthExpired         = errors.New("store: live telegram authorization expired")
	ErrPlanStale           = errors.New("store: plan is stale because subject revision changed")
	ErrClaimWaitTimeout    = errors.New("store: claim wait timed out before transaction start")
)

// WriteError classifies SQLite write failures into explicit rollbacks (CommitUnknown=false)
// versus commit-outcome-unknown failures (CommitUnknown=true) so callers never misclassify
// storage failures as condition-not-met or silently retry traffic-consuming work (R06).
type WriteError struct {
	Op            string
	CommitUnknown bool
	Err           error
}

func (e *WriteError) Error() string {
	if e.CommitUnknown {
		return fmt.Sprintf("store: %s commit outcome unknown: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("store: %s rolled back: %v", e.Op, e.Err)
}

func (e *WriteError) Unwrap() error {
	return e.Err
}

func wrapRollbackErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return &WriteError{Op: op, CommitUnknown: false, Err: err}
}

func wrapTxErr(ctx context.Context, op string, err error) error {
	if err == nil {
		return nil
	}
	// Do not classify caller-initiated request cancellation/deadline as a database storage fault (R06).
	if ctx != nil && ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return err
	}
	return &WriteError{Op: op, CommitUnknown: false, Err: err}
}

// IsWriteError reports whether err is a genuine SQLite write/commit storage fault (*WriteError).
func IsWriteError(err error) bool {
	var we *WriteError
	return errors.As(err, &we)
}

// IsClaimWaitTimeout reports whether err is a confirmed pre-transaction claim wait timeout
// (no SQLite claim transaction began, no SQL executed, and zero commit side effects occurred).
func IsClaimWaitTimeout(err error) bool {
	return errors.Is(err, ErrClaimWaitTimeout)
}

func wrapClaimWaitTimeout(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrClaimWaitTimeout, err)
}

func wrapCommitErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return &WriteError{Op: op, CommitUnknown: true, Err: err}
}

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
// Value omits `omitempty` so missing/failed/no_data scalar metrics explicitly serialize `"value": null` (R09).
type PublicMetric struct {
	Type    string `json:"type"`
	Value   any    `json:"value"`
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

// TaskScriptManifest stores one deduplicated, sanitized script manifest entry persisted per task/unit (schema v9).
// It NEVER stores raw JavaScript source code, host filesystem paths, URLs, or credentials.
type TaskScriptManifest struct {
	ScriptID      string `json:"script_id"`
	ScriptType    string `json:"script_type"` // "media" | "ip"
	DisplayName   string `json:"display_name"`
	SourceKind    string `json:"source_kind"` // "inline" | "file"
	ContentSHA256 string `json:"content_sha256"`
	ContentBytes  int    `json:"content_bytes"`
	TimeoutMs     uint64 `json:"timeout_ms"`
	Rank          int64  `json:"rank"`
	Ordinal       int    `json:"ordinal"`
}

// UnitSnapshot is the public whitelisted view of one backend execution unit.
type UnitSnapshot struct {
	ID                    string               `json:"id"`
	BackendID             string               `json:"backend_id"`
	Ordinal               int                  `json:"ordinal,omitempty"`
	Status                TaskStatus           `json:"status"`
	ProtocolStatus        *string              `json:"protocol_status"`
	FinalFrameReceived    bool                 `json:"final_frame_received"`
	FinalFrameIncomplete  bool                 `json:"final_frame_incomplete"`
	RemoteCancelConfirmed bool                 `json:"remote_cancel_confirmed"`
	ReasonCode            string               `json:"reason_code,omitempty"`
	StartedAt             *time.Time           `json:"started_at,omitempty"`
	FinishedAt            *time.Time           `json:"finished_at,omitempty"`
	Stats                 UnitPublicStats      `json:"stats,omitempty"`
	Scripts               []TaskScriptManifest `json:"scripts,omitempty"`
	Slots                 []SlotSnapshot       `json:"slots"`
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

// Committed reports whether e represents a real committed event row persisted in SQLite
// (as opposed to a zero-value EventRecord returned when a stale/invalid update was ignored).
func (e EventRecord) Committed() bool {
	return e.Seq > 0 && e.TaskID != ""
}

// CommittedUnitFinish inspects the event slice returned by Store.FinishUnit and extracts the
// persisted terminal status and reason_code for unitID strictly when a real unit.finished event
// was committed in SQLite. Duplicate or ignored FinishUnit calls emit no unit.finished event and
// return committed == false (A2-R1).
func CommittedUnitFinish(evs []EventRecord, unitID string) (status TaskStatus, reasonCode string, committed bool) {
	for _, ev := range evs {
		if !ev.Committed() || ev.Kind != "unit.finished" {
			continue
		}
		var delta struct {
			UnitID     string     `json:"unit_id"`
			Status     TaskStatus `json:"status"`
			ReasonCode string     `json:"reason_code"`
		}
		if err := json.Unmarshal([]byte(ev.PublicDeltaJSON), &delta); err != nil {
			continue
		}
		if unitID != "" && delta.UnitID != unitID {
			continue
		}
		if !delta.Status.IsTerminal() {
			continue
		}
		return delta.Status, delta.ReasonCode, true
	}
	return "", "", false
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

// TaskQuotaUnitRecord captures one persisted unit's identity, status, and quota_units accounting row.
type TaskQuotaUnitRecord struct {
	UnitID     string
	BackendID  string
	Ordinal    int
	UnitStatus TaskStatus
	NodeCost   int
	WorkCost   int
	QuotaState string // reserved | used | released
}

// TaskCostSummary is the owner-scoped persisted planned/settled/reserved/released cost and
// verifiable non-sensitive task metadata recovered strictly from SQLite (tasks + units + quota_units).
type TaskCostSummary struct {
	TaskID            string
	OwnerID           string
	Mode              string
	Status            TaskStatus
	NodeCount         int
	SourceKind        string
	SnapshotRef       string // opaque "snap_..." recorded atomically when the task was created
	PlannedNodeUnits  int
	PlannedWorkUnits  int
	SettledNodeUnits  int
	SettledWorkUnits  int
	ReservedNodeUnits int
	ReservedWorkUnits int
	ReleasedNodeUnits int
	ReleasedWorkUnits int
	Units             []TaskQuotaUnitRecord
}

// PublicTaskOptions holds safe non-secret request options persisted on tasks.public_options_json.
type PublicTaskOptions struct {
	BackendIDs       []string `json:"backend_ids"`
	NodeCount        int      `json:"node_count"`
	SourceKind       string   `json:"source_kind"`
	SnapshotRef      string   `json:"snapshot_ref,omitempty"` // opaque internal "snap_..." of executed snapshot (never a credential or secret)
	DownloadDuration int64    `json:"download_duration_s,omitempty"`
	DownloadThreads  uint     `json:"download_threads,omitempty"`
}

// LegacyIdemCheck holds pre-R10 (commit 937d122) legacy v1 idempotency lookup inputs alongside
// structural request fields verified against persisted tasks/units rows so comma-containing
// legacy backend IDs (e.g. ["east,west"] vs ["east","west"]) can never alias (R10).
type LegacyIdemCheck struct {
	IdemHash         string
	RequestHash      string
	Mode             string
	BackendIDs       []string
	SourceKind       string
	NodeCount        int // > 0 for inline; 0 for subscription/substore pre-import checks
	DownloadDuration int64
	DownloadThreads  uint
}

// TelegramAuthCheck instructs AdmitTask and ClaimUnitWithAuth to verify live Telegram subject
// authorization strictly inside the active SQLite write transaction (never re-locking Store.mu
// and capturing real UTC time AFTER reading grant rows inside the transaction).
type TelegramAuthCheck struct {
	Keys             *CryptoKeyRing
	TelegramUID      int64
	ExpectedOwnerID  string
	ExpectedRevision int64
	RequireRevision  bool             // when true (e.g. Admit), revision drift returns ErrPlanStale
	NowFunc          func() time.Time // optional clock for deterministic tests; nil uses live time.Now().UTC() inside tx
}

// AdmitUnitSpec specifies per-backend mode and exact pre-calculated quota costs for one unit (M11).
// When omitted on AdmitInput, AdmitTask preserves v0.2 uniform per-unit cost behavior.
type AdmitUnitSpec struct {
	BackendID        string
	Mode             string
	NodeCost         int
	WorkCost         int
	DownloadDuration int64
	DownloadThreads  uint
	Scripts          []TaskScriptManifest // optional M15 deduplicated unit script manifests (zero raw JS source)
}

// AdmitInput carries all validated parameters for atomic task admission.
type AdmitInput struct {
	OwnerID          string
	IdemHash         string
	RequestHash      string
	LegacyIdem       *LegacyIdemCheck
	Mode             string
	BackendIDs       []string
	UnitSpecs        []AdmitUnitSpec    // optional M11 per-backend unit costs (length == len(BackendIDs) when set)
	TelegramAuth     *TelegramAuthCheck // optional M11 live in-tx Telegram grant & revision check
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

// ClaimResult is returned by ClaimUnit / ClaimUnitIf / ClaimUnitWithAuth.
type ClaimResult struct {
	Claimed             bool
	RejectedUnavailable bool
	RejectedAuth        bool
	AuthReason          string
	TaskID              string
	UnitID              string
	Events              []EventRecord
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
	aliasIPv4OctetsPattern = regexp.MustCompile(`(?:\d{1,3}[-_]){3}\d{1,3}`)
	aliasSensitiveTokens   = map[string]struct{}{
		"password":    {},
		"passwd":      {},
		"pwd":         {},
		"secret":      {},
		"token":       {},
		"apikey":      {},
		"key":         {},
		"auth":        {},
		"bearer":      {},
		"cookie":      {},
		"session":     {},
		"jwt":         {},
		"cred":        {},
		"credential":  {},
		"credentials": {},
		"account":     {},
		"acct":        {},
		"user":        {},
		"username":    {},
		"login":       {},
		"email":       {},
		"mail":        {},
		"uuid":        {},
		"private":     {},
		"canary":      {},
		"marker":      {},
		"trojan":      {},
		"vmess":       {},
		"vless":       {},
		"hysteria":    {},
		"hysteria2":   {},
		"tuic":        {},
		"socks5":      {},
		"shadowsocks": {},
	}
)

// SanitizeDisplayAlias validates raw node names against a strict safety allowlist BEFORE any
// database write, SSE emission, or snapshot rendering (R04).
// Any name that cannot be confirmed safe (contains IPs, domains, URIs, credentials, accounts,
// opaque tokens/markers, unsafe punctuation, control characters, or excessive length) is replaced
// with a stable opaque alias `node-<index>`.
func SanitizeDisplayAlias(raw string, index int) string {
	fallback := fmt.Sprintf("node-%d", index)
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback
	}

	runeCount := 0
	for _, r := range s {
		runeCount++
		if runeCount > 48 {
			return fallback
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fallback
		}
		// Strict character allowlist: deliberately excludes '.', ':', '@', '/', '\', '=', '?', '&', '%', '#', ';', ',', quotes, etc.
		// This immediately rejects IPv4/IPv6 addresses, FQDNs, URIs, email/user@host, host:port, and k=v pairs.
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || r == '-' || r == '_' || r == '(' || r == ')' || r == '[' || r == ']' {
			continue
		}
		return fallback
	}

	// Reject hyphen/underscore-obfuscated IPv4 literals such as "192-0-2-55".
	if aliasIPv4OctetsPattern.MatchString(s) {
		return fallback
	}

	// Inspect individual tokens split by separators to catch sensitive words, account IDs, and opaque secret markers.
	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '-' || r == '_' || r == '(' || r == ')' || r == '[' || r == ']'
	})
	if len(tokens) == 0 {
		return fallback
	}
	upperWordRuns := 0
	for _, tok := range tokens {
		lower := strings.ToLower(tok)
		if _, bad := aliasSensitiveTokens[lower]; bad {
			return fallback
		}
		if isSuspiciousAliasToken(tok) {
			return fallback
		}
		if isAllUpperASCII(tok) && len(tok) >= 3 {
			upperWordRuns++
		}
	}
	// Multi-segment ALL_CAPS identifiers (e.g. "DEMO_TAG_A") are typically markers/keys rather than region labels.
	if upperWordRuns >= 2 && strings.Contains(s, "_") {
		return fallback
	}

	return s
}

func isSuspiciousAliasToken(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	digits := 0
	asciiLetters := 0
	upperASCII := 0
	hexChars := 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
			hexChars++
		case c >= 'a' && c <= 'f':
			asciiLetters++
			hexChars++
		case c >= 'A' && c <= 'F':
			asciiLetters++
			upperASCII++
			hexChars++
		case c >= 'g' && c <= 'z':
			asciiLetters++
		case c >= 'G' && c <= 'Z':
			asciiLetters++
			upperASCII++
		}
	}
	// Long pure digit sequences (>= 5 digits: account/user/TG IDs, ports, phone numbers).
	if digits >= 5 && digits == len(tok) {
		return true
	}
	// Hexadecimal digests/IDs (>= 8 hex chars containing both digits and hex letters).
	if hexChars == len(tok) && len(tok) >= 8 && digits > 0 && asciiLetters > 0 {
		return true
	}
	// Mixed alphanumeric tokens (>= 8 ASCII chars with both letters and digits, e.g. "MARKER99", "acct12345").
	if len(tok) >= 8 && digits > 0 && asciiLetters > 0 && digits+asciiLetters == len(tok) {
		return true
	}
	// Long ALL-CAPS ASCII words (>= 6 chars, e.g. "CANARY", "SYNTHETIC", "MARKER") are rejected as potential tags/tokens.
	if upperASCII == len(tok) && len(tok) >= 6 {
		return true
	}
	return false
}

func isAllUpperASCII(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 'A' || tok[i] > 'Z' {
			return false
		}
	}
	return true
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
					val := map[string]any{
						"key":          m.Script.Key,
						"text":         m.Script.Text,
						"time_elapsed": m.Script.TimeElapsed,
					}
					if m.Script.Color != "" {
						val["color"] = m.Script.Color
					}
					if m.Script.Background != "" {
						val["background"] = m.Script.Background
					}
					pm.Value = val
				}
			}
		} else if m.Type == miaospeed.MatrixScriptTest && m.Script != nil && m.Script.Key != "" {
			// Preserve requested script key on missing/decode-error script entries so views align columns accurately.
			pm.Value = map[string]any{
				"key":  m.Script.Key,
				"text": "",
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
