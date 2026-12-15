package task

import (
	"fmt"
	"reflect"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

// MergerOptions configures edge-case reconciliation policies for Merger.
type MergerOptions struct {
	// AllowSingleResidualBackfill permits backfilling a single pending slot from Result.Results
	// ONLY when len(Results) == N, all N-1 other slots matched N-1 distinct final records exactly,
	// there are zero conflicts/out-of-bounds frames, and exactly 1 pending slot and 1 unmatched
	// final record remain. Default is true via NewMerger.
	AllowSingleResidualBackfill bool

	// Mode selects mode-specific T10 usability rules ("ping", "speed", or "custom").
	Mode string

	// RequestedMatrices lists the matrices explicitly requested on this task so completed slots
	// that omit a requested matrix emit an explicit quality="missing" entry (R09).
	RequestedMatrices []miaospeed.MatrixEntry

	// ScriptTimeouts maps requested TEST_SCRIPT Script.ID -> configured TimeoutMillis so
	// empty-Text script responses can be classified into script_timeout vs script_error (M15-R2).
	ScriptTimeouts map[string]uint64
}

// MergerSnapshot captures an immutable point-in-time view of unit statistics for persistence callbacks.
type MergerSnapshot struct {
	RemoteTaskID     string
	MiaoSpeedVersion string
	Stats            Stats
}

// Merger maintains per-slot state and implements the strict Miaospeed event merge algorithm
// specified in docs/miaospeed-protocol.md section 4.
type Merger struct {
	taskID string
	unitID string
	opts   MergerOptions

	remoteTaskID     string
	miaospeedVersion string

	slots      []SlotResult
	rawRecords []*miaospeed.SlaveEntrySlot // canonical raw record per slot for exact equality matching

	finalFrameReceived    bool
	finalFrameIncomplete  bool
	firstRealNodeReceived bool
	resultSummary         *miaospeed.RequestSummary
	backendError          string
	transportError        string
	transportHTTPStatus   int
	cancelled             bool
	warnings              []string
	stats                 Stats

	startedAt time.Time
}

// NewMerger initializes one slot per input node (0..len(nodes)-1), preserving display names in input order.
func NewMerger(taskID, unitID string, nodes []miaospeed.RequestNode, opts *MergerOptions) *Merger {
	effectiveOpts := MergerOptions{
		AllowSingleResidualBackfill: true,
		Mode:                        ModeCustom,
	}
	if opts != nil {
		effectiveOpts = *opts
		if effectiveOpts.Mode == "" {
			effectiveOpts.Mode = ModeCustom
		}
		if len(opts.ScriptTimeouts) > 0 {
			cp := make(map[string]uint64, len(opts.ScriptTimeouts))
			for k, v := range opts.ScriptTimeouts {
				cp[k] = v
			}
			effectiveOpts.ScriptTimeouts = cp
		}
	}

	slots := make([]SlotResult, len(nodes))
	for i, n := range nodes {
		slots[i] = SlotResult{
			UnitID:     unitID,
			InputIndex: i,
			InputName:  n.Name,
			Status:     SlotPending,
		}
	}
	return &Merger{
		taskID:     taskID,
		unitID:     unitID,
		opts:       effectiveOpts,
		slots:      slots,
		rawRecords: make([]*miaospeed.SlaveEntrySlot, len(nodes)),
		stats: Stats{
			TotalNodes: len(nodes),
		},
		startedAt: time.Now().UTC(),
	}
}

// ApplyFrame processes one parsed Miaospeed response frame and returns any emitted Events.
func (m *Merger) ApplyFrame(frame miaospeed.ParsedFrame, now time.Time) []Event {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if frame.ID != "" && m.remoteTaskID == "" {
		m.remoteTaskID = frame.ID
	}
	if frame.MiaoSpeedVersion != "" && m.miaospeedVersion == "" {
		m.miaospeedVersion = frame.MiaoSpeedVersion
	}

	switch frame.Kind {
	case miaospeed.FrameError:
		m.backendError = frame.Error
		return []Event{{
			Type:           EventBackendError,
			Timestamp:      now,
			TaskID:         m.taskID,
			UnitID:         m.unitID,
			RemoteTaskID:   m.remoteTaskID,
			CompletedCount: m.stats.CompletedSlots,
			TotalNodes:     m.stats.TotalNodes,
			Message:        frame.Error,
		}}

	case miaospeed.FrameQueuing:
		m.stats.QueuingFrames++
		m.stats.LastQueuingCount = frame.Queuing
		return []Event{{
			Type:           EventQueueUpdate,
			Timestamp:      now,
			TaskID:         m.taskID,
			UnitID:         m.unitID,
			RemoteTaskID:   m.remoteTaskID,
			CompletedCount: m.stats.CompletedSlots,
			TotalNodes:     m.stats.TotalNodes,
			Queuing:        frame.Queuing,
			Message:        fmt.Sprintf("queuing=%d", frame.Queuing),
		}}

	case miaospeed.FrameNodeProgress:
		m.stats.LastQueuingCount = frame.Queuing
		idx := frame.ProgressIndex
		if idx < 0 || idx >= len(m.slots) {
			m.stats.OutOfBoundsFrames++
			msg := fmt.Sprintf("rejected out-of-bounds Progress.Index=%d (node_count=%d)", idx, len(m.slots))
			m.warnings = append(m.warnings, msg)
			return []Event{{
				Type:           EventOutOfBounds,
				Timestamp:      now,
				TaskID:         m.taskID,
				UnitID:         m.unitID,
				RemoteTaskID:   m.remoteTaskID,
				SlotIndex:      &idx,
				CompletedCount: m.stats.CompletedSlots,
				TotalNodes:     m.stats.TotalNodes,
				Message:        msg,
			}}
		}
		if frame.Record == nil {
			return nil
		}
		return m.applySlotRecord(idx, *frame.Record, SlotSourceProgress, now)

	case miaospeed.FrameResult:
		m.finalFrameReceived = true
		if frame.ResultSummary != nil {
			m.resultSummary = frame.ResultSummary
		}
		events := m.reconcileFinalResults(frame.FinalResults, now)
		events = append(events, Event{
			Type:           EventFinalReceived,
			Timestamp:      now,
			TaskID:         m.taskID,
			UnitID:         m.unitID,
			RemoteTaskID:   m.remoteTaskID,
			CompletedCount: m.stats.CompletedSlots,
			TotalNodes:     m.stats.TotalNodes,
			Message: fmt.Sprintf("final_results=%d missing_in_final=%d unmatched=%d",
				len(frame.FinalResults), m.stats.MissingFinalRecords, m.stats.UnmatchedFinalRecords),
		})
		return events

	default:
		return nil
	}
}

func (m *Merger) applySlotRecord(idx int, rec miaospeed.SlaveEntrySlot, source SlotSource, now time.Time) []Event {
	m.firstRealNodeReceived = true
	decoded, decodeErrs := decodeSlotMatrices(rec.Matrices, m.opts.RequestedMatrices, m.opts.ScriptTimeouts, rec.IsBackendInitFailure())
	slot := &m.slots[idx]

	if slot.Status == SlotPending {
		recCopy := cloneEntrySlot(rec)
		m.rawRecords[idx] = &recCopy

		ts := now
		slot.Source = source
		slot.Grouping = rec.Grouping
		slot.ObservedProxy = rec.ProxyInfo
		slot.InvokeDurationMs = rec.InvokeDuration
		slot.Matrices = decoded
		slot.DecodeErrors = decodeErrs
		slot.ReceivedAt = &ts
		m.stats.MatrixDecodeErrors += len(decodeErrs)

		if rec.IsBackendInitFailure() {
			slot.Status = SlotNodeFailed
			slot.NodeFailureReason = miaospeed.ReasonBackendInitFailed
			slot.Usable = false
			slot.ReasonCode = miaospeed.ReasonBackendInitFailed
			m.stats.NodeFailedSlots++
			return []Event{{
				Type:           EventSlotFailed,
				Timestamp:      now,
				TaskID:         m.taskID,
				UnitID:         m.unitID,
				RemoteTaskID:   m.remoteTaskID,
				SlotIndex:      &idx,
				InputName:      slot.InputName,
				SlotStatus:     slot.Status,
				CompletedCount: m.stats.CompletedSlots,
				TotalNodes:     m.stats.TotalNodes,
				Message:        "backend initialization failure (InvokeDuration=-1)",
			}}
		}

		slot.Status = SlotCompleted
		slot.Usable, slot.ReasonCode = EvaluateSlotUsability(m.opts.Mode, *slot)
		m.stats.CompletedSlots++
		if slot.Usable {
			m.stats.UsableSlots++
		} else {
			m.stats.UnusableCompletedSlots++
		}
		return []Event{{
			Type:           EventSlotCompleted,
			Timestamp:      now,
			TaskID:         m.taskID,
			UnitID:         m.unitID,
			RemoteTaskID:   m.remoteTaskID,
			SlotIndex:      &idx,
			InputName:      slot.InputName,
			SlotStatus:     slot.Status,
			CompletedCount: m.stats.CompletedSlots,
			TotalNodes:     m.stats.TotalNodes,
		}}
	}

	// Slot already received a record: compare normalized raw content to distinguish duplicate vs conflict.
	if m.rawRecords[idx] != nil && entrySlotsEqual(*m.rawRecords[idx], rec) {
		slot.DuplicateCount++
		m.stats.DuplicateFrames++
		return []Event{{
			Type:           EventSlotDuplicate,
			Timestamp:      now,
			TaskID:         m.taskID,
			UnitID:         m.unitID,
			RemoteTaskID:   m.remoteTaskID,
			SlotIndex:      &idx,
			InputName:      slot.InputName,
			SlotStatus:     slot.Status,
			CompletedCount: m.stats.CompletedSlots,
			TotalNodes:     m.stats.TotalNodes,
			Message:        "duplicate frame ignored",
		}}
	}

	// Conflicting record for the same slot index: preserve original record and flag conflict.
	// Per T10, conflict slots never count as usable.
	prevStatus := slot.Status
	if prevStatus != SlotConflict {
		switch prevStatus {
		case SlotCompleted:
			m.stats.CompletedSlots--
			if slot.Usable {
				m.stats.UsableSlots--
			} else {
				m.stats.UnusableCompletedSlots--
			}
		case SlotNodeFailed:
			m.stats.NodeFailedSlots--
		}
		slot.Status = SlotConflict
		slot.Usable = false
		slot.ReasonCode = miaospeed.ReasonConflict
		m.stats.ConflictSlots++
	}
	slot.ConflictRecords = append(slot.ConflictRecords, ConflictRecord{
		Grouping:         rec.Grouping,
		ObservedProxy:    rec.ProxyInfo,
		InvokeDurationMs: rec.InvokeDuration,
		Matrices:         decoded,
		DecodeErrors:     decodeErrs,
		ReceivedAt:       now,
	})
	m.stats.MatrixDecodeErrors += len(decodeErrs)
	msg := fmt.Sprintf("conflicting record received for slot %d (%q)", idx, slot.InputName)
	m.warnings = append(m.warnings, msg)

	return []Event{{
		Type:           EventSlotConflict,
		Timestamp:      now,
		TaskID:         m.taskID,
		UnitID:         m.unitID,
		RemoteTaskID:   m.remoteTaskID,
		SlotIndex:      &idx,
		InputName:      slot.InputName,
		SlotStatus:     slot.Status,
		CompletedCount: m.stats.CompletedSlots,
		TotalNodes:     m.stats.TotalNodes,
		Message:        msg,
	}}
}

// reconcileFinalResults performs bidirectional reconciliation between unordered Result.Results
// and received progress slots. It NEVER assigns records by array index or duplicate display names.
func (m *Merger) reconcileFinalResults(finalResults []miaospeed.SlaveEntrySlot, now time.Time) []Event {
	m.stats.FinalResultRecords = len(finalResults)
	matchedSlot := make([]bool, len(m.slots))
	matchedCount := 0
	unmatched := make([]miaospeed.SlaveEntrySlot, 0)

	for _, rec := range finalResults {
		found := false
		for idx, existing := range m.rawRecords {
			if existing == nil || matchedSlot[idx] {
				continue
			}
			if entrySlotsEqual(*existing, rec) {
				matchedSlot[idx] = true
				matchedCount++
				found = true
				break
			}
		}
		if !found {
			unmatched = append(unmatched, rec)
		}
	}

	pendingIndices := make([]int, 0)
	for i, s := range m.slots {
		if s.Status == SlotPending {
			pendingIndices = append(pendingIndices, i)
		}
	}

	var events []Event
	// Only backfill when mathematically provable (1-to-1 unique residual after matching all N-1 other slots).
	if m.opts.AllowSingleResidualBackfill &&
		len(finalResults) == len(m.slots) &&
		m.stats.ConflictSlots == 0 &&
		m.stats.OutOfBoundsFrames == 0 &&
		matchedCount == len(m.slots)-1 &&
		len(pendingIndices) == 1 &&
		len(unmatched) == 1 {
		idx := pendingIndices[0]
		m.stats.FinalReconciledSlots++
		events = m.applySlotRecord(idx, unmatched[0], SlotSourceFinalReconciled, now)
		matchedSlot[idx] = true
		matchedCount++
		unmatched = nil
		pendingIndices = nil
	}

	missingFromFinal := len(m.slots) - matchedCount
	if missingFromFinal < 0 {
		missingFromFinal = 0
	}
	if missingFromFinal > 0 {
		m.stats.MissingFinalRecords += missingFromFinal
		m.warnings = append(m.warnings, fmt.Sprintf(
			"final Result frame is incomplete: missing %d of %d expected slot record(s) (received %d record(s) in Result.Results)",
			missingFromFinal, len(m.slots), len(finalResults),
		))
	}

	if len(unmatched) > 0 {
		m.stats.UnmatchedFinalRecords += len(unmatched)
		m.warnings = append(m.warnings, fmt.Sprintf(
			"final Result frame contained %d unmatched record(s) with %d pending slot(s); refusing positional or name-based backfill",
			len(unmatched), len(pendingIndices),
		))
	}

	if missingFromFinal > 0 || len(unmatched) > 0 || len(finalResults) != len(m.slots) {
		m.finalFrameIncomplete = true
	}

	return events
}

// MarkCancelled records local user cancellation (remote stop is unconfirmed by forward protocol).
func (m *Merger) MarkCancelled() {
	m.cancelled = true
}

// SetTransportError records a redacted transport/timeout error that ended the stream.
func (m *Merger) SetTransportError(errMsg string) {
	if errMsg != "" {
		m.transportError = errMsg
	}
}

// SetTransportErrorStatus records a redacted transport error along with any observed HTTP upgrade status code.
func (m *Merger) SetTransportErrorStatus(errMsg string, httpStatus int) {
	if errMsg != "" {
		m.transportError = errMsg
	}
	if httpStatus > 0 {
		m.transportHTTPStatus = httpStatus
	}
}

// SlotCopy returns an immutable deep copy of slot idx, or false if idx is out of range.
func (m *Merger) SlotCopy(idx int) (SlotResult, bool) {
	if idx < 0 || idx >= len(m.slots) {
		return SlotResult{}, false
	}
	return m.slots[idx].Clone(), true
}

// Snapshot returns an immutable point-in-time summary of the merger state.
func (m *Merger) Snapshot() MergerSnapshot {
	return MergerSnapshot{
		RemoteTaskID:     m.remoteTaskID,
		MiaoSpeedVersion: m.miaospeedVersion,
		Stats:            m.stats,
	}
}

// Finalize computes missing slots, determines the terminal task Status, and returns a Report snapshot.
func (m *Merger) Finalize(finishedAt time.Time) Report {
	if finishedAt.IsZero() {
		finishedAt = time.Now().UTC()
	}

	slots := make([]SlotResult, len(m.slots))
	missing := 0
	for i, s := range m.slots {
		cp := s.Clone()
		if cp.Status == SlotPending {
			cp.Status = SlotMissing
			cp.Usable = false
			cp.ReasonCode = miaospeed.ReasonMissing
			missing++
		}
		slots[i] = cp
	}

	stats := m.stats
	stats.MissingSlots = missing

	// All slots populated without final Result frame -> retain data and flag FinalFrameMissing.
	allSlotsCompleted := stats.TotalNodes > 0 &&
		stats.CompletedSlots == stats.TotalNodes &&
		stats.MissingSlots == 0 &&
		stats.ConflictSlots == 0 &&
		stats.NodeFailedSlots == 0

	finalFrameMissing := !m.finalFrameReceived && !m.cancelled && m.backendError == "" && allSlotsCompleted

	var status Status
	switch {
	case m.cancelled:
		status = StatusCancelled
	case m.backendError != "":
		if stats.CompletedSlots > 0 {
			status = StatusPartial
		} else {
			status = StatusFailed
		}
	case stats.ConflictSlots > 0 || stats.MissingSlots > 0 || stats.NodeFailedSlots > 0 || stats.UnmatchedFinalRecords > 0 || stats.MissingFinalRecords > 0 || m.finalFrameIncomplete || stats.OutOfBoundsFrames > 0:
		if stats.CompletedSlots > 0 {
			status = StatusPartial
		} else {
			status = StatusFailed
		}
	case allSlotsCompleted:
		status = StatusSucceeded
	default:
		if stats.CompletedSlots > 0 {
			status = StatusPartial
		} else {
			status = StatusFailed
		}
	}

	warnings := append([]string(nil), m.warnings...)
	if finalFrameMissing {
		warnings = append(warnings, "all node slots received via Progress, but final Result frame was missing before stream termination")
	}

	durMs := finishedAt.Sub(m.startedAt).Milliseconds()
	if durMs < 0 {
		durMs = 0
	}

	return Report{
		TaskID:                m.taskID,
		UnitID:                m.unitID,
		Mode:                  m.opts.Mode,
		RemoteTaskID:          m.remoteTaskID,
		MiaoSpeedVersion:      m.miaospeedVersion,
		Status:                status,
		FinalFrameReceived:    m.finalFrameReceived,
		FinalFrameMissing:     finalFrameMissing,
		FinalFrameIncomplete:  m.finalFrameIncomplete,
		RemoteCancelConfirmed: false, // Forward Miaospeed protocol provides no per-task stop acknowledgement.
		FirstRealNodeReceived: m.firstRealNodeReceived,
		BackendError:          m.backendError,
		TransportError:        m.transportError,
		TransportHTTPStatus:   m.transportHTTPStatus,
		Warnings:              warnings,
		ResultSummary:         m.resultSummary,
		Stats:                 stats,
		EffectiveMetrics:      ComputeEffectiveMetrics(slots),
		Slots:                 slots,
		StartedAt:             m.startedAt,
		FinishedAt:            finishedAt,
		DurationMs:            durMs,
	}
}

func decodeSlotMatrices(raw []miaospeed.MatrixResponse, requested []miaospeed.MatrixEntry, scriptTimeouts map[string]uint64, initFailed bool) ([]miaospeed.DecodedMatrix, []string) {
	// Legacy path when no explicit RequestedMatrices were configured on MergerOptions.
	if len(requested) == 0 {
		decoded := make([]miaospeed.DecodedMatrix, 0, len(raw))
		var errs []string
		for i, mr := range raw {
			dm := miaospeed.DecodeMatrixWithScriptTimeouts(mr, scriptTimeouts)
			decoded = append(decoded, dm)
			if dm.DecodeError != "" {
				errs = append(errs, fmt.Sprintf("matrix[%d] (%s): %s", i, dm.Type, dm.DecodeError))
			}
		}
		if len(decoded) == 0 {
			return nil, errs
		}
		return decoded, errs
	}

	reqScriptSet := make(map[string]struct{})
	reqScriptOrder := make([]string, 0)
	for _, reqMat := range requested {
		if reqMat.Type == miaospeed.MatrixScriptTest && reqMat.Params != "" {
			if _, dup := reqScriptSet[reqMat.Params]; !dup {
				reqScriptSet[reqMat.Params] = struct{}{}
				reqScriptOrder = append(reqScriptOrder, reqMat.Params)
			}
		}
	}

	otherDecoded := make([]miaospeed.DecodedMatrix, 0, len(raw))
	seenOther := make(map[miaospeed.MatrixType]struct{}, len(raw))
	decodedScripts := make(map[string]miaospeed.DecodedMatrix, len(reqScriptOrder))
	var errs []string

	for i, mr := range raw {
		dm := miaospeed.DecodeMatrixWithScriptTimeouts(mr, scriptTimeouts)
		if dm.Type == miaospeed.MatrixScriptTest {
			key := ""
			if dm.Script != nil {
				key = dm.Script.Key
			}
			if _, ok := reqScriptSet[key]; !ok {
				// Reject unrequested or unknown script keys so malicious/buggy backends cannot pollute columns.
				errs = append(errs, fmt.Sprintf("matrix[%d] (%s): rejected unrequested or unknown script key %q", i, dm.Type, key))
				continue
			}
			if _, dup := decodedScripts[key]; dup {
				errs = append(errs, fmt.Sprintf("matrix[%d] (%s): duplicate script key %q ignored", i, dm.Type, key))
				continue
			}
			decodedScripts[key] = dm
			if dm.DecodeError != "" {
				errs = append(errs, fmt.Sprintf("matrix[%d] (%s:%s): %s", i, dm.Type, key, dm.DecodeError))
			}
			continue
		}

		otherDecoded = append(otherDecoded, dm)
		seenOther[dm.Type] = struct{}{}
		if dm.DecodeError != "" {
			errs = append(errs, fmt.Sprintf("matrix[%d] (%s): %s", i, dm.Type, dm.DecodeError))
		}
	}

	decoded := make([]miaospeed.DecodedMatrix, 0, len(otherDecoded)+len(requested))
	decoded = append(decoded, otherDecoded...)

	if !initFailed {
		addedMissing := make(map[miaospeed.MatrixType]struct{}, len(requested))
		for _, reqMat := range requested {
			if reqMat.Type == "" || reqMat.Type == miaospeed.MatrixScriptTest {
				continue
			}
			if _, ok := seenOther[reqMat.Type]; ok {
				continue
			}
			if _, dup := addedMissing[reqMat.Type]; dup {
				continue
			}
			addedMissing[reqMat.Type] = struct{}{}
			decoded = append(decoded, miaospeed.MissingMatrix(reqMat.Type))
		}
	}

	// Emit requested TEST_SCRIPT matrices in exact requested order (strictly matched by script ID).
	for _, scriptID := range reqScriptOrder {
		if dm, ok := decodedScripts[scriptID]; ok {
			decoded = append(decoded, dm)
		} else if !initFailed {
			decoded = append(decoded, miaospeed.MissingScriptMatrix(scriptID))
		}
	}

	if len(decoded) == 0 {
		return nil, errs
	}
	return decoded, errs
}

func cloneEntrySlot(s miaospeed.SlaveEntrySlot) miaospeed.SlaveEntrySlot {
	cp := s
	if s.Matrices != nil {
		cp.Matrices = make([]miaospeed.MatrixResponse, len(s.Matrices))
		copy(cp.Matrices, s.Matrices)
	}
	return cp
}

func entrySlotsEqual(a, b miaospeed.SlaveEntrySlot) bool {
	if a.Grouping != b.Grouping || a.ProxyInfo != b.ProxyInfo || a.InvokeDuration != b.InvokeDuration {
		return false
	}
	if len(a.Matrices) != len(b.Matrices) {
		return false
	}
	if len(a.Matrices) == 0 {
		return true
	}
	return reflect.DeepEqual(a.Matrices, b.Matrices)
}
