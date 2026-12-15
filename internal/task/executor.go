package task

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

// Session abstracts an active forward Miaospeed WebSocket session.
type Session interface {
	ReadFrame(ctx context.Context) (miaospeed.ParsedFrame, error)
	DialDuration() time.Duration
	Close() error
}

// Client abstracts a forward Miaospeed client capable of submitting one task request.
type Client interface {
	DialAndSubmit(ctx context.Context, req miaospeed.Request) (Session, error)
	EndpointURL() string
	Redactor() *miaospeed.Redactor
}

// MiaospeedClientAdapter adapts *miaospeed.Client to the task.Client interface.
type MiaospeedClientAdapter struct {
	Client *miaospeed.Client
}

func (a MiaospeedClientAdapter) DialAndSubmit(ctx context.Context, req miaospeed.Request) (Session, error) {
	return a.Client.DialAndSubmit(ctx, req)
}

func (a MiaospeedClientAdapter) EndpointURL() string {
	return a.Client.EndpointURL()
}

func (a MiaospeedClientAdapter) Redactor() *miaospeed.Redactor {
	return a.Client.Redactor()
}

// ExecuteInput defines all parameters for running one single-backend task execution unit.
type ExecuteInput struct {
	TaskID              string
	UnitID              string
	Mode                string
	BackendID           string
	BackendName         string
	Token               string
	Request             miaospeed.Request
	Preflight           miaospeed.PreflightPolicy
	ExtraPreflightWarns []miaospeed.PreflightWarning
	MergerOptions       *MergerOptions
	OnEvent             EventHandler
	// OnSlotMerged is invoked synchronously with an immutable deep copy of a newly merged or
	// conflicted slot (never invoked for ignored duplicates) so v0.2 storage can commit progress
	// incrementally. Returning a non-nil error aborts execution immediately without retrying.
	OnSlotMerged func(slot SlotResult, snap MergerSnapshot) error
	// OnQueueUpdated is invoked synchronously on API v2+ queuing notifications.
	OnQueueUpdated func(queuing int, snap MergerSnapshot) error
	RedactIPs      bool
}

// Executor executes single-backend tasks with strict event merging and zero auto-resubmission.
type Executor struct {
	client Client
}

// NewExecutor creates an Executor bound to a forward Miaospeed Client.
func NewExecutor(client Client) *Executor {
	return &Executor{client: client}
}

// Execute runs a single task unit end-to-end: queued -> preflight -> running -> streaming -> terminal report.
//
// Invariants:
//   - If ctx is already cancelled while queued, no WebSocket connection is opened.
//   - Never auto-resubmits traffic-consuming requests on disconnect or ambiguous state.
//   - Local cancellation immediately closes the session, retains completed slots, and sets RemoteCancelConfirmed=false.
func (e *Executor) Execute(ctx context.Context, in ExecuteInput) Report {
	now := time.Now().UTC()
	taskID := in.TaskID
	if taskID == "" {
		taskID = in.Request.Basics.ID
	}
	if taskID == "" {
		taskID = fmt.Sprintf("task-%d", now.UnixNano())
	}
	unitID := in.UnitID
	if unitID == "" {
		unitID = taskID + ":0"
	}

	req := in.Request
	if req.Vendor == "" {
		req.Vendor = miaospeed.VendorClash
	}
	if req.Basics.ID == "" {
		req.Basics.ID = taskID
	}

	mode := InferMode(in.Mode, req.Options.Matrices)
	var reqScriptTimeouts map[string]uint64
	if len(req.Configs.Scripts) > 0 {
		reqScriptTimeouts = make(map[string]uint64, len(req.Configs.Scripts))
		for _, sc := range req.Configs.Scripts {
			if sc.Type == miaospeed.ScriptTypeMedia && sc.ID != "" {
				reqScriptTimeouts[sc.ID] = sc.TimeoutMillis
			}
		}
	}
	mergerOpts := MergerOptions{
		AllowSingleResidualBackfill: true,
		Mode:                        mode,
		RequestedMatrices:           append([]miaospeed.MatrixEntry(nil), req.Options.Matrices...),
		ScriptTimeouts:              reqScriptTimeouts,
	}
	if in.MergerOptions != nil {
		mergerOpts = *in.MergerOptions
		if mergerOpts.Mode == "" {
			mergerOpts.Mode = mode
		}
		if len(mergerOpts.RequestedMatrices) == 0 {
			mergerOpts.RequestedMatrices = append([]miaospeed.MatrixEntry(nil), req.Options.Matrices...)
		}
		if len(mergerOpts.ScriptTimeouts) == 0 && len(reqScriptTimeouts) > 0 {
			mergerOpts.ScriptTimeouts = reqScriptTimeouts
		}
	}
	merger := NewMerger(taskID, unitID, req.Nodes, &mergerOpts)
	emit := func(ev Event) {
		if in.OnEvent != nil {
			in.OnEvent(ev)
		}
	}

	emit(Event{
		Type:       EventQueued,
		Timestamp:  now,
		TaskID:     taskID,
		UnitID:     unitID,
		Status:     StatusQueued,
		TotalNodes: len(req.Nodes),
	})

	audit := buildConfigAudit(req, nil, e.client)
	finalizeWithMeta := func(dialDur time.Duration) Report {
		rep := merger.Finalize(time.Now().UTC())
		rep.BackendID = in.BackendID
		rep.BackendName = in.BackendName
		if e.client != nil {
			rep.Endpoint = e.client.EndpointURL()
		}
		rep.DialDurationMs = dialDur.Milliseconds()
		rep.ConfigAudit = audit
		// Field-level redaction on free-text error/warning messages only (never on marshaled JSON).
		rep.BackendError = redactIfPossible(e.client, rep.BackendError)
		rep.TransportError = redactIfPossible(e.client, rep.TransportError)
		for i, w := range rep.Warnings {
			rep.Warnings[i] = redactIfPossible(e.client, w)
		}
		if in.RedactIPs {
			rep = rep.RedactedCopy()
		}
		emit(Event{
			Type:                  EventFinished,
			Timestamp:             rep.FinishedAt,
			TaskID:                rep.TaskID,
			UnitID:                rep.UnitID,
			RemoteTaskID:          rep.RemoteTaskID,
			Status:                rep.Status,
			CompletedCount:        rep.Stats.CompletedSlots,
			TotalNodes:            rep.Stats.TotalNodes,
			RemoteCancelConfirmed: rep.RemoteCancelConfirmed,
		})
		return rep
	}

	// Queued cancellation: cancel cleanly without opening a network connection.
	if ctx.Err() != nil {
		merger.MarkCancelled()
		emit(Event{
			Type:                  EventCancelled,
			Timestamp:             time.Now().UTC(),
			TaskID:                taskID,
			UnitID:                unitID,
			Status:                StatusCancelled,
			TotalNodes:            len(req.Nodes),
			RemoteCancelConfirmed: false,
			Message:               "cancelled while queued before connecting to backend",
		})
		return finalizeWithMeta(0)
	}

	if req.RandomSequence == "" {
		seq, err := miaospeed.GenerateRandomSequence()
		if err != nil {
			merger.SetTransportError(err.Error())
			return finalizeWithMeta(0)
		}
		req.RandomSequence = seq
	}

	preflight := miaospeed.ValidateRequest(req, in.Token, in.Preflight)
	allWarnings := make([]miaospeed.PreflightWarning, 0, len(in.ExtraPreflightWarns)+len(preflight.Warnings))
	allWarnings = append(allWarnings, in.ExtraPreflightWarns...)
	allWarnings = append(allWarnings, preflight.Warnings...)
	audit = buildConfigAudit(req, allWarnings, e.client)
	if !preflight.OK() {
		errMsg := redactIfPossible(e.client, preflight.Err().Error())
		merger.SetTransportError(errMsg)
		return finalizeWithMeta(0)
	}

	// Emit preflight boundary warnings BEFORE dialing/submitting so callers see budget/fallback impact upfront.
	for i := range audit.Warnings {
		w := audit.Warnings[i]
		wCopy := w
		emit(Event{
			Type:       EventPreflightWarning,
			Timestamp:  time.Now().UTC(),
			TaskID:     taskID,
			UnitID:     unitID,
			Status:     StatusQueued,
			TotalNodes: len(req.Nodes),
			Warning:    &wCopy,
			Message:    fmt.Sprintf("%s (%s): %s", w.Code, w.Field, w.Note),
		})
	}

	emit(Event{
		Type:       EventStarted,
		Timestamp:  time.Now().UTC(),
		TaskID:     taskID,
		UnitID:     unitID,
		Status:     StatusRunning,
		TotalNodes: len(req.Nodes),
	})

	sess, err := e.client.DialAndSubmit(ctx, req)
	if err != nil {
		if errors.Is(err, context.Canceled) || (ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled)) {
			merger.MarkCancelled()
			emit(Event{
				Type:                  EventCancelled,
				Timestamp:             time.Now().UTC(),
				TaskID:                taskID,
				UnitID:                unitID,
				Status:                StatusCancelled,
				TotalNodes:            len(req.Nodes),
				RemoteCancelConfirmed: false,
				Message:               "cancelled during dial/submit (remote stop unconfirmed)",
			})
			return finalizeWithMeta(0)
		}
		var te *miaospeed.TransportError
		if errors.As(err, &te) && te.HTTPStatus > 0 {
			merger.SetTransportErrorStatus(redactIfPossible(e.client, err.Error()), te.HTTPStatus)
		} else {
			merger.SetTransportError(redactIfPossible(e.client, err.Error()))
		}
		return finalizeWithMeta(0)
	}
	defer func() { _ = sess.Close() }()

	dialDur := sess.DialDuration()

	for {
		frame, err := sess.ReadFrame(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				_ = sess.Close()
				merger.MarkCancelled()
				emit(Event{
					Type:                  EventCancelled,
					Timestamp:             time.Now().UTC(),
					TaskID:                taskID,
					UnitID:                unitID,
					RemoteTaskID:          merger.remoteTaskID,
					Status:                StatusCancelled,
					CompletedCount:        merger.stats.CompletedSlots,
					TotalNodes:            merger.stats.TotalNodes,
					RemoteCancelConfirmed: false,
					Message:               "locally cancelled; connection closed (remote stop unconfirmed)",
				})
				return finalizeWithMeta(dialDur)
			}
			merger.SetTransportError(redactIfPossible(e.client, err.Error()))
			return finalizeWithMeta(dialDur)
		}

		events := merger.ApplyFrame(frame, time.Now().UTC())
		for _, ev := range events {
			emit(ev)
			switch ev.Type {
			case EventSlotCompleted, EventSlotFailed, EventSlotConflict:
				if in.OnSlotMerged != nil && ev.SlotIndex != nil {
					if slotCopy, ok := merger.SlotCopy(*ev.SlotIndex); ok {
						if in.RedactIPs {
							slotCopy = redactSlot(slotCopy)
						}
						if cbErr := in.OnSlotMerged(slotCopy, merger.Snapshot()); cbErr != nil {
							_ = sess.Close()
							merger.SetTransportError("storage callback failed: " + redactIfPossible(e.client, cbErr.Error()))
							return finalizeWithMeta(dialDur)
						}
					}
				}
			case EventQueueUpdate:
				if in.OnQueueUpdated != nil {
					if cbErr := in.OnQueueUpdated(ev.Queuing, merger.Snapshot()); cbErr != nil {
						_ = sess.Close()
						merger.SetTransportError("storage callback failed: " + redactIfPossible(e.client, cbErr.Error()))
						return finalizeWithMeta(dialDur)
					}
				}
			}
		}

		if frame.Kind == miaospeed.FrameError || frame.Kind == miaospeed.FrameResult {
			return finalizeWithMeta(dialDur)
		}
	}
}

func redactSlot(s SlotResult) SlotResult {
	cp := s.Clone()
	if cp.ObservedProxy.Address != "" {
		cp.ObservedProxy.Address = miaospeed.MaskIP(cp.ObservedProxy.Address)
	}
	for j := range cp.Matrices {
		if cp.Matrices[j].GeoIP != nil {
			cp.Matrices[j].GeoIP = cp.Matrices[j].GeoIP.RedactedCopy()
		}
		if cp.Matrices[j].Hijack != nil {
			cp.Matrices[j].Hijack = cp.Matrices[j].Hijack.RedactedCopy()
		}
	}
	return cp
}

func redactIfPossible(c Client, s string) string {
	if c != nil && c.Redactor() != nil {
		return c.Redactor().RedactString(s)
	}
	return s
}

func buildConfigAudit(req miaospeed.Request, warnings []miaospeed.PreflightWarning, client Client) ConfigAudit {
	matrices := make([]miaospeed.MatrixEntry, len(req.Options.Matrices))
	copy(matrices, req.Options.Matrices)
	safeWarnings := make([]miaospeed.PreflightWarning, len(warnings))
	for i, w := range warnings {
		w.Note = redactIfPossible(client, w.Note)
		safeWarnings[i] = w
	}
	return ConfigAudit{
		APIVersion:        req.Configs.ApiVersion,
		Vendor:            req.Vendor,
		Matrices:          matrices,
		DownloadURL:       miaospeed.RedactURL(req.Configs.DownloadURL),
		DownloadDuration:  req.Configs.DownloadDuration,
		DownloadThreading: req.Configs.DownloadThreading,
		PingAddress:       miaospeed.RedactURL(req.Configs.PingAddress),
		PingAverageOver:   req.Configs.PingAverageOver,
		TaskRetry:         req.Configs.TaskRetry,
		TaskTimeoutMs:     req.Configs.TaskTimeout,
		Warnings:          safeWarnings,
	}
}
