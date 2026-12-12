package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
)

// GET /v1/tasks/{id}/events — post-commit SSE stream with Last-Event-ID replay, stale-cursor reset,
// 15s keepalive comments, bounded slow-reader disconnect, and strict owner isolation (T05).
func (s *Server) handleTaskEvents(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	taskID := r.PathValue("id")

	// Resource & ownership check ALWAYS runs BEFORE cursor validation so unauthorized callers
	// never learn whether a task or its events exist.
	status, curSeq, _, err := s.store.GetTaskMeta(r.Context(), p.ID, taskID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "task not found", reqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "failed to inspect task", reqID)
		return
	}

	// Parse and validate Last-Event-ID BEFORE writing SSE headers!
	var cursor int64
	if rawCursor := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawCursor != "" {
		v, err := strconv.ParseInt(rawCursor, 10, 64)
		if err != nil || v < 0 || v > curSeq {
			writeError(w, http.StatusBadRequest, "invalid_cursor", "Last-Event-ID is invalid or ahead of current sequence", reqID)
			return
		}
		cursor = v
	}

	// Already caught up on a terminal task -> 204 No Content.
	if status.IsTerminal() && cursor == curSeq {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	select {
	case <-s.shutdownCh:
		writeError(w, http.StatusServiceUnavailable, "service_stopping", "service is shutting down", reqID)
		return
	default:
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming", reqID)
		return
	}

	// Register bounded subscriber BEFORE reading SQLite so commits arriving between snapshot/read
	// and subscription cannot be missed.
	sub, unsub := s.broker.Subscribe(taskID)
	defer unsub()

	rc := http.NewResponseController(w)
	writeChunk := func(chunk string) bool {
		// R11: Bound every individual SSE write + flush so a frozen/slow reader cannot block the
		// handler goroutine indefinitely, then clear the deadline immediately so healthy long-lived
		// SSE connections have no fixed total lifetime.
		if s.sseWriteTimeout > 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(s.sseWriteTimeout))
		}
		if _, err := io.WriteString(w, chunk); err != nil {
			return false
		}
		flusher.Flush()
		if s.sseWriteTimeout > 0 {
			_ = rc.SetWriteDeadline(time.Time{})
		}
		return true
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if s.sseWriteTimeout > 0 {
		_ = rc.SetWriteDeadline(time.Now().Add(s.sseWriteTimeout))
	}
	flusher.Flush()
	if s.sseWriteTimeout > 0 {
		_ = rc.SetWriteDeadline(time.Time{})
	}

	drain := func() (done bool, ok bool) {
		for {
			select {
			case <-s.shutdownCh:
				return true, true
			case <-r.Context().Done():
				return true, true
			default:
			}
			evs, earliestSeq, curSt, latestSeq, err := s.store.ListEventsAfter(r.Context(), p.ID, taskID, cursor, 200)
			if err != nil {
				return true, false
			}

			// Stale cursor (older than earliest retained event, or all events pruned while task has history) -> send `reset` containing consistent snapshot.
			staleCursor := (earliestSeq > 0 && cursor < earliestSeq-1) || (earliestSeq == 0 && latestSeq > 0 && cursor < latestSeq)
			if staleCursor {
				snap, err := s.store.GetTaskSnapshot(r.Context(), p.ID, taskID)
				if err != nil {
					return true, false
				}
				payload, err := json.Marshal(snap)
				if err != nil {
					return true, false
				}
				if !writeChunk(fmt.Sprintf("id: %d\nevent: reset\ndata: %s\n\n", snap.Seq, string(payload))) {
					return true, false
				}
				cursor = snap.Seq
				if snap.Status.IsTerminal() {
					return true, true
				}
				continue
			}

			for _, ev := range evs {
				if ev.Seq <= cursor {
					continue
				}
				// Ensure single-line JSON data payload per SSE spec.
				dataLine := strings.ReplaceAll(ev.PublicDeltaJSON, "\n", " ")
				dataLine = strings.ReplaceAll(dataLine, "\r", " ")
				if !writeChunk(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Kind, dataLine)) {
					return true, false
				}
				cursor = ev.Seq
				if ev.Kind == "task.finished" {
					return true, true
				}
			}

			if len(evs) < 200 {
				if curSt.IsTerminal() && cursor >= latestSeq {
					return true, true
				}
				return false, true
			}
		}
	}

	if done, ok := drain(); done || !ok {
		return
	}

	heartbeat := time.NewTicker(s.sseHeartbeat)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			// Client disconnected: NEVER cancel the underlying task!
			return
		case <-s.shutdownCh:
			// Service is shutting down: cleanly end SSE stream so HTTP drain completes promptly (R01).
			return
		case <-sub.Overflow:
			// Slow reader overflowed bounded buffer: disconnect cleanly so client can reconnect via Last-Event-ID.
			return
		case <-sub.Notify:
			if done, ok := drain(); done || !ok {
				return
			}
		case <-heartbeat.C:
			if !writeChunk(": keepalive\n\n") {
				return
			}
		}
	}
}
