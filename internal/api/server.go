package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
	"gopkg.in/yaml.v3"
)

// ImportError carries a safe HTTP status code and error code for P1 subscription / Sub-Store import failures.
type ImportError struct {
	HTTPStatus int
	Code       string
	Message    string
}

func (e *ImportError) Error() string {
	return e.Message
}

// SourceImporter resolves optional P1 subscription or Sub-Store sources into validated single-node Clash payloads.
type SourceImporter interface {
	ImportSubscription(ctx context.Context, principal *access.Principal, rawURL string, maxNodes int) ([]miaospeed.RequestNode, error)
	ImportSubStore(ctx context.Context, principal *access.Principal, resourceID string, maxNodes int) ([]miaospeed.RequestNode, error)
	ValidateInlineNode(payload string) error
}

// Options configures the HTTP v1 and SSE Server.
type Options struct {
	Store           *store.Store
	Authorizer      *access.Authorizer
	Scheduler       *scheduler.Scheduler
	Broker          *events.Broker
	HMACSecret      []byte
	MaxBodyBytes    int64
	SSEHeartbeat    time.Duration
	SSEWriteTimeout time.Duration
	Importer        SourceImporter
}

// Server serves the KoiGo v0.2 HTTP v1 and SSE API (docs/v0.2-api.md).
type Server struct {
	store           *store.Store
	auth            *access.Authorizer
	scheduler       *scheduler.Scheduler
	broker          *events.Broker
	hmacSecret      []byte
	maxBodyBytes    int64
	sseHeartbeat    time.Duration
	sseWriteTimeout time.Duration
	importer        SourceImporter
	mux             *http.ServeMux

	shuttingDown atomic.Bool
	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

// NewServer builds an http.Handler implementing all v0.2 HTTP & SSE routes.
func NewServer(opts Options) *Server {
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	hb := opts.SSEHeartbeat
	if hb <= 0 {
		hb = 15 * time.Second
	}
	wt := opts.SSEWriteTimeout
	if wt <= 0 {
		wt = 10 * time.Second
	}
	s := &Server{
		store:           opts.Store,
		auth:            opts.Authorizer,
		scheduler:       opts.Scheduler,
		broker:          opts.Broker,
		hmacSecret:      append([]byte(nil), opts.HMACSecret...),
		maxBodyBytes:    maxBody,
		sseHeartbeat:    hb,
		sseWriteTimeout: wt,
		importer:        opts.Importer,
		mux:             http.NewServeMux(),
		shutdownCh:      make(chan struct{}),
	}
	s.registerRoutes()
	return s
}

// BeginShutdown immediately rejects new task admissions (503) and signals all open SSE streams
// to drain/exit promptly so http.Server.Shutdown never hangs waiting on long-lived SSE clients (R01).
func (s *Server) BeginShutdown() {
	s.shuttingDown.Store(true)
	s.shutdownOnce.Do(func() {
		close(s.shutdownCh)
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/backends", s.handleListBackends)
	s.mux.HandleFunc("POST /v1/tasks", s.handleCreateTask)
	s.mux.HandleFunc("GET /v1/tasks", s.handleListTasks)
	s.mux.HandleFunc("GET /v1/tasks/{id}", s.handleGetTask)
	s.mux.HandleFunc("POST /v1/tasks/{id}/cancel", s.handleCancelTask)
	s.mux.HandleFunc("GET /v1/tasks/{id}/events", s.handleTaskEvents)
}

func newRequestID() string {
	id, err := store.NewRandomID("req")
	if err != nil {
		return fmt.Sprintf("req_%d", time.Now().UnixNano())
	}
	return id
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
	_, _ = w.Write([]byte("\n"))
}

func writeError(w http.ResponseWriter, status int, code, message, reqID string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    message,
			"request_id": reqID,
		},
	})
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, reqID string) (*access.Principal, bool) {
	// Strictly require Authorization: Bearer <token>; never honor query tokens or forwarded user headers.
	p, err := s.auth.AuthenticateBearer(r.Header.Get("Authorization"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required", reqID)
		return nil, false
	}
	return p, true
}

// GET /healthz — liveness/service-readiness only: no auth, no version/backend info, no network probes.
// Returns 503 {"ok":false} if a critical storage write fault has halted scheduling (R06).
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.scheduler != nil && s.scheduler.IsStorageDegraded() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /v1/backends — returns only admin-enabled, healthy/unknown, principal-authorized backends.
func (s *Server) handleListBackends(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	items := s.scheduler.ListVisibleBackends(p)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createTaskRequest struct {
	BackendIDs []string        `json:"backend_ids"`
	Mode       string          `json:"mode"`
	Download   *downloadParams `json:"download"`
	Source     *taskSource     `json:"source"`
}

type downloadParams struct {
	DurationS int64 `json:"duration_s"`
	Threads   uint  `json:"threads"`
}

type taskSource struct {
	Kind       string       `json:"kind"`
	Nodes      []inlineNode `json:"nodes"`
	URL        string       `json:"url"`
	ResourceID string       `json:"resource_id"`
}

type inlineNode struct {
	Name    string `json:"name"`
	Payload string `json:"payload"`
}

// POST /v1/tasks — strict schema validation, pre-import idempotency check, atomic admission & scheduling.
func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	if s.shuttingDown.Load() {
		writeError(w, http.StatusServiceUnavailable, "service_stopping", "service is shutting down", reqID)
		return
	}
	if s.scheduler != nil && s.scheduler.IsStorageDegraded() {
		writeError(w, http.StatusServiceUnavailable, "storage_degraded", "service storage fault halted task admission", reqID)
		return
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		writeError(w, http.StatusBadRequest, "invalid_content_type", "content-type must be application/json", reqID)
		return
	}

	idemKey := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(idemKey) {
		writeError(w, http.StatusBadRequest, "invalid_idempotency_key", "Idempotency-Key must be 1-128 printable non-whitespace ASCII characters", reqID)
		return
	}

	limited := http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	bodyBytes, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds limit", reqID)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "failed to read request body", reqID)
		return
	}

	var req createTaskRequest
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request payload or unknown field", reqID)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json", "unexpected trailing data in request body", reqID)
		return
	}

	// Validate backend_ids (1..8, unique).
	if len(req.BackendIDs) < 1 || len(req.BackendIDs) > 8 {
		writeError(w, http.StatusUnprocessableEntity, "invalid_backends", "backend_ids must contain 1 to 8 unique backend IDs", reqID)
		return
	}
	seenBackends := make(map[string]struct{}, len(req.BackendIDs))
	normBackends := make([]string, len(req.BackendIDs))
	for i, rawID := range req.BackendIDs {
		bid := strings.TrimSpace(rawID)
		if bid == "" {
			writeError(w, http.StatusUnprocessableEntity, "invalid_backends", "backend_id must be non-empty", reqID)
			return
		}
		if _, dup := seenBackends[bid]; dup {
			writeError(w, http.StatusUnprocessableEntity, "duplicate_backend", "backend_ids must not contain duplicates", reqID)
			return
		}
		seenBackends[bid] = struct{}{}
		normBackends[i] = bid
	}

	// Validate mode and principal mode permission.
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != task.ModePing && mode != task.ModeSpeed {
		writeError(w, http.StatusBadRequest, "invalid_mode", "mode must be ping or speed", reqID)
		return
	}
	if !p.CanUseMode(mode) {
		writeError(w, http.StatusForbidden, "mode_forbidden", "principal is not authorized for requested mode", reqID)
		return
	}

	// Validate backend authorization, mode capability, and availability.
	var maxDurCap int64 = miaospeed.MaxDownloadDurationSec
	var maxThreadsCap uint = miaospeed.MaxDownloadThreading
	if p.MaxDownloadDurationS > 0 && p.MaxDownloadDurationS < maxDurCap {
		maxDurCap = p.MaxDownloadDurationS
	}
	if p.MaxDownloadThreads > 0 && p.MaxDownloadThreads < maxThreadsCap {
		maxThreadsCap = p.MaxDownloadThreads
	}

	for _, bid := range normBackends {
		if !p.CanAccessBackend(bid) {
			writeError(w, http.StatusForbidden, "backend_forbidden", "principal is not authorized for requested backend", reqID)
			return
		}
		br, ok := s.scheduler.Backend(bid)
		if !ok {
			writeError(w, http.StatusUnprocessableEntity, "unknown_backend", "requested backend is not configured", reqID)
			return
		}
		if _, modeOK := br.Modes[mode]; !modeOK {
			writeError(w, http.StatusForbidden, "backend_mode_disabled", "requested mode is not enabled on backend", reqID)
			return
		}
		if br.Spec.MaxDownloadDurationS < maxDurCap {
			maxDurCap = br.Spec.MaxDownloadDurationS
		}
		if br.Spec.MaxDownloadThreads < maxThreadsCap {
			maxThreadsCap = br.Spec.MaxDownloadThreads
		}
	}

	// Validate download options (no silent clamping!).
	var dlDuration int64
	var dlThreads uint
	if mode == task.ModePing {
		if req.Download != nil {
			writeError(w, http.StatusBadRequest, "unexpected_download_params", "ping mode does not accept download parameters", reqID)
			return
		}
	} else {
		if req.Download == nil {
			writeError(w, http.StatusUnprocessableEntity, "missing_download_params", "speed mode requires explicit download duration_s and threads", reqID)
			return
		}
		if req.Download.DurationS < miaospeed.MinDownloadDurationSec || req.Download.DurationS > maxDurCap {
			writeError(w, http.StatusUnprocessableEntity, "download_duration_out_of_range", "download duration_s exceeds permitted range", reqID)
			return
		}
		if req.Download.Threads < miaospeed.MinDownloadThreading || req.Download.Threads > maxThreadsCap {
			writeError(w, http.StatusUnprocessableEntity, "download_threads_out_of_range", "download threads exceeds permitted range", reqID)
			return
		}
		dlDuration = req.Download.DurationS
		dlThreads = req.Download.Threads
	}

	// Validate mutually exclusive source structure BEFORE idempotency hash and import.
	if req.Source == nil {
		writeError(w, http.StatusBadRequest, "missing_source", "source is required", reqID)
		return
	}
	srcKind := strings.ToLower(strings.TrimSpace(req.Source.Kind))
	switch srcKind {
	case "inline":
		if strings.TrimSpace(req.Source.URL) != "" || strings.TrimSpace(req.Source.ResourceID) != "" {
			writeError(w, http.StatusBadRequest, "invalid_source", "inline source must not specify url or resource_id", reqID)
			return
		}
	case "subscription":
		if len(req.Source.Nodes) > 0 || strings.TrimSpace(req.Source.ResourceID) != "" || strings.TrimSpace(req.Source.URL) == "" {
			writeError(w, http.StatusBadRequest, "invalid_source", "subscription source requires only url", reqID)
			return
		}
	case "substore":
		if len(req.Source.Nodes) > 0 || strings.TrimSpace(req.Source.URL) != "" || strings.TrimSpace(req.Source.ResourceID) == "" {
			writeError(w, http.StatusBadRequest, "invalid_source", "substore source requires only resource_id", reqID)
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_source_kind", "unsupported source kind", reqID)
		return
	}

	// Compute keyed idempotency and normalized request digests (preserving input order!).
	// Also construct a structurally verified legacy v1 lookup check for upgraded DBs (R10).
	idemHash := store.HMACHash(s.hmacSecret, "idem", p.ID, idemKey)
	requestHash := computeCanonicalRequestHash(s.hmacSecret, p.ID, mode, normBackends, dlDuration, dlThreads, req.Source)
	legacyCheck := &store.LegacyIdemCheck{
		IdemHash:         store.HMACHashLegacyV1(s.hmacSecret, "idem", p.ID, idemKey),
		RequestHash:      computeLegacyV1RequestHashIfNoNUL(s.hmacSecret, p.ID, mode, normBackends, dlDuration, dlThreads, req.Source),
		Mode:             mode,
		BackendIDs:       normBackends,
		SourceKind:       srcKind,
		NodeCount:        len(req.Source.Nodes),
		DownloadDuration: dlDuration,
		DownloadThreads:  dlThreads,
	}

	// Pre-import & pre-health idempotency check (docs/v0.2-storage.md §1 & docs/v0.2-api.md):
	// replay BEFORE any dynamic backend health rejection or network import!
	if brief, found, err := s.store.LookupIdempotency(r.Context(), p.ID, idemHash, requestHash, legacyCheck); err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			writeError(w, http.StatusConflict, "idempotency_conflict", "Idempotency-Key reused with different request parameters", reqID)
			return
		}
		writeError(w, http.StatusInternalServerError, "store_error", "failed to check idempotency", reqID)
		return
	} else if found {
		writeJSON(w, http.StatusOK, brief)
		return
	}

	// Check dynamic backend availability for genuinely new submissions.
	for _, bid := range normBackends {
		if !s.scheduler.Health().IsSchedulable(bid) {
			writeError(w, http.StatusServiceUnavailable, "backend_unavailable", "requested backend is currently unavailable", reqID)
			return
		}
	}

	// Resolve source into validated single-node Clash payloads (outside DB write transaction!).
	maxNodes := p.MaxNodesPerTask
	if maxNodes <= 0 || maxNodes > 200 {
		maxNodes = 200
	}

	var nodes []miaospeed.RequestNode
	switch srcKind {
	case "inline":
		if len(req.Source.Nodes) < 1 || len(req.Source.Nodes) > maxNodes {
			writeError(w, http.StatusUnprocessableEntity, "invalid_node_count", "node count must be within permitted bounds", reqID)
			return
		}
		nodes = make([]miaospeed.RequestNode, len(req.Source.Nodes))
		for i, n := range req.Source.Nodes {
			if err := validateSingleInlineClashYAML(n.Payload); err != nil {
				writeError(w, http.StatusUnprocessableEntity, "invalid_node_payload", "node payload must be a valid single-node Clash YAML mapping", reqID)
				return
			}
			if s.importer != nil {
				if err := s.importer.ValidateInlineNode(n.Payload); err != nil {
					writeImportErr(w, err, reqID)
					return
				}
			}
			name := n.Name
			if strings.TrimSpace(name) == "" {
				name = fmt.Sprintf("node-%d", i)
			}
			nodes[i] = miaospeed.RequestNode{
				Name:    name,
				Payload: n.Payload,
			}
		}

	case "subscription":
		if s.importer == nil {
			writeError(w, http.StatusForbidden, "subscription_import_disabled", "subscription import is not enabled", reqID)
			return
		}
		imported, err := s.importer.ImportSubscription(r.Context(), p, strings.TrimSpace(req.Source.URL), maxNodes)
		if err != nil {
			writeImportErr(w, err, reqID)
			return
		}
		nodes = imported

	case "substore":
		if s.importer == nil {
			writeError(w, http.StatusForbidden, "substore_disabled", "substore adapter is not enabled", reqID)
			return
		}
		imported, err := s.importer.ImportSubStore(r.Context(), p, strings.TrimSpace(req.Source.ResourceID), maxNodes)
		if err != nil {
			writeImportErr(w, err, reqID)
			return
		}
		nodes = imported
	}

	admitRes, err := s.scheduler.SubmitTask(r.Context(), scheduler.SubmitRequest{
		Principal:        p,
		IdemHash:         idemHash,
		RequestHash:      requestHash,
		LegacyIdem:       legacyCheck,
		Mode:             mode,
		BackendIDs:       normBackends,
		Nodes:            nodes,
		SourceKind:       srcKind,
		DownloadDuration: dlDuration,
		DownloadThreads:  dlThreads,
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrIdempotencyConflict):
			writeError(w, http.StatusConflict, "idempotency_conflict", "Idempotency-Key reused with different request parameters", reqID)
		case errors.Is(err, store.ErrQueueFull):
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "queue_full", "principal active queue depth exceeded", reqID)
		case errors.Is(err, store.ErrQuotaExceeded):
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "quota_exceeded", "daily quota exceeded", reqID)
		case errors.Is(err, scheduler.ErrServiceStopping), errors.Is(err, scheduler.ErrStorageDegraded), errors.Is(err, scheduler.ErrBackendUnavailable):
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "backend or service unavailable", reqID)
		default:
			writeError(w, http.StatusInternalServerError, "submit_failed", "failed to admit task", reqID)
		}
		return
	}

	if admitRes.Replayed {
		writeJSON(w, http.StatusOK, admitRes.Task)
		return
	}
	w.Header().Set("Location", "/v1/tasks/"+admitRes.Task.ID)
	writeJSON(w, http.StatusAccepted, admitRes.Task)
}

func writeImportErr(w http.ResponseWriter, err error, reqID string) {
	var ie *ImportError
	if errors.As(err, &ie) {
		writeError(w, ie.HTTPStatus, ie.Code, ie.Message, reqID)
		return
	}
	writeError(w, http.StatusBadGateway, "import_failed", "failed to import node source", reqID)
}

type listCursorPayload struct {
	OwnerID     string `json:"o"`
	CreatedAtMs int64  `json:"c"`
	ID          string `json:"i"`
}

func (s *Server) encodeCursor(ownerID string, createdMs int64, id string) string {
	raw, _ := json.Marshal(listCursorPayload{OwnerID: ownerID, CreatedAtMs: createdMs, ID: id})
	mac := hmac.New(sha256.New, s.hmacSecret)
	_, _ = mac.Write([]byte("cursor:"))
	_, _ = mac.Write(raw)
	sig := mac.Sum(nil)[:16]
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (s *Server) decodeCursor(ownerID, cursor string) (int64, string, error) {
	parts := strings.Split(cursor, ".")
	if len(parts) != 2 {
		return 0, "", errors.New("malformed cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, "", errors.New("malformed cursor payload")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(gotSig) != 16 {
		return 0, "", errors.New("malformed cursor signature")
	}
	mac := hmac.New(sha256.New, s.hmacSecret)
	_, _ = mac.Write([]byte("cursor:"))
	_, _ = mac.Write(raw)
	wantSig := mac.Sum(nil)[:16]
	if !hmac.Equal(gotSig, wantSig) {
		return 0, "", errors.New("invalid cursor signature")
	}
	var p listCursorPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.OwnerID != ownerID || p.ID == "" {
		return 0, "", errors.New("cursor does not belong to principal")
	}
	return p.CreatedAtMs, p.ID, nil
}

// GET /v1/tasks — owner-scoped paginated task list without slot details.
func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}

	limit := 20
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		v, err := strconv.Atoi(rawLim)
		if err != nil || v < 1 || v > 100 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be an integer between 1 and 100", reqID)
			return
		}
		limit = v
	}

	var hasCursor bool
	var cursorMs int64
	var cursorID string
	if rawCur := strings.TrimSpace(r.URL.Query().Get("cursor")); rawCur != "" {
		var err error
		cursorMs, cursorID, err = s.decodeCursor(p.ID, rawCur)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_cursor", "cursor is invalid or bound to another principal", reqID)
			return
		}
		hasCursor = true
	}

	items, hasMore, lastMs, lastID, err := s.store.ListTasks(r.Context(), p.ID, limit, hasCursor, cursorMs, cursorID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "failed to list tasks", reqID)
		return
	}
	var nextCursor any
	if hasMore {
		nextCursor = s.encodeCursor(p.ID, lastMs, lastID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":       items,
		"next_cursor": nextCursor,
	})
}

// GET /v1/tasks/{id} — single read-transaction consistent snapshot, owner-isolated (404 otherwise).
func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	taskID := r.PathValue("id")
	snap, err := s.store.GetTaskSnapshot(r.Context(), p.ID, taskID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "task not found", reqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", "failed to read task snapshot", reqID)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// POST /v1/tasks/{id}/cancel — empty request body, owner-isolated, idempotent (202 registering / 200 terminal).
func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	p, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	var peek [1]byte
	n, err := r.Body.Read(peek[:])
	if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		writeError(w, http.StatusBadRequest, "unexpected_body", "cancel endpoint requires an empty request body", reqID)
		return
	}

	taskID := r.PathValue("id")
	res, err := s.scheduler.CancelTask(r.Context(), p.ID, taskID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "task not found", reqID)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cancel_failed", "failed to cancel task", reqID)
		return
	}
	if res.AlreadyTerminal {
		writeJSON(w, http.StatusOK, res.Task)
		return
	}
	writeJSON(w, http.StatusAccepted, res.Task)
}

func validIdempotencyKey(k string) bool {
	if len(k) < 1 || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7E {
			return false
		}
	}
	return true
}

func computeCanonicalRequestHash(secret []byte, ownerID, mode string, backendIDs []string, dlDur int64, dlThreads uint, src *taskSource) string {
	// R10: Encode every field (including each backend ID and node name/payload) as a distinct
	// length-prefixed element in store.HMACHash so embedded commas, NULs, or split boundaries
	// can never collide across semantically distinct requests, while strictly preserving input order.
	kind := strings.ToLower(strings.TrimSpace(src.Kind))
	parts := make([]string, 0, 10+len(backendIDs)+len(src.Nodes)*2)
	parts = append(parts,
		"req-v2",
		ownerID,
		mode,
		"backends",
		strconv.Itoa(len(backendIDs)),
	)
	parts = append(parts, backendIDs...)
	parts = append(parts,
		"download",
		strconv.FormatInt(dlDur, 10),
		strconv.FormatUint(uint64(dlThreads), 10),
		"source",
		kind,
	)
	switch kind {
	case "inline":
		parts = append(parts, strconv.Itoa(len(src.Nodes)))
		for _, n := range src.Nodes {
			parts = append(parts, n.Name, n.Payload)
		}
	case "subscription":
		parts = append(parts, strings.TrimSpace(src.URL))
	case "substore":
		parts = append(parts, strings.TrimSpace(src.ResourceID))
	}
	return store.HMACHash(secret, parts...)
}

// computeLegacyV1RequestHashIfNoNUL reproduces the pre-R10 (commit 937d122) request_hash
// when no field contains embedded NUL bytes. Comma ambiguity across backend_ids (such as legacy
// single ["east,west"] vs new dual ["east","west"]) is eliminated in store.lookupIdempotencyRow
// by structurally verifying stored public_options_json.backend_ids AND units ORDER BY ordinal (R10).
func computeLegacyV1RequestHashIfNoNUL(secret []byte, ownerID, mode string, backendIDs []string, dlDur int64, dlThreads uint, src *taskSource) string {
	if strings.ContainsRune(ownerID, 0) || strings.ContainsRune(mode, 0) {
		return ""
	}
	for _, bid := range backendIDs {
		if strings.ContainsRune(bid, 0) {
			return ""
		}
	}
	kind := strings.ToLower(strings.TrimSpace(src.Kind))
	parts := []string{
		"req",
		ownerID,
		mode,
		strings.Join(backendIDs, ","),
		strconv.FormatInt(dlDur, 10),
		strconv.FormatUint(uint64(dlThreads), 10),
		kind,
	}
	switch kind {
	case "inline":
		parts = append(parts, strconv.Itoa(len(src.Nodes)))
		for _, n := range src.Nodes {
			if strings.ContainsRune(n.Name, 0) || strings.ContainsRune(n.Payload, 0) {
				return ""
			}
			parts = append(parts, n.Name, n.Payload)
		}
	case "subscription":
		u := strings.TrimSpace(src.URL)
		if strings.ContainsRune(u, 0) {
			return ""
		}
		parts = append(parts, u)
	case "substore":
		rid := strings.TrimSpace(src.ResourceID)
		if strings.ContainsRune(rid, 0) {
			return ""
		}
		parts = append(parts, rid)
	}
	return store.HMACHashLegacyV1(secret, parts...)
}

func validateSingleInlineClashYAML(payload string) error {
	if strings.TrimSpace(payload) == "" {
		return errors.New("empty payload")
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(payload), &parsed); err != nil {
		return err
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		return errors.New("payload must be YAML mapping")
	}
	if _, hasProxies := m["proxies"]; hasProxies {
		return errors.New("full subscription proxies list not allowed as single node payload")
	}
	return nil
}
