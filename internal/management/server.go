package management

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	// DefaultMaxBodyBytes limits management API request bodies to 64 KiB by default.
	DefaultMaxBodyBytes int64 = 64 << 10
)

// Options configures the loopback-only M08 portal single-subject grant management Server.
type Options struct {
	Store        *store.Store
	Keys         *store.CryptoKeyRing
	Authorizer   *Authorizer
	MaxBodyBytes int64
	Now          func() time.Time

	// ChangeCommitHook is an optional in-process test hook injected into store.GrantChangeInput.CommitHook
	// to simulate commit_unknown / lost-response faults deterministically. Never exposed via config or HTTP.
	ChangeCommitHook func(tx *sql.Tx) error
}

// Server serves ONLY the three M08 single-subject portal grant endpoints on an independent
// loopback-only HTTP listener:
//   - POST /management/v1/grants/lookup
//   - POST /management/v1/grants/change
//   - POST /management/v1/grants/receipt
//
// It intentionally does NOT expose legacy config read/write, admin promotion, private rules,
// or ordinary task API routes, and never logs Authorization headers, request/response bodies,
// raw Telegram UIDs, or Idempotency-Keys.
type Server struct {
	store        *store.Store
	keys         *store.CryptoKeyRing
	auth         *Authorizer
	maxBodyBytes int64
	nowFn        func() time.Time
	commitHook   func(tx *sql.Tx) error
	mux          *http.ServeMux

	shuttingDown atomic.Bool
}

// NewServer creates an http.Handler for the M08 management listener.
func NewServer(opts Options) *Server {
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	s := &Server{
		store:        opts.Store,
		keys:         opts.Keys,
		auth:         opts.Authorizer,
		maxBodyBytes: maxBody,
		nowFn:        nowFn,
		commitHook:   opts.ChangeCommitHook,
		mux:          http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// BeginShutdown causes new management requests (after auth/scope checks) to return 503 service_stopping.
func (s *Server) BeginShutdown() {
	s.shuttingDown.Store(true)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("POST /management/v1/grants/lookup", s.handleLookup)
	s.mux.HandleFunc("POST /management/v1/grants/change", s.handleChange)
	s.mux.HandleFunc("POST /management/v1/grants/receipt", s.handleReceipt)
}

func (s *Server) now() time.Time {
	return s.nowFn().UTC()
}

func newRequestID() string {
	id, err := store.NewRandomID("mreq")
	if err != nil {
		return fmt.Sprintf("mreq_%d", time.Now().UTC().UnixNano())
	}
	return id
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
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

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, reqID string) (*Caller, bool) {
	// Strictly require independent Authorization: Bearer <token>.
	// Never honor query parameters, X-Access-Password, task API tokens, or forwarded user headers.
	caller, err := s.auth.AuthenticateBearer(r.Header.Get("Authorization"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "management Bearer authentication required", reqID)
		return nil, false
	}
	return caller, true
}

func readLimitedBody(w http.ResponseWriter, r *http.Request, maxBytes int64, reqID string) ([]byte, bool) {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds size limit", reqID)
			return nil, false
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "failed to read request body", reqID)
		return nil, false
	}
	return body, true
}

func decodeStrictJSON(body []byte, dst any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("empty body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

func isJSONContentType(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return ct == "application/json" || strings.HasPrefix(ct, "application/json;")
}

func validIdempotencyKey(key string) bool {
	if len(key) == 0 || len(key) > 128 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x21 || c > 0x7E {
			return false
		}
	}
	return true
}

// parseStrictRFC3339WithTZ requires a strict RFC3339/RFC3339Nano timestamp with uppercase 'T'
// and an explicit timezone suffix ('Z' or '±HH:MM'), normalizing the result to UTC.
func parseStrictRFC3339WithTZ(raw string) (time.Time, error) {
	if len(raw) < 20 || len(raw) > 40 {
		return time.Time{}, errors.New("invalid rfc3339 length")
	}
	if raw[10] != 'T' {
		return time.Time{}, errors.New("rfc3339 requires uppercase T separator")
	}
	hasZ := raw[len(raw)-1] == 'Z'
	hasOffset := len(raw) >= 25 && (raw[len(raw)-6] == '+' || raw[len(raw)-6] == '-') && raw[len(raw)-3] == ':'
	if !hasZ && !hasOffset {
		return time.Time{}, errors.New("rfc3339 requires explicit timezone (Z or +/-HH:MM)")
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	utc := t.UTC()
	if utc.Year() < 1970 || utc.Year() > 9999 {
		return time.Time{}, errors.New("timestamp year out of range")
	}
	return utc, nil
}

func formatOptUTC(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339Nano)
	return &s
}

type lookupRequest struct {
	TelegramUID *string `json:"telegram_uid"`
}

type grantView struct {
	Enabled   bool    `json:"enabled"`
	Effective bool    `json:"effective"`
	ExpiresAt *string `json:"expires_at"`
}

type lookupResponse struct {
	Exists          bool       `json:"exists"`
	Revision        int64      `json:"revision"`
	EvaluatedAt     string     `json:"evaluated_at"`
	Use             *grantView `json:"use,omitempty"`
	FullIP          *grantView `json:"full_ip,omitempty"`
	EffectiveUse    *bool      `json:"effective_use,omitempty"`
	EffectiveFullIP *bool      `json:"effective_full_ip,omitempty"`
}

// POST /management/v1/grants/lookup
// Strictly read-only: never creates a subject row, never echoes telegram_uid,
// never exposes admin/invite_group/private_rules, and filters fields by caller scope.
func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	caller, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	if !caller.CanLookupAny() {
		writeError(w, http.StatusForbidden, "forbidden", "caller lacks lookup scope", reqID)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "query_params_not_allowed", "query parameters are not allowed on management endpoints", reqID)
		return
	}
	if s.shuttingDown.Load() {
		writeError(w, http.StatusServiceUnavailable, "service_stopping", "management service is shutting down", reqID)
		return
	}
	if !isJSONContentType(r) {
		writeError(w, http.StatusBadRequest, "invalid_content_type", "content-type must be application/json", reqID)
		return
	}

	body, ok := readLimitedBody(w, r, s.maxBodyBytes, reqID)
	if !ok {
		return
	}
	var req lookupRequest
	if err := decodeStrictJSON(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload or unknown field", reqID)
		return
	}
	if req.TelegramUID == nil {
		writeError(w, http.StatusBadRequest, "invalid_telegram_uid", "telegram_uid must be a positive decimal string", reqID)
		return
	}
	uid, err := access.ParseTelegramUID(*req.TelegramUID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_telegram_uid", "telegram_uid must be a lossless positive 64-bit decimal string", reqID)
		return
	}

	now := s.now()
	state, err := s.store.LookupTelegramGrantState(r.Context(), s.keys, uid, now)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "failed to query live grant state", reqID)
		return
	}

	resp := lookupResponse{
		Exists:      state.Exists,
		Revision:    state.Revision,
		EvaluatedAt: now.Format(time.RFC3339Nano),
	}
	if caller.CanLookupUse() {
		effUse := state.EffectiveUse
		resp.Use = &grantView{
			Enabled:   state.Use.Enabled,
			Effective: state.Use.Effective,
			ExpiresAt: formatOptUTC(state.Use.ExpiresAt),
		}
		resp.EffectiveUse = &effUse
	}
	if caller.CanLookupFullIP() {
		effFullIP := state.EffectiveFullIP
		resp.FullIP = &grantView{
			Enabled:   state.FullIP.Enabled,
			Effective: state.EffectiveFullIP,
			ExpiresAt: formatOptUTC(state.FullIP.ExpiresAt),
		}
		resp.EffectiveFullIP = &effFullIP
	}
	writeJSON(w, http.StatusOK, resp)
}

type changeGrantRequest struct {
	TelegramUID      *string `json:"telegram_uid"`
	Permission       *string `json:"permission"`
	Enabled          *bool   `json:"enabled"`
	ExpectedRevision *int64  `json:"expected_revision"`
	ExpiresAt        *string `json:"expires_at"`
}

type changeGrantResponse struct {
	OperationID string `json:"operation_id"`
	Changed     bool   `json:"changed"`
	Revision    int64  `json:"revision"`
	Replayed    bool   `json:"replayed"`
	ReasonCode  string `json:"reason_code"`
}

// POST /management/v1/grants/change
// Atomic order: auth & scope check -> existing idempotency key match -> revision & eligibility check
// -> write grant/revision/receipt/audit -> commit -> respond.
func (s *Server) handleChange(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	caller, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	if !caller.CanChangeAny() {
		writeError(w, http.StatusForbidden, "forbidden", "caller lacks grant change scope", reqID)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "query_params_not_allowed", "query parameters are not allowed on management endpoints", reqID)
		return
	}
	if !isJSONContentType(r) {
		writeError(w, http.StatusBadRequest, "invalid_content_type", "content-type must be application/json", reqID)
		return
	}
	idemKey := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(idemKey) {
		writeError(w, http.StatusBadRequest, "invalid_idempotency_key", "Idempotency-Key must be 1-128 printable non-whitespace ASCII characters", reqID)
		return
	}

	body, ok := readLimitedBody(w, r, s.maxBodyBytes, reqID)
	if !ok {
		return
	}
	var req changeGrantRequest
	if err := decodeStrictJSON(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload or unknown field", reqID)
		return
	}
	if req.TelegramUID == nil {
		writeError(w, http.StatusBadRequest, "invalid_telegram_uid", "telegram_uid must be a positive decimal string", reqID)
		return
	}
	uid, err := access.ParseTelegramUID(*req.TelegramUID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_telegram_uid", "telegram_uid must be a lossless positive 64-bit decimal string", reqID)
		return
	}
	if req.Permission == nil {
		writeError(w, http.StatusBadRequest, "invalid_permission", "permission is required and must be 'use' or 'full_ip'", reqID)
		return
	}
	perm := *req.Permission
	switch perm {
	case store.PermissionUse:
		if !caller.CanChangeUse() {
			writeError(w, http.StatusForbidden, "forbidden", "caller lacks grants:change_use scope", reqID)
			return
		}
	case store.PermissionFullIP:
		if !caller.CanChangeFullIP() {
			writeError(w, http.StatusForbidden, "forbidden", "caller lacks grants:change_full_ip scope", reqID)
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_permission", "permission must be 'use' or 'full_ip'; admin/role/backend/quota/rule mutations are prohibited", reqID)
		return
	}
	if req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "invalid_enabled", "enabled boolean is required", reqID)
		return
	}
	if req.ExpectedRevision == nil || *req.ExpectedRevision < 0 {
		writeError(w, http.StatusBadRequest, "invalid_expected_revision", "expected_revision is required and must be >= 0", reqID)
		return
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil {
		if !*req.Enabled {
			writeError(w, http.StatusBadRequest, "invalid_expires_at", "expires_at cannot be set when enabled is false", reqID)
			return
		}
		parsed, err := parseStrictRFC3339WithTZ(*req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_expires_at", "expires_at must be an RFC3339 timestamp with explicit timezone (Z or +/-HH:MM)", reqID)
			return
		}
		expiresAt = &parsed
	}

	if s.shuttingDown.Load() {
		writeError(w, http.StatusServiceUnavailable, "service_stopping", "management service is shutting down", reqID)
		return
	}

	res, err := s.store.ChangeTelegramGrant(r.Context(), s.keys, store.GrantChangeInput{
		CallerID:         caller.ID,
		IdempotencyKey:   idemKey,
		TelegramUID:      uid,
		Permission:       perm,
		Enabled:          *req.Enabled,
		ExpiresAt:        expiresAt,
		ExpectedRevision: *req.ExpectedRevision,
		Now:              s.now(),
		CommitHook:       s.commitHook,
	})
	if err != nil {
		s.writeChangeError(w, err, reqID)
		return
	}

	writeJSON(w, http.StatusOK, changeGrantResponse{
		OperationID: res.OperationID,
		Changed:     res.Changed,
		Revision:    res.Revision,
		Replayed:    res.Replayed,
		ReasonCode:  res.ReasonCode,
	})
}

func (s *Server) writeChangeError(w http.ResponseWriter, err error, reqID string) {
	switch {
	case errors.Is(err, store.ErrIdempotencyConflict):
		writeError(w, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was already used with a different request payload", reqID)
	case errors.Is(err, store.ErrRevisionConflict):
		writeError(w, http.StatusConflict, "revision_conflict", "expected_revision does not match current subject revision", reqID)
	case errors.Is(err, store.ErrUseRequiredForFullIP):
		writeError(w, http.StatusUnprocessableEntity, "use_required_for_full_ip", "active general use grant is required before enabling full_ip", reqID)
	case errors.Is(err, store.ErrInvalidGrantPermission):
		writeError(w, http.StatusBadRequest, "invalid_permission", "unsupported grant permission", reqID)
	case errors.Is(err, store.ErrInvalidTelegramID):
		writeError(w, http.StatusBadRequest, "invalid_telegram_uid", "invalid telegram_uid", reqID)
	case errors.Is(err, store.ErrInvalidGrantParameter):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid grant change parameters", reqID)
	default:
		var we *store.WriteError
		if errors.As(err, &we) && we.CommitUnknown {
			writeError(w, http.StatusServiceUnavailable, "commit_unknown",
				"grant commit outcome is unknown; do not switch Idempotency-Key; verify via POST /management/v1/grants/receipt and POST /management/v1/grants/lookup",
				reqID)
			return
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusServiceUnavailable, "commit_unknown",
				"request timed out or cancelled during grant commit; do not switch Idempotency-Key; verify via POST /management/v1/grants/receipt and POST /management/v1/grants/lookup",
				reqID)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "storage transaction failed and rolled back", reqID)
	}
}

type receiptResponse struct {
	Found       bool    `json:"found"`
	IsLiveState bool    `json:"is_live_state"`
	OperationID string  `json:"operation_id"`
	Operation   string  `json:"operation_type"`
	Permission  string  `json:"permission"`
	Enabled     bool    `json:"enabled"`
	ExpiresAt   *string `json:"expires_at,omitempty"`
	Changed     bool    `json:"changed"`
	Revision    int64   `json:"revision"`
	ReasonCode  string  `json:"reason_code"`
	CreatedAt   string  `json:"created_at"`
	ReceiptNote string  `json:"receipt_note"`
}

// POST /management/v1/grants/receipt
// Returns the original sanitized receipt for the SAME authenticated caller and Idempotency-Key.
// Returns 404 when absent; explicitly marks is_live_state=false so portals reconcile with lookup.
func (s *Server) handleReceipt(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	caller, ok := s.authenticate(w, r, reqID)
	if !ok {
		return
	}
	if !caller.CanReadReceipt() {
		writeError(w, http.StatusForbidden, "forbidden", "caller lacks grants:receipt scope", reqID)
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "query_params_not_allowed", "query parameters are not allowed on management endpoints", reqID)
		return
	}
	idemKey := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(idemKey) {
		writeError(w, http.StatusBadRequest, "invalid_idempotency_key", "Idempotency-Key must be 1-128 printable non-whitespace ASCII characters", reqID)
		return
	}
	if s.shuttingDown.Load() {
		writeError(w, http.StatusServiceUnavailable, "service_stopping", "management service is shutting down", reqID)
		return
	}

	body, ok := readLimitedBody(w, r, s.maxBodyBytes, reqID)
	if !ok {
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if !isJSONContentType(r) {
			writeError(w, http.StatusBadRequest, "invalid_content_type", "non-empty receipt request body must use application/json", reqID)
			return
		}
		var empty struct{}
		if err := decodeStrictJSON(body, &empty); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "receipt request body must be empty or {}", reqID)
			return
		}
	}

	rc, err := s.store.GetGrantOperationReceipt(r.Context(), s.keys, caller.ID, idemKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "receipt_not_found", "no grant operation receipt found for this caller and Idempotency-Key", reqID)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "failed to query grant operation receipt", reqID)
		return
	}

	writeJSON(w, http.StatusOK, receiptResponse{
		Found:       true,
		IsLiveState: false,
		OperationID: rc.OperationID,
		Operation:   rc.Operation,
		Permission:  rc.Permission,
		Enabled:     rc.Enabled,
		ExpiresAt:   rc.ExpiresAt,
		Changed:     rc.Changed,
		Revision:    rc.Revision,
		ReasonCode:  rc.ReasonCode,
		CreatedAt:   rc.CreatedAt,
		ReceiptNote: rc.ReceiptNote,
	})
}
