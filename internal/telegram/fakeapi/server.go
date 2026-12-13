package fakeapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/telegram"
)

// ServerOptions configures a loopback fake Telegram Bot API server for tests and demos.
type ServerOptions struct {
	ExpectedToken         string
	Me                    telegram.User
	Webhook               telegram.WebhookInfo
	BlockWhenEmpty        bool
	AutoDetectNotModified bool
	StrictOffsetMode      bool
	AllowGetFile          bool // defaults to false so M12 tests keep getFile strictly forbidden
	AllowMedia            bool // defaults to false so M12/M13 tests keep sendPhoto/sendDocument strictly forbidden
}

// RegisteredFile defines one synthetic file served via /bot<token>/getFile and /file/bot<token>/<path>.
type RegisteredFile struct {
	FileID            string
	FileUniqueID      string
	FilePath          string
	Content           []byte
	ReportedFileSize  int64 // optional override (0 omits or uses len(Content) if OmitContentLength is false)
	OmitReportedSize  bool  // when true, getFile omits file_size (simulates missing file_size)
	OmitContentLength bool  // when true, download streams chunked without Content-Length header
	ContentEncoding   string
	RedirectLocation  string // optional 302 redirect target for security tests
}

// Fault injects an error, malformed response, or dropped TCP connection on a Bot API method.
type Fault struct {
	HTTPStatus   int
	OK           bool
	ErrorCode    int
	Description  string
	Parameters   *telegram.ResponseParameters
	RawBody      string
	ContentType  string
	DropResponse bool
}

// FaultConflict returns a 409 polling conflict fault.
func FaultConflict(desc string) Fault {
	if desc == "" {
		desc = "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running"
	}
	return Fault{
		HTTPStatus:  http.StatusConflict,
		ErrorCode:   http.StatusConflict,
		Description: desc,
	}
}

// FaultRateLimit returns a 429 rate-limit fault with Telegram parameters.retry_after.
func FaultRateLimit(retryAfterSec int) Fault {
	if retryAfterSec <= 0 {
		retryAfterSec = 1
	}
	return Fault{
		HTTPStatus:  http.StatusTooManyRequests,
		ErrorCode:   http.StatusTooManyRequests,
		Description: fmt.Sprintf("Too Many Requests: retry after %d", retryAfterSec),
		Parameters:  &telegram.ResponseParameters{RetryAfter: retryAfterSec},
	}
}

// FaultMessageNotModified returns Telegram's 400 "message is not modified" fault.
func FaultMessageNotModified() Fault {
	return Fault{
		HTTPStatus:  http.StatusBadRequest,
		ErrorCode:   http.StatusBadRequest,
		Description: "Bad Request: message is not modified: specified new message content and reply markup are exactly the same",
	}
}

// FaultForbidden returns a 403 forbidden fault.
func FaultForbidden(desc string) Fault {
	if desc == "" {
		desc = "Forbidden: bot was blocked by the user"
	}
	return Fault{
		HTTPStatus:  http.StatusForbidden,
		ErrorCode:   http.StatusForbidden,
		Description: desc,
	}
}

// FaultOKFalse200 returns an HTTP 200 response carrying ok=false to verify strict envelope checks.
func FaultOKFalse200(code int, desc string) Fault {
	if code == 0 {
		code = http.StatusBadRequest
	}
	if desc == "" {
		desc = "Bad Request: ok=false inside HTTP 200"
	}
	return Fault{
		HTTPStatus:  http.StatusOK,
		OK:          false,
		ErrorCode:   code,
		Description: desc,
	}
}

// FaultOKTrueNullResult returns an HTTP 200 response carrying {"ok":true,"result":null}
// to verify uncertain/protocol-anomaly response handling across mutating Bot API calls.
func FaultOKTrueNullResult() Fault {
	return Fault{
		HTTPStatus:  http.StatusOK,
		OK:          true,
		RawBody:     `{"ok":true,"result":null}`,
		ContentType: "application/json",
	}
}

// FaultOKTrueEmptyObject returns an HTTP 200 response carrying {"ok":true,"result":{}}
// to verify empty/zero-value result objects are treated as uncertain delivery outcomes.
func FaultOKTrueEmptyObject() Fault {
	return Fault{
		HTTPStatus:  http.StatusOK,
		OK:          true,
		RawBody:     `{"ok":true,"result":{}}`,
		ContentType: "application/json",
	}
}

// FaultOKTrueRawResult returns an HTTP 200 response carrying {"ok":true,"result":<rawResultJSON>}
// so tests can inject zero-ID, missing-chat, or mismatched message/chat identity payloads cleanly.
func FaultOKTrueRawResult(rawResultJSON string) Fault {
	raw := strings.TrimSpace(rawResultJSON)
	if raw == "" {
		raw = "null"
	}
	return Fault{
		HTTPStatus:  http.StatusOK,
		OK:          true,
		RawBody:     fmt.Sprintf(`{"ok":true,"result":%s}`, raw),
		ContentType: "application/json",
	}
}

// FaultBadGateway returns a non-JSON 502 Bad Gateway response.
func FaultBadGateway() Fault {
	return Fault{
		HTTPStatus: http.StatusBadGateway,
		RawBody:    "<html><body>502 Bad Gateway</body></html>",
	}
}

// FaultDropConnection drops the underlying TCP connection without sending a response.
func FaultDropConnection() Fault {
	return Fault{
		DropResponse: true,
	}
}

// GetUpdatesResponse configures one queued response for getUpdates.
type GetUpdatesResponse struct {
	Updates       []telegram.Update
	Delay         time.Duration
	BlockUntilCtx bool
	Fault         *Fault
}

// CallRecord captures one audited Bot API request without storing any bot token.
type CallRecord struct {
	Timestamp  time.Time
	Method     string
	HTTPStatus int
	Payload    json.RawMessage
}

// RecordedSendMessage captures one audited sendMessage call.
type RecordedSendMessage struct {
	Timestamp time.Time
	Params    telegram.SendMessageParams
	MessageID int64
}

// RecordedEditMessage captures one audited editMessageText call.
type RecordedEditMessage struct {
	Timestamp time.Time
	Params    telegram.EditMessageTextParams
}

// RecordedAnswerCallback captures one audited answerCallbackQuery call.
type RecordedAnswerCallback struct {
	Timestamp time.Time
	Params    telegram.AnswerCallbackQueryParams
}

// RecordedMediaUpload captures one audited M14 sendPhoto or sendDocument multipart upload.
type RecordedMediaUpload struct {
	Timestamp       time.Time
	Method          string // "sendPhoto" | "sendDocument"
	HTTPStatus      int
	MessageID       int64
	ChatID          int64
	MessageThreadID int64
	Caption         string
	ParseMode       string
	ProtectContent  bool
	FieldName       string
	Filename        string
	ContentType     string
	ByteSize        int
	ValidPNG        bool
	Width           int
	Height          int
	PNG             []byte
	ReplyMarkup     *telegram.InlineKeyboardMarkup
}

// AuditSnapshot is a race-free copy of the server's call counters and recorded payloads.
type AuditSnapshot struct {
	GetMeCalls           int
	GetWebhookInfoCalls  int
	GetUpdatesCalls      int
	SendMessageCalls     int
	EditMessageTextCalls int
	AnswerCallbackCalls  int
	GetFileCalls         int
	FileDownloadCalls    int
	SendPhotoCalls       int
	SendDocumentCalls    int
	ForbiddenCalls       int
	UnauthorizedCalls    int
	NegativeOffsetCalls  int
	MaxCallbackDataBytes int

	ForbiddenMethods         []string
	GetFileIDs               []string
	GetUpdatesPayloads       []telegram.GetUpdatesParams
	SendMessagePayloads      []telegram.SendMessageParams
	EditMessageTextPayloads  []telegram.EditMessageTextParams
	ConfirmedUpdateIDs       []int64
	DroppedBeforeDeliveryIDs []int64
	SentMessages             []RecordedSendMessage
	EditedMessages           []RecordedEditMessage
	AnsweredCallbacks        []RecordedAnswerCallback
	UploadedMedia            []RecordedMediaUpload
	Calls                    []CallRecord
}

type bufferedUpdate struct {
	update    telegram.Update
	delivered bool
}

const maxTelegramGetUpdatesLimit = 100

type messageKey struct {
	chatID    int64
	messageID int64
}

type storedMessage struct {
	msg        telegram.Message
	markupJSON string
}

// Server is a reusable local loopback (127.0.0.1:0) fake Telegram Bot API server.
type Server struct {
	expectedToken string
	listener      net.Listener
	httpSrv       *http.Server
	url           string

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup

	mu                    sync.Mutex
	closing               bool
	me                    telegram.User
	webhook               telegram.WebhookInfo
	blockWhenEmpty        bool
	autoDetectNotModified bool
	strictOffsetMode      bool
	allowGetFile          bool
	allowMedia            bool

	getMeFaults        []Fault
	getWebhookFaults   []Fault
	getUpdatesQueue    []GetUpdatesResponse
	unconfirmedUpdates []bufferedUpdate
	confirmedIDSet     map[int64]bool
	droppedIDSet       map[int64]bool
	sendMessageFaults  []Fault
	editMessageFaults  []Fault
	answerFaults       []Fault
	getFileFaults      []Fault
	fileDownloadFaults []Fault
	sendPhotoFaults    []Fault
	sendDocumentFaults []Fault

	filesByID   map[string]RegisteredFile
	filesByPath map[string]RegisteredFile

	queueNotify chan struct{}
	auditNotify chan struct{}

	nextMessageID int64
	messages      map[messageKey]storedMessage

	audit AuditSnapshot
}

// NewServer starts a local loopback fake Telegram Bot API server on 127.0.0.1:0.
func NewServer(opts ServerOptions) (*Server, error) {
	token := strings.TrimSpace(opts.ExpectedToken)
	if token == "" {
		return nil, errors.New("fakeapi: ExpectedToken is required")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("fakeapi: listen 127.0.0.1:0: %w", err)
	}

	s := &Server{
		expectedToken:         token,
		listener:              ln,
		url:                   "http://" + ln.Addr().String(),
		closed:                make(chan struct{}),
		me:                    opts.Me,
		webhook:               opts.Webhook,
		blockWhenEmpty:        opts.BlockWhenEmpty,
		autoDetectNotModified: opts.AutoDetectNotModified,
		strictOffsetMode:      opts.StrictOffsetMode,
		allowGetFile:          opts.AllowGetFile,
		allowMedia:            opts.AllowMedia,
		confirmedIDSet:        make(map[int64]bool),
		droppedIDSet:          make(map[int64]bool),
		filesByID:             make(map[string]RegisteredFile),
		filesByPath:           make(map[string]RegisteredFile),
		queueNotify:           make(chan struct{}),
		auditNotify:           make(chan struct{}),
		nextMessageID:         1000,
		messages:              make(map[messageKey]storedMessage),
	}

	s.httpSrv = &http.Server{
		Handler: s,
	}

	go func() {
		_ = s.httpSrv.Serve(ln)
	}()

	return s, nil
}

// URL returns the loopback base URL (http://127.0.0.1:<port>) for DI into telegram.ClientOptions.BaseURL.
func (s *Server) URL() string {
	return s.url
}

// Close shuts down the fake API server and immediately releases any blocked long-poll requests.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closing = true
		close(s.closed)
		s.mu.Unlock()
		err = s.httpSrv.Close()
		s.wg.Wait()
	})
	return err
}

// SetMe updates the User returned by getMe.
func (s *Server) SetMe(me telegram.User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.me = me
}

// SetWebhook updates the WebhookInfo returned by getWebhookInfo.
func (s *Server) SetWebhook(info telegram.WebhookInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.webhook = info
}

// SetBlockWhenEmpty toggles whether getUpdates blocks when the queue is empty until
// a response is enqueued, the poll timeout elapses, or the request context is cancelled.
func (s *Server) SetBlockWhenEmpty(block bool) {
	s.mu.Lock()
	s.blockWhenEmpty = block
	s.broadcastQueueLocked()
	s.mu.Unlock()
}

// SetStrictOffsetMode toggles protocol-accurate Telegram getUpdates offset
// confirmation and filtering semantics on the unconfirmed update stream.
func (s *Server) SetStrictOffsetMode(enabled bool) {
	s.mu.Lock()
	s.strictOffsetMode = enabled
	s.broadcastQueueLocked()
	s.mu.Unlock()
}

// PushUpdates appends updates to the protocol-accurate unconfirmed update buffer,
// automatically enables strict offset confirmation mode, and wakes any waiting
// getUpdates long-poll request.
func (s *Server) PushUpdates(updates ...telegram.Update) {
	s.mu.Lock()
	s.strictOffsetMode = true
	for _, u := range updates {
		s.unconfirmedUpdates = append(s.unconfirmedUpdates, bufferedUpdate{
			update: u,
		})
	}
	s.broadcastQueueLocked()
	s.mu.Unlock()
}

// UnconfirmedUpdateIDs returns a copy of the update IDs currently retained in
// the protocol-accurate unconfirmed update buffer in queue order.
func (s *Server) UnconfirmedUpdateIDs() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]int64, len(s.unconfirmedUpdates))
	for i, item := range s.unconfirmedUpdates {
		ids[i] = item.update.UpdateID
	}
	return ids
}

// ClearUnconfirmedUpdates clears all buffered unconfirmed updates without
// recording them as confirmed or dropped in the audit log.
func (s *Server) ClearUnconfirmedUpdates() {
	s.mu.Lock()
	for i := range s.unconfirmedUpdates {
		s.unconfirmedUpdates[i] = bufferedUpdate{}
	}
	s.unconfirmedUpdates = nil
	s.broadcastQueueLocked()
	s.mu.Unlock()
}

// EnqueueGetMeFault queues a one-shot fault for the next getMe call.
func (s *Server) EnqueueGetMeFault(f Fault) {
	s.mu.Lock()
	s.getMeFaults = append(s.getMeFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueGetWebhookInfoFault queues a one-shot fault for the next getWebhookInfo call.
func (s *Server) EnqueueGetWebhookInfoFault(f Fault) {
	s.mu.Lock()
	s.getWebhookFaults = append(s.getWebhookFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueUpdates appends one batch of updates to the getUpdates FIFO queue.
func (s *Server) EnqueueUpdates(updates ...telegram.Update) {
	s.EnqueueGetUpdatesResponse(GetUpdatesResponse{
		Updates: updates,
	})
}

// EnqueueGetUpdatesFault appends one fault response to the getUpdates FIFO queue.
func (s *Server) EnqueueGetUpdatesFault(f Fault) {
	cp := cloneFault(f)
	s.EnqueueGetUpdatesResponse(GetUpdatesResponse{
		Fault: &cp,
	})
}

// EnqueueGetUpdatesResponse appends a custom response (batch, empty batch, delay, block, or fault)
// to the getUpdates FIFO queue and wakes any waiting long-poll request.
func (s *Server) EnqueueGetUpdatesResponse(resp GetUpdatesResponse) {
	cloned := GetUpdatesResponse{
		Updates:       append([]telegram.Update(nil), resp.Updates...),
		Delay:         resp.Delay,
		BlockUntilCtx: resp.BlockUntilCtx,
	}
	if resp.Fault != nil {
		cp := cloneFault(*resp.Fault)
		cloned.Fault = &cp
	}

	s.mu.Lock()
	s.getUpdatesQueue = append(s.getUpdatesQueue, cloned)
	s.broadcastQueueLocked()
	s.mu.Unlock()
}

// EnqueueSendMessageFault queues a one-shot fault for the next sendMessage call.
func (s *Server) EnqueueSendMessageFault(f Fault) {
	s.mu.Lock()
	s.sendMessageFaults = append(s.sendMessageFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueEditMessageTextFault queues a one-shot fault for the next editMessageText call.
func (s *Server) EnqueueEditMessageTextFault(f Fault) {
	s.mu.Lock()
	s.editMessageFaults = append(s.editMessageFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueAnswerCallbackFault queues a one-shot fault for the next answerCallbackQuery call.
func (s *Server) EnqueueAnswerCallbackFault(f Fault) {
	s.mu.Lock()
	s.answerFaults = append(s.answerFaults, cloneFault(f))
	s.mu.Unlock()
}

// SetAllowGetFile enables or disables M13 getFile and /file/bot<token>/ downloads.
func (s *Server) SetAllowGetFile(allow bool) {
	s.mu.Lock()
	s.allowGetFile = allow
	s.mu.Unlock()
}

// RegisterFile registers a synthetic file for M13 getFile and /file/bot<token>/<path> downloads.
// Registering a file automatically enables getFile on this fake server instance.
func (s *Server) RegisterFile(f RegisteredFile) {
	cp := f
	cp.Content = cloneBytes(f.Content)
	if cp.FileUniqueID == "" {
		cp.FileUniqueID = "uniq_" + cp.FileID
	}
	if cp.FilePath == "" {
		cp.FilePath = "documents/" + cp.FileID + ".yaml"
	}
	s.mu.Lock()
	s.allowGetFile = true
	s.filesByID[cp.FileID] = cp
	s.filesByPath[cp.FilePath] = cp
	s.mu.Unlock()
}

// RemoveFile unregisters a previously registered file (simulating expired/invalid Telegram attachment).
func (s *Server) RemoveFile(fileID string) {
	s.mu.Lock()
	if f, ok := s.filesByID[fileID]; ok {
		delete(s.filesByID, fileID)
		delete(s.filesByPath, f.FilePath)
	}
	s.mu.Unlock()
}

// EnqueueGetFileFault queues a one-shot fault for the next getFile call.
func (s *Server) EnqueueGetFileFault(f Fault) {
	s.mu.Lock()
	s.getFileFaults = append(s.getFileFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueFileDownloadFault queues a one-shot fault for the next /file/bot<token>/ download.
func (s *Server) EnqueueFileDownloadFault(f Fault) {
	s.mu.Lock()
	s.fileDownloadFaults = append(s.fileDownloadFaults, cloneFault(f))
	s.mu.Unlock()
}

// SetAllowMedia enables or disables M14 sendPhoto and sendDocument multipart uploads.
func (s *Server) SetAllowMedia(allow bool) {
	s.mu.Lock()
	s.allowMedia = allow
	s.mu.Unlock()
}

// EnqueueSendPhotoFault queues a one-shot fault for the next sendPhoto call.
func (s *Server) EnqueueSendPhotoFault(f Fault) {
	s.mu.Lock()
	s.sendPhotoFaults = append(s.sendPhotoFaults, cloneFault(f))
	s.mu.Unlock()
}

// EnqueueSendDocumentFault queues a one-shot fault for the next sendDocument call.
func (s *Server) EnqueueSendDocumentFault(f Fault) {
	s.mu.Lock()
	s.sendDocumentFaults = append(s.sendDocumentFaults, cloneFault(f))
	s.mu.Unlock()
}

// Audit returns a thread-safe deep copy of all counters and recorded payloads.
func (s *Server) Audit() AuditSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

// WaitForAudit blocks until pred(s.Audit()) returns true or ctx is cancelled.
func (s *Server) WaitForAudit(ctx context.Context, pred func(AuditSnapshot) bool) (AuditSnapshot, error) {
	for {
		s.mu.Lock()
		snap := s.snapshotLocked()
		ch := s.auditNotify
		s.mu.Unlock()
		if pred(snap) {
			return snap, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return snap, ctx.Err()
		case <-s.closed:
			return snap, errors.New("fakeapi: server closed")
		}
	}
}

func (s *Server) broadcastQueueLocked() {
	close(s.queueNotify)
	s.queueNotify = make(chan struct{})
}

func (s *Server) broadcastAuditLocked() {
	close(s.auditNotify)
	s.auditNotify = make(chan struct{})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	now := time.Now().UTC()

	// Support /file/bot<ExpectedToken>/<relative_path> when M13 getFile is enabled.
	path := r.URL.Path
	if strings.HasPrefix(path, "/file/bot") {
		s.handleFileDownload(w, r, now, path[len("/file/bot"):])
		return
	}

	// Expect /bot<ExpectedToken>/<method>
	if !strings.HasPrefix(path, "/bot") {
		writeEnvelope(w, http.StatusNotFound, false, nil, http.StatusNotFound, "Not Found", nil)
		return
	}
	rest := path[len("/bot"):]
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx <= 0 || slashIdx == len(rest)-1 {
		writeEnvelope(w, http.StatusNotFound, false, nil, http.StatusNotFound, "Not Found", nil)
		return
	}
	gotToken := rest[:slashIdx]
	method := rest[slashIdx+1:]

	if subtle.ConstantTimeCompare([]byte(gotToken), []byte(s.expectedToken)) != 1 {
		s.mu.Lock()
		s.audit.UnauthorizedCalls++
		s.audit.Calls = append(s.audit.Calls, CallRecord{
			Timestamp:  now,
			Method:     method,
			HTTPStatus: http.StatusUnauthorized,
		})
		s.broadcastAuditLocked()
		s.mu.Unlock()
		writeEnvelope(w, http.StatusUnauthorized, false, nil, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	// Handle M14 multipart media uploads before the 4 MiB JSON body cap so large PNGs up to 20 MiB parse cleanly.
	if method == "sendPhoto" || method == "sendDocument" {
		s.mu.Lock()
		allow := s.allowMedia
		s.mu.Unlock()
		if allow {
			s.handleMediaUpload(w, r, now, method)
			return
		}
	}

	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	trimmedBody := bytes.TrimSpace(rawBody)

	switch method {
	case "getMe":
		s.handleGetMe(w, now, trimmedBody)
	case "getWebhookInfo":
		s.handleGetWebhookInfo(w, now, trimmedBody)
	case "getUpdates":
		s.handleGetUpdates(w, r, now, trimmedBody)
	case "sendMessage":
		s.handleSendMessage(w, now, trimmedBody)
	case "editMessageText":
		s.handleEditMessageText(w, now, trimmedBody)
	case "answerCallbackQuery":
		s.handleAnswerCallbackQuery(w, now, trimmedBody)
	case "getFile":
		s.mu.Lock()
		allow := s.allowGetFile
		s.mu.Unlock()
		if allow {
			s.handleGetFile(w, now, trimmedBody)
			return
		}
		fallthrough
	default:
		// Track all forbidden methods (deleteWebhook, setWebhook, setMyCommands,
		// getFile, sendPhoto, sendDocument, sendInvoice, or any other non-M12 method).
		s.mu.Lock()
		s.audit.ForbiddenCalls++
		s.audit.ForbiddenMethods = append(s.audit.ForbiddenMethods, method)
		s.audit.Calls = append(s.audit.Calls, CallRecord{
			Timestamp:  now,
			Method:     method,
			HTTPStatus: http.StatusForbidden,
			Payload:    cloneBytes(trimmedBody),
		})
		s.broadcastAuditLocked()
		s.mu.Unlock()
		writeEnvelope(w, http.StatusForbidden, false, nil, http.StatusForbidden,
			fmt.Sprintf("Forbidden: method %q is not allowed in M12", method), nil)
	}
}

func (s *Server) handleGetMe(w http.ResponseWriter, now time.Time, rawBody []byte) {
	s.mu.Lock()
	s.audit.GetMeCalls++
	var fault *Fault
	if len(s.getMeFaults) > 0 {
		f := s.getMeFaults[0]
		s.getMeFaults = s.getMeFaults[1:]
		fault = &f
	}
	me := s.me
	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	}
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "getMe",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, me, 0, "", nil)
}

func (s *Server) handleGetWebhookInfo(w http.ResponseWriter, now time.Time, rawBody []byte) {
	s.mu.Lock()
	s.audit.GetWebhookInfoCalls++
	var fault *Fault
	if len(s.getWebhookFaults) > 0 {
		f := s.getWebhookFaults[0]
		s.getWebhookFaults = s.getWebhookFaults[1:]
		fault = &f
	}
	wh := s.webhook
	wh.AllowedUpdates = append([]string(nil), s.webhook.AllowedUpdates...)
	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	}
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "getWebhookInfo",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, wh, 0, "", nil)
}

func (s *Server) handleGetUpdates(w http.ResponseWriter, r *http.Request, now time.Time, rawBody []byte) {
	var params telegram.GetUpdatesParams
	if len(rawBody) > 0 {
		if err := telegram.DecodeJSONLossless(rawBody, &params); err != nil {
			writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid getUpdates JSON", nil)
			return
		}
	}

	s.mu.Lock()
	s.audit.GetUpdatesCalls++
	paramsCopy := params
	paramsCopy.AllowedUpdates = append([]string(nil), params.AllowedUpdates...)
	s.audit.GetUpdatesPayloads = append(s.audit.GetUpdatesPayloads, paramsCopy)
	if params.Offset < 0 {
		s.audit.NegativeOffsetCalls++
		s.audit.Calls = append(s.audit.Calls, CallRecord{
			Timestamp:  now,
			Method:     "getUpdates",
			HTTPStatus: http.StatusBadRequest,
			Payload:    cloneBytes(rawBody),
		})
		s.broadcastAuditLocked()
		s.mu.Unlock()
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: negative offset is forbidden", nil)
		return
	}
	s.broadcastAuditLocked()
	s.mu.Unlock()

	resp, cancelled := s.dequeueGetUpdates(r.Context(), params)
	if cancelled {
		return
	}

	if resp.BlockUntilCtx {
		select {
		case <-r.Context().Done():
			return
		case <-s.closed:
			return
		}
	}

	if resp.Delay > 0 {
		timer := time.NewTimer(resp.Delay)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-s.closed:
			timer.Stop()
			return
		}
	}

	status := http.StatusOK
	if resp.Fault != nil {
		status = faultStatus(*resp.Fault)
	}

	s.mu.Lock()
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "getUpdates",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if resp.Fault != nil {
		writeFault(w, *resp.Fault)
		return
	}

	updates := resp.Updates
	if updates == nil {
		updates = []telegram.Update{}
	}
	writeEnvelope(w, http.StatusOK, true, updates, 0, "", nil)
}

func (s *Server) dequeueGetUpdates(ctx context.Context, params telegram.GetUpdatesParams) (GetUpdatesResponse, bool) {
	var deadlineCh <-chan time.Time
	var timer *time.Timer
	if params.Timeout > 0 {
		timer = time.NewTimer(time.Duration(params.Timeout) * time.Second)
		deadlineCh = timer.C
		defer timer.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return GetUpdatesResponse{}, true
		case <-s.closed:
			return GetUpdatesResponse{}, true
		default:
		}

		s.mu.Lock()
		if len(s.getUpdatesQueue) > 0 {
			resp := s.getUpdatesQueue[0]
			s.getUpdatesQueue = s.getUpdatesQueue[1:]
			s.mu.Unlock()
			return resp, false
		}
		if s.strictOffsetMode {
			updates, hasMatch := s.pollStrictUpdatesLocked(params)
			if hasMatch {
				s.mu.Unlock()
				return GetUpdatesResponse{Updates: updates}, false
			}
		}
		if !s.blockWhenEmpty {
			s.mu.Unlock()
			return GetUpdatesResponse{Updates: []telegram.Update{}}, false
		}
		notify := s.queueNotify
		s.mu.Unlock()

		select {
		case <-notify:
		case <-deadlineCh:
			return GetUpdatesResponse{Updates: []telegram.Update{}}, false
		case <-ctx.Done():
			return GetUpdatesResponse{}, true
		case <-s.closed:
			return GetUpdatesResponse{}, true
		}
	}
}

func (s *Server) pollStrictUpdatesLocked(params telegram.GetUpdatesParams) ([]telegram.Update, bool) {
	if params.Offset > 0 && len(s.unconfirmedUpdates) > 0 {
		kept := s.unconfirmedUpdates[:0]
		confirmedAny := false
		for _, item := range s.unconfirmedUpdates {
			if item.update.UpdateID < params.Offset {
				confirmedAny = true
				droppedBeforeDelivery := !item.delivered && matchesAllowedUpdates(item.update, params.AllowedUpdates)
				s.recordConfirmedUpdateLocked(item.update.UpdateID, droppedBeforeDelivery)
				continue
			}
			kept = append(kept, item)
		}
		for i := len(kept); i < len(s.unconfirmedUpdates); i++ {
			s.unconfirmedUpdates[i] = bufferedUpdate{}
		}
		s.unconfirmedUpdates = kept
		if confirmedAny {
			s.broadcastAuditLocked()
		}
	}

	limit := params.Limit
	if limit <= 0 || limit > maxTelegramGetUpdatesLimit {
		limit = maxTelegramGetUpdatesLimit
	}

	var matched []telegram.Update
	for i := range s.unconfirmedUpdates {
		u := s.unconfirmedUpdates[i].update
		if params.Offset > 0 && u.UpdateID < params.Offset {
			continue
		}
		if !matchesAllowedUpdates(u, params.AllowedUpdates) {
			continue
		}
		// Keep delivered updates in the buffer until a subsequent getUpdates confirms them
		// with offset > u.UpdateID, matching real Telegram Bot API semantics.
		s.unconfirmedUpdates[i].delivered = true
		matched = append(matched, u)
		if len(matched) >= limit {
			break
		}
	}

	if len(matched) == 0 {
		return nil, false
	}
	return matched, true
}

func (s *Server) recordConfirmedUpdateLocked(id int64, droppedBeforeDelivery bool) {
	if !s.confirmedIDSet[id] {
		s.confirmedIDSet[id] = true
		s.audit.ConfirmedUpdateIDs = append(s.audit.ConfirmedUpdateIDs, id)
	}
	if droppedBeforeDelivery && !s.droppedIDSet[id] {
		s.droppedIDSet[id] = true
		s.audit.DroppedBeforeDeliveryIDs = append(s.audit.DroppedBeforeDeliveryIDs, id)
	}
}

func updateKind(u telegram.Update) string {
	switch {
	case u.Message != nil:
		return "message"
	case u.EditedMessage != nil:
		return "edited_message"
	case u.ChannelPost != nil:
		return "channel_post"
	case u.EditedChannelPost != nil:
		return "edited_channel_post"
	case u.CallbackQuery != nil:
		return "callback_query"
	default:
		return ""
	}
}

func matchesAllowedUpdates(u telegram.Update, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	kind := updateKind(u)
	if kind == "" {
		// Synthetic payload-less test fixtures (e.g. Update{UpdateID: 12}) pass
		// allowed_updates filtering so HTTPClient's default ["message", "callback_query"]
		// does not hide minimal update_id-only fixtures.
		return true
	}
	for _, a := range allowed {
		if a == kind {
			return true
		}
	}
	return false
}

func (s *Server) handleSendMessage(w http.ResponseWriter, now time.Time, rawBody []byte) {
	var params telegram.SendMessageParams
	if err := telegram.DecodeJSONLossless(rawBody, &params); err != nil {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid sendMessage JSON", nil)
		return
	}

	s.mu.Lock()
	s.audit.SendMessageCalls++
	recordCallbackDataMax(&s.audit.MaxCallbackDataBytes, params.ReplyMarkup)
	var fault *Fault
	if len(s.sendMessageFaults) > 0 {
		f := s.sendMessageFaults[0]
		s.sendMessageFaults = s.sendMessageFaults[1:]
		fault = &f
	}

	s.nextMessageID++
	msgID := s.nextMessageID
	meCopy := s.me
	msg := telegram.Message{
		MessageID:       msgID,
		MessageThreadID: params.MessageThreadID,
		From:            &meCopy,
		Date:            now.Unix(),
		Chat:            telegram.Chat{ID: params.ChatID},
		IsTopicMessage:  params.MessageThreadID > 0,
		Text:            params.Text,
		ReplyMarkup:     cloneMarkup(params.ReplyMarkup),
		ProtectContent:  params.ProtectContent,
	}

	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	} else {
		s.messages[messageKey{chatID: params.ChatID, messageID: msgID}] = storedMessage{
			msg:        msg,
			markupJSON: marshalMarkupStable(params.ReplyMarkup),
		}
	}

	s.audit.SentMessages = append(s.audit.SentMessages, RecordedSendMessage{
		Timestamp: now,
		Params:    cloneSendMessageParams(params),
		MessageID: msgID,
	})
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "sendMessage",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, msg, 0, "", nil)
}

func (s *Server) handleEditMessageText(w http.ResponseWriter, now time.Time, rawBody []byte) {
	var params telegram.EditMessageTextParams
	if err := telegram.DecodeJSONLossless(rawBody, &params); err != nil {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid editMessageText JSON", nil)
		return
	}

	s.mu.Lock()
	s.audit.EditMessageTextCalls++
	recordCallbackDataMax(&s.audit.MaxCallbackDataBytes, params.ReplyMarkup)
	var fault *Fault
	if len(s.editMessageFaults) > 0 {
		f := s.editMessageFaults[0]
		s.editMessageFaults = s.editMessageFaults[1:]
		fault = &f
	}

	key := messageKey{chatID: params.ChatID, messageID: params.MessageID}
	newMarkupJSON := marshalMarkupStable(params.ReplyMarkup)
	if fault == nil && s.autoDetectNotModified {
		if existing, ok := s.messages[key]; ok {
			if existing.msg.Text == params.Text && existing.markupJSON == newMarkupJSON {
				f := FaultMessageNotModified()
				fault = &f
			}
		}
	}

	meCopy := s.me
	var msg telegram.Message
	if existing, ok := s.messages[key]; ok {
		msg = existing.msg
		msg.Text = params.Text
		msg.EditDate = now.Unix()
		msg.ReplyMarkup = cloneMarkup(params.ReplyMarkup)
	} else {
		msg = telegram.Message{
			MessageID:   params.MessageID,
			From:        &meCopy,
			Date:        now.Unix(),
			EditDate:    now.Unix(),
			Chat:        telegram.Chat{ID: params.ChatID},
			Text:        params.Text,
			ReplyMarkup: cloneMarkup(params.ReplyMarkup),
		}
	}

	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	} else {
		s.messages[key] = storedMessage{
			msg:        msg,
			markupJSON: newMarkupJSON,
		}
	}

	s.audit.EditedMessages = append(s.audit.EditedMessages, RecordedEditMessage{
		Timestamp: now,
		Params:    cloneEditMessageParams(params),
	})
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "editMessageText",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, msg, 0, "", nil)
}

func (s *Server) handleAnswerCallbackQuery(w http.ResponseWriter, now time.Time, rawBody []byte) {
	var params telegram.AnswerCallbackQueryParams
	if err := telegram.DecodeJSONLossless(rawBody, &params); err != nil {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid answerCallbackQuery JSON", nil)
		return
	}

	s.mu.Lock()
	s.audit.AnswerCallbackCalls++
	var fault *Fault
	if len(s.answerFaults) > 0 {
		f := s.answerFaults[0]
		s.answerFaults = s.answerFaults[1:]
		fault = &f
	}

	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	}

	s.audit.AnsweredCallbacks = append(s.audit.AnsweredCallbacks, RecordedAnswerCallback{
		Timestamp: now,
		Params:    params,
	})
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "answerCallbackQuery",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, true, 0, "", nil)
}

func faultStatus(f Fault) int {
	if f.DropResponse {
		return 0
	}
	if f.HTTPStatus != 0 {
		return f.HTTPStatus
	}
	if f.ErrorCode != 0 {
		return f.ErrorCode
	}
	return http.StatusInternalServerError
}

func writeFault(w http.ResponseWriter, f Fault) {
	if f.DropResponse {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	status := faultStatus(f)
	if f.RawBody != "" {
		contentType := f.ContentType
		if contentType == "" {
			contentType = "text/html; charset=utf-8"
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, f.RawBody)
		return
	}
	writeEnvelope(w, status, f.OK, nil, f.ErrorCode, f.Description, f.Parameters)
}

type okResponseEnvelope struct {
	OK     bool `json:"ok"`
	Result any  `json:"result"`
}

type errResponseEnvelope struct {
	OK          bool                         `json:"ok"`
	ErrorCode   int                          `json:"error_code,omitempty"`
	Description string                       `json:"description,omitempty"`
	Parameters  *telegram.ResponseParameters `json:"parameters,omitempty"`
}

func writeEnvelope(w http.ResponseWriter, httpStatus int, ok bool, result any, errCode int, desc string, params *telegram.ResponseParameters) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	if ok {
		_ = json.NewEncoder(w).Encode(okResponseEnvelope{
			OK:     true,
			Result: result,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(errResponseEnvelope{
		OK:          false,
		ErrorCode:   errCode,
		Description: desc,
		Parameters:  params,
	})
}

func (s *Server) snapshotLocked() AuditSnapshot {
	snap := AuditSnapshot{
		GetMeCalls:           s.audit.GetMeCalls,
		GetWebhookInfoCalls:  s.audit.GetWebhookInfoCalls,
		GetUpdatesCalls:      s.audit.GetUpdatesCalls,
		SendMessageCalls:     s.audit.SendMessageCalls,
		EditMessageTextCalls: s.audit.EditMessageTextCalls,
		AnswerCallbackCalls:  s.audit.AnswerCallbackCalls,
		GetFileCalls:         s.audit.GetFileCalls,
		FileDownloadCalls:    s.audit.FileDownloadCalls,
		SendPhotoCalls:       s.audit.SendPhotoCalls,
		SendDocumentCalls:    s.audit.SendDocumentCalls,
		ForbiddenCalls:       s.audit.ForbiddenCalls,
		UnauthorizedCalls:    s.audit.UnauthorizedCalls,
		NegativeOffsetCalls:  s.audit.NegativeOffsetCalls,
		MaxCallbackDataBytes: s.audit.MaxCallbackDataBytes,
	}
	if len(s.audit.ForbiddenMethods) > 0 {
		snap.ForbiddenMethods = append([]string(nil), s.audit.ForbiddenMethods...)
	}
	if len(s.audit.GetFileIDs) > 0 {
		snap.GetFileIDs = append([]string(nil), s.audit.GetFileIDs...)
	}
	if len(s.audit.GetUpdatesPayloads) > 0 {
		snap.GetUpdatesPayloads = make([]telegram.GetUpdatesParams, len(s.audit.GetUpdatesPayloads))
		for i, p := range s.audit.GetUpdatesPayloads {
			cp := p
			cp.AllowedUpdates = append([]string(nil), p.AllowedUpdates...)
			snap.GetUpdatesPayloads[i] = cp
		}
	}
	if len(s.audit.ConfirmedUpdateIDs) > 0 {
		snap.ConfirmedUpdateIDs = append([]int64(nil), s.audit.ConfirmedUpdateIDs...)
	}
	if len(s.audit.DroppedBeforeDeliveryIDs) > 0 {
		snap.DroppedBeforeDeliveryIDs = append([]int64(nil), s.audit.DroppedBeforeDeliveryIDs...)
	}
	if len(s.audit.SentMessages) > 0 {
		snap.SentMessages = make([]RecordedSendMessage, len(s.audit.SentMessages))
		snap.SendMessagePayloads = make([]telegram.SendMessageParams, len(s.audit.SentMessages))
		for i, m := range s.audit.SentMessages {
			snap.SentMessages[i] = RecordedSendMessage{
				Timestamp: m.Timestamp,
				Params:    cloneSendMessageParams(m.Params),
				MessageID: m.MessageID,
			}
			snap.SendMessagePayloads[i] = cloneSendMessageParams(m.Params)
		}
	}
	if len(s.audit.EditedMessages) > 0 {
		snap.EditedMessages = make([]RecordedEditMessage, len(s.audit.EditedMessages))
		snap.EditMessageTextPayloads = make([]telegram.EditMessageTextParams, len(s.audit.EditedMessages))
		for i, m := range s.audit.EditedMessages {
			snap.EditedMessages[i] = RecordedEditMessage{
				Timestamp: m.Timestamp,
				Params:    cloneEditMessageParams(m.Params),
			}
			snap.EditMessageTextPayloads[i] = cloneEditMessageParams(m.Params)
		}
	}
	if len(s.audit.AnsweredCallbacks) > 0 {
		snap.AnsweredCallbacks = append([]RecordedAnswerCallback(nil), s.audit.AnsweredCallbacks...)
	}
	if len(s.audit.UploadedMedia) > 0 {
		snap.UploadedMedia = make([]RecordedMediaUpload, len(s.audit.UploadedMedia))
		for i, u := range s.audit.UploadedMedia {
			cp := u
			cp.PNG = cloneBytes(u.PNG)
			cp.ReplyMarkup = cloneMarkup(u.ReplyMarkup)
			snap.UploadedMedia[i] = cp
		}
	}
	if len(s.audit.Calls) > 0 {
		snap.Calls = make([]CallRecord, len(s.audit.Calls))
		for i, c := range s.audit.Calls {
			snap.Calls[i] = CallRecord{
				Timestamp:  c.Timestamp,
				Method:     c.Method,
				HTTPStatus: c.HTTPStatus,
				Payload:    cloneBytes(c.Payload),
			}
		}
	}
	return snap
}

func recordCallbackDataMax(maxBytes *int, markup *telegram.InlineKeyboardMarkup) {
	if markup == nil {
		return
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if n := len(btn.CallbackData); n > *maxBytes {
				*maxBytes = n
			}
		}
	}
}

func cloneBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func cloneFault(f Fault) Fault {
	cp := f
	if f.Parameters != nil {
		p := *f.Parameters
		cp.Parameters = &p
	}
	return cp
}

func cloneMarkup(m *telegram.InlineKeyboardMarkup) *telegram.InlineKeyboardMarkup {
	if m == nil {
		return nil
	}
	rows := make([][]telegram.InlineKeyboardButton, len(m.InlineKeyboard))
	for i, row := range m.InlineKeyboard {
		rows[i] = append([]telegram.InlineKeyboardButton(nil), row...)
	}
	return &telegram.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func cloneSendMessageParams(p telegram.SendMessageParams) telegram.SendMessageParams {
	cp := p
	if p.LinkPreviewOptions != nil {
		lp := *p.LinkPreviewOptions
		cp.LinkPreviewOptions = &lp
	}
	if p.ReplyParameters != nil {
		rp := *p.ReplyParameters
		cp.ReplyParameters = &rp
	}
	cp.ReplyMarkup = cloneMarkup(p.ReplyMarkup)
	return cp
}

func cloneEditMessageParams(p telegram.EditMessageTextParams) telegram.EditMessageTextParams {
	cp := p
	if p.LinkPreviewOptions != nil {
		lp := *p.LinkPreviewOptions
		cp.LinkPreviewOptions = &lp
	}
	cp.ReplyMarkup = cloneMarkup(p.ReplyMarkup)
	return cp
}

func marshalMarkupStable(m *telegram.InlineKeyboardMarkup) string {
	if m == nil {
		return ""
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func (s *Server) handleGetFile(w http.ResponseWriter, now time.Time, rawBody []byte) {
	var params telegram.GetFileParams
	if err := telegram.DecodeJSONLossless(rawBody, &params); err != nil || strings.TrimSpace(params.FileID) == "" {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid file_id", nil)
		return
	}

	s.mu.Lock()
	s.audit.GetFileCalls++
	s.audit.GetFileIDs = append(s.audit.GetFileIDs, params.FileID)
	var fault *Fault
	if len(s.getFileFaults) > 0 {
		f := s.getFileFaults[0]
		s.getFileFaults = s.getFileFaults[1:]
		fault = &f
	}
	reg, ok := s.filesByID[params.FileID]
	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	} else if !ok {
		status = http.StatusBadRequest
	}
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "getFile",
		HTTPStatus: status,
		Payload:    cloneBytes(rawBody),
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	if !ok {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid file_id", nil)
		return
	}
	reportedSize := reg.ReportedFileSize
	if !reg.OmitReportedSize && reportedSize == 0 {
		reportedSize = int64(len(reg.Content))
	}
	if reg.OmitReportedSize {
		reportedSize = 0
	}
	writeEnvelope(w, http.StatusOK, true, telegram.TelegramFile{
		FileID:       reg.FileID,
		FileUniqueID: reg.FileUniqueID,
		FileSize:     reportedSize,
		FilePath:     reg.FilePath,
	}, 0, "", nil)
}

func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request, now time.Time, rest string) {
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx <= 0 || slashIdx == len(rest)-1 {
		writeEnvelope(w, http.StatusNotFound, false, nil, http.StatusNotFound, "Not Found", nil)
		return
	}
	gotToken := rest[:slashIdx]
	filePath := rest[slashIdx+1:]
	if subtle.ConstantTimeCompare([]byte(gotToken), []byte(s.expectedToken)) != 1 {
		s.mu.Lock()
		s.audit.UnauthorizedCalls++
		s.audit.Calls = append(s.audit.Calls, CallRecord{
			Timestamp:  now,
			Method:     "fileDownload",
			HTTPStatus: http.StatusUnauthorized,
		})
		s.broadcastAuditLocked()
		s.mu.Unlock()
		writeEnvelope(w, http.StatusUnauthorized, false, nil, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}

	s.mu.Lock()
	allow := s.allowGetFile
	if !allow {
		s.audit.ForbiddenCalls++
		s.audit.ForbiddenMethods = append(s.audit.ForbiddenMethods, "fileDownload")
		s.audit.Calls = append(s.audit.Calls, CallRecord{
			Timestamp:  now,
			Method:     "fileDownload",
			HTTPStatus: http.StatusForbidden,
		})
		s.broadcastAuditLocked()
		s.mu.Unlock()
		writeEnvelope(w, http.StatusForbidden, false, nil, http.StatusForbidden, "Forbidden: file downloads are disabled", nil)
		return
	}

	s.audit.FileDownloadCalls++
	var fault *Fault
	if len(s.fileDownloadFaults) > 0 {
		f := s.fileDownloadFaults[0]
		s.fileDownloadFaults = s.fileDownloadFaults[1:]
		fault = &f
	}
	reg, ok := s.filesByPath[filePath]
	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	} else if !ok {
		status = http.StatusNotFound
	} else if reg.RedirectLocation != "" {
		status = http.StatusFound
	}
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     "fileDownload",
		HTTPStatus: status,
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	if !ok {
		writeEnvelope(w, http.StatusNotFound, false, nil, http.StatusNotFound, "Not Found", nil)
		return
	}
	if reg.RedirectLocation != "" {
		w.Header().Set("Location", reg.RedirectLocation)
		w.WriteHeader(http.StatusFound)
		return
	}
	if reg.ContentEncoding != "" {
		w.Header().Set("Content-Encoding", reg.ContentEncoding)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if reg.OmitContentLength {
		flusher, hasFlusher := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if hasFlusher {
			flusher.Flush()
		}
		_, _ = w.Write(reg.Content)
		if hasFlusher {
			flusher.Flush()
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reg.Content)
}

func (s *Server) handleMediaUpload(w http.ResponseWriter, r *http.Request, now time.Time, method string) {
	expectedField := "photo"
	if method == "sendDocument" {
		expectedField = "document"
	}
	mr, err := r.MultipartReader()
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: multipart/form-data required", nil)
		return
	}

	const maxTotalMultipartBytes int64 = 24 << 20
	var totalRead int64
	var (
		chatID         int64
		threadID       int64
		caption        string
		parseMode      string
		protectContent bool
		fileField      string
		filename       string
		fileCT         string
		fileBytes      []byte
		markup         *telegram.InlineKeyboardMarkup
	)

	for {
		part, pErr := mr.NextPart()
		if pErr == io.EOF {
			break
		}
		if pErr != nil {
			writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: malformed multipart stream", nil)
			return
		}
		name := part.FormName()
		rem := maxTotalMultipartBytes - totalRead
		if rem <= 0 {
			_ = part.Close()
			writeEnvelope(w, http.StatusRequestEntityTooLarge, false, nil, http.StatusRequestEntityTooLarge, "Request Entity Too Large", nil)
			return
		}
		data, rErr := io.ReadAll(io.LimitReader(part, rem+1))
		_ = part.Close()
		if rErr != nil {
			writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: failed reading multipart part", nil)
			return
		}
		totalRead += int64(len(data))
		if totalRead > maxTotalMultipartBytes {
			writeEnvelope(w, http.StatusRequestEntityTooLarge, false, nil, http.StatusRequestEntityTooLarge, "Request Entity Too Large", nil)
			return
		}

		switch name {
		case "chat_id":
			v, parseErr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
			if parseErr != nil {
				writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid chat_id", nil)
				return
			}
			chatID = v
		case "message_thread_id":
			v, parseErr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
			if parseErr != nil {
				writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid message_thread_id", nil)
				return
			}
			threadID = v
		case "caption":
			caption = string(data)
		case "parse_mode":
			parseMode = string(data)
		case "protect_content":
			protectContent = strings.EqualFold(strings.TrimSpace(string(data)), "true")
		case "reply_markup":
			if len(bytes.TrimSpace(data)) > 0 {
				var rm telegram.InlineKeyboardMarkup
				if jErr := telegram.DecodeJSONLossless(data, &rm); jErr != nil {
					writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: invalid reply_markup JSON", nil)
					return
				}
				markup = &rm
			}
		case expectedField:
			fileField = name
			filename = part.FileName()
			fileCT = part.Header.Get("Content-Type")
			fileBytes = data
		}
	}

	if chatID == 0 || fileField != expectedField || len(fileBytes) == 0 {
		writeEnvelope(w, http.StatusBadRequest, false, nil, http.StatusBadRequest, "Bad Request: missing chat_id or media payload", nil)
		return
	}

	var validPNG bool
	var imgW, imgH int
	if cfg, dErr := png.DecodeConfig(bytes.NewReader(fileBytes)); dErr == nil && cfg.Width > 0 && cfg.Height > 0 {
		validPNG = true
		imgW = cfg.Width
		imgH = cfg.Height
	}

	s.mu.Lock()
	if method == "sendPhoto" {
		s.audit.SendPhotoCalls++
	} else {
		s.audit.SendDocumentCalls++
	}
	recordCallbackDataMax(&s.audit.MaxCallbackDataBytes, markup)

	var fault *Fault
	if method == "sendPhoto" && len(s.sendPhotoFaults) > 0 {
		f := s.sendPhotoFaults[0]
		s.sendPhotoFaults = s.sendPhotoFaults[1:]
		fault = &f
	} else if method == "sendDocument" && len(s.sendDocumentFaults) > 0 {
		f := s.sendDocumentFaults[0]
		s.sendDocumentFaults = s.sendDocumentFaults[1:]
		fault = &f
	}

	s.nextMessageID++
	msgID := s.nextMessageID
	meCopy := s.me
	msg := telegram.Message{
		MessageID:       msgID,
		MessageThreadID: threadID,
		From:            &meCopy,
		Date:            now.Unix(),
		Chat:            telegram.Chat{ID: chatID},
		IsTopicMessage:  threadID > 0,
		Text:            caption,
		ReplyMarkup:     cloneMarkup(markup),
		ProtectContent:  protectContent,
	}

	status := http.StatusOK
	if fault != nil {
		status = faultStatus(*fault)
	} else {
		s.messages[messageKey{chatID: chatID, messageID: msgID}] = storedMessage{
			msg:        msg,
			markupJSON: marshalMarkupStable(markup),
		}
	}

	rec := RecordedMediaUpload{
		Timestamp:       now,
		Method:          method,
		HTTPStatus:      status,
		MessageID:       msgID,
		ChatID:          chatID,
		MessageThreadID: threadID,
		Caption:         caption,
		ParseMode:       parseMode,
		ProtectContent:  protectContent,
		FieldName:       fileField,
		Filename:        filename,
		ContentType:     fileCT,
		ByteSize:        len(fileBytes),
		ValidPNG:        validPNG,
		Width:           imgW,
		Height:          imgH,
		PNG:             cloneBytes(fileBytes),
		ReplyMarkup:     cloneMarkup(markup),
	}
	s.audit.UploadedMedia = append(s.audit.UploadedMedia, rec)
	summaryJSON, _ := json.Marshal(map[string]any{
		"chat_id":           chatID,
		"message_thread_id": threadID,
		"filename":          filename,
		"byte_size":         len(fileBytes),
		"valid_png":         validPNG,
		"width":             imgW,
		"height":            imgH,
		"protect_content":   protectContent,
	})
	s.audit.Calls = append(s.audit.Calls, CallRecord{
		Timestamp:  now,
		Method:     method,
		HTTPStatus: status,
		Payload:    summaryJSON,
	})
	s.broadcastAuditLocked()
	s.mu.Unlock()

	if fault != nil {
		writeFault(w, *fault)
		return
	}
	writeEnvelope(w, http.StatusOK, true, msg, 0, "", nil)
}
