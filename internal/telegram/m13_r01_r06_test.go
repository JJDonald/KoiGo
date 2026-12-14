package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

// m13HTTPBotAudit records one real loopback HTTP Bot API request with exact wall-clock timestamp.
type m13HTTPBotAudit struct {
	At          time.Time
	Method      string
	HTTPStatus  int
	ChatID      int64
	MessageID   int64
	ThreadID    int64
	Text        string
	ReplyMarkup *InlineKeyboardMarkup
	CallbackID  string
}

type m13HTTPFault struct {
	HTTPStatus  int
	ErrorCode   int
	Description string
	RetryAfter  int
}

type m13AnswerHold struct {
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
}

// m13LoopbackTelegramHTTP is a real 127.0.0.1 HTTP Telegram Bot API server exercised via real
// NewHTTPClient so M13-R01..R07 tests observe authentic HTTP timestamps, 429 retry_after envelopes,
// getFile/download HTTP calls, held callback responses, and zero-bypass invariants.
type m13LoopbackTelegramHTTP struct {
	srv                    *httptest.Server
	token                  string
	me                     User
	mu                     sync.Mutex
	pendingUpdates         []Update
	nextMsgID              int64
	filesByID              map[string]TelegramFile
	fileDataByPath         map[string][]byte
	sendFaults             []m13HTTPFault
	editFaults             []m13HTTPFault
	answerHolds            map[string]*m13AnswerHold
	autoDetectNotModified  bool
	postRecordSuccessDelay time.Duration
	postRecordSendGate     func(SendMessageParams) <-chan struct{}
	postRecordEditGate     func(EditMessageTextParams) <-chan struct{}
	calls                  []m13HTTPBotAudit
	sent                   []m13HTTPBotAudit
	edits                  []m13HTTPBotAudit
	answers                []m13HTTPBotAudit
	getFileCalls           atomic.Int64
	downloadCalls          atomic.Int64
	notifyCh               chan struct{}
}

func startM13LoopbackTelegramHTTP(t *testing.T, token string) *m13LoopbackTelegramHTTP {
	t.Helper()
	h := &m13LoopbackTelegramHTTP{
		token:          token,
		me:             User{ID: m13TestBotID, IsBot: true, FirstName: "M13RTestBot", Username: "koigo_m13_test_bot"},
		nextMsgID:      4000,
		filesByID:      make(map[string]TelegramFile),
		fileDataByPath: make(map[string][]byte),
		answerHolds:    make(map[string]*m13AnswerHold),
		notifyCh:       make(chan struct{}),
	}
	botPrefix := "/bot" + token + "/"
	filePrefix := "/file/bot" + token + "/"

	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		if strings.HasPrefix(r.URL.Path, filePrefix) {
			relPath := strings.TrimPrefix(r.URL.Path, filePrefix)
			h.downloadCalls.Add(1)
			h.mu.Lock()
			data, ok := h.fileDataByPath[relPath]
			h.calls = append(h.calls, m13HTTPBotAudit{At: now, Method: "downloadFile", HTTPStatus: http.StatusOK})
			h.broadcastLocked()
			h.mu.Unlock()
			if !ok {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(data)
			return
		}
		if !strings.HasPrefix(r.URL.Path, botPrefix) {
			http.Error(w, `{"ok":false,"error_code":401,"description":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		method := strings.TrimPrefix(r.URL.Path, botPrefix)
		w.Header().Set("Content-Type", "application/json")

		switch method {
		case "getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": h.me})
		case "getWebhookInfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": WebhookInfo{URL: ""}})
		case "getUpdates":
			var p GetUpdatesParams
			_ = json.NewDecoder(r.Body).Decode(&p)
			waitMax := 150 * time.Millisecond
			if p.Timeout == 0 {
				waitMax = 0
			}
			deadline := time.After(waitMax)
			for {
				h.mu.Lock()
				if p.Offset > 0 {
					kept := h.pendingUpdates[:0]
					for _, u := range h.pendingUpdates {
						if u.UpdateID >= p.Offset {
							kept = append(kept, u)
						}
					}
					h.pendingUpdates = kept
				}
				if len(h.pendingUpdates) > 0 {
					batch := append([]Update(nil), h.pendingUpdates...)
					h.calls = append(h.calls, m13HTTPBotAudit{At: now, Method: fmt.Sprintf("getUpdates(off=%d,got=%d)", p.Offset, len(batch)), HTTPStatus: http.StatusOK})
					h.mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})
					return
				}
				ch := h.notifyCh
				h.mu.Unlock()
				if waitMax == 0 {
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []Update{}})
					return
				}
				select {
				case <-ch:
				case <-r.Context().Done():
					return
				case <-deadline:
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []Update{}})
					return
				}
			}
		case "getFile":
			var p GetFileParams
			_ = json.NewDecoder(r.Body).Decode(&p)
			h.getFileCalls.Add(1)
			h.mu.Lock()
			tf, ok := h.filesByID[p.FileID]
			status := http.StatusOK
			if !ok {
				status = http.StatusBadRequest
			}
			h.calls = append(h.calls, m13HTTPBotAudit{At: now, Method: "getFile", HTTPStatus: status})
			h.broadcastLocked()
			h.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: invalid file_id"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": tf})
		case "sendMessage":
			var p SendMessageParams
			_ = json.NewDecoder(r.Body).Decode(&p)
			h.mu.Lock()
			var fault *m13HTTPFault
			if len(h.sendFaults) > 0 {
				f := h.sendFaults[0]
				h.sendFaults = h.sendFaults[1:]
				fault = &f
			}
			if fault != nil {
				rec := m13HTTPBotAudit{
					At: now, Method: "sendMessage", HTTPStatus: fault.HTTPStatus,
					ChatID: p.ChatID, ThreadID: p.MessageThreadID, Text: p.Text, ReplyMarkup: p.ReplyMarkup,
				}
				h.calls = append(h.calls, rec)
				h.broadcastLocked()
				h.mu.Unlock()
				w.WriteHeader(fault.HTTPStatus)
				resp := map[string]any{
					"ok":          false,
					"error_code":  fault.ErrorCode,
					"description": fault.Description,
				}
				if fault.RetryAfter > 0 {
					resp["parameters"] = map[string]any{"retry_after": fault.RetryAfter}
				}
				_ = json.NewEncoder(w).Encode(resp)
				return
			}
			h.nextMsgID++
			mid := h.nextMsgID
			rec := m13HTTPBotAudit{
				At: now, Method: "sendMessage", HTTPStatus: http.StatusOK,
				ChatID: p.ChatID, MessageID: mid, ThreadID: p.MessageThreadID,
				Text: p.Text, ReplyMarkup: p.ReplyMarkup,
			}
			delay := h.postRecordSuccessDelay
			var gate <-chan struct{}
			if h.postRecordSendGate != nil {
				gate = h.postRecordSendGate(p)
			}
			h.calls = append(h.calls, rec)
			h.sent = append(h.sent, rec)
			h.broadcastLocked()
			h.mu.Unlock()
			if gate != nil {
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
			}
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": Message{
					MessageID:       mid,
					MessageThreadID: p.MessageThreadID,
					From:            &h.me,
					Date:            now.Unix(),
					Chat:            Chat{ID: p.ChatID, Type: "private"},
					Text:            p.Text,
					ReplyMarkup:     p.ReplyMarkup,
				},
			})
		case "editMessageText":
			var p EditMessageTextParams
			_ = json.NewDecoder(r.Body).Decode(&p)
			h.mu.Lock()
			var fault *m13HTTPFault
			if len(h.editFaults) > 0 {
				f := h.editFaults[0]
				h.editFaults = h.editFaults[1:]
				fault = &f
			}
			if fault != nil {
				rec := m13HTTPBotAudit{
					At: now, Method: "editMessageText", HTTPStatus: fault.HTTPStatus,
					ChatID: p.ChatID, MessageID: p.MessageID, Text: p.Text, ReplyMarkup: p.ReplyMarkup,
				}
				h.calls = append(h.calls, rec)
				h.broadcastLocked()
				h.mu.Unlock()
				w.WriteHeader(fault.HTTPStatus)
				resp := map[string]any{
					"ok":          false,
					"error_code":  fault.ErrorCode,
					"description": fault.Description,
				}
				if fault.RetryAfter > 0 {
					resp["parameters"] = map[string]any{"retry_after": fault.RetryAfter}
				}
				_ = json.NewEncoder(w).Encode(resp)
				return
			}
			if h.autoDetectNotModified {
				prevTxt, prevMk := h.lastPanelLocked(p.MessageID)
				prevMkJSON, _ := json.Marshal(prevMk)
				curMkJSON, _ := json.Marshal(p.ReplyMarkup)
				if prevTxt == p.Text && bytes.Equal(prevMkJSON, curMkJSON) {
					rec := m13HTTPBotAudit{
						At: now, Method: "editMessageText", HTTPStatus: http.StatusBadRequest,
						ChatID: p.ChatID, MessageID: p.MessageID, Text: p.Text, ReplyMarkup: p.ReplyMarkup,
					}
					h.calls = append(h.calls, rec)
					h.broadcastLocked()
					h.mu.Unlock()
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ok":          false,
						"error_code":  400,
						"description": "Bad Request: message is not modified",
					})
					return
				}
			}
			rec := m13HTTPBotAudit{
				At: now, Method: "editMessageText", HTTPStatus: http.StatusOK,
				ChatID: p.ChatID, MessageID: p.MessageID, Text: p.Text, ReplyMarkup: p.ReplyMarkup,
			}
			delay := h.postRecordSuccessDelay
			var gate <-chan struct{}
			if h.postRecordEditGate != nil {
				gate = h.postRecordEditGate(p)
			}
			h.calls = append(h.calls, rec)
			h.edits = append(h.edits, rec)
			h.broadcastLocked()
			h.mu.Unlock()
			if gate != nil {
				select {
				case <-gate:
				case <-r.Context().Done():
					return
				}
			}
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": Message{
					MessageID:   p.MessageID,
					From:        &h.me,
					Date:        now.Unix(),
					Chat:        Chat{ID: p.ChatID, Type: "private"},
					Text:        p.Text,
					ReplyMarkup: p.ReplyMarkup,
				},
			})
		case "answerCallbackQuery":
			var p AnswerCallbackQueryParams
			_ = json.NewDecoder(r.Body).Decode(&p)
			h.mu.Lock()
			rec := m13HTTPBotAudit{
				At: now, Method: "answerCallbackQuery", HTTPStatus: http.StatusOK,
				CallbackID: p.CallbackQueryID, Text: p.Text,
			}
			h.calls = append(h.calls, rec)
			h.answers = append(h.answers, rec)
			hold := h.answerHolds[p.CallbackQueryID]
			h.broadcastLocked()
			h.mu.Unlock()
			if hold != nil {
				hold.enteredOnce.Do(func() { close(hold.entered) })
				select {
				case <-hold.release:
				case <-r.Context().Done():
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		default:
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 403, "description": "Forbidden method"})
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *m13LoopbackTelegramHTTP) broadcastLocked() {
	close(h.notifyCh)
	h.notifyCh = make(chan struct{})
}

func (h *m13LoopbackTelegramHTTP) push(upds ...Update) {
	h.mu.Lock()
	h.pendingUpdates = append(h.pendingUpdates, upds...)
	h.broadcastLocked()
	h.mu.Unlock()
}

func (h *m13LoopbackTelegramHTTP) registerFile(fileID, relPath string, data []byte) {
	h.mu.Lock()
	h.filesByID[fileID] = TelegramFile{
		FileID:       fileID,
		FileUniqueID: "uniq_" + fileID,
		FileSize:     int64(len(data)),
		FilePath:     relPath,
	}
	h.fileDataByPath[relPath] = append([]byte(nil), data...)
	h.mu.Unlock()
}

func (h *m13LoopbackTelegramHTTP) enqueueSend429(retryAfterSec int) {
	h.mu.Lock()
	h.sendFaults = append(h.sendFaults, m13HTTPFault{
		HTTPStatus:  http.StatusTooManyRequests,
		ErrorCode:   http.StatusTooManyRequests,
		Description: fmt.Sprintf("Too Many Requests: retry after %d", retryAfterSec),
		RetryAfter:  retryAfterSec,
	})
	h.mu.Unlock()
}

func (h *m13LoopbackTelegramHTTP) enqueueEdit429(retryAfterSec int) {
	h.mu.Lock()
	h.editFaults = append(h.editFaults, m13HTTPFault{
		HTTPStatus:  http.StatusTooManyRequests,
		ErrorCode:   http.StatusTooManyRequests,
		Description: fmt.Sprintf("Too Many Requests: retry after %d", retryAfterSec),
		RetryAfter:  retryAfterSec,
	})
	h.mu.Unlock()
}

func (h *m13LoopbackTelegramHTTP) holdAnswer(callbackID string) (entered chan struct{}, release chan struct{}) {
	hold := &m13AnswerHold{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	h.mu.Lock()
	h.answerHolds[callbackID] = hold
	h.mu.Unlock()
	return hold.entered, hold.release
}

func (h *m13LoopbackTelegramHTTP) waitFor(t *testing.T, desc string, timeout time.Duration, pred func() bool) {
	t.Helper()
	deadline := time.After(timeout)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		h.mu.Lock()
		ok := pred()
		ch := h.notifyCh
		h.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-ch:
		case <-tick.C:
		case <-deadline:
			h.mu.Lock()
			sCnt, eCnt, aCnt := len(h.sent), len(h.edits), len(h.answers)
			lastSent, lastEdit := "", ""
			if sCnt > 0 {
				lastSent = h.sent[sCnt-1].Text
			}
			if eCnt > 0 {
				lastEdit = h.edits[eCnt-1].Text
			}
			var callSummary []string
			for _, c := range h.calls {
				callSummary = append(callSummary, fmt.Sprintf("%s[%d]", c.Method, c.HTTPStatus))
			}
			h.mu.Unlock()
			t.Fatalf("timed out waiting for %s (sent=%d edits=%d answers=%d calls=%v lastSent=%q lastEdit=%q)",
				desc, sCnt, eCnt, aCnt, callSummary, lastSent, lastEdit)
		}
	}
}

func (h *m13LoopbackTelegramHTTP) lastPanelLocked(panelMsgID int64) (string, *InlineKeyboardMarkup) {
	for i := len(h.edits) - 1; i >= 0; i-- {
		if h.edits[i].MessageID == panelMsgID {
			return h.edits[i].Text, h.edits[i].ReplyMarkup
		}
	}
	for i := len(h.sent) - 1; i >= 0; i-- {
		if h.sent[i].MessageID == panelMsgID {
			return h.sent[i].Text, h.sent[i].ReplyMarkup
		}
	}
	return "", nil
}

func (h *m13LoopbackTelegramHTTP) lastPanel(panelMsgID int64) (string, *InlineKeyboardMarkup) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastPanelLocked(panelMsgID)
}

// m13GatedBackend supports multi-phase gating (e.g. pause after Queuing=2, pause after slot 0, pause after slot 1)
// so M13-R04 and M13-R05 can observe exact intermediate states deterministically.
type m13GatedBackend struct {
	alias            string
	token            string
	srv              *httptest.Server
	wsAddr           string
	dials            atomic.Int64
	emitQueue        int
	afterQueueGate   chan struct{} // blocks after emitting Queuing frame if non-nil
	afterSlot0Gate   chan struct{} // blocks after emitting slot 0 if non-nil
	afterSlot1Gate   chan struct{} // blocks after emitting slot 1 if non-nil
	nodeDelay        time.Duration
	reachedQueue     chan struct{}
	reachedSlot0     chan struct{}
	reachedSlot1     chan struct{}
	reachedQueueOnce sync.Once
	reachedSlot0Once sync.Once
	reachedSlot1Once sync.Once
}

func startM13GatedBackend(t *testing.T, alias, token string, emitQueue int, nodeDelay time.Duration, afterQueue, afterSlot0, afterSlot1 chan struct{}) *m13GatedBackend {
	t.Helper()
	b := &m13GatedBackend{
		alias:          alias,
		token:          token,
		emitQueue:      emitQueue,
		afterQueueGate: afterQueue,
		afterSlot0Gate: afterSlot0,
		afterSlot1Gate: afterSlot1,
		nodeDelay:      nodeDelay,
		reachedQueue:   make(chan struct{}),
		reachedSlot0:   make(chan struct{}),
		reachedSlot1:   make(chan struct{}),
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.dials.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req miaospeed.Request
		if err := json.Unmarshal(msg, &req); err != nil {
			return
		}
		if b.emitQueue > 0 {
			_ = conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Queuing": b.emitQueue},
			})
			b.reachedQueueOnce.Do(func() { close(b.reachedQueue) })
			if b.afterQueueGate != nil {
				select {
				case <-b.afterQueueGate:
				case <-r.Context().Done():
					return
				}
			}
		}

		recs := make([]map[string]any, 0, len(req.Nodes))
		for idx, node := range req.Nodes {
			if b.nodeDelay > 0 {
				select {
				case <-time.After(b.nodeDelay):
				case <-r.Context().Done():
					return
				}
			}
			rec := map[string]any{
				"ProxyInfo": map[string]any{"Name": node.Name, "Type": "ss"},
				"Matrices": []map[string]any{
					{"Type": "TEST_PING_RTT", "Payload": fmt.Sprintf(`{"Value":%d}`, 20+idx*10)},
					{"Type": "TEST_PING_CONN", "Payload": fmt.Sprintf(`{"Value":%d}`, 35+idx*10)},
				},
			}
			recs = append(recs, rec)
			if err := conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Index": idx, "Record": rec},
			}); err != nil {
				return
			}
			if idx == 0 {
				b.reachedSlot0Once.Do(func() { close(b.reachedSlot0) })
				if b.afterSlot0Gate != nil {
					select {
					case <-b.afterSlot0Gate:
					case <-r.Context().Done():
						return
					}
				}
			}
			if idx == 1 {
				b.reachedSlot1Once.Do(func() { close(b.reachedSlot1) })
				if b.afterSlot1Gate != nil {
					select {
					case <-b.afterSlot1Gate:
					case <-r.Context().Done():
						return
					}
				}
			}
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	t.Cleanup(b.srv.Close)
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

type m13HTTPHarness struct {
	t       *testing.T
	cfg     *config.ResolvedServeConfig
	st      *store.Store
	tgAuth  *access.TelegramAuthorizer
	svc     *Service
	botHTTP *m13LoopbackTelegramHTTP
	reader  *m13CountableSourceReader
	beA     *m13GatedBackend
	beB     *m13GatedBackend
	logBuf  bytes.Buffer
	nextUID int64
	nextMID int64
}

type m13HTTPHarnessOpts struct {
	progressInterval time.Duration
	emitQueueA       int
	nodeDelayA       time.Duration
	afterQueueA      chan struct{}
	afterSlot0A      chan struct{}
	afterSlot1A      chan struct{}
}

func newM13HTTPHarness(t *testing.T, opts m13HTTPHarnessOpts) *m13HTTPHarness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "private", "m13_r.db")

	beA := startM13GatedBackend(t, "beA", "tok-bea", opts.emitQueueA, opts.nodeDelayA, opts.afterQueueA, opts.afterSlot0A, opts.afterSlot1A)
	beB := startM13GatedBackend(t, "beB", "tok-beb", 0, 5*time.Millisecond, nil, nil, nil)

	rawKoipy, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	koipyPath := filepath.Join(dir, "koipy-m13.yaml")
	if err := os.WriteFile(koipyPath, rawKoipy, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("KOIGO_M13R_DK", randomKey32B64(t))
	t.Setenv("KOIGO_M13R_IK", randomKey32B64(t))
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m13-r-test-hmac-secret-0123456789")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m13-r-api-tok")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "tok-bea")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "tok-beb")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "tok-behidden")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", m13TestBotToken)

	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_M13R_DK", IndexKeyEnv: "KOIGO_M13R_IK",
	})
	if planCode != migrate.ExitOK {
		t.Fatalf("migrate.Plan failed: %+v", planRep.Findings)
	}
	if _, code := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: "KOIGO_M13R_DK", IndexKeyEnv: "KOIGO_M13R_IK", ExpectPlanID: planRep.PlanID,
	}); code != migrate.ExitOK {
		t.Fatalf("migrate.Apply failed: code=%d", code)
	}

	rawServe, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	serveText := string(rawServe)
	serveText = strings.Replace(serveText, `db_path: "./private/m13-trial.db"`, fmt.Sprintf(`db_path: "%s"`, filepath.ToSlash(dbPath)), 2)
	serveText = strings.Replace(serveText, `catalog_path: "./koipy-m13-bot.synthetic.yaml"`, fmt.Sprintf(`catalog_path: "%s"`, filepath.ToSlash(koipyPath)), 1)
	serveText = strings.Replace(serveText, `data_key_env: "KOIGO_TEST_DATA_KEY"`, `data_key_env: "KOIGO_M13R_DK"`, 1)
	serveText = strings.Replace(serveText, `index_key_env: "KOIGO_TEST_INDEX_KEY"`, `index_key_env: "KOIGO_M13R_IK"`, 1)
	serveText = strings.Replace(serveText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	serveText = strings.Replace(serveText, "telegram:\r\n  enabled: false", "telegram:\r\n  enabled: true", 1)
	serveText = strings.Replace(serveText,
		"address: \"wss://bea.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	serveText = strings.Replace(serveText,
		"address: \"wss://bea.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	serveText = strings.Replace(serveText,
		"address: \"wss://beb.example.invalid:443\"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	serveText = strings.Replace(serveText,
		"address: \"wss://beb.example.invalid:443\"\r\n    path: \"/ws\"\r\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	servePath := filepath.Join(dir, "serve-m13.yaml")
	if err := os.WriteFile(servePath, []byte(serveText), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadServeFile(servePath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecoverOnStartup(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	broker := events.NewBroker(32)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		t.Fatal(err)
	}
	sched.Start()

	imp, err := importer.New(importer.Options{Subscription: cfg.SubscriptionImport})
	if err != nil {
		t.Fatal(err)
	}
	reader := &m13CountableSourceReader{
		imp:          imp,
		subBodyByURL: make(map[string][]byte),
	}
	tgAuth, err := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := command.NewResolver(catalog, tgAuth)
	if err != nil {
		t.Fatal(err)
	}
	admitPol := BuildAdmitPolicy(cfg)
	subCvtPol := BuildSubconverterPolicy(cfg, catalog)
	idemSecret := cfg.Telegram.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
	admitter, err := command.NewAdmitter(catalog, tgAuth, cfg.Telegram.Keys, sched, st, idemSecret, admitPol)
	if err != nil {
		t.Fatal(err)
	}
	resolver.BindExecutionRuntime(sched, st, idemSecret, admitPol)

	botHTTP := startM13LoopbackTelegramHTTP(t, cfg.Telegram.Token)
	client, err := NewHTTPClient(ClientOptions{
		Token:          cfg.Telegram.Token,
		BaseURL:        botHTTP.srv.URL,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &m13HTTPHarness{
		t:       t,
		cfg:     cfg,
		st:      st,
		tgAuth:  tgAuth,
		botHTTP: botHTTP,
		reader:  reader,
		beA:     beA,
		beB:     beB,
		nextUID: 1000,
		nextMID: 5000,
	}

	svc, err := NewService(ServiceOptions{
		Config:              cfg.Telegram,
		Store:               st,
		Authorizer:          tgAuth,
		Catalog:             catalog,
		Resolver:            resolver,
		Client:              client,
		Logger:              &h.logBuf,
		Admitter:            admitter,
		Scheduler:           sched,
		Broker:              broker,
		Health:              tracker,
		SourceReader:        reader,
		SubconverterPolicy:  &subCvtPol,
		ProgressMinInterval: opts.progressInterval,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.svc.Shutdown(shutCtx)
		sched.BeginShutdown()
		_ = sched.Shutdown(shutCtx)
		_ = st.Close()
	})
	return h
}

func (h *m13HTTPHarness) nextUpd() int64 { h.nextUID++; return h.nextUID }
func (h *m13HTTPHarness) nextMsg() int64 { h.nextMID += 2; return h.nextMID }

func m13TopicDMUpdate(updID, msgID, uid, threadID int64, text string) Update {
	u := m13DMUpdate(updID, msgID, uid, text)
	u.Message.MessageThreadID = threadID
	u.Message.IsTopicMessage = threadID > 0
	return u
}

// TestM13_R01_ReplySourceIsolation verifies all M13-R01 counterexamples:
// - Cross-author reply document rejected (0 getFile/download/sub/cvt)
// - Plain DM (topic 0) quoting Topic 77 doc AND Topic 77 quoting topic 0 doc rejected (0 I/O)
// - Topic 88 quoting Topic 77 doc with `/ping?s=beA probe` NEVER falls back to private rule `probe` (0 I/O)
// - Inaccessible (date==0) or empty-file_id reply with `/ping?s=beA probe` or HTTPS URL NEVER falls back (0 I/O)
// - Positive control: same initiator + same chat + same topic 77 succeeds cleanly!
func TestM13_R01_ReplySourceIsolation(t *testing.T) {
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 30 * time.Millisecond})
	h.botHTTP.registerFile("doc_r01", "documents/r01.yaml", []byte(m13SyntheticNodesYAML))
	doc := &Document{FileID: "doc_r01", FileName: "r01.yaml", FileSize: int64(len(m13SyntheticNodesYAML))}

	sendAndExpectBlocked := func(name string, upd Update) {
		t.Helper()
		h.botHTTP.mu.Lock()
		sentBefore := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(upd)
		h.botHTTP.waitFor(t, name+" rejection", 3*time.Second, func() bool {
			return len(h.botHTTP.sent) > sentBefore
		})
		h.botHTTP.mu.Lock()
		replyTxt := h.botHTTP.sent[len(h.botHTTP.sent)-1].Text
		h.botHTTP.mu.Unlock()
		if !strings.Contains(replyTxt, "已阻断") && !strings.Contains(replyTxt, "已拒绝") {
			t.Fatalf("[%s] expected hard block rejection, got:\n%s", name, replyTxt)
		}
		if h.botHTTP.getFileCalls.Load() != 0 || h.botHTTP.downloadCalls.Load() != 0 ||
			h.reader.subFetches.Load() != 0 || h.reader.cvtFetches.Load() != 0 || h.beA.dials.Load() != 0 {
			t.Fatalf("[%s] invalid reply triggered I/O! getFile=%d dl=%d sub=%d cvt=%d dials=%d",
				name, h.botHTTP.getFileCalls.Load(), h.botHTTP.downloadCalls.Load(),
				h.reader.subFetches.Load(), h.reader.cvtFetches.Load(), h.beA.dials.Load())
		}
	}

	// 1. Cross-author reply document (User A replying to User B's doc) -> blocked, 0 I/O!
	uCrossAuthor := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 0, "/ping?s=beA ×")
	uCrossAuthor.Message.ReplyToMessage = &Message{
		MessageID: 10, Date: 1734000010,
		From:     &User{ID: m13TestUserBUID, FirstName: "OtherUser"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: doc,
	}
	sendAndExpectBlocked("cross_author_doc", uCrossAuthor)

	// 2. Plain DM (topic 0) referencing Topic 77 doc -> blocked, 0 I/O!
	uPlainTo77 := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 0, "/ping?s=beA ×")
	uPlainTo77.Message.ReplyToMessage = &Message{
		MessageID: 11, Date: 1734000011, MessageThreadID: 77, IsTopicMessage: true,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: doc,
	}
	sendAndExpectBlocked("plain_dm_to_topic77_doc", uPlainTo77)

	// 3. Topic 77 referencing Plain DM (topic 0) doc -> blocked, 0 I/O!
	u77ToPlain := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 77, "/ping?s=beA ×")
	u77ToPlain.Message.ReplyToMessage = &Message{
		MessageID: 12, Date: 1734000012, MessageThreadID: 0,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: doc,
	}
	sendAndExpectBlocked("topic77_to_plain_dm_doc", u77ToPlain)

	// 4. Topic 88 referencing Topic 77 doc WITH `/ping?s=beA probe` (matching Admin's private rule `probe`!) ->
	// MUST block and NEVER silently fall back to reading private rule `probe`!
	u88To77Probe := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 88, "/ping?s=beA probe")
	u88To77Probe.Message.ReplyToMessage = &Message{
		MessageID: 13, Date: 1734000013, MessageThreadID: 77, IsTopicMessage: true,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: doc,
	}
	sendAndExpectBlocked("topic88_to_topic77_with_private_rule_placeholder", u88To77Probe)

	// 5. Inaccessible reply (date == 0) WITH `/ping?s=beA probe` -> MUST NOT fall back to private rule `probe`!
	uInaccProbe := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 0, "/ping?s=beA probe")
	uInaccProbe.Message.ReplyToMessage = &Message{
		MessageID: 14, Date: 0,
		From: &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat: Chat{ID: m13TestAdminUID, Type: "private"},
	}
	sendAndExpectBlocked("inaccessible_reply_with_private_rule_placeholder", uInaccProbe)

	// 6. Invalid document (empty file_id) WITH `/ping?s=beA probe` and with positional HTTPS URL -> 0 fallback, 0 I/O!
	uInvalidDocProbe := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 0, "/ping?s=beA probe")
	uInvalidDocProbe.Message.ReplyToMessage = &Message{
		MessageID: 15, Date: 1734000015,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: &Document{FileID: "", FileName: "broken.yaml"},
	}
	sendAndExpectBlocked("empty_file_id_with_private_rule_placeholder", uInvalidDocProbe)

	uInvalidDocURL := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 0, "/ping?s=beA https://sub-a.example.invalid/fallback")
	uInvalidDocURL.Message.ReplyToMessage = &Message{
		MessageID: 16, Date: 1734000016,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: &Document{FileID: ""},
	}
	sendAndExpectBlocked("empty_file_id_with_positional_url", uInvalidDocURL)

	// Verify 0 tasks & 0 quota in SQLite after ALL 7 invalid scenarios!
	subj, _ := h.tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
	}, time.Time{})
	tasks, _, _, _, _ := h.st.ListTasks(context.Background(), subj.OwnerID, 20, false, 0, "")
	if len(tasks) != 0 {
		t.Fatalf("expected 0 tasks after invalid reply scenarios, got %d", len(tasks))
	}

	// 7. Positive control: exact same initiator, same chat, SAME topic 77 -> succeeds cleanly!
	uValid77 := m13TopicDMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, 77, "/ping?s=beA × HK")
	uValid77.Message.ReplyToMessage = &Message{
		MessageID: 17, Date: 1734000017, MessageThreadID: 77, IsTopicMessage: true,
		From:     &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Chat:     Chat{ID: m13TestAdminUID, Type: "private"},
		Document: doc,
	}
	h.botHTTP.mu.Lock()
	sentBefore := len(h.botHTTP.sent)
	h.botHTTP.mu.Unlock()
	h.botHTTP.push(uValid77)
	h.botHTTP.waitFor(t, "valid topic 77 confirm page", 4*time.Second, func() bool {
		if len(h.botHTTP.sent) <= sentBefore {
			return false
		}
		pid := h.botHTTP.sent[len(h.botHTTP.sent)-1].MessageID
		txt, _ := h.botHTTP.lastPanelLocked(pid)
		return strings.Contains(txt, "预计：3 节点单元 / 0 工作单元")
	})
	if h.botHTTP.getFileCalls.Load() != 1 || h.botHTTP.downloadCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 getFile & 1 download on valid same-topic reply, got %d/%d",
			h.botHTTP.getFileCalls.Load(), h.botHTTP.downloadCalls.Load())
	}
	t.Logf("[M13-R01] 7 invalid reply scenarios: getFile=0 download=0 sub=0 cvt=0 dials=0 tasks=0; positive topic-77 control: getFile=%d download=%d",
		h.botHTTP.getFileCalls.Load(), h.botHTTP.downloadCalls.Load())
}

// TestM13_R02_SensitiveDraftInputRelease verifies M13-R02:
// After BOTH a private-rule task AND a reply-document task reach task_terminal:
//   - PreparedPlan is cleared & active holders == 0
//   - m13RawCommand, m13ReplyCtx (candidates), m13ReplyDocs, m13Selection, step candidate maps,
//     and m13ConfirmLogicalKey are ALL cleared
//   - Progress/cancel/view/snapshot provenance fields remain intact and clicking [重新查看文字结果]
//     still renders proven 1-based original indices with 0 new backend dials!
func TestM13_R02_SensitiveDraftInputRelease(t *testing.T) {
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 20 * time.Millisecond})
	h.botHTTP.registerFile("doc_r02", "documents/r02.yaml", []byte(m13SyntheticNodesYAML))

	runAndInspect := func(name string, upd Update, wantNodes int) int64 {
		t.Helper()
		h.botHTTP.mu.Lock()
		sentBefore := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()

		h.botHTTP.push(upd)
		var panelID int64
		h.botHTTP.waitFor(t, name+" confirm", 5*time.Second, func() bool {
			for i := sentBefore; i < len(h.botHTTP.sent); i++ {
				pid := h.botHTTP.sent[i].MessageID
				txt, _ := h.botHTTP.lastPanelLocked(pid)
				if strings.Contains(txt, fmt.Sprintf("预计：%d 节点单元", wantNodes)) {
					panelID = pid
					return true
				}
			}
			return false
		})
		_, mk := h.botHTTP.lastPanel(panelID)
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r02_"+name, m13TestAdminUID, m13TestAdminUID, panelID, confBtn))

		h.botHTTP.waitFor(t, name+" terminal & detail delivered", 5*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			if !strings.Contains(txt, "【测速任务已完成】") {
				return false
			}
			for i := sentBefore; i < len(h.botHTTP.sent); i++ {
				if strings.Contains(h.botHTTP.sent[i].Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})

		// Locate the live panelSession in memory and inspect every sensitive draft field!
		var target *panelSession
		h.svc.sessions.mu.RLock()
		for _, ps := range h.svc.sessions.sessions {
			ps.mu.Lock()
			match := ps.panelMessageID == panelID
			ps.mu.Unlock()
			if match {
				target = ps
				break
			}
		}
		h.svc.sessions.mu.RUnlock()
		if target == nil {
			t.Fatalf("[%s] live panelSession not found for panelID=%d", name, panelID)
		}

		// Wait briefly for defer unpin of PreparedPlan to finish cleanly.
		h.botHTTP.waitFor(t, name+" prepared plan unpinned", 2*time.Second, func() bool {
			target.mu.Lock()
			defer target.mu.Unlock()
			return target.m13PreparedActive == 0 && target.m13PreparedPlan == nil
		})

		target.mu.Lock()
		defer target.mu.Unlock()
		if target.state != store.TelegramSessionStateTaskTerminal {
			t.Fatalf("[%s] state=%s, want task_terminal", name, target.state)
		}
		if target.m13RawCommand != "" {
			t.Fatalf("[%s] m13RawCommand retained in task_terminal: %q", name, target.m13RawCommand)
		}
		if target.m13ReplyCtx.Present || len(target.m13ReplyCtx.Candidates) != 0 {
			t.Fatalf("[%s] m13ReplyCtx retained in task_terminal: %+v", name, target.m13ReplyCtx)
		}
		if len(target.m13ReplyDocs) != 0 {
			t.Fatalf("[%s] m13ReplyDocs retained in task_terminal: len=%d", name, len(target.m13ReplyDocs))
		}
		if target.m13Selection.SourceKind != "" || target.m13Selection.SourceRef != "" {
			t.Fatalf("[%s] m13Selection retained in task_terminal: %+v", name, target.m13Selection)
		}
		if len(target.m13StepItems) != 0 || len(target.m13StepItemByKey) != 0 || len(target.m13SelectedKeys) != 0 || len(target.m13StepHistory) != 0 {
			t.Fatalf("[%s] step candidate maps retained in task_terminal", name)
		}
		if target.m13ConfirmLogicalKey != "" {
			t.Fatalf("[%s] m13ConfirmLogicalKey retained in task_terminal", name)
		}
		// Verify provenance & task viewing state IS preserved!
		if target.m13TaskID == "" || target.m13TaskSnapshotRef == "" || len(target.m13TaskIndexMap) == 0 {
			t.Fatalf("[%s] task provenance unexpectedly cleared: id=%q ref=%q idx=%d",
				name, target.m13TaskID, target.m13TaskSnapshotRef, len(target.m13TaskIndexMap))
		}
		return panelID
	}

	// 1. Private-rule task (`/ping?s=beA probe`)
	_ = runAndInspect("private_rule", m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA probe"), 5)

	// 2. Reply-document task (`/ping?s=beA × HK`)
	docPanelID := runAndInspect("reply_doc", m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
		FileID: "doc_r02", FileName: "r02.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
	}), 3)

	// 3. Clicking [重新查看文字结果] AFTER draft sensitive inputs are cleared still renders proven 1-based original indices with 0 new dials!
	dialsBefore := h.beA.dials.Load()
	h.botHTTP.mu.Lock()
	sentBefore := len(h.botHTTP.sent)
	h.botHTTP.mu.Unlock()
	_, termMk := h.botHTTP.lastPanel(docPanelID)
	viewBtn := m13FindBtn(t, termMk, "重新查看文字结果")
	h.waitButtonReady(t, docPanelID, viewBtn)
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r02_view", m13TestAdminUID, m13TestAdminUID, docPanelID, viewBtn))
	h.botHTTP.waitFor(t, "re-view text result with proven original index", 4*time.Second, func() bool {
		for i := sentBefore; i < len(h.botHTTP.sent); i++ {
			if strings.Contains(h.botHTTP.sent[i].Text, "KoiGo · beA") && strings.Contains(h.botHTTP.sent[i].Text, "原序号") {
				return true
			}
		}
		return false
	})
	if h.beA.dials.Load() != dialsBefore {
		t.Fatalf("re-view triggered unexpected backend dial: %d -> %d", dialsBefore, h.beA.dials.Load())
	}
	t.Logf("[M13-R02] task_terminal memory audit (private_rule + reply_doc): preparedPlan=nil active=0 rawCmd='' replyCandidates=0 replyDocs=0 selection={} stepItems=0; re-view dials_added=0")
}

// TestM13_R03_UnifiedPanelRateLimitAndProgressCoalescing verifies M13-R03:
//   - Subtest A: First task_active edit receives HTTP 429 retry_after=2 -> ZERO edits during the 2s
//     window (neither auto progress nor terminal bypasses 429), ONE terminal edit AFTER >= 2s, and
//     ZERO duplicate terminal edits afterward!
//   - Subtest B: Default 3s progress_min_interval with NO 429 -> zero back-to-back "正在测速" edits
//     within 3s (eliminates 1.645ms double progress edit).
func TestM13_R03_UnifiedPanelRateLimitAndProgressCoalescing(t *testing.T) {
	t.Run("first_task_edit_429_unified_deadline_and_no_duplicate_terminal", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 20 * time.Millisecond,
			nodeDelayA:       30 * time.Millisecond,
		})
		h.botHTTP.registerFile("doc_r03a", "documents/r03a.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
			FileID: "doc_r03a", FileName: "r03a.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r03a confirm page", 4*time.Second, func() bool {
			if len(h.botHTTP.sent) == 0 {
				return false
			}
			txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
			return strings.Contains(txt, "预计：3 节点单元")
		})
		h.botHTTP.mu.Lock()
		panelID := h.botHTTP.sent[0].MessageID
		h.botHTTP.mu.Unlock()
		_, mk := h.botHTTP.lastPanel(panelID)

		// Inject HTTP 429 retry_after=2 on the VERY FIRST task_active edit right after Confirm!
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)
		h.botHTTP.enqueueEdit429(2)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r03a_conf", m13TestAdminUID, m13TestAdminUID, panelID, confBtn))

		// Wait until terminal summary edit succeeds (after the 2s 429 window) plus extra 600ms margin
		// to guarantee NO stale retry fires a second terminal edit!
		h.botHTTP.waitFor(t, "r03a terminal summary after 429 wait", 6*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "【测速任务已完成】")
		})
		time.Sleep(600 * time.Millisecond)

		h.botHTTP.mu.Lock()
		var t429 time.Time
		var after429Edits []m13HTTPBotAudit
		for _, c := range h.botHTTP.calls {
			if c.Method != "editMessageText" || c.MessageID != panelID {
				continue
			}
			if c.HTTPStatus == http.StatusTooManyRequests && t429.IsZero() {
				t429 = c.At
				continue
			}
			if !t429.IsZero() {
				after429Edits = append(after429Edits, c)
			}
		}
		h.botHTTP.mu.Unlock()

		if t429.IsZero() {
			t.Fatalf("expected HTTP 429 edit call on panel %d", panelID)
		}
		if len(after429Edits) != 1 {
			t.Fatalf("expected strictly 1 edit after 429 (single terminal summary, 0 early bypasses, 0 stale duplicates), got %d: %+v",
				len(after429Edits), after429Edits)
		}
		gap := after429Edits[0].At.Sub(t429)
		if gap < 1900*time.Millisecond {
			t.Fatalf("edit bypassed explicit 429 retry_after=2s! gap=%s text=%q", gap, after429Edits[0].Text)
		}
		if !strings.Contains(after429Edits[0].Text, "【测速任务已完成】") {
			t.Fatalf("expected terminal summary after 429 wait, got %q", after429Edits[0].Text)
		}
		// Verify SQLite delivery & quota reconciliation.
		subj, _ := h.tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, _ := h.st.ListTasks(context.Background(), subj.OwnerID, 10, false, 0, "")
		costSum, _ := h.st.GetTaskCostSummary(context.Background(), subj.OwnerID, tasks[0].ID)
		if costSum.SettledNodeUnits != 3 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		dels, _ := h.st.ListTelegramResultDeliveriesForTask(context.Background(), h.svc.BotKeyHash(), subj.OwnerID, tasks[0].ID)
		var sumStatus string
		for _, d := range dels {
			if d.BackendID == "" && d.PageIndex == 0 {
				sumStatus = d.DeliveryStatus
			}
		}
		t.Logf("[M13-R03A] first_edit_429(retry_after=2s): post_429_edits=%d gap=%s summary_delivery=%s settled=%d/%d reserved=%d/%d",
			len(after429Edits), gap.Round(time.Millisecond), sumStatus,
			costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("default_3s_progress_interval_no_back_to_back_edits", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second, // formal default 3s!
			nodeDelayA:       120 * time.Millisecond,
		})
		h.botHTTP.registerFile("doc_r03b", "documents/r03b.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
			FileID: "doc_r03b", FileName: "r03b.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r03b confirm page", 4*time.Second, func() bool {
			if len(h.botHTTP.sent) == 0 {
				return false
			}
			txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
			return strings.Contains(txt, "预计：3 节点单元")
		})
		h.botHTTP.mu.Lock()
		panelID := h.botHTTP.sent[0].MessageID
		h.botHTTP.mu.Unlock()
		_, mk := h.botHTTP.lastPanel(panelID)
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r03b_conf", m13TestAdminUID, m13TestAdminUID, panelID, confBtn))

		h.botHTTP.waitFor(t, "r03b terminal summary", 5*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "【测速任务已完成】")
		})

		h.botHTTP.mu.Lock()
		var progressEdits []m13HTTPBotAudit
		for _, ed := range h.botHTTP.edits {
			if ed.MessageID == panelID && strings.Contains(ed.Text, "正在测速") {
				progressEdits = append(progressEdits, ed)
			}
		}
		h.botHTTP.mu.Unlock()
		if len(progressEdits) > 1 {
			for i := 1; i < len(progressEdits); i++ {
				if gap := progressEdits[i].At.Sub(progressEdits[i-1].At); gap < 2900*time.Millisecond {
					t.Fatalf("back-to-back progress edits violated 3s progress_min_interval: gap=%s (edits=%d)", gap, len(progressEdits))
				}
			}
		}
		t.Logf("[M13-R03B] default_3s_interval: progress_edits_in_window=%d (0 violations < 3s)", len(progressEdits))
	})
}

// TestM13_R04_RemoteQueueSemanticsAndStaleClear verifies M13-R04:
// - Backend sends Queuing=2 -> panel displays real persisted queuing count ("远端排队 2"), never invented local rank
// - Once backend begins processing slots (beA 2/3) -> stale remote queue hint is cleared ("beA 2/3 运行中", NO "远端排队")!
func TestM13_R04_RemoteQueueSemanticsAndStaleClear(t *testing.T) {
	afterQueue := make(chan struct{})
	afterSlot1 := make(chan struct{})
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
		progressInterval: 20 * time.Millisecond,
		emitQueueA:       2,
		afterQueueA:      afterQueue,
		afterSlot1A:      afterSlot1,
	})
	defer func() {
		select {
		case <-afterQueue:
		default:
			close(afterQueue)
		}
		select {
		case <-afterSlot1:
		default:
			close(afterSlot1)
		}
	}()

	h.botHTTP.registerFile("doc_r04", "documents/r04.yaml", []byte(m13SyntheticNodesYAML))
	h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
		FileID: "doc_r04", FileName: "r04.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botHTTP.waitFor(t, "r04 confirm page", 4*time.Second, func() bool {
		if len(h.botHTTP.sent) == 0 {
			return false
		}
		txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
		return strings.Contains(txt, "预计：3 节点单元")
	})
	h.botHTTP.mu.Lock()
	panelID := h.botHTTP.sent[0].MessageID
	h.botHTTP.mu.Unlock()
	_, mk := h.botHTTP.lastPanel(panelID)
	confBtn := m13FindBtn(t, mk, "确认测速")
	h.waitButtonReady(t, panelID, confBtn)
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r04_conf", m13TestAdminUID, m13TestAdminUID, panelID, confBtn))

	// Phase 1: Wait for backend to emit Queuing=2 and panel to show real persisted `远端排队 2`!
	<-h.beA.reachedQueue
	h.botHTTP.waitFor(t, "panel showing 远端排队 2", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "远端排队 2")
	})
	txtQueue, _ := h.botHTTP.lastPanel(panelID)
	if strings.Contains(txtQueue, "前面还有") {
		t.Fatalf("fabricated local queue rank appeared:\n%s", txtQueue)
	}

	// Phase 2: Release queue gate -> backend emits slots 0 & 1 (2/3) and pauses on afterSlot1.
	// Panel MUST show `beA 2/3 运行中` WITHOUT stale `远端排队`!
	close(afterQueue)
	<-h.beA.reachedSlot1
	h.botHTTP.waitFor(t, "panel showing beA 2/3 without stale queue", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "beA 2/3")
	})
	txtRunning, _ := h.botHTTP.lastPanel(panelID)
	if strings.Contains(txtRunning, "远端排队") {
		t.Fatalf("stale remote queue notice persisted after slots started running:\n%s", txtRunning)
	}

	// Phase 3: Release slot 1 gate -> finishes cleanly!
	close(afterSlot1)
	h.botHTTP.waitFor(t, "r04 terminal", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "【测速任务已完成】")
	})
	t.Logf("[M13-R04] phase1_queue_text_ok=true(远端排队 2) phase2_running_cleared_queue=true(beA 2/3 运行中)")
}

// TestM13_R05_RevokeSuppressedNeverAutoRedelivered verifies M13-R05 (Priority):
//  1. Exact Astra counterexample: revocable User B, 5-node YAML `/ping?s=beA ×`, first task_active
//     edit gets HTTP 429 retry_after=2, pause after slot 0, revoke `use`, release backend -> DB
//     records `suppressed`, re-grant BEFORE the 2s deadline -> wait past 2.6s -> ZERO automatic
//     terminal summary edit/send, DB stays `suppressed`, sent=0!
//  2. Independent contract verification (NOT relying on R03 timing): directly trigger generic panel
//     retry (`schedulePanelEditRetry`), `tryEditPanelOnce`, `finalizeAndDeliverTask`, and active
//     panel `[刷新]` while DB is `suppressed` and User B is re-granted -> STILL ZERO auto-delivery!
//  3. Explicit User B `/status` + `[查看已持久化结果]` succeeds with 0 new backend dials!
func TestM13_R05_RevokeSuppressedNeverAutoRedelivered(t *testing.T) {
	afterSlot0 := make(chan struct{})
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
		progressInterval: 20 * time.Millisecond,
		afterSlot0A:      afterSlot0,
	})
	defer func() {
		select {
		case <-afterSlot0:
		default:
			close(afterSlot0)
		}
	}()
	ctx := context.Background()

	h.botHTTP.registerFile("doc_r05", "documents/r05.yaml", []byte(m13SyntheticNodesYAML))
	h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
		FileID: "doc_r05", FileName: "r05.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botHTTP.waitFor(t, "r05 confirm page", 4*time.Second, func() bool {
		if len(h.botHTTP.sent) == 0 {
			return false
		}
		txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
		return strings.Contains(txt, "预计：5 节点单元")
	})
	h.botHTTP.mu.Lock()
	panelID := h.botHTTP.sent[0].MessageID
	h.botHTTP.mu.Unlock()
	_, mk := h.botHTTP.lastPanel(panelID)

	// Enqueue HTTP 429 retry_after=2 on first task_active edit, then User B clicks Confirm!
	confBtn := m13FindBtn(t, mk, "确认测速")
	h.waitButtonReady(t, panelID, confBtn)
	h.botHTTP.enqueueEdit429(2)
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r05_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))

	// Wait until backend completes slot 0 and pauses on afterSlot0.
	<-h.beA.reachedSlot0

	// Revoke User B's `use` grant while backend is paused!
	stNow, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID:         "test-admin",
		IdempotencyKey:   "r05_revoke_userb",
		TelegramUID:      m13TestUserBUID,
		Permission:       store.PermissionUse,
		Enabled:          false,
		ExpectedRevision: stNow.Revision,
		Now:              time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Release backend so task finishes cleanly in SQLite!
	close(afterSlot0)

	// Wait until SQLite `telegram_result_deliveries` records `suppressed` for the task summary!
	ownerIDB := stNow.OwnerNamespaceID
	var taskID string
	h.botHTTP.waitFor(t, "SQLite delivery marked suppressed", 5*time.Second, func() bool {
		tasks, _, _, _, lErr := h.st.ListTasks(ctx, ownerIDB, 10, false, 0, "")
		if lErr != nil || len(tasks) == 0 {
			return false
		}
		taskID = tasks[0].ID
		dels, dErr := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), ownerIDB, taskID)
		if dErr != nil {
			return false
		}
		for _, d := range dels {
			if d.BackendID == "" && d.PageIndex == 0 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
				return true
			}
		}
		return false
	})

	// BEFORE the 2s rate-limit deadline expires, RE-GRANT User B's `use` permission!
	stRevoked, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID:         "test-admin",
		IdempotencyKey:   "r05_regrant_userb",
		TelegramUID:      m13TestUserBUID,
		Permission:       store.PermissionUse,
		Enabled:          true,
		ExpectedRevision: stRevoked.Revision,
		Now:              time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Wait WELL PAST the original 2s retry_after window without User B clicking anything!
	time.Sleep(2400 * time.Millisecond)

	assertZeroAutoTerminal := func(stage string) {
		t.Helper()
		h.botHTTP.mu.Lock()
		for _, ed := range h.botHTTP.edits {
			if ed.MessageID == panelID && strings.Contains(ed.Text, "【测速任务已完成】") {
				h.botHTTP.mu.Unlock()
				t.Fatalf("[%s] suppressed terminal summary was AUTO-DELIVERED via editMessageText:\n%s", stage, ed.Text)
			}
		}
		for _, s := range h.botHTTP.sent {
			if strings.Contains(s.Text, "KoiGo · beA") {
				h.botHTTP.mu.Unlock()
				t.Fatalf("[%s] suppressed result detail was AUTO-DELIVERED via sendMessage:\n%s", stage, s.Text)
			}
		}
		h.botHTTP.mu.Unlock()

		dels, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), ownerIDB, taskID)
		if err != nil {
			t.Fatal(err)
		}
		var supCount, sentCount int
		for _, d := range dels {
			if d.DeliveryStatus == store.TelegramDeliverySuppressed {
				supCount++
			}
			if d.DeliveryStatus == store.TelegramDeliverySent {
				sentCount++
			}
		}
		if supCount == 0 || sentCount != 0 {
			t.Fatalf("[%s] expected suppressed>=1 and sent==0 in DB, got sup=%d sent=%d (%+v)", stage, supCount, sentCount, dels)
		}
	}

	assertZeroAutoTerminal("after_2s_rate_limit_window_regrant")

	// Independent M13-R05 contract verification (does NOT rely on R03 timing!):
	// Locate panelSession, reset in-memory flags to simulate stale/unaware retry paths, and
	// directly invoke schedulePanelEditRetry, tryEditPanelOnce, and finalizeAndDeliverTask!
	var ps *panelSession
	h.svc.sessions.mu.RLock()
	for _, cand := range h.svc.sessions.sessions {
		cand.mu.Lock()
		match := cand.panelMessageID == panelID
		cand.mu.Unlock()
		if match {
			ps = cand
			break
		}
	}
	h.svc.sessions.mu.RUnlock()
	if ps == nil {
		t.Fatalf("panelSession not found for panelID=%d", panelID)
	}

	// Simulate an independent stale retry attempt even if in-memory latch were absent (DB truth MUST still block!)
	ps.mu.Lock()
	ps.m13TaskDeliverySuppressed = false
	ps.m13TaskTerminalDelivered = false
	ps.m13TaskTerminal = false
	ps.deliveredRev = 0
	curRev := ps.rev
	ps.mu.Unlock()

	h.svc.schedulePanelEditRetry(ps, 15*time.Millisecond)
	_ = h.svc.tryEditPanelOnce(ps, curRev, "【测速任务已完成】stale-bypass-attempt", nil)
	h.svc.finalizeAndDeliverTask(ps, ownerIDB, taskID)
	time.Sleep(150 * time.Millisecond)

	assertZeroAutoTerminal("after_direct_retry_and_terminal_refresh_probes")

	// Verify explicit User B `/status` + `[查看已持久化结果]` works AFTER re-grant with 0 new backend dials!
	dialsBefore := h.beA.dials.Load()
	h.botHTTP.mu.Lock()
	sentBefore := len(h.botHTTP.sent)
	h.botHTTP.mu.Unlock()
	h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
	h.botHTTP.waitFor(t, "User B /status panel", 3*time.Second, func() bool {
		return len(h.botHTTP.sent) > sentBefore
	})
	h.botHTTP.mu.Lock()
	stRec := h.botHTTP.sent[len(h.botHTTP.sent)-1]
	h.botHTTP.mu.Unlock()
	viewBtn := m13FindBtn(t, stRec.ReplyMarkup, "查看已持久化结果")
	h.waitButtonReady(t, stRec.MessageID, viewBtn)
	h.botHTTP.mu.Lock()
	sentBeforeView := len(h.botHTTP.sent)
	h.botHTTP.mu.Unlock()
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r05_explicit_view", m13TestUserBUID, m13TestUserBUID, stRec.MessageID, viewBtn))
	h.botHTTP.waitFor(t, "User B explicit persisted result", 4*time.Second, func() bool {
		for i := sentBeforeView; i < len(h.botHTTP.sent); i++ {
			if strings.Contains(h.botHTTP.sent[i].Text, "KoiGo · beA") {
				return true
			}
		}
		return false
	})
	if h.beA.dials.Load() != dialsBefore {
		t.Fatalf("explicit /status view re-executed test! dials=%d", h.beA.dials.Load())
	}
	// Verify quota ledger settled 5/0, reserved 0/0!
	costSum, err := h.st.GetTaskCostSummary(ctx, ownerIDB, taskID)
	if err != nil || costSum.SettledNodeUnits != 5 || costSum.SettledWorkUnits != 0 || costSum.ReservedNodeUnits != 0 {
		t.Fatalf("unexpected quota summary: %+v err=%v", costSum, err)
	}
	t.Logf("[M13-R05] 429(2s)+revoke+regrant_before_deadline + direct_retry_probes: auto_terminal_edits=0 db_panel_status=suppressed db_sent=0; explicit_/status_view_added_dials=0 settled=%d/%d reserved=%d/%d",
		costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
}

// TestM13_R06_StatusRefreshRateLimitPreservesVisibleButtonsAndRecovers verifies M13-R06:
// - First `/status` refresh edit receives HTTP 429 retry_after=1:
//  1. Callback answer is honest ("正在刷新任务列表…"), NOT prematurely "已刷新"
//  2. Visible rev=1 buttons REMAIN VALID during the 429 backoff (clicking [查看已持久化结果] works!)
//  3. Automatic retry fires AFTER >= 1s (HTTP 200) and upgrades panel to rev=2
//  4. Clicking rev=2 button works, while stale rev=1 button is now rejected as expired
//
// - Subtest B: Revoking user's `use` grant during `/status` 429 retry suppresses the retry edit!
func TestM13_R06_StatusRefreshRateLimitPreservesVisibleButtonsAndRecovers(t *testing.T) {
	t.Run("refresh_429_preserves_visible_buttons_and_recovers", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 20 * time.Millisecond})
		h.botHTTP.registerFile("doc_r06", "documents/r06.yaml", []byte(m13SyntheticNodesYAML))

		// Seed 1 persisted succeeded task for Admin.
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
			FileID: "doc_r06", FileName: "r06.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r06 confirm", 4*time.Second, func() bool {
			if len(h.botHTTP.sent) == 0 {
				return false
			}
			txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
			return strings.Contains(txt, "预计：3 节点单元")
		})
		h.botHTTP.mu.Lock()
		taskPanelID := h.botHTTP.sent[0].MessageID
		h.botHTTP.mu.Unlock()
		_, mkTask := h.botHTTP.lastPanel(taskPanelID)
		taskConfBtn := m13FindBtn(t, mkTask, "确认测速")
		h.waitButtonReady(t, taskPanelID, taskConfBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06_task_conf", m13TestAdminUID, m13TestAdminUID, taskPanelID, taskConfBtn))
		h.botHTTP.waitFor(t, "r06 task finished", 5*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(taskPanelID)
			return strings.Contains(txt, "【测速任务已完成】")
		})

		// Open `/status` -> receives rev=1 panel!
		h.botHTTP.mu.Lock()
		sentBeforeSt := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/status"))
		var stMsg m13HTTPBotAudit
		h.botHTTP.waitFor(t, "r06 /status panel", 3*time.Second, func() bool {
			for i := sentBeforeSt; i < len(h.botHTTP.sent); i++ {
				if strings.Contains(h.botHTTP.sent[i].Text, "【本人近期测速任务 · /status】") {
					stMsg = h.botHTTP.sent[i]
					return true
				}
			}
			return false
		})
		stPanelID := stMsg.MessageID
		refBtnRev1 := m13FindBtn(t, stMsg.ReplyMarkup, "刷新列表")
		viewBtnRev1 := m13FindBtn(t, stMsg.ReplyMarkup, "查看已持久化结果")
		h.waitButtonReady(t, stPanelID, refBtnRev1)

		// Inject HTTP 429 retry_after=1 on the first `/status` refresh edit!
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.mu.Lock()
		ansBefore := len(h.botHTTP.answers)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06_ref1", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev1))

		// Wait for BOTH callback answer AND the 429 HTTP call!
		h.botHTTP.waitFor(t, "r06 honest answer & 429 edit", 3*time.Second, func() bool {
			if len(h.botHTTP.answers) <= ansBefore {
				return false
			}
			for _, c := range h.botHTTP.calls {
				if c.Method == "editMessageText" && c.MessageID == stPanelID && c.HTTPStatus == http.StatusTooManyRequests {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		ansText := h.botHTTP.answers[len(h.botHTTP.answers)-1].Text
		h.botHTTP.mu.Unlock()
		if strings.Contains(ansText, "已刷新") {
			t.Fatalf("M13-R06 violation: /status refresh prematurely reported %q before edit succeeded!", ansText)
		}

		// WHILE still inside the 1s 429 wait, click visible rev=1 [查看已持久化结果] -> MUST STILL WORK!
		h.botHTTP.mu.Lock()
		sentBeforeMidView := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06_mid_view", m13TestAdminUID, m13TestAdminUID, stPanelID, viewBtnRev1))
		h.botHTTP.waitFor(t, "visible rev=1 button works during 429 wait", 3*time.Second, func() bool {
			for i := sentBeforeMidView; i < len(h.botHTTP.sent); i++ {
				if strings.Contains(h.botHTTP.sent[i].Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})

		// Wait for automatic post-429 retry edit (HTTP 200) to succeed after ~1s!
		h.botHTTP.waitFor(t, "r06 post-429 /status refresh recovery", 3*time.Second, func() bool {
			for _, ed := range h.botHTTP.edits {
				if ed.MessageID == stPanelID && ed.HTTPStatus == http.StatusOK {
					return true
				}
			}
			return false
		})

		// Verify timing: retry edit occurred >= 950ms after the 429 call!
		h.botHTTP.mu.Lock()
		var t429, t200 time.Time
		var rev2Markup *InlineKeyboardMarkup
		for _, c := range h.botHTTP.calls {
			if c.Method == "editMessageText" && c.MessageID == stPanelID {
				if c.HTTPStatus == http.StatusTooManyRequests && t429.IsZero() {
					t429 = c.At
				} else if c.HTTPStatus == http.StatusOK && t200.IsZero() {
					t200 = c.At
					rev2Markup = c.ReplyMarkup
				}
			}
		}
		h.botHTTP.mu.Unlock()
		if t429.IsZero() || t200.IsZero() || t200.Sub(t429) < 900*time.Millisecond {
			t.Fatalf("unexpected /status 429 retry timing: t429=%v t200=%v gap=%s", t429, t200, t200.Sub(t429))
		}

		// After recovery to rev=2: wait until Service confirms HTTP 200 and commits deliveredRev/deliveredActions
		// (V034-R04), then verify old rev=1 button is rejected as expired and rev=2 button works!
		refBtnRev2 := m13FindBtn(t, rev2Markup, "刷新列表")
		if refBtnRev2 == refBtnRev1 {
			t.Fatalf("expected refreshed /status panel to carry updated revision token")
		}
		h.waitButtonReady(t, stPanelID, refBtnRev2)
		h.botHTTP.mu.Lock()
		ansBeforeOld := len(h.botHTTP.answers)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06_old_rev1", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev1))
		h.botHTTP.waitFor(t, "stale rev=1 rejected after rev=2 delivered", 3*time.Second, func() bool {
			return len(h.botHTTP.answers) > ansBeforeOld
		})
		h.botHTTP.mu.Lock()
		staleAns := h.botHTTP.answers[len(h.botHTTP.answers)-1].Text
		h.botHTTP.mu.Unlock()
		if !strings.Contains(staleAns, "已过期") {
			t.Fatalf("expected stale rev=1 button rejected as expired after rev=2 delivered, got %q", staleAns)
		}

		h.botHTTP.mu.Lock()
		editsBeforeRev2 := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06_ref2", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev2))
		h.botHTTP.waitFor(t, "rev=2 refresh succeeds", 3*time.Second, func() bool {
			return len(h.botHTTP.edits) > editsBeforeRev2
		})
		if h.beA.dials.Load() != 1 {
			t.Fatalf("/status refreshes must never re-execute backend tests: dials=%d", h.beA.dials.Load())
		}
		t.Logf("[M13-R06A] first_refresh_429(retry_after=1s): initial_answer=%q mid_429_rev1_view_ok=true retry_200_gap=%s rev2_refresh_ok=true stale_rev1_rejected=true dials=%d",
			ansText, t200.Sub(t429).Round(time.Millisecond), h.beA.dials.Load())
	})

	t.Run("refresh_429_revoked_during_backoff_suppresses_retry", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 20 * time.Millisecond})
		ctx := context.Background()

		// User B opens `/status` (empty task list, rev=1 with [刷新列表]).
		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "User B /status panel", 3*time.Second, func() bool { return len(h.botHTTP.sent) >= 1 })
		h.botHTTP.mu.Lock()
		stMsg := h.botHTTP.sent[0]
		h.botHTTP.mu.Unlock()
		refBtn := m13FindBtn(t, stMsg.ReplyMarkup, "刷新列表")
		h.waitButtonReady(t, stMsg.MessageID, refBtn)

		// Inject 429 retry_after=1 on User B's refresh, then revoke User B's `use` grant during the 1s wait!
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r06b_ref", m13TestUserBUID, m13TestUserBUID, stMsg.MessageID, refBtn))
		h.botHTTP.waitFor(t, "r06b 429 recorded", 3*time.Second, func() bool {
			for _, c := range h.botHTTP.calls {
				if c.Method == "editMessageText" && c.MessageID == stMsg.MessageID && c.HTTPStatus == http.StatusTooManyRequests {
					return true
				}
			}
			return false
		})
		stNow, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "test-admin",
			IdempotencyKey:   "r06b_revoke_userb",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: stNow.Revision,
			Now:              time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		// Wait past the 1s retry_after window -> ZERO post-revocation edits!
		time.Sleep(1300 * time.Millisecond)
		h.botHTTP.mu.Lock()
		editSuccessCount := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		if editSuccessCount != 0 {
			t.Fatalf("revoked User B /status retry still edited panel (%d edits)!", editSuccessCount)
		}
	})
}
