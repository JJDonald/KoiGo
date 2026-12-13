package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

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

// Note: m13_acceptance_test.go lives in package telegram so it can wire deterministic
// in-process race hooks (testBeforeAdmit / testBeforeResultPage) while driving real
// HTTP Bot API requests against a local loopback fake Telegram server, real loopback
// Miaospeed WebSocket backends with signature verification, and real isolated SQLite.

const (
	m13TestBotID    int64 = 900000001
	m13TestAdminUID int64 = 9007199254740993
	m13TestUserBUID int64 = 9007199254740995
	m13TestGuestUID int64 = 9007199254740997
	m13TestGroupID  int64 = -100900719925474
	m13TestBotToken       = "900000001:SYNTH_M13_TEST_BOT_TOKEN_SECRET"
)

const m13SyntheticNodesYAML = `proxies:
  - name: "HK Relay"
    type: ss
    server: hk1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-pass-1
  - name: "US Trial"
    type: ss
    server: us1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-pass-2
  - name: "HK Relay"
    type: ss
    server: hk2.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-pass-3
  - name: "JP Expired"
    type: ss
    server: jp1.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-pass-4
  - name: "HK Direct"
    type: ss
    server: hk3.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: synth-pass-5
`

// m13FakeBotAPI is a minimal loopback-HTTP-free or HTTP-backed fake Bot API client for fast
// deterministic package-telegram A18-A21 testing that implements FileBotAPI and audits every call.
type m13FakeBotAPI struct {
	mu                sync.Mutex
	me                User
	webhook           WebhookInfo
	updatesCh         chan []Update
	nextMsgID         int64
	sentMessages      []SendMessageParams
	sentMsgIDs        []int64
	editedMessages    []EditMessageTextParams
	answeredCallbacks []AnswerCallbackQueryParams
	filesByID         map[string]TelegramFile
	fileDataByPath    map[string][]byte
	getFileCalls      atomic.Int64
	downloadFileCalls atomic.Int64
	sendFaults        []error
	editFaults        []error
	editDelay         time.Duration
	maxCallbackBytes  int
	notifyCh          chan struct{}
}

func newM13FakeBotAPI() *m13FakeBotAPI {
	return &m13FakeBotAPI{
		me:             User{ID: m13TestBotID, IsBot: true, FirstName: "M13SynthBot", Username: "koigo_m13_test_bot"},
		updatesCh:      make(chan []Update, 128),
		nextMsgID:      2000,
		filesByID:      make(map[string]TelegramFile),
		fileDataByPath: make(map[string][]byte),
		notifyCh:       make(chan struct{}),
	}
}

func (f *m13FakeBotAPI) broadcastLocked() {
	close(f.notifyCh)
	f.notifyCh = make(chan struct{})
}

func (f *m13FakeBotAPI) push(updates ...Update) {
	f.updatesCh <- updates
}

func (f *m13FakeBotAPI) registerFile(fileID, path string, content []byte, reportedSize int64) {
	f.mu.Lock()
	f.filesByID[fileID] = TelegramFile{
		FileID:       fileID,
		FileUniqueID: "uniq_" + fileID,
		FileSize:     reportedSize,
		FilePath:     path,
	}
	f.fileDataByPath[path] = append([]byte(nil), content...)
	f.mu.Unlock()
}

func (f *m13FakeBotAPI) removeFile(fileID string) {
	f.mu.Lock()
	if tf, ok := f.filesByID[fileID]; ok {
		delete(f.filesByID, fileID)
		delete(f.fileDataByPath, tf.FilePath)
	}
	f.mu.Unlock()
}

func (f *m13FakeBotAPI) enqueueSendFault(err error) {
	f.mu.Lock()
	f.sendFaults = append(f.sendFaults, err)
	f.mu.Unlock()
}

func (f *m13FakeBotAPI) enqueueEditFault(err error) {
	f.mu.Lock()
	f.editFaults = append(f.editFaults, err)
	f.mu.Unlock()
}

func (f *m13FakeBotAPI) GetMe(context.Context) (User, error) {
	return f.me, nil
}

func (f *m13FakeBotAPI) GetWebhookInfo(context.Context) (WebhookInfo, error) {
	return f.webhook, nil
}

func (f *m13FakeBotAPI) GetUpdates(ctx context.Context, _ GetUpdatesParams) ([]Update, error) {
	select {
	case batch := <-f.updatesCh:
		return batch, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *m13FakeBotAPI) recordMarkupLocked(m *InlineKeyboardMarkup) {
	if m == nil {
		return
	}
	for _, row := range m.InlineKeyboard {
		for _, btn := range row {
			if len(btn.CallbackData) > f.maxCallbackBytes {
				f.maxCallbackBytes = len(btn.CallbackData)
			}
		}
	}
}

func (f *m13FakeBotAPI) SendMessage(ctx context.Context, params SendMessageParams) (Message, error) {
	if ctx.Err() != nil {
		return Message{}, ctx.Err()
	}
	f.mu.Lock()
	f.recordMarkupLocked(params.ReplyMarkup)
	if len(f.sendFaults) > 0 {
		err := f.sendFaults[0]
		f.sendFaults = f.sendFaults[1:]
		f.broadcastLocked()
		f.mu.Unlock()
		return Message{}, err
	}
	f.nextMsgID++
	msgID := f.nextMsgID
	f.sentMessages = append(f.sentMessages, params)
	f.sentMsgIDs = append(f.sentMsgIDs, msgID)
	f.broadcastLocked()
	f.mu.Unlock()
	return Message{
		MessageID:       msgID,
		MessageThreadID: params.MessageThreadID,
		From:            &f.me,
		Date:            time.Now().Unix(),
		Chat:            Chat{ID: params.ChatID, Type: "private"},
		Text:            params.Text,
		ReplyMarkup:     params.ReplyMarkup,
	}, nil
}

func (f *m13FakeBotAPI) EditMessageText(ctx context.Context, params EditMessageTextParams) (Message, error) {
	f.mu.Lock()
	delay := f.editDelay
	f.recordMarkupLocked(params.ReplyMarkup)
	var fault error
	if len(f.editFaults) > 0 {
		fault = f.editFaults[0]
		f.editFaults = f.editFaults[1:]
	}
	f.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return Message{}, ctx.Err()
		}
	}
	if fault != nil {
		f.mu.Lock()
		f.broadcastLocked()
		f.mu.Unlock()
		return Message{}, fault
	}
	f.mu.Lock()
	f.editedMessages = append(f.editedMessages, params)
	f.broadcastLocked()
	f.mu.Unlock()
	return Message{
		MessageID:   params.MessageID,
		From:        &f.me,
		Date:        time.Now().Unix(),
		Chat:        Chat{ID: params.ChatID, Type: "private"},
		Text:        params.Text,
		ReplyMarkup: params.ReplyMarkup,
	}, nil
}

func (f *m13FakeBotAPI) AnswerCallbackQuery(_ context.Context, params AnswerCallbackQueryParams) error {
	f.mu.Lock()
	f.answeredCallbacks = append(f.answeredCallbacks, params)
	f.broadcastLocked()
	f.mu.Unlock()
	return nil
}

func (f *m13FakeBotAPI) GetFile(ctx context.Context, fileID string) (TelegramFile, error) {
	if ctx.Err() != nil {
		return TelegramFile{}, ctx.Err()
	}
	f.getFileCalls.Add(1)
	f.mu.Lock()
	tf, ok := f.filesByID[fileID]
	f.broadcastLocked()
	f.mu.Unlock()
	if !ok {
		return TelegramFile{}, &APIError{
			Method:               "getFile",
			HTTPStatus:           400,
			ErrorCode:            400,
			Description:          "Bad Request: invalid file_id",
			FromTelegramEnvelope: true,
		}
	}
	return tf, nil
}

func (f *m13FakeBotAPI) DownloadFile(ctx context.Context, filePath string, maxBytes int64) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	f.downloadFileCalls.Add(1)
	f.mu.Lock()
	data, ok := f.fileDataByPath[filePath]
	f.broadcastLocked()
	f.mu.Unlock()
	if !ok {
		return nil, &APIError{Method: "downloadFile", HTTPStatus: 404, ErrorCode: 404, Description: "not found"}
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return append([]byte(nil), data...), nil
}

func (f *m13FakeBotAPI) waitFor(t *testing.T, desc string, timeout time.Duration, pred func() bool) {
	t.Helper()
	deadline := time.After(timeout)
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		f.mu.Lock()
		ok := pred()
		ch := f.notifyCh
		f.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-ch:
		case <-tick.C:
		case <-deadline:
			f.mu.Lock()
			sCnt, eCnt, aCnt := len(f.sentMessages), len(f.editedMessages), len(f.answeredCallbacks)
			lastSent := ""
			if sCnt > 0 {
				lastSent = f.sentMessages[sCnt-1].Text
			}
			lastEdit := ""
			if eCnt > 0 {
				lastEdit = f.editedMessages[eCnt-1].Text
			}
			f.mu.Unlock()
			t.Fatalf("timed out waiting for %s (sent=%d edited=%d answered=%d lastSent=%q lastEdit=%q)", desc, sCnt, eCnt, aCnt, lastSent, lastEdit)
		}
	}
}

func (f *m13FakeBotAPI) lastPanelMarkupAndIDLocked(panelMsgID int64) (string, *InlineKeyboardMarkup) {
	for i := len(f.editedMessages) - 1; i >= 0; i-- {
		if f.editedMessages[i].MessageID == panelMsgID {
			return f.editedMessages[i].Text, f.editedMessages[i].ReplyMarkup
		}
	}
	for i := len(f.sentMsgIDs) - 1; i >= 0; i-- {
		if f.sentMsgIDs[i] == panelMsgID {
			return f.sentMessages[i].Text, f.sentMessages[i].ReplyMarkup
		}
	}
	return "", nil
}

func (f *m13FakeBotAPI) lastPanelMarkupAndID(panelMsgID int64) (string, *InlineKeyboardMarkup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastPanelMarkupAndIDLocked(panelMsgID)
}

func (f *m13FakeBotAPI) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sentMessages)
}

func (f *m13FakeBotAPI) editedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.editedMessages)
}

func (f *m13FakeBotAPI) answeredCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.answeredCallbacks)
}

func (f *m13FakeBotAPI) lastSentMsgID() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sentMsgIDs) == 0 {
		return 0
	}
	return f.sentMsgIDs[len(f.sentMsgIDs)-1]
}

func (f *m13FakeBotAPI) lastSentText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sentMessages) == 0 {
		return ""
	}
	return f.sentMessages[len(f.sentMessages)-1].Text
}

func (f *m13FakeBotAPI) lastAnswerText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.answeredCallbacks) == 0 {
		return ""
	}
	return f.answeredCallbacks[len(f.answeredCallbacks)-1].Text
}

// m13CountableSourceReader wraps a real *importer.Service for local YAML parsing & T07 validation,
// while intercepting HTTPS/Subconverter calls cleanly with exact call counters & optional delay.
type m13CountableSourceReader struct {
	imp          *importer.Service
	subBodyByURL map[string][]byte
	defaultBody  []byte
	fetchDelay   time.Duration
	onFetchHTTPS func(rawURL string)
	subFetches   atomic.Int64
	cvtFetches   atomic.Int64
	subStoreCnt  atomic.Int64
	maxBytes     int64
}

func (r *m13CountableSourceReader) FetchHTTPS(ctx context.Context, p *access.Principal, rawURL string, hardMax int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchHTTPSSnapshot(ctx, p, rawURL, hardMax)
	return snap.Nodes, err
}

func (r *m13CountableSourceReader) FetchHTTPSSnapshot(ctx context.Context, _ *access.Principal, rawURL string, hardMax int) (importer.ImportedSnapshot, error) {
	r.subFetches.Add(1)
	if r.onFetchHTTPS != nil {
		r.onFetchHTTPS(rawURL)
	}
	if r.fetchDelay > 0 {
		select {
		case <-time.After(r.fetchDelay):
		case <-ctx.Done():
			return importer.ImportedSnapshot{}, ctx.Err()
		}
	}
	body, ok := r.subBodyByURL[rawURL]
	if !ok {
		if len(r.defaultBody) > 0 {
			body = r.defaultBody
		} else {
			body = []byte(m13SyntheticNodesYAML)
		}
	}
	return r.imp.ParseAndValidateDocumentSnapshot(body, hardMax)
}

func (r *m13CountableSourceReader) FetchConvertedHTTPS(ctx context.Context, p *access.Principal, pol importer.SubconverterPolicy, ownerID string, isPriv bool, rawURL, rendered string, hardMax int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchConvertedHTTPSSnapshot(ctx, p, pol, ownerID, isPriv, rawURL, rendered, hardMax)
	return snap.Nodes, err
}

func (r *m13CountableSourceReader) FetchConvertedHTTPSSnapshot(ctx context.Context, _ *access.Principal, pol importer.SubconverterPolicy, ownerID string, isPriv bool, rawURL, _ string, hardMax int) (importer.ImportedSnapshot, error) {
	if _, err := importer.AuthorizeConversion(pol, ownerID, isPriv, rawURL); err != nil {
		return importer.ImportedSnapshot{}, err
	}
	r.cvtFetches.Add(1)
	return r.imp.ParseAndValidateDocumentSnapshot([]byte(m13SyntheticNodesYAML), hardMax)
}

func (r *m13CountableSourceReader) FetchSubStore(ctx context.Context, p *access.Principal, resID string, hardMax int) ([]miaospeed.RequestNode, error) {
	snap, err := r.FetchSubStoreSnapshot(ctx, p, resID, hardMax)
	return snap.Nodes, err
}

func (r *m13CountableSourceReader) FetchSubStoreSnapshot(_ context.Context, _ *access.Principal, _ string, hardMax int) (importer.ImportedSnapshot, error) {
	r.subStoreCnt.Add(1)
	return r.imp.ParseAndValidateDocumentSnapshot([]byte(m13SyntheticNodesYAML), hardMax)
}

func (r *m13CountableSourceReader) ValidateDocument(body []byte, hardMax int) ([]miaospeed.RequestNode, error) {
	return r.imp.ParseAndValidateDocument(body, hardMax)
}

func (r *m13CountableSourceReader) ValidateDocumentSnapshot(body []byte, hardMax int) (importer.ImportedSnapshot, error) {
	return r.imp.ParseAndValidateDocumentSnapshot(body, hardMax)
}

func (r *m13CountableSourceReader) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMax int) ([]miaospeed.RequestNode, error) {
	return r.imp.ValidateLocalNodes(nodes, hardMax)
}

func (r *m13CountableSourceReader) MaxBodyBytes() int64 {
	if r.maxBytes > 0 {
		return r.maxBytes
	}
	return r.imp.MaxBodyBytes()
}

func (r *m13CountableSourceReader) InputHardMaxNodes() int {
	return r.imp.InputHardMaxNodes()
}

// m13MockBackend is a real loopback WebSocket Miaospeed server verifying signatures & supporting
// deterministic pacing, queue frames, and cancel release gates.
type m13MockBackend struct {
	alias          string
	token          string
	srv            *httptest.Server
	wsAddr         string
	dials          atomic.Int64
	emitQueueFrame bool
	nodeDelay      time.Duration
	blockGate      chan struct{} // if non-nil, blocks after 1st progress frame until closed or ctx canceled
	mu             sync.Mutex
	reqs           []miaospeed.Request
	sigValidCount  int
}

func startM13MockBackend(alias, token string, nodeDelay time.Duration, emitQueue bool, blockGate chan struct{}) *m13MockBackend {
	b := &m13MockBackend{
		alias:          alias,
		token:          token,
		nodeDelay:      nodeDelay,
		emitQueueFrame: emitQueue,
		blockGate:      blockGate,
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.dials.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req miaospeed.Request
		if err := json.Unmarshal(msg, &req); err != nil {
			return
		}
		expectedSig, _, sErr := miaospeed.SignRequest(req, b.token, "")
		sigOK := sErr == nil && req.Challenge != "" && req.Challenge == expectedSig
		b.mu.Lock()
		b.reqs = append(b.reqs, req)
		if sigOK {
			b.sigValidCount++
		}
		b.mu.Unlock()

		if b.emitQueueFrame {
			_ = conn.WriteJSON(map[string]any{
				"ID": req.Basics.ID,
				"Progress": map[string]any{
					"Queuing": 2,
				},
			})
		}

		mats := make([]string, 0, len(req.Options.Matrices))
		for _, m := range req.Options.Matrices {
			mats = append(mats, string(m.Type))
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
			// Give distinct descending speeds / ascending RTTs so SortViewIndices is verifiable!
			rtt := 20 + idx*15
			httpMs := 35 + idx*20
			avgBps := (idx + 1) * 4_500_000 // node 2 fastest: 13.50 MB/s, node 1: 9.00 MB/s, node 0: 4.50 MB/s
			maxBps := avgBps + 3_000_000
			if idx == 2 && len(req.Nodes) == 3 {
				avgBps = 12_500_000 // exact 12.50 MB/s decimal MB/s check (§4.1)!
			}
			res := make([]map[string]any, 0, len(mats))
			for _, mt := range mats {
				switch mt {
				case "TEST_PING_RTT":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, rtt)})
				case "TEST_PING_CONN":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, httpMs)})
				case "SPEED_AVERAGE":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, avgBps)})
				case "SPEED_MAX":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":%d}`, maxBps)})
				case "SPEED_PER_SECOND":
					res = append(res, map[string]any{"Type": mt, "Payload": fmt.Sprintf(`{"Value":[%d,%d]}`, avgBps-500000, avgBps)})
				case "UDP_TYPE":
					res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":"FullCone"}`})
				}
			}
			rec := map[string]any{
				"ProxyInfo": map[string]any{"Name": node.Name, "Type": "ss"},
				"Matrices":  res,
			}
			recs = append(recs, rec)
			if err := conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Index": idx, "Record": rec},
			}); err != nil {
				return
			}
			if idx == 0 && b.blockGate != nil {
				select {
				case <-b.blockGate:
				case <-r.Context().Done():
					return
				}
			}
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

func (b *m13MockBackend) close() { b.srv.Close() }

func m13UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n += len(utf16.Encode([]rune{r}))
	}
	return n
}

func m13DMUpdate(updID, msgID, uid int64, text string) Update {
	var ents []MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		ents = []MessageEntity{{Type: "bot_command", Offset: 0, Length: m13UTF16Len(text[:end])}}
	}
	return Update{
		UpdateID: updID,
		Message: &Message{
			MessageID: msgID,
			From:      &User{ID: uid, FirstName: "Synth"},
			Date:      1734000000 + updID,
			Chat:      Chat{ID: uid, Type: "private"},
			Text:      text,
			Entities:  ents,
		},
	}
}

func m13DMReplyDocUpdate(updID, msgID, uid int64, text string, doc Document) Update {
	u := m13DMUpdate(updID, msgID, uid, text)
	u.Message.ReplyToMessage = &Message{
		MessageID: msgID - 1,
		From:      &User{ID: uid, FirstName: "Synth"},
		Date:      1734000000 + updID - 1,
		Chat:      Chat{ID: uid, Type: "private"},
		Document:  &doc,
	}
	return u
}

func m13CallbackUpdate(updID int64, cbID string, uid, chatID, panelMsgID int64, data string) Update {
	chatType := "private"
	if chatID < 0 {
		chatType = "supergroup"
	}
	return Update{
		UpdateID: updID,
		CallbackQuery: &CallbackQuery{
			ID:   cbID,
			From: &User{ID: uid, FirstName: "Clicker"},
			Message: &Message{
				MessageID: panelMsgID,
				From:      &User{ID: m13TestBotID, IsBot: true, Username: "koigo_m13_test_bot"},
				Date:      1734000000,
				Chat:      Chat{ID: chatID, Type: chatType},
				Text:      "panel",
			},
			Data: data,
		},
	}
}

func m13FindBtn(t *testing.T, m *InlineKeyboardMarkup, substr string) string {
	t.Helper()
	if m == nil {
		t.Fatalf("nil markup looking for %q", substr)
	}
	for _, row := range m.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, substr) {
				return btn.CallbackData
			}
		}
	}
	t.Fatalf("button containing %q not found in markup %+v", substr, m)
	return ""
}

type m13TestHarness struct {
	t             *testing.T
	dir           string
	dbPath        string
	koipyPath     string
	servePath     string
	cfg           *config.ResolvedServeConfig
	st            *store.Store
	catalog       *migrate.StaticCatalog
	tgAuth        *access.TelegramAuthorizer
	resolver      *command.Resolver
	admitter      *command.Admitter
	sched         *scheduler.Scheduler
	broker        *events.Broker
	tracker       *health.Tracker
	reader        *m13CountableSourceReader
	botAPI        *m13FakeBotAPI
	svc           *Service
	beA           *m13MockBackend
	beB           *m13MockBackend
	extraBackends []*m13MockBackend
	logBuf        bytes.Buffer
	nextUpdID     int64
	nextMsgID     int64
}

type m13HarnessOpts struct {
	extraBackendCount int
	dispatchMode      string // "" -> pipeline
	nodeDelayA        time.Duration
	nodeDelayB        time.Duration
	emitQueueA        bool
	blockGateA        chan struct{}
	fetchDelay        time.Duration
	brokerBufSize     int
	progressInterval  time.Duration
	rowsPerPage       int
	maxBodyBytes      int64
}

func newM13TestHarness(t *testing.T, opts m13HarnessOpts) *m13TestHarness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "private", "m13.db")

	beA := startM13MockBackend("beA", "tok-bea", opts.nodeDelayA, opts.emitQueueA, opts.blockGateA)
	beB := startM13MockBackend("beB", "tok-beb", opts.nodeDelayB, false, nil)
	t.Cleanup(func() {
		beA.close()
		beB.close()
	})

	// Build Koipy synthetic YAML from examples/koipy-m13-bot.synthetic.yaml (+ optional extra backends / dispatchMode).
	rawKoipy, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	koipyText := string(rawKoipy)
	if opts.dispatchMode != "" {
		koipyText = strings.Replace(koipyText, "speedScheduling: pipeline", "speedScheduling: "+opts.dispatchMode, 1)
	}
	var extraServeBackends strings.Builder
	var extraAllowedBackends strings.Builder
	var extraM13Backends []*m13MockBackend
	for i := 1; i <= opts.extraBackendCount; i++ {
		id := fmt.Sprintf("beX%02d", i)
		mb := startM13MockBackend(id, "tok-"+id, 0, false, nil)
		extraM13Backends = append(extraM13Backends, mb)
		t.Cleanup(mb.close)
		koipyText += fmt.Sprintf(`
    - id: %s
      type: miaospeed
      address: "%s"
      path: "/ws"
      tls: false
      invoker: "100001"
      token: "tok-%s"
      option:
        apiVersion: 2
        downloadDuration: 5
        downloadThreading: 1
        pingAddress: "https://ping.example.invalid/generate_204"
        pingAverageOver: 3
        taskRetry: 1
        taskTimeout: 8000
`, id, mb.wsAddr, id)
		t.Setenv("KOIGO_EXTRA_"+id+"_TOK", "tok-"+id)
		extraServeBackends.WriteString(fmt.Sprintf(`
  - id: "%s"
    name: "Extra Backend %s"
    enabled: true
    allowed_modes: ["ping", "speed"]
    api_version: 2
    invoker: "100001"
    address: "ws://%s"
    path: "/ws"
    tls: false
    token_env: "KOIGO_EXTRA_%s_TOK"
    max_concurrency: 2
    ping_address: "https://ping.example.invalid/generate_204"
    ping_average_over: 3
    download_url: "https://dl.example.invalid/default-synthetic.bin"
    fixed_download_url: false
    supports_udp: true
    dns_servers: ["203.0.113.53:53"]
    max_download_duration_s: 5
    max_download_threads: 1
    task_retry: 1
    task_timeout_ms: 8000
`, id, id, mb.wsAddr, id))
		extraAllowedBackends.WriteString(fmt.Sprintf("\n      - \"%s\"", id))
	}

	koipyPath := filepath.Join(dir, "koipy-m13.yaml")
	if err := os.WriteFile(koipyPath, []byte(koipyText), 0o600); err != nil {
		t.Fatal(err)
	}

	dataKeyEnv := "KOIGO_M13_TEST_DK"
	indexKeyEnv := "KOIGO_M13_TEST_IK"
	t.Setenv(dataKeyEnv, randomKey32B64(t))
	t.Setenv(indexKeyEnv, randomKey32B64(t))
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m13-acceptance-hmac-secret-1234567890")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m13-acceptance-api-token")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "tok-bea")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "tok-beb")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "tok-behidden")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", m13TestBotToken)

	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath:  koipyPath,
		TargetPath:  dbPath,
		KeyEnv:      dataKeyEnv,
		IndexKeyEnv: indexKeyEnv,
	})
	if planCode != migrate.ExitOK {
		t.Fatalf("migrate.Plan failed: code=%d findings=%+v", planCode, planRep.Findings)
	}
	applyRep, applyCode := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath:   koipyPath,
		TargetPath:   dbPath,
		KeyEnv:       dataKeyEnv,
		IndexKeyEnv:  indexKeyEnv,
		ExpectPlanID: planRep.PlanID,
	})
	if applyCode != migrate.ExitOK {
		t.Fatalf("migrate.Apply failed: code=%d findings=%+v", applyCode, applyRep.Findings)
	}

	// Build formal serve config from examples/serve-telegram-m13.synthetic.yaml, substituting loopback addresses.
	rawServe, err := os.ReadFile(filepath.Join("..", "..", "examples", "serve-telegram-m13.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	serveText := string(rawServe)
	serveText = strings.Replace(serveText, `db_path: "./private/m13-trial.db"`, fmt.Sprintf(`db_path: "%s"`, filepath.ToSlash(dbPath)), 2)
	serveText = strings.Replace(serveText, `catalog_path: "./koipy-m13-bot.synthetic.yaml"`, fmt.Sprintf(`catalog_path: "%s"`, filepath.ToSlash(koipyPath)), 1)
	serveText = strings.Replace(serveText, `data_key_env: "KOIGO_TEST_DATA_KEY"`, fmt.Sprintf(`data_key_env: "%s"`, dataKeyEnv), 1)
	serveText = strings.Replace(serveText, `index_key_env: "KOIGO_TEST_INDEX_KEY"`, fmt.Sprintf(`index_key_env: "%s"`, indexKeyEnv), 1)
	serveText = strings.Replace(serveText, "telegram:\n  enabled: false", "telegram:\n  enabled: true", 1)
	serveText = strings.Replace(serveText, `address: "wss://bea.example.invalid:443"`+"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beA.wsAddr), 1)
	serveText = strings.Replace(serveText, `address: "wss://beb.example.invalid:443"`+"\n    path: \"/ws\"\n    tls: true",
		fmt.Sprintf("address: \"ws://%s\"\n    path: \"/ws\"\n    tls: false", beB.wsAddr), 1)
	if extraServeBackends.Len() > 0 {
		serveText = strings.Replace(serveText, "subscription_import:", extraServeBackends.String()+"\nsubscription_import:", 1)
		serveText = strings.Replace(serveText, "      - \"beB\"", "      - \"beB\""+extraAllowedBackends.String(), 1)
	}
	if opts.rowsPerPage > 0 {
		serveText = strings.Replace(serveText, "rows_per_page: 32", fmt.Sprintf("rows_per_page: %d", opts.rowsPerPage), 1)
	}

	servePath := filepath.Join(dir, "serve-m13.yaml")
	if err := os.WriteFile(servePath, []byte(serveText), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.LoadServeFile(servePath)
	if err != nil {
		t.Fatalf("LoadServeFile failed: %v", err)
	}
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: koipyPath})
	if err != nil {
		t.Fatalf("LoadStaticCatalog failed: %v", err)
	}
	diags, err := ValidateRuntimeAlignment(cfg, catalog)
	if err != nil {
		t.Fatalf("ValidateRuntimeAlignment failed: %v (diags=%+v)", err, diags)
	}

	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecoverOnStartup(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	bufSize := opts.brokerBufSize
	if bufSize <= 0 {
		bufSize = 32
	}
	broker := events.NewBroker(bufSize)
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
		fetchDelay:   opts.fetchDelay,
		maxBytes:     opts.maxBodyBytes,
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

	botAPI := newM13FakeBotAPI()
	progInt := opts.progressInterval
	if progInt <= 0 {
		progInt = 20 * time.Millisecond
	}

	h := &m13TestHarness{
		t:             t,
		dir:           dir,
		dbPath:        dbPath,
		koipyPath:     koipyPath,
		servePath:     servePath,
		cfg:           cfg,
		st:            st,
		catalog:       catalog,
		tgAuth:        tgAuth,
		resolver:      resolver,
		admitter:      admitter,
		sched:         sched,
		broker:        broker,
		tracker:       tracker,
		reader:        reader,
		botAPI:        botAPI,
		beA:           beA,
		beB:           beB,
		extraBackends: extraM13Backends,
		nextUpdID:     100,
		nextMsgID:     500,
	}

	svc, err := NewService(ServiceOptions{
		Config:              cfg.Telegram,
		Store:               st,
		Authorizer:          tgAuth,
		Catalog:             catalog,
		Resolver:            resolver,
		Client:              botAPI,
		Logger:              &h.logBuf,
		PageSize:            8,
		Admitter:            admitter,
		Scheduler:           sched,
		Broker:              broker,
		Health:              tracker,
		SourceReader:        reader,
		SubconverterPolicy:  &subCvtPol,
		RuntimeDiagnostics:  diags,
		ProgressMinInterval: progInt,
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
		h.sched.BeginShutdown()
		_ = h.sched.Shutdown(shutCtx)
		_ = h.st.Close()
	})
	return h
}

func (h *m13TestHarness) nextUpd() int64 { h.nextUpdID++; return h.nextUpdID }
func (h *m13TestHarness) nextMsg() int64 { h.nextMsgID++; return h.nextMsgID }

// TestM13_A18_SelectionAndControlledInputs verifies A18:
//   - 3+ page backend picker preserving cross-page multi-select order, select-all skipping unavailable,
//     clear, back clearing downstream selections & old snapshot
//   - `local` template mismatch forcing explicit selection
//   - `/speed probe` inheriting latency matrix ("仅延迟 · 不下载 · 工作量 0") & incompatible sort re-selection
//   - DM-only private rules, multi-candidate reply, oversized/invalid attachment, output=json guard,
//     and 0 getFile / download / sub / cvt counts when unauthorized/incomplete/expired.
func TestM13_A18_SelectionAndControlledInputs(t *testing.T) {
	// 2 base backends (beA, beB) + 16 extra = 18 visible backends -> 3 full pages @ 8/page!
	h := newM13TestHarness(t, m13HarnessOpts{
		extraBackendCount: 16,
		maxBodyBytes:      4096,
	})

	// Mark beX02 runtime-unavailable (health tripped) so picker distinguishes runtime-unavailable vs static hidden!
	for i := 0; i < 4; i++ {
		h.tracker.RecordProbeFailure("beX02", time.Now().UTC())
	}

	// 1. Unauthorized guest sending reply document -> 0 getFile, 0 download, 0 sub fetch!
	h.botAPI.registerFile("doc_guest", "documents/guest.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestGuestUID, "/speed?s=beA&sort=ras ×", Document{
		FileID:   "doc_guest",
		FileName: "guest.yaml",
		FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botAPI.waitFor(t, "guest rejection", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) >= 1 })
	if h.botAPI.getFileCalls.Load() != 0 || h.botAPI.downloadFileCalls.Load() != 0 || h.reader.subFetches.Load() != 0 {
		t.Fatalf("unauthorized guest triggered I/O: getFile=%d dl=%d sub=%d",
			h.botAPI.getFileCalls.Load(), h.botAPI.downloadFileCalls.Load(), h.reader.subFetches.Load())
	}

	// 2. Pre-known oversized attachment (> 4096 bytes) -> rejected BEFORE calling getFile (0 getFile, 0 downloads)!
	bigBody := bytes.Repeat([]byte("A"), 5000)
	h.botAPI.registerFile("doc_big_known", "documents/big.yaml", bigBody, 5000)
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?s=beA&sort=ras ×", Document{
		FileID:   "doc_big_known",
		FileName: "big.yaml",
		FileSize: 5000,
	}))
	h.botAPI.waitFor(t, "oversized doc rejection edit", 3*time.Second, func() bool {
		return len(h.botAPI.editedMessages) >= 1 && strings.Contains(h.botAPI.editedMessages[len(h.botAPI.editedMessages)-1].Text, "超出限制")
	})
	if h.botAPI.getFileCalls.Load() != 0 || h.botAPI.downloadFileCalls.Load() != 0 {
		t.Fatalf("known oversized attachment must fail before getFile: getFile=%d dl=%d",
			h.botAPI.getFileCalls.Load(), h.botAPI.downloadFileCalls.Load())
	}

	// 3. Invalid/expired attachment (not registered in fake Bot API) -> clean rejection, 0 tasks!
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?s=beA&sort=ras ×", Document{
		FileID:   "doc_expired_missing",
		FileName: "expired.yaml",
		FileSize: 128,
	}))
	h.botAPI.waitFor(t, "expired doc rejection", 3*time.Second, func() bool {
		return len(h.botAPI.editedMessages) >= 2 && strings.Contains(h.botAPI.editedMessages[len(h.botAPI.editedMessages)-1].Text, "无法获取")
	})
	if h.botAPI.getFileCalls.Load() != 1 || h.botAPI.downloadFileCalls.Load() != 0 {
		t.Fatalf("expected 1 failed getFile and 0 downloads, got getFile=%d dl=%d",
			h.botAPI.getFileCalls.Load(), h.botAPI.downloadFileCalls.Load())
	}

	// 4. `/local_probe demo` -> template references unmatched `local` -> MUST open 3-page backend picker (NOT auto-pick beA)!
	sentBefore := h.botAPI.sentCount()
	h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/local_probe demo"))
	h.botAPI.waitFor(t, "local_probe backend picker", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	panelID := h.botAPI.lastSentMsgID()
	txt1, mk1 := h.botAPI.lastPanelMarkupAndID(panelID)
	if !strings.Contains(txt1, "第 1/3 页") || strings.Contains(txt1, "beHidden") {
		t.Fatalf("expected 3-page backend picker without beHidden, got:\n%s", txt1)
	}
	if !strings.Contains(txt1, "已选 0") {
		t.Fatalf("expected 已选 0 on initial picker, got:\n%s", txt1)
	}
	// Try clicking disabled runtime-unavailable backend beX02 -> rejected!
	ansBefore := h.botAPI.answeredCount()
	beX02Data := m13FindBtn(t, mk1, "⛔ beX02")
	h.waitButtonReady(t, panelID, beX02Data)
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_dis_x02", m13TestAdminUID, m13TestAdminUID, panelID, beX02Data))
	h.botAPI.waitFor(t, "disabled backend toast", 3*time.Second, func() bool { return len(h.botAPI.answeredCallbacks) > ansBefore })

	// Click [本页全选] on page 1 -> selects available backends and SKIPS disabled beX02!
	editBefore := h.botAPI.editedCount()
	selAllData := m13FindBtn(t, mk1, "本页全选")
	h.waitButtonReady(t, panelID, selAllData)
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_sall_1", m13TestAdminUID, m13TestAdminUID, panelID, selAllData))
	h.botAPI.waitFor(t, "select-all page 1", 3*time.Second, func() bool { return len(h.botAPI.editedMessages) > editBefore })
	txtAfterAll, mkAfterAll := h.botAPI.lastPanelMarkupAndID(panelID)
	if !strings.Contains(txtAfterAll, "已选 7") || strings.Contains(txtAfterAll, "已选 8") {
		t.Fatalf("select-all on page 1 (8 items, 1 unavailable) must select 7 items, got:\n%s", txtAfterAll)
	}

	// Click [清空] -> back to 已选 0!
	editBefore = h.botAPI.editedCount()
	clrData := m13FindBtn(t, mkAfterAll, "清空")
	h.waitButtonReady(t, panelID, clrData)
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_clr", m13TestAdminUID, m13TestAdminUID, panelID, clrData))
	h.botAPI.waitFor(t, "clear selection", 3*time.Second, func() bool { return len(h.botAPI.editedMessages) > editBefore })
	txtClr, _ := h.botAPI.lastPanelMarkupAndID(panelID)
	if !strings.Contains(txtClr, "已选 0") {
		t.Fatalf("expected 已选 0 after clear, got:\n%s", txtClr)
	}

	// Cross-page multi-select preserving exact selection order: beB (page 1) -> next -> beX08 (page 2) -> next -> beX16 (page 3)!
	clickAndWaitEdit := func(cbID, btnSubstr string) (string, *InlineKeyboardMarkup) {
		eb := h.botAPI.editedCount()
		_, curMk := h.botAPI.lastPanelMarkupAndID(panelID)
		data := m13FindBtn(t, curMk, btnSubstr)
		h.waitButtonReady(t, panelID, data)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), cbID, m13TestAdminUID, m13TestAdminUID, panelID, data))
		h.botAPI.waitFor(t, "edit after "+btnSubstr, 3*time.Second, func() bool { return len(h.botAPI.editedMessages) > eb })
		return h.botAPI.lastPanelMarkupAndID(panelID)
	}
	clickAndWaitEdit("cb_sel_b", "beB")
	clickAndWaitEdit("cb_p2", "下一页")
	clickAndWaitEdit("cb_sel_x08", "beX08")
	clickAndWaitEdit("cb_p3", "下一页")
	txtP3, _ := clickAndWaitEdit("cb_sel_x16", "beX16")
	if !strings.Contains(txtP3, "已选 3：beB → beX08 → beX16") {
		t.Fatalf("cross-page order mismatch, got:\n%s", txtP3)
	}
	// Still 0 subscription fetches before clicking 生成预览!
	if h.reader.subFetches.Load() != 0 {
		t.Fatalf("expected 0 sub fetches during interactive selection, got %d", h.reader.subFetches.Load())
	}

	// Click 生成预览 -> enters Preparing -> lands on Confirm page!
	eb := h.botAPI.editedCount()
	_, mkP3 := h.botAPI.lastPanelMarkupAndID(panelID)
	genBtn := m13FindBtn(t, mkP3, "生成预览")
	h.waitButtonReady(t, panelID, genBtn)
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_gen", m13TestAdminUID, m13TestAdminUID, panelID, genBtn))
	h.botAPI.waitFor(t, "confirm page after multi-page select", 4*time.Second, func() bool {
		if len(h.botAPI.editedMessages) <= eb {
			return false
		}
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
		return strings.Contains(txt, "预计：")
	})
	txtConf, _ := h.botAPI.lastPanelMarkupAndID(panelID)
	if !strings.Contains(txtConf, "beB") || !strings.Contains(txtConf, "beX08") || !strings.Contains(txtConf, "beX16") {
		t.Fatalf("confirm page missing cross-page backends:\n%s", txtConf)
	}
	if h.reader.subFetches.Load() != 1 {
		t.Fatalf("expected exactly 1 subscription fetch during Prepare, got %d", h.reader.subFetches.Load())
	}

	// Click [返回上一步] from confirm page -> clears old snapshot & returns to backend picker!
	txtBack, mkBack := clickAndWaitEdit("cb_back_from_conf", "返回上一步")
	if !strings.Contains(txtBack, "已选 0") {
		t.Fatalf("back from confirm must clear downstream backend selection, got:\n%s", txtBack)
	}
	// Cancel draft cleanly.
	cancLocalBtn := m13FindBtn(t, mkBack, "取消")
	h.waitButtonReady(t, panelID, cancLocalBtn)
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_canc_local", m13TestAdminUID, m13TestAdminUID, panelID, cancLocalBtn))

	// 5. `/speed?sort=ras probe` -> probe has explicit latency matrix -> incompatible sort `ras` MUST ask for compatible sort
	// and NEVER auto-add download checks ("仅延迟 · 不下载 · 工作量 0")!
	sentBefore = h.botAPI.sentCount()
	h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?sort=ras probe"))
	h.botAPI.waitFor(t, "incompatible sort picker", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	sortPanelID := h.botAPI.lastSentMsgID()
	sortTxt, sortMk := h.botAPI.lastPanelMarkupAndID(sortPanelID)
	if !strings.Contains(sortTxt, "仅延迟 · 不下载 · 工作量 0") || !strings.Contains(sortTxt, "选择结果排序") {
		t.Fatalf("expected latency-only incompatible sort picker, got:\n%s", sortTxt)
	}
	for _, row := range sortMk.InlineKeyboard {
		for _, btn := range row {
			if strings.Contains(btn.Text, "均速") || strings.Contains(btn.Text, "峰值") {
				t.Fatalf("speed sort option %q must NOT appear on latency-only matrix!", btn.Text)
			}
		}
	}

	// 6. `/speed?output=json&s=beA&sort=ras demo` -> pauses on output preference guard (0 fetches before explicit opt-in)!
	fetchesBefore := h.reader.subFetches.Load()
	sentBefore = h.botAPI.sentCount()
	h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?output=json&s=beA&sort=ras demo"))
	h.botAPI.waitFor(t, "output=json guard", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	outTxt := h.botAPI.lastSentText()
	if !strings.Contains(outTxt, "output=json") {
		t.Fatalf("expected output=json limitation notice, got:\n%s", outTxt)
	}
	if h.reader.subFetches.Load() != fetchesBefore {
		t.Fatalf("output=json guard must NOT fetch subscription before explicit user opt-in!")
	}

	// 7. `/speed?output=video&s=beA&sort=ras demo` -> immediate unsupported rejection, 0 fetches!
	sentBefore = h.botAPI.sentCount()
	h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?output=video&s=beA&sort=ras demo"))
	h.botAPI.waitFor(t, "output=video rejection", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	if h.reader.subFetches.Load() != fetchesBefore {
		t.Fatalf("output=video rejection must NOT fetch subscription!")
	}

	// 8. Missing file_size (FileSize=0) streaming oversize rejection -> DownloadFile enforces maxBytes cap!
	bigNoSize := bytes.Repeat([]byte("B"), 5000)
	h.botAPI.registerFile("doc_big_nosize", "documents/big_nosize.yaml", bigNoSize, 0)
	ebNoSize := h.botAPI.editedCount()
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA ×", Document{
		FileID:   "doc_big_nosize",
		FileName: "big_nosize.yaml",
		FileSize: 0, // Telegram omitted file_size -> streaming cap must still reject!
	}))
	h.botAPI.waitFor(t, "streaming oversize rejection", 3*time.Second, func() bool {
		if len(h.botAPI.editedMessages) <= ebNoSize {
			return false
		}
		txt := h.botAPI.editedMessages[len(h.botAPI.editedMessages)-1].Text
		return strings.Contains(txt, "超出大小上限") || strings.Contains(txt, "超出限制")
	})

	// 9. Multi-candidate reply (document + URL) -> opaque source picker ("回复文档 1", "回复链接 1"), 0 fetches before selection!
	h.botAPI.registerFile("doc_multi_1", "documents/multi.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))
	getFileBeforeMulti := h.botAPI.getFileCalls.Load()
	sentBefore = h.botAPI.sentCount()
	multiUpd := m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA ×")
	multiUpd.Message.ReplyToMessage = &Message{
		MessageID: h.nextMsg(),
		From:      &User{ID: m13TestAdminUID, FirstName: "Admin"},
		Date:      1734000100,
		Chat:      Chat{ID: m13TestAdminUID, Type: "private"},
		Caption:   "https://sub.example.invalid/multi-cand?token=SYNTHETIC_M13_PRIV_SECRET",
		Document:  &Document{FileID: "doc_multi_1", FileName: "multi.yaml", FileSize: int64(len(m13SyntheticNodesYAML))},
	}
	h.botAPI.push(multiUpd)
	h.botAPI.waitFor(t, "multi-candidate reply picker", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	multiPanelID := h.botAPI.lastSentMsgID()
	multiTxt, multiMk := h.botAPI.lastPanelMarkupAndID(multiPanelID)
	if strings.Contains(multiTxt, "SYNTHETIC_M13_PRIV_SECRET") || strings.Contains(multiTxt, "sub.example.invalid") {
		t.Fatalf("multi-candidate picker leaked raw reply URL:\n%s", multiTxt)
	}
	_ = m13FindBtn(t, multiMk, "回复文档 1")
	_ = m13FindBtn(t, multiMk, "回复链接 1")
	if h.botAPI.getFileCalls.Load() != getFileBeforeMulti {
		t.Fatalf("multi-candidate picker must NOT call getFile before user selects a candidate!")
	}
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_canc_multi", m13TestAdminUID, m13TestAdminUID, multiPanelID, m13FindBtn(t, multiMk, "取消")))

	// 10. Group privacy check: in allowlisted group, `/ping?s=beA probe` MUST block private rules & never reveal private URLs!
	sentBefore = h.botAPI.sentCount()
	grpUpd := Update{
		UpdateID: h.nextUpd(),
		Message: &Message{
			MessageID: h.nextMsg(),
			From:      &User{ID: m13TestAdminUID, FirstName: "Admin"},
			Date:      1734000200,
			Chat:      Chat{ID: m13TestGroupID, Type: "supergroup"},
			Text:      "/ping?s=beA probe",
			Entities:  []MessageEntity{{Type: "bot_command", Offset: 0, Length: 5}},
		},
	}
	h.botAPI.push(grpUpd)
	h.botAPI.waitFor(t, "group private rule block", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	grpTxt := h.botAPI.lastSentText()
	if strings.Contains(grpTxt, "SYNTHETIC_M13_PRIV_SECRET") || strings.Contains(grpTxt, "预计：") {
		t.Fatalf("group command must NOT access or leak private rule:\n%s", grpTxt)
	}

	// 11. Template name case sensitivity: `LatencyProbe` vs `latencyprobe` must NOT cross-match!
	sentBefore = h.botAPI.sentCount()
	h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA&t=latencyprobe probe"))
	h.botAPI.waitFor(t, "template case-sensitivity rejection", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
	if strings.Contains(h.botAPI.lastSentText(), "预计：") {
		t.Fatalf("lowercase template name must NOT match LatencyProbe:\n%s", h.botAPI.lastSentText())
	}

	// Verify all callback_data strictly <= 64 bytes and zero private secret/URL leaked in logs!
	h.botAPI.mu.Lock()
	maxCB := h.botAPI.maxCallbackBytes
	h.botAPI.mu.Unlock()
	if maxCB > MaxCallbackDataBytes {
		t.Fatalf("callback_data exceeded 64 bytes: %d", maxCB)
	}
	if strings.Contains(h.logBuf.String(), "SYNTHETIC_M13_PRIV_SECRET") || strings.Contains(h.logBuf.String(), m13TestBotToken) {
		t.Fatalf("secret leaked into logs: %s", h.logBuf.String())
	}
}

// TestM13_A19_ConfirmConsistencyAndIdempotency verifies A19:
// - Same logical key from Prepare to Admit; 6/54 cost on beA (8s x 1t) + beB (5s x 2t) with 3 filtered nodes
// - Double-click confirm, duplicate Update, different callback_query.id -> strictly 1 SQLite task
// - Confirm-vs-Cancel interleaving (both pre-Admit -> 0 tasks, and post-Admit -> Scheduler.CancelTask)
// - Backend disabled/unhealthy before Confirm -> whole plan rejected with 0 subset execution
// - Commit-success-but-lost-edit -> task committed, zero duplicate submission
// - Historical replay -> 0/0 added quota, zero auto-re-blast.
func TestM13_A19_ConfirmConsistencyAndIdempotency(t *testing.T) {
	h := newM13TestHarness(t, m13HarnessOpts{
		nodeDelayA: 15 * time.Millisecond,
		nodeDelayB: 15 * time.Millisecond,
	})

	// Register 5-node synthetic YAML doc (filtered by "HK" -> indices [0, 2, 4] = 3 nodes!).
	h.botAPI.registerFile("doc_hk5", "documents/hk5.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))

	// 1. Send `/speed?s=beA,beB&sort=ras × HK` replying to doc_hk5 -> direct Prepare -> Confirm page (`6 节点单元 / 54 工作单元`).
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/speed?s=beA,beB&sort=ras × HK", Document{
		FileID:   "doc_hk5",
		FileName: "hk5.yaml",
		FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botAPI.waitFor(t, "confirm page 6/54", 5*time.Second, func() bool {
		if len(h.botAPI.sentMsgIDs) == 0 {
			return false
		}
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
		return strings.Contains(txt, "预计：6 节点单元 / 54 工作单元")
	})
	panelID := h.botAPI.lastSentMsgID()
	confTxt, confMk := h.botAPI.lastPanelMarkupAndID(panelID)
	for _, want := range []string{"5 个节点 → 3 个参与测试", "beA", "8 秒 × 1 线程", "固定目标", "DNS 2", "工作量 24", "beB", "5 秒 × 2 线程", "文件池", "DNS 3", "工作量 30", "UDP 仅下发，暂不展示"} {
		if !strings.Contains(confTxt, want) {
			t.Fatalf("confirm page missing %q:\n%s", want, confTxt)
		}
	}

	// Simulate commit-success-but-lost-edit on the confirming->task_active edit AND fire 3 racing confirm clicks
	// (same update_id, different callback_query.id, and duplicate click) -> MUST create strictly ONE task!
	confBtn := m13FindBtn(t, confMk, "确认测速")
	h.waitButtonReady(t, panelID, confBtn)
	h.botAPI.enqueueEditFault(ErrUncertainResponse)
	dupUpd := m13CallbackUpdate(h.nextUpd(), "cb_conf_1", m13TestAdminUID, m13TestAdminUID, panelID, confBtn)
	h.botAPI.push(
		dupUpd,
		dupUpd, // exact duplicate update_id
		m13CallbackUpdate(h.nextUpd(), "cb_conf_2", m13TestAdminUID, m13TestAdminUID, panelID, confBtn), // different callback_query.id!
		m13CallbackUpdate(h.nextUpd(), "cb_conf_3", m13TestAdminUID, m13TestAdminUID, panelID, confBtn),
	)

	// Wait for terminal text result delivery for both beA and beB!
	h.botAPI.waitFor(t, "terminal beA + beB text results", 8*time.Second, func() bool {
		var hasA, hasB bool
		for _, m := range h.botAPI.sentMessages {
			if strings.Contains(m.Text, "KoiGo · beA") {
				hasA = true
			}
			if strings.Contains(m.Text, "KoiGo · beB") {
				hasB = true
			}
		}
		return hasA && hasB
	})

	// Verify strictly ONE task in SQLite, exact 6/54 settled quota, 0 reserved, and real signed wire packets!
	subj, _ := h.tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
	}, time.Time{})
	tasks, _, _, _, err := h.st.ListTasks(context.Background(), subj.OwnerID, 20, false, 0, "")
	if err != nil || len(tasks) != 1 {
		t.Fatalf("expected strictly 1 committed task across duplicate confirm clicks, got %d (err=%v)", len(tasks), err)
	}
	if tasks[0].Status != store.TaskSucceeded {
		t.Fatalf("task status=%s, want succeeded", tasks[0].Status)
	}
	costSum, err := h.st.GetTaskCostSummary(context.Background(), subj.OwnerID, tasks[0].ID)
	if err != nil || costSum.PlannedNodeUnits != 6 || costSum.PlannedWorkUnits != 54 ||
		costSum.SettledNodeUnits != 6 || costSum.SettledWorkUnits != 54 ||
		costSum.ReservedNodeUnits != 0 || costSum.ReservedWorkUnits != 0 {
		t.Fatalf("unexpected 6/54 quota summary: %+v err=%v", costSum, err)
	}
	if h.beA.dials.Load() != 1 || h.beB.dials.Load() != 1 || h.beA.sigValidCount != 1 || h.beB.sigValidCount != 1 {
		t.Fatalf("wire execution/signature mismatch: beA(dials=%d sig=%d) beB(dials=%d sig=%d)",
			h.beA.dials.Load(), h.beA.sigValidCount, h.beB.dials.Load(), h.beB.sigValidCount)
	}
	// Verify decimal MB/s formatting (12.50 MB/s) and proven 1-based original indices (#5 fastest, #3, #1) in DM result!
	var beAText string
	h.botAPI.mu.Lock()
	for _, m := range h.botAPI.sentMessages {
		if strings.Contains(m.Text, "KoiGo · beA") {
			beAText = m.Text
		}
	}
	h.botAPI.mu.Unlock()
	if !strings.Contains(beAText, "12.50 MB/s") || !strings.Contains(beAText, "原序号") || !strings.Contains(beAText, "#5 HK Direct") {
		t.Fatalf("unexpected beA sorted text result:\n%s", beAText)
	}

	// 2. Confirm-vs-Cancel pre-Admit interleaving: use testBeforeAdmit to inject Cancel BEFORE Admit -> 0 new tasks!
	sentBefore := h.botAPI.sentCount()
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA × HK", Document{
		FileID:   "doc_hk5",
		FileName: "hk5.yaml",
		FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botAPI.waitFor(t, "second confirm page", 5*time.Second, func() bool {
		if len(h.botAPI.sentMsgIDs) <= sentBefore {
			return false
		}
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[len(h.botAPI.sentMsgIDs)-1])
		return strings.Contains(txt, "预计：3 节点单元 / 0 工作单元")
	})
	panel2 := h.botAPI.lastSentMsgID()
	_, mk2 := h.botAPI.lastPanelMarkupAndID(panel2)
	confBtn2 := m13FindBtn(t, mk2, "确认测速")
	cancBtn2 := m13FindBtn(t, mk2, "取消")

	cancelSent := make(chan struct{})
	h.svc.testBeforeAdmit = func(string) {
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_race_canc", m13TestAdminUID, m13TestAdminUID, panel2, cancBtn2))
		h.botAPI.waitFor(t, "cancel during confirm registered", 3*time.Second, func() bool {
			for _, a := range h.botAPI.answeredCallbacks {
				if a.CallbackQueryID == "cb_race_canc" {
					return true
				}
			}
			return false
		})
		close(cancelSent)
	}
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_race_conf", m13TestAdminUID, m13TestAdminUID, panel2, confBtn2))
	<-cancelSent
	h.svc.testBeforeAdmit = nil

	h.botAPI.waitFor(t, "cancelled before admit panel", 3*time.Second, func() bool {
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panel2)
		return strings.Contains(txt, "已在提交前取消")
	})
	tasksAfterRace, _, _, _, _ := h.st.ListTasks(context.Background(), subj.OwnerID, 20, false, 0, "")
	if len(tasksAfterRace) != 1 {
		t.Fatalf("Confirm-vs-Cancel pre-Admit must produce 0 new tasks, got total=%d", len(tasksAfterRace))
	}

	// 3. Backend disabled/unhealthy between Prepare and Confirm -> entire 2-backend plan rejected, ZERO subset execution!
	sentBefore = h.botAPI.sentCount()
	h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA,beB × HK", Document{
		FileID:   "doc_hk5",
		FileName: "hk5.yaml",
		FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botAPI.waitFor(t, "third confirm page", 5*time.Second, func() bool {
		if len(h.botAPI.sentMsgIDs) <= sentBefore {
			return false
		}
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[len(h.botAPI.sentMsgIDs)-1])
		return strings.Contains(txt, "预计：6 节点单元 / 0 工作单元")
	})
	panel3 := h.botAPI.lastSentMsgID()
	_, mk3 := h.botAPI.lastPanelMarkupAndID(panel3)
	// Trip health on beB AFTER Prepare and BEFORE Confirm!
	for i := 0; i < 4; i++ {
		h.tracker.RecordProbeFailure("beB", time.Now().UTC())
	}
	dialsABefore := h.beA.dials.Load()
	h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_unhealthy", m13TestAdminUID, m13TestAdminUID, panel3, m13FindBtn(t, mk3, "确认测速")))
	h.botAPI.waitFor(t, "unhealthy backend whole-plan rejection", 3*time.Second, func() bool {
		txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panel3)
		return strings.Contains(txt, "未执行剩余子集") || strings.Contains(txt, "整单拒绝")
	})
	if h.beA.dials.Load() != dialsABefore {
		t.Fatalf("disabled beB must NOT allow beA subset execution! dialsA went %d -> %d", dialsABefore, h.beA.dials.Load())
	}

	// 4. Historical same-key replay (`0/0` added quota, 0 re-dial) AND same-key dual-snapshot conflict (`ErrIdempotencyConflict`)!
	// Recover beB health first so Admit evaluates idempotency/conflict rather than health.
	for i := 0; i < 3; i++ {
		h.tracker.RecordProbeSuccess("beB", 5*time.Millisecond, time.Now().UTC())
	}
	adminActor := access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
	}
	planFirst := h.resolver.Resolve(context.Background(), command.ResolveInput{
		Actor: adminActor, RawText: "/ping?s=beA probe", BotUsername: "koigo_m13_test_bot",
	})
	prepReplay := h.admitter.Prepare(context.Background(), h.resolver, command.PrepareInput{
		Plan: planFirst, Actor: adminActor, Reader: h.reader, IdempotencyKey: "m13-a19-idem-shared",
	})
	res1, err := h.admitter.Admit(context.Background(), command.AdmitPlanInput{
		Prepared: prepReplay, Actor: adminActor, IdempotencyKey: "m13-a19-idem-shared",
	})
	if err != nil || res1.Replayed {
		t.Fatalf("first Admit failed: res=%+v err=%v", res1, err)
	}
	dialsAfterFirst := h.beA.dials.Load()
	// Replay with identical prepared snapshot -> Replayed=true, same Task ID, 0 extra quota, 0 extra dials!
	resReplay, err := h.admitter.Admit(context.Background(), command.AdmitPlanInput{
		Prepared: prepReplay, Actor: adminActor, IdempotencyKey: "m13-a19-idem-shared",
	})
	if err != nil || !resReplay.Replayed || resReplay.Task.ID != res1.Task.ID {
		t.Fatalf("same-key replay mismatch: res=%+v err=%v", resReplay, err)
	}
	// Different snapshot (different filter/nodes) under the SAME idempotency key -> MUST return ErrIdempotencyConflict!
	planDiff := h.resolver.Resolve(context.Background(), command.ResolveInput{
		Actor: adminActor, RawText: "/ping?s=beA probe HK", BotUsername: "koigo_m13_test_bot",
	})
	prepDiff := h.admitter.Prepare(context.Background(), h.resolver, command.PrepareInput{
		Plan: planDiff, Actor: adminActor, Reader: h.reader, IdempotencyKey: "m13-a19-idem-shared",
	})
	if _, err := h.admitter.Admit(context.Background(), command.AdmitPlanInput{
		Prepared: prepDiff, Actor: adminActor, IdempotencyKey: "m13-a19-idem-shared",
	}); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("dual-snapshot under same key must fail with ErrIdempotencyConflict, got %v", err)
	}
	if h.beA.dials.Load() > dialsAfterFirst+1 {
		t.Fatalf("replay/conflict triggered unexpected extra dials: before=%d now=%d", dialsAfterFirst, h.beA.dials.Load())
	}
}

// TestM13_A20_QueueProgressAndEventStream verifies A20:
//   - All 3 dispatch modes (sequential / pipeline / concurrent)
//   - Broker Overflow recovery (bufSize=1), stale-cursor pruned-event reset, slow edits + 429 retry,
//     task finishing before subscribe, monotonic seq, terminal non-regression, zero duplicate terminal delivery.
func TestM13_A20_QueueProgressAndEventStream(t *testing.T) {
	for _, mode := range []string{"sequential", "pipeline", "concurrent"} {
		mode := mode
		t.Run("dispatch_"+mode, func(t *testing.T) {
			h := newM13TestHarness(t, m13HarnessOpts{
				dispatchMode:     mode,
				nodeDelayA:       10 * time.Millisecond,
				nodeDelayB:       10 * time.Millisecond,
				emitQueueA:       mode == "sequential",
				brokerBufSize:    1, // force real events.Broker Overflow under multi-slot bursts!
				progressInterval: 15 * time.Millisecond,
			})
			// Inject a 429 rate-limit fault on editMessageText during progress/delivery to verify recovery!
			h.botAPI.enqueueEditFault(&APIError{
				Method:               "editMessageText",
				HTTPStatus:           429,
				ErrorCode:            429,
				Description:          "Too Many Requests: retry after 1",
				RetryAfter:           30 * time.Millisecond,
				FromTelegramEnvelope: true,
			})
			h.botAPI.registerFile("doc_a20", "documents/a20.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))
			h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA,beB × HK", Document{
				FileID:   "doc_a20",
				FileName: "a20.yaml",
				FileSize: int64(len(m13SyntheticNodesYAML)),
			}))
			h.botAPI.waitFor(t, "confirm page ("+mode+")", 5*time.Second, func() bool {
				if len(h.botAPI.sentMsgIDs) == 0 {
					return false
				}
				txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
				return strings.Contains(txt, "预计：6 节点单元 / 0 工作单元")
			})
			panelID := h.botAPI.lastSentMsgID()
			_, mk := h.botAPI.lastPanelMarkupAndID(panelID)
			h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_a20_"+mode, m13TestAdminUID, m13TestAdminUID, panelID, m13FindBtn(t, mk, "确认测速")))

			// Wait for both beA and beB terminal text results AND terminal summary edit!
			h.botAPI.waitFor(t, "terminal summary & results ("+mode+")", 8*time.Second, func() bool {
				txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
				if !strings.Contains(txt, "【测速任务已完成】") {
					return false
				}
				var countA, countB int
				for _, m := range h.botAPI.sentMessages {
					if strings.Contains(m.Text, "KoiGo · beA") {
						countA++
					}
					if strings.Contains(m.Text, "KoiGo · beB") {
						countB++
					}
				}
				return countA == 1 && countB == 1
			})

			// Verify monotonic panel sequence & terminal NEVER regressed back to running!
			h.botAPI.mu.Lock()
			seenTerminal := false
			for _, ed := range h.botAPI.editedMessages {
				if ed.MessageID != panelID {
					continue
				}
				if seenTerminal && strings.Contains(ed.Text, "正在测速") {
					h.botAPI.mu.Unlock()
					t.Fatalf("panel regressed from terminal back to running (%s): %q", mode, ed.Text)
				}
				if strings.Contains(ed.Text, "【测速任务已完成】") {
					seenTerminal = true
				}
			}
			// Verify zero local fake queue rank strings ("前面还有").
			for _, ed := range h.botAPI.editedMessages {
				if strings.Contains(ed.Text, "前面还有") {
					h.botAPI.mu.Unlock()
					t.Fatalf("invented local queue rank found in edit: %q", ed.Text)
				}
			}
			h.botAPI.mu.Unlock()
		})
	}

	// Subtest: Task already finished BEFORE tracker subscribes + stale-cursor pruned-event reset!
	t.Run("finished_before_subscribe_and_pruned_events", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{})
		ctx := context.Background()
		actor := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}
		subj, _ := h.tgAuth.ResolveSubject(ctx, actor, time.Time{})
		// Admit a fast task directly, wait for completion, prune all early events, then attach tracker!
		plan := h.resolver.Resolve(ctx, command.ResolveInput{Actor: actor, RawText: "/ping?s=beA probe", BotUsername: "koigo_m13_test_bot"})
		prep := h.admitter.Prepare(ctx, h.resolver, command.PrepareInput{Plan: plan, Actor: actor, Reader: h.reader, IdempotencyKey: "pre-fin-idem-1"})
		admitRes, err := h.admitter.Admit(ctx, command.AdmitPlanInput{Prepared: prep, Actor: actor, IdempotencyKey: "pre-fin-idem-1"})
		if err != nil {
			t.Fatalf("Admit failed: %v", err)
		}
		// Wait until task is terminal in SQLite BEFORE launching tracker!
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			snap, err := h.st.GetTaskSnapshot(ctx, subj.OwnerID, admitRes.Task.ID)
			if err == nil && snap.Status.IsTerminal() {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		// Prune early events to verify stale-cursor reset handling!
		_ = h.st.PruneEventsBefore(ctx, admitRes.Task.ID, 3)

		ps := &panelSession{
			id: "sess_prefin", botID: m13TestBotID, ownerID: subj.OwnerID, ownerUID: m13TestAdminUID,
			chatID: m13TestAdminUID, chatType: access.ChatPrivate, isDM: true, panelMessageID: 9991,
			rev: 3, state: store.TelegramSessionStateTaskActive, m13Mode: true, m13TaskID: admitRes.Task.ID,
			m13TaskSortMode: command.SortRTTAsc,
		}
		h.svc.launchTaskTracker(ps, subj.OwnerID, admitRes.Task.ID)
		h.botAPI.waitFor(t, "pre-finished task delivery", 4*time.Second, func() bool {
			for _, m := range h.botAPI.sentMessages {
				if strings.Contains(m.Text, admitRes.Task.ID) && strings.Contains(m.Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})
	})
}

// TestM13_A21_CancelRevokeAndRestartRecovery verifies A21:
//   - Cancel during Prepare (0 tasks, 0 quota), cancel queued/running task (queued unit 0 dials & quota released)
//   - Revocation before page 2 of multi-page text result (page 1 sent, page 2 suppressed; re-grant does NOT auto-deliver!)
//   - Delivery failure (403) does NOT alter SQLite task status or trigger re-test
//   - Restart recovery: old draft -> restart_invalidated, old committed task button -> directs to /status,
//     DM /status recovers persisted task & explicitly views results with 0 re-execution!
func TestM13_A21_CancelRevokeAndRestartRecovery(t *testing.T) {
	// 1. Cancel during slow Prepare -> aborts fetch, 0 tasks, 0 quota!
	t.Run("cancel_during_prepare", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{fetchDelay: 500 * time.Millisecond})
		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA probe"))
		h.botAPI.waitFor(t, "preparing panel", 3*time.Second, func() bool { return len(h.botAPI.sentMsgIDs) >= 1 })
		panelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(panelID)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_canc_prep", m13TestAdminUID, m13TestAdminUID, panelID, m13FindBtn(t, mk, "取消")))
		h.botAPI.waitFor(t, "cancelled prepare edit", 3*time.Second, func() bool {
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
			return strings.Contains(txt, "会话已取消")
		})
		time.Sleep(600 * time.Millisecond) // let aborted fetch settle
		subj, _ := h.tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, _ := h.st.ListTasks(context.Background(), subj.OwnerID, 10, false, 0, "")
		if len(tasks) != 0 {
			t.Fatalf("expected 0 tasks after cancel during Prepare, got %d", len(tasks))
		}
	})

	// 2. Cancel while running (sequential: beA blocked running, beB waiting_predecessor) -> beB gets 0 dials & released quota!
	t.Run("cancel_running_and_queued_unit", func(t *testing.T) {
		gate := make(chan struct{})
		h := newM13TestHarness(t, m13HarnessOpts{
			dispatchMode: "sequential",
			blockGateA:   gate,
		})
		defer close(gate)

		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA,beB probe"))
		h.botAPI.waitFor(t, "confirm page", 4*time.Second, func() bool {
			if len(h.botAPI.sentMsgIDs) == 0 {
				return false
			}
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
			return strings.Contains(txt, "确认测速") || strings.Contains(txt, "预计：")
		})
		panelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(panelID)
		seqConfBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, seqConfBtn)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_seq", m13TestAdminUID, m13TestAdminUID, panelID, seqConfBtn))

		// Wait until beA has dialed and active panel has [取消测速] button.
		h.botAPI.waitFor(t, "active task cancel button", 4*time.Second, func() bool {
			if h.beA.dials.Load() == 0 {
				return false
			}
			_, curMk := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
			if curMk == nil {
				return false
			}
			for _, row := range curMk.InlineKeyboard {
				for _, btn := range row {
					if strings.Contains(btn.Text, "取消测速") {
						return true
					}
				}
			}
			return false
		})
		_, activeMk := h.botAPI.lastPanelMarkupAndID(panelID)
		taskCancBtn := m13FindBtn(t, activeMk, "取消测速")
		h.waitButtonReady(t, panelID, taskCancBtn)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_task_canc", m13TestAdminUID, m13TestAdminUID, panelID, taskCancBtn))

		h.botAPI.waitFor(t, "task cancelled terminal panel", 5*time.Second, func() bool {
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
			return strings.Contains(txt, "已取消")
		})
		if h.beB.dials.Load() != 0 {
			t.Fatalf("queued backend beB must NOT dial after cancel, got dials=%d", h.beB.dials.Load())
		}
		subj, _ := h.tgAuth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, _ := h.st.ListTasks(context.Background(), subj.OwnerID, 10, false, 0, "")
		costSum, err := h.st.GetTaskCostSummary(context.Background(), subj.OwnerID, tasks[0].ID)
		if err != nil || costSum.ReleasedNodeUnits == 0 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("expected queued unit quota released and 0 reserved, got %+v err=%v", costSum, err)
		}
	})

	// 3. Revocation BEFORE page 2 (rowsPerPage=1 on 5-node result -> 5 pages) + re-grant NEVER auto-delivers suppressed page 2!
	t.Run("revoke_before_page_2_and_no_auto_redeliver_on_regrant", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{rowsPerPage: 1})
		ctx := context.Background()

		// Use regular `use`-granted user B (not admin) replying to a 5-node YAML doc so revoking `use` truly revokes live access.
		h.botAPI.registerFile("doc_userb_5", "documents/userb5.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))
		var revokeErr error
		h.svc.testBeforeResultPage = func(taskID, backendID string, pageIndex int) {
			if backendID == "beA" && pageIndex == 2 {
				stNow, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
				if err != nil {
					revokeErr = err
					return
				}
				_, revokeErr = h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
					CallerID:         "test-admin",
					IdempotencyKey:   "revoke_before_p2",
					TelegramUID:      m13TestUserBUID,
					Permission:       store.PermissionUse,
					Enabled:          false,
					ExpectedRevision: stNow.Revision,
					Now:              time.Now().UTC(),
				})
			}
		}

		h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID:   "doc_userb_5",
			FileName: "userb5.yaml",
			FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botAPI.waitFor(t, "confirm page", 4*time.Second, func() bool {
			if len(h.botAPI.sentMsgIDs) == 0 {
				return false
			}
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
			return strings.Contains(txt, "预计：")
		})
		panelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(panelID)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_p2", m13TestUserBUID, m13TestUserBUID, panelID, m13FindBtn(t, mk, "确认测速")))

		h.botAPI.waitFor(t, "page 1 sent and page 2 suppressed", 5*time.Second, func() bool {
			return h.svc.Stats().ResultsSuppressed >= 1
		})
		if revokeErr != nil {
			t.Fatalf("failed to revoke grant before page 2: %v", revokeErr)
		}

		// Verify page 1 was delivered, page 2 was NEVER sent, and telegram_result_deliveries records page 1=sent & page 2=suppressed!
		h.botAPI.mu.Lock()
		var p1Count, p2Count int
		for _, m := range h.botAPI.sentMessages {
			if strings.Contains(m.Text, "第 1/") {
				p1Count++
			}
			if strings.Contains(m.Text, "第 2/") {
				p2Count++
			}
		}
		h.botAPI.mu.Unlock()
		if p1Count != 1 || p2Count != 0 {
			t.Fatalf("expected page 1 sent (1) and page 2 suppressed (0), got p1=%d p2=%d", p1Count, p2Count)
		}

		// Re-grant `use` permission -> previously suppressed page 2 MUST NOT auto-deliver!
		stAfterRevoke, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
		if err != nil {
			t.Fatalf("LookupTelegramGrantState failed: %v", err)
		}
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "test-admin",
			IdempotencyKey:   "regrant_after_p2",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          true,
			ExpectedRevision: stAfterRevoke.Revision,
			Now:              time.Now().UTC(),
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant re-grant failed: %v", err)
		}
		subjB, _ := h.tgAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasksB, _, _, _, _ := h.st.ListTasks(ctx, subjB.OwnerID, 10, false, 0, "")
		if len(tasksB) != 1 {
			t.Fatalf("expected 1 task for User B, got %d", len(tasksB))
		}
		dels, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subjB.OwnerID, tasksB[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		var sawP1Sent, sawP2Suppressed bool
		for _, d := range dels {
			if d.BackendID == "beA" && d.PageIndex == 1 && d.DeliveryStatus == store.TelegramDeliverySent {
				sawP1Sent = true
			}
			if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
				sawP2Suppressed = true
			}
		}
		if !sawP1Sent || !sawP2Suppressed {
			t.Fatalf("expected p1=sent & p2=suppressed in telegram_result_deliveries, got %+v", dels)
		}

		time.Sleep(150 * time.Millisecond)
		h.botAPI.mu.Lock()
		for _, m := range h.botAPI.sentMessages {
			if strings.Contains(m.Text, "第 2/") {
				h.botAPI.mu.Unlock()
				t.Fatalf("re-grant MUST NOT auto-deliver previously suppressed page 2!")
			}
		}
		h.botAPI.mu.Unlock()
	})

	// 3b. Lock-wait cross-expiry during Confirm -> live M07 recheck rejects BEFORE Admit -> 0 tasks created!
	t.Run("lock_wait_cross_expiry_zero_tasks", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{})
		ctx := context.Background()
		h.botAPI.registerFile("doc_exp_confirm", "documents/exp_confirm.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))

		// Prepare a confirmed draft while User B has an active `use` grant.
		h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA × HK", Document{
			FileID:   "doc_exp_confirm",
			FileName: "exp_confirm.yaml",
			FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botAPI.waitFor(t, "confirm page for User B", 4*time.Second, func() bool {
			if len(h.botAPI.sentMsgIDs) == 0 {
				return false
			}
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
			return strings.Contains(txt, "预计：")
		})
		panelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(panelID)

		// During Confirm's pre-Admit lock-wait window, set User B's `use` grant to an ALREADY-EXPIRED UTC timestamp!
		var expErr error
		h.svc.testBeforeAdmit = func(string) {
			stNow, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
			if err != nil {
				expErr = err
				return
			}
			past := time.Now().UTC().Add(-2 * time.Second)
			_, expErr = h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
				CallerID:         "test-admin",
				IdempotencyKey:   "expire_during_lock_wait",
				TelegramUID:      m13TestUserBUID,
				Permission:       store.PermissionUse,
				Enabled:          true,
				ExpiresAt:        &past,
				ExpectedRevision: stNow.Revision,
				Now:              time.Now().UTC().Add(-5 * time.Second),
			})
		}
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_exp", m13TestUserBUID, m13TestUserBUID, panelID, m13FindBtn(t, mk, "确认测速")))
		h.botAPI.waitFor(t, "expired grant rejection edit", 4*time.Second, func() bool {
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(panelID)
			return strings.Contains(txt, "权限") || strings.Contains(txt, "未创建") || strings.Contains(txt, "已变更")
		})
		if expErr != nil {
			t.Fatalf("failed to expire grant during lock wait: %v", expErr)
		}
		if h.beA.dials.Load() != 0 {
			t.Fatalf("expired grant during lock wait must create 0 dials, got %d", h.beA.dials.Load())
		}
		// Verify strictly 0 tasks in SQLite for User B!
		stB, _ := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
		tasksB, _, _, _, _ := h.st.ListTasks(ctx, stB.OwnerNamespaceID, 10, false, 0, "")
		if len(tasksB) != 0 {
			t.Fatalf("lock-wait cross-expiry must create 0 tasks, got %d", len(tasksB))
		}
	})

	// 3c. Post-429 expiry before result retry -> live M07 recheck suppresses retry, records suppressed, 0 post-expiry sends!
	t.Run("post_429_expiry_suppresses_result_retry", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{})
		ctx := context.Background()
		h.botAPI.registerFile("doc_429_exp", "documents/429_exp.yaml", []byte(m13SyntheticNodesYAML), int64(len(m13SyntheticNodesYAML)))

		h.botAPI.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA × HK", Document{
			FileID:   "doc_429_exp",
			FileName: "429_exp.yaml",
			FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botAPI.waitFor(t, "confirm page for 429-expiry test", 4*time.Second, func() bool {
			if len(h.botAPI.sentMsgIDs) == 0 {
				return false
			}
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
			return strings.Contains(txt, "预计：")
		})
		panelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(panelID)

		// Enqueue a 429 on page 1 detail sendMessage (RetryAfter = 250ms), and expire User B's grant
		// immediately when page 1 starts (so during the 250ms retry wait, the grant expires)!
		var exp429Err error
		exp429Done := make(chan struct{})
		h.svc.testBeforeResultPage = func(taskID, backendID string, pageIndex int) {
			if backendID == "beA" && pageIndex == 1 {
				h.botAPI.enqueueSendFault(&APIError{
					Method:               "sendMessage",
					HTTPStatus:           429,
					ErrorCode:            429,
					Description:          "Too Many Requests: retry after 1",
					RetryAfter:           250 * time.Millisecond,
					FromTelegramEnvelope: true,
				})
				go func() {
					defer close(exp429Done)
					time.Sleep(60 * time.Millisecond)
					stNow, err := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
					if err != nil {
						exp429Err = err
						return
					}
					past := time.Now().UTC().Add(-1 * time.Second)
					_, exp429Err = h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
						CallerID:         "test-admin",
						IdempotencyKey:   "expire_during_429_wait",
						TelegramUID:      m13TestUserBUID,
						Permission:       store.PermissionUse,
						Enabled:          true,
						ExpiresAt:        &past,
						ExpectedRevision: stNow.Revision,
						Now:              time.Now().UTC().Add(-5 * time.Second),
					})
				}()
			}
		}

		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_429exp", m13TestUserBUID, m13TestUserBUID, panelID, m13FindBtn(t, mk, "确认测速")))
		h.botAPI.waitFor(t, "post-429 expiry suppression", 5*time.Second, func() bool {
			return h.svc.Stats().ResultsSuppressed >= 1
		})
		<-exp429Done
		if exp429Err != nil {
			t.Fatalf("failed to expire grant during 429 wait: %v", exp429Err)
		}
		h.botAPI.mu.Lock()
		for _, m := range h.botAPI.sentMessages {
			if strings.Contains(m.Text, "KoiGo · beA") {
				h.botAPI.mu.Unlock()
				t.Fatalf("post-429 expired grant must NOT send result detail message:\n%s", m.Text)
			}
		}
		h.botAPI.mu.Unlock()
		stB, _ := h.st.LookupTelegramGrantState(ctx, h.cfg.Telegram.Keys, m13TestUserBUID, time.Now().UTC())
		tasksB, _, _, _, _ := h.st.ListTasks(ctx, stB.OwnerNamespaceID, 10, false, 0, "")
		dels, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), stB.OwnerNamespaceID, tasksB[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		foundSup := false
		for _, d := range dels {
			if d.BackendID == "beA" && d.PageIndex == 1 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
				foundSup = true
			}
		}
		if !foundSup {
			t.Fatalf("expected beA page 1 suppressed after 429 expiry, got %+v", dels)
		}
	})

	// 4. Delivery 403 failure does NOT fail SQLite task or trigger re-test; restart + /status recovers cleanly!
	t.Run("delivery_403_isolation_and_restart_status_recovery", func(t *testing.T) {
		h := newM13TestHarness(t, m13HarnessOpts{})
		ctx := context.Background()

		// Create a draft session (to test restart_invalidated) AND a committed succeeded task (with 403 on result send!).
		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/ping?s=beA probe"))
		h.botAPI.waitFor(t, "confirm page", 4*time.Second, func() bool {
			if len(h.botAPI.sentMsgIDs) == 0 {
				return false
			}
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(h.botAPI.sentMsgIDs[0])
			return strings.Contains(txt, "预计：")
		})
		taskPanelID := h.botAPI.lastSentMsgID()
		_, mk := h.botAPI.lastPanelMarkupAndID(taskPanelID)
		confBtn := m13FindBtn(t, mk, "确认测速")

		// Queue explicit 403 Forbidden on the per-backend text result SendMessage!
		h.botAPI.enqueueSendFault(&APIError{
			Method:               "sendMessage",
			HTTPStatus:           403,
			ErrorCode:            403,
			Description:          "Forbidden: bot was blocked by the user",
			FromTelegramEnvelope: true,
		})
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_conf_403", m13TestAdminUID, m13TestAdminUID, taskPanelID, confBtn))
		h.botAPI.waitFor(t, "terminal summary despite 403 detail fail", 5*time.Second, func() bool {
			txt, _ := h.botAPI.lastPanelMarkupAndIDLocked(taskPanelID)
			return strings.Contains(txt, "【测速任务已完成】")
		})
		time.Sleep(150 * time.Millisecond)

		subj, _ := h.tgAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 10, false, 0, "")
		if len(tasks) != 1 || tasks[0].Status != store.TaskSucceeded {
			t.Fatalf("delivery 403 must NOT alter SQLite task status: tasks=%+v", tasks)
		}
		if h.beA.dials.Load() != 1 {
			t.Fatalf("delivery 403 must NOT trigger re-test: dials=%d", h.beA.dials.Load())
		}
		deliveries, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subj.OwnerID, tasks[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		foundFailedDetail := false
		for _, d := range deliveries {
			if d.BackendID == "beA" && d.DeliveryStatus == store.TelegramDeliveryFailed {
				foundFailedDetail = true
			}
		}
		if !foundFailedDetail {
			t.Fatalf("expected independent delivery_status=failed for beA result in SQLite, got %+v", deliveries)
		}

		// Also leave an active uncommitted draft panel before restart!
		sentBefore := h.botAPI.sentCount()
		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/test"))
		h.botAPI.waitFor(t, "draft /test panel", 3*time.Second, func() bool { return len(h.botAPI.sentMsgIDs) > sentBefore })
		draftPanelID := h.botAPI.lastSentMsgID()
		_, draftMk := h.botAPI.lastPanelMarkupAndID(draftPanelID)
		oldDraftBtn := m13FindBtn(t, draftMk, "取消")

		// Restart Service (keeping same SQLite DB)!
		shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = h.svc.Shutdown(shutCtx)
		cancel()

		subCvtPol := BuildSubconverterPolicy(h.cfg, h.catalog)
		svc2, err := NewService(ServiceOptions{
			Config:              h.cfg.Telegram,
			Store:               h.st,
			Authorizer:          h.tgAuth,
			Catalog:             h.catalog,
			Resolver:            h.resolver,
			Client:              h.botAPI,
			Logger:              &h.logBuf,
			Admitter:            h.admitter,
			Scheduler:           h.sched,
			Broker:              h.broker,
			Health:              h.tracker,
			SourceReader:        h.reader,
			SubconverterPolicy:  &subCvtPol,
			ProgressMinInterval: 20 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		h.svc = svc2
		if err := svc2.Start(ctx); err != nil {
			t.Fatal(err)
		}

		// Old draft button after restart -> rejected as restart_invalidated (never revives draft)!
		ansBefore := h.botAPI.answeredCount()
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_old_draft", m13TestAdminUID, m13TestAdminUID, draftPanelID, oldDraftBtn))
		h.botAPI.waitFor(t, "old draft rejection after restart", 3*time.Second, func() bool { return len(h.botAPI.answeredCallbacks) > ansBefore })
		if !strings.Contains(h.botAPI.lastAnswerText(), "重启") {
			t.Fatalf("expected restart_invalidated notice, got %q", h.botAPI.lastAnswerText())
		}

		// Old committed task button after restart -> directs to /status with task ID, 0 re-execution!
		ansBefore = h.botAPI.answeredCount()
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_old_task", m13TestAdminUID, m13TestAdminUID, taskPanelID, confBtn))
		h.botAPI.waitFor(t, "old task redirect to /status", 3*time.Second, func() bool { return len(h.botAPI.answeredCallbacks) > ansBefore })
		if !strings.Contains(h.botAPI.lastAnswerText(), "/status") {
			t.Fatalf("expected /status guidance on old committed task button, got %q", h.botAPI.lastAnswerText())
		}

		// DM `/status` recovers persisted succeeded task & explicitly views persisted result with 0 new backend dials!
		sentBefore = h.botAPI.sentCount()
		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/status"))
		h.botAPI.waitFor(t, "/status list panel", 3*time.Second, func() bool { return len(h.botAPI.sentMsgIDs) > sentBefore })
		statusPanelID := h.botAPI.lastSentMsgID()
		statusTxt, statusMk := h.botAPI.lastPanelMarkupAndID(statusPanelID)
		if !strings.Contains(statusTxt, tasks[0].ID[:12]) {
			t.Fatalf("/status missing recovered task %s:\n%s", tasks[0].ID, statusTxt)
		}

		sentBefore = h.botAPI.sentCount()
		viewBtn := m13FindBtn(t, statusMk, "查看已持久化结果")
		h.waitButtonReady(t, statusPanelID, viewBtn)
		h.botAPI.push(m13CallbackUpdate(h.nextUpd(), "cb_st_view", m13TestAdminUID, m13TestAdminUID, statusPanelID, viewBtn))
		h.botAPI.waitFor(t, "explicit persisted result view via /status", 4*time.Second, func() bool {
			for i := sentBefore; i < len(h.botAPI.sentMessages); i++ {
				if strings.Contains(h.botAPI.sentMessages[i].Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})
		if h.beA.dials.Load() != 1 {
			t.Fatalf("explicit /status view MUST NOT re-execute test! dials=%d", h.beA.dials.Load())
		}
		// User B sending `/status` MUST NOT see User A's task!
		sentBefore = h.botAPI.sentCount()
		h.botAPI.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botAPI.waitFor(t, "User B /status isolated", 3*time.Second, func() bool { return len(h.botAPI.sentMessages) > sentBefore })
		userBStatus := h.botAPI.lastSentText()
		if strings.Contains(userBStatus, tasks[0].ID[:12]) || !strings.Contains(userBStatus, "暂无") {
			t.Fatalf("User B /status leaked User A task:\n%s", userBStatus)
		}
	})
}

// Compile-time check that errors package is used for sentinel checks if extended.
var _ = errors.Is
var _ = strconv.Itoa
