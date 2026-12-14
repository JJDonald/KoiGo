package telegram

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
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

	"github.com/gorilla/websocket"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/render"
	"github.com/JJDonald/KoiGo/internal/render/testfont"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

type m14RecordedUpload struct {
	Timestamp       time.Time
	Method          string
	ChatID          int64
	MessageThreadID int64
	Filename        string
	Caption         string
	ProtectContent  bool
	PNG             []byte
	Width           int
	Height          int
	HTTPStatus      int
}

type m14HTTPFault struct {
	HTTPStatus int
	RawBody    string
	DropConn   bool
	HoldCh     <-chan struct{} // optional barrier held while request is in-flight on the wire
}

type m14LoopbackBotServer struct {
	srv *httptest.Server

	mu                     sync.Mutex
	nextMsgID              int64
	pendingUpds            []Update
	updNotify              chan struct{}
	sentMsgs               []SendMessageParams
	sentMsgIDs             []int64
	editedMsgs             []EditMessageTextParams
	editTimes              []time.Time
	editStatuses           []int
	answers                []AnswerCallbackQueryParams
	answerTimes            []time.Time
	uploads                []m14RecordedUpload
	photoFaults            []m14HTTPFault
	docFaults              []m14HTTPFault
	sendMsgFaults          []m14HTTPFault
	editFaultsByMsgID      map[int64][]m14HTTPFault
	postRecordSuccessDelay time.Duration
	postRecordSendGate     func(SendMessageParams) <-chan struct{}
	postRecordEditGate     func(EditMessageTextParams) <-chan struct{}
	getUpdCalls            int
	notifyCh               chan struct{}
}

func startM14LoopbackBotServer(t *testing.T) *m14LoopbackBotServer {
	t.Helper()
	b := &m14LoopbackBotServer{
		nextMsgID:         3000,
		updNotify:         make(chan struct{}),
		notifyCh:          make(chan struct{}),
		editFaultsByMsgID: make(map[int64][]m14HTTPFault),
	}
	b.srv = httptest.NewServer(http.HandlerFunc(b.serveHTTP))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *m14LoopbackBotServer) broadcastLocked() {
	close(b.notifyCh)
	b.notifyCh = make(chan struct{})
}

func (b *m14LoopbackBotServer) push(ups ...Update) {
	b.mu.Lock()
	b.pendingUpds = append(b.pendingUpds, ups...)
	close(b.updNotify)
	b.updNotify = make(chan struct{})
	b.mu.Unlock()
}

func (b *m14LoopbackBotServer) enqueuePhotoFault(f m14HTTPFault) {
	b.mu.Lock()
	b.photoFaults = append(b.photoFaults, f)
	b.mu.Unlock()
}

func (b *m14LoopbackBotServer) enqueueDocFault(f m14HTTPFault) {
	b.mu.Lock()
	b.docFaults = append(b.docFaults, f)
	b.mu.Unlock()
}

func (b *m14LoopbackBotServer) enqueueSendMsgFault(f m14HTTPFault) {
	b.mu.Lock()
	b.sendMsgFaults = append(b.sendMsgFaults, f)
	b.mu.Unlock()
}

func (b *m14LoopbackBotServer) enqueueEditFaultForMsg(msgID int64, f m14HTTPFault) {
	b.mu.Lock()
	b.editFaultsByMsgID[msgID] = append(b.editFaultsByMsgID[msgID], f)
	b.mu.Unlock()
}

func (b *m14LoopbackBotServer) waitFor(t *testing.T, desc string, timeout time.Duration, pred func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		b.mu.Lock()
		ok := pred()
		ch := b.notifyCh
		b.mu.Unlock()
		if ok {
			return
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			b.mu.Lock()
			var lastEd, lastSent, lastAns string
			if len(b.editedMsgs) > 0 {
				lastEd = b.editedMsgs[len(b.editedMsgs)-1].Text
			}
			if len(b.sentMsgs) > 0 {
				lastSent = b.sentMsgs[len(b.sentMsgs)-1].Text
			}
			if len(b.answers) > 0 {
				lastAns = b.answers[len(b.answers)-1].Text
			}
			t.Fatalf("timed out waiting for %s (sent=%d edited=%d answers=%d uploads=%d lastAns=%q lastEd=%q lastSent=%q)",
				desc, len(b.sentMsgs), len(b.editedMsgs), len(b.answers), len(b.uploads), lastAns, lastEd, lastSent)
			b.mu.Unlock()
		}
		select {
		case <-ch:
		case <-time.After(rem):
		}
	}
}

func (b *m14LoopbackBotServer) snapshot() (sent []SendMessageParams, sentIDs []int64, edited []EditMessageTextParams, answers []AnswerCallbackQueryParams, uploads []m14RecordedUpload) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sent = append([]SendMessageParams(nil), b.sentMsgs...)
	sentIDs = append([]int64(nil), b.sentMsgIDs...)
	edited = append([]EditMessageTextParams(nil), b.editedMsgs...)
	answers = append([]AnswerCallbackQueryParams(nil), b.answers...)
	uploads = append([]m14RecordedUpload(nil), b.uploads...)
	return
}

func (b *m14LoopbackBotServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	prefix := "/bot" + m13TestBotToken + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, `{"ok":false,"error_code":401,"description":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, prefix)
	switch method {
	case "getMe":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": User{ID: m13TestBotID, IsBot: true, FirstName: "M14Bot", Username: "koigo_m14_bot"},
		})
	case "getWebhookInfo":
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": WebhookInfo{}})
	case "getUpdates":
		raw, _ := io.ReadAll(r.Body)
		var gp GetUpdatesParams
		if len(bytes.TrimSpace(raw)) > 0 {
			_ = DecodeJSONLossless(raw, &gp)
		}
		deadline := time.Now().Add(40 * time.Millisecond)
		for {
			b.mu.Lock()
			b.getUpdCalls++
			if gp.Offset > 0 && len(b.pendingUpds) > 0 {
				kept := b.pendingUpds[:0]
				for _, u := range b.pendingUpds {
					if u.UpdateID >= gp.Offset {
						kept = append(kept, u)
					}
				}
				b.pendingUpds = kept
			}
			var batch []Update
			for _, u := range b.pendingUpds {
				if gp.Offset == 0 || u.UpdateID >= gp.Offset {
					batch = append(batch, u)
				}
			}
			ch := b.updNotify
			b.broadcastLocked()
			b.mu.Unlock()
			if len(batch) > 0 {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": batch})
				return
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []Update{}})
				return
			}
			select {
			case <-ch:
			case <-r.Context().Done():
				return
			case <-time.After(rem):
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []Update{}})
				return
			}
		}
	case "sendMessage":
		raw, _ := io.ReadAll(r.Body)
		var p SendMessageParams
		_ = DecodeJSONLossless(raw, &p)
		b.mu.Lock()
		var fault *m14HTTPFault
		if len(b.sendMsgFaults) > 0 {
			f := b.sendMsgFaults[0]
			b.sendMsgFaults = b.sendMsgFaults[1:]
			fault = &f
		}
		delay := b.postRecordSuccessDelay
		var gate <-chan struct{}
		if fault == nil && b.postRecordSendGate != nil {
			gate = b.postRecordSendGate(p)
		}
		b.nextMsgID++
		id := b.nextMsgID
		b.sentMsgs = append(b.sentMsgs, p)
		b.sentMsgIDs = append(b.sentMsgIDs, id)
		b.broadcastLocked()
		b.mu.Unlock()
		if fault != nil {
			if fault.HoldCh != nil {
				select {
				case <-fault.HoldCh:
				case <-r.Context().Done():
					return
				}
			}
			writeM14Fault(w, *fault)
			return
		}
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
				MessageID: id, Chat: Chat{ID: p.ChatID}, Text: p.Text,
				MessageThreadID: p.MessageThreadID, ProtectContent: p.ProtectContent,
				ReplyMarkup: p.ReplyMarkup,
			},
		})
	case "editMessageText":
		raw, _ := io.ReadAll(r.Body)
		var p EditMessageTextParams
		_ = DecodeJSONLossless(raw, &p)
		now := time.Now()
		b.mu.Lock()
		var fault *m14HTTPFault
		if q := b.editFaultsByMsgID[p.MessageID]; len(q) > 0 {
			f := q[0]
			b.editFaultsByMsgID[p.MessageID] = q[1:]
			fault = &f
		}
		st := http.StatusOK
		if fault != nil {
			st = fault.HTTPStatus
		}
		delay := b.postRecordSuccessDelay
		var gate <-chan struct{}
		if fault == nil && b.postRecordEditGate != nil {
			gate = b.postRecordEditGate(p)
		}
		b.editedMsgs = append(b.editedMsgs, p)
		b.editTimes = append(b.editTimes, now)
		b.editStatuses = append(b.editStatuses, st)
		b.broadcastLocked()
		b.mu.Unlock()
		if fault != nil {
			if fault.HoldCh != nil {
				select {
				case <-fault.HoldCh:
				case <-r.Context().Done():
					return
				}
			}
			writeM14Fault(w, *fault)
			return
		}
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
				MessageID: p.MessageID, Chat: Chat{ID: p.ChatID}, Text: p.Text, ReplyMarkup: p.ReplyMarkup,
			},
		})
	case "answerCallbackQuery":
		raw, _ := io.ReadAll(r.Body)
		var p AnswerCallbackQueryParams
		_ = DecodeJSONLossless(raw, &p)
		now := time.Now()
		b.mu.Lock()
		b.answers = append(b.answers, p)
		b.answerTimes = append(b.answerTimes, now)
		b.broadcastLocked()
		b.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	case "sendPhoto", "sendDocument":
		b.handleMedia(w, r, method)
	default:
		http.Error(w, `{"ok":false,"error_code":403,"description":"Forbidden"}`, http.StatusForbidden)
	}
}

func (b *m14LoopbackBotServer) handleMedia(w http.ResponseWriter, r *http.Request, method string) {
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, `{"ok":false,"error_code":400,"description":"Bad Request: multipart required"}`, http.StatusBadRequest)
		return
	}
	var rec m14RecordedUpload
	rec.Method = method
	for {
		part, pErr := mr.NextPart()
		if pErr == io.EOF {
			break
		}
		if pErr != nil {
			http.Error(w, `{"ok":false,"error_code":400,"description":"Bad Request"}`, http.StatusBadRequest)
			return
		}
		data, _ := io.ReadAll(part)
		_ = part.Close()
		switch part.FormName() {
		case "chat_id":
			rec.ChatID, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		case "message_thread_id":
			rec.MessageThreadID, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		case "caption":
			rec.Caption = string(data)
		case "protect_content":
			rec.ProtectContent = strings.EqualFold(strings.TrimSpace(string(data)), "true")
		case "photo", "document":
			rec.Filename = part.FileName()
			rec.PNG = data
			if cfg, dErr := png.DecodeConfig(bytes.NewReader(data)); dErr == nil {
				rec.Width = cfg.Width
				rec.Height = cfg.Height
			}
		}
	}

	b.mu.Lock()
	var fault *m14HTTPFault
	if method == "sendPhoto" && len(b.photoFaults) > 0 {
		f := b.photoFaults[0]
		b.photoFaults = b.photoFaults[1:]
		fault = &f
	} else if method == "sendDocument" && len(b.docFaults) > 0 {
		f := b.docFaults[0]
		b.docFaults = b.docFaults[1:]
		fault = &f
	}
	b.nextMsgID++
	msgID := b.nextMsgID
	rec.Timestamp = time.Now()
	rec.HTTPStatus = http.StatusOK
	if fault != nil {
		rec.HTTPStatus = fault.HTTPStatus
	}
	b.uploads = append(b.uploads, rec)
	b.broadcastLocked()
	b.mu.Unlock()

	if fault != nil {
		if fault.HoldCh != nil {
			select {
			case <-fault.HoldCh:
			case <-r.Context().Done():
				return
			}
		}
		writeM14Fault(w, *fault)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true,
		"result": Message{
			MessageID: msgID, Chat: Chat{ID: rec.ChatID}, Text: rec.Caption,
			MessageThreadID: rec.MessageThreadID, ProtectContent: rec.ProtectContent,
		},
	})
}

func writeM14Fault(w http.ResponseWriter, f m14HTTPFault) {
	if f.DropConn {
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
		panic(http.ErrAbortHandler)
	}
	status := f.HTTPStatus
	if status == 0 {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, f.RawBody)
}

type m14MockBackend struct {
	id                  string
	token               string
	srv                 *httptest.Server
	wsAddr              string
	dials               atomic.Int64
	allFailed           bool
	zeroDownloadFastRTT bool
}

func startM14MockBackend(id, token string, allFailed bool) *m14MockBackend {
	return startM14MockBackendWithMode(id, token, allFailed, false)
}

func startM14MockBackendWithMode(id, token string, allFailed, zeroDownloadFastRTT bool) *m14MockBackend {
	b := &m14MockBackend{id: id, token: token, allFailed: allFailed, zeroDownloadFastRTT: zeroDownloadFastRTT}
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
		mats := make([]string, 0, len(req.Options.Matrices))
		for _, m := range req.Options.Matrices {
			mats = append(mats, string(m.Type))
		}
		recs := make([]map[string]any, 0, len(req.Nodes))
		for idx, node := range req.Nodes {
			var res []map[string]any
			if b.allFailed {
				// Return zero/no-data matrices so every slot is unusable!
				for _, mt := range mats {
					switch mt {
					case "TEST_PING_RTT", "TEST_PING_CONN", "SPEED_AVERAGE", "SPEED_MAX":
						res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":0}`})
					}
				}
			} else {
				rtt := 20 + idx*18
				httpMs := 40 + idx*22
				avgBps := (idx + 1) * 5_000_000
				if idx == 2 && len(req.Nodes) == 3 {
					avgBps = 12_500_000 // exact decimal 12.50 MB/s
				}
				maxBps := avgBps + 4_000_000
				if b.zeroDownloadFastRTT && idx == 0 {
					// M14-R05 counterexample: node 0 has ultra-fast RTT=22ms, HTTP=35ms, but zero_download (usable=false)!
					rtt = 22
					httpMs = 35
					avgBps = 0
					maxBps = 0
				} else if b.zeroDownloadFastRTT {
					rtt = 45 + idx*20
					httpMs = 70 + idx*20
				}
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
						if avgBps == 0 {
							res = append(res, map[string]any{"Type": mt, "Payload": `{"Max":0,"Average":0,"Speeds":[0,0,0,0,0]}`})
						} else {
							// Real Miaospeed SPEED_PER_SECOND format with an intentional gap (0) at second 3!
							res = append(res, map[string]any{
								"Type":    mt,
								"Payload": fmt.Sprintf(`{"Max":%d,"Average":%d,"Speeds":[%d,%d,0,%d,%d]}`, maxBps, avgBps, avgBps-2_000_000, avgBps, avgBps+1_000_000, maxBps),
							})
						}
					case "UDP_TYPE":
						res = append(res, map[string]any{"Type": mt, "Payload": `{"Value":"FullCone"}`})
					}
				}
			}
			rec := map[string]any{
				"ProxyInfo": map[string]any{"Name": node.Name, "Type": "ss"},
				"Matrices":  res,
			}
			recs = append(recs, rec)
			_ = conn.WriteJSON(map[string]any{
				"ID":       req.Basics.ID,
				"Progress": map[string]any{"Index": idx, "Record": rec},
			})
		}
		_ = conn.WriteJSON(map[string]any{
			"ID":     req.Basics.ID,
			"Result": map[string]any{"Results": recs},
		})
	}))
	b.wsAddr = strings.TrimPrefix(b.srv.URL, "http://")
	return b
}

func (b *m14MockBackend) close() { b.srv.Close() }

type m14HarnessOpts struct {
	fontMode              string // "cjk" | "latin_only" | "empty_dir" | "none"
	rowsPerPage           int
	maxPagesPerTask       int
	maxEncodedBytes       int64
	maxNodesPerTask       int
	allFailedBackends     bool
	zeroDownloadFastRTT   bool
	renderOptionsOverride *render.RenderOptions
	nodesYAML             string
	onUnitViewRendered    func(render.DesensitizedViewSummary)
	pagerTTL              time.Duration
	pagerReapInterval     time.Duration
}

type m14Harness struct {
	t                  *testing.T
	dir                string
	cfg                *config.ResolvedServeConfig
	st                 *store.Store
	auth               *access.TelegramAuthorizer
	botSrv             *m14LoopbackBotServer
	beA                *m14MockBackend
	beB                *m14MockBackend
	sched              *scheduler.Scheduler
	broker             *events.Broker
	svc                *Service
	reader             *m13CountableSourceReader
	onUnitViewRendered func(render.DesensitizedViewSummary)
	pagerTTL           time.Duration
	pagerReapInterval  time.Duration
	updSeq             atomic.Int64
	msgSeq             atomic.Int64
}

func newM14Harness(t *testing.T, opts m14HarnessOpts) *m14Harness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "private", "m14-test.db")
	resRoot := filepath.Join(dir, "resources")
	fontsDir := filepath.Join(resRoot, "fonts")

	switch opts.fontMode {
	case "", "cjk":
		if err := os.MkdirAll(fontsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fontsDir, "synth-cjk.ttf"), testfont.BuildSyntheticCJKTTF(), 0o600); err != nil {
			t.Fatal(err)
		}
	case "latin_only":
		if err := os.MkdirAll(fontsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fontsDir, "latin.ttf"), testfont.BuildLatinOnlyTTF(), 0o600); err != nil {
			t.Fatal(err)
		}
	case "empty_dir":
		if err := os.MkdirAll(fontsDir, 0o700); err != nil {
			t.Fatal(err)
		}
	case "none":
		resRoot = ""
	}

	beA := startM14MockBackendWithMode("beA", "tok-bea", opts.allFailedBackends, opts.zeroDownloadFastRTT)
	beB := startM14MockBackendWithMode("beB", "tok-beb", opts.allFailedBackends, opts.zeroDownloadFastRTT)
	t.Cleanup(beA.close)
	t.Cleanup(beB.close)

	rawKoipy, err := os.ReadFile(filepath.Join("..", "..", "examples", "koipy-m13-bot.synthetic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	koipyText := string(rawKoipy)
	koipyText = strings.Replace(koipyText, "bea.example.invalid:443", beA.wsAddr, 1)
	koipyText = strings.Replace(koipyText, "beb.example.invalid:443", beB.wsAddr, 1)
	koipyText = strings.ReplaceAll(koipyText, "tls: true", "tls: false")
	koipyPath := filepath.Join(dir, "koipy-m14.yaml")
	if err := os.WriteFile(koipyPath, []byte(koipyText), 0o600); err != nil {
		t.Fatal(err)
	}

	dataKeyEnv := "KOIGO_M14_DK"
	indexKeyEnv := "KOIGO_M14_IK"
	t.Setenv(dataKeyEnv, randomKey32B64(t))
	t.Setenv(indexKeyEnv, randomKey32B64(t))
	t.Setenv("KOIGO_SERVE_HMAC_SECRET", "m14-acceptance-hmac-secret-1234567890")
	t.Setenv("KOIGO_API_DEMO_TOKEN", "m14-acceptance-api-token")
	t.Setenv("KOIGO_BACKEND_BEA_TOKEN", "tok-bea")
	t.Setenv("KOIGO_BACKEND_BEB_TOKEN", "tok-beb")
	t.Setenv("KOIGO_BACKEND_BEHIDDEN_TOKEN", "tok-behidden")
	t.Setenv("KOIGO_TEST_BOT_TOKEN", m13TestBotToken)

	planRep, planCode := migrate.Plan(migrate.PlanOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: dataKeyEnv, IndexKeyEnv: indexKeyEnv,
	})
	if planCode != migrate.ExitOK {
		t.Fatalf("migrate.Plan: code=%d findings=%+v", planCode, planRep.Findings)
	}
	if _, applyCode := migrate.Apply(context.Background(), migrate.ApplyOptions{
		ConfigPath: koipyPath, TargetPath: dbPath, KeyEnv: dataKeyEnv, IndexKeyEnv: indexKeyEnv, ExpectPlanID: planRep.PlanID,
	}); applyCode != migrate.ExitOK {
		t.Fatalf("migrate.Apply failed: code=%d", applyCode)
	}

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
	if resRoot != "" {
		serveText = strings.Replace(serveText, fmt.Sprintf(`catalog_path: "%s"`, filepath.ToSlash(koipyPath)),
			fmt.Sprintf("catalog_path: \"%s\"\n  resources_root: \"%s\"", filepath.ToSlash(koipyPath), filepath.ToSlash(resRoot)), 1)
	}
	if opts.rowsPerPage > 0 {
		serveText = strings.Replace(serveText, "rows_per_page: 32", fmt.Sprintf("rows_per_page: %d", opts.rowsPerPage), 1)
	}
	if opts.maxPagesPerTask > 0 {
		serveText = strings.Replace(serveText, "max_pages_per_task: 8", fmt.Sprintf("max_pages_per_task: %d", opts.maxPagesPerTask), 1)
	}
	if opts.maxEncodedBytes > 0 {
		serveText = strings.Replace(serveText, "max_pages_per_task:", fmt.Sprintf("max_encoded_bytes: %d\n      max_pages_per_task:", opts.maxEncodedBytes), 1)
	}
	if opts.maxNodesPerTask > 0 {
		serveText = strings.ReplaceAll(serveText, "max_nodes_per_task: 50", fmt.Sprintf("max_nodes_per_task: %d", opts.maxNodesPerTask))
	}

	cfg, err := config.ParseServeConfig([]byte(serveText), dir)
	if err != nil {
		t.Fatalf("ParseServeConfig: %v", err)
	}
	st, err := store.Open(context.Background(), cfg.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	auth, err := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}
	botSrv := startM14LoopbackBotServer(t)

	nodesYAML := opts.nodesYAML
	if nodesYAML == "" {
		nodesYAML = m13SyntheticNodesYAML
	}
	imp, err := importer.New(importer.Options{Subscription: cfg.SubscriptionImport})
	if err != nil {
		t.Fatalf("importer.New: %v", err)
	}
	reader := &m13CountableSourceReader{
		imp:         imp,
		defaultBody: []byte(nodesYAML),
		subBodyByURL: map[string][]byte{
			"https://sub.example.invalid/demo": []byte(nodesYAML),
			"https://sub.example.invalid/m14":  []byte(nodesYAML),
		},
	}

	broker := events.NewBroker(32)
	tracker := health.NewTracker(3, 2)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start()
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sched.Shutdown(cctx)
	})

	h := &m14Harness{
		t: dirHarnessT(t), dir: dir, cfg: cfg, st: st, auth: auth, botSrv: botSrv,
		beA: beA, beB: beB, sched: sched, broker: broker, reader: reader,
		onUnitViewRendered: opts.onUnitViewRendered,
		pagerTTL:           opts.pagerTTL,
		pagerReapInterval:  opts.pagerReapInterval,
	}
	h.startService(opts.renderOptionsOverride)
	return h
}

func dirHarnessT(t *testing.T) *testing.T { return t }

func (h *m14Harness) startService(renderOverride *render.RenderOptions) {
	h.t.Helper()
	catalog, err := migrate.LoadStaticCatalog(migrate.Options{
		ConfigPath:    h.cfg.Telegram.CatalogPath,
		ResourcesRoot: h.cfg.Telegram.ResourcesRoot,
	})
	if err != nil {
		h.t.Fatalf("LoadStaticCatalog: %v", err)
	}
	resolver, err := command.NewResolver(catalog, h.auth)
	if err != nil {
		h.t.Fatalf("NewResolver: %v", err)
	}
	admitPol := BuildAdmitPolicy(h.cfg)
	subCvtPol := BuildSubconverterPolicy(h.cfg, catalog)
	idemSecret := h.cfg.Telegram.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
	admitter, err := command.NewAdmitter(catalog, h.auth, h.cfg.Telegram.Keys, h.sched, h.st, idemSecret, admitPol)
	if err != nil {
		h.t.Fatalf("NewAdmitter: %v", err)
	}
	resolver.BindExecutionRuntime(h.sched, h.st, idemSecret, admitPol)
	cli, err := NewHTTPClient(ClientOptions{
		Token:   m13TestBotToken,
		BaseURL: h.botSrv.srv.URL,
	})
	if err != nil {
		h.t.Fatalf("NewHTTPClient: %v", err)
	}
	svc, err := NewService(ServiceOptions{
		Config:                h.cfg.Telegram,
		Store:                 h.st,
		Authorizer:            h.auth,
		Catalog:               catalog,
		Resolver:              resolver,
		Client:                cli,
		Admitter:              admitter,
		Scheduler:             h.sched,
		Broker:                h.broker,
		SourceReader:          h.reader,
		SubconverterPolicy:    &subCvtPol,
		ProgressMinInterval:   150 * time.Millisecond,
		RenderOptionsOverride: renderOverride,
		OnUnitViewRendered:    h.onUnitViewRendered,
		PagerTTL:              h.pagerTTL,
		PagerReapInterval:     h.pagerReapInterval,
	})
	if err != nil {
		h.t.Fatalf("NewService: %v", err)
	}
	if err := svc.Start(context.Background()); err != nil {
		h.t.Fatalf("svc.Start: %v", err)
	}
	h.svc = svc
	h.t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = svc.Shutdown(cctx)
	})
}

func m14FindButtonByPrefix(markup *InlineKeyboardMarkup, prefix string) string {
	if markup == nil {
		return ""
	}
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if strings.HasPrefix(btn.Text, prefix) {
				return btn.CallbackData
			}
		}
	}
	return ""
}

func m14DMCallback(updID int64, cbID string, uid, msgID int64, data string) Update {
	return Update{
		UpdateID: updID,
		CallbackQuery: &CallbackQuery{
			ID:   cbID,
			From: &User{ID: uid, FirstName: "M14User"},
			Message: &Message{
				MessageID: msgID,
				Date:      time.Now().Unix(),
				Chat:      Chat{ID: uid, Type: "private"},
			},
			Data: data,
		},
	}
}

func (h *m14Harness) nextUpd() int64 { return h.updSeq.Add(1) }
func (h *m14Harness) nextMsg() int64 { return h.msgSeq.Add(1) }

func (h *m14Harness) sendCmdAndConfirm(uid int64, cmd string) {
	h.t.Helper()
	h.botSrv.mu.Lock()
	minEdited := len(h.botSrv.editedMsgs)
	minSent := len(h.botSrv.sentMsgs)
	h.botSrv.mu.Unlock()

	h.botSrv.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), uid, cmd))

	var targetMsgID int64
	var confirmData string
	h.botSrv.waitFor(h.t, "confirm panel for "+cmd, 5*time.Second, func() bool {
		for i := len(h.botSrv.editedMsgs) - 1; i >= minEdited; i-- {
			if data := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "确认测速"); data != "" {
				targetMsgID = h.botSrv.editedMsgs[i].MessageID
				confirmData = data
				return true
			}
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= minSent; i-- {
			if data := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "确认测速"); data != "" {
				targetMsgID = h.botSrv.sentMsgIDs[i]
				confirmData = data
				return true
			}
		}
		return false
	})
	h.waitButtonReady(h.t, targetMsgID, confirmData)
	h.botSrv.push(m14DMCallback(h.nextUpd(), fmt.Sprintf("cb_conf_%d", h.nextUpd()), uid, targetMsgID, confirmData))
}

func assertUploadedPNGValidAndClean(t *testing.T, u m14RecordedUpload, forbidden ...string) {
	t.Helper()
	if len(u.PNG) < 24 || !bytes.Equal(u.PNG[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("upload %s is not a valid PNG", u.Filename)
	}
	if _, err := png.Decode(bytes.NewReader(u.PNG)); err != nil {
		t.Fatalf("png.Decode(%s): %v", u.Filename, err)
	}
	// Check zero ancillary text chunks!
	off := 8
	for off+12 <= len(u.PNG) {
		cLen := int(binary.BigEndian.Uint32(u.PNG[off : off+4]))
		cType := string(u.PNG[off+4 : off+8])
		if cType == "tEXt" || cType == "zTXt" || cType == "iTXt" {
			t.Fatalf("PNG %s contains forbidden metadata chunk %q", u.Filename, cType)
		}
		off += 12 + cLen
		if cType == "IEND" {
			break
		}
	}
	for _, secret := range forbidden {
		if secret != "" && bytes.Contains(u.PNG, []byte(secret)) {
			t.Fatalf("secret %q leaked in PNG %s", secret, u.Filename)
		}
		if secret != "" && strings.Contains(u.Caption, secret) {
			t.Fatalf("secret %q leaked in caption of %s", secret, u.Filename)
		}
	}
}

func TestM14_A22_A23_LatencyDownloadPNGGroupAllFailedAndRestartReview(t *testing.T) {
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})

	// 1. Latency task: /ping?s=beA,beB&sort=rtt&include=HK demo -> 5 nodes filtered to 3 ([0,2,4]), 2 separate latency PNGs, quota 6/0!
	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA,beB&sort=rtt&include=HK demo")

	h.botSrv.waitFor(t, "2 latency PNG uploads", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 2
	})
	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) != 2 {
		t.Fatalf("expected 2 latency PNG uploads, got %d", len(ups))
	}
	for i, u := range ups {
		if u.Method != "sendPhoto" || !u.ProtectContent || !strings.HasPrefix(u.Filename, "koigo-ping-") {
			t.Fatalf("latency upload[%d] unexpected: method=%s protect=%v fn=%s", i, u.Method, u.ProtectContent, u.Filename)
		}
		assertUploadedPNGValidAndClean(t, u, m13TestBotToken, "https://sub.example.invalid", "tok-bea", "tok-beb")
	}

	// 2. Download task: /speed?s=beA,beB&sort=ras&include=HK demo -> 2 separate download PNGs with sparklines, cumulative quota 12/54!
	h.sendCmdAndConfirm(m13TestAdminUID, "/speed?s=beA,beB&sort=ras&include=HK demo")

	h.botSrv.waitFor(t, "2 download PNG uploads", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 4
	})
	_, _, _, _, ups = h.botSrv.snapshot()
	for i := 2; i < 4; i++ {
		u := ups[i]
		if u.Method != "sendPhoto" || !u.ProtectContent || !strings.HasPrefix(u.Filename, "koigo-speed-") {
			t.Fatalf("speed upload[%d] unexpected: method=%s protect=%v fn=%s", i, u.Method, u.ProtectContent, u.Filename)
		}
		// Speed with sparklines should be wider than latency PNG!
		if u.Width <= ups[0].Width {
			t.Fatalf("expected speed-with-sparkline PNG width (%d) > latency PNG width (%d)", u.Width, ups[0].Width)
		}
		assertUploadedPNGValidAndClean(t, u, m13TestBotToken, "https://sub.example.invalid", "tok-bea", "tok-beb")
	}

	// Verify cumulative quota: latency 6/0 + download 6/54 = 12/54, reserved 0/0!
	adminSubj, err := h.auth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
	}, time.Time{})
	if err != nil || !adminSubj.Exists {
		t.Fatalf("ResolveSubject admin: %v", err)
	}
	qd, err := h.st.GetQuotaDaily(context.Background(), adminSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
	if err != nil {
		t.Fatalf("GetQuotaDaily: %v", err)
	}
	if qd.NodesUsed != 12 || qd.WorkUsed != 54 || qd.NodesReserved != 0 || qd.WorkReserved != 0 {
		t.Fatalf("quota mismatch: got used=%d/%d reserved=%d/%d, want used=12/54 reserved=0/0",
			qd.NodesUsed, qd.WorkUsed, qd.NodesReserved, qd.WorkReserved)
	}

	// 3. Restart Service & verify /status re-view sends PNGs purely from SQLite with 0 new backend dials & 0 new quota!
	cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = h.svc.Shutdown(cctx)
	cancel()

	dialsBeforeA := h.beA.dials.Load()
	dialsBeforeB := h.beB.dials.Load()
	uploadsBefore := len(ups)

	h.startService(nil)
	// Wait until the restarted Service's poller has issued at least one getUpdates poll.
	h.botSrv.mu.Lock()
	pollsBefore := h.botSrv.getUpdCalls
	h.botSrv.mu.Unlock()
	h.botSrv.waitFor(t, "restarted service polling", 3*time.Second, func() bool {
		return h.botSrv.getUpdCalls > pollsBefore
	})
	h.botSrv.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/status"))
	var stMsgID int64
	var viewBtnData string
	h.botSrv.waitFor(t, "/status panel after restart", 5*time.Second, func() bool {
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if data := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "#1 查看已持久化结果"); data != "" {
				stMsgID = h.botSrv.sentMsgIDs[i]
				viewBtnData = data
				return true
			}
		}
		return false
	})
	h.waitButtonReady(t, stMsgID, viewBtnData)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_m14_review", m13TestAdminUID, stMsgID, viewBtnData))
	h.botSrv.waitFor(t, "re-view PNG uploads after restart", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= uploadsBefore+2
	})
	if h.beA.dials.Load() != dialsBeforeA || h.beB.dials.Load() != dialsBeforeB {
		t.Fatalf("restart /status re-view MUST NOT dial backends: beA %d->%d beB %d->%d",
			dialsBeforeA, h.beA.dials.Load(), dialsBeforeB, h.beB.dials.Load())
	}
	qdAfter, _ := h.st.GetQuotaDaily(context.Background(), adminSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
	if qdAfter.NodesUsed != 12 || qdAfter.WorkUsed != 54 {
		t.Fatalf("restart /status re-view MUST NOT consume quota: %+v", qdAfter)
	}

	// 4. All-failed unit MUST NOT generate fake green PNG; falls back to safe text!
	hFail := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", allFailedBackends: true})
	hFail.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=rtt demo")
	hFail.botSrv.waitFor(t, "all-failed text fallback", 6*time.Second, func() bool {
		for _, m := range hFail.botSrv.sentMsgs {
			if strings.Contains(m.Text, "KoiGo · beA") && strings.Contains(m.Text, "0ms(无效)") {
				return true
			}
		}
		return false
	})
	_, _, _, _, failUps := hFail.botSrv.snapshot()
	if len(failUps) != 0 {
		t.Fatalf("all-failed unit MUST NOT upload PNGs, got %d", len(failUps))
	}
}

func TestM14_A23_Routing3999Vs4000AspectByteRepaginationAndMaxPagesPager(t *testing.T) {
	// 1. Exact 3999px height -> sendPhoto (non-cropping).
	o3999 := render.DefaultRenderOptions()
	o3999.CanvasHeight = 3999
	h3999 := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", renderOptionsOverride: &o3999})
	h3999.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
	h3999.botSrv.waitFor(t, "3999px upload", 6*time.Second, func() bool { return len(h3999.botSrv.uploads) >= 1 })
	_, _, _, _, u3999 := h3999.botSrv.snapshot()
	if u3999[0].Method != "sendPhoto" || u3999[0].Height != 3999 {
		t.Fatalf("3999px got method=%s height=%d, want sendPhoto height=3999", u3999[0].Method, u3999[0].Height)
	}

	// 2. Exact 4000px height -> sendDocument (non-cropping!).
	o4000 := render.DefaultRenderOptions()
	o4000.CanvasHeight = 4000
	h4000 := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", renderOptionsOverride: &o4000})
	h4000.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
	h4000.botSrv.waitFor(t, "4000px upload", 6*time.Second, func() bool { return len(h4000.botSrv.uploads) >= 1 })
	_, _, _, _, u4000 := h4000.botSrv.snapshot()
	if u4000[0].Method != "sendDocument" || u4000[0].Height != 4000 {
		t.Fatalf("4000px got method=%s height=%d, want sendDocument height=4000", u4000[0].Method, u4000[0].Height)
	}

	// 3. Aspect ratio > 20 (160x3300: aspect 20.625 > 20, both < 4000, sum 3460 <= 10000) -> sendDocument!
	oAspect := render.DefaultRenderOptions()
	oAspect.CanvasWidth = 160
	oAspect.CanvasHeight = 3300
	hAsp := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", renderOptionsOverride: &oAspect})
	hAsp.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
	hAsp.botSrv.waitFor(t, "aspect>20 upload", 6*time.Second, func() bool { return len(hAsp.botSrv.uploads) >= 1 })
	_, _, _, _, uAsp := hAsp.botSrv.snapshot()
	if uAsp[0].Method != "sendDocument" {
		t.Fatalf("aspect>20 got method=%s, want sendDocument", uAsp[0].Method)
	}

	// 4. Total pages > max_pages_per_task: 3 filtered HK nodes, rows_per_page=1, max_pages_per_task=1 ->
	//    auto-sends page 1, emits owner-bound on-demand pagination panel for pages 2 & 3!
	hPg := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
	hPg.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

	var pagerMsgID int64
	var nextBtnData string
	hPg.botSrv.waitFor(t, "overflow pagination panel", 6*time.Second, func() bool {
		if len(hPg.botSrv.uploads) < 1 {
			return false
		}
		for i := len(hPg.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if data := m14FindButtonByPrefix(hPg.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); data != "" {
				pagerMsgID = hPg.botSrv.sentMsgIDs[i]
				nextBtnData = data
				return true
			}
		}
		return false
	})
	if _, _, _, _, upNow := hPg.botSrv.snapshot(); len(upNow) != 1 {
		t.Fatalf("expected exactly 1 auto-sent PNG page before on-demand clicks, got %d", len(upNow))
	}

	// Non-owner attempt on pager button MUST be rejected with 0 new uploads!
	hPg.waitButtonReady(t, pagerMsgID, nextBtnData)
	dialsBefore := hPg.beA.dials.Load()
	ansBefore := len(hPg.botSrv.answers)
	hPg.botSrv.push(m14DMCallback(hPg.nextUpd(), "cb_non_owner_pager", m13TestUserBUID, pagerMsgID, nextBtnData))
	hPg.botSrv.waitFor(t, "non-owner pager rejection", 4*time.Second, func() bool {
		return len(hPg.botSrv.answers) > ansBefore
	})
	if _, _, _, _, upNow := hPg.botSrv.snapshot(); len(upNow) != 1 {
		t.Fatalf("non-owner click MUST NOT upload any PNG")
	}

	// Owner clicks 加载下一页 twice -> loads page 2 and page 3 with 0 new backend dials!
	hPg.botSrv.push(m14DMCallback(hPg.nextUpd(), "cb_owner_p2", m13TestAdminUID, pagerMsgID, nextBtnData))
	hPg.botSrv.waitFor(t, "page 2 on-demand PNG + updated pager", 6*time.Second, func() bool {
		if len(hPg.botSrv.uploads) < 2 {
			return false
		}
		for i := len(hPg.botSrv.editedMsgs) - 1; i >= 0; i-- {
			if hPg.botSrv.editedMsgs[i].MessageID == pagerMsgID {
				if data := m14FindButtonByPrefix(hPg.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页"); data != "" {
					nextBtnData = data
					return true
				}
			}
		}
		return false
	})

	hPg.waitButtonReady(t, pagerMsgID, nextBtnData)
	hPg.botSrv.push(m14DMCallback(hPg.nextUpd(), "cb_owner_p3", m13TestAdminUID, pagerMsgID, nextBtnData))
	hPg.botSrv.waitFor(t, "page 3 on-demand PNG + completed pager", 6*time.Second, func() bool {
		if len(hPg.botSrv.uploads) < 3 {
			return false
		}
		for i := len(hPg.botSrv.editedMsgs) - 1; i >= 0; i-- {
			if hPg.botSrv.editedMsgs[i].MessageID == pagerMsgID && strings.Contains(hPg.botSrv.editedMsgs[i].Text, "已全部加载完成") {
				return true
			}
		}
		return false
	})
	if hPg.beA.dials.Load() != dialsBefore {
		t.Fatalf("on-demand pagination MUST NOT re-test backend!")
	}
}

func TestM14_A23_MissingFontLatinFontPostRenderRevoke429UnknownAnd403(t *testing.T) {
	// 1. Missing font dir & Latin-only font -> safe text fallback, 0 media calls, RenderFallbacks >= 1!
	for _, fm := range []string{"empty_dir", "latin_only"} {
		t.Run("fallback_"+fm, func(t *testing.T) {
			h := newM14Harness(t, m14HarnessOpts{fontMode: fm})
			h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
			h.botSrv.waitFor(t, "text fallback for "+fm, 6*time.Second, func() bool {
				for _, m := range h.botSrv.sentMsgs {
					if strings.Contains(m.Text, "KoiGo · beA") {
						return true
					}
				}
				return false
			})
			_, _, _, _, ups := h.botSrv.snapshot()
			if len(ups) != 0 {
				t.Fatalf("%s must not upload PNGs, got %d", fm, len(ups))
			}
			if h.svc.Stats().RenderFallbacks < 1 {
				t.Fatalf("%s expected RenderFallbacks >= 1, got %d", fm, h.svc.Stats().RenderFallbacks)
			}
		})
	}

	// 2. Post-render revoke (A23 "绘图后撤权"): User B already has use=true (revision 1 from migration);
	//    revoke right after PNG finishes rendering -> 0 uploads, suppressed!
	t.Run("post_render_revoke", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
		var revoked atomic.Bool
		h.svc.testAfterRenderPage = func(taskID, backendID string, pageIndex int) {
			if revoked.CompareAndSwap(false, true) {
				_, _ = h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
					CallerID: "admin", IdempotencyKey: "m14-revoke-b-postrender",
					TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
					ExpectedRevision: 1, Now: time.Now().UTC(),
				})
			}
		}

		// User B uses their own migrated private rule `probe_user`!
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")
		h.botSrv.waitFor(t, "post-render hook fires", 6*time.Second, func() bool { return revoked.Load() })
		time.Sleep(250 * time.Millisecond)

		_, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 0 {
			t.Fatalf("post-render revoke MUST suppress PNG upload, got %d uploads", len(ups))
		}
		if h.svc.Stats().ResultsSuppressed < 1 {
			t.Fatalf("expected ResultsSuppressed >= 1 after post-render revoke")
		}
	})

	// 2b. Revoke during 429 retry_after wait on sendPhoto -> 0 second upload attempt, suppressed!
	t.Run("revoke_during_429_media_wait", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusTooManyRequests,
			RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
		})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")
		h.botSrv.waitFor(t, "initial 429 on sendPhoto", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 1
		})
		// Immediately revoke User B while Service is sleeping retry_after=1s!
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "m14-revoke-b-during-429",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB during 429: %v", err)
		}
		time.Sleep(1300 * time.Millisecond)
		_, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 1 {
			t.Fatalf("revoke during 429 wait MUST suppress retry upload, got %d total upload attempts (want 1)", len(ups))
		}
		if h.svc.Stats().ResultsSuppressed < 1 {
			t.Fatalf("expected ResultsSuppressed >= 1 after 429-wait revoke")
		}
	})

	// 3. Explicit sendPhoto 400 rejection -> single fallback to sendDocument;
	//    AND unknown (EOF drop) on sendPhoto -> 0 retries, 0 sendDocument, 0 text fallback!
	t.Run("explicit_photo_reject_and_unknown_no_dup", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
		// Task 1: beA sendPhoto returns explicit 400 PHOTO_INVALID_DIMENSIONS -> falls back ONCE to sendDocument!
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusBadRequest,
			RawBody:    `{"ok":false,"error_code":400,"description":"Bad Request: PHOTO_INVALID_DIMENSIONS"}`,
		})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
		h.botSrv.waitFor(t, "photo->document fallback", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 2
		})
		_, _, _, _, ups := h.botSrv.snapshot()
		if ups[0].Method != "sendPhoto" || ups[1].Method != "sendDocument" || ups[1].HTTPStatus != http.StatusOK {
			t.Fatalf("expected sendPhoto(400) -> sendDocument(200), got %+v %+v", ups[0].Method, ups[1].Method)
		}

		// Task 2: sendPhoto drops connection (unknown!) -> ZERO retries, ZERO sendDocument, ZERO text fallback!
		upsBefore := len(ups)
		sentBefore := len(h.botSrv.sentMsgs)
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beB&sort=o demo")
		h.botSrv.waitFor(t, "dropped sendPhoto recorded", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= upsBefore+1
		})
		time.Sleep(300 * time.Millisecond)

		sentAfter, _, _, _, upsAfter := h.botSrv.snapshot()
		if len(upsAfter) != upsBefore+1 {
			t.Fatalf("unknown sendPhoto MUST NEVER retry or switch to sendDocument! got %d uploads after", len(upsAfter)-upsBefore)
		}
		for i := sentBefore; i < len(sentAfter); i++ {
			if strings.Contains(sentAfter[i].Text, "KoiGo · beB") {
				t.Fatalf("unknown sendPhoto MUST NEVER fall back to text: %s", sentAfter[i].Text)
			}
		}
	})

	// 4. 429 retry on sendPhoto succeeds; 403 / deleted chat stops remaining pages without altering task status or quota!
	t.Run("rate_limit_429_and_403_broken_dest", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1})
		// Inject 429 retry_after=1 on page 1, then 403 Forbidden on page 2 -> page 3 MUST NOT be attempted!
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusTooManyRequests,
			RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
		})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		h.botSrv.waitFor(t, "429 retried + 3 pages uploaded", 8*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 4 // 1 failed 429 + 3 succeeded pages
		})

		// Now test 403 on page 1 of a 3-page task -> stops immediately (1 upload attempt total, NOT 3!), task still succeeded!
		upsBefore := len(h.botSrv.uploads)
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusForbidden,
			RawBody:    `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`,
		})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beB&sort=o&include=HK demo")
		h.botSrv.waitFor(t, "403 photo failure", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= upsBefore+1
		})
		time.Sleep(300 * time.Millisecond)
		_, _, _, _, upsFinal := h.botSrv.snapshot()
		if len(upsFinal) != upsBefore+1 {
			t.Fatalf("403 broken destination must stop remaining pages (got %d upload attempts, want 1)", len(upsFinal)-upsBefore)
		}
		// Verify task status in SQLite is still succeeded and quota settled (3 + 3 = 6 nodes)!
		adminSubj, _ := h.auth.ResolveSubject(context.Background(), access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestAdminUID, ChatID: m13TestAdminUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, err := h.st.ListTasks(context.Background(), adminSubj.OwnerID, 5, false, 0, "")
		if err != nil || len(tasks) < 2 || tasks[0].Status != store.TaskSucceeded {
			t.Fatalf("403 delivery failure MUST NOT alter task status: tasks=%+v err=%v", tasks, err)
		}
		qd, _ := h.st.GetQuotaDaily(context.Background(), adminSubj.OwnerID, time.Now().UTC().Format("2006-01-02"))
		if qd.NodesUsed != 6 || qd.WorkUsed != 0 || qd.NodesReserved != 0 {
			t.Fatalf("403 delivery failure MUST NOT alter settled quota: %+v", qd)
		}
	})

	// 5. Deleted chat ("chat not found") & invalid topic ("message thread not found") stop remaining pages without rerouting or altering task status/quota.
	for _, tc := range []struct {
		name string
		desc string
	}{
		{"deleted_chat", "Bad Request: chat not found"},
		{"invalid_topic", "Bad Request: message thread not found"},
	} {
		t.Run("broken_dest_"+tc.name, func(t *testing.T) {
			h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1})
			h.botSrv.enqueuePhotoFault(m14HTTPFault{
				HTTPStatus: http.StatusBadRequest,
				RawBody:    fmt.Sprintf(`{"ok":false,"error_code":400,"description":%q}`, tc.desc),
			})
			h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
			h.botSrv.waitFor(t, tc.name+" photo failure", 6*time.Second, func() bool {
				return len(h.botSrv.uploads) >= 1
			})
			time.Sleep(250 * time.Millisecond)
			_, _, _, _, ups := h.botSrv.snapshot()
			// Must NOT fallback to sendDocument or attempt pages 2 & 3!
			if len(ups) != 1 || ups[0].Method != "sendPhoto" {
				t.Fatalf("%s must stop immediately without fallback/reroute, got %d uploads: %+v", tc.name, len(ups), ups)
			}
		})
	}

	// 6. Encoded byte cap overflow triggers automatic half-rows re-pagination without dropping rows!
	t.Run("byte_overflow_repagination", func(t *testing.T) {
		// Control 1: Render an unrestricted 3-row single-page baseline and verify it stays 1 page.
		hBase := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 3})
		hBase.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		hBase.botSrv.waitFor(t, "baseline 1-page PNG", 6*time.Second, func() bool { return len(hBase.botSrv.uploads) >= 1 })
		time.Sleep(150 * time.Millisecond)
		_, _, _, _, baseUps := hBase.botSrv.snapshot()
		if len(baseUps) != 1 {
			t.Fatalf("unrestricted 3-row baseline expected strictly 1 PNG page, got %d", len(baseUps))
		}
		assertUploadedPNGValidAndClean(t, baseUps[0], m13TestBotToken)
		fullBytes := int64(len(baseUps[0].PNG))

		// Control 2: Measure 1-row PNG sizes for the exact same 3-node dataset so we select a byte
		// cap with thousands of bytes of deterministic margin below 3-row PNG AND above 1-row PNG
		// (immune to ~50B DEFLATE compression shifts from footer timestamps or task IDs — V034-R03).
		hOneRow := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1})
		hOneRow.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		hOneRow.botSrv.waitFor(t, "1-row baseline 3 PNGs", 6*time.Second, func() bool { return len(hOneRow.botSrv.uploads) >= 3 })
		_, _, _, _, oneRowUps := hOneRow.botSrv.snapshot()
		var maxOneRowBytes int64
		for _, u := range oneRowUps {
			if sz := int64(len(u.PNG)); sz > maxOneRowBytes {
				maxOneRowBytes = sz
			}
		}
		if fullBytes <= maxOneRowBytes+1000 {
			t.Fatalf("expected wide deterministic size separation between 3-row (%d B) and 1-row (%d B) PNGs", fullBytes, maxOneRowBytes)
		}
		capBytes := maxOneRowBytes + (fullBytes-maxOneRowBytes)/2
		if fullBytes <= capBytes {
			t.Fatalf("full 3-row PNG (%d B) must strictly exceed capBytes (%d B)", fullBytes, capBytes)
		}

		oTight := render.DefaultRenderOptions()
		oTight.RowsPerPage = 3
		oTight.MaxEncodedBytes = capBytes
		oTight.RouteLimits.DocumentMaxBytes = capBytes

		hTight := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", renderOptionsOverride: &oTight})
		hTight.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		hTight.botSrv.waitFor(t, "auto re-paginated 3 PNG pages", 6*time.Second, func() bool {
			return len(hTight.botSrv.uploads) >= 3
		})
		time.Sleep(150 * time.Millisecond)
		_, _, _, _, tightUps := hTight.botSrv.snapshot()
		if len(tightUps) != 3 {
			t.Fatalf("expected 3 complete re-paginated pages (3 -> 1 row/page), got %d", len(tightUps))
		}
		wantCaptions := []string{
			"第 1 页（行 1-1/3）",
			"第 2 页（行 2-2/3）",
			"第 3/3 页（行 3-3/3）",
		}
		wantFiles := []string{"-p01.png", "-p02.png", "-p03.png"}
		sizes := make([]int, len(tightUps))
		for i, u := range tightUps {
			sizes[i] = len(u.PNG)
			if int64(len(u.PNG)) > oTight.MaxEncodedBytes {
				t.Fatalf("re-paginated page[%d] still exceeded MaxEncodedBytes (%d > %d)", i, len(u.PNG), oTight.MaxEncodedBytes)
			}
			if !strings.Contains(u.Filename, wantFiles[i]) {
				t.Fatalf("re-paginated page[%d] filename=%q, want %q", i, u.Filename, wantFiles[i])
			}
			if !strings.Contains(u.Caption, wantCaptions[i]) {
				t.Fatalf("re-paginated page[%d] caption=%q, want row coverage %q", i, u.Caption, wantCaptions[i])
			}
			assertUploadedPNGValidAndClean(t, u, m13TestBotToken)
		}
		sentPages := make(map[int]bool, 3)
		for _, d := range queryResultDeliveries(t, hTight.cfg.DBPath) {
			if d.BackendID == "beA" && d.DeliveryStatus == store.TelegramDeliverySent {
				sentPages[d.PageIndex] = true
			}
		}
		for p := 1; p <= 3; p++ {
			if !sentPages[p] {
				t.Fatalf("expected SQLite sent receipt for re-paginated page %d, got %v", p, sentPages)
			}
		}
		t.Logf("V034-R03 byte_overflow_repagination: full3Row=%d B, max1Row=%d B, cap=%d B, split=%v B",
			fullBytes, maxOneRowBytes, capBytes, sizes)
	})
}
