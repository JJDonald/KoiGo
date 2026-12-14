package telegram_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

func privateTopicMessageUpdate(updateID, msgID, uid, threadID int64, text string) telegram.Update {
	var entities []telegram.MessageEntity
	if strings.HasPrefix(text, "/") {
		end := strings.IndexAny(text, " \t\n?")
		if end < 0 {
			end = len(text)
		}
		entities = []telegram.MessageEntity{{
			Type:   "bot_command",
			Offset: 0,
			Length: utf16Len(text[:end]),
		}}
	}
	return telegram.Update{
		UpdateID: updateID,
		Message: &telegram.Message{
			MessageID:       msgID,
			MessageThreadID: threadID,
			IsTopicMessage:  threadID > 0,
			From:            &telegram.User{ID: uid, IsBot: false, FirstName: "TopicUser"},
			Date:            1734000000 + updateID,
			Chat:            telegram.Chat{ID: uid, Type: "private"},
			Text:            text,
			Entities:        entities,
		},
	}
}

// blockingBotAPI wraps a real BotAPI client to deterministically pause specific SendMessage
// calls (e.g., matching a slow origin reply message ID) without delaying any other RPC.
type blockingBotAPI struct {
	base            telegram.BotAPI
	blockReplyMsgID int64
	enteredOnce     sync.Once
	entered         chan struct{}
	release         chan struct{}
}

func newBlockingBotAPI(base telegram.BotAPI, blockReplyMsgID int64) *blockingBotAPI {
	return &blockingBotAPI{
		base:            base,
		blockReplyMsgID: blockReplyMsgID,
		entered:         make(chan struct{}),
		release:         make(chan struct{}),
	}
}

func (b *blockingBotAPI) GetMe(ctx context.Context) (telegram.User, error) {
	return b.base.GetMe(ctx)
}

func (b *blockingBotAPI) GetWebhookInfo(ctx context.Context) (telegram.WebhookInfo, error) {
	return b.base.GetWebhookInfo(ctx)
}

func (b *blockingBotAPI) GetUpdates(ctx context.Context, params telegram.GetUpdatesParams) ([]telegram.Update, error) {
	return b.base.GetUpdates(ctx, params)
}

func (b *blockingBotAPI) SendMessage(ctx context.Context, params telegram.SendMessageParams) (telegram.Message, error) {
	if b.blockReplyMsgID > 0 && params.ReplyParameters != nil && params.ReplyParameters.MessageID == b.blockReplyMsgID {
		b.enteredOnce.Do(func() { close(b.entered) })
		select {
		case <-b.release:
		case <-ctx.Done():
			return telegram.Message{}, ctx.Err()
		}
	}
	return b.base.SendMessage(ctx, params)
}

func (b *blockingBotAPI) EditMessageText(ctx context.Context, params telegram.EditMessageTextParams) (telegram.Message, error) {
	return b.base.EditMessageText(ctx, params)
}

func (b *blockingBotAPI) AnswerCallbackQuery(ctx context.Context, params telegram.AnswerCallbackQueryParams) error {
	return b.base.AnswerCallbackQuery(ctx, params)
}

// failOnceReplyBotAPI fails the first N SendMessage calls replying to failReplyMsgID
// with failErr, allowing deterministic single-slot halt-and-retry tests in R05.
type failOnceReplyBotAPI struct {
	base           telegram.BotAPI
	failReplyMsgID int64
	failErr        error
	remainingFails atomic.Int64
}

func newFailOnceReplyBotAPI(base telegram.BotAPI, replyMsgID int64, failCount int64, failErr error) *failOnceReplyBotAPI {
	w := &failOnceReplyBotAPI{
		base:           base,
		failReplyMsgID: replyMsgID,
		failErr:        failErr,
	}
	w.remainingFails.Store(failCount)
	return w
}

func (f *failOnceReplyBotAPI) GetMe(ctx context.Context) (telegram.User, error) {
	return f.base.GetMe(ctx)
}

func (f *failOnceReplyBotAPI) GetWebhookInfo(ctx context.Context) (telegram.WebhookInfo, error) {
	return f.base.GetWebhookInfo(ctx)
}

func (f *failOnceReplyBotAPI) GetUpdates(ctx context.Context, params telegram.GetUpdatesParams) ([]telegram.Update, error) {
	return f.base.GetUpdates(ctx, params)
}

func (f *failOnceReplyBotAPI) SendMessage(ctx context.Context, params telegram.SendMessageParams) (telegram.Message, error) {
	if f.failReplyMsgID > 0 && params.ReplyParameters != nil && params.ReplyParameters.MessageID == f.failReplyMsgID {
		if f.remainingFails.Add(-1) >= 0 {
			return telegram.Message{}, f.failErr
		}
	}
	return f.base.SendMessage(ctx, params)
}

func (f *failOnceReplyBotAPI) EditMessageText(ctx context.Context, params telegram.EditMessageTextParams) (telegram.Message, error) {
	return f.base.EditMessageText(ctx, params)
}

func (f *failOnceReplyBotAPI) AnswerCallbackQuery(ctx context.Context, params telegram.AnswerCallbackQueryParams) error {
	return f.base.AnswerCallbackQuery(ctx, params)
}

// invalidIdentityBotAPI wraps a BotAPI to return zero/mismatched telegram.Message with nil error
// on targeted SendMessage/EditMessageText calls, exercising session-layer R04-B defense-in-depth.
type invalidIdentityBotAPI struct {
	base           telegram.BotAPI
	corruptSendMsg atomic.Bool
	corruptEditMsg atomic.Bool
}

func (w *invalidIdentityBotAPI) GetMe(ctx context.Context) (telegram.User, error) {
	return w.base.GetMe(ctx)
}

func (w *invalidIdentityBotAPI) GetWebhookInfo(ctx context.Context) (telegram.WebhookInfo, error) {
	return w.base.GetWebhookInfo(ctx)
}

func (w *invalidIdentityBotAPI) GetUpdates(ctx context.Context, params telegram.GetUpdatesParams) ([]telegram.Update, error) {
	return w.base.GetUpdates(ctx, params)
}

func (w *invalidIdentityBotAPI) SendMessage(ctx context.Context, params telegram.SendMessageParams) (telegram.Message, error) {
	if w.corruptSendMsg.CompareAndSwap(true, false) {
		return telegram.Message{}, nil
	}
	return w.base.SendMessage(ctx, params)
}

func (w *invalidIdentityBotAPI) EditMessageText(ctx context.Context, params telegram.EditMessageTextParams) (telegram.Message, error) {
	if w.corruptEditMsg.CompareAndSwap(true, false) {
		return telegram.Message{MessageID: params.MessageID + 1, Chat: telegram.Chat{ID: params.ChatID}}, nil
	}
	return w.base.EditMessageText(ctx, params)
}

func (w *invalidIdentityBotAPI) AnswerCallbackQuery(ctx context.Context, params telegram.AnswerCallbackQueryParams) error {
	return w.base.AnswerCallbackQuery(ctx, params)
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, pred func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if pred() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// R01: Private Chat Topic Isolation
// ---------------------------------------------------------------------------

func TestM12_R01_PrivateChatTopicIsolation(t *testing.T) {
	t.Run("ScopeAndOriginKey_PrivateTopicSemantics", func(t *testing.T) {
		privTopic := telegram.ChatScope{
			BotID:           m12BotID,
			ChatID:          m12UserBUID,
			ChatType:        access.ChatPrivate,
			MessageThreadID: 77,
			IsTopicMessage:  true,
		}
		if got := privTopic.EffectiveThreadID(); got != 77 {
			t.Fatalf("private topic EffectiveThreadID() = %d, want 77", got)
		}

		privPlain := telegram.ChatScope{
			BotID:    m12BotID,
			ChatID:   m12UserBUID,
			ChatType: access.ChatPrivate,
		}
		if got := privPlain.EffectiveThreadID(); got != 0 {
			t.Fatalf("plain private DM EffectiveThreadID() = %d, want 0", got)
		}

		grpTopic := telegram.ChatScope{
			BotID:           m12BotID,
			ChatID:          m12GroupID,
			ChatType:        access.ChatSupergroup,
			MessageThreadID: m12TopicID,
		}
		if got := grpTopic.EffectiveThreadID(); got != m12TopicID {
			t.Fatalf("group topic EffectiveThreadID() = %d, want %d", got, m12TopicID)
		}

		chanScope := telegram.ChatScope{
			BotID:           m12BotID,
			ChatID:          -1001234567890,
			ChatType:        access.ChatChannel,
			MessageThreadID: 77,
		}
		if got := chanScope.EffectiveThreadID(); got != 0 {
			t.Fatalf("channel EffectiveThreadID() = %d, want 0", got)
		}

		// ExtractMessageActor & ExtractCallbackActor preserve IsTopicMessage for private threads even if wire bool omitted.
		msgActor, err := telegram.ExtractMessageActor(m12BotID, &telegram.Message{
			MessageID:       10,
			MessageThreadID: 77,
			Date:            1734000010,
			From:            &telegram.User{ID: m12UserBUID},
			Chat:            telegram.Chat{ID: m12UserBUID, Type: "private"},
			Text:            "/test",
		})
		if err != nil || !msgActor.Personal || !msgActor.Scope.IsTopicMessage || msgActor.Scope.EffectiveThreadID() != 77 {
			t.Fatalf("ExtractMessageActor private topic mismatch: %+v err=%v", msgActor, err)
		}

		cbActor, err := telegram.ExtractCallbackActor(m12BotID, &telegram.CallbackQuery{
			ID:   "cb_priv_topic_unit",
			From: &telegram.User{ID: m12UserBUID},
			Message: &telegram.Message{
				MessageID:       55,
				MessageThreadID: 77,
				Date:            1734000011,
				From:            &telegram.User{ID: m12BotID, IsBot: true},
				Chat:            telegram.Chat{ID: m12UserBUID, Type: "private"},
				Text:            "panel",
			},
			Data: "v1:x:1:next:0123456789abcdef",
		})
		if err != nil || !cbActor.Personal || !cbActor.Scope.IsTopicMessage || cbActor.Scope.EffectiveThreadID() != 77 {
			t.Fatalf("ExtractCallbackActor private topic mismatch: %+v err=%v", cbActor, err)
		}

		// ComputeOriginMessageKey strictly isolates threads 0, 77, and 88 for the same (bot, chat, msg).
		sec := []byte("r01-test-idem-secret")
		k0 := telegram.ComputeOriginMessageKey(sec, m12BotID, m12UserBUID, 0, 500)
		k77 := telegram.ComputeOriginMessageKey(sec, m12BotID, m12UserBUID, 77, 500)
		k88 := telegram.ComputeOriginMessageKey(sec, m12BotID, m12UserBUID, 88, 500)
		if k0 == k77 || k0 == k88 || k77 == k88 {
			t.Fatalf("ComputeOriginMessageKey failed to isolate thread IDs: k0=%s k77=%s k88=%s", k0, k77, k88)
		}
	})

	t.Run("EndToEnd_PrivateTopicPanelsCallbacksTextInputAndID", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{
			AllowedGroups: []int64{m12GroupID},
		})
		svc := h.newService(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			_ = svc.Shutdown(context.Background())
		}()

		const privTopic77 int64 = 77
		const privTopic88 int64 = 88

		var updID int64 = 100
		nextUpd := func() int64 {
			updID++
			return updID
		}

		// 1. /id in private topic 77 sends MessageThreadID=77 and includes 话题 ID：77.
		h.fakeSrv.EnqueueUpdates(privateTopicMessageUpdate(nextUpd(), 1001, m12UserBUID, privTopic77, "/id"))
		snap := waitAudit(t, h.fakeSrv, "/id private topic 77", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		id77 := snap.SentMessages[0]
		if id77.Params.ChatID != m12UserBUID || id77.Params.MessageThreadID != privTopic77 {
			t.Fatalf("/id topic 77 routing mismatch: chat=%d thread=%d", id77.Params.ChatID, id77.Params.MessageThreadID)
		}
		if !strings.Contains(id77.Params.Text, strconv.FormatInt(m12UserBUID, 10)) ||
			!strings.Contains(id77.Params.Text, "话题 ID：77") {
			t.Fatalf("/id topic 77 text missing UID or topic ID: %q", id77.Params.Text)
		}

		// 2. /test in private topic 77 sends panel with MessageThreadID=77.
		h.fakeSrv.EnqueueUpdates(privateTopicMessageUpdate(nextUpd(), 1002, m12UserBUID, privTopic77, "/test"))
		snap = waitAudit(t, h.fakeSrv, "/test private topic 77", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})
		panel77 := snap.SentMessages[1]
		if panel77.Params.ChatID != m12UserBUID || panel77.Params.MessageThreadID != privTopic77 {
			t.Fatalf("/test topic 77 panel routing mismatch: chat=%d thread=%d", panel77.Params.ChatID, panel77.Params.MessageThreadID)
		}
		btn77 := findButtonData(t, panel77.Params.ReplyMarkup, "be01")

		// 3. Topic 77 callback succeeds and edits panel cleanly.
		h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_priv77_ok", m12UserBUID, m12UserBUID, "private", privTopic77, panel77.MessageID, btn77))
		snap = waitAudit(t, h.fakeSrv, "topic 77 callback success", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snap.EditedMessages[0].Params.Text, "be01") {
			t.Fatalf("expected be01 selected in topic 77 edit, got:\n%s", snap.EditedMessages[0].Params.Text)
		}
		btn77Rev2 := findButtonData(t, snap.EditedMessages[0].Params.ReplyMarkup, "be02")

		// 4. Topic 88 callback on topic 77 panel is strictly rejected with 0 editMessageText calls!
		h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_priv88_on_77", m12UserBUID, m12UserBUID, "private", privTopic88, panel77.MessageID, btn77Rev2))
		snap = waitAudit(t, h.fakeSrv, "cross-topic 88 callback rejected", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		if !strings.Contains(snap.AnsweredCallbacks[1].Params.Text, "跨话题") {
			t.Fatalf("expected cross-topic rejection answer, got %q", snap.AnsweredCallbacks[1].Params.Text)
		}
		if snap.EditMessageTextCalls != 1 {
			t.Fatalf("cross-topic private callback mutated panel! edits=%d want 1", snap.EditMessageTextCalls)
		}

		// 5. Topic 88 unquoted text, topic 88 REPLIED text (pointing to panel77.MessageID!),
		//    and plain DM (thread=0) unquoted text MUST NOT bind to topic 77 awaiting-input draft (0 replies!).
		beforeSilent := snap.SendMessageCalls
		unquoted88 := privateTopicMessageUpdate(nextUpd(), 1010, m12UserBUID, privTopic88, "SYNTH_PRIVATE_TOPIC_88_TEXT")
		replied88 := privateTopicMessageUpdate(nextUpd(), 1011, m12UserBUID, privTopic88, "SYNTH_PRIVATE_TOPIC_88_REPLY")
		replied88.Message.ReplyToMessage = &telegram.Message{
			MessageID:       panel77.MessageID,
			MessageThreadID: privTopic77,
			IsTopicMessage:  true,
			Date:            1734000001,
			Chat:            telegram.Chat{ID: m12UserBUID, Type: "private"},
		}
		plainDMText := dmMessageUpdate(nextUpd(), 1012, m12UserBUID, "SYNTH_PLAIN_DM_TEXT")
		// Sentinel /version in plain DM proves all 3 updates above were processed with 0 replies.
		sentinelDM := dmMessageUpdate(nextUpd(), 1013, m12UserBUID, "/version")

		h.fakeSrv.EnqueueUpdates(unquoted88, replied88, plainDMText, sentinelDM)
		snap = waitAudit(t, h.fakeSrv, "sentinel after cross-topic text inputs", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeSilent+1
		})
		lastMsg := snap.SentMessages[len(snap.SentMessages)-1]
		if lastMsg.Params.MessageThreadID != 0 || !strings.Contains(lastMsg.Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("expected ONLY sentinel /version reply (0 cross-topic binds), got thread=%d text=%q",
				lastMsg.Params.MessageThreadID, lastMsg.Params.Text)
		}

		// 6. Topic 77 unquoted text input binds cleanly and replies with MessageThreadID=77!
		beforeBind77 := snap.SendMessageCalls
		h.fakeSrv.EnqueueUpdates(privateTopicMessageUpdate(nextUpd(), 1020, m12UserBUID, privTopic77, m12MarkDMInput))
		snap = waitAudit(t, h.fakeSrv, "topic 77 text bind", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeBind77+1
		})
		bind77 := snap.SentMessages[len(snap.SentMessages)-1]
		if bind77.Params.ChatID != m12UserBUID || bind77.Params.MessageThreadID != privTopic77 {
			t.Fatalf("topic 77 input ack routing mismatch: chat=%d thread=%d", bind77.Params.ChatID, bind77.Params.MessageThreadID)
		}
		if !strings.Contains(bind77.Params.Text, "已收到补充输入") || strings.Contains(bind77.Params.Text, m12MarkDMInput) {
			t.Fatalf("topic 77 input ack text unexpected or leaked raw text: %q", bind77.Params.Text)
		}

		// 7. Plain DM (/test thread=0) and group topic (/ping group topic) remain completely intact and isolated!
		beforeIso := snap.SendMessageCalls
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(nextUpd(), 1030, m12UserBUID, "/test"),
			groupMessageUpdate(nextUpd(), 1031, m12GroupID, m12TopicID, m12UserBUID, "/ping"),
		)
		snap = waitAudit(t, h.fakeSrv, "plain DM + group topic parallel sessions", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeIso+2
		})
		var plainPanel, grpPanel fakeapi.RecordedSendMessage
		for _, m := range snap.SentMessages[beforeIso:] {
			if m.Params.ChatID == m12UserBUID && m.Params.MessageThreadID == 0 {
				plainPanel = m
			} else if m.Params.ChatID == m12GroupID && m.Params.MessageThreadID == m12TopicID {
				grpPanel = m
			}
		}
		if plainPanel.MessageID == 0 || grpPanel.MessageID == 0 {
			t.Fatalf("missing plain DM (%d) or group topic (%d) panel", plainPanel.MessageID, grpPanel.MessageID)
		}

		// Plain DM unquoted text binds strictly to plain DM (thread=0), NOT ambiguous with topic 77!
		beforePlainBind := snap.SendMessageCalls
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(nextUpd(), 1032, m12UserBUID, "plain dm supplementary hint"))
		snap = waitAudit(t, h.fakeSrv, "plain DM text bind isolated from topic 77", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforePlainBind+1
		})
		plainBind := snap.SentMessages[len(snap.SentMessages)-1]
		if plainBind.Params.MessageThreadID != 0 || !strings.Contains(plainBind.Params.Text, "已收到补充输入") {
			t.Fatalf("plain DM text bind mismatch: thread=%d text=%q", plainBind.Params.MessageThreadID, plainBind.Params.Text)
		}

		// Group topic /id still never leaks personal UID.
		beforeGrpID := snap.SendMessageCalls
		h.fakeSrv.EnqueueUpdates(groupMessageUpdate(nextUpd(), 1033, m12GroupID, m12TopicID, m12UserBUID, "/id"))
		snap = waitAudit(t, h.fakeSrv, "group topic /id no UID leak", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeGrpID+1
		})
		grpIDResp := snap.SentMessages[len(snap.SentMessages)-1]
		if grpIDResp.Params.MessageThreadID != m12TopicID || strings.Contains(grpIDResp.Params.Text, strconv.FormatInt(m12UserBUID, 10)) {
			t.Fatalf("group /id leaked UID or lost thread: %+v", grpIDResp.Params)
		}

		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})
}

// ---------------------------------------------------------------------------
// R02: Deferred Contiguous-Prefix Update Confirmation & Crash/Stop Recovery
// ---------------------------------------------------------------------------

func TestM12_R02_DeferredContiguousPrefixAndRecovery(t *testing.T) {
	t.Run("SlowHeadDoesNotBlockSecond_CursorWaitsForContiguousPrefix", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		// Block update 800 (replying to origin message 8000), while letting update 801 proceed immediately.
		blocker := newBlockingBotAPI(h.client, 8000)
		svc := h.newService(blocker)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			closeOnceSafe(blocker.release)
			_ = svc.Shutdown(context.Background())
		}()

		// Seed an active panel on update 799 so update 801 can exercise a <1s callback answer while 800 is blocked!
		h.fakeSrv.PushUpdates(dmMessageUpdate(799, 7990, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "seed panel on update 799", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 800
		})
		panel799 := snap.SentMessages[0]
		btnData := findButtonData(t, panel799.Params.ReplyMarkup, "be01")

		// Push batch [800 (slow /version), 801 (callback toggle)] together.
		cbStart := time.Now()
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(800, 8000, m12GuestUID, "/version"),
			callbackUpdate(801, "cb_r02_fast_801", m12UserBUID, m12UserBUID, "private", 0, panel799.MessageID, btnData),
		)

		// Wait for 800 to enter blocked SendMessage AND for 801 to finish its callback answer + edit (<1s!).
		select {
		case <-blocker.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for slow update 800 to reach SendMessage")
		}
		snap = waitAudit(t, h.fakeSrv, "fast update 801 completes while 800 blocked", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if elapsed := time.Since(cbStart); elapsed >= time.Second {
			t.Fatalf("update 801 callback answer blocked behind slow update 800: elapsed=%s", elapsed)
		}

		// Wait until update 801's terminal receipt is durably written in SQLite.
		waitUntil(t, 2*time.Second, "update 801 terminal receipt in SQLite", func() bool {
			rec, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 801)
			return err == nil && found && rec.Outcome == store.TelegramUpdateOutcomeCompleted
		})

		// Give poller a moment to ensure it does NOT prematurely advance cursor past 800.
		time.Sleep(50 * time.Millisecond)

		// While 800 is STILL running:
		//   1. 800 MUST NOT have a terminal receipt.
		//   2. telegram_bot_cursors.next_offset MUST stay strictly <= 800 (still 800 from update 799).
		//   3. No getUpdates request with offset >= 801 may have been sent!
		if rec800, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 800); err != nil {
			t.Fatalf("GetTelegramUpdateReceipt(800): %v", err)
		} else if found && store.IsTerminalTelegramUpdateOutcome(rec800.Outcome) {
			t.Fatalf("update 800 must not have terminal receipt while still blocked: %+v", rec800)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 800 {
			t.Fatalf("cursor advanced past unfinished head 800! found=%t cur=%+v err=%v", found, cur, err)
		}
		midAudit := h.fakeSrv.Audit()
		for _, req := range midAudit.GetUpdatesPayloads {
			if req.Offset >= 801 {
				t.Fatalf("getUpdates prematurely confirmed/advanced offset=%d while 800 still running", req.Offset)
			}
		}

		// Unblock 800 -> BOTH 800 and 801 drain and cursor jumps immediately to 802!
		close(blocker.release)
		snap = waitAudit(t, h.fakeSrv, "unblocked 800 + cursor advance to 802", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 802
		})

		rec800, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 800)
		if err != nil || !found || rec800.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected 800 completed after unblock, got found=%t %+v err=%v", found, rec800, err)
		}
		cur, found, err = h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 802 || cur.LastUpdateID != 801 {
			t.Fatalf("expected final cursor (801, 802), got found=%t %+v err=%v", found, cur, err)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap.DroppedBeforeDeliveryIDs)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("MidFlightShutdownRecovery_ReplaysHeadAndDedupsSettledTail", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		blocker := newBlockingBotAPI(h.client, 8100)
		svc1 := h.newService(blocker)
		ctx := context.Background()
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.PushUpdates(
			dmMessageUpdate(810, 8100, m12GuestUID, "/version"),
			dmMessageUpdate(811, 8101, m12GuestUID, "/about"),
		)
		select {
		case <-blocker.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for update 810 to block")
		}
		waitAudit(t, h.fakeSrv, "update 811 reply before shutdown", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		waitUntil(t, 2*time.Second, "update 811 terminal receipt before shutdown", func() bool {
			rec, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc1.BotKeyHash(), 811)
			return err == nil && found && rec.Outcome == store.TelegramUpdateOutcomeCompleted
		})

		// Timed-out shutdown cancels outboundCtx so blocked 810 aborts mid-flight without terminal receipt.
		shutCtx, shutCancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer shutCancel()
		_ = svc1.Shutdown(shutCtx)

		if rec810, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc1.BotKeyHash(), 810); err != nil {
			t.Fatalf("GetTelegramUpdateReceipt(810): %v", err)
		} else if found && store.IsTerminalTelegramUpdateOutcome(rec810.Outcome) {
			t.Fatalf("aborted update 810 must not be terminal: %+v", rec810)
		}
		if cur, found, err := h.st.GetTelegramBotCursor(ctx, svc1.BotKeyHash()); err != nil {
			t.Fatalf("GetTelegramBotCursor: %v", err)
		} else if found && cur.NextOffset > 810 {
			t.Fatalf("cursor must not advance past aborted head 810, got %+v", cur)
		}

		// Restart Service 2 on the same SQLite DB & same fakeapi (without blocker):
		// 810 must replay & send /version, 811 must be deduped (0 duplicate /about!), and cursor -> 812!
		svc2 := h.newService(nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() {
			_ = svc2.Shutdown(context.Background())
		}()

		snap := waitAudit(t, h.fakeSrv, "recovered 810 + deduped 811 + cursor 812", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 812
		})
		if snap.SendMessageCalls != 2 {
			t.Fatalf("expected strictly 2 SendMessage calls total (811 once + 810 once), got %d", snap.SendMessageCalls)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap.DroppedBeforeDeliveryIDs)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc2.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 812 || cur.LastUpdateID != 811 {
			t.Fatalf("expected recovered cursor (811, 812), got found=%t %+v err=%v", found, cur, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("StartupFaultStateReconstruction_AcceptedReceiptRewindsInitialOffset", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)

		// Exact Astra R02 fault-state reconstruction:
		// update_id=800 persisted as non-terminal "accepted" AND next_offset=801 persisted without running handler!
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash,
			UpdateID:   800,
			UpdateKind: "message",
			Outcome:    store.TelegramUpdateOutcomeAccepted,
			CreatedAt:  h.clock.Now().Add(-1 * time.Minute),
		}); err != nil {
			t.Fatalf("seed accepted receipt: %v", err)
		}
		if err := h.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash:   botKeyHash,
			LastUpdateID: 800,
			NextOffset:   801,
			UpdatedAt:    h.clock.Now().Add(-1 * time.Minute),
		}); err != nil {
			t.Fatalf("seed cursor: %v", err)
		}

		h.fakeSrv.PushUpdates(
			dmMessageUpdate(800, 8200, m12GuestUID, "/version"),
			dmMessageUpdate(801, 8201, m12GuestUID, "/about"),
		)

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			_ = svc.Shutdown(context.Background())
		}()

		snap := waitAudit(t, h.fakeSrv, "fault-state recovery 800 & 801", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 802
		})
		if snap.GetUpdatesPayloads[0].Offset != 800 {
			t.Fatalf("first getUpdates must rewind to minIncomplete=800 (NOT 801!), got offset=%d", snap.GetUpdatesPayloads[0].Offset)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("rewind failed: updates dropped before delivery: %v", snap.DroppedBeforeDeliveryIDs)
		}
		rec800, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 800)
		if err != nil || !found || rec800.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 800 upgraded from accepted to completed, got found=%t %+v err=%v", found, rec800, err)
		}
		if _, hasInc, err := h.st.MinIncompleteTelegramUpdateID(ctx, botKeyHash); err != nil || hasInc {
			t.Fatalf("expected no remaining incomplete update IDs, got hasInc=%t err=%v", hasInc, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})
}

// ---------------------------------------------------------------------------
// R03: Cross-Restart Atomic Origin Message Deduplication & Bounded Cleanup
// ---------------------------------------------------------------------------

func TestM12_R03_CrossRestartOriginDedupAndBoundedCleanup(t *testing.T) {
	t.Run("ConfirmedOrigin_SameProcessAndCrossRestart_StrictlyOneLogicalConfirm", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		ctx := context.Background()

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		// 1. /ping admin_rule with origin_msg=1300 -> candidate ready (awaiting_confirm) -> Confirm!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 1300, m12AdminUID, "/ping admin_rule"))
		snap := waitAudit(t, h.fakeSrv, "initial /ping origin 1300", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel1300 := snap.SentMessages[0]
		confirmBtn := findButtonData(t, panel1300.Params.ReplyMarkup, "确认预览")

		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_r03_confirm_1300", m12AdminUID, m12AdminUID, "private", 0, panel1300.MessageID, confirmBtn))
		snap = waitAudit(t, h.fakeSrv, "confirm origin 1300", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snap.EditedMessages[0].Params.Text, "已确认候选预览 · 暂未提交") {
			t.Fatalf("expected confirmed_preview edit, got:\n%s", snap.EditedMessages[0].Params.Text)
		}

		// 2. Same origin_msg=1300 re-delivered in SAME process with NEW update_id=3 -> 0 new panels!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(3, 1300, m12AdminUID, "/ping admin_rule"),
			dmMessageUpdate(4, 1399, m12GuestUID, "/version"), // sentinel
		)
		snap = waitAudit(t, h.fakeSrv, "same-process duplicate origin 1300 + sentinel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 5
		})
		if snap.SendMessageCalls != 2 {
			t.Fatalf("expected 0 new panels for same-process duplicate origin 1300 (total 2 sends incl. sentinel), got %d", snap.SendMessageCalls)
		}

		botKeyHash := svc1.BotKeyHash()
		if err := svc1.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}

		// 3. Close and REOPEN the SAME SQLite DB on disk to simulate full process restart!
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		reopenedStore, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		t.Cleanup(func() { _ = reopenedStore.Close() })

		auth2, err := access.NewTelegramAuthorizer(reopenedStore, h.keys, h.cfg.Policy.Access)
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer 2: %v", err)
		}
		res2, err := command.NewResolver(h.catalog, auth2)
		if err != nil {
			t.Fatalf("NewResolver 2: %v", err)
		}
		svc2, err := telegram.NewService(telegram.ServiceOptions{
			Config:         h.cfg,
			Store:          reopenedStore,
			Authorizer:     auth2,
			Catalog:        h.catalog,
			Resolver:       res2,
			Client:         h.client,
			Logger:         h.logBuf,
			Clock:          h.clock.Now,
			PageSize:       8,
			WorkerCount:    4,
			RetryBaseDelay: 15 * time.Millisecond,
			RetryMaxDelay:  60 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewService 2: %v", err)
		}
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		// 4. Re-deliver SAME origin_msg=1300 after restart under brand-new update_id=5 -> 0 new panels!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(5, 1300, m12AdminUID, "/ping admin_rule"),
			dmMessageUpdate(6, 1398, m12GuestUID, "/about"), // sentinel
		)
		snap = waitAudit(t, h.fakeSrv, "cross-restart duplicate origin 1300 + sentinel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 7
		})
		if snap.SendMessageCalls != 3 {
			t.Fatalf("CROSS-RESTART DUPLICATE PANEL BUG: expected strictly 3 sends total, got %d", snap.SendMessageCalls)
		}

		sessionSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainSession)
		scopeHash1300 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12AdminUID, m12AdminUID, 0, 1300)
		total, confirmed, distinctLogical, err := reopenedStore.CountTelegramSessionsByScope(ctx, botKeyHash, scopeHash1300)
		if err != nil {
			t.Fatalf("CountTelegramSessionsByScope(1300): %v", err)
		}
		if total != 1 || confirmed != 1 || distinctLogical != 1 {
			t.Fatalf("origin 1300 audit mismatch: total=%d confirmed=%d distinctLogical=%d (want 1, 1, 1)", total, confirmed, distinctLogical)
		}

		// 5. Brand-new origin_msg=1301 with IDENTICAL text creates an independent session and confirms cleanly!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(7, 1301, m12AdminUID, "/ping admin_rule"))
		snap = waitAudit(t, h.fakeSrv, "new origin 1301 creates independent panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 4
		})
		panel1301 := snap.SentMessages[3]
		confirm1301 := findButtonData(t, panel1301.Params.ReplyMarkup, "确认预览")
		h.fakeSrv.EnqueueUpdates(callbackUpdate(8, "cb_r03_confirm_1301", m12AdminUID, m12AdminUID, "private", 0, panel1301.MessageID, confirm1301))
		waitAudit(t, h.fakeSrv, "confirm new origin 1301", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2 && a.EditMessageTextCalls == 2
		})

		scopeHash1301 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12AdminUID, m12AdminUID, 0, 1301)
		t2, c2, d2, err := reopenedStore.CountTelegramSessionsByScope(ctx, botKeyHash, scopeHash1301)
		if err != nil || t2 != 1 || c2 != 1 || d2 != 1 {
			t.Fatalf("origin 1301 audit mismatch: total=%d confirmed=%d distinct=%d err=%v", t2, c2, d2, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})

	t.Run("RestartInvalidatedDraft_NeverResurrectsOnOriginRedelivery", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		ctx := context.Background()

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 1350, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "uncommitted draft 1350", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 2
		})
		if err := svc1.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}

		// Restart invalidates draft 1350 -> re-delivering origin_msg=1350 MUST NOT resurrect or create a 2nd panel!
		svc2 := h.newService(nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(2, 1350, m12UserBUID, "/test"),
			dmMessageUpdate(3, 1351, m12GuestUID, "/version"), // sentinel
		)
		snap := waitAudit(t, h.fakeSrv, "post-restart redelivered invalidated origin 1350", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 4
		})
		if snap.SendMessageCalls != 2 || svc2.ActiveSessionCount() != 0 {
			t.Fatalf("invalidated draft resurrected! sends=%d active=%d", snap.SendMessageCalls, svc2.ActiveSessionCount())
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("PreDeliveryExplicitFailedReclaims_DeliveryUnknownBlocksBlindResend", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// 1. Pre-delivery explicit Telegram 400 failure on update 10 (origin_msg=1400):
		//    update completes as rejected (cursor advances to 11), AND retry update 11 with same
		//    origin_msg=1400 reclaims cleanly and delivers panel!
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.Fault{
			HTTPStatus:  http.StatusBadRequest,
			ErrorCode:   http.StatusBadRequest,
			Description: "Bad Request: simulated explicit pre-delivery rejection",
		})
		h.fakeSrv.PushUpdates(dmMessageUpdate(10, 1400, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "400 explicit pre-delivery rejection", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 11
		})
		h.fakeSrv.PushUpdates(dmMessageUpdate(11, 1400, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "400 pre-delivery reclaim on retry", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 12
		})
		if svc.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session after pre-delivery 400 reclaim, got %d", svc.ActiveSessionCount())
		}

		// 2. Pre-delivery explicit 403 failure on update 12 (origin_msg=1401):
		//    cursor advances past 403 (never wedges bot), AND a later retry update 13 with same origin_msg=1401 reclaims cleanly!
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultForbidden(""))
		h.fakeSrv.PushUpdates(dmMessageUpdate(12, 1401, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "403 pre-delivery failure", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 13
		})
		h.fakeSrv.PushUpdates(dmMessageUpdate(13, 1401, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "403 pre-delivery reclaim on retry", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 4 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 14
		})
		if svc.ActiveSessionCount() != 2 {
			t.Fatalf("expected 2 active sessions after 403 reclaim, got %d", svc.ActiveSessionCount())
		}

		// 3. Pre-delivery EOF (delivery_unknown) on update 14 (origin_msg=1402):
		//    MUST NEVER blind-resend in same process OR after restart!
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultDropConnection())
		h.fakeSrv.PushUpdates(dmMessageUpdate(14, 1402, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "EOF delivery_unknown initial send", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 15
		})

		h.fakeSrv.PushUpdates(
			dmMessageUpdate(15, 1402, m12UserBUID, "/test"),
			dmMessageUpdate(16, 1403, m12GuestUID, "/version"),
		)
		snap = waitAudit(t, h.fakeSrv, "delivery_unknown blocks same-process blind resend", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 6 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 17
		})

		// 4. Pre-delivery 502 Bad Gateway on update 17 (origin_msg=1405):
		//    MUST be classified strictly as delivery_unknown (NEVER reclaimed or blind-resent!).
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultBadGateway())
		h.fakeSrv.PushUpdates(dmMessageUpdate(17, 1405, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "502 delivery_unknown initial send", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 7 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 18
		})
		waitUntil(t, 2*time.Second, "update 17 recorded delivery_unknown on 502", func() bool {
			rec, found, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 17)
			return gErr == nil && found && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		orig1405Key := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1405)
		orig1405, found, gErr := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), orig1405Key)
		if gErr != nil || !found || orig1405.DeliveryStatus != store.TelegramDeliveryUnknown {
			t.Fatalf("expected origin 1405 delivery_status=unknown on 502, got found=%t %+v err=%v", found, orig1405, gErr)
		}
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(18, 1405, m12UserBUID, "/test"),
			dmMessageUpdate(19, 1406, m12GuestUID, "/version"),
		)
		waitAudit(t, h.fakeSrv, "502 delivery_unknown blocks same-process blind resend", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 8 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 20
		})
		if err := svc.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown svc: %v", err)
		}

		// Restart and re-deliver both EOF origin_msg=1402 and 502 origin_msg=1405 -> STILL blocked!
		svc2 := h.newService(nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		h.fakeSrv.PushUpdates(
			dmMessageUpdate(20, 1402, m12UserBUID, "/test"),
			dmMessageUpdate(21, 1405, m12UserBUID, "/test"),
			dmMessageUpdate(22, 1407, m12GuestUID, "/about"),
		)
		snap = waitAudit(t, h.fakeSrv, "delivery_unknown blocks cross-restart blind resend", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 9 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 23
		})
		if snap.SendMessageCalls != 9 || svc2.ActiveSessionCount() != 0 {
			t.Fatalf("delivery_unknown triggered blind resend: sends=%d active=%d", snap.SendMessageCalls, svc2.ActiveSessionCount())
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("StartupBoundedPruning_PreservesIncompleteOriginAndSession", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		oldTime := h.clock.Now().Add(-20 * 24 * time.Hour)
		recentTime := h.clock.Now().Add(-1 * time.Hour)

		// Seed old terminal update (must prune), recent terminal update (must keep),
		// old non-terminal in_flight update (must keep!), and old origin+session receipt (must keep!).
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash, UpdateID: 10, UpdateKind: "message",
			Outcome: store.TelegramUpdateOutcomeCompleted, CreatedAt: oldTime,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash, UpdateID: 20, UpdateKind: "message",
			Outcome: store.TelegramUpdateOutcomeInFlight, CreatedAt: oldTime,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash, UpdateID: 30, UpdateKind: "message",
			Outcome: store.TelegramUpdateOutcomeCompleted, CreatedAt: recentTime,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.st.RecordTelegramCallbackReceipt(ctx, store.TelegramCallbackReceipt{
			BotKeyHash: botKeyHash, CallbackIDHash: "oldcbhash0001", Outcome: "received", CreatedAt: oldTime,
		}); err != nil {
			t.Fatal(err)
		}
		originKey := telegram.ComputeOriginMessageKey(
			config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency),
			m12BotID, m12AdminUID, 0, 9999,
		)
		scopeHash := telegram.ComputeScopeHash(
			config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainSession),
			m12BotID, m12AdminUID, m12AdminUID, 0, 9999,
		)
		if claimed, _, err := h.st.TryClaimTelegramOriginReceipt(ctx,
			store.TelegramOriginReceipt{
				BotKeyHash: botKeyHash, OriginKeyHash: originKey, OwnerID: "tg:id_old_owner",
				ScopeHash: scopeHash, SessionID: "OldOriginSess01", State: store.TelegramSessionStateConfirmedPreview,
				LogicalKeyHash: "logicalhash001", DeliveryStatus: store.TelegramDeliverySent,
				CreatedAt: oldTime, UpdatedAt: oldTime,
			},
			store.TelegramSessionReceipt{
				BotKeyHash: botKeyHash, SessionID: "OldOriginSess01", OwnerID: "tg:id_old_owner",
				ScopeHash: scopeHash, Revision: 3, State: store.TelegramSessionStateConfirmedPreview,
				LogicalKeyHash: "logicalhash001", DeliveryStatus: store.TelegramDeliverySent,
				CreatedAt: oldTime, UpdatedAt: oldTime,
			},
		); err != nil || !claimed {
			t.Fatalf("seed old origin receipt: claimed=%t err=%v", claimed, err)
		}

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		if _, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 10); err != nil || found {
			t.Fatalf("expected 20-day-old terminal update 10 pruned, got found=%t err=%v", found, err)
		}
		if _, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 20); err != nil || !found {
			t.Fatalf("incomplete in_flight update 20 must NEVER be pruned, got found=%t err=%v", found, err)
		}
		if _, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 30); err != nil || !found {
			t.Fatalf("recent terminal update 30 must not be pruned, got found=%t err=%v", found, err)
		}
		if _, found, err := h.st.GetTelegramOriginReceipt(ctx, botKeyHash, originKey); err != nil || !found {
			t.Fatalf("origin receipt must NEVER be pruned, got found=%t err=%v", found, err)
		}
		if _, found, err := h.st.GetTelegramSessionReceipt(ctx, botKeyHash, "OldOriginSess01"); err != nil || !found {
			t.Fatalf("session receipt must NEVER be pruned, got found=%t err=%v", found, err)
		}
	})

	t.Run("RealSchemaV4UpgradeToV5_LegacyOriginDedupAndPrivateTopicIsolation", func(t *testing.T) {
		ctx := context.Background()
		h := newM12Harness(t, m12HarnessOptions{})

		// Seed a dedicated M06 trial-migration source DB that includes private rule "probe_user"
		// owned by m12UserBUID so we can exercise `/ping probe_user` end-to-end.
		seedDir := filepath.Join(t.TempDir(), "seed_m06")
		seedDBPath := filepath.Join(seedDir, "seed.db")
		adminUIDStr := strconv.FormatInt(m12AdminUID, 10)
		userBUIDStr := strconv.FormatInt(m12UserBUID, 10)
		sortRTT := "rtt"
		if _, err := store.ApplyTrialMigration(ctx, seedDBPath, h.catalogPath, h.keys, store.TrialMigrationBatch{
			PlanID:        "mp1_r03_v4_upgrade_seed_0001",
			PolicyVersion: "m06-v2",
			SourceSHA256:  "r03-v4-seed",
			CountsJSON:    `{"identities":2,"private_rules":1}`,
			BuildReceipt: func(runID string, appliedAt time.Time, auditOps int) (string, error) {
				b, err := json.Marshal(map[string]any{"run_id": runID, "audit_ops": auditOps})
				return string(b), err
			},
			Identities: []store.TrialIdentityInput{
				{
					Key: "admin", Kind: store.IdentityKindTelegramUID, LookupValue: adminUIDStr,
					Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: adminUIDStr},
					Source:  "koipy_yaml",
					Grants: []store.TrialGrantInput{
						{Permission: store.PermissionAdmin, Enabled: true, Source: "koipy_yaml:admin", ReasonCode: "seed"},
						{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
					},
				},
				{
					Key: "userB", Kind: store.IdentityKindTelegramUID, LookupValue: userBUIDStr,
					Profile: store.IdentityProfile{Kind: store.IdentityKindTelegramUID, TelegramUID: userBUIDStr},
					Source:  "koipy_yaml",
					Grants: []store.TrialGrantInput{
						{Permission: store.PermissionUse, Enabled: true, Source: "koipy_yaml:user", ReasonCode: "seed"},
					},
				},
			},
			PrivateRules: []store.TrialPrivateRuleInput{
				{
					OwnerKey:  "userB",
					ExactName: "probe_user",
					Status:    store.PrivateRuleStatusActive,
					Payload: store.PrivateRulePayload{
						PayloadVersion: store.TrialPayloadFormatVersion,
						Name:           "probe_user",
						URL:            "https://sub.example.invalid/v4-probe-user-secret",
						SlaveIDs:       []string{"be01"},
						Scripts:        []string{"TEST_PING_RTT", "TEST_PING_CONN"},
						Runtime:        &store.PrivateRuleRuntime{Sort: &sortRTT},
					},
				},
			},
		}); err != nil {
			t.Fatalf("ApplyTrialMigration(seed): %v", err)
		}

		// Resolve exact ownerID for m12UserBUID from seed DB before closing it.
		seedSt, err := store.Open(ctx, seedDBPath)
		if err != nil {
			t.Fatalf("Open seed DB: %v", err)
		}
		seedAuth, err := access.NewTelegramAuthorizer(seedSt, h.keys, h.cfg.Policy.Access)
		if err != nil {
			_ = seedSt.Close()
			t.Fatalf("NewTelegramAuthorizer(seed): %v", err)
		}
		userSubj, err := seedAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !userSubj.Exists || userSubj.OwnerID == "" {
			_ = seedSt.Close()
			t.Fatalf("ResolveSubject(userB): %+v err=%v", userSubj, err)
		}
		userBOwnerID := userSubj.OwnerID
		if err := seedSt.Close(); err != nil {
			t.Fatalf("Close seed DB: %v", err)
		}

		// Build a genuine schema-v4 SQLite DB directly from v1..v4 DDL (matching commit 752b6b4,
		// with ZERO telegram_origin_receipts table ever created in this file!).
		v4Dir := filepath.Join(t.TempDir(), "private_v4")
		if err := os.MkdirAll(v4Dir, 0o700); err != nil {
			t.Fatalf("MkdirAll v4Dir: %v", err)
		}
		_ = os.Chmod(v4Dir, 0o700)
		v4DBPath := filepath.Join(v4Dir, "koigo-v4.db")

		rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(v4DBPath))
		if err != nil {
			t.Fatalf("open raw v4 sqlite: %v", err)
		}
		if err := createGenuineSchemaV4Tables(ctx, rawDB, h.clock.Now().Add(-2*time.Hour)); err != nil {
			_ = rawDB.Close()
			t.Fatalf("createGenuineSchemaV4Tables: %v", err)
		}
		if err := copyM06TablesIntoV4DB(ctx, rawDB, seedDBPath); err != nil {
			_ = rawDB.Close()
			t.Fatalf("copyM06TablesIntoV4DB: %v", err)
		}

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		sessionSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainSession)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		v4CreatedMs := h.clock.Now().Add(-1 * time.Hour).UTC().UnixMilli()
		v4ExpiresMs := h.clock.Now().Add(10 * time.Minute).UTC().UnixMilli()

		insertV4Session := func(sessID, scopeHash string, rev int64, state, lk, delivery string) {
			t.Helper()
			if _, err := rawDB.ExecContext(ctx,
				`INSERT INTO telegram_session_receipts(
				     bot_key_hash, session_id, owner_id, scope_hash, revision, state,
				     logical_key_hash, delivery_status, expires_at, created_at, updated_at
				 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				botKeyHash, sessID, userBOwnerID, scopeHash, rev, state, lk, delivery,
				v4ExpiresMs, v4CreatedMs, v4CreatedMs,
			); err != nil {
				t.Fatalf("insert v4 session %s: %v", sessID, err)
			}
		}

		// Seed v4-confirmed plain DM origin_msg=1300 (/ping probe_user).
		scope1300 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1300)
		lk1300 := telegram.ComputeLogicalKeyHash(idemSecret, m12BotID, userBOwnerID, m12UserBUID, 0, 1300, "sess_v4_1300", 1)
		insertV4Session("sess_v4_1300", scope1300, 2, store.TelegramSessionStateConfirmedPreview, lk1300, store.TelegramDeliverySent)

		// Seed v4-zeroed private topic 77 confirmed session (origin_msg=1302 stored with threadID=0 in v4!).
		scope1302V4Zeroed := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1302)
		lk1302 := telegram.ComputeLogicalKeyHash(idemSecret, m12BotID, userBOwnerID, m12UserBUID, 0, 1302, "sess_v4_1302_topic77", 1)
		insertV4Session("sess_v4_1302_topic77", scope1302V4Zeroed, 2, store.TelegramSessionStateConfirmedPreview, lk1302, store.TelegramDeliverySent)

		// Seed v4 restart_invalidated (origin_msg=1305) and v4 delivery_unknown (origin_msg=1306).
		scope1305 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1305)
		insertV4Session("sess_v4_1305_restart", scope1305, 2, store.TelegramSessionStateRestartInvalidated, "", store.TelegramDeliverySent)
		scope1306 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1306)
		insertV4Session("sess_v4_1306_unknown", scope1306, 1, store.TelegramSessionStateSelecting, "", store.TelegramDeliveryUnknown)

		// Confirm genuine schema-v4 state before closing!
		var preVer, originTblCnt int
		if err := rawDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&preVer); err != nil || preVer != 4 {
			_ = rawDB.Close()
			t.Fatalf("expected genuine schema v4 before upgrade, got ver=%d err=%v", preVer, err)
		}
		if err := rawDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='telegram_origin_receipts'`).Scan(&originTblCnt); err != nil || originTblCnt != 0 {
			_ = rawDB.Close()
			t.Fatalf("expected 0 telegram_origin_receipts tables in schema v4, got cnt=%d err=%v", originTblCnt, err)
		}
		if err := rawDB.Close(); err != nil {
			t.Fatalf("close raw v4 DB: %v", err)
		}
		_ = os.Chmod(v4DBPath, 0o600)

		// Reopen via store.Open -> real v4 -> current schema (v6) upgrade!
		upgradedStore, err := store.Open(ctx, v4DBPath)
		if err != nil {
			t.Fatalf("store.Open upgrading v4 -> v%d: %v", store.CurrentSchemaVersion, err)
		}
		defer func() { _ = upgradedStore.Close() }()
		if ver, err := upgradedStore.SchemaVersion(ctx); err != nil || ver != store.CurrentSchemaVersion {
			t.Fatalf("expected upgraded schema version %d, got ver=%d err=%v", store.CurrentSchemaVersion, ver, err)
		}

		// Start real Service + strict-offset fakeapi on the v4->v5 upgraded DB.
		h.fakeSrv.SetStrictOffsetMode(true)
		authUp, err := access.NewTelegramAuthorizer(upgradedStore, h.keys, h.cfg.Policy.Access)
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer(upgraded): %v", err)
		}
		resUp, err := command.NewResolver(h.catalog, authUp)
		if err != nil {
			t.Fatalf("NewResolver(upgraded): %v", err)
		}
		cfgUp := h.cfg
		cfgUp.DBPath = v4DBPath
		svc, err := telegram.NewService(telegram.ServiceOptions{
			Config:         cfgUp,
			Store:          upgradedStore,
			Authorizer:     authUp,
			Catalog:        h.catalog,
			Resolver:       resUp,
			Client:         h.client,
			Logger:         h.logBuf,
			Clock:          h.clock.Now,
			PageSize:       8,
			WorkerCount:    4,
			RetryBaseDelay: 15 * time.Millisecond,
			RetryMaxDelay:  60 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewService(upgraded): %v", err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start(upgraded): %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		// 1. Re-deliver v4-confirmed origin_msg=1300 (/ping probe_user) under new update_id=5001 -> 0 new panels!
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(5001, 1300, m12UserBUID, "/ping probe_user"),
			dmMessageUpdate(5002, 1390, m12GuestUID, "/version"), // sentinel
		)
		snap := waitAudit(t, h.fakeSrv, "v4->v5 dedup confirmed origin 1300", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 5003
		})
		if snap.SendMessageCalls != 1 || snap.SentMessages[0].Params.ReplyMarkup != nil || !strings.Contains(snap.SentMessages[0].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("v4->v5 confirmed origin 1300 created duplicate panel! sends=%d msg=%+v", snap.SendMessageCalls, snap.SentMessages[0].Params)
		}
		tot, conf, distLK, err := upgradedStore.CountTelegramSessionsByScope(ctx, botKeyHash, scope1300)
		if err != nil || tot != 1 || conf != 1 || distLK != 1 {
			t.Fatalf("origin 1300 scope audit mismatch: total=%d confirmed=%d distinctLK=%d err=%v (want 1,1,1)", tot, conf, distLK, err)
		}

		// 2. Re-deliver v4-zeroed private topic 77 (origin_msg=1302) under update_id=5003 -> 0 new panels!
		h.fakeSrv.PushUpdates(
			privateTopicMessageUpdate(5003, 1302, m12UserBUID, 77, "/ping probe_user"),
			dmMessageUpdate(5004, 1391, m12GuestUID, "/version"), // sentinel
		)
		snap = waitAudit(t, h.fakeSrv, "v4->v5 dedup zeroed private topic 77 origin 1302", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 5005
		})
		if snap.SendMessageCalls != 2 || snap.SentMessages[1].Params.ReplyMarkup != nil {
			t.Fatalf("v4->v5 zeroed private topic 77 created duplicate panel! sends=%d", snap.SendMessageCalls)
		}
		tot77v4, conf77v4, lk77v4, err := upgradedStore.CountTelegramSessionsByScope(ctx, botKeyHash, scope1302V4Zeroed)
		if err != nil || tot77v4 != 1 || conf77v4 != 1 || lk77v4 != 1 {
			t.Fatalf("v4 zeroed topic 77 scope audit mismatch: (%d,%d,%d) err=%v", tot77v4, conf77v4, lk77v4, err)
		}

		// 3. Two distinct v5 private topics 77 (origin_msg=1303) & 88 (origin_msg=1304) stay strictly isolated!
		h.fakeSrv.PushUpdates(
			privateTopicMessageUpdate(5005, 1303, m12UserBUID, 77, "/test"),
			privateTopicMessageUpdate(5006, 1304, m12UserBUID, 88, "/test"),
		)
		snap = waitAudit(t, h.fakeSrv, "v5 private topics 77 & 88 isolated panels", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 4 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 5007
		})
		var p77, p88 fakeapi.RecordedSendMessage
		for _, m := range snap.SentMessages[2:4] {
			if m.Params.MessageThreadID == 77 {
				p77 = m
			} else if m.Params.MessageThreadID == 88 {
				p88 = m
			}
		}
		if p77.MessageID == 0 || p88.MessageID == 0 {
			t.Fatalf("v5 private topic panels missing: p77=%d p88=%d", p77.MessageID, p88.MessageID)
		}
		btn77 := findButtonData(t, p77.Params.ReplyMarkup, "be01")
		h.fakeSrv.PushUpdates(callbackUpdate(5007, "cb_v5_cross_88_on_77", m12UserBUID, m12UserBUID, "private", 88, p77.MessageID, btn77))
		snap = waitAudit(t, h.fakeSrv, "v5 cross-topic 88 on 77 rejected", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1
		})
		if !strings.Contains(snap.AnsweredCallbacks[0].Params.Text, "跨话题") || snap.EditMessageTextCalls != 0 {
			t.Fatalf("v5 private topic isolation violated: ans=%q edits=%d", snap.AnsweredCallbacks[0].Params.Text, snap.EditMessageTextCalls)
		}

		// 4. NEW message origin_msg=1301 with IDENTICAL text `/ping probe_user` creates & confirms independently!
		h.fakeSrv.PushUpdates(dmMessageUpdate(5008, 1301, m12UserBUID, "/ping probe_user"))
		snap = waitAudit(t, h.fakeSrv, "new origin 1301 creates independent panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5
		})
		panel1301 := snap.SentMessages[4]
		confirm1301 := findButtonData(t, panel1301.Params.ReplyMarkup, "确认预览")
		h.fakeSrv.PushUpdates(callbackUpdate(5009, "cb_v5_confirm_1301", m12UserBUID, m12UserBUID, "private", 0, panel1301.MessageID, confirm1301))
		snap = waitAudit(t, h.fakeSrv, "confirm new origin 1301", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snap.EditedMessages[0].Params.Text, "已确认候选预览 · 暂未提交") {
			t.Fatalf("expected origin 1301 confirmed_preview edit, got:\n%s", snap.EditedMessages[0].Params.Text)
		}
		scope1301 := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1301)
		t1301, c1301, l1301, err := upgradedStore.CountTelegramSessionsByScope(ctx, botKeyHash, scope1301)
		if err != nil || t1301 != 1 || c1301 != 1 || l1301 != 1 {
			t.Fatalf("origin 1301 audit mismatch: (%d,%d,%d) err=%v", t1301, c1301, l1301, err)
		}

		// 5. v4 restart_invalidated (1305) & v4 delivery_unknown (1306) NEVER resurrect or blind-resend!
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(5010, 1305, m12UserBUID, "/test"),
			dmMessageUpdate(5011, 1306, m12UserBUID, "/test"),
			dmMessageUpdate(5012, 1392, m12GuestUID, "/about"), // sentinel
		)
		snap = waitAudit(t, h.fakeSrv, "v4 restart_invalidated & delivery_unknown never resurrect", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 6 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 5013
		})
		if snap.SendMessageCalls != 6 || snap.SentMessages[5].Params.ReplyMarkup != nil {
			t.Fatalf("v4 restart_invalidated or delivery_unknown resurrected! sends=%d", snap.SendMessageCalls)
		}

		// 6. Verify 0 tasks & 0 quota_daily rows in SQLite!
		if err := svc.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown(upgraded): %v", err)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, v4DBPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})
}

// ---------------------------------------------------------------------------
// R04: Panel Edit 429 Rate-Limit Recovery & Delivery Consistency
// ---------------------------------------------------------------------------

func TestM12_R04_PanelEdit429RecoveryAndConsistency(t *testing.T) {
	t.Run("RateLimit429_HonestAck_AutoRetry_And_OldRevRejectedAfterRecovery", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18}) // 3 pages
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		var updID int64 = 200
		nextUpd := func() int64 {
			updID++
			return updID
		}

		// 1. Page 1/3 created on origin_msg=2001.
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(nextUpd(), 2001, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "initial 3-page panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1NextBtn := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		rev1CancelBtn := findButtonData(t, panel.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev1NextBtn, 5*time.Second)

		// 2. Inject 429 retry_after=1 on first editMessageText -> click Next!
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
		start := time.Now()
		h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_r04_next_429", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1NextBtn))

		// Immediate callback answer MUST arrive <1s with honest non-committal text (NEVER "已翻至第 2/3 页"!).
		ansSnap := waitAudit(t, h.fakeSrv, "honest immediate callback answer under 429", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1
		})
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("callback answer exceeded 1s under 429: %s", elapsed)
		}
		ansText := ansSnap.AnsweredCallbacks[0].Params.Text
		if ansText != "正在更新面板…" || strings.Contains(ansText, "已翻至") {
			t.Fatalf("expected honest non-committal callback ack %q, got %q", "正在更新面板…", ansText)
		}

		// 3. Automatic background retry after retry_after=1s delivers rev-2 page 2/3!
		editSnap := waitAudit(t, h.fakeSrv, "automatic 429 retry delivers page 2/3", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 2
		})
		page2Edit := editSnap.EditedMessages[1]
		if !strings.Contains(page2Edit.Params.Text, "第 2/3 页") {
			t.Fatalf("expected retried edit to deliver page 2/3, got:\n%s", page2Edit.Params.Text)
		}
		rev2NextBtn := findButtonData(t, page2Edit.Params.ReplyMarkup, "下一页")
		// A4 (OPUS-013): fakeapi records & broadcasts editMessageText BEFORE writing HTTP 200;
		// wait until Service actually receives HTTP 200 and commits page 2's message ID, exact signed
		// revision, and action map before verifying that old rev-1 buttons (including old Cancel) are rejected!
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev2NextBtn, 5*time.Second)

		// 4. Clicking OLD rev-1 button (including old Cancel!) AFTER recovery MUST be strictly rejected with 0 edits!
		h.fakeSrv.EnqueueUpdates(
			callbackUpdate(nextUpd(), "cb_r04_old_next_after_rec", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1NextBtn),
			callbackUpdate(nextUpd(), "cb_r04_old_canc_after_rec", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1CancelBtn),
		)
		rejSnap := waitAudit(t, h.fakeSrv, "old rev-1 buttons rejected after recovery", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 3
		})
		for _, idx := range []int{1, 2} {
			if !strings.Contains(rejSnap.AnsweredCallbacks[idx].Params.Text, "按钮已过期") {
				t.Fatalf("old rev-1 button[%d] expected stale rejection, got %q", idx, rejSnap.AnsweredCallbacks[idx].Params.Text)
			}
		}
		if rejSnap.EditMessageTextCalls != 2 {
			t.Fatalf("old rev-1 buttons mutated panel after recovery: edits=%d want 2", rejSnap.EditMessageTextCalls)
		}

		// 5. User clicks Next on recovered rev-2 -> page 3/3, then Cancel -> succeeds!
		h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_r04_p3", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev2NextBtn))
		p3Snap := waitAudit(t, h.fakeSrv, "page 3/3 edit", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 3
		})
		if !strings.Contains(p3Snap.EditedMessages[2].Params.Text, "第 3/3 页") {
			t.Fatalf("expected page 3/3, got:\n%s", p3Snap.EditedMessages[2].Params.Text)
		}

		rev3CancelBtn := findButtonData(t, p3Snap.EditedMessages[2].Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev3CancelBtn, 5*time.Second)
		h.fakeSrv.EnqueueUpdates(callbackUpdate(nextUpd(), "cb_r04_cancel", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev3CancelBtn))
		cancSnap := waitAudit(t, h.fakeSrv, "cancel after recovery", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 5 && a.EditMessageTextCalls == 4
		})
		if cancSnap.AnsweredCallbacks[4].Params.Text != "正在取消会话…" {
			t.Fatalf("expected honest cancel ack, got %q", cancSnap.AnsweredCallbacks[4].Params.Text)
		}
		if !strings.Contains(cancSnap.EditedMessages[3].Params.Text, "会话已取消") {
			t.Fatalf("expected cancelled panel text, got:\n%s", cancSnap.EditedMessages[3].Params.Text)
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after cancel, got %d", svc.ActiveSessionCount())
		}

		// 6. R03/R04 contract check: re-delivering origin_msg=2001 MUST NOT reclaim!
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(nextUpd(), 2001, m12UserBUID, "/test"),
			dmMessageUpdate(nextUpd(), 2099, m12GuestUID, "/version"),
		)
		finalSnap := waitAudit(t, h.fakeSrv, "origin 2001 still non-reclaimable after 429 recovery", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})
		if !strings.Contains(finalSnap.SentMessages[1].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("origin 2001 unexpectedly reclaimed after R04 429 recovery: %+v", finalSnap.SentMessages[1].Params)
		}
		assertZeroForbiddenAndNegativeOffsets(t, finalSnap)
	})

	t.Run("CancelEscapeHatch_WorksDuring429Backoff_NonCancelStillRejected", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2101, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "panel for cancel escape hatch", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		rev1Toggle := findButtonData(t, panel.Params.ReplyMarkup, "be01")
		rev1Cancel := findButtonData(t, panel.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev1Next, 5*time.Second)

		// Inject 429 retry_after=1 so session stays in rev=2, deliveredRev=1 during backoff.
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_esc_next", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Next))
		waitAudit(t, h.fakeSrv, "first 429 edit attempt", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 1 && a.AnswerCallbackCalls == 1
		})

		// While throttled: non-cancel rev-1 button (toggle be01) MUST still be rejected!
		h.fakeSrv.EnqueueUpdates(callbackUpdate(3, "cb_esc_toggle_rej", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Toggle))
		snap = waitAudit(t, h.fakeSrv, "non-cancel rev-1 rejected during 429", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		if !strings.Contains(snap.AnsweredCallbacks[1].Params.Text, "按钮已过期") {
			t.Fatalf("expected non-cancel rev-1 rejected during 429, got %q", snap.AnsweredCallbacks[1].Params.Text)
		}

		// While throttled: rev-1 Cancel button escape hatch MUST succeed immediately!
		h.fakeSrv.EnqueueUpdates(callbackUpdate(4, "cb_esc_cancel_ok", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Cancel))
		snap = waitAudit(t, h.fakeSrv, "cancel escape hatch succeeds during 429", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 3 && a.EditMessageTextCalls == 2
		})
		if snap.AnsweredCallbacks[2].Params.Text != "正在取消会话…" {
			t.Fatalf("expected cancel escape hatch ack, got %q", snap.AnsweredCallbacks[2].Params.Text)
		}
		if !strings.Contains(snap.EditedMessages[1].Params.Text, "会话已取消") {
			t.Fatalf("expected cancelled edit text, got:\n%s", snap.EditedMessages[1].Params.Text)
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after cancel escape hatch, got %d", svc.ActiveSessionCount())
		}

		// Wait past retry_after=1s to prove the sleeping 429 retry goroutine wakes up and
		// exits cleanly without issuing another edit or reviving/overwriting the cancelled panel!
		time.Sleep(1200 * time.Millisecond)
		postWaitSnap := h.fakeSrv.Audit()
		if postWaitSnap.EditMessageTextCalls != 2 {
			t.Fatalf("sleeping 429 retry goroutine overwrote cancelled panel! edits=%d want 2", postWaitSnap.EditMessageTextCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, postWaitSnap)
	})

	t.Run("RevocationDuring429Wait_SuppressesRetryEdit", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2201, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "panel for revocation during 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev1Next, 5*time.Second)

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_rev_429", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Next))
		waitAudit(t, h.fakeSrv, "initial 429 edit attempt before revoke", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 1
		})

		// Immediately revoke userB's live M07 PermissionUse during the 1s 429 wait!
		subj, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subj.EffectiveUse {
			t.Fatalf("ResolveSubject before revoke: %+v err=%v", subj, err)
		}
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "r04-test",
			IdempotencyKey:   "r04-revoke-userB-during-429",
			TelegramUID:      m12UserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant: %v", err)
		}

		// Wait past retry_after (1s) for retry goroutine to run live M07 check and suppress edit.
		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		tok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, rev1Next)
		if !ok {
			t.Fatal("VerifyCallbackToken failed")
		}
		waitUntil(t, 3*time.Second, "suppressed delivery status in SQLite", func() bool {
			rec, found, gErr := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok.SessionID)
			return gErr == nil && found && rec.DeliveryStatus == store.TelegramDeliverySuppressed
		})

		finalSnap := h.fakeSrv.Audit()
		if finalSnap.EditMessageTextCalls != 1 {
			t.Fatalf("revoked user edit MUST be suppressed (EditMessageTextCalls==1), got %d", finalSnap.EditMessageTextCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, finalSnap)
	})

	t.Run("UncertainEditEOF_RecordsDeliveryUnknown_NoRetryNoReplacement", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2301, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "panel for EOF edit", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		rev1Cancel := findButtonData(t, panel.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel.MessageID, rev1Next, 5*time.Second)

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultDropConnection())
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_eof_edit", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Next))

		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		tok, _ := telegram.VerifyCallbackToken(cbSecret, m12BotID, rev1Next)

		waitUntil(t, 3*time.Second, "delivery_unknown persisted on EOF edit", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok.SessionID)
			return err == nil && found && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "update 2 recorded delivery_unknown", func() bool {
			rec, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 2)
			return err == nil && found && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})

		// Verify no retry and no duplicate replacement panel even after waiting.
		time.Sleep(150 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 1 {
			t.Fatalf("EOF edit must never retry or send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}

		// Cancel escape hatch is also blocked when editDeliveryUnknown == true, returning the
		// honest locked-panel notice (NEVER falsely claiming "面板已更新，请操作最新面板"!).
		h.fakeSrv.EnqueueUpdates(callbackUpdate(3, "cb_eof_cancel_blocked", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Cancel))
		snap = waitAudit(t, h.fakeSrv, "cancel escape blocked after editDeliveryUnknown", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		ansText := snap.AnsweredCallbacks[1].Params.Text
		if !strings.Contains(ansText, "上次面板更新结果未确认") || strings.Contains(ansText, "请操作最新面板") {
			t.Fatalf("expected honest locked-panel rejection after editDeliveryUnknown, got %q", ansText)
		}
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 1 {
			t.Fatalf("unexpected edit/send after delivery_unknown: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("UncertainEditOKTrueNullResult502AndProxy429_LocksPanelHonestly_ZeroReplacement", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)

		// Case 1: Exact Astra R04 counterexample — HTTP 200 {"ok":true,"result":null} on editMessageText!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2351, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "initial panel for ok=true null result", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel1 := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel1.Params.ReplyMarkup, "下一页")
		rev1Cancel := findButtonData(t, panel1.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel1.MessageID, rev1Next, 5*time.Second)
		tok1, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, rev1Next)
		if !ok {
			t.Fatal("VerifyCallbackToken(rev1Next) failed")
		}

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultOKTrueNullResult())
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_r04_null_res", m12UserBUID, m12UserBUID, "private", 0, panel1.MessageID, rev1Next))

		waitUntil(t, 3*time.Second, "session delivery_status=unknown on ok=true result=null", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok1.SessionID)
			return err == nil && found && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "update 2 outcome=delivery_unknown on ok=true result=null", func() bool {
			rec, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 2)
			return err == nil && found && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		time.Sleep(150 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 1 {
			t.Fatalf("ok=true result=null MUST NOT retry or send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}

		// Clicking any button afterward returns honest locked-panel message (NOT "请操作最新面板"!).
		h.fakeSrv.EnqueueUpdates(
			callbackUpdate(3, "cb_r04_after_null_next", m12UserBUID, m12UserBUID, "private", 0, panel1.MessageID, rev1Next),
			callbackUpdate(4, "cb_r04_after_null_canc", m12UserBUID, m12UserBUID, "private", 0, panel1.MessageID, rev1Cancel),
		)
		snap = waitAudit(t, h.fakeSrv, "locked-panel honest answers after ok=true result=null", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 3
		})
		for _, idx := range []int{1, 2} {
			got := snap.AnsweredCallbacks[idx].Params.Text
			if got != "上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令" || strings.Contains(got, "请操作最新面板") {
				t.Fatalf("answer[%d] expected honest locked-panel notice, got %q", idx, got)
			}
		}
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 1 {
			t.Fatalf("locked panel triggered unexpected edit/send: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}

		// Sending a fresh /test message creates a clean new interactive panel!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(5, 2352, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "fresh /test after locked panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})
		panel2 := snap.SentMessages[1]
		panel2Next := findButtonData(t, panel2.Params.ReplyMarkup, "下一页")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel2.MessageID, panel2Next, 5*time.Second)
		h.fakeSrv.EnqueueUpdates(callbackUpdate(6, "cb_r04_fresh_panel_next", m12UserBUID, m12UserBUID, "private", 0, panel2.MessageID, panel2Next))
		snap = waitAudit(t, h.fakeSrv, "fresh panel edits normally", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 2 && a.AnswerCallbackCalls == 4
		})
		if !strings.Contains(snap.EditedMessages[1].Params.Text, "第 2/3 页") {
			t.Fatalf("fresh panel did not advance to page 2/3:\n%s", snap.EditedMessages[1].Params.Text)
		}

		// Case 2: HTTP 502 Bad Gateway on editMessageText -> delivery_unknown, 0 replacement panels!
		panel2NextP3 := findButtonData(t, snap.EditedMessages[1].Params.ReplyMarkup, "下一页")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel2.MessageID, panel2NextP3, 5*time.Second)
		tok2, _ := telegram.VerifyCallbackToken(cbSecret, m12BotID, panel2NextP3)
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultBadGateway())
		h.fakeSrv.EnqueueUpdates(callbackUpdate(7, "cb_r04_502_edit", m12UserBUID, m12UserBUID, "private", 0, panel2.MessageID, panel2NextP3))
		waitUntil(t, 3*time.Second, "session delivery_status=unknown on 502 edit", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok2.SessionID)
			return err == nil && found && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		time.Sleep(150 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 3 || snap.SendMessageCalls != 2 {
			t.Fatalf("502 edit MUST NOT retry or send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}

		// Case 3: Non-JSON proxy 429 (FromTelegramEnvelope == false) on editMessageText -> delivery_unknown, ZERO retry!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(8, 2353, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "panel3 for non-JSON proxy 429 edit", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3
		})
		panel3 := snap.SentMessages[2]
		panel3Next := findButtonData(t, panel3.Params.ReplyMarkup, "下一页")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panel3.MessageID, panel3Next, 5*time.Second)
		tok3, _ := telegram.VerifyCallbackToken(cbSecret, m12BotID, panel3Next)
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.Fault{
			HTTPStatus:  http.StatusTooManyRequests,
			RawBody:     "<html><body>429 Proxy Rate Limit</body></html>",
			ContentType: "text/html",
		})
		h.fakeSrv.EnqueueUpdates(callbackUpdate(9, "cb_r04_proxy429_edit", m12UserBUID, m12UserBUID, "private", 0, panel3.MessageID, panel3Next))
		waitUntil(t, 3*time.Second, "session delivery_status=unknown on non-JSON proxy 429 edit", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok3.SessionID)
			return err == nil && found && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		time.Sleep(150 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 4 || snap.SendMessageCalls != 3 {
			t.Fatalf("non-JSON proxy 429 edit MUST NOT retry or send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("R04B_EmptyObjectAndMismatchedIdentity_InitialSendAndEdit_DeliveryUnknown", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		const lockedPanelNotice = "上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令"

		// 1. FaultOKTrueEmptyObject ({"ok":true,"result":{}}) on initial sendMessage:
		//    ActiveSessionCount==0, origin & session delivery_status=="unknown", update=="delivery_unknown",
		//    zero blind resend on redelivery of same origin!
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultOKTrueEmptyObject())
		h.fakeSrv.PushUpdates(dmMessageUpdate(1, 2701, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "R04-B empty object initial sendMessage", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 1)
		})
		time.Sleep(100 * time.Millisecond)
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after ok=true result={} sendMessage, got %d", svc.ActiveSessionCount())
		}
		if got := h.fakeSrv.Audit().SendMessageCalls; got != 1 {
			t.Fatalf("ok=true result={} initial sendMessage triggered retry: calls=%d want 1", got)
		}
		upd1, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 1)
		if err != nil || !found || upd1.Outcome != store.TelegramUpdateOutcomeDeliveryUnknown {
			t.Fatalf("expected update 1 outcome=delivery_unknown, got found=%t %+v err=%v", found, upd1, err)
		}
		orig2701Key := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 2701)
		orig2701, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), orig2701Key)
		if err != nil || !found || orig2701.DeliveryStatus != store.TelegramDeliveryUnknown {
			t.Fatalf("expected origin 2701 delivery_status=unknown, got found=%t %+v err=%v", found, orig2701, err)
		}
		sess2701, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), orig2701.SessionID)
		if err != nil || !found || sess2701.DeliveryStatus != store.TelegramDeliveryUnknown {
			t.Fatalf("expected session 2701 delivery_status=unknown, got found=%t %+v err=%v", found, sess2701, err)
		}

		// Re-deliver same origin 2701 + sentinel /version -> 0 new panels!
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(2, 2701, m12UserBUID, "/test"),
			dmMessageUpdate(3, 2799, m12GuestUID, "/version"),
		)
		snap := waitAudit(t, h.fakeSrv, "R04-B redelivered origin 2701 blocked + sentinel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 4 &&
				containsInt64(a.ConfirmedUpdateIDs, 3)
		})
		if snap.SendMessageCalls != 2 || snap.SentMessages[1].Params.ReplyMarkup != nil || svc.ActiveSessionCount() != 0 {
			t.Fatalf("origin 2701 blind-resent after empty-object delivery_unknown: sends=%d active=%d", snap.SendMessageCalls, svc.ActiveSessionCount())
		}

		// 2. FaultOKTrueEmptyObject ({"ok":true,"result":{}}) on editMessageText:
		//    zero replacement panel, delivery_unknown persisted, clicking old panel Cancel returns honest locked notice!
		h.fakeSrv.PushUpdates(dmMessageUpdate(4, 2702, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "R04-B panel for empty object edit", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3
		})
		panelEmpty := snap.SentMessages[2]
		emptyNext := findButtonData(t, panelEmpty.Params.ReplyMarkup, "下一页")
		emptyCancel := findButtonData(t, panelEmpty.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panelEmpty.MessageID, emptyNext, 5*time.Second)
		emptyTok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, emptyNext)
		if !ok {
			t.Fatal("VerifyCallbackToken(emptyNext) failed")
		}

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultOKTrueEmptyObject())
		h.fakeSrv.PushUpdates(callbackUpdate(5, "cb_r04b_empty_edit", m12UserBUID, m12UserBUID, "private", 0, panelEmpty.MessageID, emptyNext))
		waitUntil(t, 3*time.Second, "R04-B session delivery_status=unknown on empty-object edit", func() bool {
			rec, f, gErr := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), emptyTok.SessionID)
			return gErr == nil && f && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "R04-B update 5 outcome=delivery_unknown on empty-object edit", func() bool {
			rec, f, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 5)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		time.Sleep(100 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 3 {
			t.Fatalf("empty-object edit must not retry or send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		h.fakeSrv.PushUpdates(callbackUpdate(6, "cb_r04b_empty_cancel", m12UserBUID, m12UserBUID, "private", 0, panelEmpty.MessageID, emptyCancel))
		snap = waitAudit(t, h.fakeSrv, "R04-B locked panel answer after empty-object edit", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		if got := snap.AnsweredCallbacks[1].Params.Text; got != lockedPanelNotice || strings.Contains(got, "请操作最新面板") {
			t.Fatalf("expected honest locked-panel answer %q, got %q", lockedPanelNotice, got)
		}
		if snap.EditMessageTextCalls != 1 || snap.SendMessageCalls != 3 {
			t.Fatalf("locked panel mutated after empty-object edit: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}

		// 3. Mismatched message_id via FaultOKTrueRawResult on editMessageText -> delivery_unknown, locked panel!
		h.fakeSrv.PushUpdates(dmMessageUpdate(7, 2703, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "R04-B panel for mismatched message_id edit", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 4
		})
		panelBadMsg := snap.SentMessages[3]
		badMsgNext := findButtonData(t, panelBadMsg.Params.ReplyMarkup, "下一页")
		badMsgCancel := findButtonData(t, panelBadMsg.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panelBadMsg.MessageID, badMsgNext, 5*time.Second)
		badMsgTok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, badMsgNext)
		if !ok {
			t.Fatal("VerifyCallbackToken(badMsgNext) failed")
		}
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultOKTrueRawResult(fmt.Sprintf(
			`{"message_id":%d,"chat":{"id":%d,"type":"private"},"date":1734000000,"text":"wrong-msg-id"}`,
			panelBadMsg.MessageID+999, m12UserBUID,
		)))
		h.fakeSrv.PushUpdates(callbackUpdate(8, "cb_r04b_bad_msgid_edit", m12UserBUID, m12UserBUID, "private", 0, panelBadMsg.MessageID, badMsgNext))
		waitUntil(t, 3*time.Second, "R04-B session delivery_status=unknown on mismatched message_id edit", func() bool {
			rec, f, gErr := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), badMsgTok.SessionID)
			return gErr == nil && f && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "R04-B update 8 outcome=delivery_unknown", func() bool {
			rec, f, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 8)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		time.Sleep(100 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 2 || snap.SendMessageCalls != 4 {
			t.Fatalf("mismatched message_id edit must not send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		h.fakeSrv.PushUpdates(callbackUpdate(9, "cb_r04b_bad_msgid_cancel", m12UserBUID, m12UserBUID, "private", 0, panelBadMsg.MessageID, badMsgCancel))
		snap = waitAudit(t, h.fakeSrv, "R04-B locked panel answer after mismatched message_id edit", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 4
		})
		if got := snap.AnsweredCallbacks[3].Params.Text; got != lockedPanelNotice || strings.Contains(got, "请操作最新面板") {
			t.Fatalf("expected honest locked-panel answer %q, got %q", lockedPanelNotice, got)
		}

		// 4. Mismatched chat.id via FaultOKTrueRawResult on editMessageText -> delivery_unknown, locked panel!
		h.fakeSrv.PushUpdates(dmMessageUpdate(10, 2704, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "R04-B panel for mismatched chat_id edit", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5
		})
		panelBadChat := snap.SentMessages[4]
		badChatNext := findButtonData(t, panelBadChat.Params.ReplyMarkup, "下一页")
		badChatCancel := findButtonData(t, panelBadChat.Params.ReplyMarkup, "取消")
		telegram.WaitPanelButtonCommittedForTest(t, svc, panelBadChat.MessageID, badChatNext, 5*time.Second)
		badChatTok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, badChatNext)
		if !ok {
			t.Fatal("VerifyCallbackToken(badChatNext) failed")
		}
		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultOKTrueRawResult(fmt.Sprintf(
			`{"message_id":%d,"chat":{"id":%d,"type":"private"},"date":1734000000,"text":"wrong-chat-id"}`,
			panelBadChat.MessageID, m12AdminUID,
		)))
		h.fakeSrv.PushUpdates(callbackUpdate(11, "cb_r04b_bad_chatid_edit", m12UserBUID, m12UserBUID, "private", 0, panelBadChat.MessageID, badChatNext))
		waitUntil(t, 3*time.Second, "R04-B session delivery_status=unknown on mismatched chat.id edit", func() bool {
			rec, f, gErr := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), badChatTok.SessionID)
			return gErr == nil && f && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "R04-B update 11 outcome=delivery_unknown", func() bool {
			rec, f, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 11)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		time.Sleep(100 * time.Millisecond)
		snap = h.fakeSrv.Audit()
		if snap.EditMessageTextCalls != 3 || snap.SendMessageCalls != 5 {
			t.Fatalf("mismatched chat.id edit must not send replacement panel: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		h.fakeSrv.PushUpdates(callbackUpdate(12, "cb_r04b_bad_chatid_cancel", m12UserBUID, m12UserBUID, "private", 0, panelBadChat.MessageID, badChatCancel))
		snap = waitAudit(t, h.fakeSrv, "R04-B locked panel answer after mismatched chat.id edit", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 6
		})
		if got := snap.AnsweredCallbacks[5].Params.Text; got != lockedPanelNotice || strings.Contains(got, "请操作最新面板") {
			t.Fatalf("expected honest locked-panel answer %q, got %q", lockedPanelNotice, got)
		}
		if snap.EditMessageTextCalls != 3 || snap.SendMessageCalls != 5 {
			t.Fatalf("unexpected edit/send after mismatched chat.id lock: edits=%d sends=%d", snap.EditMessageTextCalls, snap.SendMessageCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("R04B_DefenseInDepth_CustomBotAPIReturnsEmptyOrMismatchedMessageWithNilErr", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		wrapper := &invalidIdentityBotAPI{base: h.client}
		svc := h.newService(wrapper)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		const lockedPanelNotice = "上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令"

		// 1. Custom BotAPI returns Message{} with err==nil on initial sendMessage -> delivery_unknown, 0 active sessions.
		wrapper.corruptSendMsg.Store(true)
		h.fakeSrv.PushUpdates(dmMessageUpdate(1, 2751, m12UserBUID, "/test"))
		waitUntil(t, 3*time.Second, "defense-in-depth initial send delivery_unknown", func() bool {
			rec, f, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 1)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions on custom BotAPI empty Message{}, got %d", svc.ActiveSessionCount())
		}
		oKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 2751)
		origRec, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), oKey)
		if err != nil || !found || origRec.DeliveryStatus != store.TelegramDeliveryUnknown {
			t.Fatalf("expected origin 2751 delivery_status=unknown, got found=%t %+v err=%v", found, origRec, err)
		}

		// 2. Custom BotAPI returns mismatched MessageID with err==nil on editMessageText -> locked panel, 0 replacement!
		h.fakeSrv.PushUpdates(dmMessageUpdate(2, 2752, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "defense-in-depth clean panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		nextBtn := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		cancelBtn := findButtonData(t, panel.Params.ReplyMarkup, "取消")
		tok, ok := telegram.VerifyCallbackToken(cbSecret, m12BotID, nextBtn)
		if !ok {
			t.Fatal("VerifyCallbackToken failed")
		}

		wrapper.corruptEditMsg.Store(true)
		h.fakeSrv.PushUpdates(callbackUpdate(3, "cb_r04b_did_edit", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, nextBtn))
		waitUntil(t, 3*time.Second, "defense-in-depth edit delivery_unknown", func() bool {
			rec, f, gErr := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok.SessionID)
			return gErr == nil && f && rec.DeliveryStatus == store.TelegramDeliveryUnknown
		})
		waitUntil(t, 2*time.Second, "defense-in-depth update 3 delivery_unknown", func() bool {
			rec, f, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 3)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeDeliveryUnknown
		})
		h.fakeSrv.PushUpdates(callbackUpdate(4, "cb_r04b_did_cancel", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, cancelBtn))
		snap = waitAudit(t, h.fakeSrv, "defense-in-depth locked panel answer", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		if got := snap.AnsweredCallbacks[1].Params.Text; got != lockedPanelNotice {
			t.Fatalf("expected honest locked-panel answer %q, got %q", lockedPanelNotice, got)
		}
		if snap.SendMessageCalls != 1 {
			t.Fatalf("expected 0 replacement panels, got SendMessageCalls=%d", snap.SendMessageCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("UnrecoverableEdit400_RecoversViaReplacementPanel_And_FallbackFailureExitsCleanly", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		const privTopic77 int64 = 77

		// Case A: Explicit 400 on editMessageText in private topic 77 -> ONE replacement panel in topic 77!
		h.fakeSrv.EnqueueUpdates(privateTopicMessageUpdate(1, 2401, m12UserBUID, privTopic77, "/test"))
		snap := waitAudit(t, h.fakeSrv, "initial private topic 77 panel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		oldPanel := snap.SentMessages[0]
		oldNextBtn := findButtonData(t, oldPanel.Params.ReplyMarkup, "下一页")

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.Fault{
			HTTPStatus:  http.StatusBadRequest,
			ErrorCode:   http.StatusBadRequest,
			Description: "Bad Request: message to edit not found",
		})
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_400_recover", m12UserBUID, m12UserBUID, "private", privTopic77, oldPanel.MessageID, oldNextBtn))
		snap = waitAudit(t, h.fakeSrv, "replacement panel sent on 400 edit failure", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 1 && a.SendMessageCalls == 2
		})
		replPanel := snap.SentMessages[1]
		if replPanel.Params.ChatID != m12UserBUID || replPanel.Params.MessageThreadID != privTopic77 {
			t.Fatalf("replacement panel lost private topic scope: chat=%d thread=%d", replPanel.Params.ChatID, replPanel.Params.MessageThreadID)
		}
		if !strings.Contains(replPanel.Params.Text, "第 2/3 页") {
			t.Fatalf("replacement panel did not render page 2/3:\n%s", replPanel.Params.Text)
		}

		// Old panel button MUST be rejected (panelMessageID & rev both invalidated!).
		h.fakeSrv.EnqueueUpdates(callbackUpdate(3, "cb_old_panel_after_repl", m12UserBUID, m12UserBUID, "private", privTopic77, oldPanel.MessageID, oldNextBtn))
		snap = waitAudit(t, h.fakeSrv, "old panel button rejected after replacement", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 2
		})
		if !strings.Contains(snap.AnsweredCallbacks[1].Params.Text, "面板消息不匹配") {
			t.Fatalf("expected panel message mismatch rejection for old panel, got %q", snap.AnsweredCallbacks[1].Params.Text)
		}

		// New replacement panel button works cleanly (Next -> page 3/3, then Cancel)!
		replNext := findButtonData(t, replPanel.Params.ReplyMarkup, "下一页")
		h.fakeSrv.EnqueueUpdates(callbackUpdate(4, "cb_repl_next_p3", m12UserBUID, m12UserBUID, "private", privTopic77, replPanel.MessageID, replNext))
		snap = waitAudit(t, h.fakeSrv, "replacement panel next to page 3/3", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 2
		})
		if !strings.Contains(snap.EditedMessages[1].Params.Text, "第 3/3 页") {
			t.Fatalf("expected page 3/3 on replacement panel, got:\n%s", snap.EditedMessages[1].Params.Text)
		}
		replCancel := findButtonData(t, snap.EditedMessages[1].Params.ReplyMarkup, "取消")
		h.fakeSrv.EnqueueUpdates(callbackUpdate(5, "cb_repl_cancel", m12UserBUID, m12UserBUID, "private", privTopic77, replPanel.MessageID, replCancel))
		waitAudit(t, h.fakeSrv, "replacement panel cancel", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 3
		})
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after cancel, got %d", svc.ActiveSessionCount())
		}

		// Case B: Edit 400 AND replacement sendMessage ALSO fails (403) -> clean terminal expired (failed),
		//         0 active sessions (never deadlocked), AND origin_msg NOT reclaimable!
		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(6, 2402, m12UserBUID, "/test"))
		snap = waitAudit(t, h.fakeSrv, "panel for double failure", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3
		})
		dblPanel := snap.SentMessages[2]
		dblNext := findButtonData(t, dblPanel.Params.ReplyMarkup, "下一页")
		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		dblTok, _ := telegram.VerifyCallbackToken(cbSecret, m12BotID, dblNext)

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.Fault{
			HTTPStatus:  http.StatusBadRequest,
			ErrorCode:   http.StatusBadRequest,
			Description: "Bad Request: message to edit not found",
		})
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultForbidden(""))
		h.fakeSrv.EnqueueUpdates(callbackUpdate(7, "cb_dbl_fail", m12UserBUID, m12UserBUID, "private", 0, dblPanel.MessageID, dblNext))
		waitUntil(t, 3*time.Second, "double failure transitions cleanly to terminal expired/failed", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), dblTok.SessionID)
			return err == nil && found &&
				rec.State == store.TelegramSessionStateExpired &&
				rec.DeliveryStatus == store.TelegramDeliveryFailed &&
				svc.ActiveSessionCount() == 0
		})

		// Verify origin_msg=2402 is NOT reclaimable because its state is terminal expired!
		beforeRedeliv := h.fakeSrv.Audit().SendMessageCalls
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(8, 2402, m12UserBUID, "/test"),
			dmMessageUpdate(9, 2499, m12GuestUID, "/version"),
		)
		snap = waitAudit(t, h.fakeSrv, "expired double-failed origin not reclaimable", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == beforeRedeliv+1
		})
		if !strings.Contains(snap.SentMessages[len(snap.SentMessages)-1].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("terminal expired origin 2402 unexpectedly reclaimed!")
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("TTLExpiryDuring429Wait_ExpiresCleanlyWithoutEditing", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18, SessionTTL: 5 * time.Minute})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2501, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "panel for TTL expiry during 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel.Params.ReplyMarkup, "下一页")
		cbSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainCallback)
		tok, _ := telegram.VerifyCallbackToken(cbSecret, m12BotID, rev1Next)

		h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_ttl_429", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Next))
		waitAudit(t, h.fakeSrv, "initial 429 before TTL advance", func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 1
		})

		// Advance clock past SessionTTL while 429 retry is sleeping!
		h.clock.Advance(6 * time.Minute)
		waitUntil(t, 3*time.Second, "session expired in SQLite after 429 wait", func() bool {
			rec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), tok.SessionID)
			return err == nil && found && rec.State == store.TelegramSessionStateExpired && svc.ActiveSessionCount() == 0
		})
		finalSnap := h.fakeSrv.Audit()
		if finalSnap.EditMessageTextCalls != 1 {
			t.Fatalf("expired session must not retry EditMessageText, got %d calls", finalSnap.EditMessageTextCalls)
		}
		assertZeroForbiddenAndNegativeOffsets(t, finalSnap)
	})

	t.Run("RateLimit429Exhausted_RecoversViaReplacementPanel", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(ctx) }()

		h.fakeSrv.EnqueueUpdates(dmMessageUpdate(1, 2601, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "panel for 429 exhaustion", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		panel := snap.SentMessages[0]
		rev1Next := findButtonData(t, panel.Params.ReplyMarkup, "下一页")

		// Enqueue 4 consecutive 429 faults (1 initial + 3 retries = exhausted -> replacement panel!).
		for i := 0; i < 4; i++ {
			h.fakeSrv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(1))
		}
		h.fakeSrv.EnqueueUpdates(callbackUpdate(2, "cb_429_exhaust", m12UserBUID, m12UserBUID, "private", 0, panel.MessageID, rev1Next))

		// Wait up to 6s for 3x1s retry backoffs + replacement sendMessage.
		waitCtx, waitCancel := context.WithTimeout(ctx, 8*time.Second)
		defer waitCancel()
		snap, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.EditMessageTextCalls == 4 && a.SendMessageCalls == 2
		})
		if err != nil {
			t.Fatalf("timed out waiting for 429 exhaustion replacement panel (edits=%d sends=%d): %v",
				snap.EditMessageTextCalls, snap.SendMessageCalls, err)
		}
		replPanel := snap.SentMessages[1]
		if !strings.Contains(replPanel.Params.Text, "第 2/3 页") {
			t.Fatalf("replacement panel after 429 exhaustion did not render page 2/3:\n%s", replPanel.Params.Text)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})
}

// ---------------------------------------------------------------------------
// R05: Proactive Long-Idle Cursor Check Before getUpdates
// ---------------------------------------------------------------------------

func TestM12_R05_ProactiveLongIdleCursorAndStrictOffset(t *testing.T) {
	t.Run("Startup8DayOldCursor_FirstPollUsesOffsetZero_ZeroDroppedUpdates", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)

		// Seed 8-day-old persisted cursor: last_update_id=900, next_offset=901, updated_at=now-8d.
		if err := h.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash:   botKeyHash,
			LastUpdateID: 900,
			NextOffset:   901,
			UpdatedAt:    h.clock.Now().Add(-8 * 24 * time.Hour),
		}); err != nil {
			t.Fatalf("SaveTelegramBotCursor: %v", err)
		}

		// Push low re-randomized update_id=12 into strict-offset fakeapi BEFORE starting Service!
		h.fakeSrv.PushUpdates(dmMessageUpdate(12, 9012, m12GuestUID, "/version"))

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		snap := waitAudit(t, h.fakeSrv, "long-idle startup delivers 12 and confirms with offset 13", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 13 &&
				containsInt64(a.ConfirmedUpdateIDs, 12)
		})
		if snap.GetUpdatesPayloads[0].Offset != 0 {
			t.Fatalf("first getUpdates after 8-day idle MUST use offset=0 (NOT 901!), got %d", snap.GetUpdatesPayloads[0].Offset)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("low update 12 was silently dropped before delivery: %v", snap.DroppedBeforeDeliveryIDs)
		}
		if !containsInt64(snap.ConfirmedUpdateIDs, 12) {
			t.Fatalf("expected update 12 confirmed by subsequent offset=13 poll; confirmed=%v", snap.ConfirmedUpdateIDs)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || cur.LastUpdateID != 12 || cur.NextOffset != 13 {
			t.Fatalf("expected re-anchored persisted cursor (12, 13), got found=%t %+v err=%v", found, cur, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("ContinuousEmptyPolling_CrossesLongIdleThreshold_SwitchesBeforeLowUpdate", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		// Non-blocking empty polls keep the continuous idle polling test deterministic and fast.
		h.fakeSrv.SetBlockWhenEmpty(false)
		ctx := context.Background()

		svc, err := telegram.NewService(telegram.ServiceOptions{
			Config:            h.cfg,
			Store:             h.st,
			Authorizer:        h.authorizer,
			Catalog:           h.catalog,
			Resolver:          h.resolver,
			Client:            h.client,
			Logger:            h.logBuf,
			Clock:             h.clock.Now,
			PageSize:          8,
			WorkerCount:       4,
			RetryBaseDelay:    15 * time.Millisecond,
			RetryMaxDelay:     60 * time.Millisecond,
			LongIdleThreshold: telegram.DefaultLongIdleResetThreshold,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		// 1. Establish active high cursor 901 via update 900.
		h.fakeSrv.PushUpdates(dmMessageUpdate(900, 9900, m12GuestUID, "/version"))
		snap := waitAudit(t, h.fakeSrv, "active high cursor 901", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 1 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 901
		})
		pollsAtHigh := len(snap.GetUpdatesPayloads)

		// 2. Advance clock 8 days during continuous empty polling -> verify getUpdates proactively switches to Offset=0!
		h.clock.Advance(8 * 24 * time.Hour)
		waitAudit(t, h.fakeSrv, "proactive switch to offset=0 after 8-day empty polling", func(a fakeapi.AuditSnapshot) bool {
			for i := pollsAtHigh; i < len(a.GetUpdatesPayloads); i++ {
				if a.GetUpdatesPayloads[i].Offset == 0 {
					return true
				}
			}
			return false
		})

		// 3. NOW push low re-randomized update_id=15 -> delivered with 0 drops, executed, cursor re-anchored to 16!
		h.fakeSrv.PushUpdates(dmMessageUpdate(15, 9015, m12GuestUID, "/about"))
		snap = waitAudit(t, h.fakeSrv, "low update 15 delivered and confirmed at offset 16", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 16 &&
				containsInt64(a.ConfirmedUpdateIDs, 15)
		})
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("low update 15 dropped before delivery: %v", snap.DroppedBeforeDeliveryIDs)
		}
		if !containsInt64(snap.ConfirmedUpdateIDs, 15) {
			t.Fatalf("expected update 15 confirmed by offset=16 poll; confirmed=%v", snap.ConfirmedUpdateIDs)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.LastUpdateID != 15 || cur.NextOffset != 16 {
			t.Fatalf("expected cursor re-anchored to (15, 16), got found=%t %+v err=%v", found, cur, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("ReanchorReceivesOnlyAlreadyTerminalUpdate_RefreshesCursorUpdatedAt", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		staleUpdatedAt := h.clock.Now().Add(-8 * 24 * time.Hour)

		// Seed 8-day-old cursor (900, 901) AND already-terminal update_id=900.
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash,
			UpdateID:   900,
			UpdateKind: "message",
			Outcome:    store.TelegramUpdateOutcomeCompleted,
			CreatedAt:  staleUpdatedAt,
		}); err != nil {
			t.Fatalf("seed terminal update 900: %v", err)
		}
		if err := h.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash:   botKeyHash,
			LastUpdateID: 900,
			NextOffset:   901,
			UpdatedAt:    staleUpdatedAt,
		}); err != nil {
			t.Fatalf("seed stale cursor: %v", err)
		}

		// Strict fakeapi still holds already-terminal update 900.
		h.fakeSrv.PushUpdates(dmMessageUpdate(900, 9900, m12GuestUID, "/version"))

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		// First getUpdates sends offset=0 (long-idle), dedups 900 (0 replies!), advances to offset=901 confirming 900.
		snap := waitAudit(t, h.fakeSrv, "reanchor dedup 900 and confirm at offset 901", func(a fakeapi.AuditSnapshot) bool {
			return len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 901 && containsInt64(a.ConfirmedUpdateIDs, 900)
		})
		if snap.GetUpdatesPayloads[0].Offset != 0 {
			t.Fatalf("first getUpdates after 8-day idle must use offset=0, got %d", snap.GetUpdatesPayloads[0].Offset)
		}
		if snap.SendMessageCalls != 0 {
			t.Fatalf("already-terminal update 900 must produce 0 replies, got %d", snap.SendMessageCalls)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap.DroppedBeforeDeliveryIDs)
		}

		// Verify SQLite telegram_bot_cursors.updated_at was refreshed durably (no longer 8 days old)!
		cur, found, err := h.st.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || cur.LastUpdateID != 900 || cur.NextOffset != 901 {
			t.Fatalf("unexpected persisted cursor: found=%t %+v err=%v", found, cur, err)
		}
		if !cur.UpdatedAt.After(staleUpdatedAt) || h.clock.Now().Sub(cur.UpdatedAt) >= time.Minute {
			t.Fatalf("expected refreshed cursor UpdatedAt near %s, got %s (stale was %s)", h.clock.Now(), cur.UpdatedAt, staleUpdatedAt)
		}

		if err := svc1.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}

		// Restart svc2 on the same SQLite DB: MUST start directly at offset=901 (NOT re-enter offset=0!).
		pollsBeforeRestart := len(h.fakeSrv.Audit().GetUpdatesPayloads)
		svc2 := h.newService(nil)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		snap2 := waitAudit(t, h.fakeSrv, "svc2 first poll starts at offset 901", func(a fakeapi.AuditSnapshot) bool {
			return len(a.GetUpdatesPayloads) > pollsBeforeRestart
		})
		if got := snap2.GetUpdatesPayloads[pollsBeforeRestart].Offset; got != 901 {
			t.Fatalf("svc2 after refreshed terminal re-anchor must start at offset=901 (not offset=0!), got %d", got)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap2)
	})

	t.Run("Reanchor101Updates_PreSeededCompletedHead12_ZeroDropsAndExactOffsets", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()
		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		staleUpdatedAt := h.clock.Now().Add(-8 * 24 * time.Hour)

		// Exact Astra R05 101-update scenario:
		// 8-day-old cursor (900, 901), pre-seeded terminal completed receipt for update_id=12,
		// 101 updates 12..112 (12=/version, 13..111=plain text, 112=/version) with 100/batch limit.
		if err := h.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash:   botKeyHash,
			LastUpdateID: 900,
			NextOffset:   901,
			UpdatedAt:    staleUpdatedAt,
		}); err != nil {
			t.Fatalf("SaveTelegramBotCursor: %v", err)
		}
		if _, err := h.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
			BotKeyHash: botKeyHash,
			UpdateID:   12,
			UpdateKind: "message",
			Outcome:    store.TelegramUpdateOutcomeCompleted,
			CreatedAt:  staleUpdatedAt,
		}); err != nil {
			t.Fatalf("pre-seed completed update 12: %v", err)
		}

		batch := make([]telegram.Update, 0, 101)
		batch = append(batch, dmMessageUpdate(12, 9012, m12GuestUID, "/version"))
		for id := int64(13); id <= 111; id++ {
			batch = append(batch, dmMessageUpdate(id, 9000+id, m12GuestUID, "plain non-command text"))
		}
		batch = append(batch, dmMessageUpdate(112, 9112, m12GuestUID, "/version"))
		h.fakeSrv.PushUpdates(batch...)

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		snap := waitAudit(t, h.fakeSrv, "101-update re-anchor delivers 112 and confirms at offset 113", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 3 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 113 &&
				containsInt64(a.ConfirmedUpdateIDs, 112)
		})

		// Assert exact getUpdates offset progression: 0 -> 112 -> 113 (NEVER 901!).
		if len(snap.GetUpdatesPayloads) < 3 {
			t.Fatalf("expected >= 3 getUpdates payloads, got %d", len(snap.GetUpdatesPayloads))
		}
		if snap.GetUpdatesPayloads[0].Offset != 0 ||
			snap.GetUpdatesPayloads[1].Offset != 112 ||
			snap.GetUpdatesPayloads[2].Offset != 113 {
			gotOffsets := make([]int64, len(snap.GetUpdatesPayloads))
			for i, p := range snap.GetUpdatesPayloads {
				gotOffsets[i] = p.Offset
			}
			t.Fatalf("unexpected getUpdates offsets %v, want prefix [0, 112, 113]", gotOffsets)
		}
		for _, p := range snap.GetUpdatesPayloads {
			if p.Offset == 901 {
				t.Fatalf("cursor jumped back to stale high offset 901! payloads=%+v", snap.GetUpdatesPayloads)
			}
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("updates dropped before delivery: %v", snap.DroppedBeforeDeliveryIDs)
		}
		if snap.SendMessageCalls != 1 {
			t.Fatalf("expected strictly 1 /version reply (only 112, never 12), got %d", snap.SendMessageCalls)
		}
		if snap.SentMessages[0].Params.ReplyParameters == nil || snap.SentMessages[0].Params.ReplyParameters.MessageID != 9112 {
			t.Fatalf("expected reply strictly to message 9112 (update 112), got %+v", snap.SentMessages[0].Params.ReplyParameters)
		}
		rec112, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 112)
		if err != nil || !found || rec112.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 112 receipt completed, got found=%t %+v err=%v", found, rec112, err)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || cur.LastUpdateID != 112 || cur.NextOffset != 113 {
			t.Fatalf("expected final cursor (112, 113), got found=%t %+v err=%v", found, cur, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("ReanchorLowBatch_UnfinishedItem13AndHead12_NeverSkipsOrJumpsTo901", func(t *testing.T) {
		ctx := context.Background()

		// Case A: [12 (completed), 13 (halts once), 14 (completed)] while reanchoring ->
		// prefix anchors to (12, 13), next poll sends offset=13 (NEVER skips 13, NEVER jumps to 901!),
		// then retry succeeds and advances to (14, 15).
		h1 := newM12Harness(t, m12HarnessOptions{})
		h1.fakeSrv.SetStrictOffsetMode(true)
		botKeyHash1 := telegram.ComputeBotKeyHash(h1.hmacRoot, m12BotID)
		staleAt := h1.clock.Now().Add(-8 * 24 * time.Hour)
		if err := h1.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash: botKeyHash1, LastUpdateID: 900, NextOffset: 901, UpdatedAt: staleAt,
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []int64{12, 14} {
			if _, err := h1.st.UpsertTelegramUpdateReceiptOutcome(ctx, store.TelegramUpdateReceipt{
				BotKeyHash: botKeyHash1, UpdateID: id, UpdateKind: "message",
				Outcome: store.TelegramUpdateOutcomeCompleted, CreatedAt: staleAt,
			}); err != nil {
				t.Fatal(err)
			}
		}
		h1.fakeSrv.PushUpdates(
			dmMessageUpdate(12, 9212, m12GuestUID, "/version"),
			dmMessageUpdate(13, 9213, m12GuestUID, "/about"),
			dmMessageUpdate(14, 9214, m12GuestUID, "/version"),
		)
		fail13Once := newFailOnceReplyBotAPI(h1.client, 9213, 1, context.Canceled)
		svc1 := h1.newService(fail13Once)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}
		defer func() { _ = svc1.Shutdown(context.Background()) }()

		snap1 := waitAudit(t, h1.fakeSrv, "low batch [12, 13(halt), 14] retries at 13 then confirms 15", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 3 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 15 &&
				containsInt64(a.ConfirmedUpdateIDs, 14)
		})
		if snap1.GetUpdatesPayloads[0].Offset != 0 ||
			snap1.GetUpdatesPayloads[1].Offset != 13 ||
			snap1.GetUpdatesPayloads[2].Offset != 15 {
			got := make([]int64, len(snap1.GetUpdatesPayloads))
			for i, p := range snap1.GetUpdatesPayloads {
				got[i] = p.Offset
			}
			t.Fatalf("unexpected offsets for [12(done),13(halt),14(done)]: %v, want prefix [0, 13, 15]", got)
		}
		if len(snap1.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap1.DroppedBeforeDeliveryIDs)
		}
		cur1, found, err := h1.st.GetTelegramBotCursor(ctx, botKeyHash1)
		if err != nil || !found || cur1.LastUpdateID != 14 || cur1.NextOffset != 15 {
			t.Fatalf("expected final cursor (14, 15), got found=%t %+v err=%v", found, cur1, err)
		}

		// Case B: Very first item 12 halts on first poll while reanchoring ->
		// reanchoring stays true, next poll STILL sends offset=0 (NEVER jumps back to 901!),
		// then retry succeeds and advances to (12, 13).
		h2 := newM12Harness(t, m12HarnessOptions{})
		h2.fakeSrv.SetStrictOffsetMode(true)
		botKeyHash2 := telegram.ComputeBotKeyHash(h2.hmacRoot, m12BotID)
		if err := h2.st.SaveTelegramBotCursor(ctx, store.TelegramBotCursor{
			BotKeyHash: botKeyHash2, LastUpdateID: 900, NextOffset: 901, UpdatedAt: staleAt,
		}); err != nil {
			t.Fatal(err)
		}
		h2.fakeSrv.PushUpdates(dmMessageUpdate(12, 9312, m12GuestUID, "/version"))
		fail12Once := newFailOnceReplyBotAPI(h2.client, 9312, 1, context.Canceled)
		svc2 := h2.newService(fail12Once)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		snap2 := waitAudit(t, h2.fakeSrv, "head 12 halts once -> keeps offset 0 then confirms 13", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 3 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 13 &&
				containsInt64(a.ConfirmedUpdateIDs, 12)
		})
		if snap2.GetUpdatesPayloads[0].Offset != 0 ||
			snap2.GetUpdatesPayloads[1].Offset != 0 ||
			snap2.GetUpdatesPayloads[2].Offset != 13 {
			got := make([]int64, len(snap2.GetUpdatesPayloads))
			for i, p := range snap2.GetUpdatesPayloads {
				got[i] = p.Offset
			}
			t.Fatalf("unexpected offsets when head 12 halts: %v, want prefix [0, 0, 13]", got)
		}
		if len(snap2.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap2.DroppedBeforeDeliveryIDs)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap2)
	})

	t.Run("NonIdleOutOfOrderAndMixedBatches_NeverRegress_And_ZeroSecretLeak", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		ctx := context.Background()
		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// Out-of-order [105, 102] -> cursor stays 106 (never 103!).
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(105, 9105, m12GuestUID, "/version"),
			dmMessageUpdate(102, 9102, m12GuestUID, "/about"),
		)
		waitAudit(t, h.fakeSrv, "non-idle [105, 102]", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 106
		})
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 106 || cur.LastUpdateID != 105 {
			t.Fatalf("out-of-order [105,102] regressed cursor: found=%t %+v err=%v", found, cur, err)
		}

		// Mixed [101, 105] -> processes 101, dedups 105, cursor stays 106 (never 102!).
		h.fakeSrv.EnqueueUpdates(
			dmMessageUpdate(101, 9101, m12GuestUID, "/version"),
			dmMessageUpdate(105, 9105, m12GuestUID, "/version"),
		)
		waitAudit(t, h.fakeSrv, "non-idle mixed [101, 105]", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 && len(a.GetUpdatesPayloads) >= 3 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 106
		})
		cur, found, err = h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.NextOffset != 106 || cur.LastUpdateID != 105 {
			t.Fatalf("mixed [101,105] regressed cursor: found=%t %+v err=%v", found, cur, err)
		}

		if err := svc.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())

		// Verify zero secret/PII leakage into SQLite DB/WAL and logs across new v5 tables.
		dbBytes, err := os.ReadFile(h.dbPath)
		if err != nil {
			t.Fatalf("read db: %v", err)
		}
		walBytes, _ := os.ReadFile(h.dbPath + "-wal")
		logText := h.logBuf.String()
		for _, marker := range []string{
			m12BotToken, m12MarkBotSecret, m12MarkProxyPass,
			strconv.FormatInt(m12GuestUID, 10),
			strconv.FormatInt(m12UserBUID, 10),
			strconv.FormatInt(m12AdminUID, 10),
		} {
			if bytes.Contains(dbBytes, []byte(marker)) || (len(walBytes) > 0 && bytes.Contains(walBytes, []byte(marker))) {
				t.Fatalf("SECRET/PII LEAK in DB/WAL: %q", marker)
			}
			if strings.Contains(logText, marker) {
				t.Fatalf("SECRET/PII LEAK in logs: %q", marker)
			}
		}
	})
}

func closeOnceSafe(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func containsInt64(items []int64, target int64) bool {
	for _, v := range items {
		if v == target {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// R06: Initial sendMessage 429 retry_after Handling
// ---------------------------------------------------------------------------

func TestM12_R06_InitialSendMessage429Recovery(t *testing.T) {
	t.Run("ExactAstraScenario_429RetryAfter3_WaitsAndRecoversCleanly", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(910, 1101, m12UserBUID, "/test"))

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 910) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 911
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06 429 retry_after=3 recovery (sent=%d confirmed=%v): %v",
				snap.SendMessageCalls, snap.ConfirmedUpdateIDs, err)
		}

		if len(snap.SentMessages) != 2 {
			t.Fatalf("expected 2 sendMessage calls (1x 429 + 1x 200), got %d", len(snap.SentMessages))
		}
		delta := snap.SentMessages[1].Timestamp.Sub(snap.SentMessages[0].Timestamp)
		if delta < 2900*time.Millisecond {
			t.Fatalf("initial sendMessage retried too early (ignored retry_after=3): delta=%s (want >= 2900ms)", delta)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap.DroppedBeforeDeliveryIDs)
		}
		if svc.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session after 429 recovery, got %d", svc.ActiveSessionCount())
		}

		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1101)
		origRec, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), origKey)
		if err != nil || !found || origRec.DeliveryStatus != store.TelegramDeliverySent {
			t.Fatalf("expected origin receipt sent, got found=%t %+v err=%v", found, origRec, err)
		}
		sessRec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), origRec.SessionID)
		if err != nil || !found || sessRec.DeliveryStatus != store.TelegramDeliverySent {
			t.Fatalf("expected session receipt sent, got found=%t %+v err=%v", found, sessRec, err)
		}
		originCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, svc.BotKeyHash())
		if originCnt != 1 || sessCnt != 1 {
			t.Fatalf("expected strictly 1 origin receipt and 1 session receipt, got origin=%d session=%d", originCnt, sessCnt)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("ConcurrentUnrelatedCallback_AnswersUnder500ms_CursorWaitsFor910", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		// Seed existing panel on update 900.
		h.fakeSrv.PushUpdates(dmMessageUpdate(900, 1100, m12UserBUID, "/test"))
		seedSnap := waitAudit(t, h.fakeSrv, "seed panel 900", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 && len(a.GetUpdatesPayloads) >= 2 && a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 901
		})
		panel900 := seedSnap.SentMessages[0]
		toggleBtn := findButtonData(t, panel900.Params.ReplyMarkup, "be01")

		// Push batch [910 (/test hitting 429 retry_after=2), 911 (unrelated callback on panel 900)].
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(2))
		cbStart := time.Now()
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(910, 1110, m12UserBUID, "/test"),
			callbackUpdate(911, "cb_r06_fast_911", m12UserBUID, m12UserBUID, "private", 0, panel900.MessageID, toggleBtn),
		)

		// Unrelated callback 911 MUST answer in < 500ms (NEVER blocked by 910's 2s retry_after!).
		waitAudit(t, h.fakeSrv, "unrelated callback 911 completes promptly", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if elapsed := time.Since(cbStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("unrelated callback 911 blocked behind 910 retry_after=2: elapsed=%s", elapsed)
		}

		// While 910 is still waiting on retry_after=2, cursor MUST NOT advance past 910!
		curMid, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || curMid.NextOffset != 901 {
			t.Fatalf("cursor advanced past unfinished 910 during retry_after wait! found=%t %+v err=%v", found, curMid, err)
		}
		for _, p := range h.fakeSrv.Audit().GetUpdatesPayloads {
			if p.Offset >= 911 {
				t.Fatalf("getUpdates prematurely advanced to offset=%d while 910 was waiting on retry_after", p.Offset)
			}
		}

		// After ~2s, 910 recovers and cursor jumps cleanly to 912!
		waitCtx, waitCancel := context.WithTimeout(ctx, 8*time.Second)
		defer waitCancel()
		snap, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 912 &&
				containsInt64(a.ConfirmedUpdateIDs, 910) &&
				containsInt64(a.ConfirmedUpdateIDs, 911)
		})
		if err != nil {
			t.Fatalf("timed out waiting for 910 recovery + offset 912: %v", err)
		}
		if delta := snap.SentMessages[2].Timestamp.Sub(snap.SentMessages[1].Timestamp); delta < 1900*time.Millisecond {
			t.Fatalf("910 retried before retry_after=2 elapsed: delta=%s", delta)
		}
		if len(snap.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap.DroppedBeforeDeliveryIDs)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("RevocationDuringRetryAfterWait_SuppressesRetryAndMarksExpired", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.PushUpdates(dmMessageUpdate(920, 1120, m12UserBUID, "/test"))

		waitAudit(t, h.fakeSrv, "first 429 sendMessage before revoke", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})

		// Revoke userB's live PermissionUse during the 1s retry_after wait!
		subj, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subj.EffectiveUse {
			t.Fatalf("ResolveSubject before revoke: %+v err=%v", subj, err)
		}
		if _, err := h.st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "r06-test",
			IdempotencyKey:   "r06-revoke-userB-during-429-send",
			TelegramUID:      m12UserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant: %v", err)
		}

		// Wait for update 920 to settle as rejected after 1s wait + cursor advance to 921.
		waitUntil(t, 4*time.Second, "update 920 rejected after revocation during 429 wait", func() bool {
			rec, found, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 920)
			return gErr == nil && found && rec.Outcome == store.TelegramUpdateOutcomeRejected
		})
		time.Sleep(150 * time.Millisecond)

		snap := h.fakeSrv.Audit()
		if snap.SendMessageCalls != 1 {
			t.Fatalf("revoked user initial sendMessage retry MUST be suppressed (SendMessageCalls==1), got %d", snap.SendMessageCalls)
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after revocation suppression, got %d", svc.ActiveSessionCount())
		}
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1120)
		origRec, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), origKey)
		if err != nil || !found || origRec.State != store.TelegramSessionStateExpired || origRec.DeliveryStatus != store.TelegramDeliverySuppressed {
			t.Fatalf("expected origin expired+suppressed, got found=%t %+v err=%v", found, origRec, err)
		}
		sessRec, found, err := h.st.GetTelegramSessionReceipt(ctx, svc.BotKeyHash(), origRec.SessionID)
		if err != nil || !found || sessRec.State != store.TelegramSessionStateExpired || sessRec.DeliveryStatus != store.TelegramDeliverySuppressed {
			t.Fatalf("expected session expired+suppressed, got found=%t %+v err=%v", found, sessRec, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("ShutdownDuringRetryAfterWait_CancelsUnder1s_UpdateNotCompleted", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(5))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		waitAudit(t, h.fakeSrv, "first 429 retry_after=5 sendMessage", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		time.Sleep(150 * time.Millisecond)

		shutStart := time.Now()
		if err := svc.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if elapsed := time.Since(shutStart); elapsed >= time.Second {
			t.Fatalf("Shutdown blocked on retry_after=5 wait: elapsed=%s (want < 1s)", elapsed)
		}

		snap := h.fakeSrv.Audit()
		if snap.SendMessageCalls != 1 {
			t.Fatalf("expected strictly 1 sendMessage before shutdown abort, got %d", snap.SendMessageCalls)
		}
		if rec930, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 930); err != nil {
			t.Fatalf("GetTelegramUpdateReceipt(930): %v", err)
		} else if found && store.IsTerminalTelegramUpdateOutcome(rec930.Outcome) {
			t.Fatalf("aborted update 930 MUST NOT be marked terminal: %+v", rec930)
		}
		if cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash()); err != nil {
			t.Fatalf("GetTelegramBotCursor: %v", err)
		} else if found && cur.NextOffset >= 931 {
			t.Fatalf("cursor advanced past aborted update 930: %+v", cur)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("DeliveryUnknownAndNonJSONProxy429OnInitialSend_ZeroRetryAndOriginLocked", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		cases := []struct {
			name     string
			updateID int64
			msgID    int64
			fault    fakeapi.Fault
		}{
			{name: "ok_true_null_result", updateID: 940, msgID: 1140, fault: fakeapi.FaultOKTrueNullResult()},
			{name: "eof_drop_conn", updateID: 941, msgID: 1141, fault: fakeapi.FaultDropConnection()},
			{name: "http_502_bad_gateway", updateID: 942, msgID: 1142, fault: fakeapi.FaultBadGateway()},
			{
				name:     "non_json_proxy_429",
				updateID: 943,
				msgID:    1143,
				fault: fakeapi.Fault{
					HTTPStatus:  http.StatusTooManyRequests,
					RawBody:     "<html><body>429 Proxy Rate Limit</body></html>",
					ContentType: "text/html",
				},
			},
		}

		expectedSends := 0
		for _, tc := range cases {
			expectedSends++
			h.fakeSrv.EnqueueSendMessageFault(tc.fault)
			h.fakeSrv.PushUpdates(dmMessageUpdate(tc.updateID, tc.msgID, m12UserBUID, "/test"))
			waitAudit(t, h.fakeSrv, tc.name+" single send + cursor advance", func(a fakeapi.AuditSnapshot) bool {
				return a.SendMessageCalls == expectedSends &&
					len(a.GetUpdatesPayloads) >= 1 &&
					a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == tc.updateID+1
			})
			time.Sleep(100 * time.Millisecond)
			if gotSends := h.fakeSrv.Audit().SendMessageCalls; gotSends != expectedSends {
				t.Fatalf("%s triggered unexpected retry: SendMessageCalls=%d want %d", tc.name, gotSends, expectedSends)
			}
			updRec, found, err := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), tc.updateID)
			if err != nil || !found || updRec.Outcome != store.TelegramUpdateOutcomeDeliveryUnknown {
				t.Fatalf("%s expected update outcome=delivery_unknown, got found=%t %+v err=%v", tc.name, found, updRec, err)
			}
			origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, tc.msgID)
			origRec, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), origKey)
			if err != nil || !found || origRec.DeliveryStatus != store.TelegramDeliveryUnknown {
				t.Fatalf("%s expected origin delivery_status=unknown, got found=%t %+v err=%v", tc.name, found, origRec, err)
			}
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after uncertain initial sends, got %d", svc.ActiveSessionCount())
		}
		assertZeroForbiddenAndNegativeOffsets(t, h.fakeSrv.Audit())
	})

	t.Run("PlainCommand429RetryAfter_RespectsDelay", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.PushUpdates(dmMessageUpdate(950, 1150, m12GuestUID, "/version"))

		snap := waitAudit(t, h.fakeSrv, "plain /version 429 retry_after=1 recovery", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 950) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 951
		})
		if delta := snap.SentMessages[1].Timestamp.Sub(snap.SentMessages[0].Timestamp); delta < 900*time.Millisecond {
			t.Fatalf("plain command /version retried too early (ignored retry_after=1): delta=%s", delta)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("TTLExpiryDuringRetryAfterWait_SuppressesRetryAndMarksExpired", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{SessionTTL: 5 * time.Minute})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.PushUpdates(dmMessageUpdate(955, 1155, m12UserBUID, "/test"))

		waitAudit(t, h.fakeSrv, "first 429 sendMessage before TTL advance", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		h.clock.Advance(6 * time.Minute)

		waitUntil(t, 4*time.Second, "update 955 rejected after TTL expiry during 429 wait", func() bool {
			rec, found, gErr := h.st.GetTelegramUpdateReceipt(ctx, svc.BotKeyHash(), 955)
			return gErr == nil && found && rec.Outcome == store.TelegramUpdateOutcomeRejected
		})
		time.Sleep(150 * time.Millisecond)

		snap := h.fakeSrv.Audit()
		if snap.SendMessageCalls != 1 {
			t.Fatalf("expired initial sendMessage retry MUST be suppressed (SendMessageCalls==1), got %d", snap.SendMessageCalls)
		}
		if svc.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after TTL expiry suppression, got %d", svc.ActiveSessionCount())
		}
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1155)
		origRec, found, err := h.st.GetTelegramOriginReceipt(ctx, svc.BotKeyHash(), origKey)
		if err != nil || !found || origRec.State != store.TelegramSessionStateExpired || origRec.DeliveryStatus != store.TelegramDeliverySuppressed {
			t.Fatalf("expected origin expired+suppressed on TTL expiry, got found=%t %+v err=%v", found, origRec, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("Exhausted429Retries_PropagatesRetryAfterToPollerAndReclaims", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		// 4 consecutive 429 retry_after=1 faults:
		// 1 initial + 3 in-worker retries exhaust -> poller MUST sleep >= 1s before poll 2 reclaims & succeeds!
		for i := 0; i < 4; i++ {
			h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(1))
		}
		h.fakeSrv.PushUpdates(dmMessageUpdate(960, 1160, m12UserBUID, "/test"))

		waitCtx, waitCancel := context.WithTimeout(ctx, 12*time.Second)
		defer waitCancel()
		snap, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 5 &&
				containsInt64(a.ConfirmedUpdateIDs, 960) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 961
		})
		if err != nil {
			t.Fatalf("timed out waiting for exhausted-429 poller backoff recovery (sent=%d): %v", snap.SendMessageCalls, err)
		}
		for i := 1; i < len(snap.SentMessages); i++ {
			delta := snap.SentMessages[i].Timestamp.Sub(snap.SentMessages[i-1].Timestamp)
			if delta < 900*time.Millisecond {
				t.Fatalf("sendMessage[%d->%d] violated retry_after=1s backoff: delta=%s", i-1, i, delta)
			}
		}
		if svc.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session after poller reclaim, got %d", svc.ActiveSessionCount())
		}
		originCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, svc.BotKeyHash())
		if originCnt != 1 || sessCnt != 1 {
			t.Fatalf("expected strictly 1 origin and 1 session row after clean reclaim, got origin=%d session=%d", originCnt, sessCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})

	t.Run("R06A_CrossRestartPreDelivery429Recovery_HonorsRemainingRetryAfter", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		// 1. Push update 930 (/test, origin_msg=1130) with 1x 429 retry_after=3 on sendMessage.
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		snap1 := waitAudit(t, h.fakeSrv, "R06-A initial 429 sendMessage for 930", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		t0 := snap1.SentMessages[0].Timestamp

		// 2. ~150ms later shut down svc1 (interrupted during retry_after=3 wait).
		time.Sleep(150 * time.Millisecond)
		shutStart := time.Now()
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if elapsed := time.Since(shutStart); elapsed >= time.Second {
			t.Fatalf("Shutdown blocked on 429 wait: elapsed=%s (want < 1s)", elapsed)
		}

		// 3. Verify BEFORE restart: session is selecting/failed (rev 1), origin has RetryNotBefore (~t0+3s),
		//    NO update_id=930 receipt, cursor offset 0, SendMessageCalls == 1.
		botKeyHash := svc1.BotKeyHash()
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		sessionSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainSession)
		origKey1130 := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		origBefore, found, err := h.st.GetTelegramOriginReceipt(ctx, botKeyHash, origKey1130)
		if err != nil || !found {
			t.Fatalf("expected persisted origin 1130 before restart, got found=%t err=%v", found, err)
		}
		if origBefore.State != store.TelegramSessionStateSelecting || origBefore.DeliveryStatus != store.TelegramDeliveryFailed {
			t.Fatalf("expected origin 1130 selecting/failed before restart, got %+v", origBefore)
		}
		if origBefore.RetryNotBefore.IsZero() {
			t.Fatalf("expected non-zero RetryNotBefore on origin 1130 before restart, got %+v", origBefore)
		}
		if origBefore.RetryNotBefore.Before(t0.Add(2500*time.Millisecond)) || origBefore.RetryNotBefore.After(t0.Add(4500*time.Millisecond)) {
			t.Fatalf("RetryNotBefore out of expected ~t0+3s range: t0=%s retry_not_before=%s", t0, origBefore.RetryNotBefore)
		}
		sessBefore, found, err := h.st.GetTelegramSessionReceipt(ctx, botKeyHash, origBefore.SessionID)
		if err != nil || !found || sessBefore.Revision != 1 || sessBefore.State != store.TelegramSessionStateSelecting || sessBefore.DeliveryStatus != store.TelegramDeliveryFailed {
			t.Fatalf("expected rev-1 selecting/failed session before restart, got found=%t %+v err=%v", found, sessBefore, err)
		}
		if upd930Before, found, err := h.st.GetTelegramUpdateReceipt(ctx, botKeyHash, 930); err != nil || found {
			t.Fatalf("expected NO update_id=930 receipt before restart, got found=%t %+v err=%v", found, upd930Before, err)
		}
		if curBefore, found, err := h.st.GetTelegramBotCursor(ctx, botKeyHash); err != nil {
			t.Fatalf("GetTelegramBotCursor before restart: %v", err)
		} else if found && curBefore.NextOffset != 0 {
			t.Fatalf("expected cursor offset 0 before restart, got %+v", curBefore)
		}
		if got := h.fakeSrv.Audit().SendMessageCalls; got != 1 {
			t.Fatalf("expected SendMessageCalls==1 before restart, got %d", got)
		}

		// Also seed delivered (sent), in-flight crashed (pending), uncertain (unknown), and confirmed_preview
		// origins before restart to confirm ALL FOUR remain invalidated/blocked across restart with 0 blind resends!
		userSubj, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !userSubj.Exists {
			t.Fatalf("ResolveSubject(userB): %+v err=%v", userSubj, err)
		}
		seedProtectedOrigin := func(msgID int64, sessID string, rev int64, state, delivery, logicalKey string) {
			t.Helper()
			oKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, msgID)
			scHash := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, msgID)
			seedNow := h.clock.Now()
			claimed, _, cErr := h.st.TryClaimTelegramOriginReceipt(ctx,
				store.TelegramOriginReceipt{
					BotKeyHash: botKeyHash, OriginKeyHash: oKey, OwnerID: userSubj.OwnerID,
					ScopeHash: scHash, SessionID: sessID, State: state, LogicalKeyHash: logicalKey,
					DeliveryStatus: delivery, ExpiresAt: seedNow.Add(10 * time.Minute), CreatedAt: seedNow, UpdatedAt: seedNow,
				},
				store.TelegramSessionReceipt{
					BotKeyHash: botKeyHash, SessionID: sessID, OwnerID: userSubj.OwnerID,
					ScopeHash: scHash, Revision: rev, State: state, LogicalKeyHash: logicalKey,
					DeliveryStatus: delivery, ExpiresAt: seedNow.Add(10 * time.Minute), CreatedAt: seedNow, UpdatedAt: seedNow,
				},
			)
			if cErr != nil || !claimed {
				t.Fatalf("seedProtectedOrigin(%d): claimed=%t err=%v", msgID, claimed, cErr)
			}
		}
		seedProtectedOrigin(1131, "sess_r06a_sent", 1, store.TelegramSessionStateSelecting, store.TelegramDeliverySent, "")
		seedProtectedOrigin(1132, "sess_r06a_pending", 1, store.TelegramSessionStateSelecting, store.TelegramDeliveryPending, "")
		seedProtectedOrigin(1133, "sess_r06a_unknown", 1, store.TelegramSessionStateSelecting, store.TelegramDeliveryUnknown, "")
		seedProtectedOrigin(1134, "sess_r06a_confirmed", 3, store.TelegramSessionStateConfirmedPreview, store.TelegramDeliverySent, "logicalhash_r06a_1134")

		// 4. Close SQLite, reopen SQLite, run RecoverOnStartup, and rebuild Authorizer/Resolver/Service
		//    with the same keys and same fakeapi (which still holds unconfirmed [930]!).
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store before restart: %v", err)
		}
		reopenedStore, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		t.Cleanup(func() { _ = reopenedStore.Close() })
		if _, err := reopenedStore.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		auth2, err := access.NewTelegramAuthorizer(reopenedStore, h.keys, h.cfg.Policy.Access)
		if err != nil {
			t.Fatalf("NewTelegramAuthorizer(2): %v", err)
		}
		res2, err := command.NewResolver(h.catalog, auth2)
		if err != nil {
			t.Fatalf("NewResolver(2): %v", err)
		}
		svc2, err := telegram.NewService(telegram.ServiceOptions{
			Config:         h.cfg,
			Store:          reopenedStore,
			Authorizer:     auth2,
			Catalog:        h.catalog,
			Resolver:       res2,
			Client:         h.client,
			Logger:         h.logBuf,
			Clock:          h.clock.Now,
			PageSize:       8,
			WorkerCount:    4,
			RetryBaseDelay: 15 * time.Millisecond,
			RetryMaxDelay:  60 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewService(2): %v", err)
		}
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		// 5. Wait for 2nd sendMessage (200 OK) and confirmation of update 930 at offset 931.
		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A post-restart recovery (sent=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		delta := snap2.SentMessages[1].Timestamp.Sub(snap2.SentMessages[0].Timestamp)
		t.Logf("R06-A cross-restart sendMessage delta=%s retry_not_before=%s", delta, origBefore.RetryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A restarted sendMessage fired too early (ignored persisted retry_not_before): delta=%s (want >= 2900ms)", delta)
		}
		if svc2.ActiveSessionCount() != 1 {
			t.Fatalf("expected ActiveSessionCount()==1 after R06-A recovery, got %d", svc2.ActiveSessionCount())
		}
		origAfter, found, err := reopenedStore.GetTelegramOriginReceipt(ctx, botKeyHash, origKey1130)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateSelecting || origAfter.DeliveryStatus != store.TelegramDeliverySent || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected origin 1130 selecting/sent with cleared RetryNotBefore, got found=%t %+v err=%v", found, origAfter, err)
		}
		sessAfter, found, err := reopenedStore.GetTelegramSessionReceipt(ctx, botKeyHash, origAfter.SessionID)
		if err != nil || !found || sessAfter.State != store.TelegramSessionStateSelecting || sessAfter.DeliveryStatus != store.TelegramDeliverySent {
			t.Fatalf("expected session 1130 selecting/sent after recovery, got found=%t %+v err=%v", found, sessAfter, err)
		}
		upd930After, found, err := reopenedStore.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930After.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 930 completed after recovery, got found=%t %+v err=%v", found, upd930After, err)
		}
		curAfter, found, err := reopenedStore.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || curAfter.LastUpdateID != 930 || curAfter.NextOffset != 931 {
			t.Fatalf("expected cursor (930, 931) after recovery, got found=%t %+v err=%v", found, curAfter, err)
		}
		if len(snap2.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snap2.DroppedBeforeDeliveryIDs)
		}

		// 6. Verify delivered (sent), crashed (pending), uncertain (unknown), and confirmed_preview
		//    origins are STILL invalidated/blocked across restart with ZERO blind resend!
		for _, tc := range []struct {
			msgID     int64
			wantState string
		}{
			{1131, store.TelegramSessionStateRestartInvalidated},
			{1132, store.TelegramSessionStateRestartInvalidated},
			{1133, store.TelegramSessionStateRestartInvalidated},
			{1134, store.TelegramSessionStateConfirmedPreview},
		} {
			oKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, tc.msgID)
			rec, f, gErr := reopenedStore.GetTelegramOriginReceipt(ctx, botKeyHash, oKey)
			if gErr != nil || !f || rec.State != tc.wantState {
				t.Fatalf("protected origin %d expected state=%s after restart, got found=%t %+v err=%v", tc.msgID, tc.wantState, f, rec, gErr)
			}
		}
		h.fakeSrv.PushUpdates(
			dmMessageUpdate(931, 1131, m12UserBUID, "/test"),
			dmMessageUpdate(932, 1132, m12UserBUID, "/test"),
			dmMessageUpdate(933, 1133, m12UserBUID, "/test"),
			dmMessageUpdate(934, 1134, m12UserBUID, "/test"),
			dmMessageUpdate(935, 1135, m12GuestUID, "/version"), // sentinel
		)
		snap3 := waitAudit(t, h.fakeSrv, "R06-A protected origins blocked + sentinel", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 &&
				containsInt64(a.ConfirmedUpdateIDs, 935) &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 936
		})
		if snap3.SendMessageCalls != 3 || snap3.SentMessages[2].Params.ReplyMarkup != nil || svc2.ActiveSessionCount() != 1 {
			t.Fatalf("protected origins blind-resent after restart! sends=%d active=%d", snap3.SendMessageCalls, svc2.ActiveSessionCount())
		}
		for _, tc := range []struct {
			updID       int64
			wantOutcome string
		}{
			{931, store.TelegramUpdateOutcomeCompleted},
			{932, store.TelegramUpdateOutcomeDeliveryUnknown},
			{933, store.TelegramUpdateOutcomeDeliveryUnknown},
			{934, store.TelegramUpdateOutcomeCompleted},
		} {
			updRec, f, gErr := reopenedStore.GetTelegramUpdateReceipt(ctx, botKeyHash, tc.updID)
			if gErr != nil || !f || updRec.Outcome != tc.wantOutcome {
				t.Fatalf("protected origin redelivery update %d expected outcome=%s, got found=%t %+v err=%v", tc.updID, tc.wantOutcome, f, updRec, gErr)
			}
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap3)
	})

	t.Run("R06B_CrossBatchCallbackUnblocked_SinglePollerSlidingWindow", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		// Explicit WorkerCount: 0 exercises the default 4-worker pool!
		svc, err := telegram.NewService(telegram.ServiceOptions{
			Config:         h.cfg,
			Store:          h.st,
			Authorizer:     h.authorizer,
			Catalog:        h.catalog,
			Resolver:       h.resolver,
			Client:         h.client,
			Logger:         h.logBuf,
			Clock:          h.clock.Now,
			PageSize:       8,
			WorkerCount:    0,
			RetryBaseDelay: 15 * time.Millisecond,
			RetryMaxDelay:  60 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		// 1. User A (9007199254740993) creates a 3-page panel via update 900.
		h.fakeSrv.PushUpdates(dmMessageUpdate(900, 1100, m12AdminUID, "/test"))
		seedSnap := waitAudit(t, h.fakeSrv, "R06-B User A panel on 900", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				containsInt64(a.ConfirmedUpdateIDs, 900) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 901
		})
		panelA := seedSnap.SentMessages[0]
		nextBtnA := findButtonData(t, panelA.Params.ReplyMarkup, "下一页")

		// 2. User B (9007199254740995) sends /test via update 910 hitting 1x 429 retry_after=3.
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(910, 1110, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "R06-B User B 910 recorded 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})

		// 3. THEN push User A's valid page-next callback 911 in a SEPARATE later PushUpdates call!
		pushAt := time.Now()
		h.fakeSrv.PushUpdates(callbackUpdate(911, "cb_r06b_userA_next", m12AdminUID, m12AdminUID, "private", 0, panelA.MessageID, nextBtnA))

		snapCB := waitAudit(t, h.fakeSrv, "R06-B User A cross-batch callback 911 answered", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1
		})
		answerLatency := time.Since(pushAt)
		t.Logf("R06-B cross-batch callback 911 answerLatency=%s (SendMessageCalls=%d GetUpdatesCalls=%d)",
			answerLatency, snapCB.SendMessageCalls, snapCB.GetUpdatesCalls)
		if answerLatency >= 500*time.Millisecond {
			t.Fatalf("R06-B cross-batch callback 911 blocked behind 910's 3s 429 wait: latency=%s (want < 500ms)", answerLatency)
		}
		if snapCB.SendMessageCalls != 2 {
			t.Fatalf("R06-B callback 911 was NOT answered before User B's 2nd sendMessage: SendMessageCalls=%d want 2", snapCB.SendMessageCalls)
		}
		for _, p := range snapCB.GetUpdatesPayloads {
			if p.Offset > 910 {
				t.Fatalf("R06-B getUpdates prematurely sent offset=%d (> 910) while 910 was still waiting on 429", p.Offset)
			}
		}

		// 4. Wait for User B's 2nd sendMessage (200 OK) at >= 2900ms, User A's edit, and offset 912 confirming [900, 910, 911].
		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snapFinal, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 &&
				a.EditMessageTextCalls == 1 &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 912 &&
				containsInt64(a.ConfirmedUpdateIDs, 900) &&
				containsInt64(a.ConfirmedUpdateIDs, 910) &&
				containsInt64(a.ConfirmedUpdateIDs, 911)
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-B completion (sends=%d edits=%d confirmed=%v): %v",
				snapFinal.SendMessageCalls, snapFinal.EditMessageTextCalls, snapFinal.ConfirmedUpdateIDs, err)
		}

		deltaB := snapFinal.SentMessages[2].Timestamp.Sub(snapFinal.SentMessages[1].Timestamp)
		t.Logf("R06-B User B 429->200 delta=%s total GetUpdatesCalls=%d SendMessageCalls=%d EditMessageTextCalls=%d",
			deltaB, snapFinal.GetUpdatesCalls, snapFinal.SendMessageCalls, snapFinal.EditMessageTextCalls)
		if deltaB < 2900*time.Millisecond {
			t.Fatalf("User B 910 retried before retry_after=3 elapsed: delta=%s", deltaB)
		}
		if !snapFinal.AnsweredCallbacks[0].Timestamp.Before(snapFinal.SentMessages[2].Timestamp) {
			t.Fatalf("User A callback 911 (%s) did not precede User B 2nd sendMessage (%s)",
				snapFinal.AnsweredCallbacks[0].Timestamp, snapFinal.SentMessages[2].Timestamp)
		}
		// Verify NO getUpdates call sent offset > 910 before User B's 2nd sendMessage succeeded!
		for _, rec := range snapFinal.Calls {
			if rec.Method == "getUpdates" && rec.Timestamp.Before(snapFinal.SentMessages[2].Timestamp) && len(rec.Payload) > 0 {
				var p telegram.GetUpdatesParams
				if decErr := telegram.DecodeJSONLossless(rec.Payload, &p); decErr == nil && p.Offset > 910 {
					t.Fatalf("getUpdates sent offset=%d at %s before User B 2nd sendMessage at %s",
						p.Offset, rec.Timestamp, snapFinal.SentMessages[2].Timestamp)
				}
			}
		}
		if snapFinal.SendMessageCalls != 3 {
			t.Fatalf("expected strictly 3 SendMessage calls (User A panel + User B 429 + User B 200; no re-dispatch of 910), got %d", snapFinal.SendMessageCalls)
		}
		if snapFinal.EditMessageTextCalls != 1 || !strings.Contains(snapFinal.EditedMessages[0].Params.Text, "第 2/3 页") {
			t.Fatalf("User A page-next edit mismatch: edits=%d text=%q", snapFinal.EditMessageTextCalls, snapFinal.EditedMessages[0].Params.Text)
		}
		if snapFinal.GetUpdatesCalls >= 100 {
			t.Fatalf("sliding-window peek busy-loop detected: GetUpdatesCalls=%d (want < 100)", snapFinal.GetUpdatesCalls)
		}
		if len(snapFinal.DroppedBeforeDeliveryIDs) != 0 {
			t.Fatalf("unexpected dropped updates: %v", snapFinal.DroppedBeforeDeliveryIDs)
		}
		cur, found, err := h.st.GetTelegramBotCursor(ctx, svc.BotKeyHash())
		if err != nil || !found || cur.LastUpdateID != 911 || cur.NextOffset != 912 {
			t.Fatalf("expected final cursor (911, 912), got found=%t %+v err=%v", found, cur, err)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapFinal)
	})
}

// ---------------------------------------------------------------------------
// R06-A1 & R06-A2: Real Subprocess Abrupt-Exit & Plain-Reply Backoff Tests
// ---------------------------------------------------------------------------

type triggerCrashWriter struct {
	trigger string
	delay   time.Duration
	once    sync.Once
}

func (w *triggerCrashWriter) Write(p []byte) (int, error) {
	if w.trigger != "" && bytes.Contains(p, []byte(w.trigger)) {
		w.once.Do(func() {
			go func() {
				if w.delay > 0 {
					time.Sleep(w.delay)
				}
				os.Exit(0)
			}()
		})
	}
	return len(p), nil
}

type crashDuringSendBotAPI struct {
	base       telegram.BotAPI
	markerPath string
	delay      time.Duration
	once       sync.Once
}

func (w *crashDuringSendBotAPI) GetMe(ctx context.Context) (telegram.User, error) {
	return w.base.GetMe(ctx)
}

func (w *crashDuringSendBotAPI) GetWebhookInfo(ctx context.Context) (telegram.WebhookInfo, error) {
	return w.base.GetWebhookInfo(ctx)
}

func (w *crashDuringSendBotAPI) GetUpdates(ctx context.Context, params telegram.GetUpdatesParams) ([]telegram.Update, error) {
	return w.base.GetUpdates(ctx, params)
}

func (w *crashDuringSendBotAPI) SendMessage(ctx context.Context, params telegram.SendMessageParams) (telegram.Message, error) {
	w.once.Do(func() {
		go func() {
			if w.markerPath != "" {
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					if _, err := os.Stat(w.markerPath); err == nil {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			if w.delay > 0 {
				time.Sleep(w.delay)
			}
			os.Exit(0)
		}()
	})
	return w.base.SendMessage(ctx, params)
}

func (w *crashDuringSendBotAPI) EditMessageText(ctx context.Context, params telegram.EditMessageTextParams) (telegram.Message, error) {
	return w.base.EditMessageText(ctx, params)
}

func (w *crashDuringSendBotAPI) AnswerCallbackQuery(ctx context.Context, params telegram.AnswerCallbackQueryParams) error {
	return w.base.AnswerCallbackQuery(ctx, params)
}

// TestHelperM12R06CrashSubprocess is invoked as a real child OS process by the R06-A1/A2
// abrupt-exit tests. It runs a genuine telegram.Service against the parent's SQLite DB
// and loopback fakeapi server, then calls os.Exit(0) directly without Shutdown() or store.Close().
func TestHelperM12R06CrashSubprocess(t *testing.T) {
	if os.Getenv("KOIGO_R06_SUBPROC") != "1" {
		return
	}
	ctx := context.Background()

	dbPath := os.Getenv("KOIGO_R06_DB_PATH")
	catalogPath := os.Getenv("KOIGO_R06_CATALOG_PATH")
	apiURL := os.Getenv("KOIGO_R06_API_URL")
	crashMode := os.Getenv("KOIGO_R06_CRASH_MODE")
	crashTrigger := os.Getenv("KOIGO_R06_CRASH_TRIGGER")
	markerPath := os.Getenv("KOIGO_R06_MARKER_PATH")
	delayMs, _ := strconv.Atoi(os.Getenv("KOIGO_R06_CRASH_DELAY_MS"))
	backendsRaw := os.Getenv("KOIGO_R06_BACKENDS")

	var backendIDs []string
	for _, b := range strings.Split(backendsRaw, ",") {
		if s := strings.TrimSpace(b); s != "" {
			backendIDs = append(backendIDs, s)
		}
	}

	keys, err := store.LoadCryptoKeyRingFromEnv("M12_DATA_KEY", "M12_INDEX_KEY")
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc LoadCryptoKeyRingFromEnv: %v\n", err)
		os.Exit(2)
	}
	cat, err := migrate.LoadStaticCatalog(migrate.Options{ConfigPath: catalogPath})
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc LoadStaticCatalog: %v\n", err)
		os.Exit(2)
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc store.Open: %v\n", err)
		os.Exit(2)
	}
	if _, err := st.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
		fmt.Fprintf(os.Stderr, "subproc RecoverOnStartup: %v\n", err)
		os.Exit(2)
	}

	policy := access.TelegramPolicy{
		AllowedBackends:      backendIDs,
		AllowedModes:         []string{"ping", "speed"},
		MaxConcurrency:       2,
		MaxQueueDepth:        4,
		MaxNodesPerTask:      20,
		DailyNodeUnitLimit:   100,
		DailyWorkLimit:       500,
		MaxDownloadDurationS: 15,
		MaxDownloadThreads:   4,
	}
	authorizer, err := access.NewTelegramAuthorizer(st, keys, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc NewTelegramAuthorizer: %v\n", err)
		os.Exit(2)
	}
	resolver, err := command.NewResolver(cat, authorizer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc NewResolver: %v\n", err)
		os.Exit(2)
	}

	httpClient, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          m12BotToken,
		BaseURL:        apiURL,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc NewHTTPClient: %v\n", err)
		os.Exit(2)
	}

	var botClient telegram.BotAPI = httpClient
	var logger *triggerCrashWriter
	if crashMode == "mid_http_send" {
		botClient = &crashDuringSendBotAPI{
			base:       httpClient,
			markerPath: markerPath,
			delay:      time.Duration(delayMs) * time.Millisecond,
		}
	} else {
		logger = &triggerCrashWriter{
			trigger: crashTrigger,
			delay:   time.Duration(delayMs) * time.Millisecond,
		}
	}

	hmacRoot := config.DeriveTelegramDomainSecret([]byte("synthetic-service-hmac-root-for-m12-tests"), config.TelegramHMACDomainRoot)
	cfg := config.ResolvedTelegramConfig{
		Enabled:             true,
		Transport:           config.DefaultTelegramTransport,
		Token:               m12BotToken,
		ExpectedBotID:       m12BotID,
		CatalogPath:         catalogPath,
		DBPath:              dbPath,
		Keys:                keys,
		HTTPProxy:           m12ProxyURL,
		HMACRoot:            hmacRoot,
		SessionTTL:          10 * time.Minute,
		ConfirmTTL:          2 * time.Minute,
		DraftMaxTTL:         30 * time.Minute,
		PollTimeout:         2 * time.Second,
		ProgressMinInterval: 3 * time.Second,
		ProtectContent:      true,
		Policy: config.ResolvedTelegramPolicy{
			Access: policy,
		},
	}

	svcOpts := telegram.ServiceOptions{
		Config:         cfg,
		Store:          st,
		Authorizer:     authorizer,
		Catalog:        cat,
		Resolver:       resolver,
		Client:         botClient,
		PageSize:       8,
		WorkerCount:    4,
		RetryBaseDelay: 15 * time.Millisecond,
		RetryMaxDelay:  60 * time.Millisecond,
	}
	if logger != nil {
		svcOpts.Logger = logger
	}
	svc, err := telegram.NewService(svcOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "subproc NewService: %v\n", err)
		os.Exit(2)
	}
	if err := svc.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "subproc Start: %v\n", err)
		os.Exit(2)
	}

	// Block until trigger calls os.Exit(0) abruptly; fail non-zero if timed out.
	time.Sleep(15 * time.Second)
	fmt.Fprintln(os.Stderr, "subproc timed out waiting for crash trigger")
	os.Exit(3)
}

func runR06CrashSubprocess(
	t *testing.T,
	dbPath, catalogPath, apiURL string,
	backendIDs []string,
	crashMode, crashTrigger, markerPath string,
	delayMs int,
) {
	t.Helper()
	cmdCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, os.Args[0], "-test.run=^TestHelperM12R06CrashSubprocess$")
	cmd.Env = append(os.Environ(),
		"KOIGO_R06_SUBPROC=1",
		"KOIGO_R06_DB_PATH="+dbPath,
		"KOIGO_R06_CATALOG_PATH="+catalogPath,
		"KOIGO_R06_API_URL="+apiURL,
		"KOIGO_R06_BACKENDS="+strings.Join(backendIDs, ","),
		"KOIGO_R06_CRASH_MODE="+crashMode,
		"KOIGO_R06_CRASH_TRIGGER="+crashTrigger,
		"KOIGO_R06_MARKER_PATH="+markerPath,
		"KOIGO_R06_CRASH_DELAY_MS="+strconv.Itoa(delayMs),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("crash subprocess (mode=%s trigger=%q) failed: %v\noutput:\n%s", crashMode, crashTrigger, err, string(out))
	}
}

func rebuildServiceOnStore(t *testing.T, h *m12Harness, st *store.Store, workerCount int) (*telegram.Service, *access.TelegramAuthorizer) {
	t.Helper()
	auth, err := access.NewTelegramAuthorizer(st, h.keys, h.cfg.Policy.Access)
	if err != nil {
		t.Fatalf("NewTelegramAuthorizer: %v", err)
	}
	res, err := command.NewResolver(h.catalog, auth)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	svc, err := telegram.NewService(telegram.ServiceOptions{
		Config:         h.cfg,
		Store:          st,
		Authorizer:     auth,
		Catalog:        h.catalog,
		Resolver:       res,
		Client:         h.client,
		Logger:         h.logBuf,
		PageSize:       8,
		WorkerCount:    workerCount,
		RetryBaseDelay: 15 * time.Millisecond,
		RetryMaxDelay:  60 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, auth
}

func TestM12_R06A1_PreWaitRateLimitedAndAbruptExitRecovery(t *testing.T) {
	t.Run("RealSubprocessAbruptExit_Initial429Wait_PreservesRateLimitedAndRecovers", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		// Release parent DB lock so Subprocess 1 can acquire the real exclusive .lock file.
		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store before subprocess 1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "preview sendMessage rate limited", "", 180)

		snap1 := h.fakeSrv.Audit()
		if snap1.SendMessageCalls != 1 {
			t.Fatalf("expected strictly 1 sendMessage (429) from crashed subprocess 1, got %d", snap1.SendMessageCalls)
		}
		t0 := snap1.SentMessages[0].Timestamp

		// Inspect SQLite state immediately after abrupt exit (BEFORE Process 2 calls Service.Start!).
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after subprocess 1 abrupt exit: %v", err)
		}
		defer func() { _ = st2.Close() }()

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		origCrash, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found {
			t.Fatalf("expected persisted origin 1130 immediately after abrupt exit, got found=%t err=%v", found, err)
		}
		if origCrash.State != store.TelegramSessionStateSelecting || origCrash.DeliveryStatus != store.TelegramDeliveryRateLimited {
			t.Fatalf("expected origin 1130 state=selecting delivery=rate_limited after abrupt exit, got %+v", origCrash)
		}
		if origCrash.RetryNotBefore.IsZero() || origCrash.RetryNotBefore.Before(t0.Add(2500*time.Millisecond)) || origCrash.RetryNotBefore.After(t0.Add(4500*time.Millisecond)) {
			t.Fatalf("expected retry_not_before ~t0+3s after abrupt exit, got t0=%s retry_not_before=%s", t0, origCrash.RetryNotBefore)
		}
		sessCrash, found, err := st2.GetTelegramSessionReceipt(ctx, botKeyHash, origCrash.SessionID)
		if err != nil || !found || sessCrash.Revision != 1 || sessCrash.State != store.TelegramSessionStateSelecting || sessCrash.DeliveryStatus != store.TelegramDeliveryRateLimited {
			t.Fatalf("expected rev-1 selecting/rate_limited session after abrupt exit, got found=%t %+v err=%v", found, sessCrash, err)
		}
		if upd930, f, gErr := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930); gErr != nil {
			t.Fatalf("GetTelegramUpdateReceipt(930): %v", gErr)
		} else if f && store.IsTerminalTelegramUpdateOutcome(upd930.Outcome) {
			t.Fatalf("crashed update 930 must NOT be terminal, got %+v", upd930)
		}
		if cur, f, gErr := st2.GetTelegramBotCursor(ctx, botKeyHash); gErr != nil {
			t.Fatalf("GetTelegramBotCursor: %v", gErr)
		} else if f && cur.NextOffset != 0 {
			t.Fatalf("expected cursor next_offset==0 after abrupt exit, got %+v", cur)
		}

		// Start Process 2 on the same SQLite DB & same fakeapi (re-delivers unconfirmed 930).
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, _ := rebuildServiceOnStore(t, h, st2, 4)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A1 abrupt-exit recovery (sends=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A1 real subprocess abrupt-exit sendMessage delta=%s retry_not_before=%s", delta, origCrash.RetryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A1 restarted sendMessage fired too early after abrupt exit: delta=%s (want >= 2900ms)", delta)
		}
		if snap2.SendMessageCalls != 2 || svc2.ActiveSessionCount() != 1 {
			t.Fatalf("expected strictly 1 delivered panel (2 sends total, 1 active), got sends=%d active=%d", snap2.SendMessageCalls, svc2.ActiveSessionCount())
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateSelecting || origAfter.DeliveryStatus != store.TelegramDeliverySent || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected origin 1130 selecting/sent with cleared retry_not_before, got found=%t %+v err=%v", found, origAfter, err)
		}
		updAfter, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || updAfter.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 930 completed, got found=%t %+v err=%v", found, updAfter, err)
		}
		curAfter, found, err := st2.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || curAfter.LastUpdateID != 930 || curAfter.NextOffset != 931 {
			t.Fatalf("expected cursor (930, 931), got found=%t %+v err=%v", found, curAfter, err)
		}

		// Verify interactive callback buttons on the recovered panel work end-to-end!
		deliveredPanel := snap2.SentMessages[1]
		be01Btn := findButtonData(t, deliveredPanel.Params.ReplyMarkup, "be01")
		h.fakeSrv.PushUpdates(callbackUpdate(931, "cb_r06a1_recovered_be01", m12UserBUID, m12UserBUID, "private", 0, deliveredPanel.MessageID, be01Btn))
		snapCB := waitAudit(t, h.fakeSrv, "R06-A1 recovered panel callback works", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snapCB.EditedMessages[0].Params.Text, "be01") {
			t.Fatalf("expected be01 selected on recovered panel, got:\n%s", snapCB.EditedMessages[0].Params.Text)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapCB)
	})

	t.Run("DoubleAbruptExit_Process1AndProcess2CrashDuring429Wait_Process3Recovers", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store before subprocess 1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		// Subprocess 1 crashes abruptly ~180ms after initial 429 wait begins.
		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "preview sendMessage rate limited", "", 180)

		snapAfter1 := h.fakeSrv.Audit()
		if snapAfter1.SendMessageCalls != 1 {
			t.Fatalf("expected 1 sendMessage after crash 1, got %d", snapAfter1.SendMessageCalls)
		}
		t0 := snapAfter1.SentMessages[0].Timestamp

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		stCheck1, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after crash 1: %v", err)
		}
		origAfter1, found, err := stCheck1.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if closeErr := stCheck1.Close(); closeErr != nil {
			t.Fatalf("close stCheck1: %v", closeErr)
		}
		if err != nil || !found || origAfter1.DeliveryStatus != store.TelegramDeliveryRateLimited || origAfter1.RetryNotBefore.IsZero() {
			t.Fatalf("expected rate_limited + retry_not_before after crash 1, got found=%t %+v err=%v", found, origAfter1, err)
		}

		// Subprocess 2 starts, honors remaining retry_not_before, then ALSO crashes abruptly ~180ms into its wait!
		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "preview sendMessage honoring persisted retry_not_before", "", 180)

		if got := h.fakeSrv.Audit().SendMessageCalls; got != 1 {
			t.Fatalf("Subprocess 2 sent early before remaining wait finished! sends=%d want 1", got)
		}

		// Verify SQLite STILL holds delivery_status='rate_limited' and the exact original retry_not_before!
		st3, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after crash 2: %v", err)
		}
		defer func() { _ = st3.Close() }()

		origAfter2, found, err := st3.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found {
			t.Fatalf("expected origin 1130 after crash 2, got found=%t err=%v", found, err)
		}
		if origAfter2.State != store.TelegramSessionStateSelecting || origAfter2.DeliveryStatus != store.TelegramDeliveryRateLimited {
			t.Fatalf("expected selecting/rate_limited preserved after double crash, got %+v", origAfter2)
		}
		if !origAfter2.RetryNotBefore.Equal(origAfter1.RetryNotBefore) {
			t.Fatalf("double crash altered retry_not_before: got %s want %s", origAfter2.RetryNotBefore, origAfter1.RetryNotBefore)
		}
		sessAfter2, found, err := st3.GetTelegramSessionReceipt(ctx, botKeyHash, origAfter2.SessionID)
		if err != nil || !found || sessAfter2.Revision != 1 || sessAfter2.DeliveryStatus != store.TelegramDeliveryRateLimited {
			t.Fatalf("expected rev-1 rate_limited session after double crash, got found=%t %+v err=%v", found, sessAfter2, err)
		}

		// Process 3 recovers and delivers strictly 1 panel at >= 2900ms after Process 1's 429!
		if _, err := st3.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup(3): %v", err)
		}
		svc3, _ := rebuildServiceOnStore(t, h, st3, 4)
		if err := svc3.Start(ctx); err != nil {
			t.Fatalf("Start svc3: %v", err)
		}
		defer func() { _ = svc3.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap3, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for Process 3 double-crash recovery (sends=%d confirmed=%v): %v",
				snap3.SendMessageCalls, snap3.ConfirmedUpdateIDs, err)
		}
		delta := snap3.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A1 double abrupt-exit sendMessage delta=%s retry_not_before=%s", delta, origAfter1.RetryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("Process 3 sent early after double abrupt exit: delta=%s (want >= 2900ms)", delta)
		}
		if snap3.SendMessageCalls != 2 || svc3.ActiveSessionCount() != 1 {
			t.Fatalf("expected strictly 1 delivered panel after double crash, got sends=%d active=%d", snap3.SendMessageCalls, svc3.ActiveSessionCount())
		}
		updRec, found, err := st3.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || updRec.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 930 completed after Process 3 recovery, got found=%t %+v err=%v", found, updRec, err)
		}
		cur, found, err := st3.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || cur.LastUpdateID != 930 || cur.NextOffset != 931 {
			t.Fatalf("expected cursor (930, 931) after Process 3 recovery, got found=%t %+v err=%v", found, cur, err)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap3)
	})

	t.Run("LiveExclusivityDuringRateLimitedWait_And_MidHTTPPendingCrashFailClosed", func(t *testing.T) {
		ctx := context.Background()

		// Part A: Live exclusivity while active worker sleeps in rate_limited wait.
		hLive := newM12Harness(t, m12HarnessOptions{})
		hLive.fakeSrv.SetStrictOffsetMode(true)
		svcLive := hLive.newService(nil)
		if err := svcLive.Start(ctx); err != nil {
			t.Fatalf("Start svcLive: %v", err)
		}
		defer func() { _ = svcLive.Shutdown(context.Background()) }()

		botKeyHashLive := svcLive.BotKeyHash()
		idemSecretLive := config.DeriveTelegramDomainSecret(hLive.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKeyLive := telegram.ComputeOriginMessageKey(idemSecretLive, m12BotID, m12UserBUID, 0, 1130)

		hLive.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(2))
		hLive.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		// Wait until DB durably holds delivery_status='rate_limited' with retry_not_before > 0.
		waitUntil(t, 3*time.Second, "origin 1130 in live rate_limited state", func() bool {
			rec, f, gErr := hLive.st.GetTelegramOriginReceipt(ctx, botKeyHashLive, origKeyLive)
			return gErr == nil && f && rec.DeliveryStatus == store.TelegramDeliveryRateLimited && !rec.RetryNotBefore.IsZero()
		})

		// Push a competing duplicate update_id=931 for the EXACT SAME origin_msg=1130 during the live 429 wait!
		hLive.fakeSrv.PushUpdates(dmMessageUpdate(931, 1130, m12UserBUID, "/test"))
		waitUntil(t, 2*time.Second, "competing update 931 rejected during live rate_limited wait", func() bool {
			rec, f, gErr := hLive.st.GetTelegramUpdateReceipt(ctx, botKeyHashLive, 931)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeRejected
		})
		if got := hLive.fakeSrv.Audit().SendMessageCalls; got != 1 {
			t.Fatalf("competing duplicate update 931 triggered early send during live rate_limited wait! sends=%d want 1", got)
		}

		// Original 930 finishes its 2s wait and delivers strictly 1 panel; cursor advances to 932!
		waitCtxLive, waitCancelLive := context.WithTimeout(ctx, 8*time.Second)
		defer waitCancelLive()
		snapLive, err := hLive.fakeSrv.WaitForAudit(waitCtxLive, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				containsInt64(a.ConfirmedUpdateIDs, 931) &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 932
		})
		if err != nil {
			t.Fatalf("timed out waiting for live exclusivity recovery: %v", err)
		}
		if delta := snapLive.SentMessages[1].Timestamp.Sub(snapLive.SentMessages[0].Timestamp); delta < 1900*time.Millisecond {
			t.Fatalf("live 930 retried too early: delta=%s", delta)
		}
		if snapLive.SendMessageCalls != 2 || svcLive.ActiveSessionCount() != 1 {
			t.Fatalf("expected strictly 1 delivered panel after live exclusivity test, got sends=%d active=%d", snapLive.SendMessageCalls, svcLive.ActiveSessionCount())
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapLive)

		// Part B: Contrast mid-HTTP in-flight pending crash -> MUST fail closed (0 blind resends, outcome=delivery_unknown!).
		hCrash := newM12Harness(t, m12HarnessOptions{})
		hCrash.fakeSrv.SetStrictOffsetMode(true)
		if err := hCrash.st.Close(); err != nil {
			t.Fatalf("close parent store before mid-HTTP crash subprocess: %v", err)
		}

		proxyTarget, err := url.Parse(hCrash.fakeSrv.URL())
		if err != nil {
			t.Fatalf("parse fakeapi URL: %v", err)
		}
		reverseProxy := httputil.NewSingleHostReverseProxy(proxyTarget)
		markerPath := filepath.Join(hCrash.tmpDir, "mid-http-send-entered.marker")
		var blockOnce atomic.Bool
		blockOnce.Store(true)
		releaseProxy := make(chan struct{})
		proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/sendMessage") && blockOnce.CompareAndSwap(true, false) {
				_ = os.WriteFile(markerPath, []byte("entered"), 0o600)
				select {
				case <-r.Context().Done():
				case <-releaseProxy:
				}
				return
			}
			reverseProxy.ServeHTTP(w, r)
		}))
		defer proxySrv.Close()
		defer closeOnceSafe(releaseProxy)

		hCrash.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))
		runR06CrashSubprocess(t, hCrash.dbPath, hCrash.catalogPath, proxySrv.URL, hCrash.backendIDs,
			"mid_http_send", "", markerPath, 50)

		if _, statErr := os.Stat(markerPath); statErr != nil {
			t.Fatalf("mid-HTTP contrast test did not observe in-flight HTTP /sendMessage on proxy: %v", statErr)
		}

		// Inspect SQLite immediately after mid-HTTP abrupt exit (BEFORE Process 2 starts!).
		stAfterCrash, err := store.Open(ctx, hCrash.dbPath)
		if err != nil {
			t.Fatalf("store.Open after mid-HTTP crash: %v", err)
		}
		defer func() { _ = stAfterCrash.Close() }()

		botKeyHashCrash := telegram.ComputeBotKeyHash(hCrash.hmacRoot, m12BotID)
		idemSecretCrash := config.DeriveTelegramDomainSecret(hCrash.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKeyCrash := telegram.ComputeOriginMessageKey(idemSecretCrash, m12BotID, m12UserBUID, 0, 1130)

		origPending, found, err := stAfterCrash.GetTelegramOriginReceipt(ctx, botKeyHashCrash, origKeyCrash)
		if err != nil || !found {
			t.Fatalf("expected persisted pending origin 1130 after mid-HTTP crash, got found=%t err=%v", found, err)
		}
		if origPending.State != store.TelegramSessionStateSelecting || origPending.DeliveryStatus != store.TelegramDeliveryPending || !origPending.RetryNotBefore.IsZero() {
			t.Fatalf("expected selecting/pending with retry_not_before=0 after mid-HTTP crash, got %+v", origPending)
		}

		// Start Process 2 directly against fakeapi (which STILL holds unconfirmed 930) + sentinel 931.
		if _, err := stAfterCrash.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup(mid-HTTP): %v", err)
		}
		svcAfterCrash, _ := rebuildServiceOnStore(t, hCrash, stAfterCrash, 4)
		if err := svcAfterCrash.Start(ctx); err != nil {
			t.Fatalf("Start svcAfterCrash: %v", err)
		}
		defer func() { _ = svcAfterCrash.Shutdown(context.Background()) }()

		// Verify startup invalidated the crashed pending origin (fail closed!).
		origInvalidated, found, err := stAfterCrash.GetTelegramOriginReceipt(ctx, botKeyHashCrash, origKeyCrash)
		if err != nil || !found || origInvalidated.State != store.TelegramSessionStateRestartInvalidated || origInvalidated.DeliveryStatus != store.TelegramDeliveryPending || !origInvalidated.RetryNotBefore.IsZero() {
			t.Fatalf("expected restart_invalidated/pending with retry_not_before=0 after Process 2 startup, got found=%t %+v err=%v", found, origInvalidated, err)
		}

		hCrash.fakeSrv.PushUpdates(dmMessageUpdate(931, 1131, m12GuestUID, "/version"))
		snapCrash := waitAudit(t, hCrash.fakeSrv, "mid-HTTP crash Process 2 blocks 930 and processes sentinel 931", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				containsInt64(a.ConfirmedUpdateIDs, 931) &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 932
		})
		if snapCrash.SendMessageCalls != 1 || snapCrash.SentMessages[0].Params.ReplyMarkup != nil || !strings.Contains(snapCrash.SentMessages[0].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("MID-HTTP CRASH BLIND RESEND BUG: expected ONLY 1 sentinel /version reply, got sends=%d msg=%+v",
				snapCrash.SendMessageCalls, snapCrash.SentMessages[0].Params)
		}
		if svcAfterCrash.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after fail-closed mid-HTTP recovery, got %d", svcAfterCrash.ActiveSessionCount())
		}
		upd930, found, err := stAfterCrash.GetTelegramUpdateReceipt(ctx, botKeyHashCrash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeDeliveryUnknown {
			t.Fatalf("crashed mid-HTTP update 930 MUST be recorded as delivery_unknown (NEVER completed!), got found=%t %+v err=%v", found, upd930, err)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, hCrash.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapCrash)
	})

	t.Run("DeadlineBoundary_RemainingNonPositive_TransitionsToInFlightBeforeSend", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		sessionSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainSession)

		userSubj, err := h.authorizer.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !userSubj.Exists {
			t.Fatalf("ResolveSubject: %+v err=%v", userSubj, err)
		}

		// Seed a rev-1 active failed origin whose retry_not_before is 5ms in the past (T+0.5ms boundary).
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1190)
		scopeHash := telegram.ComputeScopeHash(sessionSecret, m12BotID, m12UserBUID, m12UserBUID, 0, 1190)
		seedNow := time.Now().UTC()
		if claimed, _, cErr := h.st.TryClaimTelegramOriginReceipt(ctx,
			store.TelegramOriginReceipt{
				BotKeyHash: botKeyHash, OriginKeyHash: origKey, OwnerID: userSubj.OwnerID,
				ScopeHash: scopeHash, SessionID: "sess_boundary_past", State: store.TelegramSessionStateSelecting,
				DeliveryStatus: store.TelegramDeliveryFailed, RetryNotBefore: seedNow.Add(-5 * time.Millisecond),
				ExpiresAt: seedNow.Add(10 * time.Minute), CreatedAt: seedNow, UpdatedAt: seedNow,
			},
			store.TelegramSessionReceipt{
				BotKeyHash: botKeyHash, SessionID: "sess_boundary_past", OwnerID: userSubj.OwnerID,
				ScopeHash: scopeHash, Revision: 1, State: store.TelegramSessionStateSelecting,
				DeliveryStatus: store.TelegramDeliveryFailed, ExpiresAt: seedNow.Add(10 * time.Minute),
				CreatedAt: seedNow, UpdatedAt: seedNow,
			},
		); cErr != nil || !claimed {
			t.Fatalf("seed boundary origin: claimed=%t err=%v", claimed, cErr)
		}

		svc := h.newService(nil)
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = svc.Shutdown(context.Background()) }()

		h.fakeSrv.PushUpdates(dmMessageUpdate(990, 1190, m12UserBUID, "/test"))
		snap := waitAudit(t, h.fakeSrv, "boundary past retry_not_before transitions cleanly and sends", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1 &&
				containsInt64(a.ConfirmedUpdateIDs, 990) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 991
		})
		origAfter, found, err := h.st.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.DeliveryStatus != store.TelegramDeliverySent || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected sent with cleared retry_not_before after boundary transition, got found=%t %+v err=%v", found, origAfter, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap)
	})
}

func TestM12_R06A2_PlainReplyCrossRestartBackoff(t *testing.T) {
	t.Run("PlainVersion_CleanShutdownAndRestart_HonorsRemainingRetryAfter_ZeroOriginRows", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(950, 1250, m12GuestUID, "/version"))

		snap1 := waitAudit(t, h.fakeSrv, "R06-A2 /version initial 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		t0 := snap1.SentMessages[0].Timestamp

		time.Sleep(150 * time.Millisecond)
		shutStart := time.Now()
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if elapsed := time.Since(shutStart); elapsed >= time.Second {
			t.Fatalf("Shutdown blocked on /version 429 wait: %s", elapsed)
		}

		botKeyHash := svc1.BotKeyHash()
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12GuestUID, 0, 1250)

		// Verify persisted backoff row exists AND zero rows in telegram_origin_receipts / telegram_session_receipts!
		retryNotBefore, found, err := h.st.GetTelegramSendBackoff(ctx, botKeyHash, origKey)
		if err != nil || !found || retryNotBefore.Before(t0.Add(2500*time.Millisecond)) || retryNotBefore.After(t0.Add(4500*time.Millisecond)) {
			t.Fatalf("expected persisted send backoff ~t0+3s before restart, got found=%t rnb=%s err=%v", found, retryNotBefore, err)
		}
		origCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash)
		if origCnt != 0 || sessCnt != 0 {
			t.Fatalf("plain /version must NEVER touch origin/session receipts: origins=%d sessions=%d", origCnt, sessCnt)
		}

		// Close DB, reopen DB, RecoverOnStartup, restart Service 2 on same fakeapi.
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, _ := rebuildServiceOnStore(t, h, st2, 4)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 950) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 951
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A2 /version post-restart recovery: %v", err)
		}

		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A2 /version clean-shutdown cross-restart sendMessage delta=%s retry_not_before=%s", delta, retryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A2 /version fired too early after restart: delta=%s (want >= 2900ms)", delta)
		}
		if snap2.SendMessageCalls != 2 || !strings.Contains(snap2.SentMessages[1].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("expected strictly 1 delivered /version reply (2 sends total), got sends=%d text=%q",
				snap2.SendMessageCalls, snap2.SentMessages[1].Params.Text)
		}
		origCntAfter, sessCntAfter := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash)
		if origCntAfter != 0 || sessCntAfter != 0 {
			t.Fatalf("plain /version created origin/session rows after restart: origins=%d sessions=%d", origCntAfter, sessCntAfter)
		}
		if backoffsLeft := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffsLeft != 0 {
			t.Fatalf("expected 0 remaining rows in telegram_send_backoffs after success, got %d", backoffsLeft)
		}
		updRec, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 950)
		if err != nil || !found || updRec.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 950 completed, got found=%t %+v err=%v", found, updRec, err)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap2)
	})

	t.Run("PlainVersion_RealSubprocessAbruptExit_HonorsRemainingRetryAfter", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store before subprocess: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(955, 1255, m12GuestUID, "/version"))

		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "sendMessage rate limited", "", 180)

		snap1 := h.fakeSrv.Audit()
		if snap1.SendMessageCalls != 1 {
			t.Fatalf("expected 1 sendMessage (429) from crashed /version subprocess, got %d", snap1.SendMessageCalls)
		}
		t0 := snap1.SentMessages[0].Timestamp

		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after /version crash: %v", err)
		}
		defer func() { _ = st2.Close() }()

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12GuestUID, 0, 1255)

		rnb, found, err := st2.GetTelegramSendBackoff(ctx, botKeyHash, origKey)
		if err != nil || !found || rnb.Before(t0.Add(2500*time.Millisecond)) {
			t.Fatalf("expected persisted send backoff after /version abrupt exit, got found=%t rnb=%s err=%v", found, rnb, err)
		}
		origCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash)
		if origCnt != 0 || sessCnt != 0 {
			t.Fatalf("plain /version must not touch origin/session tables: origins=%d sessions=%d", origCnt, sessCnt)
		}

		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, _ := rebuildServiceOnStore(t, h, st2, 4)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 955) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 956
		})
		if err != nil {
			t.Fatalf("timed out waiting for /version abrupt-exit recovery: %v", err)
		}

		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A2 /version subprocess abrupt-exit sendMessage delta=%s retry_not_before=%s", delta, rnb.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A2 /version retried too early after abrupt exit: delta=%s (want >= 2900ms)", delta)
		}
		if snap2.SendMessageCalls != 2 || !strings.Contains(snap2.SentMessages[1].Params.Text, telegram.KoiGoBotAppVersion) {
			t.Fatalf("expected strictly 1 delivered /version reply, got sends=%d", snap2.SendMessageCalls)
		}
		if backoffsLeft := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffsLeft != 0 {
			t.Fatalf("expected 0 remaining backoff rows after success, got %d", backoffsLeft)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap2)
	})

	t.Run("AuthGatedPlainCommands_RevocationDuringCrossRestartWait_SuppressesAndDeletesBackoff", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{AllowedGroups: []int64{m12GroupID}})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		// Case 1: Authorized /help hits 429 retry_after=3, shuts down, restarts, then userB is
		// revoked DURING Process 2's cross-restart remaining wait -> suppressed with 0 authorized sends!
		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(960, 1260, m12UserBUID, "/help"))

		waitAudit(t, h.fakeSrv, "authorized /help initial 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		time.Sleep(150 * time.Millisecond)
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store before restart: %v", err)
		}

		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		// Wait until Process 2 has built the authorized /help text and entered the persisted wait!
		waitUntil(t, 3*time.Second, "svc2 honoring persisted retry_not_before for authorized /help", func() bool {
			return strings.Contains(h.logBuf.String(), "sendMessage honoring persisted retry_not_before")
		})

		// Revoke userB's live M07 PermissionUse DURING the cross-restart remaining wait!
		subjB, err := auth2.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subjB.EffectiveUse {
			t.Fatalf("ResolveSubject(userB): %+v err=%v", subjB, err)
		}
		if _, err := st2.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "r06a2-test",
			IdempotencyKey:   "r06a2-revoke-userB-during-help-wait",
			TelegramUID:      m12UserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subjB.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(userB): %v", err)
		}

		botKeyHash := svc2.BotKeyHash()
		waitUntil(t, 6*time.Second, "update 960 suppressed & rejected after revocation", func() bool {
			rec, f, gErr := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 960)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeRejected
		})
		time.Sleep(150 * time.Millisecond)

		if got := h.fakeSrv.Audit().SendMessageCalls; got != 1 {
			t.Fatalf("revoked user authorized /help was NOT suppressed after cross-restart wait! sends=%d want 1", got)
		}
		if backoffsLeft := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffsLeft != 0 {
			t.Fatalf("expected 0 remaining backoff rows after /help revocation suppression, got %d", backoffsLeft)
		}
		origCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash)
		if origCnt != 0 || sessCnt != 0 {
			t.Fatalf("plain /help touched origin/session tables: origins=%d sessions=%d", origCnt, sessCnt)
		}

		// Case 2: Authorized allowlisted-group privacy prompt hits 429 retry_after=1 -> revoke admin
		// during wait -> suppressed (0 retry sends) and backoff deleted!
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(1))
		h.fakeSrv.PushUpdates(groupMessageUpdate(961, 1261, m12GroupID, m12TopicID, m12AdminUID, "/speed admin_rule"))

		waitAudit(t, h.fakeSrv, "group privacy prompt initial 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})
		subjAdmin, err := auth2.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12AdminUID, ChatID: m12GroupID, ChatType: access.ChatSupergroup,
		}, time.Time{})
		if err != nil || !subjAdmin.EffectiveUse {
			t.Fatalf("ResolveSubject(admin): %+v err=%v", subjAdmin, err)
		}
		if _, err := st2.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "r06a2-test",
			IdempotencyKey:   "r06a2-revoke-admin-during-group-prompt-wait",
			TelegramUID:      m12AdminUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subjAdmin.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(admin): %v", err)
		}
		waitUntil(t, 4*time.Second, "update 961 suppressed & rejected after admin revocation", func() bool {
			rec, f, gErr := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 961)
			return gErr == nil && f && rec.Outcome == store.TelegramUpdateOutcomeRejected
		})
		time.Sleep(150 * time.Millisecond)

		snapFinal := h.fakeSrv.Audit()
		if snapFinal.SendMessageCalls != 2 {
			t.Fatalf("revoked admin group privacy prompt was NOT suppressed! sends=%d want 2", snapFinal.SendMessageCalls)
		}
		if backoffsLeft := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffsLeft != 0 {
			t.Fatalf("expected 0 remaining backoff rows after group prompt suppression, got %d", backoffsLeft)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapFinal)
	})

	t.Run("CrossRestartPlainVersionWait_DoesNotBlockSubsequentBatchCallback", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
		h.fakeSrv.SetStrictOffsetMode(true)
		ctx := context.Background()

		// Process 1: User B's /version (update 970) hits 429 retry_after=3, shuts down ~150ms later.
		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}
		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(970, 1270, m12UserBUID, "/version"))

		snap1 := waitAudit(t, h.fakeSrv, "User B /version initial 429 before restart", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		t0 := snap1.SentMessages[0].Timestamp
		time.Sleep(150 * time.Millisecond)
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		// Process 2 restarts (default WorkerCount=0 -> 4 workers) and resumes User B's ~2.8s remaining wait.
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, _ := rebuildServiceOnStore(t, h, st2, 0)
		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitUntil(t, 3*time.Second, "svc2 waiting remaining retry_not_before for User B /version", func() bool {
			return strings.Contains(h.logBuf.String(), "sendMessage honoring persisted retry_not_before")
		})

		// While User B's /version is waiting its remaining ~2.8s after restart:
		// 1. Push User A's /test (update 971) in a subsequent batch -> panel created promptly!
		h.fakeSrv.PushUpdates(dmMessageUpdate(971, 1271, m12AdminUID, "/test"))
		snapPanel := waitAudit(t, h.fakeSrv, "User A /test created while User B /version waits", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2
		})
		panelA := snapPanel.SentMessages[1]
		nextBtnA := findButtonData(t, panelA.Params.ReplyMarkup, "下一页")

		// 2. Push User A's valid callback (update 972) in another subsequent batch -> MUST finish in < 500ms!
		cbPushAt := time.Now()
		h.fakeSrv.PushUpdates(callbackUpdate(972, "cb_r06a2_nonblock_A", m12AdminUID, m12AdminUID, "private", 0, panelA.MessageID, nextBtnA))
		snapCB := waitAudit(t, h.fakeSrv, "User A valid callback answered while User B /version waits", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		cbLatency := time.Since(cbPushAt)
		t.Logf("R06-A2 post-restart cross-batch callback latency=%s (SendMessageCalls=%d)", cbLatency, snapCB.SendMessageCalls)
		if cbLatency >= 500*time.Millisecond {
			t.Fatalf("User A callback blocked behind User B's post-restart /version wait: latency=%s (want < 500ms)", cbLatency)
		}
		if snapCB.SendMessageCalls != 2 {
			t.Fatalf("User B /version sent before User A callback completed: sends=%d want 2", snapCB.SendMessageCalls)
		}

		// 3. Wait for User B's /version to deliver at >= 2900ms and cursor to confirm [970, 971, 972]!
		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snapFinal, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 3 &&
				containsInt64(a.ConfirmedUpdateIDs, 970) &&
				containsInt64(a.ConfirmedUpdateIDs, 971) &&
				containsInt64(a.ConfirmedUpdateIDs, 972) &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 973
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A2 non-blocking completion: %v", err)
		}
		deltaB := snapFinal.SentMessages[2].Timestamp.Sub(t0)
		t.Logf("R06-A2 non-blocking User B /version delta=%s", deltaB)
		if deltaB < 2900*time.Millisecond {
			t.Fatalf("User B /version fired too early: delta=%s (want >= 2900ms)", deltaB)
		}
		if backoffsLeft := countSendBackoffs(t, ctx, h.dbPath, svc2.BotKeyHash()); backoffsLeft != 0 {
			t.Fatalf("expected 0 remaining backoff rows after success, got %d", backoffsLeft)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapFinal)
	})
}

func TestM12_R06A3_CrossReplyTypeRetryNotBeforeUnification(t *testing.T) {
	ctx := context.Background()

	setUserBUseGrant := func(t *testing.T, h *m12Harness, st *store.Store, auth *access.TelegramAuthorizer, enabled bool, idemKey string) {
		t.Helper()
		subj, err := auth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m12UserBUID, ChatID: m12UserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		if err != nil || !subj.Exists {
			t.Fatalf("ResolveSubject(userB): %+v err=%v", subj, err)
		}
		if _, err := st.ChangeTelegramGrant(ctx, h.keys, store.GrantChangeInput{
			CallerID:         "r06a3-test",
			IdempotencyKey:   idemKey,
			TelegramUID:      m12UserBUID,
			Permission:       store.PermissionUse,
			Enabled:          enabled,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(userB enabled=%t): %v", enabled, err)
		}
	}

	t.Run("Direction1_AuthorizedToRevoked_CleanShutdown_PanelToRejectionText", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		// Process 1 (authorized userB): /test (update 930, msg 1130) panel hits explicit 429 retry_after=3,
		// shuts down cleanly at ~150ms.
		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		snap1 := waitAudit(t, h.fakeSrv, "R06-A3 Dir1 clean-shutdown initial panel 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		if snap1.SentMessages[0].Params.ReplyMarkup == nil {
			t.Fatalf("expected 1st HTTP request to be interactive panel (ReplyMarkup != nil), got nil")
		}
		t0 := snap1.SentMessages[0].Timestamp

		time.Sleep(150 * time.Millisecond)
		shutStart := time.Now()
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if elapsed := time.Since(shutStart); elapsed >= time.Second {
			t.Fatalf("Shutdown blocked on Dir1 429 wait: %s", elapsed)
		}
		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store: %v", err)
		}

		// Reopen DB for Process 2, revoke userB PermissionUse BEFORE Process 2 starts!
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store for Process 2: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		origPre, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origPre.DeliveryStatus != store.TelegramDeliveryFailed || origPre.RetryNotBefore.Before(t0.Add(2500*time.Millisecond)) {
			t.Fatalf("expected rev-1 failed origin with retry_not_before ~t0+3s before Process 2, got found=%t %+v err=%v", found, origPre, err)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs rows before Process 2, got %d", backoffs)
		}

		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		setUserBUseGrant(t, h, st2, auth2, false, "r06a3-dir1-clean-revoke-userB")

		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A3 Dir1 clean-shutdown completion (sends=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		if snap2.SentMessages[0].Params.ReplyMarkup == nil {
			t.Fatalf("expected 1st HTTP request to have inline keyboard")
		}
		if snap2.SentMessages[1].Params.ReplyMarkup != nil {
			t.Fatalf("expected 2nd HTTP request to be plain sanitized rejection text (ReplyMarkup == nil), got %+v", snap2.SentMessages[1].Params.ReplyMarkup)
		}
		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A3 Direction 1 (clean shutdown: panel -> rejection text) sendMessage delta=%s retry_not_before=%s",
			delta, origPre.RetryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A3 Dir1 clean-shutdown rejection fired too early: delta=%s (want >= 2900ms)", delta)
		}

		if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
			t.Fatalf("expected 0 telegram_origin_receipts with retry_not_before > 0 after Dir1 completion, got %d", posCnt)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs rows after Dir1 completion, got %d", backoffs)
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateExpired || origAfter.DeliveryStatus != store.TelegramDeliverySuppressed || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected retired non-reclaimable origin (expired/suppressed/retry=0), got found=%t %+v err=%v", found, origAfter, err)
		}
		sessAfter, found, err := st2.GetTelegramSessionReceipt(ctx, botKeyHash, origAfter.SessionID)
		if err != nil || !found || sessAfter.Revision != 2 || sessAfter.State != store.TelegramSessionStateExpired || sessAfter.DeliveryStatus != store.TelegramDeliverySuppressed {
			t.Fatalf("expected retired session (rev=2, expired, suppressed), got found=%t %+v err=%v", found, sessAfter, err)
		}
		upd930, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeRejected {
			t.Fatalf("expected update 930 rejected, got found=%t %+v err=%v", found, upd930, err)
		}
		curAfter, found, err := st2.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || curAfter.LastUpdateID != 930 || curAfter.NextOffset != 931 {
			t.Fatalf("expected cursor (930, 931), got found=%t %+v err=%v", found, curAfter, err)
		}
		if svc2.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after Dir1, got %d", svc2.ActiveSessionCount())
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}

		// Re-grant PermissionUse later and replay a duplicate update (932) for the EXACT SAME origin msg 1130:
		// MUST NOT resurrect the retired origin into a second panel!
		setUserBUseGrant(t, h, st2, auth2, true, "r06a3-dir1-clean-regrant-userB")
		h.fakeSrv.PushUpdates(dmMessageUpdate(932, 1130, m12UserBUID, "/test"))
		snapReplay := waitAudit(t, h.fakeSrv, "R06-A3 Dir1 re-granted duplicate update 932 rejected without resurrecting panel", func(a fakeapi.AuditSnapshot) bool {
			return containsInt64(a.ConfirmedUpdateIDs, 932) &&
				len(a.GetUpdatesPayloads) >= 1 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 933
		})
		if snapReplay.SendMessageCalls != 2 || svc2.ActiveSessionCount() != 0 {
			t.Fatalf("retired Dir1 origin resurrected a second panel after re-grant! sends=%d active=%d",
				snapReplay.SendMessageCalls, svc2.ActiveSessionCount())
		}
		upd932, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 932)
		if err != nil || !found || upd932.Outcome != store.TelegramUpdateOutcomeRejected {
			t.Fatalf("expected duplicate replay update 932 rejected, got found=%t %+v err=%v", found, upd932, err)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapReplay)
	})

	t.Run("Direction1_AuthorizedToRevoked_AbruptExit_PanelToRejectionText", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store before subprocess 1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "preview sendMessage rate limited", "", 180)

		snap1 := h.fakeSrv.Audit()
		if snap1.SendMessageCalls != 1 || snap1.SentMessages[0].Params.ReplyMarkup == nil {
			t.Fatalf("expected strictly 1 panel sendMessage (429) from crashed subprocess 1, got sends=%d markup=%v",
				snap1.SendMessageCalls, snap1.SentMessages[0].Params.ReplyMarkup)
		}
		t0 := snap1.SentMessages[0].Timestamp

		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after subprocess 1 abrupt exit: %v", err)
		}
		defer func() { _ = st2.Close() }()

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		origCrash, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origCrash.State != store.TelegramSessionStateSelecting || origCrash.DeliveryStatus != store.TelegramDeliveryRateLimited || origCrash.RetryNotBefore.Before(t0.Add(2500*time.Millisecond)) {
			t.Fatalf("expected selecting/rate_limited origin with retry_not_before ~t0+3s after abrupt exit, got found=%t %+v err=%v", found, origCrash, err)
		}

		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		setUserBUseGrant(t, h, st2, auth2, false, "r06a3-dir1-crash-revoke-userB")

		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A3 Dir1 abrupt-exit completion (sends=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		if snap2.SentMessages[1].Params.ReplyMarkup != nil {
			t.Fatalf("expected 2nd HTTP request to have ReplyMarkup == nil (rejection text), got %+v", snap2.SentMessages[1].Params.ReplyMarkup)
		}
		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A3 Direction 1 (abrupt os.Exit: panel -> rejection text) sendMessage delta=%s retry_not_before=%s",
			delta, origCrash.RetryNotBefore.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A3 Dir1 abrupt-exit rejection fired too early: delta=%s (want >= 2900ms)", delta)
		}

		if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
			t.Fatalf("expected 0 telegram_origin_receipts with retry_not_before > 0 after Dir1 abrupt exit, got %d", posCnt)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs rows after Dir1 abrupt exit, got %d", backoffs)
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateExpired || origAfter.DeliveryStatus != store.TelegramDeliverySuppressed || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected retired origin (expired/suppressed/retry=0), got found=%t %+v err=%v", found, origAfter, err)
		}
		upd930, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeRejected {
			t.Fatalf("expected update 930 rejected, got found=%t %+v err=%v", found, upd930, err)
		}
		if svc2.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after Dir1 abrupt exit, got %d", svc2.ActiveSessionCount())
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snap2)
	})

	t.Run("Direction2_UnauthorizedToAuthorized_CleanShutdown_RejectionTextToPanel", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		// Start with userB revoked so Process 1 sends plain rejection text on /test (update 930, msg 1130).
		setUserBUseGrant(t, h, h.st, h.authorizer, false, "r06a3-dir2-clean-initial-revoke-userB")

		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		snap1 := waitAudit(t, h.fakeSrv, "R06-A3 Dir2 clean-shutdown initial rejection text 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		if snap1.SentMessages[0].Params.ReplyMarkup != nil {
			t.Fatalf("expected 1st HTTP request to be plain rejection text (ReplyMarkup == nil), got %+v", snap1.SentMessages[0].Params.ReplyMarkup)
		}
		t0 := snap1.SentMessages[0].Timestamp

		time.Sleep(150 * time.Millisecond)
		shutStart := time.Now()
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if elapsed := time.Since(shutStart); elapsed >= time.Second {
			t.Fatalf("Shutdown blocked on Dir2 429 wait: %s", elapsed)
		}

		botKeyHash := svc1.BotKeyHash()
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		rnbPre, found, err := h.st.GetTelegramSendBackoff(ctx, botKeyHash, origKey)
		if err != nil || !found || rnbPre.Before(t0.Add(2500*time.Millisecond)) {
			t.Fatalf("expected persisted telegram_send_backoffs ~t0+3s before Process 2, got found=%t rnb=%s err=%v", found, rnbPre, err)
		}
		if origCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash); origCnt != 0 || sessCnt != 0 {
			t.Fatalf("revoked rejection text must create 0 origin/session rows before Process 2: origins=%d sessions=%d", origCnt, sessCnt)
		}
		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store: %v", err)
		}

		// Reopen DB for Process 2, grant userB PermissionUse BEFORE Process 2 starts!
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store for Process 2: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}

		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		setUserBUseGrant(t, h, st2, auth2, true, "r06a3-dir2-clean-grant-userB")

		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A3 Dir2 clean-shutdown completion (sends=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		if snap2.SentMessages[0].Params.ReplyMarkup != nil {
			t.Fatalf("expected 1st HTTP request to have ReplyMarkup == nil")
		}
		if snap2.SentMessages[1].Params.ReplyMarkup == nil {
			t.Fatalf("expected 2nd HTTP request to have interactive inline keyboard (ReplyMarkup != nil), got nil")
		}
		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A3 Direction 2 (clean shutdown: rejection text -> panel) sendMessage delta=%s retry_not_before=%s",
			delta, rnbPre.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A3 Dir2 clean-shutdown panel fired too early: delta=%s (want >= 2900ms)", delta)
		}

		if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
			t.Fatalf("expected 0 telegram_origin_receipts with retry_not_before > 0 after Dir2 completion, got %d", posCnt)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs rows after Dir2 completion, got %d", backoffs)
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateSelecting || origAfter.DeliveryStatus != store.TelegramDeliverySent || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected origin selecting/sent with retry_not_before=0, got found=%t %+v err=%v", found, origAfter, err)
		}
		upd930, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 930 completed, got found=%t %+v err=%v", found, upd930, err)
		}
		curAfter, found, err := st2.GetTelegramBotCursor(ctx, botKeyHash)
		if err != nil || !found || curAfter.LastUpdateID != 930 || curAfter.NextOffset != 931 {
			t.Fatalf("expected cursor (930, 931), got found=%t %+v err=%v", found, curAfter, err)
		}
		if svc2.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session after Dir2 panel delivery, got %d", svc2.ActiveSessionCount())
		}

		// Verify interactive callback buttons on the delivered panel work end-to-end!
		deliveredPanel := snap2.SentMessages[1]
		be01Btn := findButtonData(t, deliveredPanel.Params.ReplyMarkup, "be01")
		h.fakeSrv.PushUpdates(callbackUpdate(931, "cb_r06a3_dir2_clean_be01", m12UserBUID, m12UserBUID, "private", 0, deliveredPanel.MessageID, be01Btn))
		snapCB := waitAudit(t, h.fakeSrv, "R06-A3 Dir2 clean-shutdown delivered panel callback works", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snapCB.EditedMessages[0].Params.Text, "be01") {
			t.Fatalf("expected be01 selected on Dir2 delivered panel, got:\n%s", snapCB.EditedMessages[0].Params.Text)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapCB)
	})

	t.Run("Direction2_UnauthorizedToAuthorized_AbruptExit_RejectionTextToPanel", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		// Revoke userB before Subprocess 1 starts, then close parent store to release exclusive lock.
		setUserBUseGrant(t, h, h.st, h.authorizer, false, "r06a3-dir2-crash-initial-revoke-userB")
		if err := h.st.Close(); err != nil {
			t.Fatalf("close parent store before subprocess 1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))

		runR06CrashSubprocess(t, h.dbPath, h.catalogPath, h.fakeSrv.URL(), h.backendIDs,
			"log_pattern", "sendMessage rate limited", "", 180)

		snap1 := h.fakeSrv.Audit()
		if snap1.SendMessageCalls != 1 || snap1.SentMessages[0].Params.ReplyMarkup != nil {
			t.Fatalf("expected strictly 1 plain rejection sendMessage (429) from crashed subprocess 1, got sends=%d markup=%v",
				snap1.SendMessageCalls, snap1.SentMessages[0].Params.ReplyMarkup)
		}
		t0 := snap1.SentMessages[0].Timestamp

		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("store.Open after subprocess 1 abrupt exit: %v", err)
		}
		defer func() { _ = st2.Close() }()

		botKeyHash := telegram.ComputeBotKeyHash(h.hmacRoot, m12BotID)
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		rnbCrash, found, err := st2.GetTelegramSendBackoff(ctx, botKeyHash, origKey)
		if err != nil || !found || rnbCrash.Before(t0.Add(2500*time.Millisecond)) {
			t.Fatalf("expected persisted telegram_send_backoffs ~t0+3s after abrupt exit, got found=%t rnb=%s err=%v", found, rnbCrash, err)
		}
		if origCnt, sessCnt := countOriginAndSessionReceipts(t, ctx, h.dbPath, botKeyHash); origCnt != 0 || sessCnt != 0 {
			t.Fatalf("expected 0 origin/session rows after revoked rejection crash: origins=%d sessions=%d", origCnt, sessCnt)
		}

		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		setUserBUseGrant(t, h, st2, auth2, true, "r06a3-dir2-crash-grant-userB")

		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
		defer waitCancel()
		snap2, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 2 &&
				containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for R06-A3 Dir2 abrupt-exit completion (sends=%d confirmed=%v): %v",
				snap2.SendMessageCalls, snap2.ConfirmedUpdateIDs, err)
		}

		if snap2.SentMessages[1].Params.ReplyMarkup == nil {
			t.Fatalf("expected 2nd HTTP request to be interactive panel (ReplyMarkup != nil), got nil")
		}
		delta := snap2.SentMessages[1].Timestamp.Sub(t0)
		t.Logf("R06-A3 Direction 2 (abrupt os.Exit: rejection text -> panel) sendMessage delta=%s retry_not_before=%s",
			delta, rnbCrash.Format(time.RFC3339Nano))
		if delta < 2900*time.Millisecond {
			t.Fatalf("R06-A3 Dir2 abrupt-exit panel fired too early: delta=%s (want >= 2900ms)", delta)
		}

		if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
			t.Fatalf("expected 0 telegram_origin_receipts with retry_not_before > 0 after Dir2 abrupt exit, got %d", posCnt)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs rows after Dir2 abrupt exit, got %d", backoffs)
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.DeliveryStatus != store.TelegramDeliverySent || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected origin sent with retry_not_before=0, got found=%t %+v err=%v", found, origAfter, err)
		}
		upd930, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeCompleted {
			t.Fatalf("expected update 930 completed, got found=%t %+v err=%v", found, upd930, err)
		}
		if svc2.ActiveSessionCount() != 1 {
			t.Fatalf("expected 1 active session after Dir2 abrupt-exit recovery, got %d", svc2.ActiveSessionCount())
		}

		deliveredPanel := snap2.SentMessages[1]
		be01Btn := findButtonData(t, deliveredPanel.Params.ReplyMarkup, "be01")
		h.fakeSrv.PushUpdates(callbackUpdate(931, "cb_r06a3_dir2_crash_be01", m12UserBUID, m12UserBUID, "private", 0, deliveredPanel.MessageID, be01Btn))
		snapCB := waitAudit(t, h.fakeSrv, "R06-A3 Dir2 abrupt-exit delivered panel callback works", func(a fakeapi.AuditSnapshot) bool {
			return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
		})
		if !strings.Contains(snapCB.EditedMessages[0].Params.Text, "be01") {
			t.Fatalf("expected be01 selected on Dir2 abrupt-exit panel, got:\n%s", snapCB.EditedMessages[0].Params.Text)
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapCB)
	})

	t.Run("Direction2_LiveRevocationDuringRemainingWait_SuppressesPanelAndClearsBothTables", func(t *testing.T) {
		h := newM12Harness(t, m12HarnessOptions{})
		h.fakeSrv.SetStrictOffsetMode(true)

		// Process 1 (revoked userB): /test rejection text hits 429 retry_after=3, shuts down cleanly.
		setUserBUseGrant(t, h, h.st, h.authorizer, false, "r06a3-dir2-midrevoke-init-revoke")
		svc1 := h.newService(nil)
		if err := svc1.Start(ctx); err != nil {
			t.Fatalf("Start svc1: %v", err)
		}

		h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
		h.fakeSrv.PushUpdates(dmMessageUpdate(930, 1130, m12UserBUID, "/test"))
		waitAudit(t, h.fakeSrv, "R06-A3 Dir2 mid-wait revoke initial 429", func(a fakeapi.AuditSnapshot) bool {
			return a.SendMessageCalls == 1
		})
		time.Sleep(150 * time.Millisecond)
		if err := svc1.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown svc1: %v", err)
		}
		if err := h.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		// Reopen DB for Process 2, grant userB PermissionUse so Process 2 enters panel remaining wait (~2.85s).
		st2, err := store.Open(ctx, h.dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
			t.Fatalf("RecoverOnStartup: %v", err)
		}
		svc2, auth2 := rebuildServiceOnStore(t, h, st2, 4)
		setUserBUseGrant(t, h, st2, auth2, true, "r06a3-dir2-midrevoke-grant")

		if err := svc2.Start(ctx); err != nil {
			t.Fatalf("Start svc2: %v", err)
		}
		defer func() { _ = svc2.Shutdown(context.Background()) }()

		waitUntil(t, 3*time.Second, "svc2 migrated backoff and entered panel remaining wait", func() bool {
			return strings.Contains(h.logBuf.String(), "preview sendMessage honoring persisted retry_not_before")
		})

		botKeyHash := svc2.BotKeyHash()
		idemSecret := config.DeriveTelegramDomainSecret(h.hmacRoot, config.TelegramHMACDomainIdempotency)
		origKey := telegram.ComputeOriginMessageKey(idemSecret, m12BotID, m12UserBUID, 0, 1130)

		// During the wait, backoff must already be migrated atomically into rate_limited origin with 0 send_backoffs rows!
		if backoffsMid := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffsMid != 0 {
			t.Fatalf("expected 0 telegram_send_backoffs during migrated panel wait, got %d", backoffsMid)
		}
		if origMid, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey); err != nil || !found || origMid.DeliveryStatus != store.TelegramDeliveryRateLimited || origMid.RetryNotBefore.IsZero() {
			t.Fatalf("expected rate_limited origin during migrated panel wait, got found=%t %+v err=%v", found, origMid, err)
		}

		// Revoke userB PermissionUse AGAIN mid-wait -> live guard 2 must suppress the panel cleanly!
		setUserBUseGrant(t, h, st2, auth2, false, "r06a3-dir2-midrevoke-revoke-again")

		waitCtx, waitCancel := context.WithTimeout(ctx, 8*time.Second)
		defer waitCancel()
		snapFinal, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
			return containsInt64(a.ConfirmedUpdateIDs, 930) &&
				len(a.GetUpdatesPayloads) >= 2 &&
				a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 931
		})
		if err != nil {
			t.Fatalf("timed out waiting for mid-wait revocation suppression: %v", err)
		}
		time.Sleep(150 * time.Millisecond)

		if snapFinal.SendMessageCalls != 1 {
			t.Fatalf("revoked user panel was NOT suppressed after Dir2 migrated wait! sends=%d want 1", snapFinal.SendMessageCalls)
		}
		if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
			t.Fatalf("expected 0 positive retry_not_before in telegram_origin_receipts after suppression, got %d", posCnt)
		}
		if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
			t.Fatalf("expected 0 rows in telegram_send_backoffs after suppression, got %d", backoffs)
		}
		origAfter, found, err := st2.GetTelegramOriginReceipt(ctx, botKeyHash, origKey)
		if err != nil || !found || origAfter.State != store.TelegramSessionStateExpired || origAfter.DeliveryStatus != store.TelegramDeliverySuppressed || !origAfter.RetryNotBefore.IsZero() {
			t.Fatalf("expected suppressed origin (expired/suppressed/retry=0), got found=%t %+v err=%v", found, origAfter, err)
		}
		upd930, found, err := st2.GetTelegramUpdateReceipt(ctx, botKeyHash, 930)
		if err != nil || !found || upd930.Outcome != store.TelegramUpdateOutcomeRejected {
			t.Fatalf("expected update 930 rejected after suppression, got found=%t %+v err=%v", found, upd930, err)
		}
		if svc2.ActiveSessionCount() != 0 {
			t.Fatalf("expected 0 active sessions after suppression, got %d", svc2.ActiveSessionCount())
		}
		tasksCnt, quotaCnt := countTasksAndQuota(t, ctx, h.dbPath)
		if tasksCnt != 0 || quotaCnt != 0 {
			t.Fatalf("M12 stop line violated: tasks=%d quota_daily=%d", tasksCnt, quotaCnt)
		}
		assertZeroForbiddenAndNegativeOffsets(t, snapFinal)
	})

	t.Run("NonBlockingCrossBatchCallback_DuringDirection1AndDirection2RemainingWait", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			initialEnabled  bool
			restartedEnable bool
			waitLogPattern  string
			wantDir2Markup  bool
		}{
			{
				name:            "Direction1_PanelToRejectionText",
				initialEnabled:  true,
				restartedEnable: false,
				waitLogPattern:  "sendMessage honoring persisted retry_not_before",
				wantDir2Markup:  false,
			},
			{
				name:            "Direction2_RejectionTextToPanel",
				initialEnabled:  false,
				restartedEnable: true,
				waitLogPattern:  "preview sendMessage honoring persisted retry_not_before",
				wantDir2Markup:  true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newM12Harness(t, m12HarnessOptions{ExtraBackends: 18})
				h.fakeSrv.SetStrictOffsetMode(true)

				if !tc.initialEnabled {
					setUserBUseGrant(t, h, h.st, h.authorizer, false, "r06a3-nonblock-init-"+tc.name)
				}

				svc1 := h.newService(nil)
				if err := svc1.Start(ctx); err != nil {
					t.Fatalf("Start svc1: %v", err)
				}
				h.fakeSrv.EnqueueSendMessageFault(fakeapi.FaultRateLimit(3))
				h.fakeSrv.PushUpdates(dmMessageUpdate(980, 1280, m12UserBUID, "/test"))

				snap1 := waitAudit(t, h.fakeSrv, tc.name+" initial 429", func(a fakeapi.AuditSnapshot) bool {
					return a.SendMessageCalls == 1
				})
				t0 := snap1.SentMessages[0].Timestamp
				time.Sleep(150 * time.Millisecond)
				if err := svc1.Shutdown(context.Background()); err != nil {
					t.Fatalf("Shutdown svc1: %v", err)
				}
				if err := h.st.Close(); err != nil {
					t.Fatalf("close store: %v", err)
				}

				st2, err := store.Open(ctx, h.dbPath)
				if err != nil {
					t.Fatalf("reopen store: %v", err)
				}
				defer func() { _ = st2.Close() }()
				if _, err := st2.RecoverOnStartup(ctx, time.Now().UTC()); err != nil {
					t.Fatalf("RecoverOnStartup: %v", err)
				}
				svc2, auth2 := rebuildServiceOnStore(t, h, st2, 0)
				setUserBUseGrant(t, h, st2, auth2, tc.restartedEnable, "r06a3-nonblock-flip-"+tc.name)

				if err := svc2.Start(ctx); err != nil {
					t.Fatalf("Start svc2: %v", err)
				}
				defer func() { _ = svc2.Shutdown(context.Background()) }()

				waitUntil(t, 3*time.Second, tc.name+" svc2 entered remaining wait", func() bool {
					return strings.Contains(h.logBuf.String(), tc.waitLogPattern)
				})

				// While User B waits ~2.85s, push User A's /test (981) and callback (982) in later batches!
				h.fakeSrv.PushUpdates(dmMessageUpdate(981, 1281, m12AdminUID, "/test"))
				snapPanel := waitAudit(t, h.fakeSrv, tc.name+" User A panel created while User B waits", func(a fakeapi.AuditSnapshot) bool {
					return a.SendMessageCalls == 2
				})
				panelA := snapPanel.SentMessages[1]
				nextBtnA := findButtonData(t, panelA.Params.ReplyMarkup, "下一页")

				cbPushAt := time.Now()
				h.fakeSrv.PushUpdates(callbackUpdate(982, "cb_r06a3_nonblock_"+tc.name, m12AdminUID, m12AdminUID, "private", 0, panelA.MessageID, nextBtnA))
				snapCB := waitAudit(t, h.fakeSrv, tc.name+" User A callback answered while User B waits", func(a fakeapi.AuditSnapshot) bool {
					return a.AnswerCallbackCalls == 1 && a.EditMessageTextCalls == 1
				})
				cbLatency := time.Since(cbPushAt)
				t.Logf("R06-A3 %s cross-batch callback latency=%s (SendMessageCalls=%d)", tc.name, cbLatency, snapCB.SendMessageCalls)
				if cbLatency >= 500*time.Millisecond {
					t.Fatalf("User A callback blocked behind User B %s wait: latency=%s (want < 500ms)", tc.name, cbLatency)
				}
				if snapCB.SendMessageCalls != 2 {
					t.Fatalf("User B sent before User A callback completed: sends=%d want 2", snapCB.SendMessageCalls)
				}

				waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
				defer waitCancel()
				snapFinal, err := h.fakeSrv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
					return a.SendMessageCalls == 3 &&
						containsInt64(a.ConfirmedUpdateIDs, 980) &&
						containsInt64(a.ConfirmedUpdateIDs, 981) &&
						containsInt64(a.ConfirmedUpdateIDs, 982) &&
						len(a.GetUpdatesPayloads) >= 1 &&
						a.GetUpdatesPayloads[len(a.GetUpdatesPayloads)-1].Offset == 983
				})
				if err != nil {
					t.Fatalf("timed out waiting for %s non-blocking completion: %v", tc.name, err)
				}
				deltaB := snapFinal.SentMessages[2].Timestamp.Sub(t0)
				t.Logf("R06-A3 %s non-blocking User B sendMessage delta=%s", tc.name, deltaB)
				if deltaB < 2900*time.Millisecond {
					t.Fatalf("User B %s fired too early: delta=%s (want >= 2900ms)", tc.name, deltaB)
				}
				if gotHasMarkup := snapFinal.SentMessages[2].Params.ReplyMarkup != nil; gotHasMarkup != tc.wantDir2Markup {
					t.Fatalf("User B %s reply markup=%t, want %t", tc.name, gotHasMarkup, tc.wantDir2Markup)
				}
				botKeyHash := svc2.BotKeyHash()
				if posCnt := countPositiveOriginRetryNotBefore(t, ctx, h.dbPath, botKeyHash); posCnt != 0 {
					t.Fatalf("expected 0 positive retry_not_before rows after %s, got %d", tc.name, posCnt)
				}
				if backoffs := countSendBackoffs(t, ctx, h.dbPath, botKeyHash); backoffs != 0 {
					t.Fatalf("expected 0 send_backoffs rows after %s, got %d", tc.name, backoffs)
				}
				assertZeroForbiddenAndNegativeOffsets(t, snapFinal)
			})
		}
	})
}

func countPositiveOriginRetryNotBefore(t *testing.T, ctx context.Context, dbPath, botKeyHash string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open ro sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_origin_receipts WHERE bot_key_hash = ? AND retry_not_before > 0`, botKeyHash).Scan(&n); err != nil {
		t.Fatalf("count positive telegram_origin_receipts.retry_not_before: %v", err)
	}
	return n
}

func countSendBackoffs(t *testing.T, ctx context.Context, dbPath, botKeyHash string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open ro sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_send_backoffs WHERE bot_key_hash = ?`, botKeyHash).Scan(&n); err != nil {
		t.Fatalf("count telegram_send_backoffs: %v", err)
	}
	return n
}

func countTasksAndQuota(t *testing.T, ctx context.Context, dbPath string) (tasks int, quotaDaily int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open ro sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks`).Scan(&tasks); err != nil {
		t.Fatalf("count tasks: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM quota_daily`).Scan(&quotaDaily); err != nil {
		t.Fatalf("count quota_daily: %v", err)
	}
	return tasks, quotaDaily
}

func countOriginAndSessionReceipts(t *testing.T, ctx context.Context, dbPath, botKeyHash string) (origins int, sessions int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open ro sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_origin_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&origins); err != nil {
		t.Fatalf("count telegram_origin_receipts: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM telegram_session_receipts WHERE bot_key_hash = ?`, botKeyHash).Scan(&sessions); err != nil {
		t.Fatalf("count telegram_session_receipts: %v", err)
	}
	return origins, sessions
}

// createGenuineSchemaV4Tables constructs a genuine schema-v4 SQLite database matching
// commit 752b6b4 (migrations v1..v4 ONLY, without telegram_origin_receipts or v5 indexes).
func createGenuineSchemaV4Tables(ctx context.Context, db *sql.DB, appliedAt time.Time) error {
	stmts := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		);`,
		`CREATE TABLE tasks (
			id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			idem_hash TEXT NOT NULL,
			request_hash TEXT NOT NULL,
			mode TEXT NOT NULL CHECK(mode IN ('ping','speed')),
			public_options_json TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','partial','failed','cancelled','interrupted')),
			cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
			seq INTEGER NOT NULL DEFAULT 0 CHECK(seq >= 0),
			summary_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			started_at INTEGER,
			finished_at INTEGER,
			reason_code TEXT NOT NULL DEFAULT '',
			UNIQUE(owner_id, idem_hash)
		);`,
		`CREATE TABLE units (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
			backend_id TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','partial','failed','cancelled','interrupted')),
			protocol_status TEXT,
			started_at INTEGER,
			finished_at INTEGER,
			final_frame_received INTEGER NOT NULL DEFAULT 0 CHECK(final_frame_received IN (0,1)),
			final_frame_incomplete INTEGER NOT NULL DEFAULT 0 CHECK(final_frame_incomplete IN (0,1)),
			remote_cancel_confirmed INTEGER NOT NULL DEFAULT 0 CHECK(remote_cancel_confirmed IN (0,1)),
			stats_json TEXT NOT NULL,
			reason_code TEXT NOT NULL DEFAULT '',
			UNIQUE(task_id, backend_id),
			UNIQUE(task_id, ordinal)
		);`,
		`CREATE TABLE slots (
			unit_id TEXT NOT NULL REFERENCES units(id) ON DELETE CASCADE,
			input_index INTEGER NOT NULL CHECK(input_index >= 0),
			display_alias TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('pending','completed','node_failed','conflict','missing')),
			usable INTEGER NOT NULL DEFAULT 0 CHECK(usable IN (0,1)),
			metrics_json TEXT NOT NULL,
			reason_code TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL,
			PRIMARY KEY(unit_id, input_index)
		);`,
		`CREATE TABLE events (
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL CHECK(seq >= 1),
			kind TEXT NOT NULL,
			public_delta_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY(task_id, seq)
		);`,
		`CREATE TABLE quota_daily (
			owner_id TEXT NOT NULL,
			utc_day TEXT NOT NULL,
			nodes_reserved INTEGER NOT NULL CHECK(nodes_reserved >= 0),
			nodes_used INTEGER NOT NULL CHECK(nodes_used >= 0),
			work_reserved INTEGER NOT NULL CHECK(work_reserved >= 0),
			work_used INTEGER NOT NULL CHECK(work_used >= 0),
			PRIMARY KEY(owner_id, utc_day)
		);`,
		`CREATE TABLE quota_units (
			unit_id TEXT PRIMARY KEY REFERENCES units(id) ON DELETE CASCADE,
			owner_id TEXT NOT NULL,
			utc_day TEXT NOT NULL,
			node_cost INTEGER NOT NULL CHECK(node_cost >= 0),
			work_cost INTEGER NOT NULL CHECK(work_cost >= 0),
			state TEXT NOT NULL CHECK(state IN ('reserved','used','released')),
			FOREIGN KEY(owner_id, utc_day) REFERENCES quota_daily(owner_id, utc_day)
		);`,
		`CREATE INDEX idx_tasks_owner_created ON tasks(owner_id, created_at DESC, id DESC);`,
		`CREATE INDEX idx_tasks_status_created ON tasks(status, created_at);`,
		`CREATE INDEX idx_units_backend_status_task ON units(backend_id, status, task_id);`,
		`CREATE TABLE db_metadata (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE migration_runs (
			id TEXT PRIMARY KEY,
			plan_id TEXT NOT NULL UNIQUE,
			policy_version TEXT NOT NULL,
			schema_version INTEGER NOT NULL CHECK(schema_version >= 3),
			format_version INTEGER NOT NULL CHECK(format_version >= 1),
			data_key_id TEXT NOT NULL,
			index_key_id TEXT NOT NULL,
			key_check_digest TEXT NOT NULL,
			source_sha256 TEXT NOT NULL,
			counts_json TEXT NOT NULL,
			receipt_json TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE identities (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK(kind IN ('tg_uid','tg_group','tg_username_pending')),
			lookup_hmac TEXT NOT NULL,
			owner_namespace_id TEXT NOT NULL UNIQUE,
			revision INTEGER NOT NULL DEFAULT 1 CHECK(revision >= 0),
			profile_enc TEXT NOT NULL,
			source TEXT NOT NULL,
			migration_run_id TEXT REFERENCES migration_runs(id) ON DELETE RESTRICT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(kind, lookup_hmac)
		);`,
		`CREATE TABLE grants (
			identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
			permission TEXT NOT NULL CHECK(permission IN ('admin','use','full_ip','invite_group')),
			enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
			source TEXT NOT NULL,
			expires_at INTEGER,
			revision INTEGER NOT NULL CHECK(revision >= 1),
			migration_run_id TEXT REFERENCES migration_runs(id) ON DELETE RESTRICT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY(identity_id, permission)
		);`,
		`CREATE INDEX idx_grants_permission_enabled ON grants(permission, enabled);`,
		`CREATE TABLE private_rules (
			id TEXT PRIMARY KEY,
			owner_identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE RESTRICT,
			name_hmac TEXT NOT NULL,
			name_fold_hmac TEXT NOT NULL,
			status TEXT NOT NULL CHECK(status IN ('active','quarantined','disabled')),
			quarantine_reason TEXT NOT NULL DEFAULT '',
			payload_enc TEXT NOT NULL,
			migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(owner_identity_id, name_hmac)
		);`,
		`CREATE INDEX idx_private_rules_name_hmac ON private_rules(name_hmac);`,
		`CREATE INDEX idx_private_rules_name_fold_hmac ON private_rules(name_fold_hmac);`,
		`CREATE INDEX idx_private_rules_owner_status ON private_rules(owner_identity_id, status);`,
		`CREATE TABLE static_name_reservations (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK(kind IN ('rule_template')),
			name_hmac TEXT NOT NULL,
			name_fold_hmac TEXT NOT NULL,
			source_ref TEXT NOT NULL,
			migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
			created_at INTEGER NOT NULL,
			UNIQUE(kind, name_hmac)
		);`,
		`CREATE INDEX idx_static_name_reservations_fold ON static_name_reservations(kind, name_fold_hmac);`,
		`CREATE TABLE grant_operations (
			id TEXT PRIMARY KEY,
			caller_id TEXT NOT NULL,
			idem_hash TEXT NOT NULL,
			request_hash TEXT NOT NULL,
			operation_type TEXT NOT NULL,
			identity_id TEXT REFERENCES identities(id) ON DELETE RESTRICT,
			permission TEXT NOT NULL DEFAULT '',
			enabled INTEGER CHECK(enabled IS NULL OR enabled IN (0,1)),
			expires_at INTEGER,
			changed INTEGER NOT NULL CHECK(changed IN (0,1)),
			result_revision INTEGER NOT NULL CHECK(result_revision >= 0),
			reason_code TEXT NOT NULL DEFAULT '',
			receipt_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			UNIQUE(caller_id, idem_hash)
		);`,
		`CREATE INDEX idx_grant_operations_identity_created ON grant_operations(identity_id, created_at DESC);`,
		`CREATE TABLE telegram_bot_cursors (
			bot_key_hash TEXT PRIMARY KEY,
			next_offset INTEGER NOT NULL CHECK(next_offset >= 0),
			last_update_id INTEGER NOT NULL DEFAULT 0 CHECK(last_update_id >= 0),
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE telegram_update_receipts (
			bot_key_hash TEXT NOT NULL,
			update_id INTEGER NOT NULL CHECK(update_id >= 0),
			update_kind TEXT NOT NULL,
			outcome TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY(bot_key_hash, update_id)
		);`,
		`CREATE TABLE telegram_callback_receipts (
			bot_key_hash TEXT NOT NULL,
			callback_id_hash TEXT NOT NULL,
			session_id TEXT NOT NULL DEFAULT '',
			revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
			outcome TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY(bot_key_hash, callback_id_hash)
		);`,
		`CREATE TABLE telegram_session_receipts (
			bot_key_hash TEXT NOT NULL,
			session_id TEXT NOT NULL,
			owner_id TEXT NOT NULL,
			scope_hash TEXT NOT NULL,
			revision INTEGER NOT NULL CHECK(revision >= 1),
			state TEXT NOT NULL,
			logical_key_hash TEXT NOT NULL DEFAULT '',
			delivery_status TEXT NOT NULL DEFAULT 'pending',
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			PRIMARY KEY(bot_key_hash, session_id)
		);`,
		`CREATE INDEX idx_telegram_session_receipts_owner_updated ON telegram_session_receipts(owner_id, updated_at DESC);`,
		`CREATE INDEX idx_telegram_update_receipts_bot_created ON telegram_update_receipts(bot_key_hash, created_at);`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("exec v4 ddl: %w", err)
		}
	}
	ms := appliedAt.UTC().UnixMilli()
	for v := 1; v <= 4; v++ {
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, v, ms); err != nil {
			return fmt.Errorf("record schema_migrations v%d: %w", v, err)
		}
	}
	return nil
}

func copyM06TablesIntoV4DB(ctx context.Context, dstDB *sql.DB, srcDBPath string) error {
	if _, err := dstDB.ExecContext(ctx, `ATTACH DATABASE ? AS src`, srcDBPath); err != nil {
		return fmt.Errorf("attach seed db: %w", err)
	}
	defer func() { _, _ = dstDB.ExecContext(ctx, `DETACH DATABASE src`) }()

	copyStmts := []string{
		`INSERT INTO db_metadata SELECT * FROM src.db_metadata`,
		`INSERT INTO migration_runs SELECT id, plan_id, policy_version, 4, format_version, data_key_id, index_key_id, key_check_digest, source_sha256, counts_json, receipt_json, created_at FROM src.migration_runs`,
		`INSERT INTO identities SELECT * FROM src.identities`,
		`INSERT INTO grants SELECT * FROM src.grants`,
		`INSERT INTO private_rules SELECT * FROM src.private_rules`,
		`INSERT INTO static_name_reservations SELECT * FROM src.static_name_reservations`,
		`INSERT INTO grant_operations SELECT * FROM src.grant_operations`,
	}
	for _, stmt := range copyStmts {
		if _, err := dstDB.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("copy M06 table (%s): %w", stmt, err)
		}
	}
	return nil
}
