package telegram_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

const testBotToken = "9007199254740993:AAFakeSecretToken_DoNotLeak_987654"

func newTestServerAndClient(t *testing.T, opts fakeapi.ServerOptions) (*fakeapi.Server, *telegram.HTTPClient) {
	t.Helper()
	if opts.ExpectedToken == "" {
		opts.ExpectedToken = testBotToken
	}
	if opts.Me.ID == 0 {
		opts.Me = telegram.User{
			ID:        9007199254740993,
			IsBot:     true,
			FirstName: "KoiGo Test Bot",
			Username:  "koigo_synth_bot",
		}
	}
	srv, err := fakeapi.NewServer(opts)
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Close()
	})

	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          opts.ExpectedToken,
		BaseURL:        srv.URL(),
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("telegram.NewHTTPClient: %v", err)
	}
	return srv, client
}

func assertNoSecretLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(msg, sec) {
			t.Fatalf("secret %q leaked in error string: %q", sec, msg)
		}
	}
	if u := errors.Unwrap(err); u != nil {
		umsg := u.Error()
		for _, sec := range secrets {
			if sec != "" && strings.Contains(umsg, sec) {
				t.Fatalf("secret %q leaked in unwrapped error string: %q", sec, umsg)
			}
		}
	}
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func TestLosslessInt64JSONAndMessageAccessibility(t *testing.T) {
	const (
		bigUID          int64 = 9007199254740993 // 2^53 + 1 (corrupted if decoded via float64)
		maxUID          int64 = math.MaxInt64
		supergroupID    int64 = -100900719925474
		hugeNegChatID   int64 = -9007199254740993
		bigUpdateID     int64 = 9007199254740995
		bigMessageID    int64 = 9007199254740997
		bigThreadID     int64 = 9007199254740999
		migrateToChatID int64 = -100900719925475
	)

	rawUpdate := fmt.Sprintf(`{
		"update_id": %d,
		"message": {
			"message_id": %d,
			"message_thread_id": %d,
			"is_topic_message": true,
			"date": 1733990000,
			"from": {"id": %d, "is_bot": false, "first_name": "Alice"},
			"sender_chat": {"id": %d, "type": "supergroup", "title": "Synth Group"},
			"chat": {"id": %d, "type": "supergroup", "title": "Synth Group", "is_forum": true},
			"forward_origin": {"type": "user", "date": 1733980000, "sender_user": {"id": %d, "is_bot": false, "first_name": "Orig"}},
			"forward_from": {"id": %d, "is_bot": false, "first_name": "Orig"},
			"forward_sender_name": "Hidden Sender",
			"via_bot": {"id": 900000002, "is_bot": true, "first_name": "InlineHelper"},
			"reply_to_message": {
				"message_id": 42,
				"date": 0,
				"chat": {"id": %d, "type": "supergroup"}
			},
			"text": "/speed?d=8 demo",
			"entities": [{"type": "bot_command", "offset": 0, "length": 6}],
			"caption": "cap",
			"caption_entities": [{"type": "url", "offset": 0, "length": 3}],
			"document": {"file_id": "fid_1", "file_unique_id": "fuid_1", "file_name": "nodes.yaml", "mime_type": "text/yaml", "file_size": 12345}
		}
	}`, bigUpdateID, bigMessageID, bigThreadID, bigUID, hugeNegChatID, supergroupID, maxUID, maxUID, supergroupID)

	var u telegram.Update
	if err := telegram.DecodeJSONLossless([]byte(rawUpdate), &u); err != nil {
		t.Fatalf("DecodeJSONLossless(update): %v", err)
	}

	if u.UpdateID != bigUpdateID {
		t.Fatalf("UpdateID = %d, want %d", u.UpdateID, bigUpdateID)
	}
	if u.Message == nil {
		t.Fatal("Message is nil")
	}
	if !u.Message.IsAccessible() {
		t.Fatal("expected Message.IsAccessible() == true for date > 0")
	}
	if u.Message.MessageID != bigMessageID {
		t.Fatalf("MessageID = %d, want %d", u.Message.MessageID, bigMessageID)
	}
	if u.Message.MessageThreadID != bigThreadID || !u.Message.IsTopicMessage {
		t.Fatalf("topic fields mismatch: thread=%d is_topic=%v", u.Message.MessageThreadID, u.Message.IsTopicMessage)
	}
	if u.Message.From == nil || u.Message.From.ID != bigUID {
		t.Fatalf("From.ID = %v, want %d", u.Message.From, bigUID)
	}
	if u.Message.Chat.ID != supergroupID {
		t.Fatalf("Chat.ID = %d, want %d", u.Message.Chat.ID, supergroupID)
	}
	if u.Message.SenderChat == nil || u.Message.SenderChat.ID != hugeNegChatID {
		t.Fatalf("SenderChat.ID = %v, want %d", u.Message.SenderChat, hugeNegChatID)
	}
	if u.Message.ForwardFrom == nil || u.Message.ForwardFrom.ID != maxUID {
		t.Fatalf("ForwardFrom.ID = %v, want %d", u.Message.ForwardFrom, maxUID)
	}
	if len(u.Message.ForwardOrigin) == 0 || u.Message.ForwardSenderName != "Hidden Sender" {
		t.Fatalf("forward fields missing: origin=%q sender=%q", string(u.Message.ForwardOrigin), u.Message.ForwardSenderName)
	}
	if u.Message.ViaBot == nil || !u.Message.ViaBot.IsBot {
		t.Fatalf("ViaBot mismatch: %+v", u.Message.ViaBot)
	}
	if u.Message.ReplyToMessage == nil || u.Message.ReplyToMessage.IsAccessible() {
		t.Fatalf("expected ReplyToMessage with date==0 to be inaccessible")
	}
	var nilMsg *telegram.Message
	if nilMsg.IsAccessible() {
		t.Fatal("nil Message must not be accessible")
	}
	if u.Message.Document == nil || u.Message.Document.FileID != "fid_1" || u.Message.Document.FileSize != 12345 {
		t.Fatalf("Document mismatch: %+v", u.Message.Document)
	}

	rawCB := fmt.Sprintf(`{
		"update_id": 100,
		"callback_query": {
			"id": "cbq_1",
			"from": {"id": %d, "is_bot": false, "first_name": "Bob"},
			"inline_message_id": "inline_123",
			"data": "tok_abc"
		}
	}`, bigUID)
	var cbUpdate telegram.Update
	if err := telegram.DecodeJSONLossless([]byte(rawCB), &cbUpdate); err != nil {
		t.Fatalf("DecodeJSONLossless(callback): %v", err)
	}
	if cbUpdate.CallbackQuery == nil || cbUpdate.CallbackQuery.From == nil || cbUpdate.CallbackQuery.From.ID != bigUID || cbUpdate.CallbackQuery.InlineMessageID != "inline_123" {
		t.Fatalf("CallbackQuery mismatch: %+v", cbUpdate.CallbackQuery)
	}

	rawParams := fmt.Sprintf(`{"migrate_to_chat_id": %d, "retry_after": 9}`, migrateToChatID)
	var rp telegram.ResponseParameters
	if err := telegram.DecodeJSONLossless([]byte(rawParams), &rp); err != nil {
		t.Fatalf("DecodeJSONLossless(ResponseParameters): %v", err)
	}
	if rp.MigrateToChatID != migrateToChatID || rp.RetryAfter != 9 {
		t.Fatalf("ResponseParameters mismatch: %+v", rp)
	}
}

func TestGetMeAndGetWebhookInfoAndUnauthorized(t *testing.T) {
	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{
		Me: telegram.User{
			ID:        9007199254740993,
			IsBot:     true,
			FirstName: "SynthBot",
			Username:  "synth_test_bot",
		},
		Webhook: telegram.WebhookInfo{
			URL:                "https://legacy.example.invalid/webhook",
			PendingUpdateCount: 3,
		},
	})

	ctx := context.Background()
	me, err := client.GetMe(ctx)
	if err != nil {
		t.Fatalf("GetMe: %v", err)
	}
	if me.ID != 9007199254740993 || !me.IsBot || me.Username != "synth_test_bot" {
		t.Fatalf("unexpected GetMe result: %+v", me)
	}

	wh, err := client.GetWebhookInfo(ctx)
	if err != nil {
		t.Fatalf("GetWebhookInfo: %v", err)
	}
	if wh.URL != "https://legacy.example.invalid/webhook" || wh.PendingUpdateCount != 3 {
		t.Fatalf("unexpected GetWebhookInfo result: %+v", wh)
	}

	// Wrong token must return ErrUnauthorized (401) and NEVER leak the wrong token.
	wrongToken := "111111:WrongSuperSecretToken_XYZ"
	badClient, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:   wrongToken,
		BaseURL: srv.URL(),
	})
	if err != nil {
		t.Fatalf("NewHTTPClient(bad): %v", err)
	}
	_, err = badClient.GetMe(ctx)
	if !errors.Is(err, telegram.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
	var apiErr *telegram.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 401 || apiErr.ErrorCode != 401 {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	assertNoSecretLeak(t, err, wrongToken, "WrongSuperSecretToken_XYZ")

	audit := srv.Audit()
	if audit.GetMeCalls != 1 || audit.GetWebhookInfoCalls != 1 || audit.UnauthorizedCalls != 1 {
		t.Fatalf("unexpected audit counts: %+v", audit)
	}
}

func TestGetUpdatesGuardsFaultsAndCancellation(t *testing.T) {
	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{})
	ctx := context.Background()

	// 1. Negative offset MUST be rejected locally without hitting the server.
	if _, err := client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: -1}); !errors.Is(err, telegram.ErrNegativeOffsetForbidden) {
		t.Fatalf("expected ErrNegativeOffsetForbidden, got %v", err)
	}
	if got := srv.Audit().GetUpdatesCalls; got != 0 {
		t.Fatalf("negative offset should not reach server, got %d calls", got)
	}

	// Verify fakeapi itself also tracks direct negative offset attempts.
	negReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/bot%s/getUpdates", srv.URL(), testBotToken), bytes.NewBufferString(`{"offset":-5}`))
	negResp, err := http.DefaultClient.Do(negReq)
	if err != nil {
		t.Fatalf("raw negative offset request: %v", err)
	}
	_ = negResp.Body.Close()
	if negResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for raw negative offset, got %d", negResp.StatusCode)
	}
	if srv.Audit().NegativeOffsetCalls != 1 {
		t.Fatalf("expected NegativeOffsetCalls=1, got %d", srv.Audit().NegativeOffsetCalls)
	}

	// 2. Normal batch with >2^53 UID and negative supergroup ID + default AllowedUpdates.
	srv.EnqueueUpdates(telegram.Update{
		UpdateID: 1001,
		Message: &telegram.Message{
			MessageID: 55,
			Date:      1733990001,
			From:      &telegram.User{ID: 9007199254740993, FirstName: "U1"},
			Chat:      telegram.Chat{ID: -100900719925474, Type: "supergroup"},
			Text:      "/id",
		},
	})
	// Empty batch
	srv.EnqueueUpdates()
	// Duplicate + skipped + re-randomized IDs
	srv.EnqueueUpdates(
		telegram.Update{UpdateID: 1001},
		telegram.Update{UpdateID: 1005},
		telegram.Update{UpdateID: 42},
	)

	batch1, err := client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 0, Timeout: 1})
	if err != nil {
		t.Fatalf("GetUpdates batch1: %v", err)
	}
	if len(batch1) != 1 || batch1[0].Message.From.ID != 9007199254740993 || batch1[0].Message.Chat.ID != -100900719925474 {
		t.Fatalf("unexpected batch1: %+v", batch1)
	}

	// Verify AllowedUpdates defaulted to ["message", "callback_query"].
	payloads := srv.Audit().GetUpdatesPayloads
	lastP := payloads[len(payloads)-1]
	if len(lastP.AllowedUpdates) != 2 || lastP.AllowedUpdates[0] != "message" || lastP.AllowedUpdates[1] != "callback_query" {
		t.Fatalf("unexpected default AllowedUpdates: %+v", lastP.AllowedUpdates)
	}

	batchEmpty, err := client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 1002})
	if err != nil {
		t.Fatalf("GetUpdates empty batch: %v", err)
	}
	if len(batchEmpty) != 0 {
		t.Fatalf("expected empty batch, got %d updates", len(batchEmpty))
	}

	batchWeirdIDs, err := client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 1002})
	if err != nil {
		t.Fatalf("GetUpdates dup/skipped/rerandomized batch: %v", err)
	}
	if len(batchWeirdIDs) != 3 || batchWeirdIDs[0].UpdateID != 1001 || batchWeirdIDs[1].UpdateID != 1005 || batchWeirdIDs[2].UpdateID != 42 {
		t.Fatalf("unexpected batchWeirdIDs: %+v", batchWeirdIDs)
	}

	// 3. HTTP 200 with ok=false MUST return *APIError!
	srv.EnqueueGetUpdatesFault(fakeapi.FaultOKFalse200(400, "Bad Request: simulated ok=false on 200"))
	_, err = client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 43})
	var apiErr *telegram.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 200 || apiErr.ErrorCode != 400 {
		t.Fatalf("expected *APIError(http=200, code=400), got %v", err)
	}

	// 4. 409 polling conflict
	srv.EnqueueGetUpdatesFault(fakeapi.FaultConflict(""))
	_, err = client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 43})
	if !errors.Is(err, telegram.ErrPollingConflict) {
		t.Fatalf("expected ErrPollingConflict, got %v", err)
	}

	// 5. 429 rate limit with retry_after
	srv.EnqueueGetUpdatesFault(fakeapi.FaultRateLimit(7))
	_, err = client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 43})
	if !errors.Is(err, telegram.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 7*time.Second {
		t.Fatalf("expected RetryAfter=7s, got %+v", apiErr)
	}

	// 6. 502 non-JSON Bad Gateway
	srv.EnqueueGetUpdatesFault(fakeapi.FaultBadGateway())
	_, err = client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 43})
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 502 {
		t.Fatalf("expected *APIError(http=502), got %v", err)
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")

	// 7. Dropped connection
	srv.EnqueueGetUpdatesFault(fakeapi.FaultDropConnection())
	_, err = client.GetUpdates(ctx, telegram.GetUpdatesParams{Offset: 43})
	if err == nil {
		t.Fatal("expected error on dropped connection")
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")

	// 8. Blocking long-poll MUST cancel immediately via ctx without leaking token!
	srv.EnqueueGetUpdatesResponse(fakeapi.GetUpdatesResponse{BlockUntilCtx: true})
	pollCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = client.GetUpdates(pollCtx, telegram.GetUpdatesParams{Offset: 43, Timeout: 25})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on cancelled long-poll, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("long-poll cancellation took too long: %s", elapsed)
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")
}

func TestBlockWhenEmptyWakesOnEnqueue(t *testing.T) {
	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{
		BlockWhenEmpty: true,
	})

	done := make(chan []telegram.Update, 1)
	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		updates, err := client.GetUpdates(ctx, telegram.GetUpdatesParams{Timeout: 10})
		if err != nil {
			errCh <- err
			return
		}
		done <- updates
	}()

	// Wait until the poll reaches the server, then enqueue an update.
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := srv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
		return a.GetUpdatesCalls >= 1
	}); err != nil {
		t.Fatalf("WaitForAudit: %v", err)
	}

	srv.EnqueueUpdates(telegram.Update{UpdateID: 777})

	select {
	case err := <-errCh:
		t.Fatalf("GetUpdates failed: %v", err)
	case updates := <-done:
		if len(updates) != 1 || updates[0].UpdateID != 777 {
			t.Fatalf("unexpected updates: %+v", updates)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for long-poll wakeup")
	}
}

func TestTokenProxyRedactionAndNoProxyInheritance(t *testing.T) {
	// Even if process env has broken HTTP_PROXY/HTTPS_PROXY, empty HTTPProxy must NOT inherit them.
	t.Setenv("HTTP_PROXY", "http://envuser:EnvSecretPass@127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://envuser:EnvSecretPass@127.0.0.1:1")

	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{})
	if _, err := client.GetMe(context.Background()); err != nil {
		t.Fatalf("client with empty HTTPProxy should ignore env HTTP_PROXY, got error: %v", err)
	}

	// Formatting ClientOptions and HTTPClient must never expose secrets.
	proxyURL := "http://proxyuser:SuperSecretProxyPass99@127.0.0.1:1"
	opts := telegram.ClientOptions{
		Token:          testBotToken,
		BaseURL:        srv.URL(),
		HTTPProxy:      proxyURL,
		RequestTimeout: 2 * time.Second,
	}
	proxyClient, err := telegram.NewHTTPClient(opts)
	if err != nil {
		t.Fatalf("NewHTTPClient with proxy: %v", err)
	}
	formatted := fmt.Sprintf("%v %#v %v %#v", opts, opts, proxyClient, proxyClient)
	for _, secret := range []string{testBotToken, "AAFakeSecretToken_DoNotLeak_987654", "SuperSecretProxyPass99", "proxyuser:SuperSecretProxyPass99"} {
		if strings.Contains(formatted, secret) {
			t.Fatalf("secret %q leaked in String/GoString output: %s", secret, formatted)
		}
	}

	// Transport error via unreachable proxy must redact both bot token AND proxy credentials.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = proxyClient.GetMe(ctx)
	if err == nil {
		t.Fatal("expected proxy dial error")
	}
	assertNoSecretLeak(t, err,
		testBotToken,
		"AAFakeSecretToken_DoNotLeak_987654",
		"SuperSecretProxyPass99",
		"proxyuser:SuperSecretProxyPass99",
	)

	// Invalid proxy URL must not echo proxy credentials.
	_, err = telegram.NewHTTPClient(telegram.ClientOptions{
		Token:     testBotToken,
		HTTPProxy: "socks5://baduser:BadProxySecret@127.0.0.1:1080",
	})
	if !errors.Is(err, telegram.ErrInvalidProxy) {
		t.Fatalf("expected ErrInvalidProxy, got %v", err)
	}
	assertNoSecretLeak(t, err, "BadProxySecret", "baduser", testBotToken)

	// Even if a buggy API response echoes the token in description, APIError must redact it.
	srv.EnqueueGetMeFault(fakeapi.Fault{
		HTTPStatus:  500,
		ErrorCode:   500,
		Description: fmt.Sprintf("upstream error on /bot%s/getMe with token %s", testBotToken, testBotToken),
	})
	_, err = client.GetMe(context.Background())
	if err == nil {
		t.Fatal("expected fault error")
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")
}

func TestSendEditAndAnswerValidationAndFaults(t *testing.T) {
	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{
		AutoDetectNotModified: true,
	})
	ctx := context.Background()

	// SendMessage pre-send validation guards
	if _, err := client.SendMessage(ctx, telegram.SendMessageParams{ChatID: 123, Text: ""}); !errors.Is(err, telegram.ErrInvalidMessageText) {
		t.Fatalf("empty text: want ErrInvalidMessageText, got %v", err)
	}
	if _, err := client.SendMessage(ctx, telegram.SendMessageParams{ChatID: 123, Text: strings.Repeat("中", telegram.MaxMessageTextRunes+1)}); !errors.Is(err, telegram.ErrInvalidMessageText) {
		t.Fatalf("4097 runes: want ErrInvalidMessageText, got %v", err)
	}
	if _, err := client.SendMessage(ctx, telegram.SendMessageParams{
		ChatID: 123,
		Text:   "ok",
		ReplyMarkup: &telegram.InlineKeyboardMarkup{
			InlineKeyboard: [][]telegram.InlineKeyboardButton{{{Text: "too long", CallbackData: strings.Repeat("a", 65)}}},
		},
	}); !errors.Is(err, telegram.ErrInvalidCallbackData) {
		t.Fatalf("65-byte callback_data: want ErrInvalidCallbackData, got %v", err)
	}
	// 22 CJK runes = 66 UTF-8 bytes (> 64 bytes!) must be rejected.
	if _, err := client.SendMessage(ctx, telegram.SendMessageParams{
		ChatID: 123,
		Text:   "ok",
		ReplyMarkup: &telegram.InlineKeyboardMarkup{
			InlineKeyboard: [][]telegram.InlineKeyboardButton{{{Text: "cjk bytes", CallbackData: strings.Repeat("测", 22)}}},
		},
	}); !errors.Is(err, telegram.ErrInvalidCallbackData) {
		t.Fatalf("66-byte CJK callback_data: want ErrInvalidCallbackData, got %v", err)
	}
	// Empty callback_data without URL must be rejected.
	if _, err := client.SendMessage(ctx, telegram.SendMessageParams{
		ChatID: 123,
		Text:   "ok",
		ReplyMarkup: &telegram.InlineKeyboardMarkup{
			InlineKeyboard: [][]telegram.InlineKeyboardButton{{{Text: "empty"}}},
		},
	}); !errors.Is(err, telegram.ErrInvalidCallbackData) {
		t.Fatalf("empty callback_data: want ErrInvalidCallbackData, got %v", err)
	}
	if srv.Audit().SendMessageCalls != 0 {
		t.Fatalf("rejected SendMessage calls must not hit server, got %d", srv.Audit().SendMessageCalls)
	}

	// Valid SendMessage: exact 4096 runes, exact 64-byte callback_data, default plain text & disabled link preview.
	exact64 := strings.Repeat("k", 64)
	sent, err := client.SendMessage(ctx, telegram.SendMessageParams{
		ChatID:          -100900719925474,
		MessageThreadID: 88,
		Text:            strings.Repeat("测", telegram.MaxMessageTextRunes),
		ProtectContent:  true,
		ReplyMarkup: &telegram.InlineKeyboardMarkup{
			InlineKeyboard: [][]telegram.InlineKeyboardButton{
				{
					{Text: "Confirm", CallbackData: exact64},
					{Text: "Docs", URL: "https://example.invalid/docs"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("valid SendMessage failed: %v", err)
	}
	if sent.MessageID <= 0 || sent.Chat.ID != -100900719925474 || sent.MessageThreadID != 88 || !sent.ProtectContent {
		t.Fatalf("unexpected sent message: %+v", sent)
	}
	audit := srv.Audit()
	if len(audit.SentMessages) != 1 {
		t.Fatalf("expected 1 recorded sent message, got %d", len(audit.SentMessages))
	}
	sentParams := audit.SentMessages[0].Params
	if sentParams.ParseMode != "" {
		t.Fatalf("expected plain text default ParseMode == \"\", got %q", sentParams.ParseMode)
	}
	if sentParams.LinkPreviewOptions == nil || !sentParams.LinkPreviewOptions.IsDisabled {
		t.Fatalf("expected LinkPreviewOptions.IsDisabled == true by default, got %+v", sentParams.LinkPreviewOptions)
	}
	if audit.MaxCallbackDataBytes != 64 {
		t.Fatalf("expected MaxCallbackDataBytes=64, got %d", audit.MaxCallbackDataBytes)
	}

	// EditMessageText pre-send guards
	if _, err := client.EditMessageText(ctx, telegram.EditMessageTextParams{
		ChatID:    -100900719925474,
		MessageID: sent.MessageID,
		Text:      "edited",
		ReplyMarkup: &telegram.InlineKeyboardMarkup{
			InlineKeyboard: [][]telegram.InlineKeyboardButton{{{Text: "bad", CallbackData: strings.Repeat("x", 65)}}},
		},
	}); !errors.Is(err, telegram.ErrInvalidCallbackData) {
		t.Fatalf("EditMessageText 65-byte callback_data: want ErrInvalidCallbackData, got %v", err)
	}

	// EditMessageText normal edit
	edited, err := client.EditMessageText(ctx, telegram.EditMessageTextParams{
		ChatID:    -100900719925474,
		MessageID: sent.MessageID,
		Text:      "updated panel v2",
	})
	if err != nil {
		t.Fatalf("EditMessageText v2: %v", err)
	}
	if edited.Text != "updated panel v2" {
		t.Fatalf("unexpected edited text: %q", edited.Text)
	}

	// Identical edit triggers AutoDetectNotModified -> ErrMessageNotModified & IsMessageNotModifiedError
	_, err = client.EditMessageText(ctx, telegram.EditMessageTextParams{
		ChatID:    -100900719925474,
		MessageID: sent.MessageID,
		Text:      "updated panel v2",
	})
	if !telegram.IsMessageNotModifiedError(err) || !errors.Is(err, telegram.ErrMessageNotModified) {
		t.Fatalf("expected ErrMessageNotModified on identical edit, got %v", err)
	}

	// Explicit fault injections on EditMessageText: 403 and 429
	srv.EnqueueEditMessageTextFault(fakeapi.FaultForbidden(""))
	_, err = client.EditMessageText(ctx, telegram.EditMessageTextParams{
		ChatID:    -100900719925474,
		MessageID: sent.MessageID,
		Text:      "v3",
	})
	if !errors.Is(err, telegram.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}

	srv.EnqueueEditMessageTextFault(fakeapi.FaultRateLimit(4))
	_, err = client.EditMessageText(ctx, telegram.EditMessageTextParams{
		ChatID:    -100900719925474,
		MessageID: sent.MessageID,
		Text:      "v4",
	})
	var apiErr *telegram.APIError
	if !errors.Is(err, telegram.ErrRateLimited) || !errors.As(err, &apiErr) || apiErr.RetryAfter != 4*time.Second {
		t.Fatalf("expected ErrRateLimited with 4s RetryAfter, got %v", err)
	}

	// AnswerCallbackQuery validation & success
	if err := client.AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryParams{
		CallbackQueryID: "",
		Text:            "hi",
	}); !errors.Is(err, telegram.ErrInvalidCallbackAnswer) {
		t.Fatalf("empty callback_query_id: want ErrInvalidCallbackAnswer, got %v", err)
	}
	if err := client.AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryParams{
		CallbackQueryID: "cbq_overlong",
		Text:            strings.Repeat("🚀", telegram.MaxCallbackAnswerRunes+1),
	}); !errors.Is(err, telegram.ErrInvalidCallbackAnswer) {
		t.Fatalf("201-rune callback answer: want ErrInvalidCallbackAnswer, got %v", err)
	}

	// Exact 200 runes succeeds with CacheTime=0 and ShowAlert=true.
	exact200 := strings.Repeat("中", telegram.MaxCallbackAnswerRunes)
	if err := client.AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryParams{
		CallbackQueryID: "cbq_ok",
		Text:            exact200,
		ShowAlert:       true,
		CacheTime:       0,
	}); err != nil {
		t.Fatalf("valid AnswerCallbackQuery failed: %v", err)
	}

	// Fault injection on SendMessage dropped response
	srv.EnqueueSendMessageFault(fakeapi.FaultDropConnection())
	_, err = client.SendMessage(ctx, telegram.SendMessageParams{ChatID: 123, Text: "dropped"})
	if err == nil {
		t.Fatal("expected error on dropped SendMessage response")
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")

	// Check audit log totals
	finalAudit := srv.Audit()
	if finalAudit.SendMessageCalls != 2 || finalAudit.EditMessageTextCalls != 4 || finalAudit.AnswerCallbackCalls != 1 {
		t.Fatalf("unexpected final audit counts: send=%d edit=%d answer=%d",
			finalAudit.SendMessageCalls, finalAudit.EditMessageTextCalls, finalAudit.AnswerCallbackCalls)
	}
	if finalAudit.AnsweredCallbacks[0].Params.CacheTime != 0 || !finalAudit.AnsweredCallbacks[0].Params.ShowAlert {
		t.Fatalf("unexpected recorded answer callback: %+v", finalAudit.AnsweredCallbacks[0])
	}
}

func TestFakeAPIForbiddenMethodsAudit(t *testing.T) {
	srv, _ := newTestServerAndClient(t, fakeapi.ServerOptions{})

	forbidden := []string{
		"deleteWebhook",
		"setWebhook",
		"setMyCommands",
		"getFile",
		"sendPhoto",
		"sendDocument",
		"sendInvoice",
	}

	for _, method := range forbidden {
		endpoint := fmt.Sprintf("%s/bot%s/%s", srv.URL(), testBotToken, method)
		resp, err := http.Post(endpoint, "application/json", bytes.NewBufferString(`{}`))
		if err != nil {
			t.Fatalf("POST %s: %v", method, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status=%d, want 403", method, resp.StatusCode)
		}
		if !strings.Contains(string(body), `"ok":false`) {
			t.Fatalf("%s: expected ok=false envelope, got %s", method, string(body))
		}
	}

	audit := srv.Audit()
	if audit.ForbiddenCalls != len(forbidden) {
		t.Fatalf("ForbiddenCalls = %d, want %d", audit.ForbiddenCalls, len(forbidden))
	}
	if len(audit.ForbiddenMethods) != len(forbidden) {
		t.Fatalf("ForbiddenMethods = %v, want %v", audit.ForbiddenMethods, forbidden)
	}
	for i, m := range forbidden {
		if audit.ForbiddenMethods[i] != m {
			t.Fatalf("ForbiddenMethods[%d] = %q, want %q", i, audit.ForbiddenMethods[i], m)
		}
	}
}

func TestUTF16EntitySlicingAndLeadingCommandExtraction(t *testing.T) {
	t.Run("SliceUTF16 with ASCII CJK and 4-byte emoji surrogate pairs", func(t *testing.T) {
		// "测" (1 UTF-16, 3 UTF-8), "🚀" (2 UTF-16, 4 UTF-8), "🇭🇰" (4 UTF-16, 8 UTF-8), "hi" (2 UTF-16, 2 UTF-8)
		s := "测🚀🇭🇰hi"
		got, ok := telegram.SliceUTF16(s, 1, 2)
		if !ok || got != "🚀" {
			t.Fatalf("SliceUTF16(1,2) = (%q, %v), want (\"🚀\", true)", got, ok)
		}
		got, ok = telegram.SliceUTF16(s, 3, 4)
		if !ok || got != "🇭🇰" {
			t.Fatalf("SliceUTF16(3,4) = (%q, %v), want (\"🇭🇰\", true)", got, ok)
		}
		got, ok = telegram.SliceUTF16(s, 7, 2)
		if !ok || got != "hi" {
			t.Fatalf("SliceUTF16(7,2) = (%q, %v), want (\"hi\", true)", got, ok)
		}
		// Splitting inside surrogate pair must fail safely without corrupting UTF-8.
		if _, ok := telegram.SliceUTF16(s, 2, 1); ok {
			t.Fatal("expected mid-surrogate start offset to fail")
		}
		if _, ok := telegram.SliceUTF16(s, 1, 1); ok {
			t.Fatal("expected mid-surrogate end offset to fail")
		}
		if _, ok := telegram.SliceUTF16(s, 0, 100); ok {
			t.Fatal("expected out-of-bounds range to fail")
		}
	})

	t.Run("ExtractLeadingCommand preserves Koipy query and trailing URL queries verbatim", func(t *testing.T) {
		urlArg := "https://sub.example.com/api?token=abc&flag=1&x=香港"
		text := "/speed?d=8&s=east " + urlArg + " 香港|🚀 试用|过期"
		urlOffset := utf16Len("/speed?d=8&s=east ")
		entities := []telegram.MessageEntity{
			{Type: "bot_command", Offset: 0, Length: utf16Len("/speed")}, // Telegram stops before '?query'
			{Type: "url", Offset: urlOffset, Length: utf16Len(urlArg)},
		}

		ext, ok := telegram.ExtractLeadingCommand(text, entities)
		if !ok {
			t.Fatal("expected ok=true")
		}
		if !ext.FromEntity || ext.EntityText != "/speed" {
			t.Fatalf("unexpected entity info: from=%v text=%q", ext.FromEntity, ext.EntityText)
		}
		if ext.HeadToken != "/speed?d=8&s=east" || ext.Head.Name != "speed" || ext.Head.NormName != "speed" {
			t.Fatalf("unexpected Head: %+v", ext.Head)
		}
		if !ext.Head.HasQuery || ext.Head.QuerySuffix != "?d=8&s=east" || ext.Head.HasTargetBot || ext.Head.HasTargetWithQuery {
			t.Fatalf("unexpected Head flags: %+v", ext.Head)
		}
		if ext.RawText != text {
			t.Fatalf("RawText mutated: got %q, want %q", ext.RawText, text)
		}
		if len(ext.PositionalArgs) != 3 || ext.PositionalArgs[0] != urlArg || ext.PositionalArgs[1] != "香港|🚀" || ext.PositionalArgs[2] != "试用|过期" {
			t.Fatalf("PositionalArgs mismatch: %#v", ext.PositionalArgs)
		}
	})

	t.Run("Preserve @bot?query without mis-splitting so M09 rejects cleanly", func(t *testing.T) {
		text := "/Speed@koigo_synth_bot?d=8&s=east demo"
		entities := []telegram.MessageEntity{
			{Type: "bot_command", Offset: 0, Length: utf16Len("/Speed@koigo_synth_bot")},
		}
		ext, ok := telegram.ExtractLeadingCommand(text, entities)
		if !ok {
			t.Fatal("expected ok=true")
		}
		if ext.Head.Name != "Speed" || ext.Head.NormName != "speed" || ext.Head.TargetBot != "koigo_synth_bot" {
			t.Fatalf("unexpected Head: %+v", ext.Head)
		}
		if !ext.Head.HasTargetBot || !ext.Head.HasQuery || !ext.Head.HasTargetWithQuery || ext.Head.QuerySuffix != "?d=8&s=east" {
			t.Fatalf("expected HasTargetWithQuery=true, got %+v", ext.Head)
		}

		// Feed RawText directly into M09 parser to confirm clean rejection without mis-splitting.
		parsed := command.ParseCommandText(ext.RawText, "koigo_synth_bot")
		if parsed.ParseErrorCode != "command_bot_mention_with_query_unsupported" {
			t.Fatalf("expected M09 rejection command_bot_mention_with_query_unsupported, got %+v", parsed)
		}
	})

	t.Run("ParseCommandHead does not confuse @ inside query with @bot", func(t *testing.T) {
		h := telegram.ParseCommandHead("/speed?include=user@domain")
		if h.Name != "speed" || h.HasTargetBot || !h.HasQuery || h.HasTargetWithQuery || h.QuerySuffix != "?include=user@domain" {
			t.Fatalf("unexpected ParseCommandHead result: %+v", h)
		}
	})

	t.Run("Mid-message commands and leading spaces and code blocks are ignored", func(t *testing.T) {
		cases := []struct {
			name     string
			text     string
			entities []telegram.MessageEntity
		}{
			{
				name:     "ASCII mid-message with entity",
				text:     "please run /speed demo",
				entities: []telegram.MessageEntity{{Type: "bot_command", Offset: utf16Len("please run "), Length: 6}},
			},
			{
				name:     "CJK mid-message with entity",
				text:     "帮我看看 /speed?d=8 demo",
				entities: []telegram.MessageEntity{{Type: "bot_command", Offset: utf16Len("帮我看看 "), Length: 6}},
			},
			{
				name:     "4-byte emoji mid-message with UTF-16 entity",
				text:     "🚀测速 /speed demo",
				entities: []telegram.MessageEntity{{Type: "bot_command", Offset: utf16Len("🚀测速 "), Length: 6}},
			},
			{
				name:     "leading space with entity at offset 1",
				text:     " /speed",
				entities: []telegram.MessageEntity{{Type: "bot_command", Offset: 1, Length: 6}},
			},
			{
				name:     "leading space fallback without entities",
				text:     " /speed",
				entities: nil,
			},
			{
				name:     "mid-message fallback without entities",
				text:     "普通对话包含 /speed 命令",
				entities: nil,
			},
			{
				name:     "code entity instead of bot_command",
				text:     "/speed",
				entities: []telegram.MessageEntity{{Type: "code", Offset: 0, Length: 6}},
			},
			{
				name:     "bare slash",
				text:     "/ demo",
				entities: nil,
			},
		}
		for _, tc := range cases {
			if ext, ok := telegram.ExtractLeadingCommand(tc.text, tc.entities); ok {
				t.Errorf("%s: expected ok=false, got %+v", tc.name, ext)
			}
		}
	})

	t.Run("Fallback extraction when entities are omitted", func(t *testing.T) {
		text := "/ping?s=east probe https://example.com/s?a=1&b=2"
		ext, ok := telegram.ExtractLeadingCommand(text, nil)
		if !ok || ext.FromEntity {
			t.Fatalf("expected fallback ok=true, got (%+v, %v)", ext, ok)
		}
		if ext.Head.NormName != "ping" || ext.Head.QuerySuffix != "?s=east" || len(ext.PositionalArgs) != 2 || ext.PositionalArgs[1] != "https://example.com/s?a=1&b=2" {
			t.Fatalf("unexpected fallback extraction: %+v", ext)
		}
	})

	t.Run("ExtractReplyURLs UTF-16 entity slicing and whitespace fallback", func(t *testing.T) {
		prefix := "节点🚀订阅🇭🇰："
		url1 := "https://sub.example.com/api?token=abc&flag=1&tag=香港"
		mid := " 备用🎉 "
		url2 := "http://plain.example.com/raw?a=1&b=2"
		text := prefix + url1 + mid + url2 + " 完成"

		entities := []telegram.MessageEntity{
			{Type: "url", Offset: utf16Len(prefix), Length: utf16Len(url1)},
			{Type: "url", Offset: utf16Len(prefix + url1 + mid), Length: utf16Len(url2)},
			{Type: "text_link", Offset: 0, Length: 2, URL: "https://link.example.com/sub?id=9"},
			// Duplicate should be deduplicated cleanly.
			{Type: "url", Offset: utf16Len(prefix), Length: utf16Len(url1)},
		}

		got := telegram.ExtractReplyURLs(text, entities)
		want := []string{url1, url2, "https://link.example.com/sub?id=9"}
		if len(got) != len(want) {
			t.Fatalf("ExtractReplyURLs(entities) = %#v, want %#v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("ExtractReplyURLs[%d] = %q, want %q", i, got[i], want[i])
			}
		}

		// Whitespace fallback when entities are omitted.
		fallbackText := "请测这个 (https://sub.example.com/v1?a=1&b=2==) 和 https://sub.example.com/v1?a=1&b=2== 以及 `http://insecure.example.com/x?q=1`。"
		gotFallback := telegram.ExtractReplyURLs(fallbackText, nil)
		wantFallback := []string{
			"https://sub.example.com/v1?a=1&b=2==",
			"http://insecure.example.com/x?q=1",
		}
		if len(gotFallback) != len(wantFallback) {
			t.Fatalf("ExtractReplyURLs(fallback) = %#v, want %#v", gotFallback, wantFallback)
		}
		for i := range wantFallback {
			if gotFallback[i] != wantFallback[i] {
				t.Fatalf("ExtractReplyURLs(fallback)[%d] = %q, want %q", i, gotFallback[i], wantFallback[i])
			}
		}
	})
}

func TestClientValidationAndConcurrentAuditSafety(t *testing.T) {
	if _, err := telegram.NewHTTPClient(telegram.ClientOptions{Token: ""}); !errors.Is(err, telegram.ErrInvalidToken) {
		t.Fatalf("empty token: want ErrInvalidToken, got %v", err)
	}
	if _, err := telegram.NewHTTPClient(telegram.ClientOptions{Token: "123:abc/def"}); !errors.Is(err, telegram.ErrInvalidToken) {
		t.Fatalf("slash in token: want ErrInvalidToken, got %v", err)
	}
	if _, err := telegram.NewHTTPClient(telegram.ClientOptions{Token: testBotToken, BaseURL: "ftp://api.telegram.org"}); !errors.Is(err, telegram.ErrInvalidBaseURL) {
		t.Fatalf("ftp base URL: want ErrInvalidBaseURL, got %v", err)
	}
	if _, err := telegram.NewHTTPClient(telegram.ClientOptions{Token: testBotToken, BaseURL: "https://u:p@api.telegram.org"}); !errors.Is(err, telegram.ErrInvalidBaseURL) {
		t.Fatalf("userinfo base URL: want ErrInvalidBaseURL, got %v", err)
	}

	srv, client := newTestServerAndClient(t, fakeapi.ServerOptions{})
	ctx := context.Background()

	// AnswerCallbackQuery 429 & 403 faults
	srv.EnqueueAnswerCallbackFault(fakeapi.FaultRateLimit(3))
	err := client.AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryParams{CallbackQueryID: "cb1", Text: "wait"})
	var apiErr *telegram.APIError
	if !errors.Is(err, telegram.ErrRateLimited) || !errors.As(err, &apiErr) || apiErr.RetryAfter != 3*time.Second {
		t.Fatalf("AnswerCallbackQuery 429: got %v", err)
	}
	srv.EnqueueAnswerCallbackFault(fakeapi.FaultForbidden(""))
	if err := client.AnswerCallbackQuery(ctx, telegram.AnswerCallbackQueryParams{CallbackQueryID: "cb2"}); !errors.Is(err, telegram.ErrForbidden) {
		t.Fatalf("AnswerCallbackQuery 403: got %v", err)
	}

	// Concurrent requests + Audit snapshots must be race-free.
	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.SendMessage(ctx, telegram.SendMessageParams{
				ChatID: 9007199254740993,
				Text:   fmt.Sprintf("msg-%d", i),
				ReplyMarkup: &telegram.InlineKeyboardMarkup{
					InlineKeyboard: [][]telegram.InlineKeyboardButton{{{Text: "OK", CallbackData: fmt.Sprintf("cb:%d", i)}}},
				},
			}); err != nil {
				errCh <- err
			}
			_ = srv.Audit()
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SendMessage error: %v", err)
	}
	if got := srv.Audit().SendMessageCalls; got != workers {
		t.Fatalf("SendMessageCalls = %d, want %d", got, workers)
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true,"result":{"id":1,"is_bot":true,"first_name":"evil"}}`)
	}))
	defer redirectTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          testBotToken,
		BaseURL:        redirector.URL,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	_, err = client.GetMe(context.Background())
	if err == nil {
		t.Fatal("expected error on HTTP 302 redirect")
	}
	var apiErr *telegram.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusFound || apiErr.ErrorCode != http.StatusFound {
		t.Fatalf("expected *APIError(http=302, code=302), got %v", err)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target must never be followed, got %d requests", hits)
	}
	assertNoSecretLeak(t, err, testBotToken, "AAFakeSecretToken_DoNotLeak_987654")
}

func TestFakeAPICloseUnderConcurrentRequests(t *testing.T) {
	srv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken:  testBotToken,
		BlockWhenEmpty: true,
		Me: telegram.User{
			ID:        9007199254740993,
			IsBot:     true,
			FirstName: "ShutdownBot",
			Username:  "shutdown_bot",
		},
	})
	if err != nil {
		t.Fatalf("fakeapi.NewServer: %v", err)
	}
	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          testBotToken,
		BaseURL:        srv.URL(),
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	var wg sync.WaitGroup
	// Active blocking poller + concurrent RPC callers racing against Close().
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = client.GetUpdates(context.Background(), telegram.GetUpdatesParams{Timeout: 10})
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if _, err := client.GetMe(context.Background()); err != nil {
					return
				}
			}
		}()
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = srv.WaitForAudit(waitCtx, func(a fakeapi.AuditSnapshot) bool {
		return a.GetUpdatesCalls >= 1
	})

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close(): %v", err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for client goroutines after srv.Close()")
	}
}
