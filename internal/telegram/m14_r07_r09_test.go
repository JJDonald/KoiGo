package telegram

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/JJDonald/KoiGo/internal/store"
)

func TestM14_R02B_CrossBackend429ExhaustionStopsSecondBackend(t *testing.T) {
	// Exact Astra M14-R02-B counterexample:
	// Dual backends beA, beB; beA hits 4 consecutive sendPhoto 429 retry_after=1 ->
	// outer delivery loop MUST stop immediately and NEVER switch to beB to bypass retry_after!
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
	rlFault := m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
	}
	for i := 0; i < 4; i++ {
		h.botSrv.enqueuePhotoFault(rlFault)
	}

	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA,beB&sort=o&include=HK demo")
	h.botSrv.waitFor(t, "4 sendPhoto 429 attempts on beA", 10*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 4
	})
	// Observe 600ms after the 4th 429 to prove beB is NEVER uploaded during backoff!
	time.Sleep(600 * time.Millisecond)

	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) != 4 {
		t.Fatalf("M14-R02-B VIOLATION: expected strictly 4 uploads (beA only), got %d: %+v", len(ups), ups)
	}
	for i, u := range ups {
		if u.Method != "sendPhoto" || u.HTTPStatus != http.StatusTooManyRequests || !strings.Contains(u.Filename, "-01-p01.png") {
			t.Fatalf("upload[%d] unexpected: method=%s status=%d fn=%s", i, u.Method, u.HTTPStatus, u.Filename)
		}
		if i > 0 {
			if gap := u.Timestamp.Sub(ups[i-1].Timestamp); gap < 900*time.Millisecond {
				t.Fatalf("upload[%d] bypassed retry_after=1s: gap=%v", i, gap)
			}
		}
	}

	deliveries := queryResultDeliveries(t, h.cfg.DBPath)
	foundBeARL := false
	for _, d := range deliveries {
		if d.BackendID == "beA" && d.PageIndex == 1 && d.DeliveryStatus == store.TelegramDeliveryRateLimited && !d.RetryNotBefore.IsZero() {
			foundBeARL = true
		}
		if d.BackendID == "beB" {
			t.Fatalf("M14-R02-B VIOLATION: beB delivery row should not exist after beA exhausted 429: %+v", d)
		}
	}
	if !foundBeARL {
		t.Fatalf("expected DB rate_limited record for beA page 1, got %+v", deliveries)
	}
}

func TestM14_R02C_SkipEnforcesMediaRateLimitAndWaitAuthRevokeOrExpiry(t *testing.T) {
	rlFault := m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
	}

	t.Run("skip_respects_media_429_backoff_then_succeeds", func(t *testing.T) {
		// Exact Astra M14-R02-C counterexample:
		// Auto 1 page, 3 pages total; Page 2 hits 4x429 retry_after=1 -> Retry/Skip buttons appear ->
		// clicking Skip during the 1s cooldown MUST NOT upload Page 3!
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		h.waitButtonReady(t, pagerMsgID, p2Btn)
		for i := 0; i < 4; i++ {
			h.botSrv.enqueuePhotoFault(rlFault)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_p2", m13TestAdminUID, pagerMsgID, p2Btn))

		var skipBtn string
		h.botSrv.waitFor(t, "4x429 exhausted + retry/skip panel", 10*time.Second, func() bool {
			if len(h.botSrv.uploads) < 5 { // 1 (p1) + 4 (p2 429s)
				return false
			}
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
					if sk := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "跳过本页"); sk != "" {
						skipBtn = sk
						return true
					}
				}
			}
			return false
		})
		h.waitButtonReady(t, pagerMsgID, skipBtn)
		_, _, _, _, upsAfter429 := h.botSrv.snapshot()
		fourth429Time := upsAfter429[len(upsAfter429)-1].Timestamp

		// Immediately click Skip (~30ms into the 1s backoff!): MUST be blocked with 0 Page 3 upload!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_skip_early", m13TestAdminUID, pagerMsgID, skipBtn))
		var earlyAns string
		h.botSrv.waitFor(t, "early skip answered honestly", 2*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r02c_skip_early" {
					earlyAns = h.botSrv.answers[i].Text
					return true
				}
			}
			return false
		})
		if !strings.Contains(earlyAns, "限流退避") {
			t.Fatalf("expected early skip to report rate-limit backoff, got %q", earlyAns)
		}
		time.Sleep(350 * time.Millisecond)
		if _, _, _, _, upsMid := h.botSrv.snapshot(); len(upsMid) != 5 {
			t.Fatalf("M14-R02-C VIOLATION: Skip uploaded Page 3 during 429 backoff! uploads=%d", len(upsMid))
		}

		// Wait for full 1s backoff to elapse, then click Skip again -> Page 3 uploads HTTP 200!
		if rem := time.Until(fourth429Time.Add(1100 * time.Millisecond)); rem > 0 {
			time.Sleep(rem)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_skip_after_rl", m13TestAdminUID, pagerMsgID, skipBtn))
		h.botSrv.waitFor(t, "page 3 uploaded after backoff", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 6
		})
		_, _, _, _, upsFinal := h.botSrv.snapshot()
		p3Up := upsFinal[len(upsFinal)-1]
		gap := p3Up.Timestamp.Sub(fourth429Time)
		t.Logf("R02-C 4th 429 -> Page 3 upload gap: %v", gap)
		if gap < 950*time.Millisecond {
			t.Fatalf("M14-R02-C VIOLATION: Page 3 uploaded too early (%v < 950ms)", gap)
		}
		if p3Up.HTTPStatus != http.StatusOK || !strings.Contains(p3Up.Filename, "-p03.png") {
			t.Fatalf("expected Page 3 HTTP 200 (-p03.png), got status=%d fn=%s", p3Up.HTTPStatus, p3Up.Filename)
		}
	})

	t.Run("revoke_during_3rd_wait_blocks_4th_attempt_and_retires_pager", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o&include=HK probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		// Enqueue 4 consecutive 429s; revoke User B right after the 3rd 429 (during the 3rd wait before 4th attempt)!
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		for i := 0; i < 4; i++ {
			h.botSrv.enqueuePhotoFault(rlFault)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_uB_p2", m13TestUserBUID, pagerMsgID, p2Btn))
		h.botSrv.waitFor(t, "3rd 429 attempt reached on page 2", 8*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 4 // 1 (p1) + 3 (p2 429s)
		})
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r02c-revoke-uB-3rd-wait",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB: %v", err)
		}
		// Wait past the 3rd wait (1s) -> 4th attempt MUST NOT occur, DB suppressed, pager retired!
		time.Sleep(1300 * time.Millisecond)
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 4 {
			t.Fatalf("expected 0 4th upload attempt after revoke during 3rd wait, got total uploads=%d", len(ups))
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected ActiveResultPagerCount=0 after suppression, got %d", cnt)
		}
	})

	t.Run("natural_expiry_during_4th_cooldown_blocks_skip_and_retires_pager", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		// Give User B a short natural expiry (5.5s from now) so it is valid for task + 4x429 (~3.2s)
		// and naturally expires during the post-4th-429 cooldown before clicking Skip!
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o&include=HK probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		h.waitButtonReady(t, pagerMsgID, p2Btn)
		for i := 0; i < 4; i++ {
			h.botSrv.enqueuePhotoFault(rlFault)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_exp_p2", m13TestUserBUID, pagerMsgID, p2Btn))
		var skipBtn string
		h.botSrv.waitFor(t, "userB 4x429 exhausted + skip button", 10*time.Second, func() bool {
			if len(h.botSrv.uploads) < 5 {
				return false
			}
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
					if sk := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "跳过本页"); sk != "" {
						skipBtn = sk
						return true
					}
				}
			}
			return false
		})
		h.waitButtonReady(t, pagerMsgID, skipBtn)

		// Set natural expiry 300ms into the 1s cooldown, wait 1.15s so BOTH cooldown AND grant expire!
		expAt := time.Now().UTC().Add(300 * time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r02c-short-expiry-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpiresAt: &expAt, ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("set short expiry userB: %v", err)
		}
		time.Sleep(1150 * time.Millisecond)

		// Click Skip after natural expiry -> MUST reject, retire pager (count=0), and upload 0 Page 3!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r02c_exp_skip", m13TestUserBUID, pagerMsgID, skipBtn))
		var ansText string
		h.botSrv.waitFor(t, "expired skip rejected", 3*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r02c_exp_skip" {
					ansText = h.botSrv.answers[i].Text
					return true
				}
			}
			return false
		})
		if !strings.Contains(ansText, "权限已失效") {
			t.Fatalf("expected auth-expired rejection, got %q", ansText)
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected ActiveResultPagerCount=0 after natural expiry rejection, got %d", cnt)
		}
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 5 {
			t.Fatalf("expired skip MUST NOT upload Page 3, uploads=%d", len(ups))
		}
	})
}

func TestM14_R07A_RevokeRetiresPagerAndRegrantCannotReviveOldButton(t *testing.T) {
	// Exact Astra M14-R07-A counterexample:
	// User B gets pagination panel -> revoke -> click old button -> rejected AND ActiveResultPagerCount==0 ->
	// re-grant -> click SAME old button -> MUST be rejected (0 Page 2 upload!) -> fresh /status works!
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
	h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o&include=HK probe_user")

	var pagerMsgID int64
	var oldP2Btn string
	h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				oldP2Btn = d
				return true
			}
		}
		return false
	})
	h.waitButtonReady(t, pagerMsgID, oldP2Btn)
	if cnt := h.svc.ActiveResultPagerCount(); cnt != 1 {
		t.Fatalf("expected ActiveResultPagerCount=1 before revoke, got %d", cnt)
	}

	// 1. Revoke User B.
	if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID: "admin", IdempotencyKey: "r07a-revoke-uB",
		TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
		ExpectedRevision: 1, Now: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("revoke userB: %v", err)
	}

	// 2. User B clicks old button while revoked -> rejected AND pager retired (count == 0)!
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07a_revoked_click", m13TestUserBUID, pagerMsgID, oldP2Btn))
	var revAns string
	h.botSrv.waitFor(t, "revoked click rejected", 3*time.Second, func() bool {
		for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
			if h.botSrv.answers[i].CallbackQueryID == "cb_r07a_revoked_click" {
				revAns = h.botSrv.answers[i].Text
				return true
			}
		}
		return false
	})
	if !strings.Contains(revAns, "权限已失效") {
		t.Fatalf("expected revoked click rejection, got %q", revAns)
	}
	if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
		t.Fatalf("M14-R07-A VIOLATION: ActiveResultPagerCount=%d after confirmed auth loss (want 0)", cnt)
	}

	// 3. Admin re-grants User B -> clicking SAME old button MUST NOT revive or upload Page 2!
	if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID: "admin", IdempotencyKey: "r07a-regrant-uB",
		TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: true,
		ExpectedRevision: 2, Now: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("re-grant userB: %v", err)
	}
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07a_regrant_old_btn", m13TestUserBUID, pagerMsgID, oldP2Btn))
	var regrantAns string
	h.botSrv.waitFor(t, "re-granted old button rejected", 3*time.Second, func() bool {
		for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
			if h.botSrv.answers[i].CallbackQueryID == "cb_r07a_regrant_old_btn" {
				regrantAns = h.botSrv.answers[i].Text
				return true
			}
		}
		return false
	})
	if strings.Contains(regrantAns, "正在加载") || !strings.Contains(regrantAns, "/status") {
		t.Fatalf("M14-R07-A VIOLATION: expected honest /status redirect without loading, got %q", regrantAns)
	}
	time.Sleep(250 * time.Millisecond)
	if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 1 {
		t.Fatalf("M14-R07-A VIOLATION: re-granted old button uploaded Page 2! uploads=%d", len(ups))
	}

	// 4. Fresh /status entry works cleanly with zero new backend dials!
	dialsBefore := h.beA.dials.Load()
	sentBefore := len(h.botSrv.sentMsgs)
	h.botSrv.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
	var stMsgID int64
	var viewBtn string
	h.botSrv.waitFor(t, "fresh /status panel after re-grant", 4*time.Second, func() bool {
		for i := len(h.botSrv.sentMsgs) - 1; i >= sentBefore; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "#1 查看已持久化结果"); d != "" {
				stMsgID = h.botSrv.sentMsgIDs[i]
				viewBtn = d
				return true
			}
		}
		return false
	})
	h.waitButtonReady(t, stMsgID, viewBtn)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07a_status_view", m13TestUserBUID, stMsgID, viewBtn))
	h.botSrv.waitFor(t, "fresh /status view uploads persisted result", 5*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 2
	})
	if h.beA.dials.Load() != dialsBefore {
		t.Fatalf("fresh /status view must not re-dial backend")
	}
}

func TestM14_R07B_SuppressedReceiptBlocksOldButtonAndFalseLoading(t *testing.T) {
	t.Run("revoke_during_page2_429_then_regrant_click_old_button", func(t *testing.T) {
		// Exact Astra M14-R07-B counterexample:
		// Page 2 hits 429 retry_after=1 -> revoked during 429 wait -> DB records suppressed ->
		// re-granted -> clicking old Page 2 button MUST NOT say "正在加载", MUST NOT upload, MUST direct to /status!
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o&include=HK probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		h.waitButtonReady(t, pagerMsgID, p2Btn)
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusTooManyRequests,
			RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
		})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07b_p2", m13TestUserBUID, pagerMsgID, p2Btn))
		h.botSrv.waitFor(t, "page 2 429 hit", 5*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 2
		})

		// Revoke User B during the 1s 429 wait!
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07b-revoke-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB: %v", err)
		}

		// Wait for 429 sleep to end and DB suppressed receipt to be recorded + pager retired!
		deadline := time.Now().Add(4 * time.Second)
		foundSuppressed := false
		for time.Now().Before(deadline) {
			for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
				if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					foundSuppressed = true
					break
				}
			}
			if foundSuppressed && h.svc.ActiveResultPagerCount() == 0 {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if !foundSuppressed {
			t.Fatalf("expected DB suppressed receipt for page 2")
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("M14-R07-B VIOLATION: ActiveResultPagerCount=%d after suppression (want 0)", cnt)
		}

		// Re-grant User B and click the OLD Page 2 button!
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07b-regrant-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpectedRevision: 2, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("re-grant userB: %v", err)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07b_after_regrant", m13TestUserBUID, pagerMsgID, p2Btn))
		var ansText string
		h.botSrv.waitFor(t, "old button after suppressed + re-grant answered", 3*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r07b_after_regrant" {
					ansText = h.botSrv.answers[i].Text
					return true
				}
			}
			return false
		})
		if strings.Contains(ansText, "正在加载") || strings.Contains(ansText, "按需加载") {
			t.Fatalf("M14-R07-B VIOLATION: false loading message after suppressed receipt: %q", ansText)
		}
		if !strings.Contains(ansText, "/status") {
			t.Fatalf("expected honest /status guidance, got %q", ansText)
		}
		time.Sleep(250 * time.Millisecond)
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 2 {
			t.Fatalf("M14-R07-B VIOLATION: old button must not resend after suppression (uploads=%d, want 2)", len(ups))
		}
	})

	t.Run("preexisting_suppressed_receipt_with_live_pager_retires_without_loading", func(t *testing.T) {
		// Direct layer-2 verification: even if a suppressed SQLite row exists while rp is still in memory,
		// handleResultPagerCallback MUST catch it BEFORE answering "正在加载…", retire rp, and reject honestly!
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o&include=HK probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		// Seed a preexisting suppressed receipt in SQLite for page 2 of this live pager!
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		tok, ok := VerifyCallbackToken(h.svc.callbackSecret, h.svc.botID, p2Btn)
		if !ok {
			t.Fatalf("VerifyCallbackToken failed")
		}
		rp := h.svc.resultPagers.get(tok.SessionID)
		if rp == nil {
			t.Fatalf("expected live pager in manager")
		}
		scope := ChatScope{ChatID: m13TestUserBUID, ChatType: "private", MessageID: pagerMsgID}
		pagerDestHash := h.svc.computeResultDestHash(scope, pagerMsgID, "pager")
		if err := h.st.UpdateTelegramResultDelivery(context.Background(), store.TelegramResultDelivery{
			BotKeyHash:     h.svc.botKeyHash,
			TaskID:         rp.taskID,
			DestHash:       pagerDestHash,
			BackendID:      "beA",
			PageIndex:      2,
			RenderVersion:  m13TextRenderVersion,
			OwnerID:        rp.ownerID,
			DeliveryStatus: store.TelegramDeliverySuppressed,
			LastSeq:        rp.seq,
			UpdatedAt:      time.Now().UTC(),
		}); err != nil {
			t.Fatalf("seed suppressed receipt: %v", err)
		}

		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07b_seeded_sup", m13TestUserBUID, pagerMsgID, p2Btn))
		var ansText string
		h.botSrv.waitFor(t, "seeded suppressed click rejected honestly", 3*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r07b_seeded_sup" {
					ansText = h.botSrv.answers[i].Text
					return true
				}
			}
			return false
		})
		if strings.Contains(ansText, "正在加载") || !strings.Contains(ansText, "被抑制") {
			t.Fatalf("M14-R07-B VIOLATION: expected suppressed rejection without loading, got %q", ansText)
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected pager retired on preexisting suppressed receipt, active=%d", cnt)
		}
		time.Sleep(200 * time.Millisecond)
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 1 {
			t.Fatalf("expected 0 uploads after preexisting suppressed receipt, got %d", len(ups))
		}
	})
}

func TestM14_R08_DynamicRepaginationPageLabelsNonMisleadingZeroReupload(t *testing.T) {
	// Exact Astra M14-R08 counterexample:
	// 100 nodes, 50 rows/page -> Page 1 (50 rows) sent, Page 2 exceeds cap and splits into 25+25 rows ->
	// Captions MUST NOT claim "1/2" then "2/3" then "3/3", and Page 1 MUST NOT be re-uploaded!
	nodes100 := buildSyntheticNodesYAML(100, func(i int) string {
		if i < 50 {
			return fmt.Sprintf("HK-%02d", i+1)
		}
		return fmt.Sprintf("香港专线动态页码验证节点_%03d_%s_%d", i+1, strings.Repeat("中文标签", 3), (i*7919)%9973)
	})

	hBase := newM14Harness(t, m14HarnessOpts{
		fontMode: "cjk", rowsPerPage: 50, maxPagesPerTask: 8, maxNodesPerTask: 120, nodesYAML: nodes100,
	})
	hBase.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
	hBase.botSrv.waitFor(t, "baseline 2x50 PNG pages", 12*time.Second, func() bool {
		return len(hBase.botSrv.uploads) >= 2
	})
	_, _, _, _, baseUps := hBase.botSrv.snapshot()
	p1Size := int64(len(baseUps[0].PNG))
	p2Size := int64(len(baseUps[1].PNG))
	capBytes := p1Size + (p2Size-p1Size)/2

	hCap := newM14Harness(t, m14HarnessOpts{
		fontMode: "cjk", rowsPerPage: 50, maxPagesPerTask: 8, maxEncodedBytes: capBytes, maxNodesPerTask: 120, nodesYAML: nodes100,
	})
	hCap.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
	hCap.botSrv.waitFor(t, "3 dynamic PNG pages (50+25+25)", 12*time.Second, func() bool {
		return len(hCap.botSrv.uploads) >= 3
	})
	time.Sleep(250 * time.Millisecond)

	_, _, _, _, ups := hCap.botSrv.snapshot()
	if len(ups) != 3 {
		t.Fatalf("expected strictly 3 uploads (zero re-upload of page 1), got %d", len(ups))
	}
	t.Logf("R08 captions:\n  p1: %s\n  p2: %s\n  p3: %s",
		strings.SplitN(ups[0].Caption, "\n", 2)[0],
		strings.SplitN(ups[1].Caption, "\n", 2)[0],
		strings.SplitN(ups[2].Caption, "\n", 2)[0],
	)
	if strings.Contains(ups[0].Caption, "1/2") || !strings.Contains(ups[0].Caption, "第 1 页（行 1-50/100）") {
		t.Fatalf("M14-R08 VIOLATION: page 1 caption misleading: %q", ups[0].Caption)
	}
	if strings.Contains(ups[1].Caption, "2/3") || !strings.Contains(ups[1].Caption, "第 2 页（行 51-75/100）") {
		t.Fatalf("M14-R08 VIOLATION: page 2 caption misleading: %q", ups[1].Caption)
	}
	if !strings.Contains(ups[2].Caption, "第 3/3 页（行 76-100/100）") {
		t.Fatalf("M14-R08 VIOLATION: final page 3 caption unexpected: %q", ups[2].Caption)
	}
}

func TestM14_R09_PhotoRejectionAllowlistBlocksChatRestrictedAndGeneric400(t *testing.T) {
	t.Run("chat_restricted_400_no_sendDocument_and_stops_pages", func(t *testing.T) {
		// Exact Astra M14-R09 counterexample:
		// Synthetic 400 CHAT_RESTRICTED MUST NOT fall back to sendDocument and MUST stop remaining pages!
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusBadRequest,
			RawBody:    `{"ok":false,"error_code":400,"description":"Bad Request: CHAT_RESTRICTED"}`,
		})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		h.botSrv.waitFor(t, "CHAT_RESTRICTED photo rejection", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 1
		})
		time.Sleep(300 * time.Millisecond)

		_, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 1 || ups[0].Method != "sendPhoto" {
			t.Fatalf("M14-R09 VIOLATION: CHAT_RESTRICTED 400 must not switch to sendDocument or send further pages; got %d uploads: %+v", len(ups), ups)
		}
	})

	t.Run("arbitrary_non_photo_400_never_falls_back_to_sendDocument", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusBadRequest,
			RawBody:    `{"ok":false,"error_code":400,"description":"Bad Request: MESSAGE_TOO_LONG"}`,
		})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
		h.botSrv.waitFor(t, "non-photo 400 rejection", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 1
		})
		time.Sleep(300 * time.Millisecond)

		_, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 1 || ups[0].Method != "sendPhoto" {
			t.Fatalf("M14-R09 VIOLATION: unrelated 400 must not switch to sendDocument; got %d uploads: %+v", len(ups), ups)
		}
	})
}

func TestM14_R04_AutoUnknownHonestNoticeBothOverflowAndSinglePage(t *testing.T) {
	t.Run("overflow_pager_carries_honest_unknown_notice", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerText string
		h.botSrv.waitFor(t, "overflow pager with honest unknown notice", 6*time.Second, func() bool {
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页") != "" {
					pagerText = h.botSrv.sentMsgs[i].Text
					return true
				}
			}
			return false
		})
		time.Sleep(300 * time.Millisecond)
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 1 {
			t.Fatalf("unknown page 1 must consume auto page budget and never blind-resend; uploads=%d", len(ups))
		}
		if !strings.Contains(pagerText, "unknown") || !strings.Contains(pagerText, "未确认") || !strings.Contains(pagerText, "/status") {
			t.Fatalf("expected honest unknown notice in overflow pager, got:\n%s", pagerText)
		}
	})

	t.Run("single_page_unknown_emits_sanitized_status_notice_without_text_fallback", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var noticeText string
		h.botSrv.waitFor(t, "honest sanitized unknown status notice", 6*time.Second, func() bool {
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if strings.Contains(h.botSrv.sentMsgs[i].Text, "投递状态提示") {
					noticeText = h.botSrv.sentMsgs[i].Text
					return true
				}
			}
			return false
		})
		time.Sleep(300 * time.Millisecond)
		sent, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 1 {
			t.Fatalf("single-page unknown must never retry upload; uploads=%d", len(ups))
		}
		if !strings.Contains(noticeText, "unknown") || !strings.Contains(noticeText, "/status") {
			t.Fatalf("unexpected single-page unknown notice: %q", noticeText)
		}
		// Must NEVER fall back to sending a text result table!
		for _, m := range sent {
			if strings.Contains(m.Text, "KoiGo · beA") {
				t.Fatalf("unknown must NEVER fall back to text result rows: %s", m.Text)
			}
		}
	})
}

func TestM14_R07C1_RetiredPagerCancelsInFlightPNG429WaitAfterRegrant(t *testing.T) {
	nodes5 := buildSyntheticNodesYAML(5, func(i int) string {
		return fmt.Sprintf("HK-R07C1-%02d", i+1)
	})

	t.Run("png_429_retire_then_regrant_before_retry_after", func(t *testing.T) {
		// Exact Astra M14-R07-C1 counterexample:
		// User B finishes 5-node test (rows_per_page=2, max_pages_per_task=1) -> clicks Page 2 ->
		// sendPhoto returns 429 retry_after=2 (DB=rate_limited) -> admin revokes -> during 2s wait
		// User B clicks old button -> rejected "原分页入口已作废", ActiveResultPagerCount==0 ->
		// admin RE-GRANTS before 2s expires -> zero further commands/clicks ->
		// MUST NOT auto-send Page 2 after 2s, and SQLite MUST stay suppressed!
		h := newM14Harness(t, m14HarnessOpts{
			fontMode: "cjk", rowsPerPage: 2, maxPagesPerTask: 1, nodesYAML: nodes5,
		})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 1 {
			t.Fatalf("expected ActiveResultPagerCount=1, got %d", cnt)
		}

		// Inject 429 retry_after=2 on Page 2 sendPhoto.
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusTooManyRequests,
			RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`,
		})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_p2", m13TestUserBUID, pagerMsgID, p2Btn))
		h.botSrv.waitFor(t, "page 2 sendPhoto 429 hit", 5*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 2
		})
		_, _, _, _, upsAt429 := h.botSrv.snapshot()
		t429 := upsAt429[len(upsAt429)-1].Timestamp

		// Confirm SQLite recorded Page 2 as rate_limited.
		rlDeadline := time.Now().Add(2 * time.Second)
		sawRateLimited := false
		for time.Now().Before(rlDeadline) {
			for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
				if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliveryRateLimited {
					sawRateLimited = true
					break
				}
			}
			if sawRateLimited {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !sawRateLimited {
			t.Fatalf("expected SQLite Page 2 delivery status=rate_limited before revoke")
		}

		// Admin revokes User B during the 2s 429 wait.
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07c1-revoke-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB: %v", err)
		}

		// During the 2s wait, User B clicks the SAME old button -> MUST retire pager and cancel in-flight 429 wait!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_revoked_click", m13TestUserBUID, pagerMsgID, p2Btn))
		var revAns string
		h.botSrv.waitFor(t, "revoked click retires pager", 2*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r07c1_revoked_click" {
					revAns = h.botSrv.answers[i].Text
					return true
				}
			}
			return false
		})
		if !strings.Contains(revAns, "原分页入口已作废") {
			t.Fatalf("expected retirement answer containing 原分页入口已作废, got %q", revAns)
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected ActiveResultPagerCount=0 immediately after retire, got %d", cnt)
		}

		// In-flight 429 wait MUST abort promptly (< 500ms) and write suppressed well BEFORE 2s expires!
		supDeadline := time.Now().Add(800 * time.Millisecond)
		sawSuppressed := false
		for time.Now().Before(supDeadline) {
			for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
				if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					sawSuppressed = true
					break
				}
			}
			if sawSuppressed {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !sawSuppressed {
			t.Fatalf("M14-R07-C1 VIOLATION: retiring pager did not promptly cancel 429 wait to suppressed; db=%+v", queryResultDeliveries(t, h.cfg.DBPath))
		}
		if elapsed := time.Since(t429); elapsed >= 1500*time.Millisecond {
			t.Fatalf("expected retirement + re-grant strictly before 2s retry_after window, already elapsed=%v", elapsed)
		}

		// Admin RE-GRANTS User B strictly BEFORE the original 2s retry_after expires!
		dialsBefore := h.beA.dials.Load()
		sentBefore, _, _, _, upsBefore := h.botSrv.snapshot()
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07c1-regrant-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: true,
			ExpectedRevision: 2, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("re-grant userB: %v", err)
		}

		// Zero further commands or clicks; observe well past the original 2s retry_after!
		if rem := time.Until(t429.Add(2400 * time.Millisecond)); rem > 0 {
			time.Sleep(rem)
		}

		sentAfter, _, _, _, upsAfter := h.botSrv.snapshot()
		if len(upsAfter) != len(upsBefore) {
			t.Fatalf("M14-R07-C1 VIOLATION: retired pager auto-sent Page 2 after re-grant! uploads %d -> %d", len(upsBefore), len(upsAfter))
		}
		if len(sentAfter) != len(sentBefore) {
			t.Fatalf("M14-R07-C1 VIOLATION: unexpected sendMessage after re-grant: %d -> %d", len(sentBefore), len(sentAfter))
		}
		if h.beA.dials.Load() != dialsBefore {
			t.Fatalf("unexpected backend dial after re-grant")
		}
		finalDeliveries := queryResultDeliveries(t, h.cfg.DBPath)
		p2Status := ""
		for _, d := range finalDeliveries {
			if d.BackendID == "beA" && d.PageIndex == 2 {
				p2Status = d.DeliveryStatus
			}
		}
		if p2Status != store.TelegramDeliverySuppressed {
			t.Fatalf("M14-R07-C1 VIOLATION: SQLite Page 2 status=%q (want suppressed)", p2Status)
		}
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected ActiveResultPagerCount=0 after re-grant, got %d", cnt)
		}
	})

	t.Run("in_flight_http_drop_during_retire_preserves_unknown", func(t *testing.T) {
		// Verify wire-in-flight HTTP POST whose connection drops while pager retires STILL records
		// truthful `unknown` (NEVER misclassified as `suppressed` and NEVER retried!).
		h := newM14Harness(t, m14HarnessOpts{
			fontMode: "cjk", rowsPerPage: 2, maxPagesPerTask: 1, nodesYAML: nodes5,
		})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		h.waitButtonReady(t, pagerMsgID, p2Btn)
		holdCh := make(chan struct{})
		h.botSrv.enqueuePhotoFault(m14HTTPFault{HoldCh: holdCh, DropConn: true})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_unk_p2", m13TestUserBUID, pagerMsgID, p2Btn))
		h.botSrv.waitFor(t, "page 2 sendPhoto arrived on wire", 5*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 2
		})

		// Revoke and retire pager WHILE the sendPhoto HTTP POST is already on the wire!
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07c1-unk-revoke-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB: %v", err)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_unk_retire", m13TestUserBUID, pagerMsgID, p2Btn))
		h.botSrv.waitFor(t, "retire callback answered", 2*time.Second, func() bool {
			for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
				if h.botSrv.answers[i].CallbackQueryID == "cb_r07c1_unk_retire" {
					return true
				}
			}
			return false
		})
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
			t.Fatalf("expected ActiveResultPagerCount=0 after retire, got %d", cnt)
		}

		// Now drop the in-flight TCP connection -> MUST record `unknown` (NOT `suppressed`)!
		close(holdCh)
		deadline := time.Now().Add(3 * time.Second)
		p2Status := ""
		for time.Now().Before(deadline) {
			for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
				if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus != store.TelegramDeliveryPending {
					p2Status = d.DeliveryStatus
					break
				}
			}
			if p2Status != "" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if p2Status != store.TelegramDeliveryUnknown {
			t.Fatalf("wire-in-flight TCP drop during retirement MUST preserve unknown, got %q", p2Status)
		}
		time.Sleep(200 * time.Millisecond)
		if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 2 {
			t.Fatalf("unknown must never retry upload; uploads=%d", len(ups))
		}
	})

	t.Run("retiring_one_pager_does_not_affect_other_task_retry", func(t *testing.T) {
		// Retiring User B's pager MUST NOT cancel Admin's independent concurrent 429 retry!
		h := newM14Harness(t, m14HarnessOpts{
			fontMode: "cjk", rowsPerPage: 2, maxPagesPerTask: 1, nodesYAML: nodes5,
		})
		h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")
		var userBPagerID int64
		var userBP2Btn string
		h.botSrv.waitFor(t, "userB page 1 + pager", 6*time.Second, func() bool {
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if h.botSrv.sentMsgs[i].ChatID == m13TestUserBUID {
					if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
						userBPagerID = h.botSrv.sentMsgIDs[i]
						userBP2Btn = d
						return true
					}
				}
			}
			return false
		})

		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
		var adminPagerID int64
		var adminP2Btn string
		h.botSrv.waitFor(t, "admin page 1 + pager", 6*time.Second, func() bool {
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if h.botSrv.sentMsgs[i].ChatID == m13TestAdminUID {
					if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
						adminPagerID = h.botSrv.sentMsgIDs[i]
						adminP2Btn = d
						return true
					}
				}
			}
			return false
		})
		h.waitButtonReady(t, userBPagerID, userBP2Btn)
		h.waitButtonReady(t, adminPagerID, adminP2Btn)
		if cnt := h.svc.ActiveResultPagerCount(); cnt != 2 {
			t.Fatalf("expected 2 active pagers (userB + admin), got %d", cnt)
		}

		// Trigger Admin Page 2 with 429 retry_after=1.
		h.botSrv.enqueuePhotoFault(m14HTTPFault{
			HTTPStatus: http.StatusTooManyRequests,
			RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
		})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_iso_admin_p2", m13TestAdminUID, adminPagerID, adminP2Btn))
		h.botSrv.waitFor(t, "admin page 2 429 hit", 5*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 3
		})

		// While Admin is sleeping in 429 wait, revoke User B & retire User B's pager!
		if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID: "admin", IdempotencyKey: "r07c1-iso-revoke-uB",
			TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
			ExpectedRevision: 1, Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("revoke userB: %v", err)
		}
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c1_iso_uB_retire", m13TestUserBUID, userBPagerID, userBP2Btn))
		h.botSrv.waitFor(t, "userB pager retired", 2*time.Second, func() bool {
			return h.svc.ActiveResultPagerCount() == 1
		})

		// Admin's independent 429 retry MUST still succeed with HTTP 200!
		h.botSrv.waitFor(t, "admin page 2 retry completes HTTP 200", 5*time.Second, func() bool {
			for i := len(h.botSrv.uploads) - 1; i >= 0; i-- {
				u := h.botSrv.uploads[i]
				if u.ChatID == m13TestAdminUID && strings.Contains(u.Filename, "-p02.png") && u.HTTPStatus == http.StatusOK {
					return true
				}
			}
			return false
		})
	})
}

func TestM14_R07C2_RetiredPagerCancelsInFlightTextFallback429WaitAfterRegrant(t *testing.T) {
	// Exact Astra M14-R07-C2 counterexample:
	// Same 5-node setup (rows_per_page=2, max_pages_per_task=1) with tight max_encoded_bytes forcing
	// text fallback -> User B clicks Page 2 -> sendMessage returns 429 retry_after=2 (DB=rate_limited) ->
	// admin revokes -> during 2s wait User B clicks old button -> rejected "原分页入口已作废",
	// ActiveResultPagerCount==0 -> admin RE-GRANTS before 2s expires -> zero further commands/clicks ->
	// MUST NOT auto-send Page 2 text message after 2s, and SQLite MUST stay suppressed!
	nodes5 := buildSyntheticNodesYAML(5, func(i int) string {
		return fmt.Sprintf("HK-R07C2-文本回退节点_%02d", i+1)
	})
	h := newM14Harness(t, m14HarnessOpts{
		fontMode: "cjk", rowsPerPage: 2, maxPagesPerTask: 1, maxEncodedBytes: 1000, nodesYAML: nodes5,
	})
	h.sendCmdAndConfirm(m13TestUserBUID, "/ping?s=beA&sort=o probe_user")

	var pagerMsgID int64
	var p2Btn string
	h.botSrv.waitFor(t, "userB text page 1 + pagination panel", 6*time.Second, func() bool {
		hasTextP1 := false
		for _, m := range h.botSrv.sentMsgs {
			if m.ChatID == m13TestUserBUID && strings.Contains(m.Text, "KoiGo · beA") {
				hasTextP1 = true
				break
			}
		}
		if !hasTextP1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				p2Btn = d
				return true
			}
		}
		return false
	})
	h.waitButtonReady(t, pagerMsgID, p2Btn)
	if cnt := h.svc.ActiveResultPagerCount(); cnt != 1 {
		t.Fatalf("expected ActiveResultPagerCount=1, got %d", cnt)
	}
	if _, _, _, _, ups := h.botSrv.snapshot(); len(ups) != 0 {
		t.Fatalf("expected 0 PNG uploads under forced text fallback, got %d", len(ups))
	}

	sentBeforeP2, _, _, _, _ := h.botSrv.snapshot()
	h.botSrv.enqueueSendMsgFault(m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`,
	})
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c2_p2", m13TestUserBUID, pagerMsgID, p2Btn))
	h.botSrv.waitFor(t, "page 2 text sendMessage 429 hit", 5*time.Second, func() bool {
		return len(h.botSrv.sentMsgs) > len(sentBeforeP2)
	})
	t429 := time.Now()
	sentAt429, _, _, _, _ := h.botSrv.snapshot()

	// Confirm SQLite recorded Page 2 as rate_limited.
	rlDeadline := time.Now().Add(2 * time.Second)
	sawRateLimited := false
	for time.Now().Before(rlDeadline) {
		for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
			if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliveryRateLimited {
				sawRateLimited = true
				break
			}
		}
		if sawRateLimited {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawRateLimited {
		t.Fatalf("expected SQLite Page 2 delivery status=rate_limited before revoke")
	}

	// Admin revokes User B during 2s wait.
	if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID: "admin", IdempotencyKey: "r07c2-revoke-uB",
		TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: false,
		ExpectedRevision: 1, Now: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("revoke userB: %v", err)
	}

	// User B clicks old button during 2s wait -> retired immediately & 429 wait canceled!
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r07c2_revoked_click", m13TestUserBUID, pagerMsgID, p2Btn))
	var revAns string
	h.botSrv.waitFor(t, "revoked click retires text pager", 2*time.Second, func() bool {
		for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
			if h.botSrv.answers[i].CallbackQueryID == "cb_r07c2_revoked_click" {
				revAns = h.botSrv.answers[i].Text
				return true
			}
		}
		return false
	})
	if !strings.Contains(revAns, "原分页入口已作废") {
		t.Fatalf("expected retirement answer containing 原分页入口已作废, got %q", revAns)
	}
	if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
		t.Fatalf("expected ActiveResultPagerCount=0 immediately after retire, got %d", cnt)
	}

	// Verify SQLite promptly transitions rate_limited -> suppressed!
	supDeadline := time.Now().Add(800 * time.Millisecond)
	sawSuppressed := false
	for time.Now().Before(supDeadline) {
		for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
			if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
				sawSuppressed = true
				break
			}
		}
		if sawSuppressed {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawSuppressed {
		t.Fatalf("M14-R07-C2 VIOLATION: retiring pager did not promptly cancel text 429 wait to suppressed; db=%+v", queryResultDeliveries(t, h.cfg.DBPath))
	}

	// Admin RE-GRANTS User B strictly BEFORE the 2s window expires!
	dialsBefore := h.beA.dials.Load()
	if _, err := h.st.ChangeTelegramGrant(context.Background(), h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID: "admin", IdempotencyKey: "r07c2-regrant-uB",
		TelegramUID: m13TestUserBUID, Permission: store.PermissionUse, Enabled: true,
		ExpectedRevision: 2, Now: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("re-grant userB: %v", err)
	}

	// Zero further commands or clicks; wait past original 2s retry_after!
	if rem := time.Until(t429.Add(2400 * time.Millisecond)); rem > 0 {
		time.Sleep(rem)
	}

	sentAfter, _, _, _, upsAfter := h.botSrv.snapshot()
	if len(sentAfter) != len(sentAt429) {
		t.Fatalf("M14-R07-C2 VIOLATION: retired text pager auto-sent Page 2 after re-grant! sentMsgs %d -> %d (last=%q)",
			len(sentAt429), len(sentAfter), sentAfter[len(sentAfter)-1].Text)
	}
	if len(upsAfter) != 0 {
		t.Fatalf("unexpected PNG uploads: %d", len(upsAfter))
	}
	if h.beA.dials.Load() != dialsBefore {
		t.Fatalf("unexpected backend dial after re-grant")
	}
	p2Status := ""
	for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
		if d.BackendID == "beA" && d.PageIndex == 2 {
			p2Status = d.DeliveryStatus
		}
	}
	if p2Status != store.TelegramDeliverySuppressed {
		t.Fatalf("M14-R07-C2 VIOLATION: SQLite Page 2 status=%q (want suppressed)", p2Status)
	}
}

func TestM14_R08B_LongCJKNodesTextSplitRemainingRowsAndButtonConsistency(t *testing.T) {
	// Exact Astra M14-R08-B counterexample:
	// 100 all-long-Chinese-name nodes, rows_per_page=50, max_pages_per_task=1, forced complete-line text fallback
	// (splits [0,50) into 2 complete-line pages K1+K2 and [50,100) into 2 complete-line pages K3+K4, e.g. 35+15+34+16).
	// Verify at EVERY step:
	// - Remaining node count on pagination panel equals exact unread rows (NEVER remaining page count like "剩余 2 条节点"!)
	// - Button page number, "下一待加载" label, covered row range, and actual delivered text body header match 100%
	// - Zero "文字分片 2/2", zero speculative "/2" denominator while PNG rows remain unrendered, zero dropped/duplicated rows!
	// Keep node names <= 48 runes so SanitizeDisplayAlias preserves the full Chinese name,
	// making every 50-row slice exceed 4096 runes and split along complete lines into 4 pages (K1+K2+K3+K4).
	nodes100LongCJK := buildSyntheticNodesYAML(100, func(i int) string {
		return fmt.Sprintf("香港金融专线长中文节点名称测试编号_%03d_%s_%04d", i+1, strings.Repeat("中文标签", 5), (i*7919)%9973)
	})

	h := newM14Harness(t, m14HarnessOpts{
		fontMode:        "cjk",
		rowsPerPage:     50,
		maxPagesPerTask: 1,
		maxEncodedBytes: 1000, // deterministically triggers PNG->complete-line-text fallback on both synthetic & real fonts
		maxNodesPerTask: 120,
		nodesYAML:       nodes100LongCJK,
	})
	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")

	extractRowNums := func(body string) []int {
		var nums []int
		for _, line := range strings.Split(body, "\n") {
			if !strings.HasPrefix(line, "#") {
				continue
			}
			sp := strings.IndexByte(line, ' ')
			if sp <= 1 {
				continue
			}
			n, err := strconv.Atoi(line[1:sp])
			if err == nil {
				nums = append(nums, n)
			}
		}
		return nums
	}
	findButtonTextAndData := func(m *InlineKeyboardMarkup, prefix string) (string, string) {
		if m == nil {
			return "", ""
		}
		for _, row := range m.InlineKeyboard {
			for _, btn := range row {
				if strings.HasPrefix(btn.Text, prefix) {
					return btn.Text, btn.CallbackData
				}
			}
		}
		return "", ""
	}

	var pagerMsgID int64
	var p1Text string
	var panel0Text, btn2Text, btn2Data string
	h.botSrv.waitFor(t, "auto text page 1 + initial pagination panel", 8*time.Second, func() bool {
		for _, m := range h.botSrv.sentMsgs {
			if strings.Contains(m.Text, "KoiGo · beA") {
				p1Text = m.Text
				break
			}
		}
		if p1Text == "" {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			bt, bd := findButtonTextAndData(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页")
			if bd != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				panel0Text = h.botSrv.sentMsgs[i].Text
				btn2Text = bt
				btn2Data = bd
				return true
			}
		}
		return false
	})

	dialsAfterAuto := h.beA.dials.Load()
	r1 := extractRowNums(p1Text)
	if len(r1) < 20 || len(r1) >= 50 || r1[0] != 1 {
		t.Fatalf("expected page 1 complete-line split of [1..50] with 20..49 rows, got %d rows (first=%v)", len(r1), r1[:min(3, len(r1))])
	}
	k1 := len(r1)
	k2 := 50 - k1
	wantP1Label := fmt.Sprintf("第 1 页（行 1-%d/100）", k1)
	if !strings.Contains(p1Text, wantP1Label) || strings.Contains(p1Text, "文字分片") || strings.Contains(p1Text, "1/2") {
		t.Fatalf("M14-R08-B VIOLATION: page 1 header inconsistent: want %q without 文字分片/1/2, got:\n%s", wantP1Label, strings.SplitN(p1Text, "\n", 3)[1])
	}

	// Verify initial pagination panel: exact remaining nodes = 100 - k1 (NEVER "剩余 2 条节点"!)
	wantRem0 := fmt.Sprintf("剩余 %d 条节点", 100-k1)
	wantNext0 := fmt.Sprintf("下一待加载：beA 第 2 页（行 %d-50/100）", k1+1)
	if !strings.Contains(panel0Text, wantRem0) || strings.Contains(panel0Text, "剩余 2 条节点") {
		t.Fatalf("M14-R08-B VIOLATION: initial pager remaining node count wrong! want %q, got:\n%s", wantRem0, panel0Text)
	}
	if !strings.Contains(panel0Text, wantNext0) {
		t.Fatalf("M14-R08-B VIOLATION: initial pager next-page label wrong! want %q, got:\n%s", wantNext0, panel0Text)
	}
	if btn2Text != "加载下一页 (beA 第 2 页)" {
		t.Fatalf("M14-R08-B VIOLATION: page 2 button text=%q (want 加载下一页 (beA 第 2 页))", btn2Text)
	}

	// Click Page 2 button -> must deliver rows [k1+1..50] labeled "第 2 页（行 (k1+1)-50/100）"
	h.waitButtonReady(t, pagerMsgID, btn2Data)
	sentBeforeP2 := len(h.botSrv.sentMsgs)
	editsBeforeP2 := len(h.botSrv.editedMsgs)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r08b_p2", m13TestAdminUID, pagerMsgID, btn2Data))
	var p2Text, panel1Text, btn3Text, btn3Data string
	h.botSrv.waitFor(t, "page 2 text + updated panel for page 3", 6*time.Second, func() bool {
		for i := sentBeforeP2; i < len(h.botSrv.sentMsgs); i++ {
			if strings.Contains(h.botSrv.sentMsgs[i].Text, "KoiGo · beA") {
				p2Text = h.botSrv.sentMsgs[i].Text
				break
			}
		}
		if p2Text == "" {
			return false
		}
		for i := len(h.botSrv.editedMsgs) - 1; i >= editsBeforeP2; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
				bt, bd := findButtonTextAndData(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页")
				if bd != "" {
					panel1Text = h.botSrv.editedMsgs[i].Text
					btn3Text = bt
					btn3Data = bd
					return true
				}
			}
		}
		return false
	})

	r2 := extractRowNums(p2Text)
	if len(r2) != k2 || r2[0] != k1+1 || r2[len(r2)-1] != 50 {
		t.Fatalf("M14-R08-B VIOLATION: page 2 rows mismatch: got len=%d [%d..%d], want len=%d [%d..50]", len(r2), r2[0], r2[len(r2)-1], k2, k1+1)
	}
	wantP2Label := fmt.Sprintf("第 2 页（行 %d-50/100）", k1+1)
	if !strings.Contains(p2Text, wantP2Label) || strings.Contains(p2Text, "文字分片") || strings.Contains(p2Text, "第 1 页") {
		t.Fatalf("M14-R08-B VIOLATION: page 2 body header inconsistent: want %q, got:\n%s", wantP2Label, strings.SplitN(p2Text, "\n", 3)[1])
	}
	if !strings.Contains(panel1Text, "剩余 50 条节点") || !strings.Contains(panel1Text, "下一待加载：beA 第 3 页") {
		t.Fatalf("M14-R08-B VIOLATION: pager after page 2 wrong:\n%s", panel1Text)
	}
	if btn3Text != "加载下一页 (beA 第 3 页)" {
		t.Fatalf("M14-R08-B VIOLATION: page 3 button text=%q (want 加载下一页 (beA 第 3 页))", btn3Text)
	}

	// Click Page 3 button -> falls back [50..100) with totalFinalized=true -> delivers page 3/4 + panel shows page 4/4!
	h.waitButtonReady(t, pagerMsgID, btn3Data)
	sentBeforeP3 := len(h.botSrv.sentMsgs)
	editsBeforeP3 := len(h.botSrv.editedMsgs)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r08b_p3", m13TestAdminUID, pagerMsgID, btn3Data))
	var p3Text, panel2Text, btn4Text, btn4Data string
	h.botSrv.waitFor(t, "page 3/4 text + updated panel for page 4/4", 6*time.Second, func() bool {
		for i := sentBeforeP3; i < len(h.botSrv.sentMsgs); i++ {
			if strings.Contains(h.botSrv.sentMsgs[i].Text, "KoiGo · beA") {
				p3Text = h.botSrv.sentMsgs[i].Text
				break
			}
		}
		if p3Text == "" {
			return false
		}
		for i := len(h.botSrv.editedMsgs) - 1; i >= editsBeforeP3; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
				bt, bd := findButtonTextAndData(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页")
				if bd != "" {
					panel2Text = h.botSrv.editedMsgs[i].Text
					btn4Text = bt
					btn4Data = bd
					return true
				}
			}
		}
		return false
	})

	r3 := extractRowNums(p3Text)
	if len(r3) < 20 || len(r3) >= 50 || r3[0] != 51 {
		t.Fatalf("expected page 3 complete-line split of [51..100] with 20..49 rows, got len=%d", len(r3))
	}
	k3 := len(r3)
	k4 := 50 - k3
	wantP3Label := fmt.Sprintf("第 3/4 页（行 51-%d/100）", 50+k3)
	if !strings.Contains(p3Text, wantP3Label) || strings.Contains(p3Text, "文字分片") {
		t.Fatalf("M14-R08-B VIOLATION: page 3 body header inconsistent: want %q, got:\n%s", wantP3Label, strings.SplitN(p3Text, "\n", 3)[1])
	}
	wantRem2 := fmt.Sprintf("剩余 1 页（共 %d 条节点）", k4)
	wantNext2 := fmt.Sprintf("下一待加载：beA 第 4/4 页（行 %d-100/100）", 50+k3+1)
	if !strings.Contains(panel2Text, wantRem2) || !strings.Contains(panel2Text, wantNext2) {
		t.Fatalf("M14-R08-B VIOLATION: pager after page 3 wrong (want %q & %q):\n%s", wantRem2, wantNext2, panel2Text)
	}
	if btn4Text != "加载下一页 (beA 4/4)" {
		t.Fatalf("M14-R08-B VIOLATION: page 4 button text=%q (want 加载下一页 (beA 4/4))", btn4Text)
	}

	// Click Page 4/4 button -> delivers final rows [50+k3+1..100] labeled "第 4/4 页（行 (50+k3+1)-100/100）" and completes pager!
	h.waitButtonReady(t, pagerMsgID, btn4Data)
	sentBeforeP4 := len(h.botSrv.sentMsgs)
	editsBeforeP4 := len(h.botSrv.editedMsgs)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r08b_p4", m13TestAdminUID, pagerMsgID, btn4Data))
	var p4Text, panelDoneText string
	h.botSrv.waitFor(t, "page 4/4 text + completed panel", 6*time.Second, func() bool {
		for i := sentBeforeP4; i < len(h.botSrv.sentMsgs); i++ {
			if strings.Contains(h.botSrv.sentMsgs[i].Text, "KoiGo · beA") {
				p4Text = h.botSrv.sentMsgs[i].Text
				break
			}
		}
		if p4Text == "" {
			return false
		}
		for i := len(h.botSrv.editedMsgs) - 1; i >= editsBeforeP4; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID && strings.Contains(h.botSrv.editedMsgs[i].Text, "结果分页已全部加载完成") {
				panelDoneText = h.botSrv.editedMsgs[i].Text
				return true
			}
		}
		return false
	})

	r4 := extractRowNums(p4Text)
	if len(r4) != k4 || r4[0] != 50+k3+1 || r4[len(r4)-1] != 100 {
		t.Fatalf("M14-R08-B VIOLATION: page 4 rows mismatch: got len=%d [%d..%d], want len=%d [%d..100]", len(r4), r4[0], r4[len(r4)-1], k4, 50+k3+1)
	}
	wantP4Label := fmt.Sprintf("第 4/4 页（行 %d-100/100）", 50+k3+1)
	if !strings.Contains(p4Text, wantP4Label) || strings.Contains(p4Text, "文字分片") || strings.Contains(p4Text, "第 3 页") {
		t.Fatalf("M14-R08-B VIOLATION: page 4 body header inconsistent: want %q, got:\n%s", wantP4Label, strings.SplitN(p4Text, "\n", 3)[1])
	}
	if !strings.Contains(panelDoneText, "结果分页已全部加载完成") {
		t.Fatalf("expected completed pager panel, got %q", panelDoneText)
	}

	// Verify complete coverage #1..#100 without duplicates/truncation, <= 4096 runes each, 4 DB sent records, 0 extra dials!
	allPages := []string{p1Text, p2Text, p3Text, p4Text}
	allRows := append(append(append([]int(nil), r1...), r2...), append(r3, r4...)...)
	t.Logf("M14-R08-B split sizes: %d + %d + %d + %d = %d rows", len(r1), len(r2), len(r3), len(r4), len(allRows))
	if len(allRows) != 100 {
		t.Fatalf("expected 100 total rows across 4 pages, got %d", len(allRows))
	}
	for i, n := range allRows {
		if n != i+1 {
			t.Fatalf("row sequence mismatch at index %d: got #%d, want #%d", i, n, i+1)
		}
	}
	for i, pg := range allPages {
		if rc := utf8.RuneCountInString(pg); rc > MaxMessageTextRunes {
			t.Fatalf("page %d exceeded MaxMessageTextRunes: %d > %d", i+1, rc, MaxMessageTextRunes)
		}
	}
	if h.beA.dials.Load() != dialsAfterAuto {
		t.Fatalf("on-demand pagination must not re-dial backend")
	}
	for d := time.Now().Add(2 * time.Second); time.Now().Before(d) && h.svc.ActiveResultPagerCount() > 0; time.Sleep(10 * time.Millisecond) {
	}
	if cnt := h.svc.ActiveResultPagerCount(); cnt != 0 {
		t.Fatalf("expected ActiveResultPagerCount=0 after completion, got %d", cnt)
	}
	sentPages := map[int]bool{}
	for _, d := range queryResultDeliveries(t, h.cfg.DBPath) {
		if d.BackendID == "beA" && d.DeliveryStatus == store.TelegramDeliverySent {
			sentPages[d.PageIndex] = true
		}
	}
	for p := 1; p <= 4; p++ {
		if !sentPages[p] {
			t.Fatalf("expected SQLite sent receipt for page %d, got %v", p, sentPages)
		}
	}
}
