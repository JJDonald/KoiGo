package telegram

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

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
	for d := time.Now().Add(2 * time.Second); time.Now().Before(d) && h.svc.ActiveResultPagerCount() == 0; time.Sleep(5 * time.Millisecond) {
	}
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
		tok, ok := VerifyCallbackToken(h.svc.callbackSecret, h.svc.botID, p2Btn)
		if !ok {
			t.Fatalf("VerifyCallbackToken failed")
		}
		for d := time.Now().Add(2 * time.Second); time.Now().Before(d) && h.svc.resultPagers.get(tok.SessionID) == nil; time.Sleep(5 * time.Millisecond) {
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
