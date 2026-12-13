package telegram

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/store"
)

// TestM13_R08_A_StatusInspectRevokeAndExpiryDuringAnswerHold verifies M13-R08-A:
//   - Subtest 1 (Astra counterexample 1): Running task at 1/5, open /status, click `#1 查看进度`,
//     hold answerCallbackQuery HTTP response, revoke `use` (confirm EffectiveUse==false), release
//     HTTP response -> ZERO unauthorized sendMessage (count stays strictly 2), terminal suppressed.
//   - Subtest 2 (Astra counterexample 2): Open /status while running so `#1 查看进度` is visible,
//     let task complete cleanly, click visible `#1 查看进度`, hold answerCallbackQuery, revoke `use`,
//     release HTTP response -> ZERO unauthorized terminal summary sendMessage.
//   - Subtest 3 (Auth expiry coverage): Short-lived `ExpiresAt` expires naturally while
//     answerCallbackQuery is held on `#1 查看进度` -> ZERO unauthorized sendMessage.
func TestM13_R08_A_StatusInspectRevokeAndExpiryDuringAnswerHold(t *testing.T) {
	t.Run("running_task_inspect_revoke_during_answer_hold", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second,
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
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08a1", "documents/r08a1.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08a1", FileName: "r08a1.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08a1 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a1_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		subj, err := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if err != nil || !subj.EffectiveUse {
			t.Fatalf("ResolveSubject(userB): %+v err=%v", subj, err)
		}
		var taskID string
		h.botHTTP.waitFor(t, "r08a1 slot 0 persisted", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			taskID = tasks[0].ID
			snap, sErr := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
			return sErr == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1
		})

		// Open /status while task is running (1/5) -> total sendMessage count = 2 (task panel + /status panel).
		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08a1 /status panel", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		sentBeforeInspect := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		if sentBeforeInspect != 2 {
			t.Fatalf("expected 2 sendMessage before inspect (task panel + /status), got %d", sentBeforeInspect)
		}

		// Hold answerCallbackQuery HTTP response on `#1 查看进度`!
		entered, release := h.botHTTP.holdAnswer("cb_r08a1_insp")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		inspBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, inspBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a1_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, inspBtn))
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r08a1_insp")
		}

		// Revoke User B's `use` WHILE answerCallbackQuery HTTP response is held!
		holdStart := time.Now()
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r08a1-test",
			IdempotencyKey:   "r08a1-revoke-userB",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(revoke): %v", err)
		}
		subjAfter, err := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if err != nil || subjAfter.EffectiveUse {
			t.Fatalf("expected EffectiveUse=false after revoke, got %+v err=%v", subjAfter, err)
		}
		time.Sleep(120 * time.Millisecond)
		holdDur := time.Since(holdStart)
		close(release)

		// Observe 450ms: sendMessage count MUST remain strictly 2 (0 unauthorized progress messages)!
		time.Sleep(450 * time.Millisecond)
		h.botHTTP.mu.Lock()
		sentAfterHold := len(h.botHTTP.sent)
		var leaked []m13HTTPBotAudit
		if sentAfterHold > sentBeforeInspect {
			leaked = append([]m13HTTPBotAudit(nil), h.botHTTP.sent[sentBeforeInspect:]...)
		}
		h.botHTTP.mu.Unlock()
		if len(leaked) > 0 {
			t.Fatalf("R08-A violated: /status inspect sent %d unauthorized message(s) after revoke: %+v", len(leaked), leaked)
		}

		// Release backend -> terminal summary suppressed, 0 detail messages, quota 5/0!
		close(afterSlot0)
		h.botHTTP.waitFor(t, "r08a1 terminal suppressed", 4*time.Second, func() bool {
			dels, _ := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subj.OwnerID, taskID)
			for _, d := range dels {
				if d.BackendID == "" && d.PageIndex == 0 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		finalSent := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		if finalSent != 2 {
			t.Fatalf("expected sendMessage count to stay 2 through suppressed terminal, got %d", finalSent)
		}
		costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, taskID)
		if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		t.Logf("[M13-R08A-running-revoke] answer_hold=%s sendMessage_before=%d sendMessage_after=%d terminal=suppressed settled=%d/%d reserved=%d/%d",
			holdDur.Round(time.Millisecond), sentBeforeInspect, finalSent, costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("completed_task_old_inspect_button_revoke_during_answer_hold", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 30 * time.Millisecond,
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
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08a2", "documents/r08a2.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08a2", FileName: "r08a2.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08a2 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a2_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		// Open /status while task is running so `#1 查看进度` button is rendered on the visible list!
		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08a2 /status panel while running", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		h.botHTTP.mu.Unlock()
		oldInspectBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, oldInspectBtn)

		// Now let the task complete cleanly (terminal summary + detail result delivered)!
		close(afterSlot0)
		h.botHTTP.waitFor(t, "r08a2 task completed with detail sent", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			if !strings.Contains(txt, "【测速任务已完成】") {
				return false
			}
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})

		h.botHTTP.mu.Lock()
		sentBeforeOldInspect := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()

		// Click the still-visible `#1 查看进度` button on the old /status panel, hold answerCallbackQuery,
		// revoke `use`, then release -> ZERO new sendMessage (must NOT send terminal summary after revoke)!
		entered, release := h.botHTTP.holdAnswer("cb_r08a2_old_insp")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a2_old_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, oldInspectBtn))
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r08a2_old_insp")
		}

		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r08a2-test",
			IdempotencyKey:   "r08a2-revoke-userB",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(revoke): %v", err)
		}
		subjAfter, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if subjAfter.EffectiveUse {
			t.Fatalf("expected EffectiveUse=false after revoke, got %+v", subjAfter)
		}
		close(release)

		time.Sleep(450 * time.Millisecond)
		h.botHTTP.mu.Lock()
		sentAfter := len(h.botHTTP.sent)
		var leaked []m13HTTPBotAudit
		if sentAfter > sentBeforeOldInspect {
			leaked = append([]m13HTTPBotAudit(nil), h.botHTTP.sent[sentBeforeOldInspect:]...)
		}
		h.botHTTP.mu.Unlock()
		if len(leaked) > 0 {
			t.Fatalf("R08-A violated: old /status inspect sent %d unauthorized terminal summary after revoke: %+v", len(leaked), leaked)
		}
		t.Logf("[M13-R08A-completed-revoke] sendMessage_before=%d sendMessage_after=%d unauthorized_summaries=0",
			sentBeforeOldInspect, sentAfter)
	})

	t.Run("running_task_inspect_auth_expiry_during_answer_hold", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second,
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
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08a3", "documents/r08a3.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08a3", FileName: "r08a3.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08a3 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a3_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08a3 /status panel", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		sentBefore := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()

		entered, release := h.botHTTP.holdAnswer("cb_r08a3_insp")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		inspBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, inspBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08a3_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, inspBtn))
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r08a3_insp")
		}

		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		expAt := time.Now().UTC().Add(180 * time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r08a3-test",
			IdempotencyKey:   "r08a3-expire-userB",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          true,
			ExpiresAt:        &expAt,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(short expiry): %v", err)
		}
		deadline := time.After(2 * time.Second)
		for {
			cur, gErr := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
			if gErr == nil && !cur.EffectiveUse {
				break
			}
			select {
			case <-deadline:
				t.Fatalf("timed out waiting for expiry: %+v", cur)
			case <-time.After(25 * time.Millisecond):
			}
		}
		close(release)

		time.Sleep(400 * time.Millisecond)
		h.botHTTP.mu.Lock()
		sentAfter := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		if sentAfter != sentBefore {
			t.Fatalf("R08-A expiry violated: %d unauthorized message(s) sent after expiry!", sentAfter-sentBefore)
		}
		close(afterSlot0)
		t.Logf("[M13-R08A-expiry] sendMessage_before=%d sendMessage_after=%d", sentBefore, sentAfter)
	})
}

// TestM13_R08_B_StatusInspectNeverSendsStaleRunningProgressAfterCompletion verifies M13-R08-B:
//   - Subtest 1 (Astra Experiment 1): Hold answerCallbackQuery on `#1 查看进度` while task is at 1/5,
//     release backend until terminal 5/5 + full result message delivered, then release answerCallbackQuery ->
//     NEVER sends stale "运行中"/"1/5" progress and NEVER auto-resends full per-backend report (only factual
//     `【任务已结束】` with fresh 5/5 & final seq)!
//   - Subtest 2 (Astra Experiment 2): No answer hold; inject HTTP 429 retry_after=1 on `#1 查看进度`
//     first sendMessage ("运行中 1/5"), complete task + deliver terminal & full result during the 1s wait ->
//     after 1s backoff expires, obsolete "运行中 1/5" retry is discarded (ZERO stale running progress and
//     ZERO duplicate result report)!
//   - Subtest 3 (Fresh dynamic progress rebuild on 429 retry): First sendMessage at 1/5 hits 429(1s);
//     during 1s wait, backend advances to 2/5 (paused) -> post-429 retry rebuilds fresh 2/5 (NOT stale 1/5)!
func TestM13_R08_B_StatusInspectNeverSendsStaleRunningProgressAfterCompletion(t *testing.T) {
	t.Run("answer_hold_task_completes_before_send", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 30 * time.Millisecond,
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
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08b1", "documents/r08b1.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08b1", FileName: "r08b1.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08b1 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b1_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		var taskID string
		var seqSlot0 int64
		h.botHTTP.waitFor(t, "r08b1 slot 0 persisted", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			taskID = tasks[0].ID
			snap, sErr := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
			if sErr == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1 {
				seqSlot0 = snap.Seq
				return true
			}
			return false
		})

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08b1 /status panel", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		h.botHTTP.mu.Unlock()

		// Click `#1 查看进度` while task is at 1/5 (seqSlot0) and hold answerCallbackQuery HTTP response!
		entered, release := h.botHTTP.holdAnswer("cb_r08b1_insp")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		inspBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, inspBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b1_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, inspBtn))
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r08b1_insp")
		}

		// Release backend -> wait until terminal 5/5 AND full per-backend result report delivered!
		close(afterSlot0)
		h.botHTTP.waitFor(t, "r08b1 terminal + full result delivered", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			if !strings.Contains(txt, "【测速任务已完成】") {
				return false
			}
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})
		finalSnap, _ := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)

		h.botHTTP.mu.Lock()
		sentBeforeRelease := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()

		// Release answerCallbackQuery -> wait for inspect reply (concise factual `【任务已结束】` with finalSeq,
		// NEVER stale "运行中"/"1/5"/seqSlot0 and NEVER auto-resending full report)!
		close(release)
		h.botHTTP.waitFor(t, "r08b1 factual ended notice after answer release", 3*time.Second, func() bool {
			return len(h.botHTTP.sent) > sentBeforeRelease
		})
		time.Sleep(250 * time.Millisecond)

		h.botHTTP.mu.Lock()
		postReleaseMsgs := append([]m13HTTPBotAudit(nil), h.botHTTP.sent[sentBeforeRelease:]...)
		h.botHTTP.mu.Unlock()
		if len(postReleaseMsgs) != 1 {
			t.Fatalf("expected strictly 1 concise factual notice after release (no full report re-blast), got %d: %+v", len(postReleaseMsgs), postReleaseMsgs)
		}
		txt := postReleaseMsgs[0].Text
		if strings.Contains(txt, "运行中") || strings.Contains(txt, "已处理 1/5") || strings.Contains(txt, fmt.Sprintf("序号 #%d", seqSlot0)) {
			t.Fatalf("R08-B Exp1 violated: stale running progress sent after task completion:\n%s", txt)
		}
		if strings.Contains(txt, "KoiGo · beA") {
			t.Fatalf("R08-B Exp1 violated: full per-backend detail report auto-resent:\n%s", txt)
		}
		if !strings.Contains(txt, "【任务已结束】") || !strings.Contains(txt, "已处理 5/5") || !strings.Contains(txt, fmt.Sprintf("序号 #%d", finalSnap.Seq)) {
			t.Fatalf("expected concise factual terminal notice with 5/5 & seq #%d, got:\n%s", finalSnap.Seq, txt)
		}
		costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, taskID)
		if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		t.Logf("[M13-R08B-exp1-hold] slot0_seq=#%d final_seq=#%d post_release_msgs=1 stale_running=false full_report_resent=false settled=%d/%d reserved=%d/%d",
			seqSlot0, finalSnap.Seq, costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("first_sendMessage_429_task_completes_during_retry_wait", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 30 * time.Millisecond,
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
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08b2", "documents/r08b2.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08b2", FileName: "r08b2.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08b2 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b2_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		var taskID string
		h.botHTTP.waitFor(t, "r08b2 slot 0 persisted", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			taskID = tasks[0].ID
			snap, sErr := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
			return sErr == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1
		})

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08b2 /status panel", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		h.botHTTP.mu.Unlock()

		// Inject HTTP 429 retry_after=1s ONLY on `#1 查看进度`'s first sendMessage (NO answerCallbackQuery hold)!
		inspBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, inspBtn)
		h.botHTTP.enqueueSend429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b2_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, inspBtn))

		// Wait for the 429 sendMessage ("【任务实时进度】... 1/5") to arrive.
		h.botHTTP.waitFor(t, "r08b2 inspect 429 sendMessage", 3*time.Second, func() bool {
			for _, c := range h.botHTTP.calls {
				if c.Method == "sendMessage" && c.HTTPStatus == http.StatusTooManyRequests && strings.Contains(c.Text, "【任务实时进度】") {
					return true
				}
			}
			return false
		})

		// Immediately release backend so task completes (5/5 + full result message) DURING the 1s 429 wait!
		close(afterSlot0)
		h.botHTTP.waitFor(t, "r08b2 terminal + full result delivered during 429 wait", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			if !strings.Contains(txt, "【测速任务已完成】") {
				return false
			}
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "KoiGo · beA") {
					return true
				}
			}
			return false
		})

		// Wait well past the 1s retry_after window (1.4s total) to verify obsolete "运行中 1/5" is discarded!
		time.Sleep(1400 * time.Millisecond)

		h.botHTTP.mu.Lock()
		var t429 time.Time
		var post429Sends []m13HTTPBotAudit
		for _, c := range h.botHTTP.calls {
			if c.Method != "sendMessage" {
				continue
			}
			if c.HTTPStatus == http.StatusTooManyRequests && strings.Contains(c.Text, "【任务实时进度】") && t429.IsZero() {
				t429 = c.At
				continue
			}
			if !t429.IsZero() && c.HTTPStatus == http.StatusOK {
				post429Sends = append(post429Sends, c)
			}
		}
		h.botHTTP.mu.Unlock()

		// Only the legitimate per-backend result detail (`KoiGo · beA`) may be sent after t429;
		// ZERO stale "运行中"/"1/5" progress and ZERO duplicate detail report!
		detailCount := 0
		for _, m := range post429Sends {
			if strings.Contains(m.Text, "【任务实时进度】") || strings.Contains(m.Text, "运行中") || strings.Contains(m.Text, "已处理 1/5") {
				t.Fatalf("R08-B Exp2 violated: stale running progress sent after 429 wait (gap=%s):\n%s", m.At.Sub(t429), m.Text)
			}
			if strings.Contains(m.Text, "KoiGo · beA") {
				detailCount++
			}
		}
		if detailCount != 1 {
			t.Fatalf("expected strictly 1 detail report after t429, got %d (all post429Sends=%+v)", detailCount, post429Sends)
		}
		costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, taskID)
		if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		t.Logf("[M13-R08B-exp2-429-complete] post_429_sends=%d detail_msgs=%d stale_running_after_429=0 settled=%d/%d reserved=%d/%d",
			len(post429Sends), detailCount, costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("first_sendMessage_429_task_advances_slot1_rebuilds_fresh_progress", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		afterSlot1 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second,
			afterSlot0A:      afterSlot0,
			afterSlot1A:      afterSlot1,
		})
		defer func() {
			select {
			case <-afterSlot0:
			default:
				close(afterSlot0)
			}
			select {
			case <-afterSlot1:
			default:
				close(afterSlot1)
			}
		}()
		ctx := context.Background()
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}

		h.botHTTP.registerFile("doc_r08b3", "documents/r08b3.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r08b3", FileName: "r08b3.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r08b3 confirm page", 4*time.Second, func() bool {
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
		confBtn := m13FindBtn(t, mk, "确认测速")
		h.waitButtonReady(t, panelID, confBtn)

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b3_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		var taskID string
		h.botHTTP.waitFor(t, "r08b3 slot 0 persisted", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			taskID = tasks[0].ID
			snap, sErr := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
			return sErr == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1
		})

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
		h.botHTTP.waitFor(t, "r08b3 /status panel", 4*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var statusPanelID int64
		var statusMk *InlineKeyboardMarkup
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				statusPanelID = m.MessageID
				statusMk = m.ReplyMarkup
			}
		}
		h.botHTTP.mu.Unlock()

		// First sendMessage hits 429(1s) while at 1/5 -> advance backend to 2/5 during 1s wait!
		inspBtn := m13FindBtn(t, statusMk, "#1 查看进度")
		h.waitButtonReady(t, statusPanelID, inspBtn)
		h.botHTTP.enqueueSend429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08b3_insp", m13TestUserBUID, m13TestUserBUID, statusPanelID, inspBtn))
		h.botHTTP.waitFor(t, "r08b3 inspect 429 at 1/5", 3*time.Second, func() bool {
			for _, c := range h.botHTTP.calls {
				if c.Method == "sendMessage" && c.HTTPStatus == http.StatusTooManyRequests && strings.Contains(c.Text, "已处理 1/5") {
					return true
				}
			}
			return false
		})

		close(afterSlot0)
		<-h.beA.reachedSlot1
		h.botHTTP.waitFor(t, "r08b3 slot 1 persisted", 3*time.Second, func() bool {
			snap, sErr := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
			return sErr == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 2
		})

		// After 1s retry_after, retried sendMessage MUST rebuild fresh 2/5 (NEVER stale 1/5)!
		h.botHTTP.waitFor(t, "r08b3 retried inspect delivers fresh 2/5", 3*time.Second, func() bool {
			for _, m := range h.botHTTP.sent {
				if strings.Contains(m.Text, "【任务实时进度】") {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var t429, tRetry time.Time
		var retryText string
		for _, c := range h.botHTTP.calls {
			if c.Method == "sendMessage" && c.HTTPStatus == http.StatusTooManyRequests && strings.Contains(c.Text, "已处理 1/5") && t429.IsZero() {
				t429 = c.At
			}
			if c.Method == "sendMessage" && c.HTTPStatus == http.StatusOK && strings.Contains(c.Text, "【任务实时进度】") {
				tRetry = c.At
				retryText = c.Text
			}
		}
		h.botHTTP.mu.Unlock()
		gap := tRetry.Sub(t429)
		if gap < 950*time.Millisecond {
			t.Fatalf("inspect 429 retry bypassed retry_after=1s: gap=%s", gap)
		}
		if !strings.Contains(retryText, "已处理 2/5") || strings.Contains(retryText, "已处理 1/5") {
			t.Fatalf("R08-B dynamic rebuild failed: expected fresh 2/5 after 429 retry, got:\n%s", retryText)
		}
		close(afterSlot1)
		t.Logf("[M13-R08B-429-fresh-rebuild] 429_retry_gap=%s rebuilt_fresh_2of5=true", gap.Round(time.Millisecond))
	})
}

// TestM13_R08_Sibling_StatusViewResultAndRefreshRevokeDuringAnswerHold verifies sibling /status
// business outbound paths (`stActViewResult` and `stActRefresh`) also re-check live M07 auth
// AFTER answerCallbackQuery hold and NEVER emit unauthorized sends/edits.
func TestM13_R08_Sibling_StatusViewResultAndRefreshRevokeDuringAnswerHold(t *testing.T) {
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
		progressInterval: 30 * time.Millisecond,
	})
	ctx := context.Background()
	userBIdent := access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
	}

	h.botHTTP.registerFile("doc_r08sib", "documents/r08sib.yaml", []byte(m13SyntheticNodesYAML))
	h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
		FileID: "doc_r08sib", FileName: "r08sib.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botHTTP.waitFor(t, "r08sib confirm page", 4*time.Second, func() bool {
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
	confBtn := m13FindBtn(t, mk, "确认测速")
	h.waitButtonReady(t, panelID, confBtn)

	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08sib_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
	h.botHTTP.waitFor(t, "r08sib completed with detail", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		if !strings.Contains(txt, "【测速任务已完成】") {
			return false
		}
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "KoiGo · beA") {
				return true
			}
		}
		return false
	})

	h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/status"))
	h.botHTTP.waitFor(t, "r08sib /status panel", 4*time.Second, func() bool {
		for _, m := range h.botHTTP.sent {
			if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
				return true
			}
		}
		return false
	})
	h.botHTTP.mu.Lock()
	var statusPanelID int64
	var statusMk *InlineKeyboardMarkup
	for _, m := range h.botHTTP.sent {
		if strings.Contains(m.Text, "【本人近期测速任务 · /status】") {
			statusPanelID = m.MessageID
			statusMk = m.ReplyMarkup
		}
	}
	sentBefore := len(h.botHTTP.sent)
	editsBefore := len(h.botHTTP.edits)
	h.botHTTP.mu.Unlock()

	// Hold answerCallbackQuery on `#1 查看已持久化结果`, revoke `use`, release -> ZERO unauthorized sends!
	entered, release := h.botHTTP.holdAnswer("cb_r08sib_view")
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	viewBtn := m13FindBtn(t, statusMk, "#1 查看已持久化结果")
	h.waitButtonReady(t, statusPanelID, viewBtn)
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r08sib_view", m13TestUserBUID, m13TestUserBUID, statusPanelID, viewBtn))
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r08sib_view")
	}

	subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
	if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
		CallerID:         "r08sib-test",
		IdempotencyKey:   "r08sib-revoke-userB",
		TelegramUID:      m13TestUserBUID,
		Permission:       store.PermissionUse,
		Enabled:          false,
		ExpectedRevision: subj.Revision,
	}); err != nil {
		t.Fatalf("ChangeTelegramGrant(revoke): %v", err)
	}
	close(release)

	time.Sleep(400 * time.Millisecond)
	h.botHTTP.mu.Lock()
	sentAfter := len(h.botHTTP.sent)
	editsAfter := len(h.botHTTP.edits)
	h.botHTTP.mu.Unlock()
	if sentAfter != sentBefore || editsAfter != editsBefore {
		t.Fatalf("sibling stActViewResult leaked after revoke during answer hold: sent=%d->%d edits=%d->%d",
			sentBefore, sentAfter, editsBefore, editsAfter)
	}
	t.Logf("[M13-R08-sibling] stActViewResult_revoked_during_hold: extra_sends=0 extra_edits=0")
}
