package telegram

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/store"
)

var m13SeqPattern = regexp.MustCompile(`序号 #(\d+)|事件序号：#(\d+)`)

func extractPanelEventSeq(text string) (int64, bool) {
	m := m13SeqPattern.FindStringSubmatch(text)
	if len(m) == 0 {
		return 0, false
	}
	raw := m[1]
	if raw == "" {
		raw = m[2]
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// TestM13_R07_A_ManualRefreshRevokeAndExpiryDuringAnswerHold verifies M13-R07-A:
//   - Subtest 1: Exact Astra counterexample — revocable User B, 5-node YAML `/ping?s=beA ×`,
//     slot 0 finishes and backend pauses; click running task card [刷新], hold the HTTP response
//     of `answerCallbackQuery` after Telegram receives it, revoke `use` and confirm
//     `EffectiveUse == false`, wait >=120ms, release `answerCallbackQuery` -> ZERO `editMessageText`
//     calls after revocation; subsequent terminal delivery is `suppressed`, 0 details, quota 5/0.
//   - Subtest 2: Same flow with short-lived authorization `ExpiresAt` expiring while
//     `answerCallbackQuery` is held -> ZERO `editMessageText` calls after expiry; terminal `suppressed`.
func TestM13_R07_A_ManualRefreshRevokeAndExpiryDuringAnswerHold(t *testing.T) {
	t.Run("revoke_use_during_answerCallbackQuery_hold", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second, // formal default 3s so manual refresh is the immediate editor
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

		h.botHTTP.registerFile("doc_r07a1", "documents/r07a1.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r07a1", FileName: "r07a1.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r07a1 confirm page", 4*time.Second, func() bool {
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

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07a1_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		h.botHTTP.waitFor(t, "r07a1 initial task_active panel", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "正在测速")
		})
		// Wait for backend slot 0 to finish & persist to SQLite (1/5), while backend pauses at afterSlot0.
		<-h.beA.reachedSlot0
		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}
		subj, err := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if err != nil || !subj.EffectiveUse {
			t.Fatalf("ResolveSubject(userB) before revoke: %+v err=%v", subj, err)
		}
		h.botHTTP.waitFor(t, "slot 0 persisted in SQLite", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			snap, err := h.st.GetTaskSnapshot(ctx, subj.OwnerID, tasks[0].ID)
			return err == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1
		})

		// Hold `answerCallbackQuery` HTTP response right after fake Telegram receives it.
		entered, release := h.botHTTP.holdAnswer("cb_r07a1_ref")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()

		_, activeMk := h.botHTTP.lastPanel(panelID)
		refBtn := m13FindBtn(t, activeMk, "刷新")
		h.waitButtonReady(t, panelID, refBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07a1_ref", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))

		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for fake Telegram to receive answerCallbackQuery for cb_r07a1_ref")
		}

		// Revoke User B's `use` WHILE answerCallbackQuery HTTP response is held!
		holdStart := time.Now()
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r07a1-test",
			IdempotencyKey:   "r07a1-revoke-userB",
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

		// Record edit count right after revocation is confirmed, wait ~120ms, then release HTTP response.
		h.botHTTP.mu.Lock()
		editsAtRevoke := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		time.Sleep(120 * time.Millisecond)
		holdDur := time.Since(holdStart)
		close(release)

		// Observe 450ms after answerCallbackQuery returns: ZERO editMessageText calls may fire!
		time.Sleep(450 * time.Millisecond)
		h.botHTTP.mu.Lock()
		editsAfterHold := len(h.botHTTP.edits)
		var leakedEdits []m13HTTPBotAudit
		if editsAfterHold > editsAtRevoke {
			leakedEdits = append([]m13HTTPBotAudit(nil), h.botHTTP.edits[editsAtRevoke:]...)
		}
		h.botHTTP.mu.Unlock()
		if len(leakedEdits) > 0 {
			t.Fatalf("R07-A violated: manual refresh issued %d editMessageText calls AFTER revocation (hold=%s): %+v",
				len(leakedEdits), holdDur.Round(time.Millisecond), leakedEdits)
		}

		// Release backend to finish -> terminal delivery MUST be suppressed with 0 detail sends, quota 5/0!
		close(afterSlot0)
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
		taskID := tasks[0].ID
		h.botHTTP.waitFor(t, "r07a1 terminal suppressed in SQLite", 4*time.Second, func() bool {
			dels, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subj.OwnerID, taskID)
			if err != nil {
				return false
			}
			for _, d := range dels {
				if d.BackendID == "" && d.PageIndex == 0 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		finalEdits := len(h.botHTTP.edits)
		finalSent := len(h.botHTTP.sent)
		h.botHTTP.mu.Unlock()
		if finalEdits != editsAtRevoke || finalSent != 1 {
			t.Fatalf("expected 0 edits and 0 detail messages after revoke, got edits=%d (atRevoke=%d) sent=%d",
				finalEdits, editsAtRevoke, finalSent)
		}
		costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, taskID)
		if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		t.Logf("[M13-R07A-revoke] answer_hold=%s edits_after_revoke=0 terminal_delivery=suppressed detail_msgs=0 settled=%d/%d reserved=%d/%d",
			holdDur.Round(time.Millisecond), costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("auth_expiry_during_answerCallbackQuery_hold", func(t *testing.T) {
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

		h.botHTTP.registerFile("doc_r07a2", "documents/r07a2.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r07a2", FileName: "r07a2.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r07a2 confirm page", 4*time.Second, func() bool {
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

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07a2_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		h.botHTTP.waitFor(t, "r07a2 initial task_active panel", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "正在测速")
		})
		<-h.beA.reachedSlot0

		subj, err := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if err != nil || !subj.EffectiveUse {
			t.Fatalf("ResolveSubject(userB): %+v err=%v", subj, err)
		}
		h.botHTTP.waitFor(t, "r07a2 slot 0 persisted", 3*time.Second, func() bool {
			tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
			if len(tasks) == 0 {
				return false
			}
			snap, err := h.st.GetTaskSnapshot(ctx, subj.OwnerID, tasks[0].ID)
			return err == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1
		})

		// Set User B's grant to expire shortly so expiry occurs naturally while answerCallbackQuery is held!
		entered, release := h.botHTTP.holdAnswer("cb_r07a2_ref")
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()

		_, activeMk := h.botHTTP.lastPanel(panelID)
		refBtn := m13FindBtn(t, activeMk, "刷新")
		h.waitButtonReady(t, panelID, refBtn)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07a2_ref", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r07a2_ref")
		}

		expAt := time.Now().UTC().Add(180 * time.Millisecond)
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r07a2-test",
			IdempotencyKey:   "r07a2-expire-userB",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          true,
			ExpiresAt:        &expAt,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(short expiry): %v", err)
		}

		// Wait until real-clock live M07 check confirms authorization has expired!
		deadline := time.After(2 * time.Second)
		for {
			cur, gErr := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
			if gErr == nil && !cur.EffectiveUse {
				break
			}
			select {
			case <-deadline:
				t.Fatalf("timed out waiting for short grant to expire: %+v", cur)
			case <-time.After(25 * time.Millisecond):
			}
		}

		h.botHTTP.mu.Lock()
		editsAtExpiry := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		close(release)

		time.Sleep(400 * time.Millisecond)
		h.botHTTP.mu.Lock()
		editsAfterExpiry := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		if editsAfterExpiry != editsAtExpiry {
			t.Fatalf("R07-A expiry violated: %d editMessageText calls fired AFTER auth expiry!", editsAfterExpiry-editsAtExpiry)
		}

		close(afterSlot0)
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
		taskID := tasks[0].ID
		h.botHTTP.waitFor(t, "r07a2 terminal suppressed after expiry", 4*time.Second, func() bool {
			dels, err := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subj.OwnerID, taskID)
			if err != nil {
				return false
			}
			for _, d := range dels {
				if d.BackendID == "" && d.PageIndex == 0 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					return true
				}
			}
			return false
		})
		t.Logf("[M13-R07A-expiry] edits_after_expiry=0 terminal_delivery=suppressed")
	})
}

// TestM13_R07_B_ManualRefreshNeverOverwritesNewerProgress verifies M13-R07-B:
// Exact Astra counterexample:
//   - Default 3s progress interval, 5-node YAML `/ping?s=beA ×`, pause after slot 0 AND slot 1.
//   - At ~2.65s after first task edit (while slot 0 is done at #4, 1/5), click [刷新] and hold
//     the `answerCallbackQuery` HTTP response.
//   - Release backend to complete slot 1 (#5, 2/5) and pause at afterSlot1.
//   - Wait for default 3s auto-progress to edit `#5, 2/5` (HTTP 200).
//   - Release held `answerCallbackQuery` HTTP response (~350ms hold) and observe 450ms.
//   - Assert strictly monotonic event sequence across ALL editMessageText calls (NEVER `#5 -> #4`
//     or `2/5 -> 1/5`) and `ps.m13TaskLastSnapshot.Seq >= 5`!
func TestM13_R07_B_ManualRefreshNeverOverwritesNewerProgress(t *testing.T) {
	afterSlot0 := make(chan struct{})
	afterSlot1 := make(chan struct{})
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
		progressInterval: 3 * time.Second, // formal default 3s!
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

	h.botHTTP.registerFile("doc_r07b", "documents/r07b.yaml", []byte(m13SyntheticNodesYAML))
	h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
		FileID: "doc_r07b", FileName: "r07b.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
	}))
	h.botHTTP.waitFor(t, "r07b confirm page", 4*time.Second, func() bool {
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

	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07b_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
	h.botHTTP.waitFor(t, "r07b initial task_active edit", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "正在测速")
	})
	h.botHTTP.mu.Lock()
	var tFirstTaskEdit time.Time
	for _, e := range h.botHTTP.edits {
		if e.MessageID == panelID && strings.Contains(e.Text, "正在测速") {
			tFirstTaskEdit = e.At
			break
		}
	}
	h.botHTTP.mu.Unlock()
	<-h.beA.reachedSlot0
	userBIdent := access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
	}
	subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
	var taskID string
	var seqSlot0 int64
	h.botHTTP.waitFor(t, "r07b slot 0 persisted", 3*time.Second, func() bool {
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
		if len(tasks) == 0 {
			return false
		}
		taskID = tasks[0].ID
		snap, err := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
		if err == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 1 {
			seqSlot0 = snap.Seq
			return true
		}
		return false
	})

	// Wait until ~2.60s after the first task edit (matching Astra's 2.65s window before 3s auto progress).
	if rem := 2600*time.Millisecond - time.Since(tFirstTaskEdit); rem > 0 {
		time.Sleep(rem)
	}

	entered, release := h.botHTTP.holdAnswer("cb_r07b_ref")
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	_, activeMk := h.botHTTP.lastPanel(panelID)
	refBtn := m13FindBtn(t, activeMk, "刷新")
	h.waitButtonReady(t, panelID, refBtn)
	h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07b_ref", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for answerCallbackQuery hold on cb_r07b_ref")
	}
	holdStart := time.Now()

	// While manual refresh's answerCallbackQuery is held, release slot 0 so backend completes slot 1 (2/5)!
	close(afterSlot0)
	<-h.beA.reachedSlot1
	var seqSlot1 int64
	h.botHTTP.waitFor(t, "r07b slot 1 persisted", 3*time.Second, func() bool {
		snap, err := h.st.GetTaskSnapshot(ctx, subj.OwnerID, taskID)
		if err == nil && snap != nil && (snap.Summary.Completed+snap.Summary.Failed) >= 2 {
			seqSlot1 = snap.Seq
			return true
		}
		return false
	})
	if seqSlot1 <= seqSlot0 {
		t.Fatalf("expected seqSlot1 > seqSlot0, got slot0=%d slot1=%d", seqSlot0, seqSlot1)
	}

	// Wait for default 3s auto-progress to edit the panel with 2/5 (seqSlot1)!
	h.botHTTP.waitFor(t, "auto-progress edits 2/5", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "已处理 2/5")
	})

	// Release the held manual refresh answerCallbackQuery HTTP response and observe 450ms!
	holdDur := time.Since(holdStart)
	close(release)
	time.Sleep(450 * time.Millisecond)

	// Audit EVERY editMessageText on panelID: sequence numbers MUST be monotonically non-decreasing,
	// and once `2/5` has appeared, `1/5` MUST NEVER appear afterward!
	h.botHTTP.mu.Lock()
	var seen2of5 bool
	var lastSeq int64
	var seqHistory []int64
	for _, e := range h.botHTTP.edits {
		if e.MessageID != panelID {
			continue
		}
		if seq, ok := extractPanelEventSeq(e.Text); ok {
			seqHistory = append(seqHistory, seq)
			if seq < lastSeq {
				h.botHTTP.mu.Unlock()
				t.Fatalf("R07-B violated: event seq regressed from #%d to #%d! seqs=%v text=%q", lastSeq, seq, seqHistory, e.Text)
			}
			lastSeq = seq
		}
		if seen2of5 && strings.Contains(e.Text, "已处理 1/5") {
			h.botHTTP.mu.Unlock()
			t.Fatalf("R07-B violated: stale 1/5 edit overwrote 2/5! text=%q", e.Text)
		}
		if strings.Contains(e.Text, "已处理 2/5") {
			seen2of5 = true
		}
	}
	h.botHTTP.mu.Unlock()
	if !seen2of5 || lastSeq < seqSlot1 {
		t.Fatalf("expected auto-progress to reach 2/5 (seq>=%d), seen2of5=%v seqHistory=%v", seqSlot1, seen2of5, seqHistory)
	}

	// Verify in-memory ps.m13TaskLastSnapshot was NOT overwritten with stale seqSlot0!
	h.svc.sessions.mu.RLock()
	for _, ps := range h.svc.sessions.sessions {
		ps.mu.Lock()
		if ps.panelMessageID == panelID && ps.m13TaskLastSnapshot != nil {
			if ps.m13TaskLastSnapshot.Seq < seqSlot1 {
				gotSeq := ps.m13TaskLastSnapshot.Seq
				ps.mu.Unlock()
				h.svc.sessions.mu.RUnlock()
				t.Fatalf("R07-B violated: in-memory ps.m13TaskLastSnapshot regressed to seq=%d (<%d)", gotSeq, seqSlot1)
			}
		}
		ps.mu.Unlock()
	}
	h.svc.sessions.mu.RUnlock()

	// Release slot 1 -> finishes cleanly with quota 5/0!
	close(afterSlot1)
	h.botHTTP.waitFor(t, "r07b terminal", 4*time.Second, func() bool {
		txt, _ := h.botHTTP.lastPanelLocked(panelID)
		return strings.Contains(txt, "【测速任务已完成】")
	})
	costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, taskID)
	if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
		t.Fatalf("unexpected quota reconciliation: %+v", costSum)
	}
	t.Logf("[M13-R07B] slot0_seq=#%d slot1_seq=#%d answer_hold=%s monotonic_seqs=%v regression=false settled=%d/%d reserved=%d/%d",
		seqSlot0, seqSlot1, holdDur.Round(time.Millisecond), seqHistory, costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
}

// TestM13_R07_C_ManualRefresh429AutoRecoveryWhileBackendSilent verifies M13-R07-C:
//   - Subtest 1: Exact Astra counterexample — default 3s progress interval, first auto progress
//     completes, backend stays COMPLETELY SILENT, manual [刷新] gets HTTP 429 retry_after=1s,
//     second click during backoff receives honest "退避结束后将自动刷新最新进度", and automatic
//     recovery editMessageText arrives right after 1s (~1.0s < 2.2s, well before 3s interval and
//     with ZERO new backend events)!
//   - Subtest 2: Recovery handles Telegram's `400 Bad Request: message is not modified` idempotently
//     (zero retry loop), AND revocation during manual-refresh 429 backoff suppresses the recovery edit!
func TestM13_R07_C_ManualRefresh429AutoRecoveryWhileBackendSilent(t *testing.T) {
	t.Run("429_retry_after_1s_recovers_while_backend_silent", func(t *testing.T) {
		afterSlot0 := make(chan struct{})
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
			progressInterval: 3 * time.Second, // formal default 3s!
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

		h.botHTTP.registerFile("doc_r07c1", "documents/r07c1.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r07c1", FileName: "r07c1.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r07c1 confirm page", 4*time.Second, func() bool {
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

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c1_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0

		// Wait for first automatic progress edit (1/5) to succeed; keep backend COMPLETELY SILENT afterward!
		h.botHTTP.waitFor(t, "first auto progress 1/5", 5*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "已处理 1/5")
		})

		// Inject HTTP 429 retry_after=1s on manual [刷新], keeping backend silent.
		_, activeMk := h.botHTTP.lastPanel(panelID)
		refBtn := m13FindBtn(t, activeMk, "刷新")
		h.waitButtonReady(t, panelID, refBtn)
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c1_ref1", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))

		// Wait for the 429 edit call to be recorded.
		h.botHTTP.waitFor(t, "manual refresh 429 hit", 3*time.Second, func() bool {
			for _, c := range h.botHTTP.calls {
				if c.Method == "editMessageText" && c.MessageID == panelID && c.HTTPStatus == http.StatusTooManyRequests {
					return true
				}
			}
			return false
		})

		// Click [刷新] a second time DURING the 1s backoff -> must honestly report backoff & keep recovery armed!
		time.Sleep(150 * time.Millisecond)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c1_ref2", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))
		h.botHTTP.waitFor(t, "second click honest backoff answer", 2*time.Second, func() bool {
			for _, a := range h.botHTTP.answers {
				if a.CallbackID == "cb_r07c1_ref2" {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var secondAnswer string
		for _, a := range h.botHTTP.answers {
			if a.CallbackID == "cb_r07c1_ref2" {
				secondAnswer = a.Text
			}
		}
		h.botHTTP.mu.Unlock()
		if !strings.Contains(secondAnswer, "退避结束后将自动刷新最新进度") {
			t.Fatalf("expected honest backoff answer, got %q", secondAnswer)
		}

		// Keep backend COMPLETELY SILENT: recovery editMessageText MUST fire automatically after retry_after=1s!
		h.botHTTP.waitFor(t, "automatic recovery edit after 1s 429 while backend silent", 2500*time.Millisecond, func() bool {
			var saw429 bool
			for _, c := range h.botHTTP.calls {
				if c.Method != "editMessageText" || c.MessageID != panelID {
					continue
				}
				if c.HTTPStatus == http.StatusTooManyRequests {
					saw429 = true
					continue
				}
				if saw429 && c.HTTPStatus == http.StatusOK {
					return true
				}
			}
			return false
		})

		h.botHTTP.mu.Lock()
		var t429, tRecover time.Time
		var recoverCount int
		for _, c := range h.botHTTP.calls {
			if c.Method != "editMessageText" || c.MessageID != panelID {
				continue
			}
			if c.HTTPStatus == http.StatusTooManyRequests && t429.IsZero() {
				t429 = c.At
				continue
			}
			if !t429.IsZero() {
				recoverCount++
				if tRecover.IsZero() {
					tRecover = c.At
				}
			}
		}
		h.botHTTP.mu.Unlock()
		gap := tRecover.Sub(t429)
		if gap < 950*time.Millisecond || gap >= 2200*time.Millisecond {
			t.Fatalf("expected 429 recovery gap right after 1s (950ms..2.2s), got %s", gap)
		}
		if recoverCount != 1 {
			t.Fatalf("expected strictly 1 recovery edit while backend silent, got %d", recoverCount)
		}

		// Release backend -> task finishes cleanly (quota 5/0)!
		close(afterSlot0)
		h.botHTTP.waitFor(t, "r07c1 terminal", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "【测速任务已完成】")
		})
		subj, _ := h.tgAuth.ResolveSubject(ctx, access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}, time.Time{})
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
		costSum, _ := h.st.GetTaskCostSummary(ctx, subj.OwnerID, tasks[0].ID)
		if costSum.SettledNodeUnits != 5 || costSum.ReservedNodeUnits != 0 {
			t.Fatalf("unexpected quota reconciliation: %+v", costSum)
		}
		t.Logf("[M13-R07C-silent-200] 429(1s)_recovery_gap=%s recover_edits=%d second_click_ans=%q settled=%d/%d reserved=%d/%d",
			gap.Round(time.Millisecond), recoverCount, secondAnswer,
			costSum.SettledNodeUnits, costSum.SettledWorkUnits, costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
	})

	t.Run("429_recovery_not_modified_idempotent_and_revoke_during_backoff_suppresses", func(t *testing.T) {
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

		// Enable authentic Telegram `400 Bad Request: message is not modified` detection!
		h.botHTTP.mu.Lock()
		h.botHTTP.autoDetectNotModified = true
		h.botHTTP.mu.Unlock()

		h.botHTTP.registerFile("doc_r07c2", "documents/r07c2.yaml", []byte(m13SyntheticNodesYAML))
		h.botHTTP.push(m13DMReplyDocUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA ×", Document{
			FileID: "doc_r07c2", FileName: "r07c2.yaml", FileSize: int64(len(m13SyntheticNodesYAML)),
		}))
		h.botHTTP.waitFor(t, "r07c2 confirm page", 4*time.Second, func() bool {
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

		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c2_conf", m13TestUserBUID, m13TestUserBUID, panelID, confBtn))
		<-h.beA.reachedSlot0
		h.botHTTP.waitFor(t, "r07c2 auto progress 1/5", 4*time.Second, func() bool {
			txt, _ := h.botHTTP.lastPanelLocked(panelID)
			return strings.Contains(txt, "已处理 1/5")
		})

		// Part 1: 429(1s) while backend silent -> recovery gets `400 message is not modified` and settles cleanly!
		_, activeMk := h.botHTTP.lastPanel(panelID)
		refBtn := m13FindBtn(t, activeMk, "刷新")
		h.waitButtonReady(t, panelID, refBtn)
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c2_ref1", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))

		h.botHTTP.waitFor(t, "recovery hits idempotent 400 NotModified", 3*time.Second, func() bool {
			var saw429 bool
			for _, c := range h.botHTTP.calls {
				if c.Method != "editMessageText" || c.MessageID != panelID {
					continue
				}
				if c.HTTPStatus == http.StatusTooManyRequests {
					saw429 = true
					continue
				}
				if saw429 && c.HTTPStatus == http.StatusBadRequest {
					return true
				}
			}
			return false
		})
		// Wait 400ms to confirm NotModified did NOT trigger a retry storm!
		time.Sleep(400 * time.Millisecond)
		h.botHTTP.mu.Lock()
		var t429, tNotMod time.Time
		var postNotModCalls int
		for _, c := range h.botHTTP.calls {
			if c.Method != "editMessageText" || c.MessageID != panelID {
				continue
			}
			if c.HTTPStatus == http.StatusTooManyRequests && t429.IsZero() {
				t429 = c.At
				continue
			}
			if !t429.IsZero() {
				if tNotMod.IsZero() {
					tNotMod = c.At
				} else {
					postNotModCalls++
				}
			}
		}
		h.botHTTP.mu.Unlock()
		notModGap := tNotMod.Sub(t429)
		if notModGap < 950*time.Millisecond || postNotModCalls != 0 {
			t.Fatalf("unexpected NotModified recovery behavior: gap=%s postNotModCalls=%d", notModGap, postNotModCalls)
		}

		// Part 2: Inject another 429(1s), then revoke User B DURING the 1s backoff -> ZERO recovery edit!
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_r07c2_ref2", m13TestUserBUID, m13TestUserBUID, panelID, refBtn))
		h.botHTTP.waitFor(t, "second 429 hit before revoke", 3*time.Second, func() bool {
			cnt := 0
			for _, c := range h.botHTTP.calls {
				if c.Method == "editMessageText" && c.MessageID == panelID && c.HTTPStatus == http.StatusTooManyRequests {
					cnt++
				}
			}
			return cnt >= 2
		})

		userBIdent := access.VerifiedTelegramIdentity{
			Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
		}
		subj, _ := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
		if _, err := h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "r07c2-test",
			IdempotencyKey:   "r07c2-revoke-during-429",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		}); err != nil {
			t.Fatalf("ChangeTelegramGrant(revoke): %v", err)
		}
		h.botHTTP.mu.Lock()
		callsAtRevoke := 0
		for _, c := range h.botHTTP.calls {
			if c.Method == "editMessageText" && c.MessageID == panelID {
				callsAtRevoke++
			}
		}
		h.botHTTP.mu.Unlock()

		// Wait past the 1s backoff -> ZERO editMessageText calls may occur!
		time.Sleep(1300 * time.Millisecond)
		h.botHTTP.mu.Lock()
		callsAfterWait := 0
		for _, c := range h.botHTTP.calls {
			if c.Method == "editMessageText" && c.MessageID == panelID {
				callsAfterWait++
			}
		}
		h.botHTTP.mu.Unlock()
		if callsAfterWait != callsAtRevoke {
			t.Fatalf("revoked user received %d recovery editMessageText calls after 429 wait!", callsAfterWait-callsAtRevoke)
		}

		close(afterSlot0)
		tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
		h.botHTTP.waitFor(t, "r07c2 terminal suppressed", 4*time.Second, func() bool {
			dels, _ := h.st.ListTelegramResultDeliveriesForTask(ctx, h.svc.BotKeyHash(), subj.OwnerID, tasks[0].ID)
			for _, d := range dels {
				if d.BackendID == "" && d.PageIndex == 0 && d.DeliveryStatus == store.TelegramDeliverySuppressed {
					return true
				}
			}
			return false
		})
		t.Logf("[M13-R07C-notmod+revoke] not_modified_gap=%s post_notmod_retries=0 edits_after_revoke_in_429=0 terminal=suppressed",
			notModGap.Round(time.Millisecond))
	})
}

// TestM13_PrepareRevokeDuringSubFetch_AccurateWording verifies the non-blocking wording fix:
// when User B's `use` permission is revoked DURING external subscription fetch (so 1 synthetic
// subscription fetch actually occurred), the panel accurately states "已停止处理，未创建任务"
// and NEVER falsely claims "未读取外部来源".
func TestM13_PrepareRevokeDuringSubFetch_AccurateWording(t *testing.T) {
	h := newM13HTTPHarness(t, m13HTTPHarnessOpts{
		progressInterval: 30 * time.Millisecond,
	})
	ctx := context.Background()
	subURL := "https://sub-revoke-midfetch.example.invalid/feed"
	h.reader.subBodyByURL[subURL] = []byte(m13SyntheticNodesYAML)

	userBIdent := access.VerifiedTelegramIdentity{
		Kind: access.TelegramActorPersonal, UserID: m13TestUserBUID, ChatID: m13TestUserBUID, ChatType: access.ChatPrivate,
	}
	subj, err := h.tgAuth.ResolveSubject(ctx, userBIdent, time.Time{})
	if err != nil || !subj.EffectiveUse {
		t.Fatalf("ResolveSubject(userB): %+v err=%v", subj, err)
	}

	// Revoke User B right as the synthetic subscription HTTP fetch runs!
	h.reader.onFetchHTTPS = func(rawURL string) {
		if rawURL != subURL {
			return
		}
		_, _ = h.st.ChangeTelegramGrant(ctx, h.cfg.Telegram.Keys, store.GrantChangeInput{
			CallerID:         "prepare-revoke-wording-test",
			IdempotencyKey:   "revoke-mid-subfetch",
			TelegramUID:      m13TestUserBUID,
			Permission:       store.PermissionUse,
			Enabled:          false,
			ExpectedRevision: subj.Revision,
		})
	}

	h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestUserBUID, "/ping?s=beA "+subURL))
	h.botHTTP.waitFor(t, "prepare aborted panel after mid-fetch revoke", 4*time.Second, func() bool {
		if len(h.botHTTP.sent) == 0 {
			return false
		}
		txt, _ := h.botHTTP.lastPanelLocked(h.botHTTP.sent[0].MessageID)
		return strings.Contains(txt, "【会话已结束】")
	})

	h.botHTTP.mu.Lock()
	panelID := h.botHTTP.sent[0].MessageID
	h.botHTTP.mu.Unlock()
	finalText, _ := h.botHTTP.lastPanel(panelID)

	if h.reader.subFetches.Load() != 1 {
		t.Fatalf("expected exactly 1 synthetic subscription fetch before mid-fetch revoke, got %d", h.reader.subFetches.Load())
	}
	if !strings.Contains(finalText, "已停止处理，未创建任务") {
		t.Fatalf("expected accurate wording '已停止处理，未创建任务', got:\n%s", finalText)
	}
	if strings.Contains(finalText, "未读取外部来源") {
		t.Fatalf("inaccurate wording '未读取外部来源' appeared after 1 actual fetch:\n%s", finalText)
	}
	tasks, _, _, _, _ := h.st.ListTasks(ctx, subj.OwnerID, 5, false, 0, "")
	if len(tasks) != 0 || h.beA.dials.Load() != 0 {
		t.Fatalf("expected 0 tasks and 0 dials, got tasks=%d dials=%d", len(tasks), h.beA.dials.Load())
	}
	t.Logf("[M13-PrepareRevokeWording] sub_fetches=1 tasks=0 dials=0 wording_accurate=true")
}
