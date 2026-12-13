package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	m13TextRenderVersion      = "m13-text-v1"
	m13MaxResultRetries       = 3
	m13StatusTasksLimit       = 6
	m13StatusPanelTTL         = 15 * time.Minute
	m13MaxTextPageRunes       = 3600 // conservative margin below Telegram's 4096-rune limit
	m13MaxBackendsInlineLines = 6
)

func (ps *panelSession) renderM13TaskActiveLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
) (string, *InlineKeyboardMarkup, error) {
	var b strings.Builder
	if ps.m13TaskReplay {
		b.WriteString("【已关联本人历史任务（未重复执行）】\n")
		if ps.m13LastErrorNote != "" {
			b.WriteString(ps.m13LastErrorNote + "\n")
		}
	} else if ps.m13TaskCancelRequested {
		b.WriteString("【取消请求已登记 · 等待真实终态】\n")
		b.WriteString("（未排队/等待中的后端不会新拨号；运行中后端不承诺远端确认停止，请以最终状态为准）\n")
	} else {
		b.WriteString("【正在测速】\n")
	}

	if ps.m13TaskID != "" {
		fmt.Fprintf(&b, "任务：%s\n", ps.m13TaskID)
	}
	if snap := ps.m13TaskLastSnapshot; snap != nil {
		processed := snap.Summary.Completed + snap.Summary.Failed
		fmt.Fprintf(&b, "正在测速 · 已处理 %d/%d · 可用 %d · 失败 %d\n",
			processed, snap.Summary.Total, snap.Summary.Usable, snap.Summary.Failed)
		if snap.Seq > 0 {
			fmt.Fprintf(&b, "事件序号：#%d\n", snap.Seq)
		}
	} else if ps.m13TaskPlannedNodes > 0 {
		fmt.Fprintf(&b, "正在测速 · 已处理 0/%d · 可用 0 · 失败 0\n", ps.m13TaskPlannedNodes)
	}

	if len(ps.m13TaskUnitPlans) > 0 || (ps.m13TaskLastSnapshot != nil && len(ps.m13TaskLastSnapshot.Units) > 0) {
		lines := formatTaskUnitProgressLinesLocked(ps, nil)
		for _, ln := range lines {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
	}

	refBtn, err := signBtn("刷新", "tref", panelAction{Kind: actTaskRefresh})
	if err != nil {
		return "", nil, err
	}
	cancBtn, err := signBtn("取消测速", "tcan", panelAction{Kind: actTaskCancel})
	if err != nil {
		return "", nil, err
	}
	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{{refBtn, cancBtn}},
	}, nil
}

func (ps *panelSession) renderM13TaskTerminalLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
) (string, *InlineKeyboardMarkup, error) {
	text := formatTaskTerminalSummary(ps.m13TaskID, ps.m13TaskLastSnapshot, ps.m13TaskLastCostSummary, ps.m13TaskUnitPlans, ps.m13TaskReplay, ps.m13LastErrorNote, ps.isDM)
	if ps.isDM && ps.m13TaskID != "" && !ps.m13TaskDeliverySuppressed {
		viewBtn, err := signBtn("重新查看文字结果", "tres", panelAction{Kind: actTaskViewResult})
		if err == nil {
			return text, &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{viewBtn}}}, nil
		}
	}
	ps.currentActions = nil
	return text, nil, nil
}

func formatTaskUnitProgressLinesLocked(ps *panelSession, dispatchStates []scheduler.UnitDispatchState) []string {
	stateByUnit := make(map[string]scheduler.UnitDispatchState, len(dispatchStates))
	for _, st := range dispatchStates {
		stateByUnit[st.UnitID] = st
	}
	var lines []string
	if snap := ps.m13TaskLastSnapshot; snap != nil && len(snap.Units) > 0 {
		for i, u := range snap.Units {
			if i >= m13MaxBackendsInlineLines {
				lines = append(lines, fmt.Sprintf("…其余 %d 台后端已折叠（汇总与取消入口保持可用）", len(snap.Units)-i))
				break
			}
			done := u.Stats.CompletedSlots + u.Stats.FailedSlots + u.Stats.ConflictSlots
			total := u.Stats.TotalNodes
			if total == 0 {
				total = len(u.Slots)
			}
			// M13-R04: Never display stale remote queue notice once slots have started completing or unit is terminal.
			remoteQueue := ps.m13TaskRemoteQueues[u.ID]
			if done > 0 || u.Status.IsTerminal() {
				remoteQueue = ""
			}
			phaseLabel := formatUnitPhaseCN(u.Status, stateByUnit[u.ID], remoteQueue)
			lines = append(lines, fmt.Sprintf("%s %d/%d %s", u.BackendID, done, total, phaseLabel))
		}
		return lines
	}
	for i, up := range ps.m13TaskUnitPlans {
		if i >= m13MaxBackendsInlineLines {
			lines = append(lines, fmt.Sprintf("…其余 %d 台后端已折叠", len(ps.m13TaskUnitPlans)-i))
			break
		}
		lines = append(lines, fmt.Sprintf("%s 0/%d 已排队", up.BackendAlias, up.NodeCost))
	}
	return lines
}

func formatUnitPhaseCN(unitStatus store.TaskStatus, ds scheduler.UnitDispatchState, remoteQueue string) string {
	switch unitStatus {
	case store.TaskSucceeded:
		return "已完成"
	case store.TaskPartial:
		return "部分完成"
	case store.TaskFailed:
		return "失败"
	case store.TaskCancelled:
		return "已取消"
	case store.TaskInterrupted:
		return "已中断"
	case store.TaskRunning:
		if remoteQueue != "" {
			return "运行中（" + remoteQueue + "）"
		}
		return "运行中"
	default:
		switch ds.Phase {
		case scheduler.PhaseWaitingPredecessor:
			return "等待前序后端"
		case scheduler.PhaseWaitingCapacity:
			return "等待并发容量"
		case scheduler.PhaseQueued:
			if remoteQueue != "" {
				return "已排队（" + remoteQueue + "）"
			}
			return "已排队"
		case scheduler.PhaseRunning:
			if remoteQueue != "" {
				return "运行中（" + remoteQueue + "）"
			}
			return "运行中"
		default:
			return "已排队"
		}
	}
}

func formatTaskStatusCN(st store.TaskStatus) string {
	switch st {
	case store.TaskQueued:
		return "排队中"
	case store.TaskRunning:
		return "运行中"
	case store.TaskSucceeded:
		return "已完成"
	case store.TaskPartial:
		return "部分完成"
	case store.TaskFailed:
		return "执行失败"
	case store.TaskCancelled:
		return "已取消"
	case store.TaskInterrupted:
		return "服务重启中断"
	default:
		return string(st)
	}
}

func formatTaskTerminalSummary(
	taskID string,
	snap *store.TaskSnapshot,
	costSum *store.TaskCostSummary,
	unitPlans []command.UnitPlanSummary,
	isReplay bool,
	extraNote string,
	isDM bool,
) string {
	var b strings.Builder
	statusLabel := "已结束"
	if snap != nil {
		statusLabel = formatTaskStatusCN(snap.Status)
	}
	fmt.Fprintf(&b, "【测速任务%s】\n", statusLabel)
	if taskID != "" {
		fmt.Fprintf(&b, "任务：%s\n", taskID)
	}
	if isReplay && extraNote != "" {
		b.WriteString(extraNote + "\n")
	}

	if snap != nil {
		modeLabel := "仅延迟（不下载）"
		if snap.Mode == "speed" {
			modeLabel = "下载测速"
		}
		fmt.Fprintf(&b, "模式：%s · 状态：%s · 终态序号：#%d\n", modeLabel, statusLabel, snap.Seq)
		fmt.Fprintf(&b, "总槽位：%d · 已完成 %d（可用 %d）· 失败 %d · 缺失 %d\n",
			snap.Summary.Total, snap.Summary.Completed, snap.Summary.Usable,
			snap.Summary.Failed, snap.Summary.Missing)
		for _, u := range snap.Units {
			total := u.Stats.TotalNodes
			if total == 0 {
				total = len(u.Slots)
			}
			fmt.Fprintf(&b, "• %s：%s（完成 %d / 可用 %d / 失败 %d / 缺失 %d / 总 %d）",
				u.BackendID, formatTaskStatusCN(u.Status),
				u.Stats.CompletedSlots, u.Stats.UsableSlots,
				u.Stats.FailedSlots+u.Stats.ConflictSlots, u.Stats.MissingSlots, total)
			if u.ReasonCode != "" && u.Status != store.TaskSucceeded {
				fmt.Fprintf(&b, " [%s]", formatSafeReasonCodeCN(u.ReasonCode))
			}
			b.WriteByte('\n')
		}
	}

	if costSum != nil {
		fmt.Fprintf(&b, "计划费用：%d 节点单元 / %d 工作单元\n", costSum.PlannedNodeUnits, costSum.PlannedWorkUnits)
		fmt.Fprintf(&b, "结算费用：%d 节点单元 / %d 工作单元", costSum.SettledNodeUnits, costSum.SettledWorkUnits)
		if costSum.ReleasedNodeUnits > 0 || costSum.ReleasedWorkUnits > 0 {
			fmt.Fprintf(&b, "（已释放未认领：%d 节点 / %d 工作）", costSum.ReleasedNodeUnits, costSum.ReleasedWorkUnits)
		}
		if costSum.ReservedNodeUnits > 0 || costSum.ReservedWorkUnits > 0 {
			fmt.Fprintf(&b, "（预留中：%d 节点 / %d 工作）", costSum.ReservedNodeUnits, costSum.ReservedWorkUnits)
		}
		b.WriteByte('\n')
	}

	hasUDP := false
	for _, up := range unitPlans {
		for _, m := range up.Matrices {
			if m == string(miaospeed.MatrixUDPType) {
				hasUDP = true
				break
			}
		}
	}
	if hasUDP {
		b.WriteString("说明：UDP 仅下发，暂不展示。\n")
	}
	if !isDM {
		b.WriteString("说明：群聊仅展示脱敏汇总，不含节点明细；请私聊发送 /status 查看本人详细结果。\n")
	} else {
		b.WriteString("说明：当前为 M13 脱敏文字回传（不含完整 IP、原始链接或规则名；基础结果图属 M14）。")
	}
	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes)
}

func formatSafeReasonCodeCN(code string) string {
	switch strings.TrimSpace(code) {
	case "", "ok":
		return "正常"
	case "cancelled", "cancelled_while_queued":
		return "已取消"
	case "interrupted_on_restart":
		return "服务重启中断"
	case "missing":
		return "缺失"
	case "timeout", "deadline_exceeded":
		return "超时"
	case "dial_failed", "connect_failed":
		return "连接失败"
	case "auth_revoked", "auth_denied", "auth_expired":
		return "授权失效中止"
	case "conflict":
		return "槽位冲突"
	case "node_failed":
		return "节点失败"
	default:
		return code
	}
}

// launchTaskTracker subscribes to the shared post-commit events.Broker BEFORE reading SQLite,
// streams throttled monotonic progress updates, and delivers safe terminal text results (§3.3, §3.4).
func (s *Service) launchTaskTracker(ps *panelSession, ownerID, taskID string) {
	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		return
	}
	s.bgWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.bgWG.Done()
		s.runTaskTracker(ps, ownerID, taskID)
	}()
}

func pruneStaleQueuesFromSnapshotLocked(ps *panelSession, snap *store.TaskSnapshot) {
	if ps == nil || snap == nil || len(ps.m13TaskRemoteQueues) == 0 {
		return
	}
	for _, u := range snap.Units {
		done := u.Stats.CompletedSlots + u.Stats.FailedSlots + u.Stats.ConflictSlots
		if done > 0 || u.Status.IsTerminal() {
			delete(ps.m13TaskRemoteQueues, u.ID)
		}
	}
}

// executeM13TaskPanelProgressEdit is the SINGLE authoritative progress-edit path for a running
// task panel, used by runTaskTracker (for both automatic progress and manual [刷新] intents)
// and as the strict fallback for historical replayed active task panels without a tracker (M13-R07).
//
// Invariants enforced strictly inside ps.editMu right before EditMessageText:
//   - M13-R03: respects unified per-panel 429 deadline (and progress_min_interval for auto progress).
//   - M13-R05: refuses to edit if terminal/delivered/suppressed (memory + SQLite).
//   - M13-R07-A: re-verifies live zero-time M07 authorization AFTER lock waits / callback answers.
//   - M13-R07-B: fetches fresh SQLite snapshot inside editMu and enforces monotonic snap.Seq updates.
//   - M13-R07-C: preserves m13TaskManualRefreshWanted on explicit 429 and returns retryAfter so
//     runTaskTracker arms a recovery timer independent of backend events; NotModified counts as clean success.
func (s *Service) executeM13TaskPanelProgressEdit(
	ctx context.Context,
	ps *panelSession,
	ownerID, taskID string,
	isManual bool,
) (requeueWait time.Duration, becameTerminal bool) {
	if s.isShuttingDown() || ctx.Err() != nil {
		return 0, false
	}
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		ps.mu.Lock()
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}

	ps.mu.Lock()
	if ps.m13TaskManualRefreshWanted {
		isManual = true
	}
	if ps.cleared || ps.editDeliveryUnknown || ps.m13TaskTerminal || ps.m13TaskTerminalDelivered ||
		ps.m13TaskDeliverySuppressed || ps.state != store.TelegramSessionStateTaskActive || ps.panelMessageID <= 0 {
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	nowCheck := time.Now()
	var wait time.Duration
	if remRL := ps.panelRateLimitRemainingLocked(nowCheck); remRL > wait {
		wait = remRL
	}
	if !isManual && !ps.panelLastEditAt.IsZero() {
		elapsed := nowCheck.Sub(ps.panelLastEditAt)
		if elapsed < s.progressMinInterval {
			if remTh := s.progressMinInterval - elapsed; remTh > wait {
				wait = remTh
			}
		}
	}
	if wait > 0 {
		ps.mu.Unlock()
		return wait, false
	}
	ps.mu.Unlock()

	ps.editMu.Lock()
	defer ps.editMu.Unlock()

	if s.isShuttingDown() || ctx.Err() != nil {
		return 0, false
	}
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		ps.mu.Lock()
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}

	ps.mu.Lock()
	if ps.m13TaskManualRefreshWanted {
		isManual = true
	}
	if ps.cleared || ps.editDeliveryUnknown || ps.m13TaskTerminal || ps.m13TaskTerminalDelivered ||
		ps.m13TaskDeliverySuppressed || ps.state != store.TelegramSessionStateTaskActive || ps.panelMessageID <= 0 {
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	nowInner := time.Now()
	var innerWait time.Duration
	if remRL := ps.panelRateLimitRemainingLocked(nowInner); remRL > innerWait {
		innerWait = remRL
	}
	if !isManual && !ps.panelLastEditAt.IsZero() {
		elapsed := nowInner.Sub(ps.panelLastEditAt)
		if elapsed < s.progressMinInterval {
			if remTh := s.progressMinInterval - elapsed; remTh > innerWait {
				innerWait = remTh
			}
		}
	}
	if innerWait > 0 {
		ps.mu.Unlock()
		return innerWait, false
	}
	actor := ps.actorIdentity()
	scope := ps.scope()
	chatID := ps.chatID
	panelMsgID := ps.panelMessageID
	ps.mu.Unlock()

	// Fresh authoritative SQLite snapshot read INSIDE editMu so no older snapshot can ever race ahead!
	snap, sErr := s.store.GetTaskSnapshot(ctx, ownerID, taskID)
	if sErr != nil || snap == nil {
		return 0, false
	}
	if snap.Status.IsTerminal() {
		ps.mu.Lock()
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, true // Terminal delivery handles final edit strictly; never edit progress on terminal!
	}
	dispatchStates := s.scheduler.UnitDispatchStates(taskID)

	// M13-R07-A: Mandatory live zero-time M07 authorization recheck AFTER callback answer,
	// AFTER editMu acquisition, AFTER backoff wait, and IMMEDIATELY BEFORE EditMessageText!
	if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
		ps.mu.Lock()
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		ps.mu.Lock()
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}

	ps.mu.Lock()
	if ps.cleared || ps.editDeliveryUnknown || ps.m13TaskTerminal || ps.m13TaskTerminalDelivered ||
		ps.m13TaskDeliverySuppressed || ps.state != store.TelegramSessionStateTaskActive || ps.panelMessageID <= 0 {
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	if remRL := ps.panelRateLimitRemainingLocked(time.Now()); remRL > 0 {
		ps.mu.Unlock()
		return remRL, false
	}
	// M13-R07-B: Strict monotonic snapshot guard — never let an older snapshot overwrite a newer one!
	if !ps.updateTaskSnapshotMonotonicLocked(snap) {
		ps.mu.Unlock()
		return 0, false
	}
	pruneStaleQueuesFromSnapshotLocked(ps, snap)
	editRev := ps.rev
	text, markup, rErr := ps.renderM13ProgressWithDispatchLocked(s.callbackSecret, dispatchStates)
	ps.mu.Unlock()
	if rErr != nil {
		return 0, false
	}

	edited, err := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
		ChatID:      chatID,
		MessageID:   panelMsgID,
		Text:        text,
		ReplyMarkup: markup,
	})
	if err == nil {
		if edited.MessageID != panelMsgID || edited.Chat.ID != chatID {
			ps.mu.Lock()
			ps.editDeliveryUnknown = true
			ps.lastDeliveryStatus = store.TelegramDeliveryUnknown
			ps.m13TaskManualRefreshWanted = false
			ps.m13TaskManualRefresh429Tries = 0
			ps.mu.Unlock()
			return 0, false
		}
		s.stats.messagesEdited.Add(1)
		nowDone := time.Now()
		ps.mu.Lock()
		if editRev > ps.deliveredRev {
			ps.deliveredRev = editRev
		}
		ps.lastDeliveryStatus = store.TelegramDeliverySent
		ps.recordPanelEditSuccessLocked(nowDone)
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	if IsMessageNotModifiedError(err) {
		// M13-R07-C: Unchanged content on recovery refresh counts as clean idempotent completion.
		nowDone := time.Now()
		ps.mu.Lock()
		if editRev > ps.deliveredRev {
			ps.deliveredRev = editRev
		}
		ps.lastDeliveryStatus = store.TelegramDeliverySent
		ps.recordPanelEditSuccessLocked(nowDone)
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	if isExplicitRateLimit(err) {
		rlWait := extractRetryAfter(err)
		until := time.Now().Add(rlWait)
		ps.mu.Lock()
		ps.recordPanelRateLimitLocked(until)
		if isManual {
			ps.m13TaskManualRefresh429Tries++
			if ps.m13TaskManualRefresh429Tries > m13MaxResultRetries {
				ps.m13TaskManualRefreshWanted = false
				ps.mu.Unlock()
				return 0, false
			}
			ps.m13TaskManualRefreshWanted = true
		}
		ps.mu.Unlock()
		return rlWait, false
	}
	if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
		ps.mu.Lock()
		ps.editDeliveryUnknown = true
		ps.lastDeliveryStatus = store.TelegramDeliveryUnknown
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
		return 0, false
	}
	ps.mu.Lock()
	ps.m13TaskManualRefreshWanted = false
	ps.m13TaskManualRefresh429Tries = 0
	ps.mu.Unlock()
	return 0, false
}

func (s *Service) runTaskTracker(ps *panelSession, ownerID, taskID string) {
	ps.mu.Lock()
	if ps.m13TaskRefreshWakeCh == nil {
		ps.m13TaskRefreshWakeCh = make(chan struct{}, 1)
	}
	refreshWakeCh := ps.m13TaskRefreshWakeCh
	ps.m13TaskTrackerActive = true
	ps.mu.Unlock()
	defer func() {
		ps.mu.Lock()
		ps.m13TaskTrackerActive = false
		ps.m13TaskManualRefreshWanted = false
		ps.m13TaskManualRefresh429Tries = 0
		ps.mu.Unlock()
	}()

	// Step 1: Subscribe to shared events.Broker BEFORE any SQLite read (§3.3)!
	sub, unsub := s.broker.Subscribe(taskID)
	defer func() {
		if unsub != nil {
			unsub()
		}
	}()

	var lastSeq int64
	var pendingEditTimer *time.Timer
	var pendingEditCh <-chan time.Time
	var pendingEditDeadline time.Time

	stopPendingTimer := func() {
		if pendingEditTimer != nil {
			if !pendingEditTimer.Stop() {
				select {
				case <-pendingEditTimer.C:
				default:
				}
			}
			pendingEditTimer = nil
			pendingEditCh = nil
			pendingEditDeadline = time.Time{}
		}
	}
	defer stopPendingTimer()

	armPendingTimer := func(delay time.Duration) {
		if delay < 10*time.Millisecond {
			delay = 10 * time.Millisecond
		}
		stopPendingTimer()
		pendingEditDeadline = time.Now().Add(delay)
		pendingEditTimer = time.NewTimer(delay)
		pendingEditCh = pendingEditTimer.C
	}

	// M13-R04: Parse real persisted `unit.queue` (`queuing` field) and clear stale remote queue
	// state whenever `queuing <= 0`, `slot.updated`, or `unit.finished` arrives for that unit.
	applyRemoteQueueEvent := func(ev store.EventRecord) {
		if ev.PublicDeltaJSON == "" {
			return
		}
		switch ev.Kind {
		case "unit.queue":
			var delta struct {
				UnitID  string `json:"unit_id"`
				Queuing int    `json:"queuing"`
			}
			if err := json.Unmarshal([]byte(ev.PublicDeltaJSON), &delta); err != nil || delta.UnitID == "" {
				return
			}
			ps.mu.Lock()
			if delta.Queuing > 0 {
				if ps.m13TaskRemoteQueues == nil {
					ps.m13TaskRemoteQueues = make(map[string]string)
				}
				// Strictly report Miaospeed remote queuing value; NEVER invent local queue rank ("前面还有").
				ps.m13TaskRemoteQueues[delta.UnitID] = fmt.Sprintf("远端排队 %d", delta.Queuing)
			} else if ps.m13TaskRemoteQueues != nil {
				delete(ps.m13TaskRemoteQueues, delta.UnitID)
			}
			ps.mu.Unlock()
		case "slot.updated", "unit.finished":
			var delta struct {
				UnitID string `json:"unit_id"`
			}
			if err := json.Unmarshal([]byte(ev.PublicDeltaJSON), &delta); err != nil || delta.UnitID == "" {
				return
			}
			ps.mu.Lock()
			if ps.m13TaskRemoteQueues != nil {
				delete(ps.m13TaskRemoteQueues, delta.UnitID)
			}
			ps.mu.Unlock()
		}
	}

	catchUpFromDB := func(ctx context.Context) (terminal bool, changed bool, err error) {
		for extraCatchup := 0; ; {
			evs, earliestSeq, status, curSeq, lErr := s.store.ListEventsAfter(ctx, ownerID, taskID, lastSeq, 200)
			if lErr != nil {
				return false, changed, lErr
			}

			// Detect stale cursor (pruned events -> reset) and recover cleanly from SQLite snapshot!
			if lastSeq > 0 && earliestSeq > 0 && earliestSeq > lastSeq+1 {
				snap, sErr := s.store.GetTaskSnapshot(ctx, ownerID, taskID)
				if sErr != nil {
					return false, changed, sErr
				}
				if snap.Seq > lastSeq {
					lastSeq = snap.Seq
					changed = true
				}
				ps.mu.Lock()
				if !ps.m13TaskTerminal {
					ps.updateTaskSnapshotMonotonicLocked(snap)
				}
				pruneStaleQueuesFromSnapshotLocked(ps, snap)
				ps.mu.Unlock()
				if snap.Status.IsTerminal() {
					return true, true, nil
				}
				// Continue draining any newer events committed after snapshot.
				if curSeq <= lastSeq {
					return status.IsTerminal(), changed, nil
				}
				continue
			}

			for _, ev := range evs {
				if ev.Seq <= lastSeq {
					continue // deduplicate by (task, seq)
				}
				lastSeq = ev.Seq
				changed = true
				applyRemoteQueueEvent(ev)
			}

			if len(evs) < 200 || lastSeq >= curSeq {
				snap, sErr := s.store.GetTaskSnapshot(ctx, ownerID, taskID)
				if sErr == nil && snap != nil {
					ps.mu.Lock()
					if !ps.m13TaskTerminal {
						ps.updateTaskSnapshotMonotonicLocked(snap)
					}
					pruneStaleQueuesFromSnapshotLocked(ps, snap)
					ps.mu.Unlock()
					if snap.Status.IsTerminal() {
						return true, true, nil
					}
					// Never advance lastSeq past unread events! If newer events (such as unit.queue)
					// landed between ListEventsAfter and GetTaskSnapshot, loop to drain them so
					// applyRemoteQueueEvent never skips an event.
					if snap.Seq > lastSeq {
						changed = true
						if extraCatchup < 3 {
							extraCatchup++
							continue
						}
					}
				}
				return status.IsTerminal(), changed, nil
			}
		}
	}

	computeNextProgressWait := func(now time.Time, isManual bool) time.Duration {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		if ps.m13TaskManualRefreshWanted {
			isManual = true
		}
		var wait time.Duration
		if remRL := ps.panelRateLimitRemainingLocked(now); remRL > wait {
			wait = remRL
		}
		if !isManual && !ps.panelLastEditAt.IsZero() {
			elapsed := now.Sub(ps.panelLastEditAt)
			if elapsed < s.progressMinInterval {
				if remTh := s.progressMinInterval - elapsed; remTh > wait {
					wait = remTh
				}
			}
		}
		return wait
	}

	// scheduleProgressEdit returns true if the task transitioned to terminal and was finalized.
	scheduleProgressEdit := func(isManual bool) bool {
		ps.mu.Lock()
		if ps.m13TaskManualRefreshWanted {
			isManual = true
		}
		ps.mu.Unlock()

		wait := computeNextProgressWait(time.Now(), isManual)
		if wait <= 0 {
			stopPendingTimer()
			nextWait, becameTerminal := s.executeM13TaskPanelProgressEdit(s.subCtx, ps, ownerID, taskID, isManual)
			if becameTerminal {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return true
			}
			if nextWait > 0 {
				armPendingTimer(nextWait)
			}
			return false
		}
		desired := time.Now().Add(wait)
		if pendingEditTimer == nil || desired.Before(pendingEditDeadline) {
			armPendingTimer(wait)
		}
		return false
	}

	// Step 2: Initial catch-up right after Subscribe (handles tasks that finished BEFORE Subscribe!).
	term, changed, err := catchUpFromDB(s.subCtx)
	if err != nil && !errors.Is(err, context.Canceled) {
		s.logf("task tracker initial catchup failed: %s", s.redactErr(err))
	}
	if term {
		stopPendingTimer()
		s.finalizeAndDeliverTask(ps, ownerID, taskID)
		return
	}
	ps.mu.Lock()
	initialManual := ps.m13TaskManualRefreshWanted
	ps.mu.Unlock()
	if changed || initialManual {
		if scheduleProgressEdit(initialManual) {
			return
		}
	}

	// Step 3: Event loop woken by Broker Notify, Overflow (re-subscribe + catchup), manual [刷新]
	// wakeups (M13-R07), pending throttle/429 timer, or conservative safety poll ticker.
	pollTicker := time.NewTicker(max(s.progressMinInterval, 500*time.Millisecond))
	defer pollTicker.Stop()

	for {
		select {
		case <-s.subCtx.Done():
			return

		case <-refreshWakeCh:
			// Drain any coalesced manual refresh signal.
			select {
			case <-refreshWakeCh:
			default:
			}
			term, _, cErr := catchUpFromDB(s.subCtx)
			if cErr != nil {
				if s.subCtx.Err() != nil {
					return
				}
				continue
			}
			if term {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			ps.mu.Lock()
			manualWanted := ps.m13TaskManualRefreshWanted
			ps.mu.Unlock()
			if manualWanted {
				if scheduleProgressEdit(true) {
					return
				}
			}

		case <-sub.Overflow:
			// Broker buffer overflowed -> unsubscribe, re-subscribe FIRST, then catch up from SQLite!
			unsub()
			sub, unsub = s.broker.Subscribe(taskID)
			term, changed, cErr := catchUpFromDB(s.subCtx)
			if cErr != nil {
				if s.subCtx.Err() != nil {
					return
				}
				continue
			}
			if term {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			if changed {
				if scheduleProgressEdit(false) {
					return
				}
			}

		case seq := <-sub.Notify:
			// Drain any burst notifications so we do one batched DB read.
			maxNotified := seq
		drainLoop:
			for {
				select {
				case nextSeq := <-sub.Notify:
					if nextSeq > maxNotified {
						maxNotified = nextSeq
					}
				default:
					break drainLoop
				}
			}
			if maxNotified <= lastSeq {
				continue
			}
			term, changed, cErr := catchUpFromDB(s.subCtx)
			if cErr != nil {
				if s.subCtx.Err() != nil {
					return
				}
				continue
			}
			if term {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			if changed {
				if scheduleProgressEdit(false) {
					return
				}
			}

		case <-pendingEditCh:
			pendingEditTimer = nil
			pendingEditCh = nil
			pendingEditDeadline = time.Time{}
			term, _, cErr := catchUpFromDB(s.subCtx)
			if cErr != nil {
				if s.subCtx.Err() != nil {
					return
				}
			} else if term {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			ps.mu.Lock()
			isManual := ps.m13TaskManualRefreshWanted
			ps.mu.Unlock()
			nextWait, becameTerminal := s.executeM13TaskPanelProgressEdit(s.subCtx, ps, ownerID, taskID, isManual)
			if becameTerminal {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			if nextWait > 0 {
				armPendingTimer(nextWait)
			}

		case <-pollTicker.C:
			term, changed, cErr := catchUpFromDB(s.subCtx)
			if cErr != nil {
				if s.subCtx.Err() != nil {
					return
				}
				continue
			}
			if term {
				stopPendingTimer()
				s.finalizeAndDeliverTask(ps, ownerID, taskID)
				return
			}
			ps.mu.Lock()
			manualWanted := ps.m13TaskManualRefreshWanted
			ps.mu.Unlock()
			if changed || manualWanted {
				if scheduleProgressEdit(manualWanted) {
					return
				}
			}
		}
	}
}

func (ps *panelSession) renderM13ProgressWithDispatchLocked(
	callbackSecret []byte,
	dispatchStates []scheduler.UnitDispatchState,
) (string, *InlineKeyboardMarkup, error) {
	ps.currentActions = make(map[string]panelAction)
	signBtn := func(label, actCode string, act panelAction) (InlineKeyboardButton, error) {
		data, err := SignCallbackToken(callbackSecret, ps.botID, CallbackToken{
			SessionID: ps.id,
			Revision:  ps.rev,
			Action:    actCode,
		})
		if err != nil {
			return InlineKeyboardButton{}, err
		}
		ps.currentActions[actCode] = act
		return InlineKeyboardButton{Text: label, CallbackData: data}, nil
	}

	var b strings.Builder
	if ps.m13TaskCancelRequested {
		b.WriteString("【取消请求已登记 · 等待真实终态】\n")
	}
	if snap := ps.m13TaskLastSnapshot; snap != nil {
		processed := snap.Summary.Completed + snap.Summary.Failed
		fmt.Fprintf(&b, "正在测速 · 已处理 %d/%d · 可用 %d · 失败 %d\n",
			processed, snap.Summary.Total, snap.Summary.Usable, snap.Summary.Failed)
		if snap.Seq > 0 {
			fmt.Fprintf(&b, "任务：%s · 序号 #%d\n", ps.m13TaskID, snap.Seq)
		}
	} else {
		fmt.Fprintf(&b, "正在测速 · 任务 %s\n", ps.m13TaskID)
	}

	for _, ln := range formatTaskUnitProgressLinesLocked(ps, dispatchStates) {
		b.WriteString(ln)
		b.WriteByte('\n')
	}

	refBtn, err := signBtn("刷新", "tref", panelAction{Kind: actTaskRefresh})
	if err != nil {
		return "", nil, err
	}
	cancBtn, err := signBtn("取消测速", "tcan", panelAction{Kind: actTaskCancel})
	if err != nil {
		return "", nil, err
	}
	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{{refBtn, cancBtn}},
	}, nil
}

func (s *Service) finalizeAndDeliverTask(ps *panelSession, ownerID, taskID string) {
	// Read authoritative final snapshot + quota cost summary strictly from SQLite.
	snap, sErr := s.store.GetTaskSnapshot(s.outboundCtx, ownerID, taskID)
	if sErr != nil || snap == nil {
		return
	}
	costSum, _ := s.store.GetTaskCostSummary(s.outboundCtx, ownerID, taskID)

	// Mark terminal in memory FIRST under editMu -> mu so NO delayed progress edit can EVER regress terminal -> running!
	ps.editMu.Lock()
	ps.mu.Lock()
	if ps.m13TaskTerminal {
		ps.mu.Unlock()
		ps.editMu.Unlock()
		return
	}
	ps.m13TaskTerminal = true
	ps.m13TaskLastSnapshot = snap
	ps.m13TaskLastCostSummary = costSum
	ps.m13TaskRemoteQueues = nil
	// M13-R02 defensive wipe: guarantee zero draft sensitive input remains in task_terminal.
	ps.clearDraftSensitiveInputsLocked()
	if snap.Seq > ps.m13TaskLastSeq {
		ps.m13TaskLastSeq = snap.Seq
	}
	curRev := ps.rev
	actor := ps.actorIdentity()
	scope := ps.scope()
	panelMsgID := ps.panelMessageID
	isDM := ps.isDM
	unitPlans := append([]command.UnitPlanSummary(nil), ps.m13TaskUnitPlans...)
	sortMode := ps.m13TaskSortMode
	snapshotRef := ps.m13TaskSnapshotRef
	indexMap := append([]command.NodeIndexMapping(nil), ps.m13TaskIndexMap...)
	isReplay := ps.m13TaskReplay
	extraNote := ps.m13LastErrorNote
	ps.mu.Unlock()
	ps.editMu.Unlock()

	// Persist session receipt transition task_active -> task_terminal (task status itself is independent!).
	ps.persistMu.Lock()
	swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx, s.botKeyHash, ps.id, curRev,
		store.TelegramSessionReceipt{
			Revision:       curRev + 1,
			State:          store.TelegramSessionStateTaskTerminal,
			TaskID:         taskID,
			DeliveryStatus: store.TelegramDeliveryPending,
			UpdatedAt:      s.now(),
		},
	)
	ps.persistMu.Unlock()
	if swapped {
		ps.mu.Lock()
		ps.rev = curRev + 1
		ps.state = store.TelegramSessionStateTaskTerminal
		ps.mu.Unlock()
	}

	destHash := s.computeResultDestHash(scope, panelMsgID, "panel")
	s.deliverTaskTextResults(
		s.outboundCtx,
		ownerID,
		actor,
		scope,
		panelMsgID,
		destHash,
		ps,
		snap,
		costSum,
		unitPlans,
		sortMode,
		snapshotRef,
		indexMap,
		isReplay,
		extraNote,
		isDM,
	)
}

func (s *Service) computeResultDestHash(scope ChatScope, panelMsgID int64, kind string) string {
	return domainHMACHex(
		s.sessionSecret,
		"result-dest",
		strconv.FormatInt(s.botID, 10),
		strconv.FormatInt(scope.ChatID, 10),
		strconv.FormatInt(scope.EffectiveThreadID(), 10),
		strconv.FormatInt(panelMsgID, 10),
		kind,
	)
}

func (s *Service) recheckResultReadAuth(ctx context.Context, scope ChatScope, actor access.VerifiedTelegramIdentity, ownerID string) bool {
	if s.isShuttingDown() {
		return false
	}
	if scope.IsGroup() && !s.cfg.IsGroupAllowed(scope.ChatID) {
		return false
	}
	subj, err := s.authorizer.ResolveSubject(ctx, actor, time.Time{})
	if err != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		return false
	}
	return true
}

// deliverTaskTextResults delivers the terminal summary and (in private DM only) per-backend
// sanitized text results with independent telegram_result_deliveries deduplication and live
// zero-time M07 re-authorization BEFORE summary and BEFORE EVERY single page (§3.4, A21).
func (s *Service) deliverTaskTextResults(
	ctx context.Context,
	ownerID string,
	actor access.VerifiedTelegramIdentity,
	scope ChatScope,
	panelMsgID int64,
	destHash string,
	ps *panelSession, // optional: nil for explicit /status views
	snap *store.TaskSnapshot,
	costSum *store.TaskCostSummary,
	unitPlans []command.UnitPlanSummary,
	sortMode command.SortMode,
	snapshotRef string,
	indexMap []command.NodeIndexMapping,
	isReplay bool,
	extraNote string,
	isDM bool,
) {
	if snap == nil {
		return
	}

	suppressRemaining := func(backendID string, pageIndex int) {
		_ = s.store.UpdateTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
			BotKeyHash:     s.botKeyHash,
			TaskID:         snap.ID,
			DestHash:       destHash,
			BackendID:      backendID,
			PageIndex:      pageIndex,
			RenderVersion:  m13TextRenderVersion,
			OwnerID:        ownerID,
			DeliveryStatus: store.TelegramDeliverySuppressed,
			LastSeq:        snap.Seq,
			UpdatedAt:      s.now(),
		})
		s.stats.resultsSuppressed.Add(1)
		if ps != nil {
			ps.mu.Lock()
			ps.m13TaskDeliverySuppressed = true
			if backendID == "" && pageIndex == 0 {
				ps.m13TaskTerminalDelivered = true
			}
			ps.mu.Unlock()
		}
	}

	// M13-R05: For automatic panel delivery (ps != nil), never auto-deliver if already suppressed or delivered!
	if ps != nil && s.isM13TaskPanelDeliveryBlocked(ps) {
		return
	}

	// 1. Deliver terminal task summary (backend_id="", page_index=0).
	if s.testBeforeResultPage != nil {
		s.testBeforeResultPage(snap.ID, "", 0)
	}
	if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
		suppressRemaining("", 0)
		return
	}

	claimedSum, _, cErr := s.store.TryClaimTelegramResultDelivery(ctx, store.TelegramResultDelivery{
		BotKeyHash:     s.botKeyHash,
		TaskID:         snap.ID,
		DestHash:       destHash,
		BackendID:      "",
		PageIndex:      0,
		RenderVersion:  m13TextRenderVersion,
		OwnerID:        ownerID,
		DeliveryStatus: store.TelegramDeliveryPending,
		LastSeq:        snap.Seq,
		UpdatedAt:      s.now(),
	}, false)
	if cErr != nil {
		s.logf("claim terminal summary delivery failed: %s", s.redactErr(cErr))
		return
	}
	if claimedSum {
		var summaryText string
		var summaryMarkup *InlineKeyboardMarkup
		if ps != nil {
			ps.mu.Lock()
			summaryText, summaryMarkup, _ = ps.renderLocked(s.callbackSecret)
			ps.mu.Unlock()
		} else {
			summaryText = formatTaskTerminalSummary(snap.ID, snap, costSum, unitPlans, isReplay, extraNote, isDM)
		}

		status := s.sendOrEditDeliveryWithRetry(ctx, scope, ps, panelMsgID, actor, ownerID, snap.ID, destHash, "", 0, snap.Seq, summaryText, summaryMarkup)
		if ps != nil {
			ps.mu.Lock()
			rev := ps.rev
			ps.lastDeliveryStatus = status
			if status == store.TelegramDeliverySent || status == store.TelegramDeliverySuppressed || status == store.TelegramDeliveryUnknown {
				ps.m13TaskTerminalDelivered = true
			}
			if status == store.TelegramDeliverySuppressed {
				ps.m13TaskDeliverySuppressed = true
			}
			ps.mu.Unlock()
			s.syncSessionDeliveryIfCurrent(ps, rev, status)
		}
		if status == store.TelegramDeliverySuppressed {
			return // Live authorization revoked/expired -> discard all remaining pages immediately!
		}
	}

	// Allowlisted groups receive sanitized summary ONLY (zero per-node detail rows per §2.3)!
	if !isDM {
		return
	}

	// 2. Verify snapshot provenance for original_index (§3.2.7, §4.1):
	// Proven 1-based original_index is ONLY used when persisted SnapshotRef matches this session's
	// in-memory SnapshotRef and indexMap; otherwise explicitly labeled "输入序".
	var provenOriginalByInput map[int]int
	if snapshotRef != "" && costSum != nil && costSum.SnapshotRef == snapshotRef && len(indexMap) > 0 {
		provenOriginalByInput = make(map[int]int, len(indexMap))
		for _, m := range indexMap {
			provenOriginalByInput[m.InputIndex] = m.OriginalIndex
		}
	}

	planByBackend := make(map[string]command.UnitPlanSummary, len(unitPlans))
	for _, up := range unitPlans {
		planByBackend[up.BackendAlias] = up
	}

	rowsPerPage := s.cfg.Policy.RenderLimits.RowsPerPage
	if rowsPerPage <= 0 {
		rowsPerPage = 32
	}
	maxPages := s.cfg.Policy.RenderLimits.MaxPagesPerTask
	if maxPages <= 0 {
		maxPages = 8
	}

	// 3. Deliver per-backend text results strictly in confirmed Ordinal order.
	pagesSentThisTask := 0
	for _, u := range snap.Units {
		up, hasPlan := planByBackend[u.BackendID]
		pages := formatBackendResultPages(snap, u, costSum, up, hasPlan, sortMode, provenOriginalByInput, rowsPerPage)
		for pIdx, pageText := range pages {
			pageNum := pIdx + 1
			if pagesSentThisTask >= maxPages {
				break
			}
			if s.testBeforeResultPage != nil {
				s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
			}
			// Live zero-time M07 recheck BEFORE EVERY SINGLE PAGE (§3.4, A21 "第二页前撤权")!
			if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
				suppressRemaining(u.BackendID, pageNum)
				return
			}

			claimedPage, _, pErr := s.store.TryClaimTelegramResultDelivery(ctx, store.TelegramResultDelivery{
				BotKeyHash:     s.botKeyHash,
				TaskID:         snap.ID,
				DestHash:       destHash,
				BackendID:      u.BackendID,
				PageIndex:      pageNum,
				RenderVersion:  m13TextRenderVersion,
				OwnerID:        ownerID,
				DeliveryStatus: store.TelegramDeliveryPending,
				LastSeq:        snap.Seq,
				UpdatedAt:      s.now(),
			}, false)
			if pErr != nil {
				s.logf("claim backend result delivery failed: %s", s.redactErr(pErr))
				return
			}
			if !claimedPage {
				continue // Already sent/unknown/suppressed -> NEVER duplicate!
			}

			status := s.sendOrEditDeliveryWithRetry(ctx, scope, nil, 0, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, pageText, nil)
			if status == store.TelegramDeliverySuppressed {
				return // Revoked/expired during 429 retry wait -> abort remaining pages immediately!
			}
			if status == store.TelegramDeliverySent {
				pagesSentThisTask++
			}
		}
	}
}

func (s *Service) sendOrEditDeliveryWithRetry(
	ctx context.Context,
	scope ChatScope,
	ps *panelSession, // non-nil when editing ps.panelMessageID for unified per-panel 429 & suppression coordination (M13-R03/R05)
	editMsgID int64, // > 0 edits existing message; 0 sends new message in original chat/topic
	actor access.VerifiedTelegramIdentity,
	ownerID string,
	taskID string,
	destHash string,
	backendID string,
	pageIndex int,
	seq int64,
	text string,
	markup *InlineKeyboardMarkup,
) string {
	recordStatus := func(status string, retryNotBefore time.Time) {
		_ = s.store.UpdateTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
			BotKeyHash:     s.botKeyHash,
			TaskID:         taskID,
			DestHash:       destHash,
			BackendID:      backendID,
			PageIndex:      pageIndex,
			RenderVersion:  m13TextRenderVersion,
			OwnerID:        ownerID,
			DeliveryStatus: status,
			LastSeq:        seq,
			RetryNotBefore: retryNotBefore,
			UpdatedAt:      s.now(),
		})
	}

	// M13-R03 / M13-R05: When editing the task panel (editMsgID > 0 && ps != nil),
	// respect the unified per-panel rate-limit deadline BEFORE sending (terminal may override
	// queued progress, but MUST NEVER bypass an explicit 429 on the same panel!) and recheck
	// both sticky suppression and live zero-time M07 authorization after waiting.
	if editMsgID > 0 && ps != nil {
		for {
			ps.mu.Lock()
			suppressed := ps.cleared || ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered
			remRL := ps.panelRateLimitRemainingLocked(time.Now())
			ps.mu.Unlock()
			if suppressed {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed
			}
			if remRL <= 0 {
				break
			}
			recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(remRL))
			if !s.sleepRetryWait(ctx, remRL) {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed
			}
			// Re-verify sticky suppression AND live zero-time M07 auth right after 429 wait!
			ps.mu.Lock()
			supAfterWait := ps.cleared || ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered
			ps.mu.Unlock()
			if supAfterWait || !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed
			}
		}
	}

	attemptSend := func() error {
		if editMsgID > 0 {
			if ps != nil {
				ps.editMu.Lock()
				defer ps.editMu.Unlock()
				ps.mu.Lock()
				if ps.cleared || ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered {
					ps.mu.Unlock()
					return errSendSuppressed
				}
				editRev := ps.rev
				ps.mu.Unlock()
				if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
					return errSendSuppressed
				}

				edited, err := s.client.EditMessageText(ctx, EditMessageTextParams{
					ChatID:      scope.ChatID,
					MessageID:   editMsgID,
					Text:        truncateRunes(text, MaxMessageTextRunes),
					ReplyMarkup: markup,
				})
				if err == nil {
					if edited.MessageID != editMsgID || edited.Chat.ID != scope.ChatID {
						ps.mu.Lock()
						ps.editDeliveryUnknown = true
						ps.mu.Unlock()
						return ErrUncertainResponse
					}
					s.stats.messagesEdited.Add(1)
					nowDone := time.Now()
					ps.mu.Lock()
					if editRev > ps.deliveredRev {
						ps.deliveredRev = editRev
					}
					ps.recordPanelEditSuccessLocked(nowDone)
					ps.mu.Unlock()
					return nil
				}
				if IsMessageNotModifiedError(err) {
					nowDone := time.Now()
					ps.mu.Lock()
					if editRev > ps.deliveredRev {
						ps.deliveredRev = editRev
					}
					ps.recordPanelEditSuccessLocked(nowDone)
					ps.mu.Unlock()
					return nil
				}
				if isExplicitRateLimit(err) {
					rlWait := extractRetryAfter(err)
					ps.mu.Lock()
					ps.recordPanelRateLimitLocked(time.Now().Add(rlWait))
					ps.mu.Unlock()
				} else if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
					ps.mu.Lock()
					ps.editDeliveryUnknown = true
					ps.mu.Unlock()
				}
				return err
			}
			edited, err := s.client.EditMessageText(ctx, EditMessageTextParams{
				ChatID:      scope.ChatID,
				MessageID:   editMsgID,
				Text:        truncateRunes(text, MaxMessageTextRunes),
				ReplyMarkup: markup,
			})
			if err == nil {
				if edited.MessageID != editMsgID || edited.Chat.ID != scope.ChatID {
					return ErrUncertainResponse
				}
				s.stats.messagesEdited.Add(1)
				return nil
			}
			if IsMessageNotModifiedError(err) {
				return nil
			}
			return err
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			return errSendSuppressed
		}
		_, err := s.sendTextMessage(ctx, scope, text, markup, false)
		return err
	}

	err := attemptSend()
	for retry := 0; err != nil && isExplicitRateLimit(err) && retry < m13MaxResultRetries; retry++ {
		wait := extractRetryAfter(err)
		if ps != nil && editMsgID > 0 {
			ps.mu.Lock()
			if rem := ps.panelRateLimitRemainingLocked(time.Now()); rem > wait {
				wait = rem
			}
			ps.mu.Unlock()
		}
		until := s.now().Add(wait)
		recordStatus(store.TelegramDeliveryRateLimited, until)

		if !s.sleepRetryWait(ctx, wait) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed
		}
		// Live zero-time M07 recheck AFTER 429 wait (A21 "429 后到期" & M13-R05)!
		if ps != nil && editMsgID > 0 && s.isM13TaskPanelDeliveryBlocked(ps) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed
		}
		err = attemptSend()
	}

	if err == nil {
		recordStatus(store.TelegramDeliverySent, time.Time{})
		s.stats.resultsDelivered.Add(1)
		return store.TelegramDeliverySent
	}
	if errors.Is(err, errSendSuppressed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
		recordStatus(store.TelegramDeliverySuppressed, time.Time{})
		s.stats.resultsSuppressed.Add(1)
		return store.TelegramDeliverySuppressed
	}
	if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
		recordStatus(store.TelegramDeliveryUnknown, time.Time{})
		return store.TelegramDeliveryUnknown
	}
	recordStatus(store.TelegramDeliveryFailed, time.Time{})
	return store.TelegramDeliveryFailed
}

// formatBackendResultPages builds deterministic, sanitized text result pages for ONE backend unit
// strictly from persisted SQLite snapshots using command.SortViewIndices (§4.1).
func formatBackendResultPages(
	snap *store.TaskSnapshot,
	u store.UnitSnapshot,
	costSum *store.TaskCostSummary,
	up command.UnitPlanSummary,
	hasPlan bool,
	sortMode command.SortMode,
	provenOriginalByInput map[int]int,
	rowsPerPage int,
) []string {
	if rowsPerPage <= 0 {
		rowsPerPage = 32
	}
	effectiveSort := sortMode
	if effectiveSort == "" {
		effectiveSort = command.SortOrigin
	}

	// Build SortSlotView aligned strictly by SlotSnapshot.InputIndex!
	views := make([]command.SortSlotView, len(u.Slots))
	for i, sl := range u.Slots {
		v := command.SortSlotView{InputIndex: sl.InputIndex}
		if sl.Status == "completed" {
			if rtt, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixRTTPing)); ok && rtt > 0 {
				v.RTTMs = &rtt
			}
			if httpMs, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixHTTPPing)); ok && httpMs > 0 {
				v.HTTPMs = &httpMs
			}
			if avg, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixAverageSpeed)); ok && avg > 0 {
				v.AvgSpeedBps = &avg
			}
			if mx, ok := extractMetricFloat(sl.Metrics, string(miaospeed.MatrixMaxSpeed)); ok && mx > 0 {
				v.MaxSpeedBps = &mx
			}
		}
		views[i] = v
	}
	sortedOrder := command.SortViewIndices(views, effectiveSort)

	isSpeed := snap.Mode == "speed"
	indexLabel := "输入序"
	if len(provenOriginalByInput) > 0 {
		indexLabel = "原序号"
	}

	hasUDP := false
	if hasPlan {
		for _, m := range up.Matrices {
			if m == string(miaospeed.MatrixUDPType) {
				hasUDP = true
				break
			}
		}
	}

	var unitCostLine string
	if costSum != nil {
		for _, qu := range costSum.Units {
			if qu.UnitID == u.ID {
				unitCostLine = fmt.Sprintf("本后端账目：计划 %d 节点 / %d 工作 · 状态 %s", qu.NodeCost, qu.WorkCost, qu.QuotaState)
				break
			}
		}
	}

	// Format all data rows first, then paginate cleanly by BOTH rowsPerPage and m13MaxTextPageRunes.
	formattedRows := make([]string, 0, len(sortedOrder))
	for _, slotPos := range sortedOrder {
		sl := u.Slots[slotPos]
		num := sl.InputIndex + 1
		if provenOrig, ok := provenOriginalByInput[sl.InputIndex]; ok {
			num = provenOrig + 1
		}
		alias := sl.Name
		if alias == "" {
			alias = fmt.Sprintf("node#%d", sl.InputIndex)
		}
		formattedRows = append(formattedRows, formatSlotResultRow(num, alias, sl, isSpeed))
	}

	buildHeader := func(pageNum, totalPages int) string {
		var h strings.Builder
		modeStr := "延迟测试"
		if isSpeed {
			modeStr = "下载测速"
		}
		fmt.Fprintf(&h, "【KoiGo · %s · %s · %s】\n", u.BackendID, modeStr, formatTaskStatusCN(u.Status))
		total := u.Stats.TotalNodes
		if total == 0 {
			total = len(u.Slots)
		}
		fmt.Fprintf(&h, "任务：%s · 有效 %d/%d · 排序：%s · 序号口径：%s",
			snap.ID, u.Stats.UsableSlots, total, formatSortModeCN(string(effectiveSort)), indexLabel)
		if totalPages > 1 {
			fmt.Fprintf(&h, " · 第 %d/%d 页", pageNum, totalPages)
		}
		h.WriteByte('\n')
		if isSpeed && hasPlan && up.DurationS > 0 && up.Threads > 0 {
			fmt.Fprintf(&h, "执行参数：%d 秒 × %d 线程 · 单位：延迟 ms / 速度 MB/s（十进制 1e6 B/s）\n", up.DurationS, up.Threads)
		} else if isSpeed {
			h.WriteString("单位：延迟 ms / 速度 MB/s（十进制 1e6 B/s）\n")
		} else {
			h.WriteString("单位：RTT / HTTP 均为 ms（不下载，工作量 0）\n")
		}
		if u.ReasonCode != "" && u.Status != store.TaskSucceeded {
			fmt.Fprintf(&h, "后端终态说明：%s\n", formatSafeReasonCodeCN(u.ReasonCode))
		}
		return h.String()
	}

	buildFooter := func() string {
		var f strings.Builder
		if unitCostLine != "" {
			f.WriteString(unitCostLine + "\n")
		}
		if hasUDP {
			f.WriteString("注：UDP 仅下发，暂不展示。\n")
		}
		return strings.TrimSpace(f.String())
	}

	footer := buildFooter()
	if len(formattedRows) == 0 {
		hdr := buildHeader(1, 1)
		body := hdr + "（本后端无可展示节点记录）"
		if footer != "" {
			body += "\n" + footer
		}
		return []string{truncateRunes(body, MaxMessageTextRunes)}
	}

	// Chunk formattedRows respecting both rowsPerPage and rune budget.
	var chunks [][]string
	var cur []string
	curRunes := 0
	const rowBudget = 2800
	for _, row := range formattedRows {
		rowLen := len([]rune(row)) + 1
		if len(cur) > 0 && (len(cur) >= rowsPerPage || curRunes+rowLen > rowBudget) {
			chunks = append(chunks, cur)
			cur = nil
			curRunes = 0
		}
		cur = append(cur, row)
		curRunes += rowLen
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}

	totalPages := len(chunks)
	pages := make([]string, 0, totalPages)
	for i, ch := range chunks {
		var b strings.Builder
		b.WriteString(buildHeader(i+1, totalPages))
		for _, row := range ch {
			b.WriteString(row)
			b.WriteByte('\n')
		}
		if footer != "" {
			b.WriteString(footer)
		}
		pages = append(pages, truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes))
	}
	return pages
}

func formatSlotResultRow(num int, alias string, sl store.SlotSnapshot, isSpeed bool) string {
	rttStr := formatLatencyMetric(sl.Metrics, string(miaospeed.MatrixRTTPing), sl.Status)
	httpStr := formatLatencyMetric(sl.Metrics, string(miaospeed.MatrixHTTPPing), sl.Status)
	statusStr := formatSlotStatusCN(sl)

	if isSpeed {
		avgStr := formatSpeedMetricMBps(sl.Metrics, string(miaospeed.MatrixAverageSpeed), sl.Status)
		maxStr := formatSpeedMetricMBps(sl.Metrics, string(miaospeed.MatrixMaxSpeed), sl.Status)
		return fmt.Sprintf("#%d %s | RTT %s | HTTP %s | 均速 %s | 峰值 %s | %s",
			num, alias, rttStr, httpStr, avgStr, maxStr, statusStr)
	}
	return fmt.Sprintf("#%d %s | RTT %s | HTTP %s | %s",
		num, alias, rttStr, httpStr, statusStr)
}

func formatSlotStatusCN(sl store.SlotSnapshot) string {
	switch sl.Status {
	case "completed":
		if sl.Usable {
			return "可用"
		}
		return "不可用"
	case "node_failed":
		if sl.ReasonCode != "" {
			return "失败(" + formatSafeReasonCodeCN(sl.ReasonCode) + ")"
		}
		return "失败"
	case "conflict":
		return "冲突"
	case "missing":
		return "缺失"
	default:
		return sl.Status
	}
}

func extractMetricFloat(metrics []store.PublicMetric, metricType string) (float64, bool) {
	for _, m := range metrics {
		if m.Type != metricType {
			continue
		}
		if m.Value == nil {
			return 0, false
		}
		switch v := m.Value.(type) {
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return 0, false
			}
			return v, true
		case int64:
			return float64(v), true
		case int:
			return float64(v), true
		case json.Number:
			if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true
			}
		}
	}
	return 0, false
}

func findMetric(metrics []store.PublicMetric, metricType string) (store.PublicMetric, bool) {
	for _, m := range metrics {
		if m.Type == metricType {
			return m, true
		}
	}
	return store.PublicMetric{}, false
}

func formatLatencyMetric(metrics []store.PublicMetric, metricType, slotStatus string) string {
	if slotStatus == "missing" {
		return "缺失"
	}
	if slotStatus == "conflict" {
		return "冲突"
	}
	m, ok := findMetric(metrics, metricType)
	if !ok {
		if slotStatus == "node_failed" {
			return "失败"
		}
		return "无数据"
	}
	if m.Value == nil || m.Quality == "no_data" || m.Quality == "missing" {
		return "无数据"
	}
	if m.Quality == "failed" {
		return "失败"
	}
	v, okNum := extractMetricFloat([]store.PublicMetric{m}, metricType)
	if !okNum {
		return "无数据"
	}
	if v <= 0 {
		return "0ms(无效)"
	}
	return fmt.Sprintf("%.0fms", v)
}

func formatSpeedMetricMBps(metrics []store.PublicMetric, metricType, slotStatus string) string {
	if slotStatus == "missing" {
		return "缺失"
	}
	if slotStatus == "conflict" {
		return "冲突"
	}
	m, ok := findMetric(metrics, metricType)
	if !ok {
		if slotStatus == "node_failed" {
			return "失败"
		}
		return "无数据"
	}
	if m.Value == nil || m.Quality == "no_data" || m.Quality == "missing" {
		return "无数据"
	}
	if m.Quality == "failed" {
		return "失败"
	}
	bps, okNum := extractMetricFloat([]store.PublicMetric{m}, metricType)
	if !okNum {
		return "无数据"
	}
	if bps <= 0 {
		return "0.00 MB/s(无效)"
	}
	// Decimal MB/s per §4.1: 12,500,000 B/s = 12.50 MB/s!
	return fmt.Sprintf("%.2f MB/s", bps/1_000_000.0)
}

// Panel task action handlers ([刷新], [取消测速], [重新查看文字结果]).

func (s *Service) handleM13TaskRefreshAction(
	ctx context.Context,
	ps *panelSession,
	ownerID, taskID string,
	answer func(msg string, rejected bool),
) (string, bool) {
	if taskID == "" {
		answer("任务不存在", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	// M13-R05: Never auto-recover suppressed terminal delivery via passive panel refresh.
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		answer("任务已结束，原自动投递已结束或因权限变更被抑制；请私聊发送 /status 主动查看结果", false)
		return store.TelegramUpdateOutcomeCompleted, true
	}

	ps.mu.Lock()
	editUnknown := ps.editDeliveryUnknown
	remRL := ps.panelRateLimitRemainingLocked(time.Now())
	isReplay := ps.m13TaskReplay
	trackerActive := ps.m13TaskTrackerActive
	actor := ps.actorIdentity()
	scope := ps.scope()
	ps.mu.Unlock()

	if editUnknown {
		answer("上次面板更新结果未确认，请私聊发送 /status 查看实时进度", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Quick status peek ONLY to select honest callback acknowledgement text.
	// This pre-answer snapshot is NEVER written to ps.m13TaskLastSnapshot or rendered for EditMessageText (M13-R07-B)!
	snap, err := s.store.GetTaskSnapshot(ctx, ownerID, taskID)
	if err != nil {
		answer("读取任务状态失败", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if snap.Status.IsTerminal() {
		if s.isM13TaskPanelDeliveryBlocked(ps) {
			answer("任务已结束，请私聊发送 /status 主动查看已持久化结果", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		answer("任务已进入终态："+formatTaskStatusCN(snap.Status), false)
		s.finalizeAndDeliverTask(ps, ownerID, taskID)
		return store.TelegramUpdateOutcomeCompleted, true
	}

	if remRL > 0 {
		answer("面板正处于限流退避期，退避结束后将自动刷新最新进度", false)
		// M13-R07-A & R07-C: Recheck live zero-time M07 auth AFTER answerCallbackQuery returns,
		// then ensure runTaskTracker wakes and recovers once retry_after expires (even if backend is silent).
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) || s.isM13TaskPanelDeliveryBlocked(ps) {
			return store.TelegramUpdateOutcomeCompleted, true
		}
		if !isReplay {
			ps.mu.Lock()
			if !ps.cleared && !ps.m13TaskTerminal && !ps.m13TaskDeliverySuppressed && ps.state == store.TelegramSessionStateTaskActive {
				ps.requestTaskManualRefreshLocked()
			}
			ps.mu.Unlock()
		}
		return store.TelegramUpdateOutcomeCompleted, true
	}

	// Answer honestly BEFORE scheduling/performing EditMessageText.
	answer("正在刷新最新进度…", false)

	// M13-R07-A: Re-verify live zero-time M07 authorization AFTER answerCallbackQuery completes
	// (covers revocation or expiry during the callback HTTP response wait).
	if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) || s.isM13TaskPanelDeliveryBlocked(ps) {
		return store.TelegramUpdateOutcomeCompleted, true
	}

	// Primary unified path (M13-R07): Hand off manual refresh intent to runTaskTracker so
	// auto progress, manual refresh, 429 backoff recovery, monotonic seq, and terminal delivery
	// share ONE serialized owner with zero stale snapshot overwrites or competing retries.
	if !isReplay {
		ps.mu.Lock()
		if !ps.cleared && !ps.m13TaskTerminal && !ps.m13TaskDeliverySuppressed && ps.state == store.TelegramSessionStateTaskActive {
			ps.requestTaskManualRefreshLocked()
		}
		ps.mu.Unlock()
		return store.TelegramUpdateOutcomeCompleted, true
	}

	// Fallback ONLY for historical replayed active task panels where no tracker is running:
	// reuses the exact same strict helper (fresh snapshot inside editMu, live M07 auth, monotonic seq).
	if !trackerActive {
		if _, becameTerm := s.executeM13TaskPanelProgressEdit(ctx, ps, ownerID, taskID, true); becameTerm {
			s.finalizeAndDeliverTask(ps, ownerID, taskID)
		}
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func (s *Service) handleM13TaskCancelAction(
	ctx context.Context,
	ps *panelSession,
	ownerID, taskID string,
	answer func(msg string, rejected bool),
) (string, bool) {
	if taskID == "" {
		answer("任务不存在", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	res, err := s.scheduler.CancelTask(ctx, ownerID, taskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			answer("未找到属于您的任务", true)
		} else {
			answer("取消请求暂时失败，请重试", true)
		}
		return store.TelegramUpdateOutcomeRejected, true
	}
	if res.AlreadyTerminal {
		answer("任务已处于终态（"+formatTaskStatusCN(res.Task.Status)+"），无需重复取消", false)
		s.finalizeAndDeliverTask(ps, ownerID, taskID)
		return store.TelegramUpdateOutcomeCompleted, true
	}

	s.stats.tasksCancelled.Add(1)
	ps.mu.Lock()
	ps.m13TaskCancelRequested = true
	ps.mu.Unlock()

	answer("取消请求已登记，等待真实终态（不承诺远端确认停止）", false)
	if res.TaskNowTerminal {
		s.finalizeAndDeliverTask(ps, ownerID, taskID)
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func (s *Service) handleM13TaskViewResultAction(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	ownerID, taskID string,
	answer func(msg string, rejected bool),
) (string, bool) {
	if !actor.Identity.IsPrivateDM() {
		answer("请私聊本机器人发送 /status 查看详细文字结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if _, err := s.store.GetTaskSnapshot(ctx, ownerID, taskID); err != nil {
		answer("未找到可查看的任务记录", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	unitPlans := append([]command.UnitPlanSummary(nil), ps.m13TaskUnitPlans...)
	sortMode := ps.m13TaskSortMode
	snapshotRef := ps.m13TaskSnapshotRef
	indexMap := append([]command.NodeIndexMapping(nil), ps.m13TaskIndexMap...)
	scope := ps.scope()
	ownerUID := ps.ownerUID
	ps.mu.Unlock()

	answer("正在读取已持久化结果（不会重新测速）…", false)

	// M13-R08-A/B: Re-verify live zero-time M07 auth, scope, and ownership AFTER answerCallbackQuery
	// returns, then read fresh snapshot & cost summary immediately before delivering.
	if !actor.Identity.IsPrivateDM() || actor.Identity.UserID != ownerUID ||
		actor.Scope.ChatID != scope.ChatID || actor.Scope.EffectiveThreadID() != scope.EffectiveThreadID() ||
		!s.recheckResultReadAuth(s.outboundCtx, scope, actor.Identity, ownerID) {
		return store.TelegramUpdateOutcomeCompleted, true
	}
	snap, err := s.store.GetTaskSnapshot(s.outboundCtx, ownerID, taskID)
	if err != nil || snap == nil {
		return store.TelegramUpdateOutcomeCompleted, true
	}
	costSum, _ := s.store.GetTaskCostSummary(s.outboundCtx, ownerID, taskID)

	viewID, _ := generateRandomToken(6)
	destHash := s.computeResultDestHash(scope, 0, "explicit-view-"+viewID)
	s.deliverTaskTextResults(
		s.outboundCtx, ownerID, actor.Identity, scope, 0, destHash,
		nil, snap, costSum, unitPlans, sortMode, snapshotRef, indexMap, false, "", true,
	)
	return store.TelegramUpdateOutcomeCompleted, true
}

// ---------------------------------------------------------------------------
// Private DM /status command & owner-isolated interactive task recovery (§3.3)
// ---------------------------------------------------------------------------

type statusPanelActionKind int

const (
	stActRefresh statusPanelActionKind = iota + 1
	stActInspect
	stActCancel
	stActViewResult
)

type statusPanelAction struct {
	Kind   statusPanelActionKind
	TaskID string
}

type statusPanel struct {
	id              string
	botID           int64
	ownerID         string
	ownerUID        int64
	chatID          int64
	messageThreadID int64
	panelMessageID  int64
	createdAt       time.Time
	expiresAt       time.Time

	// Lock ordering strictly: editMu -> mu.
	editMu sync.Mutex
	mu     sync.Mutex
	// deliveredRev / deliveredActions represent the buttons CURRENTLY visible on the user's screen.
	// They advance ONLY after EditMessageText succeeds with verified message identity (M13-R06).
	deliveredRev        int64
	deliveredActions    map[string]statusPanelAction
	nextRev             int64
	rateLimitUntil      time.Time
	retryActive         bool
	retryPending        bool
	retryWait           time.Duration
	editDeliveryUnknown bool
}

type statusPanelManager struct {
	mu     sync.RWMutex
	panels map[string]*statusPanel
}

func newStatusPanelManager() *statusPanelManager {
	return &statusPanelManager{
		panels: make(map[string]*statusPanel),
	}
}

func (m *statusPanelManager) put(sp *statusPanel) {
	m.mu.Lock()
	m.panels[sp.id] = sp
	m.mu.Unlock()
}

func (m *statusPanelManager) get(id string) *statusPanel {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.panels[id]
}

func (m *statusPanelManager) clearAll() {
	m.mu.Lock()
	m.panels = make(map[string]*statusPanel)
	m.mu.Unlock()
}

func (sp *statusPanel) rateLimitRemainingLocked(now time.Time) time.Duration {
	if sp.rateLimitUntil.IsZero() || !now.Before(sp.rateLimitUntil) {
		return 0
	}
	return sp.rateLimitUntil.Sub(now)
}

func (sp *statusPanel) recordRateLimitLocked(until time.Time) {
	if until.After(sp.rateLimitUntil) {
		sp.rateLimitUntil = until
	}
}

func (s *Service) handleStatusCommand(ctx context.Context, actor ExtractedActor) (string, bool, time.Duration) {
	if !actor.Identity.IsPrivateDM() {
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			"为保护个人任务隐私，/status 仅在本人私聊中可用。请私聊本机器人发送 /status 查看、取消或找回本人近期任务。",
			nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}

	subj, err := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if err != nil {
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			"实时授权校验暂不可用，请稍后重试。", nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}
	if !subj.Exists || !subj.EffectiveUse {
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			"当前账号未获得有效使用授权（或授权已到期），无法读取任务列表。", nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}

	tasks, _, _, _, lErr := s.store.ListTasks(ctx, subj.OwnerID, m13StatusTasksLimit, false, 0, "")
	if lErr != nil {
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			"读取任务列表时发生存储异常，请稍后重试。", nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}

	spID, err := generateRandomToken(sessionIDRandomBytes)
	if err != nil {
		return "", false, 0
	}
	now := s.now()
	sp := &statusPanel{
		id:              "st_" + spID[:12],
		botID:           s.botID,
		ownerID:         subj.OwnerID,
		ownerUID:        actor.Identity.UserID,
		chatID:          actor.Scope.ChatID,
		messageThreadID: actor.Scope.EffectiveThreadID(),
		createdAt:       now,
		expiresAt:       now.Add(m13StatusPanelTTL),
		deliveredRev:    1,
		nextRev:         1,
	}

	ownerID := subj.OwnerID
	recheck := func(recheckCtx context.Context) bool {
		if !actor.Identity.IsPrivateDM() {
			return false
		}
		reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
		return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
	}

	var latestActions map[string]statusPanelAction
	sentMsg, sendErr, retryAfter := s.sendDynamicTextMessageWithRateLimitRetry(ctx, actor.Scope, true, recheck, func(buildCtx context.Context, attempt int) (dynamicSendPayload, error) {
		curTasks := tasks
		if attempt > 0 {
			refreshed, _, _, _, rErr := s.store.ListTasks(buildCtx, ownerID, m13StatusTasksLimit, false, 0, "")
			if rErr != nil {
				return dynamicSendPayload{}, rErr
			}
			curTasks = refreshed
		}
		txt, mk, acts, vErr := s.buildStatusPanelView(sp.id, sp.botID, 1, curTasks)
		if vErr != nil {
			return dynamicSendPayload{}, vErr
		}
		latestActions = acts
		return dynamicSendPayload{Text: txt, Markup: mk}, nil
	})
	if sendErr == nil && sentMsg.MessageID > 0 {
		sp.deliveredActions = latestActions
		sp.panelMessageID = sentMsg.MessageID
		s.statusPanels.put(sp)
	}
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
}

// buildStatusPanelView constructs a /status panel text, inline keyboard, and action map for a
// specific revision WITHOUT mutating sp.deliveredRev or sp.deliveredActions until delivery succeeds!
func (s *Service) buildStatusPanelView(
	panelID string,
	botID int64,
	rev int64,
	tasks []store.TaskListItem,
) (string, *InlineKeyboardMarkup, map[string]statusPanelAction, error) {
	actions := make(map[string]statusPanelAction)
	signBtn := func(label, actCode string, act statusPanelAction) (InlineKeyboardButton, error) {
		data, err := SignCallbackToken(s.callbackSecret, botID, CallbackToken{
			SessionID: panelID,
			Revision:  rev,
			Action:    actCode,
		})
		if err != nil {
			return InlineKeyboardButton{}, err
		}
		actions[actCode] = act
		return InlineKeyboardButton{Text: label, CallbackData: data}, nil
	}

	var b strings.Builder
	b.WriteString("【本人近期测速任务 · /status】\n")
	if len(tasks) == 0 {
		b.WriteString("当前暂无属于您的测速任务记录。\n")
		refBtn, err := signBtn("刷新列表", "sref", statusPanelAction{Kind: stActRefresh})
		if err != nil {
			return "", nil, nil, err
		}
		return strings.TrimSpace(b.String()), &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{refBtn}}}, actions, nil
	}

	var rows [][]InlineKeyboardButton
	for i, t := range tasks {
		shortID := t.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		modeLabel := "延迟"
		if t.Mode == "speed" {
			modeLabel = "下载"
		}
		processed := t.Summary.Completed + t.Summary.Failed
		fmt.Fprintf(&b, "%d. %s · %s · %s（%d/%d 可用 %d）\n",
			i+1, shortID, modeLabel, formatTaskStatusCN(t.Status),
			processed, t.Summary.Total, t.Summary.Usable)

		idxStr := strconv.Itoa(i)
		if !t.Status.IsTerminal() {
			pBtn, err := signBtn(fmt.Sprintf("#%d 查看进度", i+1), "sp_"+idxStr, statusPanelAction{Kind: stActInspect, TaskID: t.ID})
			if err != nil {
				return "", nil, nil, err
			}
			cBtn, err := signBtn(fmt.Sprintf("#%d 取消任务", i+1), "sc_"+idxStr, statusPanelAction{Kind: stActCancel, TaskID: t.ID})
			if err != nil {
				return "", nil, nil, err
			}
			rows = append(rows, []InlineKeyboardButton{pBtn, cBtn})
		} else {
			vBtn, err := signBtn(fmt.Sprintf("#%d 查看已持久化结果", i+1), "sv_"+idxStr, statusPanelAction{Kind: stActViewResult, TaskID: t.ID})
			if err != nil {
				return "", nil, nil, err
			}
			rows = append(rows, []InlineKeyboardButton{vBtn})
		}
	}

	refBtn, err := signBtn("刷新列表", "sref", statusPanelAction{Kind: stActRefresh})
	if err != nil {
		return "", nil, nil, err
	}
	rows = append(rows, []InlineKeyboardButton{refBtn})

	b.WriteString("（仅展示本人有权访问的已持久化任务；查看结果不会重新测速或扣费）")
	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: rows}, actions, nil
}

// attemptRefreshStatusPanelOnce attempts a single serialized EditMessageText refresh on sp.
// Visible deliveredRev / deliveredActions ONLY promote on verified edit success so a 429 or
// explicit error NEVER leaves the user with expired buttons (M13-R06).
func (s *Service) attemptRefreshStatusPanelOnce(sp *statusPanel, actor ExtractedActor) panelEditOutcome {
	if s.isShuttingDown() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	now := s.now()
	if !now.Before(sp.expiresAt) {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if !actor.Identity.IsPrivateDM() || sp.ownerUID != actor.Identity.UserID ||
		sp.chatID != actor.Scope.ChatID || sp.messageThreadID != actor.Scope.EffectiveThreadID() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	// Live zero-time M07 recheck BEFORE acquiring editMu and again inside editMu right before EditMessageText.
	if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, sp.ownerID) {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}

	sp.editMu.Lock()
	defer sp.editMu.Unlock()

	sp.mu.Lock()
	if sp.editDeliveryUnknown || sp.panelMessageID <= 0 {
		sp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if rem := sp.rateLimitRemainingLocked(time.Now()); rem > 0 {
		sp.mu.Unlock()
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: rem,
		}
	}
	candidateRev := sp.nextRev + 1
	sp.nextRev = candidateRev
	sp.mu.Unlock()

	tasks, _, _, _, lErr := s.store.ListTasks(s.outboundCtx, sp.ownerID, m13StatusTasksLimit, false, 0, "")
	if lErr != nil {
		return panelEditOutcome{status: store.TelegramDeliveryFailed}
	}
	text, markup, actions, rErr := s.buildStatusPanelView(sp.id, sp.botID, candidateRev, tasks)
	if rErr != nil {
		return panelEditOutcome{status: store.TelegramDeliveryFailed}
	}

	// Re-verify expiry and live zero-time M07 authorization inside editMu immediately before EditMessageText!
	if s.isShuttingDown() || !s.now().Before(sp.expiresAt) ||
		!s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, sp.ownerID) {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}

	edited, eErr := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
		ChatID:      sp.chatID,
		MessageID:   sp.panelMessageID,
		Text:        text,
		ReplyMarkup: markup,
	})
	if eErr == nil {
		if edited.MessageID <= 0 || edited.MessageID != sp.panelMessageID || edited.Chat.ID != sp.chatID {
			sp.mu.Lock()
			sp.editDeliveryUnknown = true
			sp.mu.Unlock()
			return panelEditOutcome{status: store.TelegramDeliveryUnknown}
		}
		s.stats.messagesEdited.Add(1)
		sp.mu.Lock()
		sp.deliveredRev = candidateRev
		sp.deliveredActions = actions
		sp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if IsMessageNotModifiedError(eErr) {
		// Visible message & markup did not change: keep existing deliveredRev/deliveredActions intact!
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if errors.Is(eErr, context.Canceled) || s.isShuttingDown() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if isExplicitRateLimit(eErr) {
		wait := extractRetryAfter(eErr)
		sp.mu.Lock()
		sp.recordRateLimitLocked(time.Now().Add(wait))
		sp.mu.Unlock()
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: wait,
		}
	}
	if classifySendErrorDeliveryStatus(eErr) == store.TelegramDeliveryUnknown {
		sp.mu.Lock()
		sp.editDeliveryUnknown = true
		sp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliveryUnknown}
	}
	return panelEditOutcome{status: store.TelegramDeliveryFailed}
}

func (s *Service) scheduleStatusPanelRetry(sp *statusPanel, actor ExtractedActor, initialWait time.Duration) {
	sp.mu.Lock()
	if sp.editDeliveryUnknown {
		sp.mu.Unlock()
		return
	}
	if rem := sp.rateLimitRemainingLocked(time.Now()); rem > initialWait {
		initialWait = rem
	}
	if initialWait > sp.retryWait {
		sp.retryWait = initialWait
	}
	if sp.retryActive {
		sp.retryPending = true
		sp.mu.Unlock()
		return
	}
	wait := sp.retryWait
	sp.retryActive = true
	sp.retryPending = false
	sp.retryWait = 0
	sp.mu.Unlock()

	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		sp.mu.Lock()
		sp.retryActive = false
		sp.retryPending = false
		sp.retryWait = 0
		sp.mu.Unlock()
		return
	}
	s.handlerWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.handlerWG.Done()
		s.runStatusPanelRetryLoop(sp, actor, wait)
	}()
}

func (s *Service) runStatusPanelRetryLoop(sp *statusPanel, actor ExtractedActor, wait time.Duration) {
	finishedCleanly := false
	defer func() {
		if !finishedCleanly {
			sp.mu.Lock()
			sp.retryActive = false
			sp.retryPending = false
			sp.retryWait = 0
			sp.mu.Unlock()
		}
	}()

	finishOrContinue := func(allowContinue bool) (time.Duration, bool) {
		sp.mu.Lock()
		defer sp.mu.Unlock()
		if allowContinue && !s.isShuttingDown() && !sp.editDeliveryUnknown && sp.retryPending {
			nextWait := sp.retryWait
			if rem := sp.rateLimitRemainingLocked(time.Now()); rem > nextWait {
				nextWait = rem
			}
			sp.retryPending = false
			sp.retryWait = 0
			return nextWait, true
		}
		sp.retryActive = false
		sp.retryPending = false
		sp.retryWait = 0
		finishedCleanly = true
		return 0, false
	}

	attempts := 0
	for {
		if !sleepContext(s.retryCtx, wait) {
			finishOrContinue(false)
			return
		}
		if s.isShuttingDown() || !s.now().Before(sp.expiresAt) {
			finishOrContinue(false)
			return
		}
		sp.mu.Lock()
		if sp.editDeliveryUnknown {
			sp.retryActive = false
			sp.retryPending = false
			sp.retryWait = 0
			finishedCleanly = true
			sp.mu.Unlock()
			return
		}
		if rem := sp.rateLimitRemainingLocked(time.Now()); rem > 0 {
			sp.mu.Unlock()
			wait = rem
			continue
		}
		sp.mu.Unlock()

		attempts++
		res := s.attemptRefreshStatusPanelOnce(sp, actor)
		switch {
		case res.status == store.TelegramDeliverySent:
			if nextWait, cont := finishOrContinue(true); cont {
				wait = nextWait
				attempts = 0
				continue
			}
			return
		case res.rateLimit && attempts < maxPanelEditRateLimitRetries:
			wait = res.retryAfter
			continue
		default:
			finishOrContinue(false)
			return
		}
	}
}

func (s *Service) handleStatusPanelCallback(
	ctx context.Context,
	actor ExtractedActor,
	sp *statusPanel,
	tok CallbackToken,
	answer func(msg string, rejected bool),
) (string, bool) {
	if !actor.Identity.IsPrivateDM() {
		answer("仅允许本人在原私聊内操作 /status 面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if sp.ownerUID != actor.Identity.UserID || sp.chatID != actor.Scope.ChatID ||
		sp.messageThreadID != actor.Scope.EffectiveThreadID() ||
		(sp.panelMessageID > 0 && sp.panelMessageID != actor.Scope.MessageID) {
		answer("仅发起人可在原私聊面板操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	now := s.now()
	if !now.Before(sp.expiresAt) {
		answer("/status 面板已过期，请重新发送 /status", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Live zero-time M07 recheck!
	subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != sp.ownerID {
		answer("当前权限已失效，拒绝读取或操作任务", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	sp.mu.Lock()
	editUnknown := sp.editDeliveryUnknown
	curDeliveredRev := sp.deliveredRev
	act, actOK := sp.deliveredActions[tok.Action]
	remRL := sp.rateLimitRemainingLocked(time.Now())
	sp.mu.Unlock()

	if editUnknown {
		answer("上次列表更新结果未确认，为避免状态错乱已锁定当前面板，请重新发送 /status", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if tok.Revision != curDeliveredRev {
		answer("按钮已过期，请操作最新 /status 面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if !actOK {
		answer("不支持的面板操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	recheckStatusActionAuth := func(rc context.Context) bool {
		if !actor.Identity.IsPrivateDM() {
			return false
		}
		if sp.ownerUID != actor.Identity.UserID || sp.chatID != actor.Scope.ChatID ||
			sp.messageThreadID != actor.Scope.EffectiveThreadID() {
			return false
		}
		return s.recheckResultReadAuth(rc, actor.Scope, actor.Identity, sp.ownerID)
	}

	switch act.Kind {
	case stActRefresh:
		if remRL > 0 {
			answer("列表刷新正处于限流退避期，退避结束后将自动更新…", false)
			if !recheckStatusActionAuth(s.outboundCtx) {
				return store.TelegramUpdateOutcomeCompleted, true
			}
			s.scheduleStatusPanelRetry(sp, actor, remRL)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		// M13-R06: Answer honestly BEFORE EditMessageText completes (never report "已刷新" before edit succeeds).
		answer("正在刷新任务列表…", false)
		res := s.attemptRefreshStatusPanelOnce(sp, actor)
		if res.rateLimit {
			s.scheduleStatusPanelRetry(sp, actor, res.retryAfter)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		if res.status == store.TelegramDeliveryUnknown {
			return store.TelegramUpdateOutcomeDeliveryUnknown, true
		}
		return store.TelegramUpdateOutcomeCompleted, true

	case stActInspect:
		// Pre-answer check ONLY verifies ownership & existence; NEVER reuse this pre-answer
		// snapshot or cost summary after answerCallbackQuery or across 429 retries (M13-R08)!
		peekSnap, err := s.store.GetTaskSnapshot(ctx, sp.ownerID, act.TaskID)
		if err != nil || peekSnap == nil {
			answer("未找到该任务", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		initialWasTerminal := peekSnap.Status.IsTerminal()
		answer("正在读取实时任务进度…", false)

		sendScope := actor.Scope
		sendScope.MessageID = 0 // standalone reply (replyToOrigin=false), never collide with /status panel originKey
		_, _, _ = s.sendDynamicTextMessageWithRateLimitRetry(s.outboundCtx, sendScope, false, recheckStatusActionAuth, func(rc context.Context, attempt int) (dynamicSendPayload, error) {
			curSnap, gErr := s.store.GetTaskSnapshot(rc, sp.ownerID, act.TaskID)
			if gErr != nil || curSnap == nil {
				return dynamicSendPayload{Skip: true}, nil
			}
			if !curSnap.Status.IsTerminal() {
				var b strings.Builder
				processed := curSnap.Summary.Completed + curSnap.Summary.Failed
				fmt.Fprintf(&b, "【任务实时进度】%s\n状态：%s · 已处理 %d/%d · 可用 %d · 失败 %d · 序号 #%d\n",
					curSnap.ID, formatTaskStatusCN(curSnap.Status), processed, curSnap.Summary.Total, curSnap.Summary.Usable, curSnap.Summary.Failed, curSnap.Seq)
				ds := s.scheduler.UnitDispatchStates(curSnap.ID)
				stateByUnit := make(map[string]scheduler.UnitDispatchState, len(ds))
				for _, st := range ds {
					stateByUnit[st.UnitID] = st
				}
				for _, u := range curSnap.Units {
					done := u.Stats.CompletedSlots + u.Stats.FailedSlots + u.Stats.ConflictSlots
					total := u.Stats.TotalNodes
					if total == 0 {
						total = len(u.Slots)
					}
					fmt.Fprintf(&b, "• %s %d/%d %s\n", u.BackendID, done, total, formatUnitPhaseCN(u.Status, stateByUnit[u.ID], ""))
				}
				return dynamicSendPayload{Text: strings.TrimSpace(b.String())}, nil
			}
			// Task transitioned from running -> terminal during answerCallbackQuery wait or 429 retry wait (M13-R08-B):
			// NEVER send stale "运行中" progress and NEVER auto-resend full per-backend reports!
			if !initialWasTerminal {
				if attempt > 0 {
					// Post-429 retry of an obsolete running-progress message after task finished: discard cleanly.
					return dynamicSendPayload{Skip: true}, nil
				}
				processed := curSnap.Summary.Completed + curSnap.Summary.Failed
				notice := fmt.Sprintf("【任务已结束】%s\n状态：%s · 已处理 %d/%d · 可用 %d · 失败 %d · 序号 #%d\n任务已结束，不再显示过程进度；如需再次查看完整文字结果，请刷新 /status 列表后主动点击查看（不会重新测速）。",
					curSnap.ID, formatTaskStatusCN(curSnap.Status), processed, curSnap.Summary.Total, curSnap.Summary.Usable, curSnap.Summary.Failed, curSnap.Seq)
				return dynamicSendPayload{Text: notice}, nil
			}
			// Task was already terminal when user clicked the visible old button: render fresh summary from DB.
			curCost, _ := s.store.GetTaskCostSummary(rc, sp.ownerID, act.TaskID)
			return dynamicSendPayload{Text: formatTaskTerminalSummary(curSnap.ID, curSnap, curCost, nil, false, "", true)}, nil
		})
		return store.TelegramUpdateOutcomeCompleted, true

	case stActCancel:
		res, err := s.scheduler.CancelTask(ctx, sp.ownerID, act.TaskID)
		if err != nil {
			answer("取消任务失败或任务不存在", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if res.AlreadyTerminal {
			answer("任务已处于终态："+formatTaskStatusCN(res.Task.Status), false)
		} else {
			s.stats.tasksCancelled.Add(1)
			answer("取消请求已登记，等待真实终态（不承诺远端确认停止）", false)
		}
		return store.TelegramUpdateOutcomeCompleted, true

	case stActViewResult:
		if _, err := s.store.GetTaskSnapshot(ctx, sp.ownerID, act.TaskID); err != nil {
			answer("未找到可查看的任务记录", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		answer("正在加载已持久化结果（不重新执行测速）…", false)
		// M13-R08-A/B: Re-verify live zero-time M07 auth, scope, and ownership AFTER answerCallbackQuery
		// returns, then read fresh snapshot & cost summary immediately before delivering.
		if !recheckStatusActionAuth(s.outboundCtx) {
			return store.TelegramUpdateOutcomeCompleted, true
		}
		snap, err := s.store.GetTaskSnapshot(s.outboundCtx, sp.ownerID, act.TaskID)
		if err != nil || snap == nil {
			return store.TelegramUpdateOutcomeCompleted, true
		}
		costSum, _ := s.store.GetTaskCostSummary(s.outboundCtx, sp.ownerID, act.TaskID)
		viewID, _ := generateRandomToken(6)
		destHash := s.computeResultDestHash(actor.Scope, 0, "status-view-"+viewID)
		// Historical /status view has no in-memory indexMap/sort proof -> uses safe SortOrigin + "输入序" (§4.1)!
		s.deliverTaskTextResults(
			s.outboundCtx, sp.ownerID, actor.Identity, actor.Scope, 0, destHash,
			nil, snap, costSum, nil, command.SortOrigin, "", nil, false, "", true,
		)
		return store.TelegramUpdateOutcomeCompleted, true
	}

	return store.TelegramUpdateOutcomeRejected, true
}
