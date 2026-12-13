package telegram

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	defaultPanelPageSize         = 8
	callbackTokenVersion         = "v1"
	callbackMACBytes             = 12 // 96-bit HMAC -> 16 base64url chars
	sessionIDRandomBytes         = 12 // 96-bit random session ID -> 16 base64url chars
	itemKeyRandomBytes           = 3  // 24-bit per-session opaque candidate key -> 4 base64url chars
	maxInMemoryOriginIndex       = 4096
	maxPanelEditRateLimitRetries = 3
)

type panelSendError struct {
	err        error
	retryAfter time.Duration
}

func (e *panelSendError) Error() string {
	if e == nil || e.err == nil {
		return "telegram: panel send failed"
	}
	return e.err.Error()
}

func (e *panelSendError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// CallbackToken holds the verified, non-sensitive server reference decoded from
// a compact HMAC-authenticated inline keyboard callback_data payload.
type CallbackToken struct {
	SessionID string
	Revision  int64
	Action    string
}

// ComputeBotKeyHash returns the restart-stable, domain-separated keyed hash for a bot identity.
// Derived strictly from service HMACRoot (NEVER from Bot Token).
func ComputeBotKeyHash(hmacRoot []byte, botID int64) string {
	key := config.DeriveTelegramDomainSecret(hmacRoot, config.TelegramHMACDomainBotKey)
	return domainHMACHex(key, "bot", strconv.FormatInt(botID, 10))
}

// ComputeCallbackIDHash returns a domain-separated keyed hash of a callback_query.id
// for independent callback deduplication in SQLite without storing raw callback IDs.
func ComputeCallbackIDHash(callbackSecret []byte, callbackQueryID string) string {
	return domainHMACHex(callbackSecret, "cbid", callbackQueryID)
}

// ComputeScopeHash returns a domain-separated keyed hash binding the immutable
// bot, owner, chat, topic, and origin message coordinates without storing raw IDs.
func ComputeScopeHash(sessionSecret []byte, botID, ownerUID, chatID, threadID, originMessageID int64) string {
	return domainHMACHex(
		sessionSecret,
		"scope",
		strconv.FormatInt(botID, 10),
		strconv.FormatInt(ownerUID, 10),
		strconv.FormatInt(chatID, 10),
		strconv.FormatInt(threadID, 10),
		strconv.FormatInt(originMessageID, 10),
	)
}

// ComputeLogicalKeyHash computes the business idempotency logical key hash binding
// bot, opaque owner ID, chat, topic, origin message, session, and effective revision,
// strictly distinct from update_id and callback_query.id (§2.2).
func ComputeLogicalKeyHash(
	idemSecret []byte,
	botID int64,
	ownerID string,
	chatID, threadID, originMessageID int64,
	sessionID string,
	effectiveRev int64,
) string {
	return domainHMACHex(
		idemSecret,
		"logical",
		strconv.FormatInt(botID, 10),
		ownerID,
		strconv.FormatInt(chatID, 10),
		strconv.FormatInt(threadID, 10),
		strconv.FormatInt(originMessageID, 10),
		sessionID,
		strconv.FormatInt(effectiveRev, 10),
	)
}

// ComputeOriginMessageKey computes a keyed dedup key for (bot_id, chat_id, thread_id, origin_message_id)
// so duplicate delivery of the same original message never produces a second confirmable session
// while strictly isolating private and group topic threads (M12 R01/R03).
func ComputeOriginMessageKey(idemSecret []byte, botID, chatID, threadID, originMessageID int64) string {
	return domainHMACHex(
		idemSecret,
		"origin",
		strconv.FormatInt(botID, 10),
		strconv.FormatInt(chatID, 10),
		strconv.FormatInt(threadID, 10),
		strconv.FormatInt(originMessageID, 10),
	)
}

func domainHMACHex(secret []byte, parts ...string) string {
	mac := hmac.New(sha256.New, secret)
	var lenBuf [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(p))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func computeCallbackTokenMAC(callbackSecret []byte, botID int64, sid string, rev int64, action string) string {
	mac := hmac.New(sha256.New, callbackSecret)
	var lenBuf [8]byte
	writePart := func(p string) {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(p))
	}
	writePart("cbtok")
	writePart(strconv.FormatInt(botID, 10))
	writePart(sid)
	writePart(strconv.FormatInt(rev, 10))
	writePart(action)
	sum := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:callbackMACBytes])
}

// SignCallbackToken builds a compact HMAC-authenticated opaque callback_data string
// strictly within Telegram's 1..64 byte limit. It carries zero raw UIDs, URLs, rule
// names, file handles, secrets, nodes, backend addresses, or execution parameters.
func SignCallbackToken(callbackSecret []byte, botID int64, tok CallbackToken) (string, error) {
	if len(callbackSecret) == 0 {
		return "", errors.New("telegram: callback HMAC secret is required")
	}
	if botID <= 0 {
		return "", errors.New("telegram: valid bot ID is required")
	}
	if !isSafeTokenSegment(tok.SessionID, 24) {
		return "", errors.New("telegram: invalid callback session ID")
	}
	if tok.Revision < 1 {
		return "", errors.New("telegram: callback revision must be >= 1")
	}
	if !isSafeTokenSegment(tok.Action, 12) {
		return "", errors.New("telegram: invalid callback action code")
	}

	rev36 := strconv.FormatInt(tok.Revision, 36)
	macStr := computeCallbackTokenMAC(callbackSecret, botID, tok.SessionID, tok.Revision, tok.Action)
	encoded := callbackTokenVersion + ":" + tok.SessionID + ":" + rev36 + ":" + tok.Action + ":" + macStr
	if len(encoded) < 1 || len(encoded) > MaxCallbackDataBytes {
		return "", fmt.Errorf("%w: encoded token length %d exceeds %d bytes", ErrInvalidCallbackData, len(encoded), MaxCallbackDataBytes)
	}
	return encoded, nil
}

// VerifyCallbackToken validates syntax, byte length, and constant-time HMAC authenticity
// of a callback_data string for botID.
func VerifyCallbackToken(callbackSecret []byte, botID int64, raw string) (CallbackToken, bool) {
	if len(callbackSecret) == 0 || botID <= 0 {
		return CallbackToken{}, false
	}
	if len(raw) < 1 || len(raw) > MaxCallbackDataBytes {
		return CallbackToken{}, false
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 5 {
		return CallbackToken{}, false
	}
	if parts[0] != callbackTokenVersion {
		return CallbackToken{}, false
	}
	sid, rev36, act, gotMAC := parts[1], parts[2], parts[3], parts[4]
	if !isSafeTokenSegment(sid, 24) || !isSafeTokenSegment(act, 12) || len(gotMAC) != 16 {
		return CallbackToken{}, false
	}
	rev, err := strconv.ParseInt(rev36, 36, 64)
	if err != nil || rev < 1 {
		return CallbackToken{}, false
	}
	expectedMAC := computeCallbackTokenMAC(callbackSecret, botID, sid, rev, act)
	if subtle.ConstantTimeCompare([]byte(gotMAC), []byte(expectedMAC)) != 1 {
		return CallbackToken{}, false
	}
	return CallbackToken{
		SessionID: sid,
		Revision:  rev,
		Action:    act,
	}, true
}

func isSafeTokenSegment(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func generateRandomToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

type panelActionKind int

const (
	actToggle panelActionKind = iota + 1
	actPrevPage
	actNextPage
	actSelectAll
	actClear
	actReview
	actBack
	actConfirm
	actCancel
	actAckOutput
	actConfirmPrev
	actConfirmNext
	actTaskRefresh
	actTaskCancel
	actTaskViewResult
)

type panelAction struct {
	Kind    panelActionKind
	ItemKey string
}

type sessionCandidate struct {
	Key        string // opaque random per-session 4-char key (never client-supplied numeric index)
	Alias      string // sanitized authorized backend/demo alias
	Ref        string
	APIVersion int
}

// previewSummary stores strictly sanitized M09 PlanPreview metadata for rendering M12 panels.
// It NEVER retains raw URLs, private rule names, raw commands, regex patterns, or node names.
type previewSummary struct {
	CommandKind     command.CommandKind
	CommandRef      string
	SourceCategory  string
	SourceStatus    string
	ChecksMode      string
	ChecksCount     int
	SortEffective   string
	SortStatus      string
	MissingItems    []string
	DiagnosticNotes []string
	CompatNotes     []string
	IsGroup         bool
}

type panelSession struct {
	id              string
	botID           int64
	ownerID         string
	ownerUID        int64 // in-memory binding only; never persisted or logged
	chatID          int64 // in-memory binding only; never persisted or logged
	chatType        access.TelegramChatType
	messageThreadID int64
	isTopicMessage  bool
	originMessageID int64
	originKey       string
	scopeHash       string
	isDM            bool

	readyCh chan struct{}

	mu                  sync.Mutex
	panelMessageID      int64
	sendFailed          bool
	cleared             bool
	casInFlight         bool
	state               string
	rev                 int64
	deliveredRev        int64
	lastDeliveryStatus  string
	editRetryActive     bool
	editRetryPending    bool
	editRetryWait       time.Duration
	editDeliveryUnknown bool
	logicalKeyHash      string
	page                int
	pageSize            int
	candidates          []sessionCandidate
	candidateByKey      map[string]int
	selectedKeys        []string
	currentActions      map[string]panelAction
	awaitingInput       bool
	inputHintCount      int
	summary             previewSummary
	createdAt           time.Time
	expiresAt           time.Time
	hardExpiresAt       time.Time

	// M13 execution session state (strictly nil/zero in M12 preview-only mode;
	// draft sensitive inputs are cleared separately via clearDraftSensitiveInputsLocked
	// when no longer needed, while preserving task progress, cancel, explicit result view,
	// and snapshot provenance until full session teardown).
	m13Mode                      bool
	m13RawCommand                string
	m13ReplyCtx                  command.ReplyContext
	m13ReplyDocs                 map[string]Document
	m13Selection                 command.SelectionOverrides
	m13Step                      m13StepKind
	m13StepHistory               []m13StepKind
	m13StepItems                 []m13StepItem
	m13StepItemByKey             map[string]int
	m13SelectedKeys              []string
	m13LatestPreview             command.PlanPreview
	m13OutputPrefAck             bool
	m13PreparedPlan              *command.PreparedPlan
	m13PreparedActive            int
	m13PendingClearPrepared      bool
	m13ConfirmLogicalKey         string
	m13ConfirmPage               int
	m13PrepareCancel             context.CancelFunc
	m13CancelDuringConfirm       bool
	m13LastErrorNote             string
	m13TaskID                    string
	m13TaskTerminal              bool
	m13TaskTerminalDelivered     bool
	m13TaskReplay                bool
	m13TaskCancelRequested       bool
	m13TaskSortMode              command.SortMode
	m13TaskSnapshotRef           string
	m13TaskIndexMap              []command.NodeIndexMapping
	m13TaskUnitPlans             []command.UnitPlanSummary
	m13TaskPlannedNodes          int
	m13TaskPlannedWork           int
	m13TaskLastSeq               int64
	m13TaskLastProgressEditAt    time.Time
	m13TaskRemoteQueues          map[string]string // unitID -> sanitized remote queue text
	m13TaskLastSnapshot          *store.TaskSnapshot
	m13TaskLastCostSummary       *store.TaskCostSummary
	m13TaskDeliverySuppressed    bool
	m13TaskTrackerActive         bool
	m13TaskRefreshWakeCh         chan struct{}
	m13TaskManualRefreshWanted   bool
	m13TaskManualRefresh429Tries int

	// Unified per-panel rate-limit deadline and last-edit timestamp shared across initial
	// task edit, automatic progress, manual refresh, generic retry, and terminal summary
	// edits on panelMessageID (M13-R03).
	panelRateLimitUntil time.Time
	panelLastEditAt     time.Time

	// Lock ordering across panelSession mutexes is strictly: editMu -> persistMu -> mu.
	persistMu sync.Mutex
	editMu    sync.Mutex
}

func (ps *panelSession) scope() ChatScope {
	return ChatScope{
		BotID:           ps.botID,
		ChatID:          ps.chatID,
		ChatType:        ps.chatType,
		MessageThreadID: ps.messageThreadID,
		IsTopicMessage:  ps.isTopicMessage,
		MessageID:       ps.originMessageID,
	}
}

func (ps *panelSession) actorIdentity() access.VerifiedTelegramIdentity {
	return access.VerifiedTelegramIdentity{
		Kind:     access.TelegramActorPersonal,
		UserID:   ps.ownerUID,
		ChatID:   ps.chatID,
		ChatType: ps.chatType,
	}
}

// clearDraftSensitiveInputsLocked releases all draft-phase sensitive inputs (raw command,
// reply context/candidates, document file handles, selection overrides, step candidate maps,
// and prepared plan once active readers drop to 0) WITHOUT tearing down an active or terminal
// task session's progress, cancel, explicit result view, or snapshot provenance state (M13-R02).
func (ps *panelSession) clearDraftSensitiveInputsLocked() {
	ps.awaitingInput = false
	if ps.m13PrepareCancel != nil {
		ps.m13PrepareCancel()
		ps.m13PrepareCancel = nil
	}
	ps.m13RawCommand = ""
	ps.m13ReplyCtx = command.ReplyContext{}
	ps.m13ReplyDocs = nil
	ps.m13Selection = command.SelectionOverrides{}
	ps.m13Step = m13StepNone
	ps.m13StepHistory = nil
	ps.m13StepItems = nil
	ps.m13StepItemByKey = nil
	ps.m13SelectedKeys = nil
	ps.m13LatestPreview = command.PlanPreview{}
	ps.m13ConfirmLogicalKey = ""
	ps.releasePreparedPlanLocked()
}

func (ps *panelSession) recordPanelRateLimitLocked(until time.Time) {
	if until.After(ps.panelRateLimitUntil) {
		ps.panelRateLimitUntil = until
	}
}

func (ps *panelSession) panelRateLimitRemainingLocked(now time.Time) time.Duration {
	if ps.panelRateLimitUntil.IsZero() || !now.Before(ps.panelRateLimitUntil) {
		return 0
	}
	return ps.panelRateLimitUntil.Sub(now)
}

func (ps *panelSession) recordPanelEditSuccessLocked(now time.Time) {
	if now.After(ps.panelLastEditAt) {
		ps.panelLastEditAt = now
	}
	if now.After(ps.m13TaskLastProgressEditAt) {
		ps.m13TaskLastProgressEditAt = now
	}
}

// requestTaskManualRefreshLocked records an explicit manual [刷新] intent and signals
// runTaskTracker via a non-blocking buffered(1) channel so automatic progress, manual
// refresh, 429 backoff recovery, and terminal delivery share ONE serialized editor (M13-R07).
func (ps *panelSession) requestTaskManualRefreshLocked() {
	ps.m13TaskManualRefreshWanted = true
	ps.m13TaskManualRefresh429Tries = 0
	if ps.m13TaskRefreshWakeCh == nil {
		ps.m13TaskRefreshWakeCh = make(chan struct{}, 1)
	}
	select {
	case ps.m13TaskRefreshWakeCh <- struct{}{}:
	default:
	}
}

// updateTaskSnapshotMonotonicLocked updates ps.m13TaskLastSnapshot and ps.m13TaskLastSeq
// strictly monotonically by snap.Seq so an older snapshot can never overwrite a newer one (M13-R07-B).
func (ps *panelSession) updateTaskSnapshotMonotonicLocked(snap *store.TaskSnapshot) bool {
	if snap == nil {
		return false
	}
	if ps.m13TaskLastSnapshot != nil && snap.Seq < ps.m13TaskLastSnapshot.Seq {
		return false
	}
	if snap.Seq < ps.m13TaskLastSeq {
		return false
	}
	ps.m13TaskLastSnapshot = snap
	ps.m13TaskLastSeq = snap.Seq
	return true
}

func (ps *panelSession) isGenericEditRetryBlockedLocked() bool {
	if ps.cleared || ps.editDeliveryUnknown || ps.deliveredRev >= ps.rev {
		return true
	}
	if !ps.m13Mode {
		return false
	}
	if ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered {
		return true
	}
	// Committed non-replay M13 task panels are owned exclusively by runTaskTracker /
	// finalizeAndDeliverTask so generic M12 retry loops can NEVER wake up and race progress
	// or auto-deliver suppressed terminal results (M13-R03, M13-R05).
	if !ps.m13TaskReplay && (ps.m13TaskTerminal || ps.state == store.TelegramSessionStateTaskActive || ps.state == store.TelegramSessionStateTaskTerminal) {
		return true
	}
	return false
}

func (ps *panelSession) clearSensitiveLocked() {
	ps.cleared = true
	ps.currentActions = nil
	ps.candidates = nil
	ps.candidateByKey = nil
	ps.selectedKeys = nil
	ps.summary = previewSummary{}
	ps.m13TaskManualRefreshWanted = false
	ps.m13TaskManualRefresh429Tries = 0
	ps.clearDraftSensitiveInputsLocked()
}

func (ps *panelSession) releasePreparedPlanLocked() {
	if ps.m13PreparedPlan == nil {
		return
	}
	if ps.m13PreparedActive > 0 {
		ps.m13PendingClearPrepared = true
		return
	}
	ps.m13PreparedPlan.ClearSensitive()
	ps.m13PreparedPlan = nil
	ps.m13PendingClearPrepared = false
}

func (ps *panelSession) isSelectedLocked(key string) bool {
	for _, k := range ps.selectedKeys {
		if k == key {
			return true
		}
	}
	return false
}

func (ps *panelSession) selectedAliasesLocked() []string {
	out := make([]string, 0, len(ps.selectedKeys))
	for _, k := range ps.selectedKeys {
		if idx, ok := ps.candidateByKey[k]; ok && idx >= 0 && idx < len(ps.candidates) {
			out = append(out, ps.candidates[idx].Alias)
		}
	}
	return out
}

func (ps *panelSession) totalPagesLocked() int {
	if len(ps.candidates) == 0 {
		return 1
	}
	pageSize := ps.pageSize
	if pageSize <= 0 {
		pageSize = defaultPanelPageSize
	}
	return (len(ps.candidates) + pageSize - 1) / pageSize
}

func (ps *panelSession) renderLocked(callbackSecret []byte) (string, *InlineKeyboardMarkup, error) {
	if ps.m13Mode {
		return ps.renderM13Locked(callbackSecret)
	}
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
		return InlineKeyboardButton{
			Text:         label,
			CallbackData: data,
		}, nil
	}

	var b strings.Builder
	switch ps.state {
	case store.TelegramSessionStateSelecting:
		b.WriteString("【M09 候选预览 · 暂未提交】\n")
		b.WriteString("本阶段仅提供交互式候选预览，不读取订阅、不调用 getFile、不创建测速任务。\n")
		writeSanitizedPreviewLines(&b, ps.summary)

		selectedAliases := ps.selectedAliasesLocked()
		if len(selectedAliases) > 0 {
			fmt.Fprintf(&b, "已选项目（%d）：%s\n", len(selectedAliases), strings.Join(selectedAliases, "、"))
		} else {
			b.WriteString("已选项目：0\n")
		}

		var rows [][]InlineKeyboardButton
		if len(ps.candidates) > 0 {
			pageSize := ps.pageSize
			if pageSize <= 0 {
				pageSize = defaultPanelPageSize
			}
			totalPages := ps.totalPagesLocked()
			if ps.page < 0 {
				ps.page = 0
			}
			if ps.page >= totalPages {
				ps.page = totalPages - 1
			}
			start := ps.page * pageSize
			end := start + pageSize
			if end > len(ps.candidates) {
				end = len(ps.candidates)
			}
			fmt.Fprintf(&b, "候选列表：第 %d/%d 页（共 %d 项）\n", ps.page+1, totalPages, len(ps.candidates))

			for i := start; i < end; i += 2 {
				row := make([]InlineKeyboardButton, 0, 2)
				for j := i; j < i+2 && j < end; j++ {
					cand := ps.candidates[j]
					label := cand.Alias
					if ps.isSelectedLocked(cand.Key) {
						label = "✓ " + label
					}
					btn, err := signBtn(label, "i_"+cand.Key, panelAction{Kind: actToggle, ItemKey: cand.Key})
					if err != nil {
						return "", nil, err
					}
					row = append(row, btn)
				}
				rows = append(rows, row)
			}

			var navRow []InlineKeyboardButton
			if ps.page > 0 {
				btn, err := signBtn("上一页", "prev", panelAction{Kind: actPrevPage})
				if err != nil {
					return "", nil, err
				}
				navRow = append(navRow, btn)
			}
			if ps.page+1 < totalPages {
				btn, err := signBtn("下一页", "next", panelAction{Kind: actNextPage})
				if err != nil {
					return "", nil, err
				}
				navRow = append(navRow, btn)
			}
			if len(ps.selectedKeys) > 0 {
				btn, err := signBtn("清空", "clr", panelAction{Kind: actClear})
				if err != nil {
					return "", nil, err
				}
				navRow = append(navRow, btn)
			}
			if len(navRow) > 0 {
				rows = append(rows, navRow)
			}
		}

		reviewBtn, err := signBtn("下一步·预览确认", "revw", panelAction{Kind: actReview})
		if err != nil {
			return "", nil, err
		}
		cancelBtn, err := signBtn("取消", "canc", panelAction{Kind: actCancel})
		if err != nil {
			return "", nil, err
		}
		rows = append(rows, []InlineKeyboardButton{reviewBtn, cancelBtn})

		if ps.awaitingInput && ps.isDM {
			b.WriteString("补充输入：请直接回复本消息补充信息；仅当私聊仅存在一个待输入会话时才接受无引用文本。\n")
		}
		if ps.inputHintCount > 0 {
			fmt.Fprintf(&b, "已收到补充输入提示 %d 次（M12 阶段不读取外部来源，仅作预览确认）。\n", ps.inputHintCount)
		}
		writeCompatNotes(&b, ps.summary.CompatNotes)
		return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil

	case store.TelegramSessionStateAwaitingConfirm:
		b.WriteString("【候选预览确认 · 暂未提交】\n")
		b.WriteString("本阶段仅提供无费用候选预览确认，不会读取订阅、调用 getFile、扣减额度或创建测速任务。\n")
		writeSanitizedPreviewLines(&b, ps.summary)
		selectedAliases := ps.selectedAliasesLocked()
		if len(selectedAliases) > 0 {
			fmt.Fprintf(&b, "确认预览项（%d）：%s\n", len(selectedAliases), strings.Join(selectedAliases, "、"))
		} else {
			b.WriteString("确认预览项：未选择额外候选项\n")
		}
		writeCompatNotes(&b, ps.summary.CompatNotes)

		var ctrlRow []InlineKeyboardButton
		if len(ps.candidates) > 0 {
			backBtn, err := signBtn("返回上一步", "back", panelAction{Kind: actBack})
			if err != nil {
				return "", nil, err
			}
			ctrlRow = append(ctrlRow, backBtn)
		}
		confirmBtn, err := signBtn("确认预览（暂未提交）", "conf", panelAction{Kind: actConfirm})
		if err != nil {
			return "", nil, err
		}
		cancelBtn, err := signBtn("取消", "canc", panelAction{Kind: actCancel})
		if err != nil {
			return "", nil, err
		}
		ctrlRow = append(ctrlRow, confirmBtn, cancelBtn)
		return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{ctrlRow}}, nil

	case store.TelegramSessionStateConfirmedPreview:
		b.WriteString("【已确认候选预览 · 暂未提交】\n")
		b.WriteString("已完成 M12 无费用确认预览；未读取订阅、未调用 getFile、未创建测速任务。\n")
		writeSanitizedPreviewLines(&b, ps.summary)
		selectedAliases := ps.selectedAliasesLocked()
		if len(selectedAliases) > 0 {
			fmt.Fprintf(&b, "已确认预览项（%d）：%s\n", len(selectedAliases), strings.Join(selectedAliases, "、"))
		}
		if len(ps.logicalKeyHash) >= 12 {
			fmt.Fprintf(&b, "逻辑确认回执：%s\n", ps.logicalKeyHash[:12])
		}
		ps.currentActions = nil
		return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), nil, nil

	case store.TelegramSessionStateCancelled:
		ps.currentActions = nil
		return "【会话已取消】\n未读取订阅，未创建测速任务。", nil, nil

	default:
		ps.currentActions = nil
		return "【会话已结束】\n请重新发送指令以发起新预览。", nil, nil
	}
}

func writeSanitizedPreviewLines(b *strings.Builder, s previewSummary) {
	if s.CommandRef != "" {
		fmt.Fprintf(b, "指令：%s\n", s.CommandRef)
	}
	fmt.Fprintf(b, "来源类别：%s\n", formatSourceCategoryCN(s.SourceCategory))
	fmt.Fprintf(b, "检测模式：%s", formatChecksModeCN(s.ChecksMode))
	if s.ChecksCount > 0 {
		fmt.Fprintf(b, "（%d 项）", s.ChecksCount)
	}
	b.WriteByte('\n')
	if s.SortEffective != "" {
		fmt.Fprintf(b, "排序：%s\n", s.SortEffective)
	} else if s.SortStatus == "needs_sort" {
		b.WriteString("排序：待选择\n")
	}
	if len(s.MissingItems) > 0 {
		labels := make([]string, 0, len(s.MissingItems))
		for _, m := range s.MissingItems {
			labels = append(labels, formatMissingItemCN(m))
		}
		fmt.Fprintf(b, "待补齐项：%s\n", strings.Join(labels, "、"))
	}
	if s.IsGroup {
		b.WriteString("范围：群聊脱敏公共预览（不展示私人规则列表）\n")
	}
	for _, note := range s.DiagnosticNotes {
		fmt.Fprintf(b, "提示：%s\n", note)
	}
}

func writeCompatNotes(b *strings.Builder, notes []string) {
	for _, n := range notes {
		if strings.TrimSpace(n) != "" {
			fmt.Fprintf(b, "%s\n", n)
		}
	}
}

func formatSourceCategoryCN(cat string) string {
	switch cat {
	case "private_rule":
		return "本人私人规则（已脱敏）"
	case "https_url":
		return "HTTPS 链接（已脱敏）"
	case "reply_document":
		return "回复文档（元数据）"
	case "reply_https_url":
		return "回复 HTTPS 链接（已脱敏）"
	case "substore_alias":
		return "受控 Sub-Store 别名"
	case "ambiguous":
		return "多候选待明确选择"
	case "none", "":
		return "待选择"
	default:
		return cat
	}
}

func formatChecksModeCN(mode string) string {
	switch mode {
	case "ping":
		return "仅延迟（不下载）"
	case "speed":
		return "下载测速"
	case "preview_only":
		return "仅预览（暂不执行）"
	case "undetermined", "":
		return "待选择"
	default:
		return mode
	}
}

func formatMissingItemCN(item string) string {
	switch item {
	case command.MissingSource:
		return "来源"
	case command.MissingBackend:
		return "后端"
	case command.MissingChecks:
		return "检测项"
	case command.MissingSort:
		return "排序"
	default:
		return item
	}
}

type originEntry struct {
	sessionID     string
	hardExpiresAt time.Time
}

type sessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*panelSession
	originIndex map[string]originEntry // originMsgKey -> bounded in-memory hint (SQLite is authoritative)
}

func newSessionManager() *sessionManager {
	return &sessionManager{
		sessions:    make(map[string]*panelSession),
		originIndex: make(map[string]originEntry),
	}
}

func (m *sessionManager) get(sessionID string) *panelSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[sessionID]
}

// registerClaimed registers a session whose origin receipt was already atomically claimed in SQLite.
func (m *sessionManager) registerClaimed(originKey string, ps *panelSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if originKey != "" {
		m.originIndex[originKey] = originEntry{
			sessionID:     ps.id,
			hardExpiresAt: ps.hardExpiresAt,
		}
	}
	m.sessions[ps.id] = ps
}

func (m *sessionManager) removeActive(sessionID string, releaseOrigin bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ps, ok := m.sessions[sessionID]
	if !ok {
		return
	}
	delete(m.sessions, sessionID)
	if releaseOrigin && ps.originKey != "" && m.originIndex[ps.originKey].sessionID == sessionID {
		delete(m.originIndex, ps.originKey)
	}
}

// pruneExpired evicts in-memory sessions past hardExpiresAt (clearing sensitive fields)
// and keeps originIndex bounded; persistent cross-restart origin dedup lives in SQLite.
func (m *sessionManager) pruneExpired(now time.Time) {
	m.mu.Lock()
	var evicted []*panelSession
	for sid, ps := range m.sessions {
		ps.mu.Lock()
		isActiveTask := ps.state == store.TelegramSessionStateTaskActive
		expired := ps.cleared || (!isActiveTask && !ps.hardExpiresAt.IsZero() && !now.Before(ps.hardExpiresAt))
		ps.mu.Unlock()
		if expired {
			delete(m.sessions, sid)
			evicted = append(evicted, ps)
		}
	}
	for oKey, entry := range m.originIndex {
		if _, active := m.sessions[entry.sessionID]; !active && !entry.hardExpiresAt.IsZero() && !now.Before(entry.hardExpiresAt) {
			delete(m.originIndex, oKey)
		}
	}
	if len(m.originIndex) > maxInMemoryOriginIndex {
		for oKey, entry := range m.originIndex {
			if _, active := m.sessions[entry.sessionID]; !active {
				delete(m.originIndex, oKey)
				if len(m.originIndex) <= maxInMemoryOriginIndex {
					break
				}
			}
		}
	}
	m.mu.Unlock()

	for _, ps := range evicted {
		ps.mu.Lock()
		ps.clearSensitiveLocked()
		ps.mu.Unlock()
	}
}

func (m *sessionManager) activeCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

func (m *sessionManager) clearAll() {
	m.mu.Lock()
	all := make([]*panelSession, 0, len(m.sessions))
	for _, ps := range m.sessions {
		all = append(all, ps)
	}
	m.sessions = make(map[string]*panelSession)
	m.originIndex = make(map[string]originEntry)
	m.mu.Unlock()

	for _, ps := range all {
		ps.mu.Lock()
		ps.clearSensitiveLocked()
		ps.mu.Unlock()
	}
}

// findAwaitingInputDM returns active, non-expired awaiting-input DM sessions owned by ownerID
// strictly within the exact (chatID, threadID) topic scope (M12 R01).
// When replyToMsgID > 0, it also returns the exact matching session (if any) within the same threadID.
func (m *sessionManager) findAwaitingInputDM(ownerID string, ownerUID, chatID, threadID, replyToMsgID int64, now time.Time) (exact *panelSession, all []*panelSession) {
	m.mu.RLock()
	snapshot := make([]*panelSession, 0, len(m.sessions))
	for _, ps := range m.sessions {
		snapshot = append(snapshot, ps)
	}
	m.mu.RUnlock()

	for _, ps := range snapshot {
		ps.mu.Lock()
		match := !ps.cleared &&
			!ps.sendFailed &&
			!ps.editDeliveryUnknown &&
			ps.panelMessageID > 0 &&
			ps.isDM &&
			ps.awaitingInput &&
			ps.ownerID == ownerID &&
			ps.ownerUID == ownerUID &&
			ps.chatID == chatID &&
			ps.messageThreadID == threadID &&
			(ps.state == store.TelegramSessionStateSelecting || ps.state == store.TelegramSessionStateAwaitingConfirm) &&
			now.Before(ps.expiresAt) &&
			now.Before(ps.hardExpiresAt)
		isExact := match && replyToMsgID > 0 && ps.panelMessageID == replyToMsgID
		ps.mu.Unlock()

		if match {
			all = append(all, ps)
			if isExact {
				exact = ps
			}
		}
	}
	return exact, all
}

func classifyDedupOriginOutcome(prior store.TelegramOriginReceipt) string {
	if prior.DeliveryStatus == store.TelegramDeliveryUnknown ||
		(prior.State == store.TelegramSessionStateRestartInvalidated &&
			(prior.DeliveryStatus == store.TelegramDeliveryPending ||
				prior.DeliveryStatus == store.TelegramDeliveryUnknown ||
				prior.DeliveryStatus == "")) {
		return store.TelegramUpdateOutcomeDeliveryUnknown
	}
	if prior.State == store.TelegramSessionStateConfirmedPreview ||
		prior.State == store.TelegramSessionStateTaskActive ||
		prior.State == store.TelegramSessionStateTaskTerminal ||
		prior.DeliveryStatus == store.TelegramDeliverySent {
		return store.TelegramUpdateOutcomeCompleted
	}
	return store.TelegramUpdateOutcomeRejected
}

func (s *Service) createPreviewSession(
	ctx context.Context,
	actor ExtractedActor,
	preview command.PlanPreview,
) (created bool, dedupOutcome string, err error) {
	if s.isShuttingDown() {
		return false, "", ErrServiceClosed
	}

	sid, err := generateRandomToken(sessionIDRandomBytes)
	if err != nil {
		return false, "", fmt.Errorf("telegram: generate session id: %w", err)
	}

	candidates := make([]sessionCandidate, 0, len(preview.Backends.Candidates))
	candidateByKey := make(map[string]int)
	aliasToKey := make(map[string]string)
	addCandidate := func(alias, ref string, apiVer int) error {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			return nil
		}
		if _, dup := aliasToKey[alias]; dup {
			return nil
		}
		var key string
		for attempts := 0; attempts < 8; attempts++ {
			k, kErr := generateRandomToken(itemKeyRandomBytes)
			if kErr != nil {
				return kErr
			}
			if _, exists := candidateByKey[k]; !exists {
				key = k
				break
			}
		}
		if key == "" {
			return errors.New("telegram: failed to allocate unique candidate key")
		}
		idx := len(candidates)
		candidates = append(candidates, sessionCandidate{
			Key:        key,
			Alias:      alias,
			Ref:        ref,
			APIVersion: apiVer,
		})
		candidateByKey[key] = idx
		aliasToKey[alias] = key
		return nil
	}

	for _, b := range preview.Backends.Candidates {
		if b.Hidden {
			continue
		}
		if err := addCandidate(b.Alias, b.Ref, b.APIVersion); err != nil {
			return false, "", err
		}
	}
	if len(candidates) == 0 && len(s.previewItems) > 0 {
		for i, alias := range s.previewItems {
			if err := addCandidate(alias, fmt.Sprintf("preview#%d", i), 0); err != nil {
				return false, "", err
			}
		}
	}

	selectedKeys := make([]string, 0, len(preview.Backends.Selected))
	for _, b := range preview.Backends.Selected {
		if b.Hidden {
			continue
		}
		key, ok := aliasToKey[b.Alias]
		if !ok {
			if err := addCandidate(b.Alias, b.Ref, b.APIVersion); err != nil {
				return false, "", err
			}
			key = aliasToKey[b.Alias]
		}
		if key != "" {
			selectedKeys = append(selectedKeys, key)
		}
	}

	now := s.now()
	initialState := store.TelegramSessionStateSelecting
	initialTTL := s.cfg.SessionTTL
	if preview.Status == command.StatusCandidateReady && len(preview.MissingItems) == 0 {
		initialState = store.TelegramSessionStateAwaitingConfirm
		initialTTL = s.cfg.ConfirmTTL
	}
	hardExpires := now.Add(s.cfg.DraftMaxTTL)
	expires := now.Add(initialTTL)
	if expires.After(hardExpires) {
		expires = hardExpires
	}

	awaitingInput := actor.Identity.IsPrivateDM() &&
		preview.Status == command.StatusNeedsSelection &&
		stringSliceContains(preview.MissingItems, command.MissingSource)

	diagNotes := make([]string, 0, 3)
	for _, d := range preview.Diagnostics {
		if d.Severity == "warning" && d.Message != "" {
			diagNotes = append(diagNotes, d.Message)
			if len(diagNotes) >= 3 {
				break
			}
		}
	}

	threadID := actor.Scope.EffectiveThreadID()
	scopeHash := ComputeScopeHash(s.sessionSecret, s.botID, actor.Identity.UserID, actor.Scope.ChatID, threadID, actor.Scope.MessageID)
	originKey := ComputeOriginMessageKey(s.idemSecret, s.botID, actor.Scope.ChatID, threadID, actor.Scope.MessageID)

	ps := &panelSession{
		id:                 sid,
		botID:              s.botID,
		ownerID:            preview.OwnerID,
		ownerUID:           actor.Identity.UserID,
		chatID:             actor.Scope.ChatID,
		chatType:           actor.Scope.ChatType,
		messageThreadID:    threadID,
		isTopicMessage:     actor.Scope.IsTopicMessage,
		originMessageID:    actor.Scope.MessageID,
		originKey:          originKey,
		scopeHash:          scopeHash,
		isDM:               actor.Identity.IsPrivateDM(),
		readyCh:            make(chan struct{}),
		state:              initialState,
		rev:                1,
		lastDeliveryStatus: store.TelegramDeliveryPending,
		page:               0,
		pageSize:           s.pageSize,
		candidates:         candidates,
		candidateByKey:     candidateByKey,
		selectedKeys:       selectedKeys,
		awaitingInput:      awaitingInput,
		summary: previewSummary{
			CommandKind:     preview.CommandKind,
			CommandRef:      preview.CommandRef,
			SourceCategory:  preview.Source.Category,
			SourceStatus:    preview.Source.Status,
			ChecksMode:      preview.Checks.Mode,
			ChecksCount:     len(preview.Checks.Items),
			SortEffective:   preview.Sort.Effective,
			SortStatus:      preview.Sort.Status,
			MissingItems:    append([]string(nil), preview.MissingItems...),
			DiagnosticNotes: diagNotes,
			CompatNotes:     s.CompatNotes(),
			IsGroup:         actor.Scope.IsGroup(),
		},
		createdAt:     now,
		expiresAt:     expires,
		hardExpiresAt: hardExpires,
	}

	ps.mu.Lock()
	text, markup, renderErr := ps.renderLocked(s.callbackSecret)
	ps.mu.Unlock()
	if renderErr != nil {
		return false, "", renderErr
	}

	// R03: Atomically claim (bot_key_hash, origin_key_hash) and insert the companion session
	// receipt in SQLite BEFORE sending sendMessage. Reclaim is allowed ONLY when a prior attempt
	// recorded an explicit pre-delivery failure (delivery_status="failed") in an active draft state.
	originRec := store.TelegramOriginReceipt{
		BotKeyHash:     s.botKeyHash,
		OriginKeyHash:  originKey,
		OwnerID:        ps.ownerID,
		ScopeHash:      ps.scopeHash,
		SessionID:      ps.id,
		State:          ps.state,
		DeliveryStatus: store.TelegramDeliveryPending,
		ExpiresAt:      ps.expiresAt,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	sessionRec := store.TelegramSessionReceipt{
		BotKeyHash:     s.botKeyHash,
		SessionID:      ps.id,
		OwnerID:        ps.ownerID,
		ScopeHash:      ps.scopeHash,
		Revision:       1,
		State:          ps.state,
		DeliveryStatus: store.TelegramDeliveryPending,
		ExpiresAt:      ps.expiresAt,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	legacyScopeHashes := []string{scopeHash}
	if actor.Scope.IsPrivate() && threadID > 0 {
		legacyScopeHashes = append(legacyScopeHashes,
			ComputeScopeHash(s.sessionSecret, s.botID, actor.Identity.UserID, actor.Scope.ChatID, 0, actor.Scope.MessageID),
		)
	}
	claimed, priorOrigin, claimErr := s.store.TryClaimTelegramOriginReceiptWithLegacyScopes(ctx, originRec, sessionRec, legacyScopeHashes)
	if claimErr != nil {
		return false, "", claimErr
	}
	if !claimed {
		outcome := classifyDedupOriginOutcome(priorOrigin)
		s.stats.updatesDeduped.Add(1)
		s.logf("origin receipt deduplicated (state=%s delivery=%s outcome=%s)", priorOrigin.State, priorOrigin.DeliveryStatus, outcome)
		return false, outcome, nil
	}

	s.sessions.pruneExpired(now)
	s.sessions.registerClaimed(originKey, ps)

	failPreDelivery := func(deliveryStatus string, releaseOrigin bool, retryNotBefore time.Time) {
		ps.mu.Lock()
		ps.sendFailed = true
		ps.lastDeliveryStatus = deliveryStatus
		ps.mu.Unlock()
		s.sessions.removeActive(ps.id, releaseOrigin)
		ps.persistMu.Lock()
		if deliveryStatus == store.TelegramDeliveryFailed {
			_ = s.store.RecordTelegramOriginPreDeliveryFailure(
				s.outboundCtx,
				s.botKeyHash,
				originKey,
				ps.id,
				retryNotBefore,
				s.now(),
			)
		} else {
			_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, store.TelegramSessionReceipt{
				BotKeyHash:     s.botKeyHash,
				SessionID:      ps.id,
				OwnerID:        ps.ownerID,
				ScopeHash:      ps.scopeHash,
				Revision:       1,
				State:          initialState,
				DeliveryStatus: deliveryStatus,
				ExpiresAt:      ps.expiresAt,
				CreatedAt:      now,
				UpdatedAt:      s.now(),
			})
		}
		ps.persistMu.Unlock()
		close(ps.readyCh)
	}

	suppressTerminal := func(expiredByTTL bool) {
		nowTerm := s.now()
		ps.mu.Lock()
		ps.sendFailed = true
		ps.state = store.TelegramSessionStateExpired
		ps.rev = 2
		ps.lastDeliveryStatus = store.TelegramDeliverySuppressed
		ps.awaitingInput = false
		ps.mu.Unlock()
		s.sessions.removeActive(ps.id, false)
		ps.persistMu.Lock()
		swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(
			s.outboundCtx,
			s.botKeyHash,
			ps.id,
			1,
			store.TelegramSessionReceipt{
				Revision:       2,
				State:          store.TelegramSessionStateExpired,
				DeliveryStatus: store.TelegramDeliverySuppressed,
				ExpiresAt:      ps.expiresAt,
				UpdatedAt:      nowTerm,
			},
		)
		ps.persistMu.Unlock()
		if swapped && expiredByTTL {
			s.stats.sessionsExpired.Add(1)
		}
		close(ps.readyCh)
	}

	verifyPreSendLiveGuards := func(preservedRetryNotBefore time.Time) (bool, error) {
		// Live guard 1: shutdown, context cancellation, or cleared session.
		ps.mu.Lock()
		cleared := ps.cleared
		ps.mu.Unlock()
		if s.isShuttingDown() || ctx.Err() != nil || cleared {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() || cleared {
				return false, ErrServiceClosed
			}
			return false, ctx.Err()
		}

		// Live guard 2: zero-time M07 authorization (ALWAYS time.Time{}!).
		if actor.Scope.IsGroup() && !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
			suppressTerminal(false)
			return false, errSendSuppressed
		}
		subj, aErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if aErr != nil && (errors.Is(aErr, context.Canceled) || s.isShuttingDown()) {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() {
				return false, ErrServiceClosed
			}
			return false, aErr
		}
		if aErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ps.ownerID {
			suppressTerminal(false)
			return false, errSendSuppressed
		}

		// Live guard 3: real-clock session TTL.
		nowRetry := s.now()
		if !nowRetry.Before(ps.expiresAt) || !nowRetry.Before(ps.hardExpiresAt) {
			suppressTerminal(true)
			return false, errSendSuppressed
		}

		// Live guard 4: persisted SQLite origin claim state must still match this active pre-delivery session.
		orig, found, oErr := s.store.GetTelegramOriginReceipt(ctx, s.botKeyHash, originKey)
		if oErr != nil {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() {
				return false, ErrServiceClosed
			}
			return false, oErr
		}
		if !found || orig.SessionID != ps.id || orig.State != initialState ||
			(orig.DeliveryStatus != store.TelegramDeliveryPending && orig.DeliveryStatus != store.TelegramDeliveryRateLimited) {
			ps.mu.Lock()
			ps.sendFailed = true
			ps.lastDeliveryStatus = store.TelegramDeliverySuppressed
			ps.mu.Unlock()
			s.sessions.removeActive(ps.id, false)
			close(ps.readyCh)
			return false, errSendSuppressed
		}
		return true, nil
	}

	transitionOriginToInFlight := func(preservedRetryNotBefore time.Time) (bool, error) {
		if s.isShuttingDown() || ctx.Err() != nil {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() {
				return false, ErrServiceClosed
			}
			return false, ctx.Err()
		}
		ps.persistMu.Lock()
		transitioned, tErr := s.store.TransitionTelegramOriginToInFlight(
			ctx,
			s.botKeyHash,
			originKey,
			ps.id,
			s.now(),
		)
		ps.persistMu.Unlock()
		if tErr != nil {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() {
				return false, ErrServiceClosed
			}
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, tErr
		}
		if !transitioned {
			ps.mu.Lock()
			ps.sendFailed = true
			ps.lastDeliveryStatus = store.TelegramDeliverySuppressed
			ps.mu.Unlock()
			s.sessions.removeActive(ps.id, false)
			close(ps.readyCh)
			return false, errSendSuppressed
		}
		if s.isShuttingDown() || ctx.Err() != nil {
			failPreDelivery(store.TelegramDeliveryFailed, true, preservedRetryNotBefore)
			if s.isShuttingDown() {
				return false, ErrServiceClosed
			}
			return false, ctx.Err()
		}
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryPending
		ps.mu.Unlock()
		return true, nil
	}

	// R06-A1/A3: Honor any persisted retry_not_before deadline carried over from either an
	// interrupted pre-delivery panel 429 attempt (telegram_origin_receipts) or a migrated
	// plain-reply 429 backoff (telegram_send_backoffs) before restart, keeping SQLite in
	// exclusive 'rate_limited' state during the remaining wait (double-crash safe) and
	// atomically transitioning to in-flight 'pending' (clearing retry_not_before=0) right
	// before sendMessage even when remaining <= 0.
	pendingRetryNotBefore := priorOrigin.RetryNotBefore
	if !pendingRetryNotBefore.IsZero() {
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryRateLimited
		ps.mu.Unlock()

		remaining := pendingRetryNotBefore.Sub(time.Now().UTC())
		if remaining > 0 {
			s.logf("preview sendMessage honoring persisted retry_not_before (remaining=%s)", remaining)
			if !s.sleepRetryWait(ctx, remaining) {
				failPreDelivery(store.TelegramDeliveryFailed, true, pendingRetryNotBefore)
				if s.isShuttingDown() {
					return false, "", ErrServiceClosed
				}
				if ctx.Err() != nil {
					return false, "", ctx.Err()
				}
				return false, "", ErrServiceClosed
			}
		}
		if ok, guardErr := verifyPreSendLiveGuards(pendingRetryNotBefore); !ok {
			return false, "", guardErr
		}
		if ok, tErr := transitionOriginToInFlight(pendingRetryNotBefore); !ok {
			return false, "", tErr
		}
	}

	sentMsg, sendErr := s.sendTextMessage(ctx, actor.Scope, text, markup, true)
	for retries := 0; sendErr != nil && isExplicitRateLimit(sendErr) && retries < maxSendRateLimitRetries; retries++ {
		wait := extractRetryAfter(sendErr)
		retryNotBefore := time.Now().UTC().Add(wait)

		// R06-A1: Persist exclusive 'rate_limited' + retry_not_before BEFORE logging and BEFORE
		// sleeping so an abrupt crash (os.Exit / SIGKILL) preserves the exact 429 deadline while
		// live competing claims for the same origin stay strictly rejected during the wait.
		ps.persistMu.Lock()
		rlErr := s.store.RecordTelegramOriginRateLimited(
			s.outboundCtx,
			s.botKeyHash,
			originKey,
			ps.id,
			retryNotBefore,
			s.now(),
		)
		ps.persistMu.Unlock()
		if rlErr != nil {
			failPreDelivery(store.TelegramDeliveryFailed, true, retryNotBefore)
			if s.isShuttingDown() {
				return false, "", ErrServiceClosed
			}
			if ctx.Err() != nil {
				return false, "", ctx.Err()
			}
			return false, "", rlErr
		}
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryRateLimited
		ps.mu.Unlock()

		s.logf("preview sendMessage rate limited (attempt=%d/%d retry_after=%s): %s", retries+1, maxSendRateLimitRetries, wait, s.redactErr(sendErr))
		if !s.sleepRetryWait(ctx, wait) {
			// Clean shutdown/cancel converts 'rate_limited' -> 'failed' preserving retry_not_before
			// so restart recovery respects the remaining rate-limit window (M12 R06-A1).
			failPreDelivery(store.TelegramDeliveryFailed, true, retryNotBefore)
			if s.isShuttingDown() {
				return false, "", ErrServiceClosed
			}
			if ctx.Err() != nil {
				return false, "", ctx.Err()
			}
			return false, "", ErrServiceClosed
		}
		if ok, guardErr := verifyPreSendLiveGuards(retryNotBefore); !ok {
			return false, "", guardErr
		}
		if ok, tErr := transitionOriginToInFlight(retryNotBefore); !ok {
			return false, "", tErr
		}
		sentMsg, sendErr = s.sendTextMessage(ctx, actor.Scope, text, markup, true)
	}

	if sendErr != nil {
		if isExplicitRateLimit(sendErr) {
			retryAfter := extractRetryAfter(sendErr)
			retryNotBefore := time.Now().UTC().Add(retryAfter)
			failPreDelivery(store.TelegramDeliveryFailed, true, retryNotBefore)
			if s.isShuttingDown() {
				return false, "", ErrServiceClosed
			}
			return false, "", &panelSendError{err: sendErr, retryAfter: retryAfter}
		}
		if errors.Is(sendErr, ErrServiceClosed) || errors.Is(sendErr, context.Canceled) || s.isShuttingDown() {
			deliveryStatus := classifySendErrorDeliveryStatus(sendErr)
			releaseOrigin := deliveryStatus != store.TelegramDeliveryUnknown
			failPreDelivery(deliveryStatus, releaseOrigin, time.Time{})
			if s.isShuttingDown() {
				return false, "", ErrServiceClosed
			}
			return false, "", sendErr
		}
		deliveryStatus := classifySendErrorDeliveryStatus(sendErr)
		releaseOrigin := deliveryStatus != store.TelegramDeliveryUnknown
		failPreDelivery(deliveryStatus, releaseOrigin, time.Time{})
		return false, "", &panelSendError{err: sendErr}
	}

	// R04-B defense-in-depth: never accept a missing/zero message_id or mismatched chat_id as delivered.
	if sentMsg.MessageID <= 0 || sentMsg.Chat.ID != actor.Scope.ChatID {
		s.logf("preview sendMessage returned invalid or mismatched message identity")
		failPreDelivery(store.TelegramDeliveryUnknown, false, time.Time{})
		return false, "", &panelSendError{err: ErrUncertainResponse}
	}

	ps.mu.Lock()
	ps.panelMessageID = sentMsg.MessageID
	ps.deliveredRev = 1
	ps.lastDeliveryStatus = store.TelegramDeliverySent
	ps.mu.Unlock()

	s.stats.sessionsCreated.Add(1)
	ps.persistMu.Lock()
	_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, store.TelegramSessionReceipt{
		BotKeyHash:     s.botKeyHash,
		SessionID:      ps.id,
		OwnerID:        ps.ownerID,
		ScopeHash:      ps.scopeHash,
		Revision:       1,
		State:          ps.state,
		DeliveryStatus: store.TelegramDeliverySent,
		ExpiresAt:      ps.expiresAt,
		CreatedAt:      now,
		UpdatedAt:      s.now(),
	})
	ps.persistMu.Unlock()
	close(ps.readyCh)
	return true, "", nil
}

func (s *Service) handleCallbackQuery(ctx context.Context, cq *CallbackQuery) (string, bool) {
	if cq == nil || strings.TrimSpace(cq.ID) == "" {
		return store.TelegramUpdateOutcomeIgnored, true
	}

	answer := func(msg string, rejected bool) {
		if rejected {
			s.stats.callbacksRejected.Add(1)
		}
		text := truncateRunes(msg, MaxCallbackAnswerRunes)
		if err := s.client.AnswerCallbackQuery(s.outboundCtx, AnswerCallbackQueryParams{
			CallbackQueryID: cq.ID,
			Text:            text,
			CacheTime:       0,
		}); err == nil {
			s.stats.callbacksAnswered.Add(1)
		} else {
			s.logf("callback answer failed: %s", s.redactErr(err))
		}
	}

	// Step 1: Independent callback_query.id deduplication in SQLite (hashed via domain HMAC).
	cbHash := ComputeCallbackIDHash(s.callbackSecret, cq.ID)
	inserted, err := s.store.RecordTelegramCallbackReceipt(ctx, store.TelegramCallbackReceipt{
		BotKeyHash:     s.botKeyHash,
		CallbackIDHash: cbHash,
		Outcome:        "received",
	})
	if err != nil {
		answer("系统繁忙，请稍后重试", true)
		return "", false
	}
	if !inserted {
		s.stats.callbacksDeduped.Add(1)
		answer("重复回调已忽略", false)
		return store.TelegramUpdateOutcomeIgnored, true
	}

	// Step 2: Validate clicker identity (cq.From), accessible non-inline message, and signed callback_data.
	actor, actorErr := ExtractCallbackActor(s.botID, cq)
	if actorErr != nil || !actor.Personal {
		answer("回调来源不可核验或消息已不可访问", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	tok, ok := VerifyCallbackToken(s.callbackSecret, s.botID, cq.Data)
	if !ok {
		answer("无效或已失效的按钮指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Step 2b: Route /status panel & M14 result pagination callbacks independently of draft sessions.
	if s.statusPanels != nil {
		if sp := s.statusPanels.get(tok.SessionID); sp != nil {
			return s.handleStatusPanelCallback(ctx, actor, sp, tok, answer)
		}
	}
	if s.resultPagers != nil {
		if rp := s.resultPagers.get(tok.SessionID); rp != nil {
			return s.handleResultPagerCallback(ctx, actor, rp, tok, answer)
		}
		if strings.HasPrefix(tok.SessionID, "pg_") {
			answer("该分页入口已失效、已作废或已过期，请私聊发送 /status 重新查看已持久化结果（不会重新测速）", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
	}

	// Step 3: Look up active in-memory session; fall back to persisted SQLite receipt for restart/terminal messages.
	ps := s.sessions.get(tok.SessionID)
	if ps == nil {
		rec, found, gErr := s.store.GetTelegramSessionReceipt(ctx, s.botKeyHash, tok.SessionID)
		if gErr != nil {
			answer("会话状态读取异常，请重新发送指令", true)
			return "", false
		}
		if !found {
			answer("会话已过期或不存在，请重新发送指令", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		// Fail-closed live M07 owner verification before exposing persisted session state.
		subj, sErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if sErr != nil {
			answer("当前权限校验暂不可用，操作已拒绝", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if !subj.Exists || subj.OwnerID != rec.OwnerID {
			answer("仅发起人可操作此面板", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		switch rec.State {
		case store.TelegramSessionStateRestartInvalidated:
			answer("服务已重启，旧会话已失效，请重新发送指令", true)
		case store.TelegramSessionStateExpired:
			answer("会话已过期，请重新发送指令", true)
		case store.TelegramSessionStateCancelled:
			answer("该会话已取消，请重新发送指令", true)
		case store.TelegramSessionStateConfirmedPreview:
			answer("该预览已确认（暂未提交），请重新发送指令", true)
		case store.TelegramSessionStateTaskActive, store.TelegramSessionStateTaskTerminal:
			if rec.TaskID != "" {
				answer("服务已重启，关联任务 "+rec.TaskID+" 请私聊发送 /status 查看进度或结果（不会重复测速）", true)
			} else {
				answer("服务已重启，请私聊发送 /status 查看本人近期任务", true)
			}
		default:
			answer("会话已过期或服务已重启，请重新发送指令", true)
		}
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Ensure SendMessage has completed and recorded panelMessageID before binding check.
	select {
	case <-ps.readyCh:
	case <-ctx.Done():
		answer("请求已取消，请重试", true)
		return "", false
	}

	// Step 4: Strict server-side binding verification (bot, owner_uid, chat_id, topic, panel_message_id).
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.botID != s.botID {
		ps.mu.Unlock()
		answer("机器人身份不匹配", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.ownerUID != actor.Identity.UserID {
		ps.mu.Unlock()
		answer("仅发起人可操作此面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.chatID != actor.Scope.ChatID {
		ps.mu.Unlock()
		answer("跨聊天操作已拒绝，请在原聊天内操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.messageThreadID != actor.Scope.EffectiveThreadID() {
		ps.mu.Unlock()
		answer("跨话题操作已拒绝，请在原话题内操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.panelMessageID == 0 || ps.panelMessageID != actor.Scope.MessageID {
		ps.mu.Unlock()
		answer("面板消息不匹配，已拒绝操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	curState := ps.state
	curRev := ps.rev
	deliveredRev := ps.deliveredRev
	editDeliveryUnknown := ps.editDeliveryUnknown
	expiresAt := ps.expiresAt
	hardExpiresAt := ps.hardExpiresAt
	casInFlight := ps.casInFlight
	ownerID := ps.ownerID
	isM13 := ps.m13Mode
	action, actionOK := ps.currentActions[tok.Action]
	ps.mu.Unlock()

	if isM13 {
		return s.handleM13PanelCallback(ctx, actor, ps, tok, curState, curRev, deliveredRev, editDeliveryUnknown, expiresAt, hardExpiresAt, casInFlight, ownerID, action, actionOK, answer)
	}

	// Step 5a: Terminal state, live real-clock expiry, revision, and action checks.
	switch curState {
	case store.TelegramSessionStateConfirmedPreview:
		answer("该预览已确认（暂未提交），请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateCancelled:
		answer("该会话已取消，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateExpired:
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateRestartInvalidated, store.TelegramSessionStateSuperseded:
		answer("会话已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateConfirming:
		answer("确认处理中，请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	now := s.now()
	if !now.Before(expiresAt) || !now.Before(hardExpiresAt) {
		s.expireSession(ctx, ps, curRev, now)
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	if casInFlight {
		answer("面板正在更新，请稍候", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// R04: Check editDeliveryUnknown BEFORE revision checks so an unconfirmed panel edit
	// NEVER falsely tells the user "面板已更新，请操作最新面板".
	if editDeliveryUnknown {
		answer("上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// R04 cancel escape hatch: permit ONLY actCancel on the still-visible deliveredRev while
	// a newer revision edit is throttled/pending delivery and not delivery_unknown.
	cancelEscape := tok.Revision != curRev &&
		curRev > deliveredRev &&
		deliveredRev > 0 &&
		tok.Revision == deliveredRev &&
		!editDeliveryUnknown &&
		(curState == store.TelegramSessionStateSelecting || curState == store.TelegramSessionStateAwaitingConfirm) &&
		actionOK &&
		action.Kind == actCancel

	if tok.Revision != curRev && !cancelEscape {
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	if !actionOK {
		answer("当前页面不支持此按钮操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	if s.isShuttingDown() && action.Kind == actConfirm {
		answer("服务正在关闭，已停止接收新确认", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	if actor.Scope.IsGroup() && !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
		answer("当前群组未开启测试预览权限，请私聊本机器人", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Step 5b: Live zero-time M07 re-authorization (ALWAYS time.Time{}!).
	subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		answer("当前权限已变更或失效，操作已拒绝", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	elig := s.authorizer.CheckTaskEligibility(ctx, actor.Identity, "", "", time.Time{})
	if !elig.Allowed || elig.OwnerID != ownerID {
		answer("当前主体授权或执行策略不满足条件，操作已拒绝", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Step 6: Per-session transition reservation + SQLite CAS (NEVER holding global or session lock during I/O!).
	if action.Kind == actConfirm {
		return s.executeConfirmTransition(ctx, ps, curRev, answer)
	}
	return s.executeInteractiveTransition(ctx, ps, curRev, tok.Revision, cancelEscape, action, answer)
}

func (s *Service) expireSession(ctx context.Context, ps *panelSession, expectedRev int64, now time.Time) {
	s.expireSessionWithStatus(ctx, ps, expectedRev, now, store.TelegramDeliverySent)
}

func (s *Service) expireSessionWithStatus(ctx context.Context, ps *panelSession, expectedRev int64, now time.Time, deliveryStatus string) {
	ps.mu.Lock()
	if ps.cleared || ps.state == store.TelegramSessionStateExpired || ps.state == store.TelegramSessionStateConfirmedPreview || ps.state == store.TelegramSessionStateCancelled {
		ps.mu.Unlock()
		return
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		return
	}
	ps.casInFlight = true
	rev := ps.rev
	ps.mu.Unlock()

	if deliveryStatus == "" {
		deliveryStatus = store.TelegramDeliverySent
	}
	ps.persistMu.Lock()
	swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(ctx, s.botKeyHash, ps.id, rev, store.TelegramSessionReceipt{
		Revision:       rev + 1,
		State:          store.TelegramSessionStateExpired,
		DeliveryStatus: deliveryStatus,
		UpdatedAt:      now,
	})
	ps.persistMu.Unlock()

	ps.mu.Lock()
	ps.casInFlight = false
	if swapped || expectedRev == rev {
		ps.state = store.TelegramSessionStateExpired
		ps.rev = rev + 1
		ps.lastDeliveryStatus = deliveryStatus
		ps.awaitingInput = false
		if ps.m13Mode {
			ps.clearDraftSensitiveInputsLocked()
		}
	}
	ps.mu.Unlock()

	if swapped {
		s.stats.sessionsExpired.Add(1)
	}
	s.sessions.removeActive(ps.id, false)
}

func (s *Service) executeConfirmTransition(
	ctx context.Context,
	ps *panelSession,
	expectedRev int64,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.state == store.TelegramSessionStateConfirming {
		ps.mu.Unlock()
		answer("确认处理中，请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.state == store.TelegramSessionStateConfirmedPreview {
		ps.mu.Unlock()
		answer("该预览已确认（暂未提交），请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		answer("确认处理中，请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.editDeliveryUnknown {
		ps.mu.Unlock()
		answer("上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.state != store.TelegramSessionStateAwaitingConfirm || ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	now := s.now()
	if !now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		s.expireSession(ctx, ps, expectedRev, now)
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Atomically claim the single confirming slot in memory before releasing mutex.
	ps.casInFlight = true
	ps.state = store.TelegramSessionStateConfirming
	logicalKeyHash := ComputeLogicalKeyHash(
		s.idemSecret,
		ps.botID,
		ps.ownerID,
		ps.chatID,
		ps.messageThreadID,
		ps.originMessageID,
		ps.id,
		expectedRev,
	)
	ps.mu.Unlock()

	// CAS 1: awaiting_confirm -> confirming (strictly one winner).
	ps.persistMu.Lock()
	swapped1, cur1, err1 := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx,
		s.botKeyHash,
		ps.id,
		expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          store.TelegramSessionStateConfirming,
			LogicalKeyHash: logicalKeyHash,
			DeliveryStatus: store.TelegramDeliveryPending,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if err1 != nil || !swapped1 {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur1.State != "" {
			ps.state = cur1.State
			ps.rev = cur1.Revision
		} else {
			ps.state = store.TelegramSessionStateAwaitingConfirm
		}
		ps.mu.Unlock()
		if err1 != nil {
			answer("系统繁忙，请稍后重试", true)
			return "", false
		}
		if cur1.State == store.TelegramSessionStateConfirming {
			answer("确认处理中，请勿重复点击", true)
		} else if cur1.State == store.TelegramSessionStateConfirmedPreview {
			answer("该预览已确认（暂未提交），请勿重复点击", true)
		} else {
			answer("按钮已过期（面板已更新），请操作最新面板", true)
		}
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Answer promptly (<1s) right after winning the atomic CAS transition with honest non-committal text.
	answer("正在确认预览（暂未提交）…", false)

	// CAS 2: confirming -> confirmed_preview (M12 stops here; zero fetches/tasks).
	ps.persistMu.Lock()
	swapped2, cur2, err2 := s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx,
		s.botKeyHash,
		ps.id,
		expectedRev+1,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 2,
			State:          store.TelegramSessionStateConfirmedPreview,
			LogicalKeyHash: logicalKeyHash,
			DeliveryStatus: store.TelegramDeliveryPending,
			UpdatedAt:      s.now(),
		},
	)
	ps.persistMu.Unlock()
	if err2 != nil || !swapped2 {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur2.State != "" {
			ps.state = cur2.State
			ps.rev = cur2.Revision
		}
		ps.mu.Unlock()
		if err2 != nil {
			return "", false
		}
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.state = store.TelegramSessionStateConfirmedPreview
	ps.rev = expectedRev + 2
	ps.logicalKeyHash = logicalKeyHash
	ps.lastDeliveryStatus = store.TelegramDeliveryPending
	ps.awaitingInput = false
	ps.casInFlight = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	s.stats.sessionsConfirmed.Add(1)
	s.sessions.removeActive(ps.id, false)

	if renderErr == nil {
		deliveryStatus := s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		if deliveryStatus == store.TelegramDeliveryUnknown {
			return store.TelegramUpdateOutcomeDeliveryUnknown, true
		}
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func (s *Service) executeInteractiveTransition(
	ctx context.Context,
	ps *panelSession,
	expectedRev int64,
	tokRev int64,
	cancelEscape bool,
	action panelAction,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		answer("面板正在更新，请稍候", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.editDeliveryUnknown {
		ps.mu.Unlock()
		answer("上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if cancelEscape {
		if action.Kind != actCancel ||
			ps.editDeliveryUnknown ||
			ps.deliveredRev <= 0 ||
			ps.rev <= ps.deliveredRev ||
			ps.deliveredRev != tokRev ||
			(ps.state != store.TelegramSessionStateSelecting && ps.state != store.TelegramSessionStateAwaitingConfirm) {
			ps.mu.Unlock()
			answer("按钮已过期（面板已更新），请操作最新面板", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
	}
	now := s.now()
	if !now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		s.expireSession(ctx, ps, expectedRev, now)
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	nextState := ps.state
	nextPage := ps.page
	nextSelected := append([]string(nil), ps.selectedKeys...)
	nextExpires := ps.expiresAt
	// R04: Always answer immediately (<1s) with honest non-committal text BEFORE editMessageText succeeds.
	answerMsg := "正在更新面板…"

	switch action.Kind {
	case actToggle:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前状态不支持选择项目", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if _, ok := ps.candidateByKey[action.ItemKey]; !ok {
			ps.mu.Unlock()
			answer("候选项不存在于当前会话", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		removed := false
		filtered := make([]string, 0, len(nextSelected))
		for _, k := range nextSelected {
			if k == action.ItemKey {
				removed = true
				continue
			}
			filtered = append(filtered, k)
		}
		if removed {
			nextSelected = filtered
		} else {
			nextSelected = append(nextSelected, action.ItemKey)
		}
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actPrevPage:
		if ps.state != store.TelegramSessionStateSelecting || ps.page <= 0 {
			ps.mu.Unlock()
			answer("已在第一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage = ps.page - 1
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actNextPage:
		totalPages := ps.totalPagesLocked()
		if ps.state != store.TelegramSessionStateSelecting || ps.page+1 >= totalPages {
			ps.mu.Unlock()
			answer("已在最后一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage = ps.page + 1
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actClear:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前状态不支持清空", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextSelected = nil
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actReview:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前已处于确认预览页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextState = store.TelegramSessionStateAwaitingConfirm
		nextExpires = clampExpiry(now.Add(s.cfg.ConfirmTTL), ps.hardExpiresAt)

	case actBack:
		if ps.state != store.TelegramSessionStateAwaitingConfirm {
			ps.mu.Unlock()
			answer("当前无需返回上一步", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextState = store.TelegramSessionStateSelecting
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actCancel:
		nextState = store.TelegramSessionStateCancelled
		answerMsg = "正在取消会话…"

	default:
		ps.mu.Unlock()
		answer("不支持的操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.casInFlight = true
	ps.mu.Unlock()

	ps.persistMu.Lock()
	swapped, cur, err := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx,
		s.botKeyHash,
		ps.id,
		expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          nextState,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      nextExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if err != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur.State != "" {
			ps.state = cur.State
			ps.rev = cur.Revision
		}
		ps.mu.Unlock()
		if err != nil {
			answer("系统繁忙，请稍后重试", true)
			return "", false
		}
		answer("面板已更新，请使用最新按钮", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.state = nextState
	ps.rev = expectedRev + 1
	ps.page = nextPage
	ps.selectedKeys = nextSelected
	ps.expiresAt = nextExpires
	ps.lastDeliveryStatus = store.TelegramDeliveryPending
	if nextState == store.TelegramSessionStateCancelled {
		ps.awaitingInput = false
	}
	ps.casInFlight = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	if nextState == store.TelegramSessionStateCancelled {
		s.stats.sessionsCancelled.Add(1)
		s.sessions.removeActive(ps.id, false)
	}

	// Answer callback immediately before EditMessageText so latency stays <1s even under slow edits.
	answer(answerMsg, false)

	if renderErr == nil {
		deliveryStatus := s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		if deliveryStatus == store.TelegramDeliveryUnknown {
			return store.TelegramUpdateOutcomeDeliveryUnknown, true
		}
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

type panelEditOutcome struct {
	status     string
	rateLimit  bool
	retryAfter time.Duration
}

func (s *Service) deliverPanelEdit(ps *panelSession, targetRev int64, text string, markup *InlineKeyboardMarkup) string {
	res := s.tryEditPanelOnce(ps, targetRev, text, markup)
	switch {
	case res.status == store.TelegramDeliverySent:
		s.syncSessionDeliveryIfCurrent(ps, targetRev, store.TelegramDeliverySent)
		return store.TelegramDeliverySent
	case res.status == store.TelegramDeliverySuppressed:
		return store.TelegramDeliverySuppressed
	case res.status == store.TelegramDeliveryUnknown:
		s.syncSessionDeliveryIfCurrent(ps, targetRev, store.TelegramDeliveryUnknown)
		return store.TelegramDeliveryUnknown
	case res.rateLimit:
		s.schedulePanelEditRetry(ps, res.retryAfter)
		return store.TelegramDeliveryPending
	default:
		return s.recoverPanelEditFailure(ps, targetRev)
	}
}

// isM13TaskPanelDeliveryBlocked enforces M13-R05 defense-in-depth across BOTH in-memory
// latches AND persisted SQLite telegram_result_deliveries: once a task panel's terminal
// summary delivery is suppressed, sent, or unknown, NO generic retry, progress update, or
// terminal refresh may automatically re-deliver it (even after re-grant).
func (s *Service) isM13TaskPanelDeliveryBlocked(ps *panelSession) bool {
	if ps == nil {
		return false
	}
	ps.mu.Lock()
	if !ps.m13Mode {
		ps.mu.Unlock()
		return false
	}
	if ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered {
		ps.mu.Unlock()
		return true
	}
	isTerm := ps.m13TaskTerminal || ps.state == store.TelegramSessionStateTaskTerminal
	taskID := ps.m13TaskID
	panelMsgID := ps.panelMessageID
	scope := ps.scope()
	ps.mu.Unlock()

	if !isTerm || taskID == "" || panelMsgID <= 0 || s.store == nil {
		return false
	}
	destHash := s.computeResultDestHash(scope, panelMsgID, "panel")
	rec, found, err := s.store.GetTelegramResultDelivery(
		s.outboundCtx, s.botKeyHash, taskID, destHash, "", 0, m13TextRenderVersion,
	)
	if err != nil || !found {
		return false
	}
	switch rec.DeliveryStatus {
	case store.TelegramDeliverySuppressed:
		ps.mu.Lock()
		ps.m13TaskDeliverySuppressed = true
		ps.m13TaskTerminalDelivered = true
		ps.mu.Unlock()
		return true
	case store.TelegramDeliverySent, store.TelegramDeliveryUnknown:
		ps.mu.Lock()
		ps.m13TaskTerminalDelivered = true
		ps.mu.Unlock()
		return true
	default:
		return false
	}
}

func (s *Service) tryEditPanelOnce(ps *panelSession, targetRev int64, text string, markup *InlineKeyboardMarkup) panelEditOutcome {
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}

	ps.editMu.Lock()
	defer ps.editMu.Unlock()

	ps.mu.Lock()
	// Monotonic edit guard & M13-R05 suppression/terminal-delivered guard.
	if ps.cleared || ps.editDeliveryUnknown || ps.rev != targetRev || ps.panelMessageID <= 0 {
		ps.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if ps.m13Mode && (ps.m13TaskDeliverySuppressed || ps.m13TaskTerminalDelivered) {
		ps.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if ps.deliveredRev >= targetRev {
		ps.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	// Unified per-panel 429 guard (M13-R03): never bypass an active panel rate-limit deadline.
	if rem := ps.panelRateLimitRemainingLocked(time.Now()); rem > 0 {
		ps.lastDeliveryStatus = store.TelegramDeliveryPending
		ps.mu.Unlock()
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: rem,
		}
	}
	chatID := ps.chatID
	panelMsgID := ps.panelMessageID
	ps.mu.Unlock()

	editedMsg, err := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
		ChatID:      chatID,
		MessageID:   panelMsgID,
		Text:        text,
		ReplyMarkup: markup,
	})
	if err == nil {
		// R04-B defense-in-depth: confirm returned message identity matches the edited panel.
		if editedMsg.MessageID <= 0 || editedMsg.MessageID != panelMsgID || editedMsg.Chat.ID != chatID {
			ps.mu.Lock()
			ps.editDeliveryUnknown = true
			ps.lastDeliveryStatus = store.TelegramDeliveryUnknown
			ps.mu.Unlock()
			s.logf("panel edit returned invalid or mismatched message identity")
			return panelEditOutcome{status: store.TelegramDeliveryUnknown}
		}
		s.stats.messagesEdited.Add(1)
		nowDone := time.Now()
		ps.mu.Lock()
		if targetRev > ps.deliveredRev {
			ps.deliveredRev = targetRev
		}
		ps.lastDeliveryStatus = store.TelegramDeliverySent
		ps.recordPanelEditSuccessLocked(nowDone)
		ps.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if IsMessageNotModifiedError(err) {
		nowDone := time.Now()
		ps.mu.Lock()
		if targetRev > ps.deliveredRev {
			ps.deliveredRev = targetRev
		}
		ps.lastDeliveryStatus = store.TelegramDeliverySent
		ps.recordPanelEditSuccessLocked(nowDone)
		ps.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if errors.Is(err, context.Canceled) || s.isShuttingDown() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if isExplicitRateLimit(err) {
		wait := extractRetryAfter(err)
		until := time.Now().Add(wait)
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryPending
		ps.recordPanelRateLimitLocked(until)
		ps.mu.Unlock()
		s.logf("panel edit rate limited (retry_after=%s): %s", wait, s.redactErr(err))
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: wait,
		}
	}
	if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
		ps.mu.Lock()
		ps.editDeliveryUnknown = true
		ps.lastDeliveryStatus = store.TelegramDeliveryUnknown
		ps.mu.Unlock()
		s.logf("panel edit uncertain outcome: %s", s.redactErr(err))
		return panelEditOutcome{status: store.TelegramDeliveryUnknown}
	}
	s.logf("panel edit failed: %s", s.redactErr(err))
	return panelEditOutcome{status: store.TelegramDeliveryFailed}
}

func (s *Service) schedulePanelEditRetry(ps *panelSession, initialWait time.Duration) {
	if s.isM13TaskPanelDeliveryBlocked(ps) {
		return
	}
	ps.mu.Lock()
	if ps.isGenericEditRetryBlockedLocked() {
		ps.mu.Unlock()
		return
	}
	if rem := ps.panelRateLimitRemainingLocked(time.Now()); rem > initialWait {
		initialWait = rem
	}
	if initialWait > ps.editRetryWait {
		ps.editRetryWait = initialWait
	}
	if ps.editRetryActive {
		ps.editRetryPending = true
		ps.mu.Unlock()
		return
	}
	wait := ps.editRetryWait
	ps.editRetryActive = true
	ps.editRetryPending = false
	ps.editRetryWait = 0
	ps.mu.Unlock()

	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		ps.mu.Lock()
		ps.editRetryActive = false
		ps.editRetryPending = false
		ps.editRetryWait = 0
		ps.mu.Unlock()
		return
	}
	s.handlerWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.handlerWG.Done()
		s.runPanelEditRetryLoop(ps, wait)
	}()
}

func (s *Service) runPanelEditRetryLoop(ps *panelSession, wait time.Duration) {
	finishedCleanly := false
	defer func() {
		if !finishedCleanly {
			// Panic-safety fallback only; all normal exits clear editRetryActive atomically under ps.mu.
			ps.mu.Lock()
			ps.editRetryActive = false
			ps.editRetryPending = false
			ps.editRetryWait = 0
			ps.mu.Unlock()
		}
	}()

	// finishOrContinue atomically checks ps.editRetryPending and either consumes the queued
	// retry wait or clears editRetryActive=false inside the SAME ps.mu critical section,
	// eliminating any lost-wakeup window with concurrent schedulePanelEditRetry calls.
	finishOrContinue := func(allowContinue bool) (time.Duration, bool) {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		if allowContinue && !s.isShuttingDown() && !ps.isGenericEditRetryBlockedLocked() && ps.editRetryPending {
			nextWait := ps.editRetryWait
			if rem := ps.panelRateLimitRemainingLocked(time.Now()); rem > nextWait {
				nextWait = rem
			}
			ps.editRetryPending = false
			ps.editRetryWait = 0
			return nextWait, true
		}
		ps.editRetryActive = false
		ps.editRetryPending = false
		ps.editRetryWait = 0
		finishedCleanly = true
		return 0, false
	}

	attempts := 0
	for {
		if !sleepContext(s.retryCtx, wait) {
			finishOrContinue(false)
			return
		}
		if s.isShuttingDown() || s.isM13TaskPanelDeliveryBlocked(ps) {
			finishOrContinue(false)
			return
		}

		ps.mu.Lock()
		if ps.isGenericEditRetryBlockedLocked() {
			ps.editRetryActive = false
			ps.editRetryPending = false
			ps.editRetryWait = 0
			finishedCleanly = true
			ps.mu.Unlock()
			return
		}
		if rem := ps.panelRateLimitRemainingLocked(time.Now()); rem > 0 {
			ps.mu.Unlock()
			wait = rem
			continue
		}
		curState := ps.state
		curRev := ps.rev
		ownerID := ps.ownerID
		expiresAt := ps.expiresAt
		hardExpiresAt := ps.hardExpiresAt
		identity := ps.actorIdentity()
		scope := ps.scope()
		ps.mu.Unlock()

		// Step b: Live real-clock TTL check on non-terminal sessions before retrying.
		isNonTerminal := curState == store.TelegramSessionStateSelecting || curState == store.TelegramSessionStateAwaitingConfirm
		now := s.now()
		if isNonTerminal && (!now.Before(expiresAt) || !now.Before(hardExpiresAt)) {
			s.expireSessionWithStatus(s.outboundCtx, ps, curRev, now, store.TelegramDeliverySuppressed)
			finishOrContinue(false)
			return
		}

		// Step c: Re-verify live zero-time M07 authorization (ALWAYS time.Time{}!).
		if !s.recheckPanelEditAuth(s.outboundCtx, scope, identity, ownerID) {
			s.suppressPanelEdit(ps, curRev)
			finishOrContinue(false)
			return
		}

		// Re-check persisted M13 suppression/terminal delivery AFTER auth check (M13-R05).
		if s.isM13TaskPanelDeliveryBlocked(ps) {
			finishOrContinue(false)
			return
		}

		// Step d: Snapshot LATEST ps.rev + re-render latest text/markup (coalescing intermediate edits).
		ps.mu.Lock()
		if ps.isGenericEditRetryBlockedLocked() {
			ps.editRetryActive = false
			ps.editRetryPending = false
			ps.editRetryWait = 0
			finishedCleanly = true
			ps.mu.Unlock()
			return
		}
		curState = ps.state
		isNonTerminal = curState == store.TelegramSessionStateSelecting || curState == store.TelegramSessionStateAwaitingConfirm
		now = s.now()
		if isNonTerminal && (!now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt)) {
			rev := ps.rev
			ps.mu.Unlock()
			s.expireSessionWithStatus(s.outboundCtx, ps, rev, now, store.TelegramDeliverySuppressed)
			finishOrContinue(false)
			return
		}
		latestRev := ps.rev
		text, markup, renderErr := ps.renderLocked(s.callbackSecret)
		ps.mu.Unlock()
		if renderErr != nil {
			finishOrContinue(false)
			return
		}

		attempts++
		res := s.tryEditPanelOnce(ps, latestRev, text, markup)
		switch {
		case res.status == store.TelegramDeliverySent:
			s.syncSessionDeliveryIfCurrent(ps, latestRev, store.TelegramDeliverySent)
			if nextWait, cont := finishOrContinue(true); cont {
				wait = nextWait
				attempts = 0
				continue
			}
			return

		case res.status == store.TelegramDeliveryUnknown:
			s.syncSessionDeliveryIfCurrent(ps, latestRev, store.TelegramDeliveryUnknown)
			finishOrContinue(false)
			return

		case res.status == store.TelegramDeliverySuppressed:
			if nextWait, cont := finishOrContinue(true); cont {
				wait = nextWait
				continue
			}
			return

		case res.rateLimit:
			if attempts >= maxPanelEditRateLimitRetries {
				_ = s.recoverPanelEditFailure(ps, latestRev)
				if nextWait, cont := finishOrContinue(true); cont {
					wait = nextWait
					attempts = 0
					continue
				}
				return
			}
			wait = res.retryAfter
			continue

		default:
			_ = s.recoverPanelEditFailure(ps, latestRev)
			if nextWait, cont := finishOrContinue(true); cont {
				wait = nextWait
				attempts = 0
				continue
			}
			return
		}
	}
}

func (s *Service) recheckPanelEditAuth(
	ctx context.Context,
	scope ChatScope,
	identity access.VerifiedTelegramIdentity,
	ownerID string,
) bool {
	if scope.IsGroup() && !s.cfg.IsGroupAllowed(scope.ChatID) {
		return false
	}
	subj, authErr := s.authorizer.ResolveSubject(ctx, identity, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		return false
	}
	elig := s.authorizer.CheckTaskEligibility(ctx, identity, "", "", time.Time{})
	return elig.Allowed && elig.OwnerID == ownerID
}

func (s *Service) suppressPanelEdit(ps *panelSession, targetRev int64) {
	ps.mu.Lock()
	ps.lastDeliveryStatus = store.TelegramDeliverySuppressed
	ps.mu.Unlock()
	s.syncSessionDeliveryIfCurrent(ps, targetRev, store.TelegramDeliverySuppressed)
}

func (s *Service) recoverPanelEditFailure(ps *panelSession, failedRev int64) string {
	ps.editMu.Lock()
	defer ps.editMu.Unlock()

	if s.isShuttingDown() {
		return store.TelegramDeliverySuppressed
	}

	ps.mu.Lock()
	if ps.cleared || ps.editDeliveryUnknown {
		ps.mu.Unlock()
		return store.TelegramDeliverySuppressed
	}
	if ps.deliveredRev >= ps.rev {
		ps.mu.Unlock()
		return store.TelegramDeliverySent
	}
	curState := ps.state
	expectedRev := ps.rev
	isNonTerminal := curState == store.TelegramSessionStateSelecting || curState == store.TelegramSessionStateAwaitingConfirm
	if !isNonTerminal {
		ps.lastDeliveryStatus = store.TelegramDeliveryFailed
		ps.mu.Unlock()
		// Terminal states (cancelled / confirmed_preview / expired) safely record final failed delivery.
		s.syncSessionDeliveryIfCurrent(ps, expectedRev, store.TelegramDeliveryFailed)
		return store.TelegramDeliveryFailed
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		return store.TelegramDeliveryPending
	}
	now := s.now()
	if !now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		s.expireSessionWithStatus(s.outboundCtx, ps, expectedRev, now, store.TelegramDeliveryFailed)
		return store.TelegramDeliveryFailed
	}
	ownerID := ps.ownerID
	expiresAt := ps.expiresAt
	identity := ps.actorIdentity()
	scope := ps.scope()
	ps.mu.Unlock()

	// Re-verify live zero-time M07 auth BEFORE sending any replacement panel.
	if !s.recheckPanelEditAuth(s.outboundCtx, scope, identity, ownerID) {
		s.suppressPanelEdit(ps, expectedRev)
		return store.TelegramDeliverySuppressed
	}

	// Reserve CAS slot and bump revision in SQLite so the replacement panel invalidates all old buttons.
	ps.mu.Lock()
	if ps.cleared || ps.editDeliveryUnknown || ps.casInFlight || ps.rev != expectedRev ||
		(ps.state != store.TelegramSessionStateSelecting && ps.state != store.TelegramSessionStateAwaitingConfirm) {
		ps.mu.Unlock()
		return store.TelegramDeliverySuppressed
	}
	ps.casInFlight = true
	ps.mu.Unlock()

	ps.persistMu.Lock()
	swapped, cur, err := s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx,
		s.botKeyHash,
		ps.id,
		expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          curState,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      expiresAt,
			UpdatedAt:      s.now(),
		},
	)
	ps.persistMu.Unlock()
	if err != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur.State != "" {
			ps.state = cur.State
			ps.rev = cur.Revision
		}
		ps.mu.Unlock()
		return store.TelegramDeliverySuppressed
	}

	ps.mu.Lock()
	ps.rev = expectedRev + 1
	newRev := ps.rev
	ps.casInFlight = false
	text, markup, renderErr := ps.renderLocked(s.callbackSecret)
	ps.mu.Unlock()
	if renderErr != nil {
		s.expireSessionWithStatus(s.outboundCtx, ps, newRev, s.now(), store.TelegramDeliveryFailed)
		return store.TelegramDeliveryFailed
	}

	sentMsg, sendErr := s.sendTextMessage(s.outboundCtx, scope, text, markup, true)
	if sendErr == nil && (sentMsg.MessageID <= 0 || sentMsg.Chat.ID != scope.ChatID) {
		sendErr = ErrUncertainResponse
	}
	if sendErr != nil {
		if errors.Is(sendErr, context.Canceled) || s.isShuttingDown() {
			return store.TelegramDeliverySuppressed
		}
		if classifySendErrorDeliveryStatus(sendErr) == store.TelegramDeliveryUnknown {
			ps.mu.Lock()
			ps.editDeliveryUnknown = true
			ps.lastDeliveryStatus = store.TelegramDeliveryUnknown
			ps.mu.Unlock()
			s.syncSessionDeliveryIfCurrent(ps, newRev, store.TelegramDeliveryUnknown)
			return store.TelegramDeliveryUnknown
		}
		// Replacement panel send also failed explicitly: transition cleanly to terminal expired
		// (delivery_status="failed") and remove from active sessions so user is never deadlocked
		// and origin_receipt is never made reclaimable.
		s.expireSessionWithStatus(s.outboundCtx, ps, newRev, s.now(), store.TelegramDeliveryFailed)
		return store.TelegramDeliveryFailed
	}

	ps.mu.Lock()
	ps.panelMessageID = sentMsg.MessageID
	if newRev > ps.deliveredRev {
		ps.deliveredRev = newRev
	}
	ps.lastDeliveryStatus = store.TelegramDeliverySent
	ps.mu.Unlock()

	s.syncSessionDeliveryIfCurrent(ps, newRev, store.TelegramDeliverySent)
	return store.TelegramDeliverySent
}

// syncSessionDeliveryIfCurrent updates delivery_status in SQLite strictly when ps.rev still
// matches targetRev. Enforces the R03/R04 store contract: NEVER persists delivery_status="failed"
// on a post-delivery active (selecting/awaiting_confirm/confirming) session.
func (s *Service) syncSessionDeliveryIfCurrent(ps *panelSession, targetRev int64, deliveryStatus string) {
	ps.persistMu.Lock()
	defer ps.persistMu.Unlock()

	ps.mu.Lock()
	if ps.rev != targetRev {
		ps.mu.Unlock()
		return
	}
	isActive := ps.state == store.TelegramSessionStateSelecting ||
		ps.state == store.TelegramSessionStatePreparing ||
		ps.state == store.TelegramSessionStateAwaitingConfirm ||
		ps.state == store.TelegramSessionStateConfirming
	if deliveryStatus == store.TelegramDeliveryFailed && isActive {
		ps.mu.Unlock()
		return
	}
	rec := store.TelegramSessionReceipt{
		BotKeyHash:     s.botKeyHash,
		SessionID:      ps.id,
		OwnerID:        ps.ownerID,
		ScopeHash:      ps.scopeHash,
		Revision:       ps.rev,
		State:          ps.state,
		LogicalKeyHash: ps.logicalKeyHash,
		TaskID:         ps.m13TaskID,
		DeliveryStatus: deliveryStatus,
		ExpiresAt:      ps.expiresAt,
		CreatedAt:      ps.createdAt,
		UpdatedAt:      s.now(),
	}
	ps.mu.Unlock()

	_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, rec)
}

func classifySendErrorDeliveryStatus(err error) string {
	if err == nil {
		return store.TelegramDeliverySent
	}
	if IsExplicitTelegramRejection(err) {
		return store.TelegramDeliveryFailed
	}
	return store.TelegramDeliveryUnknown
}

// handlePendingTextInput implements the §2.4 unquoted text input guard with strict private-topic isolation (R01):
// unquoted text is accepted ONLY in personal DM within the exact same threadID when unambiguously 1 awaiting-input
// session exists; multiple sessions NEVER guess and require replying to the specific prompt message in the same topic.
func (s *Service) handlePendingTextInput(ctx context.Context, actor ExtractedActor, msg *Message) (string, bool, time.Duration) {
	if !actor.Personal || !actor.Identity.IsPrivateDM() {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
	if strings.TrimSpace(msg.Text) == "" && !(s.isExecutionEnabled() && msg.Document != nil) {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	subj, err := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if err != nil {
		if errors.Is(err, context.Canceled) || s.isShuttingDown() {
			return "", false, 0
		}
		return store.TelegramUpdateOutcomeRejected, true, 0
	}
	if !subj.Exists || !subj.EffectiveUse {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	var replyToID int64
	if msg.ReplyToMessage != nil && msg.ReplyToMessage.IsAccessible() {
		replyToID = msg.ReplyToMessage.MessageID
	}

	now := s.now()
	threadID := actor.Scope.EffectiveThreadID()
	exact, all := s.sessions.findAwaitingInputDM(subj.OwnerID, actor.Identity.UserID, actor.Scope.ChatID, threadID, replyToID, now)
	if len(all) == 0 {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	ownerID := subj.OwnerID
	recheckAuthOnly := func(recheckCtx context.Context) bool {
		reSubj, rErr := s.authorizer.ResolveSubject(recheckCtx, actor.Identity, time.Time{})
		return rErr == nil && reSubj.Exists && reSubj.EffectiveUse && reSubj.OwnerID == ownerID
	}

	var target *panelSession
	if replyToID > 0 {
		if exact == nil {
			// Replied to a message that does not match any active awaiting-input prompt in this topic -> do not guess.
			return store.TelegramUpdateOutcomeIgnored, true, 0
		}
		target = exact
	} else {
		if len(all) > 1 {
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"当前存在多个待补充输入的预览会话，系统不会猜测归属。请直接回复对应会话的提示消息后再发送，或点击原面板按钮继续。",
				nil, true, recheckAuthOnly)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		}
		target = all[0]
	}

	// Route M13 awaiting-source DM input (URL or YAML document) directly into the M13 selection state machine.
	target.mu.Lock()
	isM13Target := target.m13Mode
	target.mu.Unlock()
	if isM13Target {
		return s.handleM13PendingSourceInput(ctx, actor, msg, target)
	}

	// Safely acknowledge in M12 preview mode WITHOUT storing raw user text/URL in SQLite or logs,
	// and WITHOUT fetching any external subscription or calling getFile.
	target.mu.Lock()
	if target.cleared || target.editDeliveryUnknown || !now.Before(target.expiresAt) || !now.Before(target.hardExpiresAt) {
		target.mu.Unlock()
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
	target.inputHintCount++
	target.mu.Unlock()

	_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
		"已收到补充输入（已绑定至当前私聊预览会话，未保存原文且未读取外部订阅）。M12 阶段仅提供候选预览，请通过面板按钮完成无费用预览确认或取消。",
		nil, true, func(recheckCtx context.Context) bool {
			if !recheckAuthOnly(recheckCtx) {
				return false
			}
			nowCheck := s.now()
			target.mu.Lock()
			stillValid := !target.cleared && !target.editDeliveryUnknown && nowCheck.Before(target.expiresAt) && nowCheck.Before(target.hardExpiresAt)
			target.mu.Unlock()
			return stillValid
		})
	return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeCompleted, retryAfter)
}

func clampExpiry(candidate, hard time.Time) time.Time {
	if candidate.After(hard) {
		return hard
	}
	return candidate
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func stringSliceContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
