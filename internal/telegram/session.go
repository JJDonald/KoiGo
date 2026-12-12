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
	defaultPanelPageSize = 8
	callbackTokenVersion = "v1"
	callbackMACBytes     = 12 // 96-bit HMAC -> 16 base64url chars
	sessionIDRandomBytes = 12 // 96-bit random session ID -> 16 base64url chars
	itemKeyRandomBytes   = 3  // 24-bit per-session opaque candidate key -> 4 base64url chars
)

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

// ComputeOriginMessageKey computes a keyed dedup key for (bot_id, chat_id, origin_message_id)
// so duplicate delivery of the same original message never produces a second confirmable session.
func ComputeOriginMessageKey(idemSecret []byte, botID, chatID, originMessageID int64) string {
	return domainHMACHex(
		idemSecret,
		"origin",
		strconv.FormatInt(botID, 10),
		strconv.FormatInt(chatID, 10),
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
	actClear
	actReview
	actBack
	actConfirm
	actCancel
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

	mu             sync.Mutex
	panelMessageID int64
	sendFailed     bool
	cleared        bool
	casInFlight    bool
	state          string
	rev            int64
	logicalKeyHash string
	page           int
	pageSize       int
	candidates     []sessionCandidate
	candidateByKey map[string]int
	selectedKeys   []string
	currentActions map[string]panelAction
	awaitingInput  bool
	inputHintCount int
	summary        previewSummary
	createdAt      time.Time
	expiresAt      time.Time
	hardExpiresAt  time.Time

	editMu sync.Mutex
}

func (ps *panelSession) clearSensitiveLocked() {
	ps.cleared = true
	ps.awaitingInput = false
	ps.currentActions = nil
	ps.candidates = nil
	ps.candidateByKey = nil
	ps.selectedKeys = nil
	ps.summary = previewSummary{}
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

type sessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*panelSession
	originIndex map[string]string // originMsgKey -> sessionID
}

func newSessionManager() *sessionManager {
	return &sessionManager{
		sessions:    make(map[string]*panelSession),
		originIndex: make(map[string]string),
	}
}

func (m *sessionManager) get(sessionID string) *panelSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions[sessionID]
}

func (m *sessionManager) tryRegister(originKey string, ps *panelSession) (duplicate bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if originKey != "" {
		if _, exists := m.originIndex[originKey]; exists {
			return true
		}
		m.originIndex[originKey] = ps.id
	}
	m.sessions[ps.id] = ps
	return false
}

func (m *sessionManager) removeActive(sessionID string, releaseOrigin bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ps, ok := m.sessions[sessionID]
	if !ok {
		return
	}
	delete(m.sessions, sessionID)
	if releaseOrigin && ps.originKey != "" && m.originIndex[ps.originKey] == sessionID {
		delete(m.originIndex, ps.originKey)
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
	m.originIndex = make(map[string]string)
	m.mu.Unlock()

	for _, ps := range all {
		ps.mu.Lock()
		ps.clearSensitiveLocked()
		ps.mu.Unlock()
	}
}

// findAwaitingInputDM returns active, non-expired awaiting-input DM sessions owned by ownerID.
// When replyToMsgID > 0, it also returns the exact matching session (if any).
func (m *sessionManager) findAwaitingInputDM(ownerID string, ownerUID, chatID, replyToMsgID int64, now time.Time) (exact *panelSession, all []*panelSession) {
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
			ps.isDM &&
			ps.awaitingInput &&
			ps.ownerID == ownerID &&
			ps.ownerUID == ownerUID &&
			ps.chatID == chatID &&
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

func (s *Service) createPreviewSession(
	ctx context.Context,
	actor ExtractedActor,
	preview command.PlanPreview,
) (created bool, deduped bool, err error) {
	if s.isShuttingDown() {
		return false, false, ErrServiceClosed
	}

	sid, err := generateRandomToken(sessionIDRandomBytes)
	if err != nil {
		return false, false, fmt.Errorf("telegram: generate session id: %w", err)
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
			return false, false, err
		}
	}
	if len(candidates) == 0 && len(s.previewItems) > 0 {
		for i, alias := range s.previewItems {
			if err := addCandidate(alias, fmt.Sprintf("preview#%d", i), 0); err != nil {
				return false, false, err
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
				return false, false, err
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
	originKey := ComputeOriginMessageKey(s.idemSecret, s.botID, actor.Scope.ChatID, actor.Scope.MessageID)

	ps := &panelSession{
		id:              sid,
		botID:           s.botID,
		ownerID:         preview.OwnerID,
		ownerUID:        actor.Identity.UserID,
		chatID:          actor.Scope.ChatID,
		chatType:        actor.Scope.ChatType,
		messageThreadID: threadID,
		isTopicMessage:  actor.Scope.IsTopicMessage,
		originMessageID: actor.Scope.MessageID,
		originKey:       originKey,
		scopeHash:       scopeHash,
		isDM:            actor.Identity.IsPrivateDM(),
		readyCh:         make(chan struct{}),
		state:           initialState,
		rev:             1,
		page:            0,
		pageSize:        s.pageSize,
		candidates:      candidates,
		candidateByKey:  candidateByKey,
		selectedKeys:    selectedKeys,
		awaitingInput:   awaitingInput,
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
		return false, false, renderErr
	}

	if dup := s.sessions.tryRegister(originKey, ps); dup {
		return false, true, nil
	}

	if err := s.store.UpsertTelegramSessionReceipt(ctx, store.TelegramSessionReceipt{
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
	}); err != nil {
		s.sessions.removeActive(ps.id, true)
		close(ps.readyCh)
		return false, false, err
	}

	sentMsg, sendErr := s.sendTextMessage(ctx, actor.Scope, text, markup, true)
	if sendErr != nil {
		ps.mu.Lock()
		ps.sendFailed = true
		ps.mu.Unlock()
		deliveryStatus := classifySendErrorDeliveryStatus(sendErr)
		releaseOrigin := deliveryStatus != store.TelegramDeliveryUnknown
		s.sessions.removeActive(ps.id, releaseOrigin)
		_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, store.TelegramSessionReceipt{
			BotKeyHash:     s.botKeyHash,
			SessionID:      ps.id,
			OwnerID:        ps.ownerID,
			ScopeHash:      ps.scopeHash,
			Revision:       1,
			State:          ps.state,
			DeliveryStatus: deliveryStatus,
			ExpiresAt:      ps.expiresAt,
			CreatedAt:      now,
			UpdatedAt:      s.now(),
		})
		close(ps.readyCh)
		return false, false, sendErr
	}

	ps.mu.Lock()
	ps.panelMessageID = sentMsg.MessageID
	ps.mu.Unlock()

	s.stats.sessionsCreated.Add(1)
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
	close(ps.readyCh)
	return true, false, nil
}

func (s *Service) handleCallbackQuery(ctx context.Context, cq *CallbackQuery) {
	if cq == nil || strings.TrimSpace(cq.ID) == "" {
		return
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
		return
	}
	if !inserted {
		s.stats.callbacksDeduped.Add(1)
		answer("重复回调已忽略", false)
		return
	}

	// Step 2: Validate clicker identity (cq.From), accessible non-inline message, and signed callback_data.
	actor, actorErr := ExtractCallbackActor(s.botID, cq)
	if actorErr != nil || !actor.Personal {
		answer("回调来源不可核验或消息已不可访问", true)
		return
	}
	tok, ok := VerifyCallbackToken(s.callbackSecret, s.botID, cq.Data)
	if !ok {
		answer("无效或已失效的按钮指令", true)
		return
	}

	// Step 3: Look up active in-memory session; fall back to persisted SQLite receipt for restart/terminal messages.
	ps := s.sessions.get(tok.SessionID)
	if ps == nil {
		rec, found, gErr := s.store.GetTelegramSessionReceipt(ctx, s.botKeyHash, tok.SessionID)
		if gErr != nil {
			answer("会话状态读取异常，请重新发送指令", true)
			return
		}
		if !found {
			answer("会话已过期或不存在，请重新发送指令", true)
			return
		}
		// Fail-closed live M07 owner verification before exposing persisted session state.
		subj, sErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if sErr != nil {
			answer("当前权限校验暂不可用，操作已拒绝", true)
			return
		}
		if !subj.Exists || subj.OwnerID != rec.OwnerID {
			answer("仅发起人可操作此面板", true)
			return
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
		default:
			answer("会话已过期或服务已重启，请重新发送指令", true)
		}
		return
	}

	// Ensure SendMessage has completed and recorded panelMessageID before binding check.
	select {
	case <-ps.readyCh:
	case <-ctx.Done():
		answer("请求已取消，请重试", true)
		return
	}

	// Step 4: Strict server-side binding verification (bot, owner_uid, chat_id, topic, panel_message_id).
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return
	}
	if ps.botID != s.botID {
		ps.mu.Unlock()
		answer("机器人身份不匹配", true)
		return
	}
	if ps.ownerUID != actor.Identity.UserID {
		ps.mu.Unlock()
		answer("仅发起人可操作此面板", true)
		return
	}
	if ps.chatID != actor.Scope.ChatID {
		ps.mu.Unlock()
		answer("跨聊天操作已拒绝，请在原聊天内操作", true)
		return
	}
	if ps.messageThreadID != actor.Scope.EffectiveThreadID() {
		ps.mu.Unlock()
		answer("跨话题操作已拒绝，请在原话题内操作", true)
		return
	}
	if ps.panelMessageID == 0 || ps.panelMessageID != actor.Scope.MessageID {
		ps.mu.Unlock()
		answer("面板消息不匹配，已拒绝操作", true)
		return
	}

	curState := ps.state
	curRev := ps.rev
	expiresAt := ps.expiresAt
	hardExpiresAt := ps.hardExpiresAt
	casInFlight := ps.casInFlight
	ownerID := ps.ownerID
	action, actionOK := ps.currentActions[tok.Action]
	ps.mu.Unlock()

	// Step 5a: Terminal state, live real-clock expiry, revision, and action checks.
	switch curState {
	case store.TelegramSessionStateConfirmedPreview:
		answer("该预览已确认（暂未提交），请勿重复点击", true)
		return
	case store.TelegramSessionStateCancelled:
		answer("该会话已取消，请重新发送指令", true)
		return
	case store.TelegramSessionStateExpired:
		answer("会话已过期，请重新发送指令", true)
		return
	case store.TelegramSessionStateRestartInvalidated, store.TelegramSessionStateSuperseded:
		answer("会话已失效，请重新发送指令", true)
		return
	case store.TelegramSessionStateConfirming:
		answer("确认处理中，请勿重复点击", true)
		return
	}

	now := s.now()
	if !now.Before(expiresAt) || !now.Before(hardExpiresAt) {
		s.expireSession(ctx, ps, curRev, now)
		answer("会话已过期，请重新发送指令", true)
		return
	}

	if casInFlight {
		answer("面板正在更新，请稍候", true)
		return
	}

	if tok.Revision != curRev {
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return
	}

	if !actionOK {
		answer("当前页面不支持此按钮操作", true)
		return
	}

	if s.isShuttingDown() && action.Kind == actConfirm {
		answer("服务正在关闭，已停止接收新确认", true)
		return
	}

	if actor.Scope.IsGroup() && !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
		answer("当前群组未开启测试预览权限，请私聊本机器人", true)
		return
	}

	// Step 5b: Live zero-time M07 re-authorization (ALWAYS time.Time{}!).
	subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		answer("当前权限已变更或失效，操作已拒绝", true)
		return
	}
	elig := s.authorizer.CheckTaskEligibility(ctx, actor.Identity, "", "", time.Time{})
	if !elig.Allowed || elig.OwnerID != ownerID {
		answer("当前主体授权或执行策略不满足条件，操作已拒绝", true)
		return
	}

	// Step 6: Per-session transition reservation + SQLite CAS (NEVER holding global or session lock during I/O!).
	if action.Kind == actConfirm {
		s.executeConfirmTransition(ctx, ps, curRev, answer)
		return
	}
	s.executeInteractiveTransition(ctx, ps, curRev, action, answer)
}

func (s *Service) expireSession(ctx context.Context, ps *panelSession, expectedRev int64, now time.Time) {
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

	swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(ctx, s.botKeyHash, ps.id, rev, store.TelegramSessionReceipt{
		Revision:       rev + 1,
		State:          store.TelegramSessionStateExpired,
		DeliveryStatus: store.TelegramDeliverySent,
		UpdatedAt:      now,
	})

	ps.mu.Lock()
	ps.casInFlight = false
	if swapped || expectedRev == rev {
		ps.state = store.TelegramSessionStateExpired
		ps.rev = rev + 1
		ps.awaitingInput = false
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
) {
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return
	}
	if ps.state == store.TelegramSessionStateConfirming {
		ps.mu.Unlock()
		answer("确认处理中，请勿重复点击", true)
		return
	}
	if ps.state == store.TelegramSessionStateConfirmedPreview {
		ps.mu.Unlock()
		answer("该预览已确认（暂未提交），请勿重复点击", true)
		return
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		answer("确认处理中，请勿重复点击", true)
		return
	}
	if ps.state != store.TelegramSessionStateAwaitingConfirm || ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return
	}
	now := s.now()
	if !now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		s.expireSession(ctx, ps, expectedRev, now)
		answer("会话已过期，请重新发送指令", true)
		return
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
		if cur1.State == store.TelegramSessionStateConfirming {
			answer("确认处理中，请勿重复点击", true)
		} else if cur1.State == store.TelegramSessionStateConfirmedPreview {
			answer("该预览已确认（暂未提交），请勿重复点击", true)
		} else {
			answer("按钮已过期（面板已更新），请操作最新面板", true)
		}
		return
	}

	// Answer promptly (<1s) right after winning the atomic CAS transition.
	answer("预览已确认（暂未提交）", false)

	// CAS 2: confirming -> confirmed_preview (M12 stops here; zero fetches/tasks).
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
	if err2 != nil || !swapped2 {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur2.State != "" {
			ps.state = cur2.State
			ps.rev = cur2.Revision
		}
		ps.mu.Unlock()
		return
	}

	ps.mu.Lock()
	ps.state = store.TelegramSessionStateConfirmedPreview
	ps.rev = expectedRev + 2
	ps.logicalKeyHash = logicalKeyHash
	ps.awaitingInput = false
	ps.casInFlight = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	expiresAtSnap := ps.expiresAt
	ps.mu.Unlock()

	s.stats.sessionsConfirmed.Add(1)
	s.sessions.removeActive(ps.id, false)

	if renderErr == nil {
		deliveryStatus := s.editPanelOrdered(ps, editRev, newText, newMarkup)
		_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, store.TelegramSessionReceipt{
			BotKeyHash:     s.botKeyHash,
			SessionID:      ps.id,
			OwnerID:        ps.ownerID,
			ScopeHash:      ps.scopeHash,
			Revision:       editRev,
			State:          store.TelegramSessionStateConfirmedPreview,
			LogicalKeyHash: logicalKeyHash,
			DeliveryStatus: deliveryStatus,
			ExpiresAt:      expiresAtSnap,
			CreatedAt:      ps.createdAt,
			UpdatedAt:      s.now(),
		})
	}
}

func (s *Service) executeInteractiveTransition(
	ctx context.Context,
	ps *panelSession,
	expectedRev int64,
	action panelAction,
	answer func(msg string, rejected bool),
) {
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed {
		ps.mu.Unlock()
		answer("会话已失效，请重新发送指令", true)
		return
	}
	if ps.casInFlight {
		ps.mu.Unlock()
		answer("面板正在更新，请稍候", true)
		return
	}
	if ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("按钮已过期（面板已更新），请操作最新面板", true)
		return
	}
	now := s.now()
	if !now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		s.expireSession(ctx, ps, expectedRev, now)
		answer("会话已过期，请重新发送指令", true)
		return
	}

	nextState := ps.state
	nextPage := ps.page
	nextSelected := append([]string(nil), ps.selectedKeys...)
	nextExpires := ps.expiresAt
	answerMsg := "已更新"

	switch action.Kind {
	case actToggle:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前状态不支持选择项目", true)
			return
		}
		if _, ok := ps.candidateByKey[action.ItemKey]; !ok {
			ps.mu.Unlock()
			answer("候选项不存在于当前会话", true)
			return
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
			answerMsg = fmt.Sprintf("已取消选中（当前已选 %d 项）", len(nextSelected))
		} else {
			nextSelected = append(nextSelected, action.ItemKey)
			answerMsg = fmt.Sprintf("已选中（当前已选 %d 项）", len(nextSelected))
		}
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actPrevPage:
		if ps.state != store.TelegramSessionStateSelecting || ps.page <= 0 {
			ps.mu.Unlock()
			answer("已在第一页", true)
			return
		}
		nextPage = ps.page - 1
		answerMsg = fmt.Sprintf("已翻至第 %d/%d 页", nextPage+1, ps.totalPagesLocked())
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actNextPage:
		totalPages := ps.totalPagesLocked()
		if ps.state != store.TelegramSessionStateSelecting || ps.page+1 >= totalPages {
			ps.mu.Unlock()
			answer("已在最后一页", true)
			return
		}
		nextPage = ps.page + 1
		answerMsg = fmt.Sprintf("已翻至第 %d/%d 页", nextPage+1, totalPages)
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actClear:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前状态不支持清空", true)
			return
		}
		nextSelected = nil
		answerMsg = "已清空所选项目"
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	case actReview:
		if ps.state != store.TelegramSessionStateSelecting {
			ps.mu.Unlock()
			answer("当前已处于确认预览页", true)
			return
		}
		nextState = store.TelegramSessionStateAwaitingConfirm
		nextExpires = clampExpiry(now.Add(s.cfg.ConfirmTTL), ps.hardExpiresAt)
		answerMsg = "已进入预览确认页（暂未提交）"

	case actBack:
		if ps.state != store.TelegramSessionStateAwaitingConfirm {
			ps.mu.Unlock()
			answer("当前无需返回上一步", true)
			return
		}
		nextState = store.TelegramSessionStateSelecting
		nextExpires = clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)
		answerMsg = "已返回候选选择页"

	case actCancel:
		nextState = store.TelegramSessionStateCancelled
		answerMsg = "已取消会话"

	default:
		ps.mu.Unlock()
		answer("不支持的操作", true)
		return
	}

	ps.casInFlight = true
	ps.mu.Unlock()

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
	if err != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur.State != "" {
			ps.state = cur.State
			ps.rev = cur.Revision
		}
		ps.mu.Unlock()
		answer("面板已更新，请使用最新按钮", true)
		return
	}

	ps.mu.Lock()
	ps.state = nextState
	ps.rev = expectedRev + 1
	ps.page = nextPage
	ps.selectedKeys = nextSelected
	ps.expiresAt = nextExpires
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
		deliveryStatus := s.editPanelOrdered(ps, editRev, newText, newMarkup)
		// Only persist final delivery status on terminal transitions so non-terminal
		// edits can never overwrite a concurrent newer revision in SQLite.
		if nextState == store.TelegramSessionStateCancelled {
			_ = s.store.UpsertTelegramSessionReceipt(s.outboundCtx, store.TelegramSessionReceipt{
				BotKeyHash:     s.botKeyHash,
				SessionID:      ps.id,
				OwnerID:        ps.ownerID,
				ScopeHash:      ps.scopeHash,
				Revision:       editRev,
				State:          nextState,
				DeliveryStatus: deliveryStatus,
				ExpiresAt:      nextExpires,
				CreatedAt:      ps.createdAt,
				UpdatedAt:      s.now(),
			})
		}
	}
}

func (s *Service) editPanelOrdered(ps *panelSession, targetRev int64, text string, markup *InlineKeyboardMarkup) string {
	ps.editMu.Lock()
	defer ps.editMu.Unlock()

	ps.mu.Lock()
	// Monotonic edit guard: never let a delayed edit overwrite a newer revision.
	if ps.cleared || ps.rev != targetRev || ps.panelMessageID <= 0 {
		ps.mu.Unlock()
		return store.TelegramDeliverySuppressed
	}
	chatID := ps.chatID
	panelMsgID := ps.panelMessageID
	ps.mu.Unlock()

	_, err := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
		ChatID:      chatID,
		MessageID:   panelMsgID,
		Text:        text,
		ReplyMarkup: markup,
	})
	if err == nil {
		s.stats.messagesEdited.Add(1)
		return store.TelegramDeliverySent
	}
	if IsMessageNotModifiedError(err) {
		return store.TelegramDeliverySent
	}
	status := classifySendErrorDeliveryStatus(err)
	if status == store.TelegramDeliveryUnknown {
		s.logf("panel edit uncertain outcome: %s", s.redactErr(err))
		return store.TelegramDeliveryUnknown
	}
	s.logf("panel edit failed: %s", s.redactErr(err))
	return store.TelegramDeliveryFailed
}

func classifySendErrorDeliveryStatus(err error) string {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) {
		return store.TelegramDeliveryUnknown
	}
	return store.TelegramDeliveryFailed
}

// handlePendingTextInput implements the §2.4 unquoted text input guard:
// unquoted text is accepted ONLY in personal DM when unambiguously 1 awaiting-input session exists;
// multiple sessions NEVER guess and require replying to the specific prompt message.
func (s *Service) handlePendingTextInput(ctx context.Context, actor ExtractedActor, msg *Message) {
	if !actor.Personal || !actor.Identity.IsPrivateDM() {
		return
	}
	if strings.TrimSpace(msg.Text) == "" {
		return
	}

	subj, err := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if err != nil || !subj.Exists || !subj.EffectiveUse {
		return
	}

	var replyToID int64
	if msg.ReplyToMessage != nil && msg.ReplyToMessage.IsAccessible() {
		replyToID = msg.ReplyToMessage.MessageID
	}

	now := s.now()
	exact, all := s.sessions.findAwaitingInputDM(subj.OwnerID, actor.Identity.UserID, actor.Scope.ChatID, replyToID, now)
	if len(all) == 0 {
		return
	}

	var target *panelSession
	if replyToID > 0 {
		if exact == nil {
			// Replied to a message that does not match any active awaiting-input prompt -> do not guess.
			return
		}
		target = exact
	} else {
		if len(all) > 1 {
			_, _ = s.sendTextMessage(ctx, actor.Scope,
				"当前存在多个待补充输入的预览会话，系统不会猜测归属。请直接回复对应会话的提示消息后再发送，或点击原面板按钮继续。",
				nil, true)
			return
		}
		target = all[0]
	}

	// Safely acknowledge in M12 preview mode WITHOUT storing raw user text/URL in SQLite or logs,
	// and WITHOUT fetching any external subscription or calling getFile.
	target.mu.Lock()
	if target.cleared || !now.Before(target.expiresAt) || !now.Before(target.hardExpiresAt) {
		target.mu.Unlock()
		return
	}
	target.inputHintCount++
	target.mu.Unlock()

	_, _ = s.sendTextMessage(ctx, actor.Scope,
		"已收到补充输入（已绑定至当前私聊预览会话，未保存原文且未读取外部订阅）。M12 阶段仅提供候选预览，请通过面板按钮完成无费用预览确认或取消。",
		nil, true)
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
