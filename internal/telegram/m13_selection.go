package telegram

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

type m13StepKind int

const (
	m13StepNone m13StepKind = iota
	m13StepSource
	m13StepBackend
	m13StepChecks
	m13StepSort
	m13StepOutputGuard
)

type m13StepItem struct {
	Key            string   // opaque random per-session 4-char key (never client index or secret)
	Label          string   // safe button text (DM private rule name allowed ONLY on DM source picker)
	Kind           string   // reply_candidate | private_rule | substore_alias | backend | preset | check | sort
	Value          string   // private in-memory selection value (never in callback_data/logs/DB)
	Values         []string // preset check list
	Disabled       bool
	DisabledReason string
}

const (
	confirmBackendsPerPage = 6
	maxDownloadBytesHard   = 20 << 20
)

func needsOutputPreferenceGuard(preview command.PlanPreview) bool {
	if strings.EqualFold(preview.Parameters.Output.Effective, "json") {
		return true
	}
	if preview.Parameters.Realtime.Effective != nil && *preview.Parameters.Realtime.Effective {
		return true
	}
	return false
}

func (s *Service) createM13Session(
	ctx context.Context,
	actor ExtractedActor,
	rawCommand string,
	replyCtx command.ReplyContext,
	replyDocs map[string]Document,
	initialPreview command.PlanPreview,
) (created bool, dedupOutcome string, err error) {
	if s.isShuttingDown() {
		return false, "", ErrServiceClosed
	}

	sid, err := generateRandomToken(sessionIDRandomBytes)
	if err != nil {
		return false, "", fmt.Errorf("telegram: generate session id: %w", err)
	}

	now := s.now()
	hardExpires := now.Add(s.cfg.DraftMaxTTL)
	expires := clampExpiry(now.Add(s.cfg.SessionTTL), hardExpires)

	threadID := actor.Scope.EffectiveThreadID()
	scopeHash := ComputeScopeHash(s.sessionSecret, s.botID, actor.Identity.UserID, actor.Scope.ChatID, threadID, actor.Scope.MessageID)
	originKey := ComputeOriginMessageKey(s.idemSecret, s.botID, actor.Scope.ChatID, threadID, actor.Scope.MessageID)

	docsCopy := make(map[string]Document, len(replyDocs))
	for k, d := range replyDocs {
		docsCopy[k] = d
	}

	ps := &panelSession{
		id:                 sid,
		botID:              s.botID,
		ownerID:            initialPreview.OwnerID,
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
		rev:                1,
		lastDeliveryStatus: store.TelegramDeliveryPending,
		page:               0,
		pageSize:           s.pageSize,
		createdAt:          now,
		expiresAt:          expires,
		hardExpiresAt:      hardExpires,
		m13Mode:            true,
		m13RawCommand:      rawCommand,
		m13ReplyCtx:        cloneReplyContext(replyCtx),
		m13ReplyDocs:       docsCopy,
		m13LatestPreview:   initialPreview,
	}

	startPrepareImmediately := false
	if initialPreview.Status == command.StatusCandidateReady && len(initialPreview.MissingItems) == 0 {
		if needsOutputPreferenceGuard(initialPreview) {
			ps.state = store.TelegramSessionStateSelecting
			ps.m13Step = m13StepOutputGuard
		} else {
			ps.state = store.TelegramSessionStatePreparing
			ps.m13Step = m13StepNone
			startPrepareImmediately = true
		}
	} else {
		ps.state = store.TelegramSessionStateSelecting
		if err := s.configureM13Step(ctx, actor, ps, initialPreview); err != nil {
			return false, "", err
		}
	}
	initialState := ps.state

	ps.mu.Lock()
	text, markup, renderErr := ps.renderLocked(s.callbackSecret)
	ps.mu.Unlock()
	if renderErr != nil {
		return false, "", renderErr
	}

	originRec := store.TelegramOriginReceipt{
		BotKeyHash:     s.botKeyHash,
		OriginKeyHash:  originKey,
		OwnerID:        ps.ownerID,
		ScopeHash:      ps.scopeHash,
		SessionID:      ps.id,
		State:          initialState,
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
		State:          initialState,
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
		s.logf("m13 origin receipt deduplicated (state=%s delivery=%s outcome=%s)", priorOrigin.State, priorOrigin.DeliveryStatus, outcome)
		return false, outcome, nil
	}

	s.sessions.pruneExpired(now)
	s.sessions.registerClaimed(originKey, ps)

	failPreDelivery := func(deliveryStatus string, releaseOrigin bool, retryNotBefore time.Time) {
		ps.mu.Lock()
		ps.sendFailed = true
		ps.lastDeliveryStatus = deliveryStatus
		ps.clearSensitiveLocked()
		ps.mu.Unlock()
		s.sessions.removeActive(ps.id, releaseOrigin)
		ps.persistMu.Lock()
		if deliveryStatus == store.TelegramDeliveryFailed {
			_ = s.store.RecordTelegramOriginPreDeliveryFailure(
				s.outboundCtx, s.botKeyHash, originKey, ps.id, retryNotBefore, s.now(),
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
		ps.clearSensitiveLocked()
		ps.mu.Unlock()
		s.sessions.removeActive(ps.id, false)
		ps.persistMu.Lock()
		swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(
			s.outboundCtx, s.botKeyHash, ps.id, 1,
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
		nowRetry := s.now()
		if !nowRetry.Before(ps.expiresAt) || !nowRetry.Before(ps.hardExpiresAt) {
			suppressTerminal(true)
			return false, errSendSuppressed
		}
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
			ps.clearSensitiveLocked()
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
		transitioned, tErr := s.store.TransitionTelegramOriginToInFlight(ctx, s.botKeyHash, originKey, ps.id, s.now())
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
			ps.clearSensitiveLocked()
			ps.mu.Unlock()
			s.sessions.removeActive(ps.id, false)
			close(ps.readyCh)
			return false, errSendSuppressed
		}
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryPending
		ps.mu.Unlock()
		return true, nil
	}

	pendingRetryNotBefore := priorOrigin.RetryNotBefore
	if !pendingRetryNotBefore.IsZero() {
		ps.mu.Lock()
		ps.lastDeliveryStatus = store.TelegramDeliveryRateLimited
		ps.mu.Unlock()
		remaining := pendingRetryNotBefore.Sub(time.Now().UTC())
		if remaining > 0 {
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
		ps.persistMu.Lock()
		rlErr := s.store.RecordTelegramOriginRateLimited(s.outboundCtx, s.botKeyHash, originKey, ps.id, retryNotBefore, s.now())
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
		if !s.sleepRetryWait(ctx, wait) {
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
		deliveryStatus := classifySendErrorDeliveryStatus(sendErr)
		releaseOrigin := deliveryStatus != store.TelegramDeliveryUnknown
		failPreDelivery(deliveryStatus, releaseOrigin, time.Time{})
		if errors.Is(sendErr, ErrServiceClosed) || errors.Is(sendErr, context.Canceled) || s.isShuttingDown() {
			if s.isShuttingDown() {
				return false, "", ErrServiceClosed
			}
			return false, "", sendErr
		}
		return false, "", &panelSendError{err: sendErr}
	}

	if sentMsg.MessageID <= 0 || sentMsg.Chat.ID != actor.Scope.ChatID {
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
		State:          initialState,
		DeliveryStatus: store.TelegramDeliverySent,
		ExpiresAt:      ps.expiresAt,
		CreatedAt:      now,
		UpdatedAt:      s.now(),
	})
	ps.persistMu.Unlock()
	close(ps.readyCh)

	if startPrepareImmediately {
		s.launchM13Prepare(ps, 1)
	}
	return true, "", nil
}

func cloneReplyContext(in command.ReplyContext) command.ReplyContext {
	out := command.ReplyContext{
		Present:     in.Present,
		UseAsSource: in.UseAsSource,
	}
	if len(in.Candidates) > 0 {
		out.Candidates = append([]command.ReplyAttachment(nil), in.Candidates...)
	}
	return out
}

func (s *Service) configureM13Step(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	preview command.PlanPreview,
) error {
	step := nextMissingStep(preview)
	items, err := s.buildM13StepItems(ctx, actor, ps, step, preview)
	if err != nil {
		return err
	}

	ps.mu.Lock()
	ps.m13LatestPreview = preview
	ps.m13Step = step
	ps.m13StepItems = items
	ps.m13StepItemByKey = make(map[string]int, len(items))
	for i, it := range items {
		ps.m13StepItemByKey[it.Key] = i
	}
	ps.m13SelectedKeys = nil
	ps.page = 0
	ps.awaitingInput = ps.isDM && step == m13StepSource
	ps.mu.Unlock()
	return nil
}

func nextMissingStep(preview command.PlanPreview) m13StepKind {
	for _, m := range preview.MissingItems {
		switch m {
		case command.MissingSource:
			return m13StepSource
		case command.MissingBackend:
			return m13StepBackend
		case command.MissingChecks:
			return m13StepChecks
		case command.MissingSort:
			return m13StepSort
		}
	}
	if needsOutputPreferenceGuard(preview) {
		return m13StepOutputGuard
	}
	return m13StepNone
}

func (s *Service) buildM13StepItems(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	step m13StepKind,
	preview command.PlanPreview,
) ([]m13StepItem, error) {
	usedKeys := make(map[string]struct{})
	newKey := func() (string, error) {
		for i := 0; i < 16; i++ {
			k, err := generateRandomToken(itemKeyRandomBytes)
			if err != nil {
				return "", err
			}
			if _, dup := usedKeys[k]; !dup {
				usedKeys[k] = struct{}{}
				return k, nil
			}
		}
		return "", errors.New("telegram: failed to allocate unique step item key")
	}

	var items []m13StepItem

	switch step {
	case m13StepSource:
		// 1. Reply candidates with opaque labels (never echoing raw URLs or filenames!).
		ps.mu.Lock()
		replyCands := append([]command.ReplyAttachment(nil), ps.m13ReplyCtx.Candidates...)
		isDM := ps.isDM
		ps.mu.Unlock()

		docSeq := 0
		urlSeq := 0
		for _, c := range replyCands {
			switch c.Kind {
			case "document":
				docSeq++
				k, err := newKey()
				if err != nil {
					return nil, err
				}
				items = append(items, m13StepItem{
					Key:   k,
					Label: fmt.Sprintf("回复文档 %d", docSeq),
					Kind:  "reply_candidate",
					Value: c.ID,
				})
			case "text_url":
				if c.HasPlainHTTP {
					continue
				}
				urlSeq++
				k, err := newKey()
				if err != nil {
					return nil, err
				}
				items = append(items, m13StepItem{
					Key:   k,
					Label: fmt.Sprintf("回复链接 %d", urlSeq),
					Kind:  "reply_candidate",
					Value: c.ID,
				})
			}
		}

		// 2. Owner's active private rules via live zero-time M07 lookup (DM ONLY!).
		if isDM {
			rules, err := s.authorizer.ListOwnedPrivateRules(ctx, actor.Identity, time.Time{})
			if err == nil {
				for _, r := range rules {
					name := strings.TrimSpace(r.Payload.Name)
					if name == "" {
						continue
					}
					k, kErr := newKey()
					if kErr != nil {
						return nil, kErr
					}
					items = append(items, m13StepItem{
						Key:   k,
						Label: "规则: " + truncateRunes(name, 28),
						Kind:  "private_rule",
						Value: name,
					})
				}
			}
		}

		// 3. Admin-approved Sub-Store aliases (safe non-secret aliases, allowed in DM & allowlisted group).
		subj, err := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if err == nil && subj.Exists && subj.EffectiveUse && subj.Principal != nil {
			configuredSet := make(map[string]bool, len(s.subStoreAliases))
			for _, a := range s.subStoreAliases {
				configuredSet[strings.TrimSpace(a)] = true
			}
			var aliases []string
			for alias := range subj.Principal.AllowedSubStoreResources {
				alias = strings.TrimSpace(alias)
				if alias == "" {
					continue
				}
				if len(configuredSet) > 0 && !configuredSet[alias] {
					continue
				}
				aliases = append(aliases, alias)
			}
			sort.Strings(aliases)
			for _, alias := range aliases {
				k, kErr := newKey()
				if kErr != nil {
					return nil, kErr
				}
				items = append(items, m13StepItem{
					Key:   k,
					Label: "资源: " + alias,
					Kind:  "substore_alias",
					Value: alias,
				})
			}
		}

	case m13StepBackend:
		seen := make(map[string]struct{}, len(preview.Backends.Candidates))
		for _, b := range preview.Backends.Candidates {
			if b.Hidden {
				continue
			}
			alias := strings.TrimSpace(b.Alias)
			if alias == "" {
				continue
			}
			if _, dup := seen[alias]; dup {
				continue
			}
			seen[alias] = struct{}{}

			disabled := false
			disabledReason := ""
			br, ok := s.scheduler.Backend(alias)
			if !ok || !br.Spec.AdminEnabled {
				disabled = true
				disabledReason = "该后端当前未在调度器启用"
			} else if s.health != nil && !s.health.IsSchedulable(alias) {
				disabled = true
				disabledReason = "该后端当前运行时不可用（健康检查未就绪或已禁用）"
			}
			k, err := newKey()
			if err != nil {
				return nil, err
			}
			label := alias
			if disabled {
				label = "⛔ " + alias + "（不可用）"
			}
			items = append(items, m13StepItem{
				Key:            k,
				Label:          label,
				Kind:           "backend",
				Value:          alias,
				Disabled:       disabled,
				DisabledReason: disabledReason,
			})
		}

	case m13StepChecks:
		subj, err := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
		if err != nil || !subj.Exists || !subj.EffectiveUse || subj.Principal == nil {
			return nil, nil
		}
		pingAllowed := subj.Principal.CanUseMode("ping")
		speedAllowed := subj.Principal.CanUseMode("speed")
		udpAllowed := true
		for _, sb := range preview.Backends.Selected {
			br, ok := s.scheduler.Backend(sb.Alias)
			if !ok {
				pingAllowed = false
				speedAllowed = false
				udpAllowed = false
				break
			}
			if _, okPing := br.Modes["ping"]; !okPing {
				pingAllowed = false
			}
			if _, okSpeed := br.Modes["speed"]; !okSpeed {
				speedAllowed = false
			}
			if !br.Spec.SupportsUDP {
				udpAllowed = false
			}
		}

		// Executable presets first.
		if pingAllowed {
			k, kErr := newKey()
			if kErr != nil {
				return nil, kErr
			}
			items = append(items, m13StepItem{
				Key:    k,
				Label:  "⚡ 仅延迟（RTT + HTTP）",
				Kind:   "preset",
				Values: []string{"TEST_PING_RTT", "TEST_PING_CONN"},
			})
		}
		if speedAllowed && udpAllowed {
			k, kErr := newKey()
			if kErr != nil {
				return nil, kErr
			}
			items = append(items, m13StepItem{
				Key:    k,
				Label:  "🚀 下载测速（标准 6 项含 UDP）",
				Kind:   "preset",
				Values: append([]string(nil), command.DefaultSpeedChecks...),
			})
		}
		if speedAllowed {
			k, kErr := newKey()
			if kErr != nil {
				return nil, kErr
			}
			items = append(items, m13StepItem{
				Key:    k,
				Label:  "📥 下载测速（延迟 + 速度）",
				Kind:   "preset",
				Values: []string{"TEST_PING_RTT", "TEST_PING_CONN", "SPEED_AVERAGE", "SPEED_MAX", "SPEED_PER_SECOND"},
			})
		}

		// Individual executable checks stably mixed by ascending catalog rank (built-ins + verified gojajs ScriptTypeMedia).
		// GEO scripts (IsGeo == true / ScriptTypeIP), disabled/blocked entries, cpython, and unsupported gofunc are strictly excluded.
		type checkChoice struct {
			rank  int64
			keyID string
			value string
			label string
		}
		builtinMeta := map[string]struct {
			label    string
			category string
		}{
			"TEST_PING_RTT":         {"RTT 延迟", "latency"},
			"TEST_PING_CONN":        {"HTTP 延迟", "latency"},
			"TEST_PING_MAX_RTT":     {"最大 RTT", "latency"},
			"TEST_PING_TOTAL_RTT":   {"累计 RTT", "latency"},
			"TEST_PING_TOTAL_CONN":  {"累计 HTTP", "latency"},
			"TEST_PING_SD_RTT":      {"RTT 波动", "latency"},
			"TEST_PING_SD_CONN":     {"HTTP 波动", "latency"},
			"TEST_PING_PACKET_LOSS": {"丢包率", "latency"},
			"TEST_HTTP_CODE":        {"HTTP 状态码", "latency"},
			"SPEED_AVERAGE":         {"平均速度", "download"},
			"SPEED_MAX":             {"峰值速度", "download"},
			"SPEED_PER_SECOND":      {"逐秒速度", "download"},
			"UDP_TYPE":              {"UDP 类型", "udp"},
		}
		builtinAllowed := func(category string) bool {
			switch category {
			case "latency":
				return pingAllowed
			case "download":
				return speedAllowed
			case "udp":
				return udpAllowed
			default:
				return false
			}
		}

		gojaOn := s.resolver != nil && s.resolver.GojaScriptsEnabled()
		var scriptPol migrate.ScriptLoadPolicy
		if s.resolver != nil {
			scriptPol = s.resolver.ScriptLoadPolicy()
		}
		if strings.TrimSpace(scriptPol.ResourcesRoot) == "" && strings.TrimSpace(s.cfg.ResourcesRoot) != "" {
			scriptPol.ResourcesRoot = strings.TrimSpace(s.cfg.ResourcesRoot)
		}

		var choices []checkChoice
		seenChoice := make(map[string]bool)

		if s.catalog != nil {
			for _, sIdx := range s.catalog.OrderedSelectorScripts {
				if sIdx < 0 || sIdx >= len(s.catalog.Scripts) {
					continue
				}
				sc := s.catalog.Scripts[sIdx]
				if sc.IsGeo || !sc.Enabled || sc.Blocked || sc.ExactDuplicate {
					continue
				}
				switch sc.Engine {
				case "gofunc":
					if sc.ExecutionStatus != "supported" || sc.ReservedName == "" {
						continue
					}
					meta, ok := builtinMeta[sc.ReservedName]
					if !ok || !builtinAllowed(meta.category) {
						continue
					}
					keyID := "builtin:" + sc.ReservedName
					if seenChoice[keyID] {
						continue
					}
					seenChoice[keyID] = true
					choices = append(choices, checkChoice{
						rank:  sc.Rank,
						keyID: keyID,
						value: sc.ReservedName,
						label: meta.label,
					})
				case "gojajs":
					if !gojaOn || !pingAllowed {
						continue
					}
					selectable := false
					if s.resolver != nil {
						selectable = s.resolver.CanSelectGojaScript(sIdx, scriptPol)
					} else {
						selectable = migrate.CanSelectGojaScript(sc, scriptPol)
					}
					if !selectable {
						continue
					}
					keyID := sc.Ref
					if seenChoice[keyID] {
						continue
					}
					seenChoice[keyID] = true
					label := truncateRunes(migrate.SanitizeScriptDisplayName(sc.Name, sc.Ref), 24)
					choices = append(choices, checkChoice{
						rank:  sc.Rank,
						keyID: keyID,
						value: sc.Name,
						label: label,
					})
				}
			}
		}

		defaultBuiltins := []struct {
			name     string
			label    string
			category string
		}{
			{"TEST_PING_RTT", "RTT 延迟", "latency"},
			{"TEST_PING_CONN", "HTTP 延迟", "latency"},
			{"SPEED_AVERAGE", "平均速度", "download"},
			{"SPEED_MAX", "峰值速度", "download"},
			{"SPEED_PER_SECOND", "逐秒速度", "download"},
			{"UDP_TYPE", "UDP 类型", "udp"},
		}
		for _, c := range defaultBuiltins {
			keyID := "builtin:" + c.name
			if seenChoice[keyID] || !builtinAllowed(c.category) {
				continue
			}
			// Respect explicit disable/block in scriptConfig if registered there.
			if s.catalog != nil {
				if matches := s.catalog.ExactScriptIndex[c.name]; len(matches) > 0 {
					sc := s.catalog.Scripts[matches[0]]
					if !sc.Enabled || sc.Blocked || sc.ExactDuplicate {
						continue
					}
				}
			}
			seenChoice[keyID] = true
			choices = append(choices, checkChoice{
				rank:  0,
				keyID: keyID,
				value: c.name,
				label: c.label,
			})
		}

		sort.SliceStable(choices, func(i, j int) bool {
			return choices[i].rank < choices[j].rank
		})

		for _, ch := range choices {
			k, kErr := newKey()
			if kErr != nil {
				return nil, kErr
			}
			items = append(items, m13StepItem{
				Key:   k,
				Label: ch.label,
				Kind:  "check",
				Value: ch.value,
			})
		}

	case m13StepSort:
		for _, opt := range preview.Sort.CompatibleOptions {
			k, err := newKey()
			if err != nil {
				return nil, err
			}
			items = append(items, m13StepItem{
				Key:   k,
				Label: formatSortModeCN(opt),
				Kind:  "sort",
				Value: opt,
			})
		}
	}

	return items, nil
}

func (ps *panelSession) renderM13Locked(callbackSecret []byte) (string, *InlineKeyboardMarkup, error) {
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

	switch ps.state {
	case store.TelegramSessionStateSelecting:
		return ps.renderM13SelectingLocked(signBtn)
	case store.TelegramSessionStatePreparing:
		return ps.renderM13PreparingLocked(signBtn)
	case store.TelegramSessionStateAwaitingConfirm:
		return ps.renderM13ConfirmLocked(signBtn)
	case store.TelegramSessionStateConfirming:
		return "【正在提交测速任务】\n正在校验实时权限、后端配置与额度，请稍候…", nil, nil
	case store.TelegramSessionStateTaskActive:
		return ps.renderM13TaskActiveLocked(signBtn)
	case store.TelegramSessionStateTaskTerminal:
		return ps.renderM13TaskTerminalLocked(signBtn)
	case store.TelegramSessionStateCancelled:
		ps.currentActions = nil
		if ps.m13LastErrorNote != "" {
			return "【会话已取消】\n" + ps.m13LastErrorNote, nil, nil
		}
		return "【会话已取消】\n未提交测速任务，未扣减额度。", nil, nil
	case store.TelegramSessionStateExpired:
		ps.currentActions = nil
		if ps.m13LastErrorNote != "" {
			return "【会话已结束】\n" + ps.m13LastErrorNote, nil, nil
		}
		return "【会话已过期】\n请重新发送指令以发起新测速。", nil, nil
	default:
		ps.currentActions = nil
		return "【会话已结束】\n请重新发送指令。", nil, nil
	}
}

func (ps *panelSession) renderM13SelectingLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
) (string, *InlineKeyboardMarkup, error) {
	var b strings.Builder
	var rows [][]InlineKeyboardButton

	switch ps.m13Step {
	case m13StepSource:
		b.WriteString("【步骤 1 · 选择测试来源】\n")
		if ps.m13LatestPreview.Source.Category == "ambiguous" {
			b.WriteString("检测到多个候选来源，请明确选择单一来源（禁止自动拼接或猜测）。\n")
		} else {
			b.WriteString("请选择一个测试来源，或在私聊中直接发送 HTTPS 订阅链接 / YAML 文档。\n")
		}
		if ps.isDM {
			b.WriteString("（私人规则名称仅展示于当前本人私聊选择页，不会写入按钮负载、日志或结果）\n")
		} else {
			b.WriteString("（群聊不展示私人规则列表，也不接收订阅链接或回复文档，敏感测试请私聊）\n")
		}
		if ps.m13LastErrorNote != "" {
			fmt.Fprintf(&b, "提示：%s\n", ps.m13LastErrorNote)
		}
		if len(ps.m13StepItems) == 0 {
			b.WriteString("当前无可选快捷来源项；请在私聊直接回复本消息发送 HTTPS 链接或 YAML 文档。\n")
		} else {
			itemRows, navRow, err := ps.buildPagedItemButtonsLocked(signBtn, false)
			if err != nil {
				return "", nil, err
			}
			rows = append(rows, itemRows...)
			if len(navRow) > 0 {
				rows = append(rows, navRow)
			}
		}

	case m13StepBackend:
		b.WriteString("【选择测速后端（支持跨页多选，保留先后次序）】\n")
		if ps.m13LatestPreview.Checks.Mode == "ping" {
			b.WriteString("检测模式：仅延迟 · 不下载 · 工作量 0\n")
		} else if ps.m13LatestPreview.Checks.Mode == "speed" {
			b.WriteString("检测模式：下载测速\n")
		}
		for _, d := range ps.m13LatestPreview.Diagnostics {
			if d.Scope == "backend" && d.Message != "" {
				fmt.Fprintf(&b, "提示：%s\n", d.Message)
				break
			}
		}
		if ps.m13LastErrorNote != "" {
			fmt.Fprintf(&b, "提示：%s\n", ps.m13LastErrorNote)
		}
		selLabels := ps.m13SelectedLabelsLocked()
		if len(selLabels) > 0 {
			fmt.Fprintf(&b, "已选 %d：%s\n", len(selLabels), strings.Join(selLabels, " → "))
		} else {
			b.WriteString("已选 0\n")
		}
		totalPages := ps.m13TotalStepPagesLocked()
		fmt.Fprintf(&b, "第 %d/%d 页（共 %d 个可选/可见后端）\n", ps.page+1, totalPages, len(ps.m13StepItems))

		itemRows, navRow, err := ps.buildPagedItemButtonsLocked(signBtn, true)
		if err != nil {
			return "", nil, err
		}
		rows = append(rows, itemRows...)
		if len(navRow) > 0 {
			rows = append(rows, navRow)
		}

	case m13StepChecks:
		b.WriteString("【选择检测项目（仅开放当前可执行组合）】\n")
		if ps.m13LastErrorNote != "" {
			fmt.Fprintf(&b, "提示：%s\n", ps.m13LastErrorNote)
		}
		selLabels := ps.m13SelectedLabelsLocked()
		if len(selLabels) > 0 {
			fmt.Fprintf(&b, "已选 %d：%s\n", len(selLabels), strings.Join(selLabels, "、"))
		} else {
			b.WriteString("可直接点击上方快捷组合，或勾选单个检测项后点击下一步。\n")
		}
		if totalPages := ps.m13TotalStepPagesLocked(); totalPages > 1 {
			fmt.Fprintf(&b, "第 %d/%d 页（共 %d 项，按 rank 混排）\n", ps.page+1, totalPages, len(ps.m13StepItems))
		}
		itemRows, navRow, err := ps.buildPagedItemButtonsLocked(signBtn, false)
		if err != nil {
			return "", nil, err
		}
		rows = append(rows, itemRows...)
		if len(navRow) > 0 {
			rows = append(rows, navRow)
		}

	case m13StepSort:
		b.WriteString("【选择结果排序方式】\n")
		if ps.m13LatestPreview.Checks.Mode == "ping" {
			b.WriteString("当前矩阵：仅延迟 · 不下载 · 工作量 0\n")
		}
		if !ps.m13LatestPreview.Sort.Compatible {
			b.WriteString("提示：当前检测项不支持先前请求的排序，请从以下兼容排序中选择（不会擅自增加下载项）。\n")
		}
		if ps.m13LastErrorNote != "" {
			fmt.Fprintf(&b, "提示：%s\n", ps.m13LastErrorNote)
		}
		itemRows, navRow, err := ps.buildPagedItemButtonsLocked(signBtn, false)
		if err != nil {
			return "", nil, err
		}
		rows = append(rows, itemRows...)
		if len(navRow) > 0 {
			rows = append(rows, navRow)
		}

	case m13StepOutputGuard:
		b.WriteString("【输出偏好说明】\n")
		if strings.EqualFold(ps.m13LatestPreview.Parameters.Output.Effective, "json") {
			b.WriteString("已识别到输出偏好 output=json；当前 M13 阶段暂不支持导出 JSON 文件，仅提供脱敏文字汇总与分后端结果回传。\n")
		}
		if ps.m13LatestPreview.Parameters.Realtime.Effective != nil && *ps.m13LatestPreview.Parameters.Realtime.Effective {
			b.WriteString("已识别到实时渲染偏好 realtime=true；当前 M13 阶段暂不支持实时绘图，仅提供限频文字进度更新与终态文字回传。\n")
		}
		b.WriteString("继续操作不会修改本次检测矩阵；点击下方确认后将读取一次来源并生成费用确认页（不会立即测速）。\n")
		ackBtn, err := signBtn("确认以文字/进度方式继续", "ack", panelAction{Kind: actAckOutput})
		if err != nil {
			return "", nil, err
		}
		rows = append(rows, []InlineKeyboardButton{ackBtn})
	}

	var ctrlRow []InlineKeyboardButton
	if len(ps.m13StepHistory) > 0 {
		backBtn, err := signBtn("返回上一步", "back", panelAction{Kind: actBack})
		if err != nil {
			return "", nil, err
		}
		ctrlRow = append(ctrlRow, backBtn)
	}
	if ps.m13Step == m13StepBackend || ps.m13Step == m13StepChecks {
		nextLabel := "下一步"
		if len(ps.m13LatestPreview.MissingItems) <= 1 && !needsOutputPreferenceGuard(ps.m13LatestPreview) {
			nextLabel = "生成预览"
		}
		nextBtn, err := signBtn(nextLabel, "revw", panelAction{Kind: actReview})
		if err != nil {
			return "", nil, err
		}
		ctrlRow = append(ctrlRow, nextBtn)
	}
	cancelBtn, err := signBtn("取消", "canc", panelAction{Kind: actCancel})
	if err != nil {
		return "", nil, err
	}
	ctrlRow = append(ctrlRow, cancelBtn)
	rows = append(rows, ctrlRow)

	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (ps *panelSession) buildPagedItemButtonsLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
	multiSelectBackend bool,
) ([][]InlineKeyboardButton, []InlineKeyboardButton, error) {
	pageSize := ps.pageSize
	if pageSize <= 0 {
		pageSize = defaultPanelPageSize
	}
	totalPages := ps.m13TotalStepPagesLocked()
	if ps.page < 0 {
		ps.page = 0
	}
	if ps.page >= totalPages {
		ps.page = totalPages - 1
	}
	start := ps.page * pageSize
	end := start + pageSize
	if end > len(ps.m13StepItems) {
		end = len(ps.m13StepItems)
	}

	var rows [][]InlineKeyboardButton
	for i := start; i < end; i += 2 {
		row := make([]InlineKeyboardButton, 0, 2)
		for j := i; j < i+2 && j < end; j++ {
			it := ps.m13StepItems[j]
			label := it.Label
			if ps.isM13SelectedLocked(it.Key) {
				label = "✓ " + label
			}
			btn, err := signBtn(label, "i_"+it.Key, panelAction{Kind: actToggle, ItemKey: it.Key})
			if err != nil {
				return nil, nil, err
			}
			row = append(row, btn)
		}
		rows = append(rows, row)
	}

	var navRow []InlineKeyboardButton
	if ps.page > 0 {
		btn, err := signBtn("上一页", "prev", panelAction{Kind: actPrevPage})
		if err != nil {
			return nil, nil, err
		}
		navRow = append(navRow, btn)
	}
	if ps.page+1 < totalPages {
		btn, err := signBtn("下一页", "next", panelAction{Kind: actNextPage})
		if err != nil {
			return nil, nil, err
		}
		navRow = append(navRow, btn)
	}
	if multiSelectBackend && end > start {
		btn, err := signBtn("本页全选", "sall", panelAction{Kind: actSelectAll})
		if err != nil {
			return nil, nil, err
		}
		navRow = append(navRow, btn)
	}
	if len(ps.m13SelectedKeys) > 0 && (ps.m13Step == m13StepBackend || ps.m13Step == m13StepChecks) {
		btn, err := signBtn("清空", "clr", panelAction{Kind: actClear})
		if err != nil {
			return nil, nil, err
		}
		navRow = append(navRow, btn)
	}
	return rows, navRow, nil
}

func (ps *panelSession) m13TotalStepPagesLocked() int {
	if len(ps.m13StepItems) == 0 {
		return 1
	}
	pageSize := ps.pageSize
	if pageSize <= 0 {
		pageSize = defaultPanelPageSize
	}
	return (len(ps.m13StepItems) + pageSize - 1) / pageSize
}

func (ps *panelSession) isM13SelectedLocked(key string) bool {
	for _, k := range ps.m13SelectedKeys {
		if k == key {
			return true
		}
	}
	return false
}

func (ps *panelSession) m13SelectedLabelsLocked() []string {
	out := make([]string, 0, len(ps.m13SelectedKeys))
	for _, k := range ps.m13SelectedKeys {
		if idx, ok := ps.m13StepItemByKey[k]; ok && idx >= 0 && idx < len(ps.m13StepItems) {
			out = append(out, ps.m13StepItems[idx].Label)
		}
	}
	return out
}

func (ps *panelSession) renderM13PreparingLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
) (string, *InlineKeyboardMarkup, error) {
	cancelBtn, err := signBtn("取消", "canc", panelAction{Kind: actCancel})
	if err != nil {
		return "", nil, err
	}
	text := "【正在准备测速计划】\n将读取一次来源，不会开始测速。\n正在校验来源、过滤节点并编译各后端不可变执行计划，请稍候…"
	return text, &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{cancelBtn}}}, nil
}

func (ps *panelSession) renderM13ConfirmLocked(
	signBtn func(label, actCode string, act panelAction) (InlineKeyboardButton, error),
) (string, *InlineKeyboardMarkup, error) {
	if ps.m13PreparedPlan == nil || ps.m13PreparedPlan.IsCleared() {
		return "【确认计划已失效】\n请重新发送指令。", nil, nil
	}
	pv := ps.m13PreparedPlan.Preview()
	var b strings.Builder

	// Header line (§3.2.5): mode · backend count · dispatch mode
	modeHeader := "仅延迟 · 不下载 · 工作量 0"
	if pv.Checks.Mode == "speed" {
		modeHeader = "下载测速"
	}
	fmt.Fprintf(&b, "%s · %d 个后端 · %s\n", modeHeader, len(pv.UnitPlans), formatDispatchModeCN(pv.Backends.DispatchMode))

	// Source & raw -> filtered node counts (zero URLs/filenames/rule names/nodes/regex!)
	rawCnt := 0
	filtCnt := 0
	if pv.PreparedNodes != nil {
		rawCnt = pv.PreparedNodes.RawCount
		filtCnt = pv.PreparedNodes.FilteredCount
	}
	fmt.Fprintf(&b, "%s：%d 个节点 → %d 个参与测试\n", formatSourceCategoryConfirmCN(pv.Source.Category), rawCnt, filtCnt)

	// Per-backend execution parameters (paginated if > confirmBackendsPerPage, bound to entire immutable plan).
	totalUnits := len(pv.UnitPlans)
	totalPages := 1
	if totalUnits > confirmBackendsPerPage {
		totalPages = (totalUnits + confirmBackendsPerPage - 1) / confirmBackendsPerPage
	}
	if ps.m13ConfirmPage < 0 {
		ps.m13ConfirmPage = 0
	}
	if ps.m13ConfirmPage >= totalPages {
		ps.m13ConfirmPage = totalPages - 1
	}
	start := ps.m13ConfirmPage * confirmBackendsPerPage
	end := start + confirmBackendsPerPage
	if end > totalUnits {
		end = totalUnits
	}
	if totalPages > 1 {
		fmt.Fprintf(&b, "后端明细（第 %d/%d 页，确认绑定全部 %d 台后端不可变计划）：\n", ps.m13ConfirmPage+1, totalPages, totalUnits)
	}

	hasUDP := false
	for _, c := range pv.Checks.Items {
		if c.Identifier == "builtin:UDP_TYPE" {
			hasUDP = true
			break
		}
	}

	for i := start; i < end; i++ {
		up := pv.UnitPlans[i]
		if up.Mode == "speed" {
			fmt.Fprintf(&b, "%s　%d 秒 × %d 线程　%s　DNS %d　工作量 %d\n",
				up.BackendAlias, up.DurationS, up.Threads,
				formatDownloadTargetKindCN(up.DownloadTargetKind),
				up.DNSCount, up.WorkCost)
		} else {
			fmt.Fprintf(&b, "%s　仅延迟　DNS %d　工作量 0\n", up.BackendAlias, up.DNSCount)
		}
	}

	// Checks & Sort & UDP limitation line
	fmt.Fprintf(&b, "检测 %d 项 · %s", len(pv.Checks.Items), formatSortModeCN(pv.Sort.Effective))
	if hasUDP {
		b.WriteString(" · UDP 仅下发，暂不展示")
	}
	b.WriteByte('\n')

	// Planned quota cost line (never mislabeled as traffic or money!)
	plannedNodes := 0
	var plannedWork int64
	if pv.Quota.NodeUnits != nil {
		plannedNodes = *pv.Quota.NodeUnits
	}
	if pv.Quota.WorkUnits != nil {
		plannedWork = *pv.Quota.WorkUnits
	}
	fmt.Fprintf(&b, "预计：%d 节点单元 / %d 工作单元\n", plannedNodes, plannedWork)
	b.WriteString("（确认后将在本人私聊回传基础结果图 PNG；若未配置本地有效中文字体或渲染受限将自动降级为脱敏文字）")

	var rows [][]InlineKeyboardButton
	if totalPages > 1 {
		var nav []InlineKeyboardButton
		if ps.m13ConfirmPage > 0 {
			btn, err := signBtn("上一页明细", "cprv", panelAction{Kind: actConfirmPrev})
			if err != nil {
				return "", nil, err
			}
			nav = append(nav, btn)
		}
		if ps.m13ConfirmPage+1 < totalPages {
			btn, err := signBtn("下一页明细", "cnxt", panelAction{Kind: actConfirmNext})
			if err != nil {
				return "", nil, err
			}
			nav = append(nav, btn)
		}
		if len(nav) > 0 {
			rows = append(rows, nav)
		}
	}

	var ctrlRow []InlineKeyboardButton
	if len(ps.m13StepHistory) > 0 {
		backBtn, err := signBtn("返回上一步", "back", panelAction{Kind: actBack})
		if err != nil {
			return "", nil, err
		}
		ctrlRow = append(ctrlRow, backBtn)
	}
	confBtn, err := signBtn("确认测速", "conf", panelAction{Kind: actConfirm})
	if err != nil {
		return "", nil, err
	}
	cancBtn, err := signBtn("取消", "canc", panelAction{Kind: actCancel})
	if err != nil {
		return "", nil, err
	}
	ctrlRow = append(ctrlRow, confBtn, cancBtn)
	rows = append(rows, ctrlRow)

	return truncateRunes(strings.TrimSpace(b.String()), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

func (s *Service) launchM13Prepare(ps *panelSession, prepareRev int64) {
	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		return
	}
	s.bgWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.bgWG.Done()
		s.runM13Prepare(ps, prepareRev)
	}()
}

func (s *Service) runM13Prepare(ps *panelSession, prepareRev int64) {
	prepCtx, prepCancel := context.WithCancel(s.prepareCtx)
	defer prepCancel()

	ps.mu.Lock()
	if ps.cleared || ps.state != store.TelegramSessionStatePreparing || ps.rev != prepareRev {
		ps.mu.Unlock()
		return
	}
	ps.m13PrepareCancel = prepCancel
	actor := ps.actorIdentity()
	scope := ps.scope()
	ownerID := ps.ownerID
	rawCmd := ps.m13RawCommand
	replyCtx := cloneReplyContext(ps.m13ReplyCtx)
	replyDocs := make(map[string]Document, len(ps.m13ReplyDocs))
	for k, d := range ps.m13ReplyDocs {
		replyDocs[k] = d
	}
	sel := cloneSelectionOverrides(ps.m13Selection)
	logicalKey := ComputeLogicalKeyHash(
		s.idemSecret, ps.botID, ps.ownerID,
		ps.chatID, ps.messageThreadID, ps.originMessageID,
		ps.id, prepareRev,
	)
	ps.mu.Unlock()

	defer func() {
		ps.mu.Lock()
		ps.m13PrepareCancel = nil
		ps.mu.Unlock()
	}()

	s.stats.preparesStarted.Add(1)

	abortIfSuperseded := func() bool {
		if prepCtx.Err() != nil || s.isShuttingDown() {
			return true
		}
		ps.mu.Lock()
		stale := ps.cleared || ps.state != store.TelegramSessionStatePreparing || ps.rev != prepareRev
		ps.mu.Unlock()
		return stale
	}

	failPrepare := func(reason string, recoverable bool) {
		s.stats.preparesBlocked.Add(1)
		if abortIfSuperseded() {
			return
		}
		now := s.now()
		nextState := store.TelegramSessionStateExpired
		if recoverable && len(ps.m13StepHistory) > 0 {
			nextState = store.TelegramSessionStateSelecting
		}
		ps.persistMu.Lock()
		swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(
			s.outboundCtx, s.botKeyHash, ps.id, prepareRev,
			store.TelegramSessionReceipt{
				Revision:       prepareRev + 1,
				State:          nextState,
				DeliveryStatus: store.TelegramDeliveryPending,
				ExpiresAt:      clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt),
				UpdatedAt:      now,
			},
		)
		ps.persistMu.Unlock()
		if !swapped {
			return
		}
		ps.mu.Lock()
		ps.rev = prepareRev + 1
		ps.state = nextState
		ps.m13LastErrorNote = reason
		if nextState == store.TelegramSessionStateExpired {
			ps.clearDraftSensitiveInputsLocked()
		}
		newText, newMarkup, rErr := ps.renderLocked(s.callbackSecret)
		editRev := ps.rev
		ps.mu.Unlock()
		if nextState == store.TelegramSessionStateExpired {
			s.sessions.removeActive(ps.id, false)
		}
		if rErr == nil {
			s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		}
	}

	// Gate 1: Live zero-time M07 authorization BEFORE any Resolve/getFile/network fetch!
	if scope.IsGroup() && !s.cfg.IsGroupAllowed(scope.ChatID) {
		failPrepare("当前群组已关闭测试权限，未发起外部读取。", false)
		return
	}
	subj, authErr := s.authorizer.ResolveSubject(prepCtx, actor, time.Time{})
	if abortIfSuperseded() {
		return
	}
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		failPrepare("实时复核显示授权已失效或被撤销，已中止准备，未读取任何来源。", false)
		return
	}
	elig := s.authorizer.CheckTaskEligibility(prepCtx, actor, "", "", time.Time{})
	if !elig.Allowed || elig.OwnerID != ownerID {
		failPrepare("当前执行策略不满足条件，已中止准备，未读取任何来源。", false)
		return
	}

	// Gate 2: Fresh M09 Resolve with accumulated SelectionOverrides (zero I/O).
	resolved := s.resolver.Resolve(prepCtx, command.ResolveInput{
		Actor:       actor,
		RawText:     rawCmd,
		Reply:       replyCtx,
		Selection:   sel,
		BotUsername: s.BotUser().Username,
		Now:         time.Time{},
	})
	defer resolved.ClearSensitive()

	if abortIfSuperseded() {
		return
	}
	if resolved.Status() != command.StatusCandidateReady {
		failPrepare(formatSanitizedPlanRejection(resolved.Preview()), false)
		return
	}
	resPreview := resolved.Preview()

	// Gate 3: If source is reply_document, perform controlled getFile + DownloadFile with strict
	// pre-size, streaming size, live M07 recheck before EVERY file API call, and session scoping!
	var docBytes []byte
	if resPreview.Source.Category == "reply_document" {
		if s.fileClient == nil {
			failPrepare("当前 Bot 客户端未启用受控文件读取通道，无法读取回复文档。", false)
			return
		}
		docMeta, ok := replyDocs[resPreview.Source.ReplyRef]
		if !ok || strings.TrimSpace(docMeta.FileID) == "" {
			failPrepare("回复文档句柄不存在或已失效，请重新回复有效文档。", false)
			return
		}
		maxBytes := s.sourceReader.MaxBodyBytes()
		if maxBytes <= 0 || maxBytes > maxDownloadBytesHard {
			maxBytes = importer.DefaultMaxBodyBytes
		}
		// Pre-check known file_size BEFORE calling getFile!
		if docMeta.FileSize > maxBytes {
			failPrepare(fmt.Sprintf("附件大小超出限制（上限 %d KiB），已停止读取（未调用 getFile）。", maxBytes/1024), false)
			return
		}

		// Live zero-time M07 recheck RIGHT BEFORE getFile!
		subjFile, fAuthErr := s.authorizer.ResolveSubject(prepCtx, actor, time.Time{})
		if abortIfSuperseded() {
			return
		}
		if fAuthErr != nil || !subjFile.Exists || !subjFile.EffectiveUse || subjFile.OwnerID != ownerID {
			failPrepare("读取附件前实时权限复核未通过，未调用 getFile。", false)
			return
		}

		tgFile, gfErr := s.fileClient.GetFile(prepCtx, docMeta.FileID)
		s.stats.getFileCalls.Add(1)
		if abortIfSuperseded() {
			return
		}
		if gfErr != nil {
			failPrepare("无法获取回复附件（附件可能已失效或无效），请重新发送文档。", false)
			return
		}
		if tgFile.FileSize > maxBytes {
			failPrepare(fmt.Sprintf("附件实际大小超出限制（上限 %d KiB），已停止下载。", maxBytes/1024), false)
			return
		}

		// Live zero-time M07 recheck RIGHT BEFORE DownloadFile!
		subjDL, dlAuthErr := s.authorizer.ResolveSubject(prepCtx, actor, time.Time{})
		if abortIfSuperseded() {
			return
		}
		if dlAuthErr != nil || !subjDL.Exists || !subjDL.EffectiveUse || subjDL.OwnerID != ownerID {
			failPrepare("下载附件前实时权限复核未通过，已停止下载。", false)
			return
		}

		rawDoc, dlErr := s.fileClient.DownloadFile(prepCtx, tgFile.FilePath, maxBytes)
		s.stats.fileDownloads.Add(1)
		if abortIfSuperseded() {
			return
		}
		if dlErr != nil {
			if errors.Is(dlErr, ErrFileTooLarge) {
				failPrepare(fmt.Sprintf("附件内容超出大小上限（%d KiB），已中止读取。", maxBytes/1024), false)
			} else {
				failPrepare("附件下载失败或格式受限，请重新发送有效 YAML 文档。", false)
			}
			return
		}
		if len(rawDoc) == 0 {
			failPrepare("回复文档为空，未创建测速任务。", false)
			return
		}
		docBytes = rawDoc
		defer func() {
			for i := range docBytes {
				docBytes[i] = 0
			}
		}()
	}

	// Gate 4: Controlled M10/M11 Admitter.Prepare with stable logicalKey (single fetch + DNS + UnitPlans!).
	prepared := s.admitter.Prepare(prepCtx, s.resolver, command.PrepareInput{
		Plan:            resolved,
		Actor:           actor,
		Reader:          s.sourceReader,
		Subconverter:    s.subconverterPolicy,
		DocumentContent: docBytes,
		IdempotencyKey:  logicalKey,
		Now:             time.Time{},
	})
	resolved.ClearSensitive()

	if abortIfSuperseded() {
		prepared.ClearSensitive()
		return
	}

	if prepared.Status() != command.StatusReady {
		reason := formatSanitizedPrepareRejection(prepared.Preview())
		prepared.ClearSensitive()
		failPrepare(reason, false)
		return
	}

	// Handle pre-fetch idempotent replay cleanly without auto-re-blasting!
	if brief, isReplay := prepared.ReplayedTask(); isReplay {
		s.stats.tasksReplayed.Add(1)
		prepared.ClearSensitive()
		s.bindReplayedSessionFromPrepare(ps, prepareRev, logicalKey, brief)
		return
	}

	// Transition preparing -> awaiting_confirm via SQLite CAS (binds logicalKey + immutable PreparedPlan).
	now := s.now()
	confirmExpires := clampExpiry(now.Add(s.cfg.ConfirmTTL), ps.hardExpiresAt)

	ps.persistMu.Lock()
	swapped, _, casErr := s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx, s.botKeyHash, ps.id, prepareRev,
		store.TelegramSessionReceipt{
			Revision:       prepareRev + 1,
			State:          store.TelegramSessionStateAwaitingConfirm,
			LogicalKeyHash: logicalKey,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      confirmExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if casErr != nil || !swapped {
		// Session was cancelled or expired right as Prepare completed -> discard immediately!
		prepared.ClearSensitive()
		return
	}

	ps.mu.Lock()
	if ps.cleared || ps.state != store.TelegramSessionStatePreparing || ps.rev != prepareRev {
		ps.mu.Unlock()
		prepared.ClearSensitive()
		return
	}
	ps.rev = prepareRev + 1
	ps.state = store.TelegramSessionStateAwaitingConfirm
	ps.logicalKeyHash = logicalKey
	ps.m13ConfirmLogicalKey = logicalKey
	ps.m13PreparedPlan = prepared
	ps.m13ConfirmPage = 0
	ps.m13LastErrorNote = ""
	ps.expiresAt = confirmExpires
	ps.awaitingInput = false
	ps.lastDeliveryStatus = store.TelegramDeliveryPending
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	s.stats.preparesSucceeded.Add(1)
	if renderErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
}

func (s *Service) bindReplayedSessionFromPrepare(ps *panelSession, prepareRev int64, logicalKey string, brief store.TaskBrief) {
	now := s.now()
	nextState := store.TelegramSessionStateTaskActive
	if brief.Status.IsTerminal() {
		nextState = store.TelegramSessionStateTaskTerminal
	}
	ps.persistMu.Lock()
	swapped, _, _ := s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx, s.botKeyHash, ps.id, prepareRev,
		store.TelegramSessionReceipt{
			Revision:       prepareRev + 1,
			State:          nextState,
			LogicalKeyHash: logicalKey,
			TaskID:         brief.ID,
			DeliveryStatus: store.TelegramDeliveryPending,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if !swapped {
		return
	}
	ps.mu.Lock()
	ps.rev = prepareRev + 1
	ps.state = nextState
	ps.logicalKeyHash = logicalKey
	ps.m13TaskID = brief.ID
	ps.m13TaskReplay = true
	ps.m13TaskTerminal = brief.Status.IsTerminal()
	ps.m13LastErrorNote = fmt.Sprintf("命中本人已提交的同语义历史任务 %s（本次重放新增 0 节点单元 / 0 工作单元，不自动重发结果）。", brief.ID)
	newText, newMarkup, rErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()
	if rErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
}

func (s *Service) handleM13PanelCallback(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	tok CallbackToken,
	curState string,
	curRev int64,
	deliveredRev int64,
	editDeliveryUnknown bool,
	expiresAt time.Time,
	hardExpiresAt time.Time,
	casInFlight bool,
	ownerID string,
	action panelAction,
	actionOK bool,
	answer func(msg string, rejected bool),
) (string, bool) {
	// 1. Live zero-time M07 authorization check BEFORE mutating or inspecting task/session state!
	if actor.Scope.IsGroup() && !s.cfg.IsGroupAllowed(actor.Scope.ChatID) {
		answer("当前群组未开启测试权限，请私聊本机器人", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	subj, authErr := s.authorizer.ResolveSubject(ctx, actor.Identity, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		answer("当前权限已变更或失效，操作已拒绝", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// 2. Confirm-vs-Cancel race: allow owner's Cancel button click from awaiting_confirm while
	// Confirm is currently in flight (confirming) so cancellation either prevents Admit or cancels the committed task!
	if curState == store.TelegramSessionStateConfirming {
		if tok.Action == "canc" && tok.Revision == curRev-1 {
			ps.mu.Lock()
			stillConfirming := ps.state == store.TelegramSessionStateConfirming
			committedTaskID := ps.m13TaskID
			if stillConfirming {
				ps.m13CancelDuringConfirm = true
			}
			ps.mu.Unlock()
			if stillConfirming {
				answer("已登记取消请求，正在核对提交状态…", false)
				return store.TelegramUpdateOutcomeCompleted, true
			}
			if committedTaskID != "" {
				return s.handleM13TaskCancelAction(ctx, ps, ownerID, committedTaskID, answer)
			}
		}
		answer("任务提交处理中，请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// 3. Committed task panel actions (task_active / task_terminal) are NOT blocked by draft confirmTTL (§2.4)!
	if curState == store.TelegramSessionStateTaskActive || curState == store.TelegramSessionStateTaskTerminal {
		if tok.Revision != curRev {
			answer("按钮已过期（面板已更新），请操作最新面板", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if !actionOK {
			answer("当前任务状态不支持此按钮操作", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		ps.mu.Lock()
		taskID := ps.m13TaskID
		ps.mu.Unlock()
		switch action.Kind {
		case actTaskRefresh:
			return s.handleM13TaskRefreshAction(ctx, ps, ownerID, taskID, answer)
		case actTaskCancel:
			return s.handleM13TaskCancelAction(ctx, ps, ownerID, taskID, answer)
		case actTaskViewResult:
			return s.handleM13TaskViewResultAction(ctx, actor, ps, ownerID, taskID, answer)
		default:
			answer("当前任务状态不支持此操作", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
	}

	// 4. Terminal draft states.
	switch curState {
	case store.TelegramSessionStateCancelled:
		answer("该会话已取消，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateExpired:
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	case store.TelegramSessionStateRestartInvalidated, store.TelegramSessionStateSuperseded:
		answer("会话已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// 5. Real-clock TTL check on draft states (selecting / preparing / awaiting_confirm).
	now := s.now()
	if !now.Before(expiresAt) || !now.Before(hardExpiresAt) {
		s.expireM13DraftSession(ctx, ps, curRev, now)
		answer("会话已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	if casInFlight {
		answer("面板正在更新，请稍候", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if editDeliveryUnknown {
		answer("上次面板更新结果未确认，为避免重复操作已锁定当前面板，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	cancelEscape := tok.Revision != curRev &&
		curRev > deliveredRev &&
		deliveredRev > 0 &&
		tok.Revision == deliveredRev &&
		(curState == store.TelegramSessionStateSelecting || curState == store.TelegramSessionStatePreparing || curState == store.TelegramSessionStateAwaitingConfirm) &&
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

	// Eligibility check for non-cancel draft actions.
	if action.Kind != actCancel {
		elig := s.authorizer.CheckTaskEligibility(ctx, actor.Identity, "", "", time.Time{})
		if !elig.Allowed || elig.OwnerID != ownerID {
			answer("当前主体授权或执行策略不满足条件，操作已拒绝", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
	}

	if action.Kind == actCancel {
		return s.executeM13CancelDraft(ctx, ps, curRev, answer)
	}
	if action.Kind == actConfirm {
		return s.executeM13ConfirmTransition(ctx, ps, curRev, answer)
	}
	if action.Kind == actConfirmPrev || action.Kind == actConfirmNext {
		return s.executeM13ConfirmPageTurn(ctx, ps, curRev, action.Kind == actConfirmNext, answer)
	}
	if action.Kind == actBack {
		return s.executeM13BackTransition(ctx, actor, ps, curRev, answer)
	}
	return s.executeM13SelectionAction(ctx, actor, ps, curRev, action, answer)
}

func (s *Service) expireM13DraftSession(ctx context.Context, ps *panelSession, expectedRev int64, now time.Time) {
	ps.mu.Lock()
	ps.clearDraftSensitiveInputsLocked()
	ps.mu.Unlock()
	s.expireSession(ctx, ps, expectedRev, now)
}

func (s *Service) executeM13CancelDraft(
	ctx context.Context,
	ps *panelSession,
	expectedRev int64,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.sendFailed || ps.casInFlight || ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("面板已更新，请重试", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	wasPreparing := ps.state == store.TelegramSessionStatePreparing
	if ps.m13PrepareCancel != nil {
		ps.m13PrepareCancel()
		ps.m13PrepareCancel = nil
	}
	ps.casInFlight = true
	ps.mu.Unlock()

	now := s.now()
	ps.persistMu.Lock()
	swapped, cur, err := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          store.TelegramSessionStateCancelled,
			DeliveryStatus: store.TelegramDeliveryPending,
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
	ps.state = store.TelegramSessionStateCancelled
	ps.rev = expectedRev + 1
	ps.casInFlight = false
	if wasPreparing {
		ps.m13LastErrorNote = "已中止来源读取与计划准备，未创建测速任务，未扣减额度。"
	} else {
		ps.m13LastErrorNote = "未提交测速任务，未扣减额度。"
	}
	ps.clearDraftSensitiveInputsLocked()
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	s.stats.sessionsCancelled.Add(1)
	s.sessions.removeActive(ps.id, false)
	answer("已取消当前测速会话", false)

	if renderErr == nil {
		if s.deliverPanelEdit(ps, editRev, newText, newMarkup) == store.TelegramDeliveryUnknown {
			return store.TelegramUpdateOutcomeDeliveryUnknown, true
		}
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func (s *Service) executeM13ConfirmPageTurn(
	ctx context.Context,
	ps *panelSession,
	expectedRev int64,
	next bool,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.casInFlight || ps.state != store.TelegramSessionStateAwaitingConfirm || ps.rev != expectedRev || ps.m13PreparedPlan == nil {
		ps.mu.Unlock()
		answer("确认面板已更新或已失效", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	totalUnits := len(ps.m13PreparedPlan.Preview().UnitPlans)
	totalPages := (totalUnits + confirmBackendsPerPage - 1) / confirmBackendsPerPage
	if totalPages < 1 {
		totalPages = 1
	}
	nextPage := ps.m13ConfirmPage
	if next {
		if nextPage+1 >= totalPages {
			ps.mu.Unlock()
			answer("已在最后一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage++
	} else {
		if nextPage <= 0 {
			ps.mu.Unlock()
			answer("已在第一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage--
	}
	ps.casInFlight = true
	now := s.now()
	nextExpires := clampExpiry(now.Add(s.cfg.ConfirmTTL), ps.hardExpiresAt)
	ps.mu.Unlock()

	ps.persistMu.Lock()
	swapped, _, err := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          store.TelegramSessionStateAwaitingConfirm,
			LogicalKeyHash: ps.m13ConfirmLogicalKey,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      nextExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if err != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		ps.mu.Unlock()
		answer("面板已更新，请操作最新面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.rev = expectedRev + 1
	ps.m13ConfirmPage = nextPage
	ps.expiresAt = nextExpires
	ps.casInFlight = false
	newText, newMarkup, rErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	answer("正在切换确认页明细…", false)
	if !s.recheckResultReadAuth(s.outboundCtx, ps.scope(), ps.actorIdentity(), ps.ownerID) {
		s.suppressPanelEdit(ps, editRev)
		return store.TelegramUpdateOutcomeCompleted, true
	}
	if rErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func (s *Service) executeM13BackTransition(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	expectedRev int64,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.casInFlight || ps.rev != expectedRev || len(ps.m13StepHistory) == 0 {
		ps.mu.Unlock()
		answer("当前无法返回上一步", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	prevStep := ps.m13StepHistory[len(ps.m13StepHistory)-1]
	newHistory := append([]m13StepKind(nil), ps.m13StepHistory[:len(ps.m13StepHistory)-1]...)
	newSel := cloneSelectionOverrides(ps.m13Selection)
	clearDownstreamSelection(&newSel, prevStep)
	rawCmd := ps.m13RawCommand
	replyCtx := cloneReplyContext(ps.m13ReplyCtx)
	ps.casInFlight = true
	ps.mu.Unlock()

	// Re-resolve cleanly with downstream selection cleared so old confirmation/snapshot is invalidated!
	plan := s.resolver.Resolve(ctx, command.ResolveInput{
		Actor:       actor.Identity,
		RawText:     rawCmd,
		Reply:       replyCtx,
		Selection:   newSel,
		BotUsername: s.BotUser().Username,
		Now:         time.Time{},
	})
	preview := plan.Preview()
	plan.ClearSensitive()

	items, itemErr := s.buildM13StepItems(ctx, actor, ps, prevStep, preview)
	if itemErr != nil {
		ps.mu.Lock()
		ps.casInFlight = false
		ps.mu.Unlock()
		answer("返回上一步失败，请重试", true)
		return "", false
	}

	now := s.now()
	nextExpires := clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)
	ps.persistMu.Lock()
	swapped, _, casErr := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          store.TelegramSessionStateSelecting,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      nextExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if casErr != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		ps.mu.Unlock()
		answer("面板已更新，请使用最新按钮", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.state = store.TelegramSessionStateSelecting
	ps.rev = expectedRev + 1
	ps.expiresAt = nextExpires
	ps.m13Selection = newSel
	ps.m13StepHistory = newHistory
	ps.m13Step = prevStep
	ps.m13StepItems = items
	ps.m13StepItemByKey = make(map[string]int, len(items))
	for i, it := range items {
		ps.m13StepItemByKey[it.Key] = i
	}
	ps.m13SelectedKeys = nil
	ps.m13LatestPreview = preview
	ps.m13LastErrorNote = ""
	if prevStep == m13StepOutputGuard {
		ps.m13OutputPrefAck = false
	}
	ps.m13ConfirmLogicalKey = ""
	ps.m13ConfirmPage = 0
	ps.releasePreparedPlanLocked()
	ps.page = 0
	ps.awaitingInput = ps.isDM && prevStep == m13StepSource
	ps.casInFlight = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	answer("已返回上一步（已清除旧下游选择与旧确认计划）", false)
	if !s.recheckResultReadAuth(s.outboundCtx, ps.scope(), ps.actorIdentity(), ps.ownerID) {
		s.suppressPanelEdit(ps, editRev)
		return store.TelegramUpdateOutcomeCompleted, true
	}
	if renderErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func clearDownstreamSelection(sel *command.SelectionOverrides, targetStep m13StepKind) {
	switch targetStep {
	case m13StepSource:
		sel.SourceKind = ""
		sel.SourceRef = ""
		sel.BackendIDs = nil
		sel.Checks = nil
		sel.Sort = ""
	case m13StepBackend:
		sel.BackendIDs = nil
		sel.Checks = nil
		sel.Sort = ""
	case m13StepChecks:
		sel.Checks = nil
		sel.Sort = ""
	case m13StepSort:
		sel.Sort = ""
	}
}

func cloneSelectionOverrides(in command.SelectionOverrides) command.SelectionOverrides {
	out := in
	if len(in.BackendIDs) > 0 {
		out.BackendIDs = append([]string(nil), in.BackendIDs...)
	}
	if len(in.Checks) > 0 {
		out.Checks = append([]string(nil), in.Checks...)
	}
	return out
}

func (s *Service) executeM13SelectionAction(
	ctx context.Context,
	actor ExtractedActor,
	ps *panelSession,
	expectedRev int64,
	action panelAction,
	answer func(msg string, rejected bool),
) (string, bool) {
	ps.mu.Lock()
	if ps.cleared || ps.casInFlight || ps.state != store.TelegramSessionStateSelecting || ps.rev != expectedRev {
		ps.mu.Unlock()
		answer("面板已更新，请操作最新面板", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	step := ps.m13Step
	now := s.now()
	nextExpires := clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)

	// Pure in-step actions (page turns, multi-select toggle, select-all, clear).
	advanceStep := false
	nextSel := cloneSelectionOverrides(ps.m13Selection)
	nextPage := ps.page
	nextSelected := append([]string(nil), ps.m13SelectedKeys...)
	ackOutput := ps.m13OutputPrefAck

	switch action.Kind {
	case actPrevPage:
		if ps.page <= 0 {
			ps.mu.Unlock()
			answer("已在第一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage = ps.page - 1

	case actNextPage:
		if ps.page+1 >= ps.m13TotalStepPagesLocked() {
			ps.mu.Unlock()
			answer("已在最后一页", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		nextPage = ps.page + 1

	case actClear:
		nextSelected = nil

	case actSelectAll:
		if step != m13StepBackend {
			ps.mu.Unlock()
			answer("当前步骤不支持本页全选", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		pageSize := ps.pageSize
		if pageSize <= 0 {
			pageSize = defaultPanelPageSize
		}
		start := ps.page * pageSize
		end := start + pageSize
		if end > len(ps.m13StepItems) {
			end = len(ps.m13StepItems)
		}
		already := make(map[string]bool, len(nextSelected))
		for _, k := range nextSelected {
			already[k] = true
		}
		addedCount := 0
		for i := start; i < end; i++ {
			it := ps.m13StepItems[i]
			if it.Disabled {
				continue // MUST skip runtime-unavailable/disabled backends!
			}
			if !already[it.Key] {
				nextSelected = append(nextSelected, it.Key)
				already[it.Key] = true
				addedCount++
			}
		}
		if addedCount == 0 {
			ps.mu.Unlock()
			answer("本页可用后端已全部选中（不可用项已自动跳过）", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}

	case actToggle:
		idx, ok := ps.m13StepItemByKey[action.ItemKey]
		if !ok || idx < 0 || idx >= len(ps.m13StepItems) {
			ps.mu.Unlock()
			answer("候选项不存在于当前会话", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		item := ps.m13StepItems[idx]
		if item.Disabled {
			ps.mu.Unlock()
			reason := item.DisabledReason
			if reason == "" {
				reason = "该候选项当前不可用"
			}
			answer(reason, true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		switch step {
		case m13StepSource:
			nextSel.SourceKind = item.Kind
			nextSel.SourceRef = item.Value
			advanceStep = true
		case m13StepSort:
			nextSel.Sort = item.Value
			advanceStep = true
		case m13StepChecks:
			if item.Kind == "preset" {
				nextSel.Checks = append([]string(nil), item.Values...)
				advanceStep = true
			} else {
				nextSelected = toggleKeyPreserveOrder(nextSelected, item.Key)
			}
		case m13StepBackend:
			nextSelected = toggleKeyPreserveOrder(nextSelected, item.Key)
		default:
			ps.mu.Unlock()
			answer("当前页面不支持该选择", true)
			return store.TelegramUpdateOutcomeRejected, true
		}

	case actReview:
		switch step {
		case m13StepBackend:
			var backendIDs []string
			for _, k := range ps.m13SelectedKeys {
				if idx, ok := ps.m13StepItemByKey[k]; ok && idx < len(ps.m13StepItems) && !ps.m13StepItems[idx].Disabled {
					backendIDs = append(backendIDs, ps.m13StepItems[idx].Value)
				}
			}
			if len(backendIDs) == 0 {
				ps.mu.Unlock()
				answer("请至少选择一个可用后端后再继续", true)
				return store.TelegramUpdateOutcomeRejected, true
			}
			nextSel.BackendIDs = backendIDs
			advanceStep = true
		case m13StepChecks:
			var checks []string
			for _, k := range ps.m13SelectedKeys {
				if idx, ok := ps.m13StepItemByKey[k]; ok && idx < len(ps.m13StepItems) && ps.m13StepItems[idx].Kind == "check" {
					checks = append(checks, ps.m13StepItems[idx].Value)
				}
			}
			if len(checks) == 0 {
				ps.mu.Unlock()
				answer("请至少选择一个可执行检测项", true)
				return store.TelegramUpdateOutcomeRejected, true
			}
			nextSel.Checks = checks
			advanceStep = true
		default:
			ps.mu.Unlock()
			answer("请先完成当前步骤选择", true)
			return store.TelegramUpdateOutcomeRejected, true
		}

	case actAckOutput:
		if step != m13StepOutputGuard {
			ps.mu.Unlock()
			answer("当前无需确认输出偏好", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		ackOutput = true
		advanceStep = true

	default:
		ps.mu.Unlock()
		answer("不支持的操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.casInFlight = true
	rawCmd := ps.m13RawCommand
	replyCtx := cloneReplyContext(ps.m13ReplyCtx)
	curHistory := append([]m13StepKind(nil), ps.m13StepHistory...)
	ps.mu.Unlock()

	// If not advancing step, just CAS-bump revision and redraw current step panel.
	if !advanceStep {
		ps.persistMu.Lock()
		swapped, cur, err := s.store.CompareAndSwapTelegramSessionReceipt(
			ctx, s.botKeyHash, ps.id, expectedRev,
			store.TelegramSessionReceipt{
				Revision:       expectedRev + 1,
				State:          store.TelegramSessionStateSelecting,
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
			answer("面板已更新，请使用最新按钮", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		ps.mu.Lock()
		ps.rev = expectedRev + 1
		ps.page = nextPage
		ps.m13SelectedKeys = nextSelected
		ps.expiresAt = nextExpires
		ps.m13LastErrorNote = ""
		ps.casInFlight = false
		newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
		editRev := ps.rev
		ps.mu.Unlock()

		answer("正在更新选择面板…", false)
		if !s.recheckResultReadAuth(s.outboundCtx, ps.scope(), ps.actorIdentity(), ps.ownerID) {
			s.suppressPanelEdit(ps, editRev)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		if renderErr == nil {
			s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		}
		return store.TelegramUpdateOutcomeCompleted, true
	}

	// Advancing step: re-resolve via M09 using the newly added SelectionOverrides!
	plan := s.resolver.Resolve(ctx, command.ResolveInput{
		Actor:       actor.Identity,
		RawText:     rawCmd,
		Reply:       replyCtx,
		Selection:   nextSel,
		BotUsername: s.BotUser().Username,
		Now:         time.Time{},
	})
	preview := plan.Preview()
	plan.ClearSensitive()

	if preview.Status == command.StatusBlocked || preview.Status == command.StatusUnsupported {
		ps.mu.Lock()
		ps.casInFlight = false
		ps.m13LastErrorNote = formatSanitizedPlanRejection(preview)
		ps.mu.Unlock()
		answer("当前选择被策略或能力阻断，请调整或重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	nextState := store.TelegramSessionStateSelecting
	nextStep := nextMissingStep(preview)
	if nextStep == m13StepOutputGuard && ackOutput {
		nextStep = m13StepNone
	}
	enterPrepare := preview.Status == command.StatusCandidateReady && len(preview.MissingItems) == 0 && nextStep == m13StepNone
	if enterPrepare {
		nextState = store.TelegramSessionStatePreparing
	}

	var nextItems []m13StepItem
	if !enterPrepare {
		var buildErr error
		nextItems, buildErr = s.buildM13StepItems(ctx, actor, ps, nextStep, preview)
		if buildErr != nil {
			ps.mu.Lock()
			ps.casInFlight = false
			ps.mu.Unlock()
			answer("加载下一步选项失败，请重试", true)
			return "", false
		}
	}

	ps.persistMu.Lock()
	swapped, cur, casErr := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          nextState,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      nextExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if casErr != nil || !swapped {
		ps.mu.Lock()
		ps.casInFlight = false
		if cur.State != "" {
			ps.state = cur.State
			ps.rev = cur.Revision
		}
		ps.mu.Unlock()
		answer("面板已更新，请使用最新按钮", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.state = nextState
	ps.rev = expectedRev + 1
	ps.expiresAt = nextExpires
	ps.m13Selection = nextSel
	ps.m13OutputPrefAck = ackOutput
	ps.m13StepHistory = append(curHistory, step)
	ps.m13Step = nextStep
	ps.m13StepItems = nextItems
	ps.m13StepItemByKey = make(map[string]int, len(nextItems))
	for i, it := range nextItems {
		ps.m13StepItemByKey[it.Key] = i
	}
	ps.m13SelectedKeys = nil
	ps.m13LatestPreview = preview
	ps.m13LastErrorNote = ""
	ps.page = 0
	ps.awaitingInput = ps.isDM && nextState == store.TelegramSessionStateSelecting && nextStep == m13StepSource
	ps.casInFlight = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	if enterPrepare {
		answer("将读取一次来源（不会开始测速）…", false)
	} else {
		answer("正在进入下一步…", false)
	}
	if !s.recheckResultReadAuth(s.outboundCtx, ps.scope(), ps.actorIdentity(), ps.ownerID) {
		if enterPrepare {
			s.expireM13DraftSession(s.outboundCtx, ps, editRev, s.now())
		} else {
			s.suppressPanelEdit(ps, editRev)
		}
		return store.TelegramUpdateOutcomeCompleted, true
	}

	if renderErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
	if enterPrepare {
		s.launchM13Prepare(ps, editRev)
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func toggleKeyPreserveOrder(list []string, key string) []string {
	out := make([]string, 0, len(list)+1)
	found := false
	for _, k := range list {
		if k == key {
			found = true
			continue
		}
		out = append(out, k)
	}
	if !found {
		out = append(out, key)
	}
	return out
}

// handleM13PendingSourceInput accepts an HTTPS URL or YAML Document sent in personal DM
// while an M13 session is explicitly awaiting source input on m13StepSource (§2.4, §3.1).
func (s *Service) handleM13PendingSourceInput(
	ctx context.Context,
	actor ExtractedActor,
	msg *Message,
	ps *panelSession,
) (string, bool, time.Duration) {
	now := s.now()
	ps.mu.Lock()
	if ps.cleared || ps.casInFlight || ps.editDeliveryUnknown ||
		ps.state != store.TelegramSessionStateSelecting || ps.m13Step != m13StepSource ||
		!now.Before(ps.expiresAt) || !now.Before(ps.hardExpiresAt) {
		ps.mu.Unlock()
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
	expectedRev := ps.rev
	nextSel := cloneSelectionOverrides(ps.m13Selection)
	replyCtx := cloneReplyContext(ps.m13ReplyCtx)
	replyDocs := make(map[string]Document, len(ps.m13ReplyDocs))
	for k, d := range ps.m13ReplyDocs {
		replyDocs[k] = d
	}
	rawCmd := ps.m13RawCommand
	curHistory := append([]m13StepKind(nil), ps.m13StepHistory...)
	ackOutput := ps.m13OutputPrefAck
	ps.mu.Unlock()

	if msg.Document != nil && strings.TrimSpace(msg.Document.FileID) != "" {
		attID := fmt.Sprintf("att#%d", len(replyCtx.Candidates))
		replyCtx.Present = true
		replyCtx.Candidates = append(replyCtx.Candidates, command.ReplyAttachment{
			ID:         attID,
			Kind:       "document",
			Filename:   msg.Document.FileName,
			SizeBytes:  msg.Document.FileSize,
			HasContent: true,
		})
		replyDocs[attID] = *msg.Document
		nextSel.SourceKind = "reply_candidate"
		nextSel.SourceRef = attID
	} else {
		trimmed := strings.TrimSpace(msg.Text)
		urls := ExtractReplyURLs(trimmed, msg.Entities)
		switch {
		case len(urls) == 1 && strings.HasPrefix(strings.ToLower(urls[0]), "https://"):
			nextSel.SourceKind = "https_url"
			nextSel.SourceRef = urls[0]
		case len(urls) > 1:
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"检测到多条链接，请仅发送单个 HTTPS 订阅链接或上传单个 YAML 文档。", nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		case len(urls) == 1:
			_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
				"仅允许安全的 HTTPS 订阅链接（禁止明文 HTTP），请重新发送。", nil, true, nil)
			return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
		default:
			// Treat single-token non-URL text as an owned private rule name candidate (verified live by M09!).
			if strings.ContainsAny(trimmed, " \t\r\n") {
				_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
					"请发送单个 HTTPS 订阅链接、上传 YAML 文档，或点击原面板中的来源按钮。", nil, true, nil)
				return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
			}
			nextSel.SourceKind = "private_rule"
			nextSel.SourceRef = trimmed
		}
	}

	plan := s.resolver.Resolve(ctx, command.ResolveInput{
		Actor:       actor.Identity,
		RawText:     rawCmd,
		Reply:       replyCtx,
		Selection:   nextSel,
		BotUsername: s.BotUser().Username,
		Now:         time.Time{},
	})
	preview := plan.Preview()
	plan.ClearSensitive()

	if preview.Status == command.StatusBlocked || preview.Status == command.StatusUnsupported ||
		stringSliceContains(preview.MissingItems, command.MissingSource) {
		_, sendErr, retryAfter := s.sendTextMessageWithRateLimitRetry(ctx, actor.Scope,
			formatSanitizedPlanRejection(preview), nil, true, nil)
		return s.classifySendOutcome(sendErr, store.TelegramUpdateOutcomeRejected, retryAfter)
	}

	nextState := store.TelegramSessionStateSelecting
	nextStep := nextMissingStep(preview)
	if nextStep == m13StepOutputGuard && ackOutput {
		nextStep = m13StepNone
	}
	enterPrepare := preview.Status == command.StatusCandidateReady && len(preview.MissingItems) == 0 && nextStep == m13StepNone
	if enterPrepare {
		nextState = store.TelegramSessionStatePreparing
	}

	var nextItems []m13StepItem
	if !enterPrepare {
		var buildErr error
		nextItems, buildErr = s.buildM13StepItems(ctx, actor, ps, nextStep, preview)
		if buildErr != nil {
			return "", false, 0
		}
	}

	nextExpires := clampExpiry(now.Add(s.cfg.SessionTTL), ps.hardExpiresAt)
	ps.persistMu.Lock()
	swapped, _, casErr := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          nextState,
			DeliveryStatus: store.TelegramDeliveryPending,
			ExpiresAt:      nextExpires,
			UpdatedAt:      now,
		},
	)
	ps.persistMu.Unlock()
	if casErr != nil || !swapped {
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}

	ps.mu.Lock()
	ps.state = nextState
	ps.rev = expectedRev + 1
	ps.expiresAt = nextExpires
	ps.m13ReplyCtx = replyCtx
	ps.m13ReplyDocs = replyDocs
	ps.m13Selection = nextSel
	ps.m13StepHistory = append(curHistory, m13StepSource)
	ps.m13Step = nextStep
	ps.m13StepItems = nextItems
	ps.m13StepItemByKey = make(map[string]int, len(nextItems))
	for i, it := range nextItems {
		ps.m13StepItemByKey[it.Key] = i
	}
	ps.m13SelectedKeys = nil
	ps.m13LatestPreview = preview
	ps.m13LastErrorNote = ""
	ps.page = 0
	ps.awaitingInput = false
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	if renderErr == nil {
		s.deliverPanelEdit(ps, editRev, newText, newMarkup)
	}
	if enterPrepare {
		s.launchM13Prepare(ps, editRev)
	}
	return store.TelegramUpdateOutcomeCompleted, true, 0
}

func (s *Service) executeM13ConfirmTransition(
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
	if ps.state == store.TelegramSessionStateConfirming || ps.casInFlight {
		ps.mu.Unlock()
		answer("任务提交处理中，请勿重复点击", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.state == store.TelegramSessionStateTaskActive || ps.state == store.TelegramSessionStateTaskTerminal {
		ps.mu.Unlock()
		answer("该测速计划已提交，请勿重复点击", true)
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
		s.expireM13DraftSession(ctx, ps, expectedRev, now)
		answer("确认页已过期，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if ps.m13PreparedPlan == nil || ps.m13PreparedPlan.IsCleared() || ps.m13PreparedPlan.Status() != command.StatusReady {
		ps.mu.Unlock()
		answer("已准备的执行计划已失效，请重新发送指令", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Atomically claim the single winner slot in memory and pin PreparedPlan against concurrent ClearSensitive!
	ps.casInFlight = true
	ps.state = store.TelegramSessionStateConfirming
	ps.m13PreparedActive++
	prepared := ps.m13PreparedPlan
	logicalKey := ps.m13ConfirmLogicalKey
	if logicalKey == "" {
		logicalKey = ComputeLogicalKeyHash(
			s.idemSecret, ps.botID, ps.ownerID,
			ps.chatID, ps.messageThreadID, ps.originMessageID,
			ps.id, expectedRev,
		)
	}
	actor := ps.actorIdentity()
	scope := ps.scope()
	ownerID := ps.ownerID
	ps.mu.Unlock()

	defer func() {
		ps.mu.Lock()
		ps.m13PreparedActive--
		if ps.m13PreparedActive == 0 && ps.m13PendingClearPrepared {
			ps.releasePreparedPlanLocked()
		}
		ps.mu.Unlock()
	}()

	// CAS 1: awaiting_confirm (expectedRev) -> confirming (expectedRev+1) persisting logicalKey BEFORE Admit!
	ps.persistMu.Lock()
	swapped1, cur1, err1 := s.store.CompareAndSwapTelegramSessionReceipt(
		ctx, s.botKeyHash, ps.id, expectedRev,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 1,
			State:          store.TelegramSessionStateConfirming,
			LogicalKeyHash: logicalKey,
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
		switch cur1.State {
		case store.TelegramSessionStateConfirming:
			answer("确认处理中，请勿重复点击", true)
		case store.TelegramSessionStateTaskActive, store.TelegramSessionStateTaskTerminal:
			answer("该计划已提交，请勿重复点击", true)
		case store.TelegramSessionStateCancelled:
			answer("该会话已取消", true)
		default:
			answer("按钮已过期（面板已更新），请操作最新面板", true)
		}
		return store.TelegramUpdateOutcomeRejected, true
	}

	ps.mu.Lock()
	ps.rev = expectedRev + 1
	ps.logicalKeyHash = logicalKey
	ps.mu.Unlock()

	// Answer promptly (<1s) with honest non-committal text right after winning CAS 1!
	answer("正在校验实时权限并提交测速任务…", false)

	if s.testBeforeAdmit != nil {
		s.testBeforeAdmit(ps.id)
	}

	abortConfirm := func(finalState, note string) (string, bool) {
		nowAbort := s.now()
		ps.persistMu.Lock()
		_, _, _ = s.store.CompareAndSwapTelegramSessionReceipt(
			s.outboundCtx, s.botKeyHash, ps.id, expectedRev+1,
			store.TelegramSessionReceipt{
				Revision:       expectedRev + 2,
				State:          finalState,
				LogicalKeyHash: logicalKey,
				DeliveryStatus: store.TelegramDeliveryPending,
				UpdatedAt:      nowAbort,
			},
		)
		ps.persistMu.Unlock()

		ps.mu.Lock()
		ps.rev = expectedRev + 2
		ps.state = finalState
		ps.casInFlight = false
		ps.m13LastErrorNote = note
		ps.clearDraftSensitiveInputsLocked()
		newText, newMarkup, rErr := ps.renderLocked(s.callbackSecret)
		editRev := ps.rev
		ps.mu.Unlock()

		s.sessions.removeActive(ps.id, false)
		if finalState == store.TelegramSessionStateCancelled {
			s.stats.sessionsCancelled.Add(1)
		} else if finalState == store.TelegramSessionStateExpired {
			s.stats.sessionsExpired.Add(1)
		}
		if rErr == nil {
			s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		}
		return store.TelegramUpdateOutcomeRejected, true
	}

	// Confirm-vs-Cancel pre-Admit gate: if Cancel arrived BEFORE Admit, abort cleanly with ZERO task created!
	ps.mu.Lock()
	cancelledBeforeAdmit := ps.m13CancelDuringConfirm || ps.cleared
	ps.mu.Unlock()
	if cancelledBeforeAdmit {
		return abortConfirm(store.TelegramSessionStateCancelled, "已在提交前取消，未创建测速任务，未扣减额度。")
	}

	if s.isShuttingDown() {
		return abortConfirm(store.TelegramSessionStateExpired, "服务正在关闭，未创建测速任务。")
	}

	// Live real-clock TTL check right before Admit.
	nowPreAdmit := s.now()
	if !nowPreAdmit.Before(ps.expiresAt) || !nowPreAdmit.Before(ps.hardExpiresAt) {
		return abortConfirm(store.TelegramSessionStateExpired, "确认页已超时，未创建测速任务，请重新发送指令。")
	}

	// Live zero-time M07 recheck right before Admit.
	if scope.IsGroup() && !s.cfg.IsGroupAllowed(scope.ChatID) {
		return abortConfirm(store.TelegramSessionStateExpired, "当前群组已关闭测试权限，未创建测速任务。")
	}
	subj, authErr := s.authorizer.ResolveSubject(s.outboundCtx, actor, time.Time{})
	if authErr != nil || !subj.Exists || !subj.EffectiveUse || subj.OwnerID != ownerID {
		return abortConfirm(store.TelegramSessionStateExpired, "提交前实时权限复核未通过（授权已撤销或到期），未创建测速任务。")
	}

	// Capture non-sensitive display metadata BEFORE Admit/ClearSensitive!
	pvBeforeAdmit := prepared.Preview()
	indexMap := prepared.IndexMap()
	snapshotRef := prepared.SnapshotID()
	sortMode, _ := command.ParseSort(pvBeforeAdmit.Sort.Effective)
	if sortMode.Mode == "" {
		sortMode.Mode = command.SortOrigin
	}

	// Call M11 Admitter.Admit with the EXACT SAME immutable PreparedPlan and EXACT SAME logicalKey!
	admitRes, admitErr := s.admitter.Admit(s.outboundCtx, command.AdmitPlanInput{
		Prepared:       prepared,
		Actor:          actor,
		IdempotencyKey: logicalKey,
		Now:            time.Time{},
	})
	if admitErr != nil {
		// Commit-unknown reconciliation (§3.2.6): look up by the EXACT SAME logical key, NEVER generate a new key!
		var writeErr *store.WriteError
		if errors.As(admitErr, &writeErr) && writeErr.CommitUnknown {
			if brief, found, lErr := s.admitter.LookupCommittedByKey(s.outboundCtx, ownerID, logicalKey); lErr == nil && found {
				admitRes = command.AdmitPlanResult{
					Replayed:  false,
					Task:      brief,
					UnitPlans: pvBeforeAdmit.UnitPlans,
				}
				admitErr = nil
			}
		}
	}
	if admitErr != nil {
		return abortConfirm(store.TelegramSessionStateExpired, formatAdmitErrorCN(admitErr, admitRes.Diagnostics))
	}

	// Admit succeeded! Immediately mark PreparedPlan to be wiped via ClearSensitive() on defer unpin.
	taskID := admitRes.Task.ID
	nextState := store.TelegramSessionStateTaskActive
	if admitRes.Task.Status.IsTerminal() {
		nextState = store.TelegramSessionStateTaskTerminal
	}

	ps.persistMu.Lock()
	_, _, _ = s.store.CompareAndSwapTelegramSessionReceipt(
		s.outboundCtx, s.botKeyHash, ps.id, expectedRev+1,
		store.TelegramSessionReceipt{
			Revision:       expectedRev + 2,
			State:          nextState,
			LogicalKeyHash: logicalKey,
			TaskID:         taskID,
			DeliveryStatus: store.TelegramDeliveryPending,
			UpdatedAt:      s.now(),
		},
	)
	ps.persistMu.Unlock()

	ps.mu.Lock()
	ps.rev = expectedRev + 2
	ps.state = nextState
	ps.casInFlight = false
	ps.m13TaskID = taskID
	ps.m13TaskReplay = admitRes.Replayed
	ps.m13TaskTerminal = admitRes.Task.Status.IsTerminal()
	ps.m13TaskSortMode = sortMode.Mode
	ps.m13TaskSnapshotRef = snapshotRef
	ps.m13TaskIndexMap = indexMap
	ps.m13TaskUnitPlans = append([]command.UnitPlanSummary(nil), admitRes.UnitPlans...)
	ps.m13TaskPlannedNodes = admitRes.TotalNodeUnits
	ps.m13TaskPlannedWork = admitRes.TotalWorkUnits
	ps.m13TaskRemoteQueues = make(map[string]string)
	// M13-R02: Immediately release all draft-phase sensitive inputs (raw command, reply
	// candidates, document file refs, selection overrides, candidate maps) now that the
	// immutable task is committed; PreparedPlan finishes releasing on defer when active=0.
	ps.clearDraftSensitiveInputsLocked()
	cancelAfterCommit := ps.m13CancelDuringConfirm
	if admitRes.Replayed {
		ps.m13LastErrorNote = fmt.Sprintf("命中本人历史任务 %s（重放新增 0 节点单元 / 0 工作单元，不自动重发结果）。", taskID)
	}
	newText, newMarkup, renderErr := ps.renderLocked(s.callbackSecret)
	editRev := ps.rev
	ps.mu.Unlock()

	if admitRes.Replayed {
		s.stats.tasksReplayed.Add(1)
	} else {
		s.stats.sessionsConfirmed.Add(1)
		s.stats.tasksAdmitted.Add(1)
	}

	// Confirm-vs-Cancel post-commit gate: if Cancel arrived while Admit was committing,
	// immediately invoke the shared Scheduler.CancelTask(ownerID, taskID)!
	if cancelAfterCommit {
		if _, cErr := s.scheduler.CancelTask(s.outboundCtx, ownerID, taskID); cErr == nil {
			s.stats.tasksCancelled.Add(1)
			ps.mu.Lock()
			ps.m13TaskCancelRequested = true
			ps.mu.Unlock()
		}
	}

	if renderErr == nil {
		// Note: even if this edit fails/is unknown, the task IS already committed in SQLite!
		// Never re-submit or alter task status on Telegram delivery errors (§3.4).
		if admitRes.Replayed {
			s.deliverPanelEdit(ps, editRev, newText, newMarkup)
		} else {
			// M13-R03 / M13-R05: For newly admitted tasks, perform one immediate panel edit attempt
			// WITHOUT spawning the generic M12 retry loop. Success updates ps.panelLastEditAt
			// (preventing back-to-back progress edits inside progress_min_interval), and explicit
			// 429 updates ps.panelRateLimitUntil so runTaskTracker / finalizeAndDeliverTask serve
			// as the SINGLE coordinated editor honoring the panel's rate-limit and suppression state.
			res := s.tryEditPanelOnce(ps, editRev, newText, newMarkup)
			if res.status == store.TelegramDeliverySent || res.status == store.TelegramDeliveryUnknown {
				s.syncSessionDeliveryIfCurrent(ps, editRev, res.status)
			}
		}
	}

	// Only launch automatic progress + terminal result tracker for NEWLY admitted tasks (NOT historical replays!).
	if !admitRes.Replayed {
		s.launchTaskTracker(ps, ownerID, taskID)
	}
	return store.TelegramUpdateOutcomeCompleted, true
}

func formatAdmitErrorCN(err error, diags []command.Diagnostic) string {
	var b strings.Builder
	switch {
	case errors.Is(err, store.ErrAuthExpired):
		b.WriteString("授权已过期，未创建测速任务，未扣减额度。")
	case errors.Is(err, store.ErrAuthDenied):
		b.WriteString("实时权限或策略校验未通过，未创建测速任务，未扣减额度。")
	case errors.Is(err, store.ErrQuotaExceeded):
		b.WriteString("今日节点单元或工作单元额度不足，未创建测速任务。")
	case errors.Is(err, store.ErrQueueFull):
		b.WriteString("当前待执行任务队列已满，请等待已有任务完成后再试。")
	case errors.Is(err, command.ErrPlanStale), errors.Is(err, store.ErrPlanStale):
		b.WriteString("所选后端配置、权限版本或私人规则在确认前已变更，旧计划已整单拒绝（未执行任何子集），请重新发起指令。")
	case errors.Is(err, scheduler.ErrBackendUnavailable), errors.Is(err, scheduler.ErrBackendUnknown), errors.Is(err, command.ErrUnitPlanRejected):
		b.WriteString("所选后端已禁用、不可用或配置冲突，已整单拒绝（未执行剩余子集），请重新选择后端。")
	case errors.Is(err, store.ErrIdempotencyConflict):
		b.WriteString("检测到同逻辑键的冲突请求，已拒绝重复提交。")
	default:
		b.WriteString("任务提交未通过校验，未创建测速任务。")
	}
	if len(diags) > 0 && diags[0].Message != "" {
		fmt.Fprintf(&b, "\n原因：%s", diags[0].Message)
	}
	return b.String()
}

func formatDispatchModeCN(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "sequential":
		return "严格串行"
	case "pipeline":
		return "错峰流水线"
	case "concurrent":
		return "多后端并发"
	default:
		return "错峰流水线"
	}
}

func formatSourceCategoryConfirmCN(cat string) string {
	switch cat {
	case "reply_document":
		return "回复文档"
	case "private_rule":
		return "本人私人规则（已脱敏）"
	case "https_url":
		return "HTTPS 订阅（已脱敏）"
	case "reply_https_url":
		return "回复 HTTPS 链接（已脱敏）"
	case "substore_alias":
		return "受控 Sub-Store 资源"
	default:
		return formatSourceCategoryCN(cat)
	}
}

func formatDownloadTargetKindCN(kind string) string {
	switch kind {
	case "backend_fixed_url":
		return "固定目标"
	case "speed_files_pool":
		return "文件池"
	case "dynamic_all":
		return "动态文件池"
	case "explicit_url", "backend_spec_url", "service_default":
		return "已批准目标"
	default:
		return "默认目标"
	}
}

func formatSortModeCN(mode string) string {
	switch command.SortMode(strings.TrimSpace(mode)) {
	case command.SortOrigin:
		return "订阅原序"
	case command.SortHTTPAsc:
		return "HTTP 延迟升序"
	case command.SortHTTPDesc:
		return "HTTP 延迟降序"
	case command.SortRTTAsc:
		return "RTT 延迟升序"
	case command.SortRTTDesc:
		return "RTT 延迟降序"
	case command.SortAvgSpeedAsc:
		return "均速升序"
	case command.SortAvgSpeedDesc:
		return "均速降序"
	case command.SortMaxSpeedAsc:
		return "峰值升序"
	case command.SortMaxSpeedDesc:
		return "峰值降序"
	default:
		if strings.TrimSpace(mode) == "" {
			return "订阅原序"
		}
		return mode
	}
}
