package telegram

import (
	"context"
	"errors"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	defaultRetryBaseDelay = 50 * time.Millisecond
	defaultRetryMaxDelay  = 2 * time.Second
	defaultRateLimitWait  = 1 * time.Second

	inFlightPeekMinDelay = 40 * time.Millisecond
	inFlightPeekMaxDelay = 80 * time.Millisecond
)

func classifyUpdateKind(u Update) string {
	switch {
	case u.Message != nil:
		return "message"
	case u.CallbackQuery != nil:
		return "callback_query"
	case u.EditedMessage != nil:
		return "edited_message"
	case u.ChannelPost != nil:
		return "channel_post"
	case u.EditedChannelPost != nil:
		return "edited_channel_post"
	default:
		return "unknown"
	}
}

type windowSlot struct {
	updateID          int64
	done              bool
	safeToAdvance     bool
	skipCursor        bool
	deduped           bool
	retryAfter        time.Duration
	fromReanchor      bool
	fromPostIdleReset bool
}

type windowSlotResult struct {
	slot          *windowSlot
	safeToAdvance bool
	retryAfter    time.Duration
}

type pollRPCResult struct {
	updates []Update
	err     error
}

// runPoller runs strictly ONE getUpdates long-polling loop per Bot instance.
// It never issues negative offsets, never discards backlog on startup, proactively
// switches to offset=0 after long idle periods before getUpdates (R05), deduplicates
// strictly on terminal update outcomes, maintains an ordered sliding window across
// polls so slow head updates (e.g. sendMessage 429 retry_after waits) never block
// subsequent cross-batch callbacks while workers are free (R06-B), and advances the
// persisted cursor strictly along the durably settled contiguous prefix AFTER handler
// completion (R02).
func (s *Service) runPoller(
	pollCtx context.Context,
	initialOffset int64,
	persistedCursorOffset int64,
	persistedLastUpdateID int64,
	initialHasCursor bool,
	initialReanchor bool,
	initialLastActivity time.Time,
) {
	defer func() {
		s.ready.Store(false)
		close(s.pollDone)
	}()

	cursorOffset := initialOffset
	if initialReanchor && persistedCursorOffset > 0 {
		cursorOffset = persistedCursorOffset
	}
	if cursorOffset < 0 {
		cursorOffset = 0
	}
	lastUpdateID := persistedLastUpdateID
	if lastUpdateID < 0 {
		lastUpdateID = 0
	}
	hasCursor := initialHasCursor
	reanchoring := initialReanchor
	postIdleResetPending := false
	lastActivityAt := initialLastActivity
	if lastActivityAt.IsZero() {
		lastActivityAt = s.now()
	}
	backoff := time.Duration(0)

	pollTimeoutSec := int(s.cfg.PollTimeout / time.Second)
	if s.cfg.PollTimeout > 0 && pollTimeoutSec == 0 {
		pollTimeoutSec = 1
	}

	maxWorkers := s.maxWorkers
	if maxWorkers <= 0 {
		maxWorkers = cap(s.workerSem)
	}
	if maxWorkers <= 0 {
		maxWorkers = defaultWorkerCount
	}

	window := make([]*windowSlot, 0, maxWorkers*4)
	tracked := make(map[int64]*windowSlot, maxWorkers*4)
	inFlightCount := 0
	slotDoneCh := make(chan windowSlotResult, maxWorkers*4+64)
	peekDelay := inFlightPeekMinDelay

	applyResult := func(res windowSlotResult) {
		res.slot.done = true
		res.slot.safeToAdvance = res.safeToAdvance
		res.slot.retryAfter = res.retryAfter
		if inFlightCount > 0 {
			inFlightCount--
		}
	}

	drainReadyCompletions := func() {
		for {
			select {
			case res := <-slotDoneCh:
				applyResult(res)
			default:
				return
			}
		}
	}

	advanceWindowPrefix := func() (advanced bool, headHalted bool, ok bool) {
		scanIdx := 0
		var (
			hasNonSkip           bool
			maxSettledID         int64
			anyNonDeduped        bool
			anyFromReanchor      bool
			anyFromPostIdleReset bool
			hitHalt              bool
		)
		for scanIdx < len(window) && window[scanIdx].done {
			slot := window[scanIdx]
			if !slot.safeToAdvance {
				hitHalt = true
				break
			}
			if !slot.skipCursor {
				if !hasNonSkip || slot.updateID > maxSettledID {
					maxSettledID = slot.updateID
				}
				hasNonSkip = true
				if !slot.deduped {
					anyNonDeduped = true
				}
				if slot.fromReanchor {
					anyFromReanchor = true
				}
				if slot.fromPostIdleReset {
					anyFromPostIdleReset = true
				}
			}
			scanIdx++
		}

		if hasNonSkip {
			allowReset := false
			if reanchoring && anyFromReanchor {
				// R05: While reanchoring (after getUpdates(offset=0)), the stale high
				// cursorOffset is NOT a lower bound for the returned batch. The first
				// settled contiguous prefix of this batch (even if deduped) becomes the
				// new cursor anchor so low re-randomized batches never jump back to the
				// stale high offset and drop subsequent updates on Telegram.
				allowReset = true
			} else if postIdleResetPending && anyFromPostIdleReset && anyNonDeduped {
				allowReset = true
			}
			if allowReset || !hasCursor || maxSettledID+1 > cursorOffset {
				if cErr := s.store.AdvanceTelegramBotCursor(
					pollCtx,
					s.botKeyHash,
					maxSettledID,
					maxSettledID+1,
					allowReset,
					s.now(),
				); cErr != nil {
					if pollCtx.Err() != nil || s.isShuttingDown() {
						return false, false, false
					}
					s.logf("advance polling cursor failed; halting cursor advance: %s", s.redactErr(cErr))
					window[0].safeToAdvance = false
					return false, true, true
				}
				if allowReset {
					if reanchoring && anyFromReanchor {
						reanchoring = false
					}
					if postIdleResetPending && anyFromPostIdleReset {
						postIdleResetPending = false
					}
					cursorOffset = maxSettledID + 1
					lastUpdateID = maxSettledID
				} else {
					if maxSettledID+1 > cursorOffset {
						cursorOffset = maxSettledID + 1
					}
					if maxSettledID > lastUpdateID {
						lastUpdateID = maxSettledID
					}
				}
				hasCursor = true
				advanced = true
			}
			lastActivityAt = s.now()
			backoff = 0
		}

		if scanIdx > 0 {
			for i := 0; i < scanIdx; i++ {
				slot := window[i]
				if !slot.skipCursor && tracked[slot.updateID] == slot {
					delete(tracked, slot.updateID)
				}
			}
			remaining := len(window) - scanIdx
			copy(window, window[scanIdx:])
			for i := remaining; i < len(window); i++ {
				window[i] = nil
			}
			window = window[:remaining]
			advanced = true
		}

		if len(window) == 0 {
			postIdleResetPending = false
		}

		return advanced, hitHalt, true
	}

	waitForAllInFlightOnHalt := func(initialRetryAfter time.Duration) (time.Duration, bool) {
		waitRetry := initialRetryAfter
		for inFlightCount > 0 {
			select {
			case res := <-slotDoneCh:
				applyResult(res)
				if res.retryAfter > waitRetry {
					waitRetry = res.retryAfter
				}
			case <-pollCtx.Done():
				return 0, false
			}
		}
		for i := range window {
			window[i] = nil
		}
		window = window[:0]
		tracked = make(map[int64]*windowSlot, maxWorkers*4)
		postIdleResetPending = false
		peekDelay = inFlightPeekMinDelay
		return waitRetry, true
	}

	sleepPollerBackoff := func(d time.Duration) bool {
		if d <= 0 {
			return pollCtx.Err() == nil && !s.isShuttingDown()
		}
		if len(window) == 0 {
			return sleepContext(pollCtx, d)
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		for {
			select {
			case res := <-slotDoneCh:
				applyResult(res)
				drainReadyCompletions()
				if _, _, cont := advanceWindowPrefix(); !cont {
					return false
				}
			case <-timer.C:
				return pollCtx.Err() == nil && !s.isShuttingDown()
			case <-pollCtx.Done():
				return false
			}
		}
	}

	fetchUpdates := func(reqOffset int64, isPeek bool) (updates []Update, err error, peekCancelled bool, headHalted bool, ok bool) {
		if !isPeek {
			u, e := s.client.GetUpdates(pollCtx, GetUpdatesParams{
				Offset:         reqOffset,
				Timeout:        pollTimeoutSec,
				AllowedUpdates: []string{"message", "callback_query"},
			})
			return u, e, false, false, true
		}

		// Single cancellable in-flight peek RPC (strictly joined before returning so
		// at most ONE GetUpdates call is ever active). Timeout=0 returns immediately on
		// real Telegram / strict-offset fakeapi; on blocking FIFO servers, cancelling
		// peekCtx wakes the RPC as soon as the window head advances, empties, or halts.
		peekCtx, peekCancel := context.WithCancel(pollCtx)
		resCh := make(chan pollRPCResult, 1)
		go func() {
			u, e := s.client.GetUpdates(peekCtx, GetUpdatesParams{
				Offset:         reqOffset,
				Timeout:        0,
				AllowedUpdates: []string{"message", "callback_query"},
			})
			resCh <- pollRPCResult{updates: u, err: e}
		}()

		var rpcRes pollRPCResult
		cancelledByProgress := false
		for {
			select {
			case rpcRes = <-resCh:
				peekCancel()
				goto donePeek
			case res := <-slotDoneCh:
				applyResult(res)
				drainReadyCompletions()
				advanced, halted, cont := advanceWindowPrefix()
				if !cont {
					peekCancel()
					<-resCh
					return nil, nil, false, false, false
				}
				if halted || len(window) == 0 || advanced {
					cancelledByProgress = true
					peekCancel()
					rpcRes = <-resCh
					goto donePeek
				}
			case <-pollCtx.Done():
				peekCancel()
				<-resCh
				return nil, nil, false, false, false
			}
		}

	donePeek:
		haltedNow := len(window) > 0 && window[0].done && !window[0].safeToAdvance
		if rpcRes.err == nil && len(rpcRes.updates) > 0 {
			return rpcRes.updates, nil, false, haltedNow, true
		}
		if cancelledByProgress && (rpcRes.err == nil || (peekCtx.Err() != nil && pollCtx.Err() == nil)) {
			return nil, nil, true, haltedNow, true
		}
		return rpcRes.updates, rpcRes.err, false, haltedNow, true
	}

	for {
		if pollCtx.Err() != nil || s.isShuttingDown() {
			return
		}

		// Step 1: Drain ready worker completions and commit any settled contiguous prefix.
		drainReadyCompletions()
		_, headHalted, ok := advanceWindowPrefix()
		if !ok {
			return
		}

		// Step 2: Handle a halted window head cleanly without advancing cursor past it.
		if headHalted {
			haltRetry := time.Duration(0)
			if len(window) > 0 {
				haltRetry = window[0].retryAfter
			}
			waitRetry, cont := waitForAllInFlightOnHalt(haltRetry)
			if !cont {
				return
			}
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			wait := backoff
			if waitRetry > wait {
				wait = waitRetry
			}
			if !sleepContext(pollCtx, wait) {
				return
			}
			continue
		}

		// Step 3: When an earlier update is still in flight in the sliding window:
		// - If all workers are busy, wait directly on worker completions (zero wasted polls).
		// - If at least one worker is free, wait up to peekDelay for completions first so
		//   normal fast batches drain with ZERO extra peek calls; if the head stays slow
		//   (e.g. sendMessage 429 retry_after), issue a single bounded peek GetUpdates at
		//   reqOffset <= window[0].updateID to pick up newly arrived cross-batch callbacks.
		if len(window) > 0 {
			if inFlightCount >= maxWorkers {
				select {
				case res := <-slotDoneCh:
					applyResult(res)
					continue
				case <-pollCtx.Done():
					return
				}
			}
			timer := time.NewTimer(peekDelay)
			select {
			case res := <-slotDoneCh:
				timer.Stop()
				applyResult(res)
				continue
			case <-timer.C:
			case <-pollCtx.Done():
				timer.Stop()
				return
			}
			drainReadyCompletions()
			_, headHalted, ok = advanceWindowPrefix()
			if !ok {
				return
			}
			if headHalted {
				continue
			}
		}

		// Step 4: R05 proactive long-idle check BEFORE issuing getUpdates (only when window is idle)
		// so Telegram never silently confirms/drops re-randomized low update_ids with a stale high offset.
		if !reanchoring && len(window) == 0 && hasCursor && cursorOffset > 0 && s.now().Sub(lastActivityAt) >= s.longIdleThreshold {
			reanchoring = true
			s.logf("polling long-idle threshold reached; switching next getUpdates to offset=0 for re-anchor")
		}

		reqOffset := cursorOffset
		if reanchoring {
			reqOffset = 0
		}

		isPeek := len(window) > 0
		reqStart := time.Now()
		updates, err, peekCancelled, postPeekHalted, ok := fetchUpdates(reqOffset, isPeek)
		if !ok {
			return
		}
		if (postPeekHalted || peekCancelled) && len(updates) == 0 {
			continue
		}
		if err != nil {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}
			// Fatal authentication (401) or competing poller conflict (409): stop immediately with zero retries.
			if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrPollingConflict) {
				s.ready.Store(false)
				s.logf("polling fatal error: %s", s.redactErr(err))
				s.reportFatalErr(err)
				return
			}
			// Rate limit (429): respect Telegram retry_after, cancellable immediately on ctx.
			if errors.Is(err, ErrRateLimited) {
				wait := extractRetryAfter(err)
				s.logf("polling rate limited; retrying after %s", wait)
				if !sleepPollerBackoff(wait) {
					return
				}
				continue
			}
			// Transient network or 5xx error: bounded exponential backoff, never a busy loop.
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			s.logf("polling transient error (backoff=%s): %s", backoff, s.redactErr(err))
			if !sleepPollerBackoff(backoff) {
				return
			}
			continue
		}

		if len(updates) == 0 {
			backoff = 0
			if len(window) > 0 {
				peekDelay = nextPeekDelay(peekDelay)
				continue
			}
			// Guard against tight CPU spinning if a non-blocking endpoint returns empty immediately.
			if time.Since(reqStart) < 5*time.Millisecond {
				if !sleepContext(pollCtx, 10*time.Millisecond) {
					return
				}
			}
			continue
		}

		// Step 5: Filter out updates already tracked in the active sliding window, inspect
		// SQLite update receipts for genuinely new updates, and evaluate post-idle reset eligibility.
		// A batch qualifies for non-reanchor cursor reset ONLY when window is empty, we have a
		// positive cursor, every valid (>= 0) update is strictly below preBatchOffset, AND none
		// of them already has a receipt row. Already-terminal updates are deduplicated immediately;
		// non-terminal receipts (e.g. legacy "accepted" or interrupted "in_flight") execute safely.
		preBatchOffset := cursorOffset
		windowWasEmpty := len(window) == 0
		batchFromReanchor := reanchoring
		batchIsPostIdleReset := !reanchoring && windowWasEmpty && hasCursor && preBatchOffset > 0

		type pendingBatchItem struct {
			upd          Update
			kind         string
			deduped      bool
			needDispatch bool
		}
		items := make([]pendingBatchItem, 0, len(updates))
		inBatchSeen := make(map[int64]bool, len(updates))
		validNewCount := 0
		batchInspectFailed := false

		for _, upd := range updates {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}
			if upd.UpdateID < 0 {
				s.stats.updatesReceived.Add(1)
				s.stats.updatesIgnored.Add(1)
				continue
			}
			if _, alreadyTracked := tracked[upd.UpdateID]; alreadyTracked {
				// Already tracked in the active sliding window (in-flight or settled behind head):
				// silently skip without re-dispatching or inflating dedup/received counters.
				continue
			}
			if inBatchSeen[upd.UpdateID] {
				s.stats.updatesReceived.Add(1)
				s.stats.updatesDeduped.Add(1)
				batchIsPostIdleReset = false
				continue
			}
			inBatchSeen[upd.UpdateID] = true
			validNewCount++

			rec, found, gErr := s.store.GetTelegramUpdateReceipt(pollCtx, s.botKeyHash, upd.UpdateID)
			if gErr != nil {
				if pollCtx.Err() != nil || s.isShuttingDown() {
					return
				}
				s.logf("check update receipt failed; halting cursor advance: %s", s.redactErr(gErr))
				batchInspectFailed = true
				break
			}
			if found || upd.UpdateID >= preBatchOffset {
				batchIsPostIdleReset = false
			}
			if found && store.IsTerminalTelegramUpdateOutcome(rec.Outcome) {
				items = append(items, pendingBatchItem{
					upd:     upd,
					deduped: true,
				})
				continue
			}
			items = append(items, pendingBatchItem{
				upd:          upd,
				kind:         classifyUpdateKind(upd),
				needDispatch: true,
			})
		}
		if batchInspectFailed {
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			if !sleepPollerBackoff(backoff) {
				return
			}
			continue
		}
		if validNewCount == 0 {
			if len(window) > 0 {
				peekDelay = nextPeekDelay(peekDelay)
			}
			continue
		}

		// At least one genuinely new update arrived: reset peek delay and transient backoff.
		peekDelay = inFlightPeekMinDelay
		backoff = 0
		if batchIsPostIdleReset {
			postIdleResetPending = true
		}

		// Step 6: Append genuinely new updates to the ordered sliding window and dispatch
		// non-terminal handlers concurrently onto the bounded worker pool.
		for _, item := range items {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}

			s.stats.updatesReceived.Add(1)
			slot := &windowSlot{
				updateID:          item.upd.UpdateID,
				fromReanchor:      batchFromReanchor,
				fromPostIdleReset: batchIsPostIdleReset,
			}
			window = append(window, slot)
			tracked[slot.updateID] = slot

			if item.deduped {
				slot.done = true
				slot.safeToAdvance = true
				slot.deduped = true
				s.stats.updatesDeduped.Add(1)
				continue
			}

			if !item.needDispatch {
				slot.done = true
				slot.safeToAdvance = true
				continue
			}

			if item.kind != "message" && item.kind != "callback_query" {
				alreadyTerminal, rErr := s.store.UpsertTelegramUpdateReceiptOutcome(
					pollCtx,
					store.TelegramUpdateReceipt{
						BotKeyHash: s.botKeyHash,
						UpdateID:   item.upd.UpdateID,
						UpdateKind: item.kind,
						Outcome:    store.TelegramUpdateOutcomeIgnored,
						CreatedAt:  s.now(),
					},
				)
				if rErr != nil {
					if pollCtx.Err() != nil || s.isShuttingDown() {
						return
					}
					s.logf("record ignored update receipt failed; halting cursor advance: %s", s.redactErr(rErr))
					slot.done = true
					slot.safeToAdvance = false
					break
				}
				if alreadyTerminal {
					s.stats.updatesDeduped.Add(1)
				} else {
					s.stats.updatesIgnored.Add(1)
				}
				slot.done = true
				slot.safeToAdvance = true
				continue
			}

			// Acquire a bounded worker slot while draining any already-completed window slots
			// so the contiguous prefix advances promptly even on large batches.
			acquired := false
			haltedWhileWaiting := false
			for !acquired {
				drainReadyCompletions()
				_, halted, cont := advanceWindowPrefix()
				if !cont {
					return
				}
				if halted {
					haltedWhileWaiting = true
					break
				}
				select {
				case res := <-slotDoneCh:
					applyResult(res)
				case s.workerSem <- struct{}{}:
					acquired = true
				case <-pollCtx.Done():
					return
				}
			}
			if haltedWhileWaiting {
				// Remove the undispatched trailing slot from window & tracked before Step 2 drains.
				if len(window) > 0 && window[len(window)-1] == slot {
					window[len(window)-1] = nil
					window = window[:len(window)-1]
				}
				if tracked[slot.updateID] == slot {
					delete(tracked, slot.updateID)
				}
				break
			}

			// Synchronize handlerWG.Add(1) against Shutdown's dispatchClosed barrier so
			// handlerWG.Add can never race with handlerWG.Wait even on a timed-out Shutdown.
			s.dispatchMu.Lock()
			if s.dispatchClosed || s.isShuttingDown() {
				s.dispatchMu.Unlock()
				<-s.workerSem
				return
			}
			s.handlerWG.Add(1)
			s.dispatchMu.Unlock()

			s.stats.updatesProcessed.Add(1)
			inFlightCount++

			go func(ws *windowSlot, u Update, updKind string) {
				defer s.handlerWG.Done()
				defer func() { <-s.workerSem }()

				outcome, safe, retryAfter := s.dispatchUpdate(u)
				if safe {
					if !store.IsTerminalTelegramUpdateOutcome(outcome) {
						outcome = store.TelegramUpdateOutcomeCompleted
					}
					if _, rErr := s.store.UpsertTelegramUpdateReceiptOutcome(
						s.outboundCtx,
						store.TelegramUpdateReceipt{
							BotKeyHash: s.botKeyHash,
							UpdateID:   u.UpdateID,
							UpdateKind: updKind,
							Outcome:    outcome,
							CreatedAt:  s.now(),
						},
					); rErr != nil {
						if !s.isShuttingDown() && !errors.Is(rErr, context.Canceled) {
							s.logf("record terminal update receipt failed; halting cursor advance: %s", s.redactErr(rErr))
						}
						safe = false
					}
				}
				slotDoneCh <- windowSlotResult{slot: ws, safeToAdvance: safe, retryAfter: retryAfter}
			}(slot, item.upd, item.kind)
		}
	}
}

func nextPeekDelay(current time.Duration) time.Duration {
	if current <= 0 {
		return inFlightPeekMinDelay
	}
	next := current * 2
	if next > inFlightPeekMaxDelay {
		return inFlightPeekMaxDelay
	}
	return next
}

func (s *Service) dispatchUpdate(u Update) (string, bool, time.Duration) {
	if s.testBeforeDispatch != nil {
		s.testBeforeDispatch(u)
	}
	switch {
	case u.CallbackQuery != nil:
		outcome, safe := s.handleCallbackQuery(s.outboundCtx, u.CallbackQuery)
		return outcome, safe, 0
	case u.Message != nil:
		if s.isShuttingDown() {
			return "", false, 0
		}
		return s.handleMessage(s.outboundCtx, u.Message)
	default:
		return store.TelegramUpdateOutcomeIgnored, true, 0
	}
}

func extractRetryAfter(err error) time.Duration {
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr != nil && apiErr.RetryAfter > 0 {
		return apiErr.RetryAfter
	}
	return defaultRateLimitWait
}

func nextBackoff(current, base, maxDelay time.Duration) time.Duration {
	if base <= 0 {
		base = defaultRetryBaseDelay
	}
	if maxDelay < base {
		maxDelay = base
	}
	if current <= 0 {
		return base
	}
	next := current * 2
	if next > maxDelay {
		return maxDelay
	}
	return next
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
