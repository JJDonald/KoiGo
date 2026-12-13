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

type batchSlot struct {
	updateID      int64
	done          bool
	safeToAdvance bool
	skipCursor    bool
	deduped       bool
}

type batchSlotResult struct {
	idx           int
	safeToAdvance bool
	retryAfter    time.Duration
}

// runPoller runs strictly ONE getUpdates long-polling loop per Bot instance.
// It never issues negative offsets, never discards backlog on startup, proactively
// switches to offset=0 after long idle periods before getUpdates (R05), deduplicates
// strictly on terminal update outcomes, dispatches handlers concurrently on a bounded
// worker pool, and advances the persisted cursor strictly along the durably settled
// contiguous prefix AFTER handler completion (R02).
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
	lastActivityAt := initialLastActivity
	if lastActivityAt.IsZero() {
		lastActivityAt = s.now()
	}
	backoff := time.Duration(0)

	pollTimeoutSec := int(s.cfg.PollTimeout / time.Second)
	if s.cfg.PollTimeout > 0 && pollTimeoutSec == 0 {
		pollTimeoutSec = 1
	}

	for {
		if pollCtx.Err() != nil || s.isShuttingDown() {
			return
		}

		// R05: Proactive long-idle check BEFORE issuing getUpdates so Telegram never
		// silently confirms/drops re-randomized low update_ids with a stale high offset.
		if !reanchoring && hasCursor && cursorOffset > 0 && s.now().Sub(lastActivityAt) >= s.longIdleThreshold {
			reanchoring = true
			s.logf("polling long-idle threshold reached; switching next getUpdates to offset=0 for re-anchor")
		}

		reqOffset := cursorOffset
		if reanchoring {
			reqOffset = 0
		}

		reqStart := time.Now()
		updates, err := s.client.GetUpdates(pollCtx, GetUpdatesParams{
			Offset:         reqOffset,
			Timeout:        pollTimeoutSec,
			AllowedUpdates: []string{"message", "callback_query"},
		})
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
				if !sleepContext(pollCtx, wait) {
					return
				}
				continue
			}
			// Transient network or 5xx error: bounded exponential backoff, never a busy loop.
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			s.logf("polling transient error (backoff=%s): %s", backoff, s.redactErr(err))
			if !sleepContext(pollCtx, backoff) {
				return
			}
			continue
		}

		if len(updates) == 0 {
			backoff = 0
			// Guard against tight CPU spinning if a non-blocking endpoint returns empty immediately.
			if time.Since(reqStart) < 5*time.Millisecond {
				if !sleepContext(pollCtx, 10*time.Millisecond) {
					return
				}
			}
			continue
		}

		// Step 1: Inspect existing update receipts and evaluate batch-level post-idle reset eligibility.
		// A batch qualifies for cursor reset ONLY when we have a positive cursor, every valid (>= 0)
		// update is strictly below preBatchOffset, AND none of them already has a receipt row.
		// Already-terminal updates are deduplicated immediately; non-terminal receipts (e.g. legacy
		// "accepted" or interrupted "in_flight") are NOT skipped and execute safely to terminal outcome.
		preBatchOffset := cursorOffset
		slots := make([]batchSlot, len(updates))
		needDispatch := make([]bool, len(updates))
		kinds := make([]string, len(updates))
		inBatchSeen := make(map[int64]bool, len(updates))

		batchIsPostIdleReset := hasCursor && preBatchOffset > 0
		validCount := 0
		batchHalted := false

		for i, upd := range updates {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}
			slots[i].updateID = upd.UpdateID
			if upd.UpdateID < 0 {
				slots[i].done = true
				slots[i].safeToAdvance = true
				slots[i].skipCursor = true
				continue
			}
			validCount++
			if inBatchSeen[upd.UpdateID] {
				slots[i].done = true
				slots[i].safeToAdvance = true
				slots[i].deduped = true
				batchIsPostIdleReset = false
				continue
			}
			inBatchSeen[upd.UpdateID] = true

			rec, found, gErr := s.store.GetTelegramUpdateReceipt(pollCtx, s.botKeyHash, upd.UpdateID)
			if gErr != nil {
				if pollCtx.Err() != nil || s.isShuttingDown() {
					return
				}
				s.logf("check update receipt failed; halting cursor advance: %s", s.redactErr(gErr))
				batchHalted = true
				break
			}
			if found || upd.UpdateID >= preBatchOffset {
				batchIsPostIdleReset = false
			}
			if found && store.IsTerminalTelegramUpdateOutcome(rec.Outcome) {
				slots[i].done = true
				slots[i].safeToAdvance = true
				slots[i].deduped = true
				continue
			}
			needDispatch[i] = true
			kinds[i] = classifyUpdateKind(upd)
		}
		if batchHalted {
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			if !sleepContext(pollCtx, backoff) {
				return
			}
			continue
		}
		if validCount == 0 {
			batchIsPostIdleReset = false
		}

		// Step 2: Dispatch non-terminal updates concurrently onto the bounded worker pool and commit
		// the persisted bot cursor strictly along the durably settled contiguous prefix (R02/R05).
		// Coalesce contiguous settled non-skip slots per sweep to minimize SQLite writes.
		batchDoneCh := make(chan batchSlotResult, len(updates))
		prefixIdx := 0
		pending := 0
		resetConsumed := false
		prefixSettledAny := false
		cursorPersisted := false
		var maxSlotRetryAfter time.Duration

		advancePrefix := func() bool {
			scanIdx := prefixIdx
			var (
				hasNonSkip    bool
				maxSettledID  int64
				anyNonDeduped bool
				hitHalt       bool
			)
			for scanIdx < len(slots) && slots[scanIdx].done {
				slot := slots[scanIdx]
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
				}
				scanIdx++
			}
			if hasNonSkip {
				allowReset := false
				if reanchoring && !resetConsumed {
					// R05: While reanchoring (after getUpdates(offset=0)), the stale high
					// cursorOffset is NOT a lower bound for the returned batch. The first
					// settled contiguous prefix of this batch (even if deduped) becomes the
					// new cursor anchor so low re-randomized batches never jump back to the
					// stale high offset and drop subsequent updates on Telegram.
					allowReset = true
				} else if batchIsPostIdleReset && !resetConsumed && anyNonDeduped {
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
							return false
						}
						s.logf("advance polling cursor failed; halting cursor advance: %s", s.redactErr(cErr))
						slots[prefixIdx].safeToAdvance = false
						batchHalted = true
						return true
					}
					if allowReset {
						resetConsumed = true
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
					cursorPersisted = true
				}
				prefixSettledAny = true
			}
			prefixIdx = scanIdx
			if hitHalt {
				batchHalted = true
			}
			return true
		}

		for i, upd := range updates {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}

			s.stats.updatesReceived.Add(1)
			if upd.UpdateID < 0 {
				s.stats.updatesIgnored.Add(1)
				if !advancePrefix() {
					return
				}
				continue
			}

			if slots[i].deduped {
				s.stats.updatesDeduped.Add(1)
				if !advancePrefix() {
					return
				}
				continue
			}

			if !needDispatch[i] {
				if !advancePrefix() {
					return
				}
				continue
			}

			kind := kinds[i]
			if kind != "message" && kind != "callback_query" {
				alreadyTerminal, rErr := s.store.UpsertTelegramUpdateReceiptOutcome(
					pollCtx,
					store.TelegramUpdateReceipt{
						BotKeyHash: s.botKeyHash,
						UpdateID:   upd.UpdateID,
						UpdateKind: kind,
						Outcome:    store.TelegramUpdateOutcomeIgnored,
						CreatedAt:  s.now(),
					},
				)
				if rErr != nil {
					if pollCtx.Err() != nil || s.isShuttingDown() {
						return
					}
					s.logf("record ignored update receipt failed; halting cursor advance: %s", s.redactErr(rErr))
					slots[i].done = true
					slots[i].safeToAdvance = false
					batchHalted = true
					break
				}
				if alreadyTerminal {
					s.stats.updatesDeduped.Add(1)
				} else {
					s.stats.updatesIgnored.Add(1)
				}
				slots[i].done = true
				slots[i].safeToAdvance = true
				if !advancePrefix() {
					return
				}
				continue
			}

			// Acquire a bounded worker slot while draining any already-completed batch slots
			// so the contiguous prefix advances promptly even on large batches.
			acquired := false
			for !acquired {
				select {
				case res := <-batchDoneCh:
					slots[res.idx].done = true
					slots[res.idx].safeToAdvance = res.safeToAdvance
					if res.retryAfter > maxSlotRetryAfter {
						maxSlotRetryAfter = res.retryAfter
					}
					pending--
					if !advancePrefix() {
						return
					}
				case s.workerSem <- struct{}{}:
					acquired = true
				case <-pollCtx.Done():
					return
				}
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
			pending++

			go func(slotIdx int, u Update, updKind string) {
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
				batchDoneCh <- batchSlotResult{idx: slotIdx, safeToAdvance: safe, retryAfter: retryAfter}
			}(i, upd, kind)
		}

		// Wait for all dispatched workers in this batch to finish and advance the contiguous prefix
		// as slots settle, exiting immediately on pollCtx cancellation (leaving unfinished head
		// slots unconfirmed in telegram_bot_cursors).
		for pending > 0 {
			select {
			case res := <-batchDoneCh:
				slots[res.idx].done = true
				slots[res.idx].safeToAdvance = res.safeToAdvance
				if res.retryAfter > maxSlotRetryAfter {
					maxSlotRetryAfter = res.retryAfter
				}
				pending--
				if !advancePrefix() {
					return
				}
			case <-pollCtx.Done():
				return
			}
		}
		if !advancePrefix() {
			return
		}

		if prefixSettledAny && (!reanchoring || cursorPersisted) {
			reanchoring = false
			lastActivityAt = s.now()
		}

		if batchHalted {
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			wait := backoff
			if maxSlotRetryAfter > wait {
				wait = maxSlotRetryAfter
			}
			if !sleepContext(pollCtx, wait) {
				return
			}
		} else {
			backoff = 0
		}
	}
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
