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

// runPoller runs strictly ONE getUpdates long-polling loop per Bot instance.
// It never issues negative offsets, never discards backlog on startup, deduplicates
// by (bot_key_hash, update_id), handles post-idle update_id re-randomization without
// regressing on duplicates, advances the cursor strictly through the durably receipted
// contiguous prefix, and dispatches handlers asynchronously on a bounded worker pool.
func (s *Service) runPoller(pollCtx context.Context, initialOffset int64, initialHasCursor bool) {
	defer func() {
		s.ready.Store(false)
		close(s.pollDone)
	}()

	offset := initialOffset
	if offset < 0 {
		offset = 0
	}
	hasCursor := initialHasCursor
	backoff := time.Duration(0)

	pollTimeoutSec := int(s.cfg.PollTimeout / time.Second)
	if s.cfg.PollTimeout > 0 && pollTimeoutSec == 0 {
		pollTimeoutSec = 1
	}

	for {
		if pollCtx.Err() != nil || s.isShuttingDown() {
			return
		}

		reqStart := time.Now()
		updates, err := s.client.GetUpdates(pollCtx, GetUpdatesParams{
			Offset:         offset,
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

		backoff = 0
		if len(updates) == 0 {
			// Guard against tight CPU spinning if a non-blocking endpoint returns empty immediately.
			if time.Since(reqStart) < 5*time.Millisecond {
				if !sleepContext(pollCtx, 10*time.Millisecond) {
					return
				}
			}
			continue
		}

		// Evaluate post-idle update_id re-randomization at the BATCH level against preBatchOffset.
		// A batch qualifies as a post-idle reset ONLY when we already have a positive cursor,
		// every valid (>= 0) update in the batch is strictly below preBatchOffset, AND none of
		// them already exists in telegram_update_receipts. This guarantees mixed or out-of-order
		// batches can never regress next_offset.
		preBatchOffset := offset
		seenFlags := make([]bool, len(updates))
		batchIsPostIdleReset := hasCursor && preBatchOffset > 0
		validCount := 0
		batchHalted := false
		for i, upd := range updates {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}
			if upd.UpdateID < 0 {
				continue
			}
			validCount++
			seen, seenErr := s.store.HasTelegramUpdateReceipt(pollCtx, s.botKeyHash, upd.UpdateID)
			if seenErr != nil {
				if pollCtx.Err() != nil || s.isShuttingDown() {
					return
				}
				s.logf("check update receipt failed; halting cursor advance: %s", s.redactErr(seenErr))
				batchHalted = true
				break
			}
			seenFlags[i] = seen
			if seen || upd.UpdateID >= preBatchOffset {
				batchIsPostIdleReset = false
			}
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

		resetConsumed := false
		for i, upd := range updates {
			if pollCtx.Err() != nil || s.isShuttingDown() {
				return
			}

			s.stats.updatesReceived.Add(1)
			if upd.UpdateID < 0 {
				s.stats.updatesIgnored.Add(1)
				continue
			}

			kind := classifyUpdateKind(upd)

			if seenFlags[i] {
				s.stats.updatesDeduped.Add(1)
				if upd.UpdateID+1 > offset {
					offset = upd.UpdateID + 1
				}
				hasCursor = true
				continue
			}

			// Allow cursor reset strictly on the first unseen update of a verified post-idle reset batch;
			// all subsequent items advance strictly monotonically.
			allowReset := batchIsPostIdleReset && !resetConsumed

			if kind != "message" && kind != "callback_query" {
				inserted, rErr := s.store.RecordTelegramUpdateAndAdvanceCursor(
					pollCtx,
					store.TelegramUpdateReceipt{
						BotKeyHash: s.botKeyHash,
						UpdateID:   upd.UpdateID,
						UpdateKind: kind,
						Outcome:    "ignored",
					},
					upd.UpdateID+1,
					allowReset,
				)
				if rErr != nil {
					if pollCtx.Err() != nil || s.isShuttingDown() {
						return
					}
					s.logf("record ignored update receipt failed; halting cursor advance: %s", s.redactErr(rErr))
					batchHalted = true
					break
				}
				if allowReset && inserted {
					resetConsumed = true
					offset = upd.UpdateID + 1
				} else if upd.UpdateID+1 > offset {
					offset = upd.UpdateID + 1
				}
				hasCursor = true
				if inserted {
					s.stats.updatesIgnored.Add(1)
				} else {
					s.stats.updatesDeduped.Add(1)
				}
				continue
			}

			// Acquire a bounded worker slot BEFORE durably recording the receipt and advancing offset.
			select {
			case s.workerSem <- struct{}{}:
			case <-pollCtx.Done():
				return
			}

			inserted, rErr := s.store.RecordTelegramUpdateAndAdvanceCursor(
				pollCtx,
				store.TelegramUpdateReceipt{
					BotKeyHash: s.botKeyHash,
					UpdateID:   upd.UpdateID,
					UpdateKind: kind,
					Outcome:    "accepted",
				},
				upd.UpdateID+1,
				allowReset,
			)
			if rErr != nil {
				<-s.workerSem
				if pollCtx.Err() != nil || s.isShuttingDown() {
					return
				}
				s.logf("record update receipt failed; halting cursor advance: %s", s.redactErr(rErr))
				batchHalted = true
				break
			}

			if allowReset && inserted {
				resetConsumed = true
				offset = upd.UpdateID + 1
			} else if upd.UpdateID+1 > offset {
				offset = upd.UpdateID + 1
			}
			hasCursor = true

			if !inserted {
				<-s.workerSem
				s.stats.updatesDeduped.Add(1)
				continue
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
			go func(u Update) {
				defer s.handlerWG.Done()
				defer func() { <-s.workerSem }()
				s.dispatchUpdate(u)
			}(upd)
		}

		if batchHalted {
			backoff = nextBackoff(backoff, s.retryBaseDelay, s.retryMaxDelay)
			if !sleepContext(pollCtx, backoff) {
				return
			}
		}
	}
}

func (s *Service) dispatchUpdate(u Update) {
	switch {
	case u.CallbackQuery != nil:
		s.handleCallbackQuery(s.outboundCtx, u.CallbackQuery)
	case u.Message != nil:
		if s.isShuttingDown() {
			return
		}
		s.handleMessage(s.outboundCtx, u.Message)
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
