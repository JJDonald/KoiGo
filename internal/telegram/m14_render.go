package telegram

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/render"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	m14PagerSessionTTL = 10 * time.Minute
	m14PagerActNext    = "pnext"
	m14PagerActClose   = "pclose"
)

// initM14Renderer initializes the strictly local, bounded M14 PNG renderer from formal config (§4.2).
// If resources_root is empty, missing, lacks a valid CJK font, or has a Latin-only font, it returns
// (nil, sanitizedReason) without failing Bot startup so runtime falls back cleanly to safe text.
func initM14Renderer(cfg config.ResolvedTelegramConfig, override *render.Renderer) (*render.Renderer, string) {
	if override != nil {
		if override.Ready() {
			return override, ""
		}
		return nil, "renderer_not_ready"
	}
	root := strings.TrimSpace(cfg.ResourcesRoot)
	if root == "" {
		return nil, "resources_root_not_configured"
	}
	rl := cfg.Policy.RenderLimits
	bundle, err := render.LoadFontBundle(render.FontConfig{
		ResourcesRoot: root,
		FontPath:      rl.FontPath,
		MonoFontPath:  rl.MonoFontPath,
	})
	if err != nil {
		switch {
		case errors.Is(err, render.ErrInsufficientCJKFont):
			return nil, "insufficient_cjk_glyphs"
		case errors.Is(err, render.ErrFontPathInvalid):
			return nil, "invalid_font_path"
		case errors.Is(err, render.ErrFontFileTooLarge):
			return nil, "font_file_too_large"
		case errors.Is(err, render.ErrFontNotFound):
			return nil, "no_valid_cjk_font"
		default:
			return nil, "font_load_failed"
		}
	}
	pool := render.NewPool(rl.MaxConcurrency)
	r, err := render.NewRenderer(bundle, pool)
	if err != nil {
		return nil, "renderer_init_failed"
	}
	return r, ""
}

// buildRenderOptions builds bounded M14 RenderOptions strictly from formal ServeConfig (or test override).
func (s *Service) buildRenderOptions() render.RenderOptions {
	if s.renderOptsOverride != nil {
		return *s.renderOptsOverride
	}
	rl := s.cfg.Policy.RenderLimits
	opts := render.DefaultRenderOptions()
	if rl.RowsPerPage > 0 {
		opts.RowsPerPage = rl.RowsPerPage
	}
	if rl.MaxPixelsPerPage > 0 {
		opts.MaxPixelsPerPage = rl.MaxPixelsPerPage
	}
	if rl.MaxEncodedBytes > 0 {
		opts.MaxEncodedBytes = rl.MaxEncodedBytes
		opts.RouteLimits.DocumentMaxBytes = rl.MaxEncodedBytes
	}
	if rl.PhotoMaxDimension > 0 {
		opts.RouteLimits.PhotoMaxDimension = rl.PhotoMaxDimension
	}
	return opts
}

// buildUnitResultView produces ONE read-only, sanitized, globally sorted presentation model shared
// identically between PNG rendering and safe text fallback (§4.1).
func (s *Service) buildUnitResultView(
	snap *store.TaskSnapshot,
	u store.UnitSnapshot,
	costSum *store.TaskCostSummary,
	up *command.UnitPlanSummary,
	sortMode command.SortMode,
	sortProven bool,
	provenOriginalByInput map[int]int,
) render.UnitResultView {
	speedUnit := s.renderSpeedUnit
	if speedUnit == "" {
		speedUnit = render.SpeedUnitDecimalMBps
	}
	loc := s.renderLocation
	if loc == nil {
		loc = time.UTC
	}
	return render.BuildUnitView(render.BuildUnitViewInput{
		Snapshot:              snap,
		Unit:                  u,
		BackendAlias:          u.BackendID,
		CostSummary:           costSum,
		UnitPlan:              up,
		SortMode:              sortMode,
		SortProven:            sortProven,
		ProvenOriginalByInput: provenOriginalByInput,
		SpeedUnit:             speedUnit,
		Location:              loc,
	})
}

// isDestinationBrokenError identifies explicit Telegram errors indicating the chat/user/topic
// destination is permanently unreachable (403 blocked/kicked, deleted chat, invalid/closed topic).
// Per A23: MUST stop delivery to this destination, NEVER reroute elsewhere, NEVER alter task status/quota.
func isDestinationBrokenError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrForbidden) {
		return true
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil || !apiErr.FromTelegramEnvelope || apiErr.Uncertain {
		return false
	}
	if apiErr.ErrorCode == 403 || apiErr.HTTPStatus == 403 {
		return true
	}
	desc := strings.ToLower(apiErr.Description)
	for _, needle := range []string{
		"chat not found",
		"user is deactivated",
		"bot was blocked",
		"bot was kicked",
		"chat_write_forbidden",
		"message thread not found",
		"topic_deleted",
		"topic_closed",
		"group chat was upgraded",
		"not enough rights",
	} {
		if strings.Contains(desc, needle) {
			return true
		}
	}
	return false
}

// deliverPNGPageWithRetry uploads one already-claimed PNG page via sendPhoto or sendDocument,
// enforcing live zero-time M07 auth before send and after every 429 wait, single explicit
// photo->document fallback (NEVER on unknown/403/deleted-chat/invalid-topic), and zero
// duplicate or text-fallback sends on unknown responses (§4.2, A23).
func (s *Service) deliverPNGPageWithRetry(
	ctx context.Context,
	scope ChatScope,
	actor access.VerifiedTelegramIdentity,
	ownerID string,
	taskID string,
	destHash string,
	backendID string,
	unitOrdinal int,
	seq int64,
	view render.UnitResultView,
	pg render.RenderedPage,
) (status string, destBroken bool) {
	recordStatus := func(st string, retryNotBefore time.Time) {
		_ = s.store.UpdateTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
			BotKeyHash:     s.botKeyHash,
			TaskID:         taskID,
			DestHash:       destHash,
			BackendID:      backendID,
			PageIndex:      pg.PageNum,
			RenderVersion:  m13TextRenderVersion,
			OwnerID:        ownerID,
			DeliveryStatus: st,
			LastSeq:        seq,
			RetryNotBefore: retryNotBefore,
			UpdatedAt:      s.now(),
		})
	}

	// Ensure PNG bytes are dropped cleanly once this function exits.
	pngBytes := pg.PNG
	defer func() {
		pngBytes = nil
	}()

	if s.mediaClient == nil || len(pngBytes) == 0 {
		recordStatus(store.TelegramDeliveryFailed, time.Time{})
		return store.TelegramDeliveryFailed, false
	}

	filename := render.SafeResultFilename(view.Mode, unitOrdinal, pg.PageNum)
	caption := render.FormatResultCaption(view, pg.PageNum, pg.TotalPages)
	route := pg.Route.Route
	if route != render.RoutePhoto && route != render.RouteDocument {
		route = render.RouteDocument
	}
	fellBackToDocument := false

	attemptUpload := func() error {
		if s.isShuttingDown() || ctx.Err() != nil {
			return errSendSuppressed
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			return errSendSuppressed
		}
		if route == render.RoutePhoto {
			_, err := s.mediaClient.SendPhoto(ctx, SendPhotoParams{
				ChatID:          scope.ChatID,
				MessageThreadID: scope.EffectiveThreadID(),
				Filename:        filename,
				Photo:           pngBytes,
				Caption:         caption,
				ProtectContent:  s.cfg.ProtectContent,
			})
			return err
		}
		_, err := s.mediaClient.SendDocument(ctx, SendDocumentParams{
			ChatID:          scope.ChatID,
			MessageThreadID: scope.EffectiveThreadID(),
			Filename:        filename,
			Document:        pngBytes,
			Caption:         caption,
			ProtectContent:  s.cfg.ProtectContent,
		})
		return err
	}

	var err error
	rlRetries := 0
	for {
		err = attemptUpload()
		if err == nil {
			if route == render.RoutePhoto {
				s.stats.mediaPhotosSent.Add(1)
			} else {
				s.stats.mediaDocumentsSent.Add(1)
			}
			s.stats.messagesSent.Add(1)
			s.stats.resultsDelivered.Add(1)
			recordStatus(store.TelegramDeliverySent, time.Time{})
			return store.TelegramDeliverySent, false
		}
		if errors.Is(err, errSendSuppressed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false
		}
		if isExplicitRateLimit(err) && rlRetries < m13MaxResultRetries {
			rlRetries++
			wait := extractRetryAfter(err)
			recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
			if !s.sleepRetryWait(ctx, wait) {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed, false
			}
			// Live zero-time M07 recheck AFTER 429 wait (A23)!
			if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed, false
			}
			continue
		}
		// Uncertain outcome (EOF / 502 / timeout / null / mismatched chat/msg):
		// STRICTLY record unknown; NEVER retry, NEVER switch photo<->document, NEVER send text fallback (A23)!
		if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
			recordStatus(store.TelegramDeliveryUnknown, time.Time{})
			return store.TelegramDeliveryUnknown, false
		}
		// Permanent destination error (403 blocked / deleted chat / invalid topic):
		// Record failed and stop sending further pages to this broken destination (NEVER reroute!).
		if isDestinationBrokenError(err) {
			recordStatus(store.TelegramDeliveryFailed, time.Time{})
			return store.TelegramDeliveryFailed, true
		}
		// Explicit Telegram rejection of sendPhoto (e.g. 400 PHOTO_INVALID_DIMENSIONS):
		// Fall back ONCE to sendDocument using the exact same lossless PNG bytes after live M07 recheck!
		if route == render.RoutePhoto && !fellBackToDocument && IsExplicitTelegramRejection(err) {
			fellBackToDocument = true
			route = render.RouteDocument
			continue
		}
		recordStatus(store.TelegramDeliveryFailed, time.Time{})
		return store.TelegramDeliveryFailed, false
	}
}

// deliverUnitResultDM delivers one backend unit's results in private DM (PNG when renderer & mediaClient
// are ready and the unit has displayable rows; safe text fallback otherwise).
// Any pages beyond *remainingAutoPages are returned in overflow (NEVER silently truncated per A23).
func (s *Service) deliverUnitResultDM(
	ctx context.Context,
	ownerID string,
	actor access.VerifiedTelegramIdentity,
	scope ChatScope,
	destHash string,
	snap *store.TaskSnapshot,
	u store.UnitSnapshot,
	unitOrdinal int,
	view render.UnitResultView,
	suppressRemaining func(backendID string, pageIndex int),
	remainingAutoPages *int,
) (suppressed bool, destBroken bool, overflow *resultPagerUnit) {
	renderOpts := s.buildRenderOptions()
	rowsPerPage := renderOpts.RowsPerPage
	if rowsPerPage <= 0 {
		rowsPerPage = render.DefaultRowsPerPage
	}

	// Empty or all-failed units NEVER generate a fake green PNG; fall back directly to safe text (§4.1, A22).
	canAttemptPNG := s.mediaClient != nil && s.renderer != nil && s.renderer.Ready() && view.HasDisplayableData
	if s.mediaClient != nil && view.HasDisplayableData && (s.renderer == nil || !s.renderer.Ready()) {
		s.stats.renderFallbacks.Add(1)
	}

	if canAttemptPNG {
		return s.deliverUnitPNGPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, renderOpts, suppressRemaining, remainingAutoPages)
	}
	return s.deliverUnitTextPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, rowsPerPage, suppressRemaining, remainingAutoPages)
}

func (s *Service) deliverUnitPNGPagesDM(
	ctx context.Context,
	ownerID string,
	actor access.VerifiedTelegramIdentity,
	scope ChatScope,
	destHash string,
	snap *store.TaskSnapshot,
	u store.UnitSnapshot,
	unitOrdinal int,
	view render.UnitResultView,
	opts render.RenderOptions,
	suppressRemaining func(backendID string, pageIndex int),
	remainingAutoPages *int,
) (suppressed bool, destBroken bool, overflow *resultPagerUnit) {
	maxBytes := opts.MaxEncodedBytes
	if maxBytes <= 0 {
		maxBytes = render.DefaultMaxEncodedBytes
	}
	if opts.RouteLimits.DocumentMaxBytes > 0 && opts.RouteLimits.DocumentMaxBytes < maxBytes {
		maxBytes = opts.RouteLimits.DocumentMaxBytes
	}

	curOpts := opts
	plans, planErr := render.PlanPagination(view, curOpts)
	if planErr != nil {
		// Pre-allocation pixel/dimension guard rejected PNG -> fall back cleanly to safe text (never fail task).
		s.stats.renderFallbacks.Add(1)
		return s.deliverUnitTextPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, curOpts.RowsPerPage, suppressRemaining, remainingAutoPages)
	}

	// If auto-delivery page budget is already exhausted, defer entire unit to owner on-demand pager (zero CPU wasted).
	if *remainingAutoPages <= 0 {
		return false, false, &resultPagerUnit{
			BackendID:   u.BackendID,
			UnitOrdinal: unitOrdinal,
			View:        view,
			IsPNG:       true,
			Plans:       plans,
			Opts:        curOpts,
			NextPageIdx: 0,
		}
	}

	for pIdx := 0; pIdx < len(plans); pIdx++ {
		if *remainingAutoPages <= 0 {
			return false, false, &resultPagerUnit{
				BackendID:   u.BackendID,
				UnitOrdinal: unitOrdinal,
				View:        view,
				IsPNG:       true,
				Plans:       plans,
				Opts:        curOpts,
				NextPageIdx: pIdx,
			}
		}

		pageNum := pIdx + 1
		if s.testBeforeResultPage != nil {
			s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
		}
		// Live zero-time M07 recheck BEFORE rendering!
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			suppressRemaining(u.BackendID, pageNum)
			return true, false, nil
		}

		// Render this page inside the dedicated bounded render pool.
		var rendered render.RenderedPage
		var rErr error
		renderFailedToText := false

		for {
			rendered, rErr = s.renderer.RenderPage(ctx, view, plans[pIdx], curOpts)
			if rErr != nil {
				if errors.Is(rErr, context.Canceled) || s.isShuttingDown() {
					suppressRemaining(u.BackendID, pageNum)
					return true, false, nil
				}
				renderFailedToText = true
				break
			}
			// Auto re-pagination if encoded PNG exceeds MaxEncodedBytes (A23)!
			if int64(rendered.ByteSize) > maxBytes || rendered.Route.NeedsRepagination {
				rendered.PNG = nil
				curRows := plans[pIdx].RowEnd - plans[pIdx].RowStart
				if pIdx == 0 && curRows > 1 {
					nextRows := curRows / 2
					if nextRows < 1 {
						nextRows = 1
					}
					curOpts.RowsPerPage = nextRows
					newPlans, npErr := render.PlanPagination(view, curOpts)
					if npErr == nil && len(newPlans) > 0 {
						plans = newPlans
						continue
					}
				}
				// Even 1 row exceeded byte cap (or mid-stream page overflowed): fall back cleanly to text slice for this page.
				renderFailedToText = true
				break
			}
			break
		}

		// Post-render test hook + LIVE ZERO-TIME M07 RECHECK (A23 "绘图后撤权")!
		if s.testAfterRenderPage != nil {
			s.testAfterRenderPage(snap.ID, u.BackendID, pageNum)
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			rendered.PNG = nil
			suppressRemaining(u.BackendID, pageNum)
			return true, false, nil
		}

		// Claim the single per-page delivery receipt BEFORE outbound upload (prevents duplicate sends!).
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
			rendered.PNG = nil
			s.logf("claim backend result delivery failed: %s", s.redactErr(pErr))
			return false, false, nil
		}
		if !claimedPage {
			rendered.PNG = nil
			continue
		}

		var st string
		var broken bool
		if renderFailedToText {
			s.stats.renderFallbacks.Add(1)
			pl := plans[pIdx]
			fallbackText := render.FormatUnitTextSlice(view, pl.PageNum, pl.TotalPages, pl.RowStart, pl.RowEnd, MaxMessageTextRunes)
			st, broken = s.sendTextPageDeliveryWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, fallbackText)
		} else {
			st, broken = s.deliverPNGPageWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, unitOrdinal, snap.Seq, view, rendered)
		}
		rendered.PNG = nil

		if st == store.TelegramDeliverySuppressed {
			return true, false, nil
		}
		if broken {
			return false, true, nil
		}
		if st == store.TelegramDeliverySent {
			*remainingAutoPages--
		}
	}
	return false, false, nil
}

func (s *Service) deliverUnitTextPagesDM(
	ctx context.Context,
	ownerID string,
	actor access.VerifiedTelegramIdentity,
	scope ChatScope,
	destHash string,
	snap *store.TaskSnapshot,
	u store.UnitSnapshot,
	unitOrdinal int,
	view render.UnitResultView,
	rowsPerPage int,
	suppressRemaining func(backendID string, pageIndex int),
	remainingAutoPages *int,
) (suppressed bool, destBroken bool, overflow *resultPagerUnit) {
	pages := render.FormatUnitTextPages(view, rowsPerPage, MaxMessageTextRunes)
	if *remainingAutoPages <= 0 {
		return false, false, &resultPagerUnit{
			BackendID:   u.BackendID,
			UnitOrdinal: unitOrdinal,
			View:        view,
			IsPNG:       false,
			TextPages:   pages,
			NextPageIdx: 0,
		}
	}

	for pIdx, pageText := range pages {
		if *remainingAutoPages <= 0 {
			return false, false, &resultPagerUnit{
				BackendID:   u.BackendID,
				UnitOrdinal: unitOrdinal,
				View:        view,
				IsPNG:       false,
				TextPages:   pages,
				NextPageIdx: pIdx,
			}
		}
		pageNum := pIdx + 1
		if s.testBeforeResultPage != nil {
			s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
		}
		// Live zero-time M07 recheck BEFORE EVERY SINGLE PAGE (§3.4, A21 "第二页前撤权")!
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			suppressRemaining(u.BackendID, pageNum)
			return true, false, nil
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
			return false, false, nil
		}
		if !claimedPage {
			continue
		}

		st, broken := s.sendTextPageDeliveryWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, pageText)
		if st == store.TelegramDeliverySuppressed {
			return true, false, nil
		}
		if broken {
			return false, true, nil
		}
		if st == store.TelegramDeliverySent {
			*remainingAutoPages--
		}
	}
	return false, false, nil
}

// sendTextPageDeliveryWithRetry sends one already-claimed text result page with live M07 auth,
// 429 retry + re-auth, unknown preservation, and broken-destination detection.
func (s *Service) sendTextPageDeliveryWithRetry(
	ctx context.Context,
	scope ChatScope,
	actor access.VerifiedTelegramIdentity,
	ownerID string,
	taskID string,
	destHash string,
	backendID string,
	pageIndex int,
	seq int64,
	text string,
) (status string, destBroken bool) {
	recordStatus := func(st string, retryNotBefore time.Time) {
		_ = s.store.UpdateTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
			BotKeyHash:     s.botKeyHash,
			TaskID:         taskID,
			DestHash:       destHash,
			BackendID:      backendID,
			PageIndex:      pageIndex,
			RenderVersion:  m13TextRenderVersion,
			OwnerID:        ownerID,
			DeliveryStatus: st,
			LastSeq:        seq,
			RetryNotBefore: retryNotBefore,
			UpdatedAt:      s.now(),
		})
	}

	attemptSend := func() error {
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			return errSendSuppressed
		}
		_, err := s.sendTextMessage(ctx, scope, text, nil, false)
		return err
	}

	err := attemptSend()
	for retry := 0; err != nil && isExplicitRateLimit(err) && retry < m13MaxResultRetries; retry++ {
		wait := extractRetryAfter(err)
		recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
		if !s.sleepRetryWait(ctx, wait) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false
		}
		err = attemptSend()
	}

	if err == nil {
		recordStatus(store.TelegramDeliverySent, time.Time{})
		s.stats.resultsDelivered.Add(1)
		return store.TelegramDeliverySent, false
	}
	if errors.Is(err, errSendSuppressed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
		recordStatus(store.TelegramDeliverySuppressed, time.Time{})
		s.stats.resultsSuppressed.Add(1)
		return store.TelegramDeliverySuppressed, false
	}
	if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
		recordStatus(store.TelegramDeliveryUnknown, time.Time{})
		return store.TelegramDeliveryUnknown, false
	}
	recordStatus(store.TelegramDeliveryFailed, time.Time{})
	return store.TelegramDeliveryFailed, isDestinationBrokenError(err)
}

// ---------------------------------------------------------------------------
// On-demand owner pagination panel when total pages > max_pages_per_task (A23)
// ---------------------------------------------------------------------------

type resultPagerUnit struct {
	BackendID   string
	UnitOrdinal int
	View        render.UnitResultView
	IsPNG       bool
	Plans       []render.PagePlan
	Opts        render.RenderOptions
	TextPages   []string
	NextPageIdx int
}

func (u *resultPagerUnit) totalPages() int {
	if u.IsPNG {
		return len(u.Plans)
	}
	return len(u.TextPages)
}

func (u *resultPagerUnit) remainingPages() int {
	rem := u.totalPages() - u.NextPageIdx
	if rem < 0 {
		return 0
	}
	return rem
}

type resultPager struct {
	id              string
	botID           int64
	ownerID         string
	ownerUID        int64
	chatID          int64
	messageThreadID int64
	panelMessageID  int64
	taskID          string
	seq             int64
	autoLimit       int
	createdAt       time.Time
	expiresAt       time.Time

	opMu sync.Mutex // serializes page loads & panel edits so double-clicks never double-send
	mu   sync.Mutex

	deliveredRev int64
	closed       bool
	units        []*resultPagerUnit
	curUnitIdx   int
}

type resultPagerManager struct {
	mu     sync.RWMutex
	pagers map[string]*resultPager
}

func newResultPagerManager() *resultPagerManager {
	return &resultPagerManager{
		pagers: make(map[string]*resultPager),
	}
}

func (m *resultPagerManager) put(rp *resultPager) {
	m.mu.Lock()
	m.pagers[rp.id] = rp
	m.mu.Unlock()
}

func (m *resultPagerManager) get(id string) *resultPager {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pagers[id]
}

func (m *resultPagerManager) remove(id string) {
	m.mu.Lock()
	delete(m.pagers, id)
	m.mu.Unlock()
}

func (m *resultPagerManager) clearAll() {
	m.mu.Lock()
	m.pagers = make(map[string]*resultPager)
	m.mu.Unlock()
}

func (rp *resultPager) totalRemainingLocked() int {
	total := 0
	for i := rp.curUnitIdx; i < len(rp.units); i++ {
		total += rp.units[i].remainingPages()
	}
	return total
}

func (rp *resultPager) peekNextLocked() (*resultPagerUnit, int, int, bool) {
	for rp.curUnitIdx < len(rp.units) {
		u := rp.units[rp.curUnitIdx]
		if u.NextPageIdx < u.totalPages() {
			return u, u.NextPageIdx, u.totalPages(), true
		}
		rp.curUnitIdx++
	}
	return nil, 0, 0, false
}

func (s *Service) buildResultPagerView(rp *resultPager, rev int64) (string, *InlineKeyboardMarkup, error) {
	rp.mu.Lock()
	closed := rp.closed
	rem := rp.totalRemainingLocked()
	nextU, nextIdx, nextTotal, hasNext := rp.peekNextLocked()
	taskID := rp.taskID
	autoLimit := rp.autoLimit
	rp.mu.Unlock()

	if closed {
		return fmt.Sprintf("【结果分页已关闭】任务 %s\n如需重新查看完整结果，请私聊发送 /status（不会重新测速）。", taskID), nil, nil
	}
	if !hasNext || rem <= 0 {
		return fmt.Sprintf("【结果分页已全部加载完成】任务 %s\n所有剩余页面已按需发送完毕（未重新测速）。", taskID), nil, nil
	}

	nextData, err := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
		SessionID: rp.id,
		Revision:  rev,
		Action:    m14PagerActNext,
	})
	if err != nil {
		return "", nil, err
	}
	closeData, err := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
		SessionID: rp.id,
		Revision:  rev,
		Action:    m14PagerActClose,
	})
	if err != nil {
		return "", nil, err
	}

	text := fmt.Sprintf(
		"【结果分页提示】任务 %s\n结果总页数超过单次自动发送上限（%d 页），剩余 %d 页未静默截断，均已完整保留。\n下一待加载：%s 第 %d/%d 页（仅发起人本人可按需翻页，不会重新测速或扣费）。",
		taskID, autoLimit, rem, nextU.View.BackendAlias, nextIdx+1, nextTotal,
	)
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: fmt.Sprintf("加载下一页 (%s %d/%d)", nextU.View.BackendAlias, nextIdx+1, nextTotal), CallbackData: nextData},
			},
			{
				{Text: "关闭分页提示", CallbackData: closeData},
			},
		},
	}
	return truncateRunes(text, MaxMessageTextRunes), markup, nil
}

func (s *Service) sendResultOverflowPager(
	ctx context.Context,
	ownerID string,
	actor access.VerifiedTelegramIdentity,
	scope ChatScope,
	snap *store.TaskSnapshot,
	autoLimit int,
	overflowUnits []*resultPagerUnit,
) {
	if len(overflowUnits) == 0 || !actor.IsPrivateDM() || s.resultPagers == nil {
		return
	}
	if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
		return
	}
	idTok, err := generateRandomToken(sessionIDRandomBytes)
	if err != nil {
		return
	}
	now := s.now()
	rp := &resultPager{
		id:              "pg_" + idTok[:12],
		botID:           s.botID,
		ownerID:         ownerID,
		ownerUID:        actor.UserID,
		chatID:          scope.ChatID,
		messageThreadID: scope.EffectiveThreadID(),
		taskID:          snap.ID,
		seq:             snap.Seq,
		autoLimit:       autoLimit,
		createdAt:       now,
		expiresAt:       now.Add(m14PagerSessionTTL),
		deliveredRev:    1,
		units:           overflowUnits,
	}
	text, markup, vErr := s.buildResultPagerView(rp, 1)
	if vErr != nil {
		return
	}

	recheck := func(rc context.Context) bool {
		return actor.IsPrivateDM() && s.recheckResultReadAuth(rc, scope, actor, ownerID)
	}
	sendScope := scope
	sendScope.MessageID = 0
	sentMsg, sendErr, _ := s.sendDynamicTextMessageWithRateLimitRetry(ctx, sendScope, false, recheck, func(context.Context, int) (dynamicSendPayload, error) {
		return dynamicSendPayload{Text: text, Markup: markup}, nil
	})
	if sendErr == nil && sentMsg.MessageID > 0 {
		rp.panelMessageID = sentMsg.MessageID
		s.resultPagers.put(rp)
	}
}

func (s *Service) handleResultPagerCallback(
	ctx context.Context,
	actor ExtractedActor,
	rp *resultPager,
	tok CallbackToken,
	answer func(msg string, rejected bool),
) (string, bool) {
	if !actor.Identity.IsPrivateDM() {
		answer("仅允许本人在原私聊内翻页查看结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if rp.ownerUID != actor.Identity.UserID || rp.chatID != actor.Scope.ChatID ||
		rp.messageThreadID != actor.Scope.EffectiveThreadID() ||
		(rp.panelMessageID > 0 && rp.panelMessageID != actor.Scope.MessageID) {
		answer("仅发起人本人可在原私聊翻页查看", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if !s.now().Before(rp.expiresAt) {
		s.resultPagers.remove(rp.id)
		answer("分页入口已过期，请发送 /status 重新查看已持久化结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	// Live zero-time M07 recheck BEFORE answerCallbackQuery!
	if !s.recheckResultReadAuth(ctx, actor.Scope, actor.Identity, rp.ownerID) {
		answer("当前权限已失效，拒绝读取后续结果页", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	rp.opMu.Lock()
	defer rp.opMu.Unlock()

	rp.mu.Lock()
	if rp.closed {
		rp.mu.Unlock()
		answer("该分页提示已关闭", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if tok.Revision != rp.deliveredRev {
		rp.mu.Unlock()
		answer("按钮已过期，请点击最新分页按钮", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	rp.mu.Unlock()

	switch tok.Action {
	case m14PagerActClose:
		answer("已关闭分页提示", false)
		if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.mu.Lock()
		rp.closed = true
		nextRev := rp.deliveredRev + 1
		rp.deliveredRev = nextRev
		rp.mu.Unlock()
		s.resultPagers.remove(rp.id)
		closedText, _, _ := s.buildResultPagerView(rp, nextRev)
		_, _ = s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
			ChatID:    rp.chatID,
			MessageID: rp.panelMessageID,
			Text:      closedText,
		})
		return store.TelegramUpdateOutcomeCompleted, true

	case m14PagerActNext:
		rp.mu.Lock()
		nextU, pageIdx, _, hasNext := rp.peekNextLocked()
		rp.mu.Unlock()
		if !hasNext || nextU == nil {
			answer("已无更多结果页", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		answer("正在按需加载下一页结果（不重新测速）…", false)

		// Live zero-time M07 recheck AFTER answerCallbackQuery completes!
		if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
			return store.TelegramUpdateOutcomeCompleted, true
		}

		pageNum := pageIdx + 1
		pagerDestHash := s.computeResultDestHash(actor.Scope, rp.panelMessageID, "pager")

		var deliveredStatus string
		var broken bool
		if nextU.IsPNG && s.mediaClient != nil && s.renderer != nil && s.renderer.Ready() {
			pl := nextU.Plans[pageIdx]
			pg, rErr := s.renderer.RenderPage(s.outboundCtx, nextU.View, pl, nextU.Opts)
			// Live zero-time M07 recheck AFTER render!
			if s.testAfterRenderPage != nil {
				s.testAfterRenderPage(rp.taskID, nextU.BackendID, pageNum)
			}
			if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				pg.PNG = nil
				return store.TelegramUpdateOutcomeCompleted, true
			}
			claimed, _, cErr := s.store.TryClaimTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
				BotKeyHash:     s.botKeyHash,
				TaskID:         rp.taskID,
				DestHash:       pagerDestHash,
				BackendID:      nextU.BackendID,
				PageIndex:      pageNum,
				RenderVersion:  m13TextRenderVersion,
				OwnerID:        rp.ownerID,
				DeliveryStatus: store.TelegramDeliveryPending,
				LastSeq:        rp.seq,
				UpdatedAt:      s.now(),
			}, false)
			if cErr != nil || !claimed {
				pg.PNG = nil
				return store.TelegramUpdateOutcomeCompleted, true
			}
			if rErr != nil {
				s.stats.renderFallbacks.Add(1)
				txt := render.FormatUnitTextSlice(nextU.View, pl.PageNum, pl.TotalPages, pl.RowStart, pl.RowEnd, MaxMessageTextRunes)
				deliveredStatus, broken = s.sendTextPageDeliveryWithRetry(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, nextU.BackendID, pageNum, rp.seq, txt)
			} else {
				deliveredStatus, broken = s.deliverPNGPageWithRetry(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, nextU.BackendID, nextU.UnitOrdinal, rp.seq, nextU.View, pg)
			}
			pg.PNG = nil
		} else {
			claimed, _, cErr := s.store.TryClaimTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
				BotKeyHash:     s.botKeyHash,
				TaskID:         rp.taskID,
				DestHash:       pagerDestHash,
				BackendID:      nextU.BackendID,
				PageIndex:      pageNum,
				RenderVersion:  m13TextRenderVersion,
				OwnerID:        rp.ownerID,
				DeliveryStatus: store.TelegramDeliveryPending,
				LastSeq:        rp.seq,
				UpdatedAt:      s.now(),
			}, false)
			if cErr != nil || !claimed {
				return store.TelegramUpdateOutcomeCompleted, true
			}
			var txt string
			if pageIdx < len(nextU.TextPages) {
				txt = nextU.TextPages[pageIdx]
			} else if pageIdx < len(nextU.Plans) {
				pl := nextU.Plans[pageIdx]
				txt = render.FormatUnitTextSlice(nextU.View, pl.PageNum, pl.TotalPages, pl.RowStart, pl.RowEnd, MaxMessageTextRunes)
			}
			deliveredStatus, broken = s.sendTextPageDeliveryWithRetry(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, nextU.BackendID, pageNum, rp.seq, txt)
		}

		if deliveredStatus == store.TelegramDeliverySuppressed || broken {
			return store.TelegramUpdateOutcomeCompleted, true
		}

		// Advance pager cursor on sent OR unknown (never retry an unknown upload!).
		// M13-R06 discipline: only promote deliveredRev when EditMessageText succeeds so a failed
		// or rate-limited edit never leaves the user with expired buttons!
		if deliveredStatus == store.TelegramDeliverySent || deliveredStatus == store.TelegramDeliveryUnknown {
			rp.mu.Lock()
			nextU.NextPageIdx++
			candidateRev := rp.deliveredRev + 1
			done := rp.totalRemainingLocked() <= 0
			rp.mu.Unlock()

			if done {
				s.resultPagers.remove(rp.id)
			}
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				newText, newMarkup, vErr := s.buildResultPagerView(rp, candidateRev)
				if vErr == nil {
					edited, eErr := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
						ChatID:      rp.chatID,
						MessageID:   rp.panelMessageID,
						Text:        newText,
						ReplyMarkup: newMarkup,
					})
					if eErr == nil && edited.MessageID == rp.panelMessageID {
						s.stats.messagesEdited.Add(1)
						rp.mu.Lock()
						rp.deliveredRev = candidateRev
						rp.mu.Unlock()
					}
				}
			}
		}
		return store.TelegramUpdateOutcomeCompleted, true

	default:
		answer("不支持的分页操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
}
