package telegram

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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

func effectiveMaxEncodedBytes(opts render.RenderOptions) int64 {
	maxBytes := opts.MaxEncodedBytes
	if maxBytes <= 0 {
		maxBytes = render.DefaultMaxEncodedBytes
	}
	if opts.RouteLimits.DocumentMaxBytes > 0 && opts.RouteLimits.DocumentMaxBytes < maxBytes {
		maxBytes = opts.RouteLimits.DocumentMaxBytes
	}
	return maxBytes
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

// isExplicitPhotoFormatRejection reports whether err is a definitive Telegram 400 Bad Request
// rejecting the photo payload/dimensions/size (and NEVER a 429 rate limit, 403/401/404/409,
// broken chat/topic destination, or uncertain transport/5xx error — M14-R02).
func isExplicitPhotoFormatRejection(err error) bool {
	if err == nil || isExplicitRateLimit(err) || isDestinationBrokenError(err) {
		return false
	}
	if !IsExplicitTelegramRejection(err) {
		return false
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil || !apiErr.FromTelegramEnvelope || apiErr.Uncertain {
		return false
	}
	return apiErr.ErrorCode == 400 || apiErr.HTTPStatus == 400
}

// deliverPNGPageWithRetry uploads one already-claimed PNG page via sendPhoto or sendDocument,
// enforcing live zero-time M07 auth before send and after every 429 wait, strict 429 exhaustion
// handling (NEVER falling back to sendDocument or bypassing retry_after — M14-R02), single explicit
// 400 photo->document fallback (NEVER on 429/unknown/403/deleted-chat/invalid-topic), and zero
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
) (status string, destBroken bool, retryAfter time.Duration) {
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
		return store.TelegramDeliveryFailed, false, 0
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
			return store.TelegramDeliverySent, false, 0
		}
		if errors.Is(err, errSendSuppressed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false, 0
		}
		if isExplicitRateLimit(err) {
			wait := extractRetryAfter(err)
			if rlRetries < m13MaxResultRetries {
				rlRetries++
				recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
				if !s.sleepRetryWait(ctx, wait) {
					recordStatus(store.TelegramDeliverySuppressed, time.Time{})
					s.stats.resultsSuppressed.Add(1)
					return store.TelegramDeliverySuppressed, false, 0
				}
				// Live zero-time M07 recheck AFTER 429 wait (A23)!
				if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
					recordStatus(store.TelegramDeliverySuppressed, time.Time{})
					s.stats.resultsSuppressed.Add(1)
					return store.TelegramDeliverySuppressed, false, 0
				}
				continue
			}
			// M14-R02: Exhausted 429 retries MUST NEVER be treated as a photo format rejection
			// and MUST NEVER switch to sendDocument or bypass retry_after!
			recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
			return store.TelegramDeliveryRateLimited, false, wait
		}
		// Uncertain outcome (EOF / 502 / timeout / null / mismatched chat/msg):
		// STRICTLY record unknown; NEVER retry, NEVER switch photo<->document, NEVER send text fallback (A23)!
		if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
			recordStatus(store.TelegramDeliveryUnknown, time.Time{})
			return store.TelegramDeliveryUnknown, false, 0
		}
		// Permanent destination error (403 blocked / deleted chat / invalid topic):
		// Record failed and stop sending further pages to this broken destination (NEVER reroute!).
		if isDestinationBrokenError(err) {
			recordStatus(store.TelegramDeliveryFailed, time.Time{})
			return store.TelegramDeliveryFailed, true, 0
		}
		// Explicit Telegram 400 photo rejection (e.g. PHOTO_INVALID_DIMENSIONS):
		// Fall back ONCE to sendDocument using the exact same lossless PNG bytes after live M07 recheck!
		if route == render.RoutePhoto && !fellBackToDocument && isExplicitPhotoFormatRejection(err) {
			fellBackToDocument = true
			route = render.RouteDocument
			continue
		}
		recordStatus(store.TelegramDeliveryFailed, time.Time{})
		return store.TelegramDeliveryFailed, false, 0
	}
}

// ---------------------------------------------------------------------------
// Unified logical page representation shared by auto delivery AND on-demand pager (M14-R01-A/B)
// ---------------------------------------------------------------------------

type resultPageItem struct {
	IsText   bool
	Plan     render.PagePlan // valid when !IsText
	TextBody string          // valid when IsText (strictly <= MaxMessageTextRunes, complete rows only)
	PageNum  int             // 1-based sequential logical page index matching SQLite PageIndex
}

type resultPagerUnit struct {
	BackendID   string
	UnitOrdinal int
	View        render.UnitResultView
	Opts        render.RenderOptions
	Pages       []resultPageItem
	NextPageIdx int // 0-based cursor into Pages
}

func newPNGResultPagerUnit(backendID string, unitOrdinal int, view render.UnitResultView, plans []render.PagePlan, opts render.RenderOptions) *resultPagerUnit {
	items := make([]resultPageItem, len(plans))
	for i, pl := range plans {
		pl.PageNum = i + 1
		pl.TotalPages = len(plans)
		items[i] = resultPageItem{
			IsText:  false,
			Plan:    pl,
			PageNum: i + 1,
		}
	}
	return &resultPagerUnit{
		BackendID:   backendID,
		UnitOrdinal: unitOrdinal,
		View:        view,
		Opts:        opts,
		Pages:       items,
		NextPageIdx: 0,
	}
}

func newTextResultPagerUnit(backendID string, unitOrdinal int, view render.UnitResultView, textPages []string, opts render.RenderOptions) *resultPagerUnit {
	items := make([]resultPageItem, len(textPages))
	for i, txt := range textPages {
		items[i] = resultPageItem{
			IsText:   true,
			TextBody: txt,
			PageNum:  i + 1,
		}
	}
	return &resultPagerUnit{
		BackendID:   backendID,
		UnitOrdinal: unitOrdinal,
		View:        view,
		Opts:        opts,
		Pages:       items,
		NextPageIdx: 0,
	}
}

func (u *resultPagerUnit) totalPages() int {
	return len(u.Pages)
}

func (u *resultPagerUnit) remainingPages() int {
	rem := len(u.Pages) - u.NextPageIdx
	if rem < 0 {
		return 0
	}
	return rem
}

func spliceTextChunks(pages []resultPageItem, idx int, chunks []string) []resultPageItem {
	if len(chunks) == 0 {
		chunks = []string{""}
	}
	out := make([]resultPageItem, 0, len(pages)-1+len(chunks))
	out = append(out, pages[:idx]...)
	for _, ch := range chunks {
		out = append(out, resultPageItem{
			IsText:   true,
			TextBody: ch,
		})
	}
	if idx+1 < len(pages) {
		out = append(out, pages[idx+1:]...)
	}
	total := len(out)
	for i := idx; i < total; i++ {
		out[i].PageNum = i + 1
		if !out[i].IsText {
			out[i].Plan.PageNum = i + 1
			out[i].Plan.TotalPages = total
		}
	}
	return out
}

func replaceRemainingPNGPlans(pages []resultPageItem, idx int, subPlans []render.PagePlan) []resultPageItem {
	out := make([]resultPageItem, 0, idx+len(subPlans))
	out = append(out, pages[:idx]...)
	total := idx + len(subPlans)
	for i, sp := range subPlans {
		sp.PageNum = idx + i + 1
		sp.TotalPages = total
		out = append(out, resultPageItem{
			IsText:  false,
			Plan:    sp,
			PageNum: idx + i + 1,
		})
	}
	return out
}

type preparedResultPage struct {
	IsText     bool
	PageNum    int
	TotalPages int
	TextBody   string
	Rendered   render.RenderedPage
}

// prepareUnitPageForDelivery is the SINGLE shared render + encoded-byte-cap + dynamic-repagination +
// complete-line text-fallback engine used identically by BOTH auto delivery and on-demand pagination
// (fixes M14-R01-A and M14-R01-B). lockMu (if non-nil) is acquired ONLY for brief state reads/mutations,
// NEVER held across RenderPage!
func (s *Service) prepareUnitPageForDelivery(
	ctx context.Context,
	unit *resultPagerUnit,
	pageIdx int,
	lockMu *sync.Mutex,
) (preparedResultPage, bool) {
	lock := func() {
		if lockMu != nil {
			lockMu.Lock()
		}
	}
	unlock := func() {
		if lockMu != nil {
			lockMu.Unlock()
		}
	}

	lock()
	if pageIdx < 0 || pageIdx >= len(unit.Pages) {
		unlock()
		return preparedResultPage{}, true
	}
	item := unit.Pages[pageIdx]
	opts := unit.Opts
	total := len(unit.Pages)
	unlock()

	if item.IsText {
		return preparedResultPage{
			IsText:     true,
			PageNum:    item.PageNum,
			TotalPages: total,
			TextBody:   item.TextBody,
		}, false
	}

	fallbackToCompleteLineText := func(pl render.PagePlan) preparedResultPage {
		chunks := render.FormatUnitTextSlicePages(unit.View, pl.PageNum, pl.TotalPages, pl.RowStart, pl.RowEnd, MaxMessageTextRunes)
		lock()
		unit.Pages = spliceTextChunks(unit.Pages, pageIdx, chunks)
		curItem := unit.Pages[pageIdx]
		newTotal := len(unit.Pages)
		unlock()
		s.stats.renderFallbacks.Add(1)
		return preparedResultPage{
			IsText:     true,
			PageNum:    curItem.PageNum,
			TotalPages: newTotal,
			TextBody:   curItem.TextBody,
		}
	}

	if s.mediaClient == nil || s.renderer == nil || !s.renderer.Ready() {
		return fallbackToCompleteLineText(item.Plan), false
	}

	origPlan := item.Plan
	curPlan := origPlan
	curOpts := opts
	var pendingSubPlans []render.PagePlan

	for {
		rendered, rErr := s.renderer.RenderPage(ctx, unit.View, curPlan, curOpts)
		if rErr != nil {
			if errors.Is(rErr, context.Canceled) || s.isShuttingDown() {
				return preparedResultPage{}, true
			}
			// Render failed: fall back the unfragmented original slice along complete row boundaries!
			return fallbackToCompleteLineText(origPlan), false
		}

		maxBytes := effectiveMaxEncodedBytes(curOpts)
		if int64(rendered.ByteSize) > maxBytes || rendered.Route.NeedsRepagination {
			rendered.PNG = nil
			curRows := curPlan.RowEnd - curPlan.RowStart
			if curRows > 1 {
				nextRows := curRows / 2
				if nextRows < 1 {
					nextRows = 1
				}
				nextOpts := curOpts
				nextOpts.RowsPerPage = nextRows
				subPlans, npErr := render.PlanSlicePagination(unit.View, origPlan.RowStart, item.PageNum, nextOpts)
				if npErr == nil && len(subPlans) > 0 {
					pendingSubPlans = subPlans
					curPlan = subPlans[0]
					curOpts = nextOpts
					continue
				}
			}
			// Even 1-row PNG exceeded byte cap (or re-planning failed): fall back the unfragmented
			// original slice along complete row boundaries (zero 1-row text spam, zero dropped rows!).
			return fallbackToCompleteLineText(origPlan), false
		}

		// Rendered PNG fits within maxBytes: commit speculative repagination (if any) once under lock.
		lock()
		if len(pendingSubPlans) > 0 {
			unit.Pages = replaceRemainingPNGPlans(unit.Pages, pageIdx, pendingSubPlans)
			unit.Opts = curOpts
		}
		total = len(unit.Pages)
		unlock()
		rendered.PageNum = curPlan.PageNum
		rendered.TotalPages = total
		return preparedResultPage{
			IsText:     false,
			PageNum:    curPlan.PageNum,
			TotalPages: total,
			Rendered:   rendered,
		}, false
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
	// M14-R06: Emit the exact read-only runtime UnitResultView summary before rendering/delivery.
	if s.onUnitViewRendered != nil {
		s.onUnitViewRendered(view.Summary())
	}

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
	return s.deliverUnitTextPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, rowsPerPage, renderOpts, suppressRemaining, remainingAutoPages)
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
	plans, planErr := render.PlanPagination(view, opts)
	if planErr != nil {
		// Pre-allocation pixel/dimension guard rejected PNG -> fall back cleanly to safe text (never fail task).
		s.stats.renderFallbacks.Add(1)
		return s.deliverUnitTextPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, opts.RowsPerPage, opts, suppressRemaining, remainingAutoPages)
	}

	unit := newPNGResultPagerUnit(u.BackendID, unitOrdinal, view, plans, opts)
	if *remainingAutoPages <= 0 {
		unit.NextPageIdx = 0
		return false, false, unit
	}

	for pIdx := 0; pIdx < len(unit.Pages); pIdx++ {
		if *remainingAutoPages <= 0 {
			unit.NextPageIdx = pIdx
			return false, false, unit
		}

		pageNum := unit.Pages[pIdx].PageNum
		if s.testBeforeResultPage != nil {
			s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
		}
		// Live zero-time M07 recheck BEFORE rendering!
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			suppressRemaining(u.BackendID, pageNum)
			return true, false, nil
		}

		// Unified render + byte-cap repagination + complete-line text fallback (M14-R01-A/B)!
		prepared, canceled := s.prepareUnitPageForDelivery(ctx, unit, pIdx, nil)
		if canceled {
			suppressRemaining(u.BackendID, pageNum)
			return true, false, nil
		}
		pageNum = prepared.PageNum

		// Post-render test hook + LIVE ZERO-TIME M07 RECHECK (A23 "绘图后撤权")!
		if !prepared.IsText && s.testAfterRenderPage != nil {
			s.testAfterRenderPage(snap.ID, u.BackendID, pageNum)
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			prepared.Rendered.PNG = nil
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
			prepared.Rendered.PNG = nil
			s.logf("claim backend result delivery failed: %s", s.redactErr(pErr))
			return false, false, nil
		}
		if !claimedPage {
			prepared.Rendered.PNG = nil
			continue
		}

		var st string
		var broken bool
		if prepared.IsText {
			st, broken, _ = s.sendTextPageDeliveryWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, prepared.TextBody)
		} else {
			st, broken, _ = s.deliverPNGPageWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, unitOrdinal, snap.Seq, view, prepared.Rendered)
		}
		prepared.Rendered.PNG = nil

		if st == store.TelegramDeliverySuppressed {
			return true, false, nil
		}
		if broken {
			return false, true, nil
		}
		// M14-R02: Exhausted 429 retries MUST stop sending further auto pages immediately so we never bypass retry_after!
		if st == store.TelegramDeliveryRateLimited {
			return false, false, nil
		}
		// M14-R04: Both sent AND unknown (possibly delivered!) consume the auto-delivery logical page budget!
		if st == store.TelegramDeliverySent || st == store.TelegramDeliveryUnknown {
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
	opts render.RenderOptions,
	suppressRemaining func(backendID string, pageIndex int),
	remainingAutoPages *int,
) (suppressed bool, destBroken bool, overflow *resultPagerUnit) {
	pages := render.FormatUnitTextPages(view, rowsPerPage, MaxMessageTextRunes)
	unit := newTextResultPagerUnit(u.BackendID, unitOrdinal, view, pages, opts)
	if *remainingAutoPages <= 0 {
		unit.NextPageIdx = 0
		return false, false, unit
	}

	for pIdx := 0; pIdx < len(unit.Pages); pIdx++ {
		if *remainingAutoPages <= 0 {
			unit.NextPageIdx = pIdx
			return false, false, unit
		}
		pageNum := unit.Pages[pIdx].PageNum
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

		st, broken, _ := s.sendTextPageDeliveryWithRetry(ctx, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, unit.Pages[pIdx].TextBody)
		if st == store.TelegramDeliverySuppressed {
			return true, false, nil
		}
		if broken {
			return false, true, nil
		}
		if st == store.TelegramDeliveryRateLimited {
			return false, false, nil
		}
		// M14-R04: Both sent AND unknown consume the auto-delivery logical page budget!
		if st == store.TelegramDeliverySent || st == store.TelegramDeliveryUnknown {
			*remainingAutoPages--
		}
	}
	return false, false, nil
}

// sendTextPageDeliveryWithRetry sends one already-claimed text result page with live M07 auth,
// 429 retry + re-auth, strict exhausted-429 status recording, unknown preservation, and broken-dest detection.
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
) (status string, destBroken bool, retryAfter time.Duration) {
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
			return store.TelegramDeliverySuppressed, false, 0
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false, 0
		}
		err = attemptSend()
	}

	if err == nil {
		recordStatus(store.TelegramDeliverySent, time.Time{})
		s.stats.resultsDelivered.Add(1)
		return store.TelegramDeliverySent, false, 0
	}
	if errors.Is(err, errSendSuppressed) || errors.Is(err, context.Canceled) || s.isShuttingDown() {
		recordStatus(store.TelegramDeliverySuppressed, time.Time{})
		s.stats.resultsSuppressed.Add(1)
		return store.TelegramDeliverySuppressed, false, 0
	}
	if isExplicitRateLimit(err) {
		wait := extractRetryAfter(err)
		recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
		return store.TelegramDeliveryRateLimited, false, wait
	}
	if classifySendErrorDeliveryStatus(err) == store.TelegramDeliveryUnknown {
		recordStatus(store.TelegramDeliveryUnknown, time.Time{})
		return store.TelegramDeliveryUnknown, false, 0
	}
	recordStatus(store.TelegramDeliveryFailed, time.Time{})
	return store.TelegramDeliveryFailed, isDestinationBrokenError(err), 0
}

// ---------------------------------------------------------------------------
// On-demand owner pagination panel when total pages > max_pages_per_task (A23, M14-R03-A/B/C, M14-R06)
// ---------------------------------------------------------------------------

type resultPagerActionKind int

const (
	pagerActLoad resultPagerActionKind = iota + 1
	pagerActRetry
	pagerActSkip
	pagerActClose
)

type resultPagerAction struct {
	Kind    resultPagerActionKind
	UnitIdx int
	PageIdx int
}

type pagerFailureState struct {
	UnitIdx      int
	PageIdx      int
	BackendAlias string
	PageNum      int
	TotalPages   int
	RateLimited  bool
}

func formatPagerActionCode(prefix string, unitIdx, pageIdx int) string {
	return prefix + strconv.FormatInt(int64(unitIdx), 36) + "_" + strconv.FormatInt(int64(pageIdx), 36)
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

	// Strict lock ordering: editMu -> mu.
	// Neither mutex is EVER held across RenderPage, media uploads, answerCallbackQuery, or 429 sleeps (M14-R03-A)!
	editMu sync.Mutex
	mu     sync.Mutex

	// deliveredRev / deliveredActions represent the buttons CURRENTLY visible on the user's screen.
	// They advance ONLY after EditMessageText succeeds with verified message identity (M14-R03-B).
	deliveredRev        int64
	deliveredActions    map[string]resultPagerAction
	nextRev             int64
	editRateLimitUntil  time.Time // monotonic time.Now() deadline for EditMessageText 429 backoff
	editRetryActive     bool
	editRetryPending    bool
	editRetryWait       time.Duration
	editDeliveryUnknown bool

	mediaRateLimitUntil time.Time // monotonic time.Now() deadline when media upload exhausted 429 retries
	busy                bool      // true while an async page render/upload/skip goroutine is active (M14-R03-A)
	closed              bool
	units               []*resultPagerUnit
	curUnitIdx          int
	failedTarget        *pagerFailureState // non-nil ONLY after explicit failed/rate_limited, NEVER after unknown (M14-R03-C)
	lastNotice          string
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
	m.pruneExpiredLocked(rp.createdAt)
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

func (m *resultPagerManager) count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pagers)
}

func (m *resultPagerManager) pruneExpired(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneExpiredLocked(now)
}

func (m *resultPagerManager) pruneExpiredLocked(now time.Time) int {
	if now.IsZero() {
		return 0
	}
	reaped := 0
	for id, rp := range m.pagers {
		rp.mu.Lock()
		expired := !now.Before(rp.expiresAt) && !rp.busy && !rp.editRetryActive
		if expired {
			rp.closed = true
			rp.units = nil
			rp.deliveredActions = nil
			rp.failedTarget = nil
		}
		rp.mu.Unlock()
		if expired {
			delete(m.pagers, id)
			reaped++
		}
	}
	return reaped
}

func (m *resultPagerManager) clearAll() {
	m.mu.Lock()
	m.pagers = make(map[string]*resultPager)
	m.mu.Unlock()
}

func (rp *resultPager) editRateLimitRemainingLocked(now time.Time) time.Duration {
	if rp.editRateLimitUntil.IsZero() || !now.Before(rp.editRateLimitUntil) {
		return 0
	}
	return rp.editRateLimitUntil.Sub(now)
}

func (rp *resultPager) recordEditRateLimitLocked(until time.Time) {
	if until.After(rp.editRateLimitUntil) {
		rp.editRateLimitUntil = until
	}
}

func (rp *resultPager) mediaRateLimitRemainingLocked(now time.Time) time.Duration {
	if rp.mediaRateLimitUntil.IsZero() || !now.Before(rp.mediaRateLimitUntil) {
		return 0
	}
	return rp.mediaRateLimitUntil.Sub(now)
}

func (rp *resultPager) recordMediaRateLimitLocked(until time.Time) {
	if until.After(rp.mediaRateLimitUntil) {
		rp.mediaRateLimitUntil = until
	}
}

func (rp *resultPager) advanceUnitCursorLocked() {
	for rp.curUnitIdx < len(rp.units) {
		if rp.units[rp.curUnitIdx].NextPageIdx < rp.units[rp.curUnitIdx].totalPages() {
			return
		}
		rp.curUnitIdx++
	}
}

func (rp *resultPager) totalRemainingLocked() int {
	total := 0
	for i := rp.curUnitIdx; i < len(rp.units); i++ {
		total += rp.units[i].remainingPages()
	}
	return total
}

func (rp *resultPager) peekCurrentLocked() (unit *resultPagerUnit, unitIdx int, pageIdx int, totalPages int, ok bool) {
	rp.advanceUnitCursorLocked()
	if rp.curUnitIdx >= len(rp.units) {
		return nil, 0, 0, 0, false
	}
	u := rp.units[rp.curUnitIdx]
	return u, rp.curUnitIdx, u.NextPageIdx, u.totalPages(), true
}

// peekAfterLocked peeks the next logical page strictly after (unitIdx, pageIdx), used to label the
// "跳过本页，加载下一页" button when (unitIdx, pageIdx) explicitly failed (M14-R03-C).
func (rp *resultPager) peekAfterLocked(unitIdx, pageIdx int) (backendAlias string, nextPageNum int, nextTotal int, ok bool) {
	if unitIdx >= 0 && unitIdx < len(rp.units) {
		u := rp.units[unitIdx]
		if pageIdx+1 < u.totalPages() {
			return u.View.BackendAlias, u.Pages[pageIdx+1].PageNum, u.totalPages(), true
		}
	}
	for ui := unitIdx + 1; ui < len(rp.units); ui++ {
		u := rp.units[ui]
		if u.NextPageIdx < u.totalPages() {
			return u.View.BackendAlias, u.Pages[u.NextPageIdx].PageNum, u.totalPages(), true
		}
	}
	return "", 0, 0, false
}

// isTargetBeforeCursorLocked reports whether (unitIdx, pageIdx) has already been processed (passed).
func (rp *resultPager) isTargetBeforeCursorLocked(unitIdx, pageIdx int) bool {
	rp.advanceUnitCursorLocked()
	if rp.curUnitIdx >= len(rp.units) {
		return true
	}
	if unitIdx < rp.curUnitIdx {
		return true
	}
	if unitIdx > rp.curUnitIdx {
		return false
	}
	return pageIdx < rp.units[rp.curUnitIdx].NextPageIdx
}

func (s *Service) buildResultPagerView(rp *resultPager, rev int64) (string, *InlineKeyboardMarkup, map[string]resultPagerAction, error) {
	rp.mu.Lock()
	closed := rp.closed
	rem := rp.totalRemainingLocked()
	curU, curUIdx, curPIdx, curTotal, hasNext := rp.peekCurrentLocked()
	var failedCopy *pagerFailureState
	if rp.failedTarget != nil {
		cp := *rp.failedTarget
		failedCopy = &cp
	}
	var afterAlias string
	var afterPageNum, afterTotal int
	var hasAfter bool
	if failedCopy != nil {
		afterAlias, afterPageNum, afterTotal, hasAfter = rp.peekAfterLocked(failedCopy.UnitIdx, failedCopy.PageIdx)
	}
	lastNotice := rp.lastNotice
	taskID := rp.taskID
	autoLimit := rp.autoLimit
	var curBackendAlias string
	var curPageNum int
	if hasNext && curU != nil && curPIdx < len(curU.Pages) {
		curBackendAlias = curU.View.BackendAlias
		curPageNum = curU.Pages[curPIdx].PageNum
	}
	rp.mu.Unlock()

	actions := make(map[string]resultPagerAction)
	if closed {
		return fmt.Sprintf("【结果分页已关闭】任务 %s\n如需重新查看完整结果，请私聊发送 /status（不会重新测速）。", taskID), nil, actions, nil
	}
	if !hasNext || rem <= 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "【结果分页已全部加载完成】任务 %s\n", taskID)
		if lastNotice != "" {
			b.WriteString(lastNotice + "\n")
		}
		b.WriteString("所有剩余页面已按需处理完毕（未重新测速）。")
		return truncateRunes(b.String(), MaxMessageTextRunes), nil, actions, nil
	}

	closeData, err := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
		SessionID: rp.id,
		Revision:  rev,
		Action:    m14PagerActClose,
	})
	if err != nil {
		return "", nil, nil, err
	}
	actions[m14PagerActClose] = resultPagerAction{Kind: pagerActClose}

	// M14-R03-C: Honest explicit recovery controls when current page explicitly failed or exhausted 429 retries
	// (NEVER rendered for unknown delivery — unknown advances automatically without blind retry!).
	if failedCopy != nil && failedCopy.UnitIdx == curUIdx && failedCopy.PageIdx == curPIdx {
		retryCode := formatPagerActionCode("pr", curUIdx, curPIdx)
		retryData, rErr := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
			SessionID: rp.id,
			Revision:  rev,
			Action:    retryCode,
		})
		if rErr != nil {
			return "", nil, nil, rErr
		}
		actions[retryCode] = resultPagerAction{Kind: pagerActRetry, UnitIdx: curUIdx, PageIdx: curPIdx}

		rows := [][]InlineKeyboardButton{
			{
				{Text: fmt.Sprintf("重试本页 (%s %d/%d)", curBackendAlias, curPageNum, curTotal), CallbackData: retryData},
			},
		}
		if hasAfter {
			skipCode := formatPagerActionCode("ps", curUIdx, curPIdx)
			skipData, sErr := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
				SessionID: rp.id,
				Revision:  rev,
				Action:    skipCode,
			})
			if sErr != nil {
				return "", nil, nil, sErr
			}
			actions[skipCode] = resultPagerAction{Kind: pagerActSkip, UnitIdx: curUIdx, PageIdx: curPIdx}
			rows = append(rows, []InlineKeyboardButton{
				{Text: fmt.Sprintf("跳过本页，加载下一页 (%s %d/%d)", afterAlias, afterPageNum, afterTotal), CallbackData: skipData},
			})
		}
		rows = append(rows, []InlineKeyboardButton{
			{Text: "关闭分页提示", CallbackData: closeData},
		})

		failReason := "发送失败（照片与降级文档均明确被拒绝）"
		if failedCopy.RateLimited {
			failReason = "多次限流（429），已停止继续重试"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "【结果分页提示】任务 %s\n", taskID)
		fmt.Fprintf(&b, "上次加载 %s 第 %d/%d 页未送达：%s（未重新测速或扣费）。\n", curBackendAlias, curPageNum, curTotal, failReason)
		if hasAfter {
			fmt.Fprintf(&b, "您可点击“重试本页”再次发送，或点击“跳过本页，加载下一页”继续查看剩余页面（剩余 %d 页）。", rem)
		} else {
			b.WriteString("您可点击“重试本页”再次发送，或私聊发送 /status 查看已持久化结果。")
		}
		return truncateRunes(b.String(), MaxMessageTextRunes), &InlineKeyboardMarkup{InlineKeyboard: rows}, actions, nil
	}

	// Normal next-page view bound explicitly to (curUIdx, curPIdx) (M14-R03-B)!
	nextCode := formatPagerActionCode("pn", curUIdx, curPIdx)
	nextData, err := SignCallbackToken(s.callbackSecret, rp.botID, CallbackToken{
		SessionID: rp.id,
		Revision:  rev,
		Action:    nextCode,
	})
	if err != nil {
		return "", nil, nil, err
	}
	actions[nextCode] = resultPagerAction{Kind: pagerActLoad, UnitIdx: curUIdx, PageIdx: curPIdx}

	var b strings.Builder
	fmt.Fprintf(&b, "【结果分页提示】任务 %s\n", taskID)
	if lastNotice != "" {
		b.WriteString(lastNotice + "\n")
	}
	fmt.Fprintf(&b, "结果总页数超过单次自动发送上限（%d 页），剩余 %d 页未静默截断，均已完整保留。\n", autoLimit, rem)
	fmt.Fprintf(&b, "下一待加载：%s 第 %d/%d 页（仅发起人本人可按需翻页，不会重新测速或扣费）。", curBackendAlias, curPageNum, curTotal)
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: fmt.Sprintf("加载下一页 (%s %d/%d)", curBackendAlias, curPageNum, curTotal), CallbackData: nextData},
			},
			{
				{Text: "关闭分页提示", CallbackData: closeData},
			},
		},
	}
	return truncateRunes(b.String(), MaxMessageTextRunes), markup, actions, nil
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
	ttl := s.pagerTTL
	if ttl <= 0 {
		ttl = m14PagerSessionTTL
	}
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
		expiresAt:       now.Add(ttl),
		deliveredRev:    1,
		nextRev:         1,
		units:           overflowUnits,
	}
	text, markup, actions, vErr := s.buildResultPagerView(rp, 1)
	if vErr != nil {
		return
	}
	rp.deliveredActions = actions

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

// attemptEditResultPagerOnce performs ONE serialized EditMessageText of rp's pagination panel,
// strictly enforcing editRateLimitUntil, live zero-time M07 auth, verified message identity, and
// promoting deliveredRev/deliveredActions ONLY after EditMessageText succeeds (M14-R03-B).
func (s *Service) attemptEditResultPagerOnce(rp *resultPager, actor ExtractedActor) panelEditOutcome {
	rp.editMu.Lock()
	defer rp.editMu.Unlock()

	rp.mu.Lock()
	if rp.editDeliveryUnknown {
		rp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliveryUnknown}
	}
	if rem := rp.editRateLimitRemainingLocked(time.Now()); rem > 0 {
		rp.mu.Unlock()
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: rem,
		}
	}
	candidateRev := rp.nextRev + 1
	rp.nextRev = candidateRev
	isTerminalPanel := rp.closed || rp.totalRemainingLocked() <= 0
	rp.mu.Unlock()

	text, markup, actions, vErr := s.buildResultPagerView(rp, candidateRev)
	if vErr != nil {
		return panelEditOutcome{status: store.TelegramDeliveryFailed}
	}

	// Re-verify shutdown, expiry, and live zero-time M07 authorization inside editMu immediately before EditMessageText!
	if s.isShuttingDown() || !s.now().Before(rp.expiresAt) ||
		!actor.Identity.IsPrivateDM() ||
		!s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}

	edited, eErr := s.client.EditMessageText(s.outboundCtx, EditMessageTextParams{
		ChatID:      rp.chatID,
		MessageID:   rp.panelMessageID,
		Text:        text,
		ReplyMarkup: markup,
	})
	if eErr == nil {
		if edited.MessageID <= 0 || edited.MessageID != rp.panelMessageID || edited.Chat.ID != rp.chatID {
			rp.mu.Lock()
			rp.editDeliveryUnknown = true
			rp.mu.Unlock()
			return panelEditOutcome{status: store.TelegramDeliveryUnknown}
		}
		s.stats.messagesEdited.Add(1)
		rp.mu.Lock()
		rp.deliveredRev = candidateRev
		rp.deliveredActions = actions
		stillTerminal := rp.closed || rp.totalRemainingLocked() <= 0
		rp.mu.Unlock()
		if isTerminalPanel && stillTerminal {
			s.resultPagers.remove(rp.id)
		}
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if IsMessageNotModifiedError(eErr) {
		if isTerminalPanel {
			s.resultPagers.remove(rp.id)
		}
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if errors.Is(eErr, context.Canceled) || s.isShuttingDown() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if isExplicitRateLimit(eErr) {
		wait := extractRetryAfter(eErr)
		rp.mu.Lock()
		rp.recordEditRateLimitLocked(time.Now().Add(wait))
		rp.mu.Unlock()
		return panelEditOutcome{
			status:     store.TelegramDeliveryPending,
			rateLimit:  true,
			retryAfter: wait,
		}
	}
	if classifySendErrorDeliveryStatus(eErr) == store.TelegramDeliveryUnknown {
		rp.mu.Lock()
		rp.editDeliveryUnknown = true
		rp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliveryUnknown}
	}
	return panelEditOutcome{status: store.TelegramDeliveryFailed}
}

func (s *Service) syncResultPagerPanel(rp *resultPager, actor ExtractedActor) {
	res := s.attemptEditResultPagerOnce(rp, actor)
	if res.rateLimit {
		s.scheduleResultPagerEditRetry(rp, actor, res.retryAfter)
	}
}

func (s *Service) scheduleResultPagerEditRetry(rp *resultPager, actor ExtractedActor, initialWait time.Duration) {
	rp.mu.Lock()
	if rp.editDeliveryUnknown {
		rp.mu.Unlock()
		return
	}
	if rem := rp.editRateLimitRemainingLocked(time.Now()); rem > initialWait {
		initialWait = rem
	}
	if initialWait > rp.editRetryWait {
		rp.editRetryWait = initialWait
	}
	if rp.editRetryActive {
		rp.editRetryPending = true
		rp.mu.Unlock()
		return
	}
	wait := rp.editRetryWait
	rp.editRetryActive = true
	rp.editRetryPending = false
	rp.editRetryWait = 0
	rp.mu.Unlock()

	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		rp.mu.Lock()
		rp.editRetryActive = false
		rp.editRetryPending = false
		rp.editRetryWait = 0
		rp.mu.Unlock()
		return
	}
	s.handlerWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.handlerWG.Done()
		s.runResultPagerEditRetryLoop(rp, actor, wait)
	}()
}

func (s *Service) runResultPagerEditRetryLoop(rp *resultPager, actor ExtractedActor, wait time.Duration) {
	finishedCleanly := false
	defer func() {
		if !finishedCleanly {
			rp.mu.Lock()
			rp.editRetryActive = false
			rp.editRetryPending = false
			rp.editRetryWait = 0
			rp.mu.Unlock()
		}
	}()

	finishOrContinue := func(allowContinue bool) (time.Duration, bool) {
		rp.mu.Lock()
		defer rp.mu.Unlock()
		if allowContinue && !s.isShuttingDown() && !rp.editDeliveryUnknown && rp.editRetryPending {
			nextWait := rp.editRetryWait
			if rem := rp.editRateLimitRemainingLocked(time.Now()); rem > nextWait {
				nextWait = rem
			}
			rp.editRetryPending = false
			rp.editRetryWait = 0
			return nextWait, true
		}
		rp.editRetryActive = false
		rp.editRetryPending = false
		rp.editRetryWait = 0
		finishedCleanly = true
		return 0, false
	}

	attempts := 0
	for {
		if wait > 0 && !sleepContext(s.retryCtx, wait) {
			finishOrContinue(false)
			return
		}
		if s.isShuttingDown() || !s.now().Before(rp.expiresAt) {
			finishOrContinue(false)
			return
		}
		rp.mu.Lock()
		if rp.editDeliveryUnknown {
			rp.editRetryActive = false
			rp.editRetryPending = false
			rp.editRetryWait = 0
			finishedCleanly = true
			rp.mu.Unlock()
			return
		}
		if rem := rp.editRateLimitRemainingLocked(time.Now()); rem > 0 {
			rp.mu.Unlock()
			wait = rem
			continue
		}
		rp.mu.Unlock()

		attempts++
		res := s.attemptEditResultPagerOnce(rp, actor)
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

	nowMono := time.Now()
	rp.mu.Lock()
	if rp.closed {
		rp.mu.Unlock()
		answer("该分页提示已关闭", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if rp.editDeliveryUnknown {
		rp.mu.Unlock()
		answer("上次分页面板更新结果未确认，为避免状态错乱已锁定当前面板，请发送 /status 查看结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	if tok.Revision != rp.deliveredRev {
		rp.mu.Unlock()
		answer("按钮已过期，请点击最新分页按钮", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	act, actOK := rp.deliveredActions[tok.Action]
	if !actOK {
		rp.mu.Unlock()
		answer("不支持的分页操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	// M14-R03-A: Non-blocking busy guard! NEVER hold any lock across render/upload/429 sleep!
	if rp.busy {
		rp.mu.Unlock()
		answer("正在加载当前结果页，请稍候（不会重复发送）…", false)
		return store.TelegramUpdateOutcomeCompleted, true
	}

	remEditRL := rp.editRateLimitRemainingLocked(nowMono)
	remMediaRL := rp.mediaRateLimitRemainingLocked(nowMono)

	switch act.Kind {
	case pagerActClose:
		rp.closed = true
		rp.mu.Unlock()
		if remEditRL > 0 {
			answer("已关闭分页提示，限流退避结束后将自动更新面板", false)
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		answer("已关闭分页提示", false)
		s.launchResultPagerAsync(rp, func() {
			s.syncResultPagerPanel(rp, actor)
		})
		return store.TelegramUpdateOutcomeCompleted, true

	case pagerActLoad:
		// M14-R03-B: Check visible button target against current logical cursor!
		// If the clicked page was ALREADY processed (e.g. previous panel edit hit 429 and the old button
		// is still visible), NEVER silently jump to the next page and NEVER bypass editRateLimitUntil!
		if rp.isTargetBeforeCursorLocked(act.UnitIdx, act.PageIdx) {
			rp.mu.Unlock()
			if remEditRL > 0 {
				answer("该页已处理，分页面板正处于限流退避期，退避结束后将自动更新为最新按钮", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
				}
			} else {
				answer("该页已处理，正在同步最新分页按钮…", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, 0)
				}
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		// If this page already explicitly failed and the failure-recovery panel edit was delayed by 429,
		// surface honest status and sync the retry/skip panel instead of silently hanging (M14-R03-C).
		if rp.failedTarget != nil && rp.failedTarget.UnitIdx == act.UnitIdx && rp.failedTarget.PageIdx == act.PageIdx {
			rp.mu.Unlock()
			if remEditRL > 0 {
				answer("上次加载该页失败，面板正处于限流退避期，退避结束后将更新为重试/跳过选项", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
				}
			} else {
				answer("上次加载该页失败，正在刷新重试/跳过选项…", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, 0)
				}
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		_, curUIdx, curPIdx, _, hasNext := rp.peekCurrentLocked()
		if !hasNext || curUIdx != act.UnitIdx || curPIdx != act.PageIdx {
			rp.mu.Unlock()
			answer("当前分页状态已更新，正在同步最新按钮…", false)
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.busy = true
		rp.mu.Unlock()

		answer("正在按需加载下一页结果（不重新测速）…", false)
		s.launchResultPagerAsync(rp, func() {
			s.runResultPagerAction(actor, rp, act)
		})
		return store.TelegramUpdateOutcomeCompleted, true

	case pagerActRetry:
		if rp.isTargetBeforeCursorLocked(act.UnitIdx, act.PageIdx) {
			rp.mu.Unlock()
			answer("该页已处理，正在同步最新分页按钮…", false)
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		if remMediaRL > 0 {
			rp.mu.Unlock()
			answer("上传仍处于限流退避期，请等待退避结束后再点击重试", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.busy = true
		rp.mu.Unlock()

		answer("正在重试发送本页结果（不重新测速）…", false)
		s.launchResultPagerAsync(rp, func() {
			s.runResultPagerAction(actor, rp, act)
		})
		return store.TelegramUpdateOutcomeCompleted, true

	case pagerActSkip:
		if rp.isTargetBeforeCursorLocked(act.UnitIdx, act.PageIdx) {
			rp.mu.Unlock()
			answer("该页已跳过或已处理，正在同步最新分页按钮…", false)
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.busy = true
		rp.mu.Unlock()

		answer("已跳过失败页，正在按需加载下一页结果（不重新测速）…", false)
		s.launchResultPagerAsync(rp, func() {
			s.runResultPagerAction(actor, rp, act)
		})
		return store.TelegramUpdateOutcomeCompleted, true

	default:
		rp.mu.Unlock()
		answer("不支持的分页操作", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
}

func (s *Service) launchResultPagerAsync(rp *resultPager, fn func()) {
	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		rp.mu.Lock()
		rp.busy = false
		rp.mu.Unlock()
		return
	}
	s.handlerWG.Add(1)
	s.dispatchMu.Unlock()

	go func() {
		defer s.handlerWG.Done()
		fn()
	}()
}

// runResultPagerAction executes one serialized on-demand page load, explicit retry, or skip-to-next
// in a tracked background goroutine so callback answers are NEVER blocked by rendering, uploads, or 429 waits
// (fixes M14-R01-B, M14-R02, M14-R03-A, M14-R03-B, M14-R03-C).
func (s *Service) runResultPagerAction(actor ExtractedActor, rp *resultPager, act resultPagerAction) {
	defer func() {
		rp.mu.Lock()
		rp.busy = false
		rp.mu.Unlock()
	}()

	// Live zero-time M07 recheck AFTER answerCallbackQuery completes!
	if s.isShuttingDown() || !s.now().Before(rp.expiresAt) ||
		!actor.Identity.IsPrivateDM() ||
		!s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		return
	}

	allowRetryFailed := false
	rp.mu.Lock()
	if rp.closed {
		rp.mu.Unlock()
		return
	}
	if act.Kind == pagerActSkip {
		if act.UnitIdx == rp.curUnitIdx && act.UnitIdx < len(rp.units) && act.PageIdx == rp.units[act.UnitIdx].NextPageIdx {
			skippedPageNum := act.PageIdx + 1
			if act.PageIdx < len(rp.units[act.UnitIdx].Pages) {
				skippedPageNum = rp.units[act.UnitIdx].Pages[act.PageIdx].PageNum
			}
			skippedAlias := rp.units[act.UnitIdx].View.BackendAlias
			rp.units[act.UnitIdx].NextPageIdx++
			rp.advanceUnitCursorLocked()
			rp.failedTarget = nil
			rp.lastNotice = fmt.Sprintf("已跳过明确失败的 %s 第 %d 页。", skippedAlias, skippedPageNum)
		}
	} else if act.Kind == pagerActRetry {
		allowRetryFailed = true
	}
	curU, curUIdx, curPIdx, _, hasNext := rp.peekCurrentLocked()
	rp.mu.Unlock()

	if !hasNext || curU == nil {
		s.syncResultPagerPanel(rp, actor)
		return
	}

	// Unified render + byte-cap repagination + complete-line text fallback (M14-R01-B)!
	prepared, canceled := s.prepareUnitPageForDelivery(s.outboundCtx, curU, curPIdx, &rp.mu)
	if canceled {
		return
	}
	pageNum := prepared.PageNum

	// Post-render test hook + LIVE ZERO-TIME M07 RECHECK (A23 "绘图后撤权")!
	if !prepared.IsText && s.testAfterRenderPage != nil {
		s.testAfterRenderPage(rp.taskID, curU.BackendID, pageNum)
	}
	if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		prepared.Rendered.PNG = nil
		return
	}

	pagerDestHash := s.computeResultDestHash(actor.Scope, rp.panelMessageID, "pager")
	claimed, existing, cErr := s.store.TryClaimTelegramResultDelivery(s.outboundCtx, store.TelegramResultDelivery{
		BotKeyHash:     s.botKeyHash,
		TaskID:         rp.taskID,
		DestHash:       pagerDestHash,
		BackendID:      curU.BackendID,
		PageIndex:      pageNum,
		RenderVersion:  m13TextRenderVersion,
		OwnerID:        rp.ownerID,
		DeliveryStatus: store.TelegramDeliveryPending,
		LastSeq:        rp.seq,
		UpdatedAt:      s.now(),
	}, allowRetryFailed)
	if cErr != nil {
		prepared.Rendered.PNG = nil
		return
	}
	if !claimed {
		prepared.Rendered.PNG = nil
		// Reconcile state honestly based on persisted SQLite receipt — NEVER silently hang!
		switch existing.DeliveryStatus {
		case store.TelegramDeliverySent:
			rp.mu.Lock()
			rp.failedTarget = nil
			curU.NextPageIdx++
			rp.advanceUnitCursorLocked()
			rp.mu.Unlock()
			s.syncResultPagerPanel(rp, actor)
		case store.TelegramDeliveryUnknown:
			rp.mu.Lock()
			rp.failedTarget = nil
			rp.lastNotice = fmt.Sprintf("上一页（%s 第 %d 页）投递结果未确认（unknown），为避免重复发送不再重发。", curU.View.BackendAlias, pageNum)
			curU.NextPageIdx++
			rp.advanceUnitCursorLocked()
			rp.mu.Unlock()
			s.syncResultPagerPanel(rp, actor)
		case store.TelegramDeliveryRateLimited:
			rp.mu.Lock()
			if !existing.RetryNotBefore.IsZero() {
				if rem := existing.RetryNotBefore.Sub(s.now()); rem > 0 {
					rp.recordMediaRateLimitLocked(time.Now().Add(rem))
				}
			}
			rp.failedTarget = &pagerFailureState{
				UnitIdx:      curUIdx,
				PageIdx:      curPIdx,
				BackendAlias: curU.View.BackendAlias,
				PageNum:      pageNum,
				TotalPages:   prepared.TotalPages,
				RateLimited:  true,
			}
			rp.mu.Unlock()
			s.syncResultPagerPanel(rp, actor)
		case store.TelegramDeliveryFailed:
			rp.mu.Lock()
			rp.failedTarget = &pagerFailureState{
				UnitIdx:      curUIdx,
				PageIdx:      curPIdx,
				BackendAlias: curU.View.BackendAlias,
				PageNum:      pageNum,
				TotalPages:   prepared.TotalPages,
				RateLimited:  false,
			}
			rp.mu.Unlock()
			s.syncResultPagerPanel(rp, actor)
		}
		return
	}

	var deliveredStatus string
	var broken bool
	var retryAfter time.Duration
	if prepared.IsText {
		deliveredStatus, broken, retryAfter = s.sendTextPageDeliveryWithRetry(
			s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, curU.BackendID, pageNum, rp.seq, prepared.TextBody,
		)
	} else {
		deliveredStatus, broken, retryAfter = s.deliverPNGPageWithRetry(
			s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, curU.BackendID, curU.UnitOrdinal, rp.seq, curU.View, prepared.Rendered,
		)
	}
	prepared.Rendered.PNG = nil

	if deliveredStatus == store.TelegramDeliverySuppressed {
		return
	}
	if broken {
		s.resultPagers.remove(rp.id)
		return
	}

	switch deliveredStatus {
	case store.TelegramDeliverySent:
		rp.mu.Lock()
		rp.failedTarget = nil
		if act.Kind != pagerActSkip {
			rp.lastNotice = ""
		}
		curU.NextPageIdx++
		rp.advanceUnitCursorLocked()
		rp.mu.Unlock()
		s.syncResultPagerPanel(rp, actor)

	case store.TelegramDeliveryUnknown:
		// Strictly preserve zero blind retry on unknown: NEVER offer retry, advance cursor with honest notice!
		rp.mu.Lock()
		rp.failedTarget = nil
		rp.lastNotice = fmt.Sprintf("上一页（%s 第 %d 页）投递结果未确认（unknown），为避免重复发送不再重发。", curU.View.BackendAlias, pageNum)
		curU.NextPageIdx++
		rp.advanceUnitCursorLocked()
		rp.mu.Unlock()
		s.syncResultPagerPanel(rp, actor)

	case store.TelegramDeliveryRateLimited:
		// M14-R02 + M14-R03-C: Respect retry_after and offer explicit retry (gated by backoff) or skip!
		rp.mu.Lock()
		if retryAfter > 0 {
			rp.recordMediaRateLimitLocked(time.Now().Add(retryAfter))
		}
		rp.failedTarget = &pagerFailureState{
			UnitIdx:      curUIdx,
			PageIdx:      curPIdx,
			BackendAlias: curU.View.BackendAlias,
			PageNum:      pageNum,
			TotalPages:   prepared.TotalPages,
			RateLimited:  true,
		}
		rp.mu.Unlock()
		s.syncResultPagerPanel(rp, actor)

	case store.TelegramDeliveryFailed:
		// M14-R03-C: Update panel honestly with "重试本页" + "跳过本页，加载下一页" recovery buttons!
		rp.mu.Lock()
		rp.failedTarget = &pagerFailureState{
			UnitIdx:      curUIdx,
			PageIdx:      curPIdx,
			BackendAlias: curU.View.BackendAlias,
			PageNum:      pageNum,
			TotalPages:   prepared.TotalPages,
			RateLimited:  false,
		}
		rp.mu.Unlock()
		s.syncResultPagerPanel(rp, actor)
	}
}
