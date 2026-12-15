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
		"chat_restricted",
		"chat restricted",
		"user_banned_in_channel",
		"channel_private",
		"have no rights to send",
		"need administrator rights",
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
// specifically rejecting the photo format, dimensions, or photo-only size limit that switching
// to lossless sendDocument can resolve (strict allowlist; NEVER matches 429, 403, CHAT_RESTRICTED,
// generic 400 errors, broken chat/topic destinations, or uncertain responses — M14-R02, M14-R09).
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
	if apiErr.ErrorCode != 400 && apiErr.HTTPStatus != 400 {
		return false
	}
	desc := strings.ToLower(apiErr.Description)
	for _, needle := range []string{
		"photo_invalid_dimensions",
		"photo_save_file_invalid",
		"photo_ext_invalid",
		"photo_crop_size_small",
		"photo_too_big",
		"photo is too big",
		"image_process_failed",
		"invalid photo dimensions",
		"photo dimensions",
	} {
		if strings.Contains(desc, needle) {
			return true
		}
	}
	return false
}

// deliverPNGPageWithRetry uploads one already-claimed PNG page via sendPhoto or sendDocument,
// enforcing live zero-time M07 auth and operation validity before send, after every 429 wait,
// and before photo->document fallback (M14-R07-C1), strict 429 exhaustion handling (NEVER falling
// back to sendDocument or bypassing retry_after — M14-R02), single explicit 400 photo->document
// fallback (NEVER on 429/unknown/403/deleted-chat/invalid-topic), and zero duplicate or text-fallback
// sends on unknown responses (§4.2, A23).
//
// httpCtx is used for the actual HTTP POST (preserving truthful `unknown` if a wire-in-flight request
// drops/times out), while waitCtx (and checkActive) govern the cancellable operation lifecycle so
// retiring a pager immediately aborts any 429 retry sleep and records `suppressed`.
func (s *Service) deliverPNGPageWithRetry(
	httpCtx context.Context,
	waitCtx context.Context,
	checkActive func() bool,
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
	if waitCtx == nil {
		waitCtx = httpCtx
	}
	opStillActive := func() bool {
		if s.isShuttingDown() {
			return false
		}
		if httpCtx != nil && httpCtx.Err() != nil {
			return false
		}
		if waitCtx != nil && waitCtx.Err() != nil {
			return false
		}
		if checkActive != nil && !checkActive() {
			return false
		}
		return true
	}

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
	caption := render.FormatResultCaptionForPage(view, pg)
	route := pg.Route.Route
	if route != render.RoutePhoto && route != render.RouteDocument {
		route = render.RouteDocument
	}
	fellBackToDocument := false

	attemptUpload := func() error {
		if !opStillActive() {
			return errSendSuppressed
		}
		if !s.recheckResultReadAuth(httpCtx, scope, actor, ownerID) {
			return errSendSuppressed
		}
		if route == render.RoutePhoto {
			_, err := s.mediaClient.SendPhoto(httpCtx, SendPhotoParams{
				ChatID:          scope.ChatID,
				MessageThreadID: scope.EffectiveThreadID(),
				Filename:        filename,
				Photo:           pngBytes,
				Caption:         caption,
				ProtectContent:  s.cfg.ProtectContent,
			})
			return err
		}
		_, err := s.mediaClient.SendDocument(httpCtx, SendDocumentParams{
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
			// M14-R07-C1: Telegram explicitly rejected the upload (429). If this pager/operation
			// has already been retired or canceled, record suppressed immediately without sleeping!
			if !opStillActive() {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed, false, 0
			}
			wait := extractRetryAfter(err)
			if rlRetries < m13MaxResultRetries {
				rlRetries++
				recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
				if !s.sleepRetryWait(waitCtx, wait) {
					recordStatus(store.TelegramDeliverySuppressed, time.Time{})
					s.stats.resultsSuppressed.Add(1)
					return store.TelegramDeliverySuppressed, false, 0
				}
				// M14-R07-C1 + A23: Recheck BOTH operation validity AND live zero-time M07 auth AFTER 429 wait!
				if !opStillActive() || !s.recheckResultReadAuth(httpCtx, scope, actor, ownerID) {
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
		// Fall back ONCE to sendDocument using the exact same lossless PNG bytes after verifying
		// both operation validity AND live zero-time M07 auth!
		if route == render.RoutePhoto && !fellBackToDocument && isExplicitPhotoFormatRejection(err) {
			if !opStillActive() || !s.recheckResultReadAuth(httpCtx, scope, actor, ownerID) {
				recordStatus(store.TelegramDeliverySuppressed, time.Time{})
				s.stats.resultsSuppressed.Add(1)
				return store.TelegramDeliverySuppressed, false, 0
			}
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
	RowStart int             // 0-based inclusive start row in unit.View.Rows (valid for BOTH PNG & Text — M14-R08-B)
	RowEnd   int             // 0-based exclusive end row in unit.View.Rows (valid for BOTH PNG & Text — M14-R08-B)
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
			IsText:   false,
			Plan:     pl,
			PageNum:  i + 1,
			RowStart: pl.RowStart,
			RowEnd:   pl.RowEnd,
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

func newTextResultPagerUnit(backendID string, unitOrdinal int, view render.UnitResultView, textSlices []render.TextPageSlice, opts render.RenderOptions) *resultPagerUnit {
	items := make([]resultPageItem, len(textSlices))
	for i, sl := range textSlices {
		items[i] = resultPageItem{
			IsText:   true,
			TextBody: sl.Text,
			PageNum:  i + 1,
			RowStart: sl.RowStart,
			RowEnd:   sl.RowEnd,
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

func (u *resultPagerUnit) hasUnrenderedPNGFrom(startIdx int) bool {
	if u == nil {
		return false
	}
	if startIdx < 0 {
		startIdx = 0
	}
	for j := startIdx; j < len(u.Pages); j++ {
		if !u.Pages[j].IsText {
			return true
		}
	}
	return false
}

func spliceTextChunks(pages []resultPageItem, idx int, chunks []render.TextPageSlice) []resultPageItem {
	if len(chunks) == 0 {
		chunks = []render.TextPageSlice{{PageNum: idx + 1}}
	}
	out := make([]resultPageItem, 0, len(pages)-1+len(chunks))
	out = append(out, pages[:idx]...)
	for _, ch := range chunks {
		out = append(out, resultPageItem{
			IsText:   true,
			TextBody: ch.Text,
			RowStart: ch.RowStart,
			RowEnd:   ch.RowEnd,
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
			IsText:   false,
			Plan:     sp,
			PageNum:  idx + i + 1,
			RowStart: sp.RowStart,
			RowEnd:   sp.RowEnd,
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
		// M14-R08-B: Total logical pages are finalized ONLY when this slice reaches the final row
		// of unit.View.Rows (no unrendered PNG pages remain after it). Otherwise pass totalFinalized=false
		// so every complete-line chunk gets truthful sequential PageNum (startPageNum + i) and exact
		// covered row range [RowStart, RowEnd) without speculative "/N" denominators or mismatched chunk headers.
		totalFinalized := pl.RowEnd >= len(unit.View.Rows)
		chunks := render.FormatUnitTextSliceChunks(unit.View, pl.PageNum, totalFinalized, pl.RowStart, pl.RowEnd, MaxMessageTextRunes)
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
		// M14-R08: Whenever unrendered rows still remain after curPlan (RowEnd < len(Rows)),
		// later PNG pages may still dynamically re-paginate under max_encoded_bytes, so mark
		// TotalUncertain=true to render truthful "第 N 页（行 A-B/Total）" instead of a speculative "/2".
		// Once the final page finishes all rows (RowEnd == len(Rows)), TotalPages == PageNum is exact!
		hasFutureRows := curPlan.RowEnd < len(unit.View.Rows)
		curPlan.TotalUncertain = hasFutureRows
		if hasFutureRows {
			curPlan.TotalPages = 0
		} else {
			curPlan.TotalPages = curPlan.PageNum
		}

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
		rendered.TotalPages = curPlan.TotalPages
		rendered.TotalUncertain = curPlan.TotalUncertain
		return preparedResultPage{
			IsText:     false,
			PageNum:    curPlan.PageNum,
			TotalPages: total,
			Rendered:   rendered,
		}, false
	}
}

// unitDeliveryResult summarizes the terminal outcome of delivering one backend unit in DM,
// propagating exhausted rate_limited and unknown notices cleanly to the outer multi-backend loop
// (M14-R02-B, M14-R04).
type unitDeliveryResult struct {
	Suppressed   bool
	DestBroken   bool
	RateLimited  bool
	RetryAfter   time.Duration
	UnknownPages []string
	Overflow     *resultPagerUnit
}

// deliverUnitResultDM delivers one backend unit's results in private DM (PNG when renderer & mediaClient
// are ready and the unit has displayable rows; safe text fallback otherwise).
// Any pages beyond *remainingAutoPages are returned in Overflow (NEVER silently truncated per A23).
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
) unitDeliveryResult {
	// M14-R06: Emit the exact read-only runtime UnitResultView summary before rendering/delivery.
	if s.onUnitViewRendered != nil {
		s.onUnitViewRendered(view.Summary())
	}

	renderOpts := s.buildRenderOptions()
	rowsPerPage := renderOpts.RowsPerPage
	if rowsPerPage <= 0 {
		rowsPerPage = render.DefaultRowsPerPage
	}

	// Empty/all-failed units NEVER generate a fake green PNG; units carrying M15 script or raw GEO
	// columns also use the structured text view until M17 adds script/topo image rendering.
	hasM15TextColumns := len(view.ScriptColumns) > 0 || view.HasGeoRaw
	canAttemptPNG := !hasM15TextColumns && s.mediaClient != nil && s.renderer != nil && s.renderer.Ready() && view.HasDisplayableData
	if !hasM15TextColumns && s.mediaClient != nil && view.HasDisplayableData && (s.renderer == nil || !s.renderer.Ready()) {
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
) unitDeliveryResult {
	plans, planErr := render.PlanPagination(view, opts)
	if planErr != nil {
		// Pre-allocation pixel/dimension guard rejected PNG -> fall back cleanly to safe text (never fail task).
		s.stats.renderFallbacks.Add(1)
		return s.deliverUnitTextPagesDM(ctx, ownerID, actor, scope, destHash, snap, u, unitOrdinal, view, opts.RowsPerPage, opts, suppressRemaining, remainingAutoPages)
	}

	unit := newPNGResultPagerUnit(u.BackendID, unitOrdinal, view, plans, opts)
	if *remainingAutoPages <= 0 {
		unit.NextPageIdx = 0
		return unitDeliveryResult{Overflow: unit}
	}

	var unknownPages []string
	for pIdx := 0; pIdx < len(unit.Pages); pIdx++ {
		if *remainingAutoPages <= 0 {
			unit.NextPageIdx = pIdx
			return unitDeliveryResult{UnknownPages: unknownPages, Overflow: unit}
		}

		pageNum := unit.Pages[pIdx].PageNum
		if s.testBeforeResultPage != nil {
			s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
		}
		// Live zero-time M07 recheck BEFORE rendering!
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			suppressRemaining(u.BackendID, pageNum)
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
		}

		// Unified render + byte-cap repagination + complete-line text fallback (M14-R01-A/B, M14-R08)!
		prepared, canceled := s.prepareUnitPageForDelivery(ctx, unit, pIdx, nil)
		if canceled {
			suppressRemaining(u.BackendID, pageNum)
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
		}
		pageNum = prepared.PageNum

		// Post-render test hook + LIVE ZERO-TIME M07 RECHECK (A23 "绘图后撤权")!
		if !prepared.IsText && s.testAfterRenderPage != nil {
			s.testAfterRenderPage(snap.ID, u.BackendID, pageNum)
		}
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			prepared.Rendered.PNG = nil
			suppressRemaining(u.BackendID, pageNum)
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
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
			return unitDeliveryResult{UnknownPages: unknownPages}
		}
		if !claimedPage {
			prepared.Rendered.PNG = nil
			continue
		}

		var st string
		var broken bool
		var retryAfter time.Duration
		if prepared.IsText {
			st, broken, retryAfter = s.sendTextPageDeliveryWithRetry(ctx, ctx, nil, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, prepared.TextBody)
		} else {
			st, broken, retryAfter = s.deliverPNGPageWithRetry(ctx, ctx, nil, scope, actor, ownerID, snap.ID, destHash, u.BackendID, unitOrdinal, snap.Seq, view, prepared.Rendered)
		}
		prepared.Rendered.PNG = nil

		if st == store.TelegramDeliverySuppressed {
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
		}
		if broken {
			return unitDeliveryResult{DestBroken: true, UnknownPages: unknownPages}
		}
		// M14-R02 & M14-R02-B: Exhausted 429 retries MUST propagate to the outer multi-backend loop
		// immediately so subsequent backends NEVER bypass retry_after!
		if st == store.TelegramDeliveryRateLimited {
			return unitDeliveryResult{RateLimited: true, RetryAfter: retryAfter, UnknownPages: unknownPages}
		}
		if st == store.TelegramDeliveryUnknown {
			unknownPages = append(unknownPages, fmt.Sprintf("%s 第 %d 页", view.BackendAlias, pageNum))
		}
		// M14-R04: Both sent AND unknown (possibly delivered!) consume the auto-delivery logical page budget!
		if st == store.TelegramDeliverySent || st == store.TelegramDeliveryUnknown {
			*remainingAutoPages--
		}
	}
	return unitDeliveryResult{UnknownPages: unknownPages}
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
) unitDeliveryResult {
	slices := render.FormatUnitTextPageSlices(view, rowsPerPage, MaxMessageTextRunes)
	unit := newTextResultPagerUnit(u.BackendID, unitOrdinal, view, slices, opts)
	if *remainingAutoPages <= 0 {
		unit.NextPageIdx = 0
		return unitDeliveryResult{Overflow: unit}
	}

	var unknownPages []string
	for pIdx := 0; pIdx < len(unit.Pages); pIdx++ {
		if *remainingAutoPages <= 0 {
			unit.NextPageIdx = pIdx
			return unitDeliveryResult{UnknownPages: unknownPages, Overflow: unit}
		}
		pageNum := unit.Pages[pIdx].PageNum
		if s.testBeforeResultPage != nil {
			s.testBeforeResultPage(snap.ID, u.BackendID, pageNum)
		}
		// Live zero-time M07 recheck BEFORE EVERY SINGLE PAGE (§3.4, A21 "第二页前撤权")!
		if !s.recheckResultReadAuth(ctx, scope, actor, ownerID) {
			suppressRemaining(u.BackendID, pageNum)
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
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
			return unitDeliveryResult{UnknownPages: unknownPages}
		}
		if !claimedPage {
			continue
		}

		st, broken, retryAfter := s.sendTextPageDeliveryWithRetry(ctx, ctx, nil, scope, actor, ownerID, snap.ID, destHash, u.BackendID, pageNum, snap.Seq, unit.Pages[pIdx].TextBody)
		if st == store.TelegramDeliverySuppressed {
			return unitDeliveryResult{Suppressed: true, UnknownPages: unknownPages}
		}
		if broken {
			return unitDeliveryResult{DestBroken: true, UnknownPages: unknownPages}
		}
		if st == store.TelegramDeliveryRateLimited {
			return unitDeliveryResult{RateLimited: true, RetryAfter: retryAfter, UnknownPages: unknownPages}
		}
		if st == store.TelegramDeliveryUnknown {
			unknownPages = append(unknownPages, fmt.Sprintf("%s 第 %d 页", view.BackendAlias, pageNum))
		}
		// M14-R04: Both sent AND unknown consume the auto-delivery logical page budget!
		if st == store.TelegramDeliverySent || st == store.TelegramDeliveryUnknown {
			*remainingAutoPages--
		}
	}
	return unitDeliveryResult{UnknownPages: unknownPages}
}

// sendTextPageDeliveryWithRetry sends one already-claimed text result page with live M07 auth,
// independent cancellable 429 retry wait (M14-R07-C2), strict exhausted-429 status recording,
// unknown preservation on wire-in-flight failures, and broken-dest detection.
func (s *Service) sendTextPageDeliveryWithRetry(
	httpCtx context.Context,
	waitCtx context.Context,
	checkActive func() bool,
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
	if waitCtx == nil {
		waitCtx = httpCtx
	}
	opStillActive := func() bool {
		if s.isShuttingDown() {
			return false
		}
		if httpCtx != nil && httpCtx.Err() != nil {
			return false
		}
		if waitCtx != nil && waitCtx.Err() != nil {
			return false
		}
		if checkActive != nil && !checkActive() {
			return false
		}
		return true
	}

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
		if !opStillActive() {
			return errSendSuppressed
		}
		if !s.recheckResultReadAuth(httpCtx, scope, actor, ownerID) {
			return errSendSuppressed
		}
		_, err := s.sendTextMessage(httpCtx, scope, text, nil, false)
		return err
	}

	err := attemptSend()
	for retry := 0; err != nil && isExplicitRateLimit(err) && retry < m13MaxResultRetries; retry++ {
		if !opStillActive() {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false, 0
		}
		wait := extractRetryAfter(err)
		recordStatus(store.TelegramDeliveryRateLimited, s.now().Add(wait))
		if !s.sleepRetryWait(waitCtx, wait) {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false, 0
		}
		if !opStillActive() || !s.recheckResultReadAuth(httpCtx, scope, actor, ownerID) {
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
		if !opStillActive() {
			recordStatus(store.TelegramDeliverySuppressed, time.Time{})
			s.stats.resultsSuppressed.Add(1)
			return store.TelegramDeliverySuppressed, false, 0
		}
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

	// opCtx / opCancel define an independent, permanently cancellable operation lifecycle for this
	// resultPager instance (derived from s.retryCtx). When retireResultPager runs, opCancel() fires
	// immediately so any in-flight 429 retry wait or panel edit backoff aborts without waiting for
	// retry_after and NEVER sends another page even if the user is re-granted before retry_after
	// expires (M14-R07-C1/C2).
	opCtx    context.Context
	opCancel context.CancelFunc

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
	retired             bool // true once permanently invalidated on auth loss/suppression/broken dest (M14-R07-A/B)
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
			rp.retired = true
			rp.units = nil
			rp.deliveredActions = nil
			rp.failedTarget = nil
		}
		rp.mu.Unlock()
		if expired {
			rp.cancelOp()
			delete(m.pagers, id)
			reaped++
		}
	}
	return reaped
}

func (m *resultPagerManager) clearAll() {
	m.mu.Lock()
	old := m.pagers
	m.pagers = make(map[string]*resultPager)
	m.mu.Unlock()
	for _, rp := range old {
		rp.cancelOp()
	}
}

func (rp *resultPager) cancelOp() {
	if rp != nil && rp.opCancel != nil {
		rp.opCancel()
	}
}

// isActive reports whether rp's independent operation lifecycle is still live (not retired, not closed,
// and opCtx not canceled). Used before every on-demand render/upload/429-retry/fallback (M14-R07-C1/C2).
func (rp *resultPager) isActive() bool {
	if rp == nil {
		return false
	}
	if rp.opCtx != nil && rp.opCtx.Err() != nil {
		return false
	}
	rp.mu.Lock()
	active := !rp.retired && !rp.closed
	rp.mu.Unlock()
	return active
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

func (rp *resultPager) hasUnrenderedPNGLocked() bool {
	for i := rp.curUnitIdx; i < len(rp.units); i++ {
		u := rp.units[i]
		for j := u.NextPageIdx; j < len(u.Pages); j++ {
			if !u.Pages[j].IsText {
				return true
			}
		}
	}
	return false
}

func (rp *resultPager) remainingRowsLocked() int {
	total := 0
	for i := rp.curUnitIdx; i < len(rp.units); i++ {
		u := rp.units[i]
		if u.NextPageIdx < len(u.Pages) {
			p := u.Pages[u.NextPageIdx]
			if len(u.View.Rows) > 0 && p.RowStart >= 0 && p.RowStart < len(u.View.Rows) {
				total += len(u.View.Rows) - p.RowStart
			}
		}
	}
	return total
}

// retireResultPager permanently invalidates rp, removes it from s.resultPagers immediately
// (so ActiveResultPagerCount drops to 0 right away), cancels its independent opCtx so any
// in-flight 429 retry wait or edit backoff aborts immediately (M14-R07-C1/C2), and releases
// cached UnitResultViews/pages as soon as no active background goroutine is reading them (M14-R07-A/B).
func (s *Service) retireResultPager(rp *resultPager) {
	if rp == nil {
		return
	}
	if s.resultPagers != nil {
		s.resultPagers.remove(rp.id)
	}
	rp.mu.Lock()
	rp.closed = true
	rp.retired = true
	rp.failedTarget = nil
	rp.deliveredActions = nil
	if !rp.busy && !rp.editRetryActive {
		rp.units = nil
	}
	rp.mu.Unlock()
	rp.cancelOp()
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
func (rp *resultPager) peekAfterLocked(unitIdx, pageIdx int) (backendAlias string, nextPageNum int, nextTotal int, nextUncertain bool, ok bool) {
	if unitIdx >= 0 && unitIdx < len(rp.units) {
		u := rp.units[unitIdx]
		if pageIdx+1 < u.totalPages() {
			return u.View.BackendAlias, u.Pages[pageIdx+1].PageNum, u.totalPages(), u.hasUnrenderedPNGFrom(pageIdx + 1), true
		}
	}
	for ui := unitIdx + 1; ui < len(rp.units); ui++ {
		u := rp.units[ui]
		if u.NextPageIdx < u.totalPages() {
			return u.View.BackendAlias, u.Pages[u.NextPageIdx].PageNum, u.totalPages(), u.hasUnrenderedPNGFrom(u.NextPageIdx), true
		}
	}
	return "", 0, 0, false, false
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
	closed := rp.closed || rp.retired
	rem := rp.totalRemainingLocked()
	hasUncertainTotal := rp.hasUnrenderedPNGLocked()
	remRows := rp.remainingRowsLocked()
	curU, curUIdx, curPIdx, curTotal, hasNext := rp.peekCurrentLocked()
	var failedCopy *pagerFailureState
	if rp.failedTarget != nil {
		cp := *rp.failedTarget
		failedCopy = &cp
	}
	var afterAlias string
	var afterPageNum, afterTotal int
	var afterUncertain, hasAfter bool
	if failedCopy != nil {
		afterAlias, afterPageNum, afterTotal, afterUncertain, hasAfter = rp.peekAfterLocked(failedCopy.UnitIdx, failedCopy.PageIdx)
	}
	lastNotice := rp.lastNotice
	taskID := rp.taskID
	autoLimit := rp.autoLimit
	var curBackendAlias string
	var curPageNum int
	var curUnitUncertain bool
	var curIsText bool
	var curRowStart, curRowEnd, curTotalRows int
	if hasNext && curU != nil && curPIdx < len(curU.Pages) {
		curItem := curU.Pages[curPIdx]
		curBackendAlias = curU.View.BackendAlias
		curPageNum = curItem.PageNum
		curUnitUncertain = curU.hasUnrenderedPNGFrom(curPIdx)
		curIsText = curItem.IsText
		curRowStart = curItem.RowStart
		curRowEnd = curItem.RowEnd
		curTotalRows = len(curU.View.Rows)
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

	// Format truthful page tag: omit speculative "/N" denominator when unrendered PNG pages remain
	// in that backend unit, and attach exact covered row range for already-finalized text slices (M14-R08, M14-R08-B)!
	formatBtnPageTag := func(alias string, pNum, pTotal int, uncertain bool) string {
		if uncertain || pTotal <= 0 {
			return fmt.Sprintf("%s 第 %d 页", alias, pNum)
		}
		return fmt.Sprintf("%s %d/%d", alias, pNum, pTotal)
	}
	formatTextPageTag := func(alias string, pNum, pTotal int, uncertain bool, knownRows bool, rStart, rEnd, totalRows int) string {
		var base string
		if uncertain || pTotal <= 0 {
			base = fmt.Sprintf("%s 第 %d 页", alias, pNum)
		} else {
			base = fmt.Sprintf("%s 第 %d/%d 页", alias, pNum, pTotal)
		}
		if knownRows && totalRows > 0 && rEnd > rStart {
			return fmt.Sprintf("%s（行 %d-%d/%d）", base, rStart+1, rEnd, totalRows)
		}
		return base
	}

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
				{Text: fmt.Sprintf("重试本页 (%s)", formatBtnPageTag(curBackendAlias, curPageNum, curTotal, curUnitUncertain)), CallbackData: retryData},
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
				{Text: fmt.Sprintf("跳过本页，加载下一页 (%s)", formatBtnPageTag(afterAlias, afterPageNum, afterTotal, afterUncertain)), CallbackData: skipData},
			})
		}
		rows = append(rows, []InlineKeyboardButton{
			{Text: "关闭分页提示", CallbackData: closeData},
		})

		failReason := "发送失败（明确被 Telegram 拒绝）"
		if failedCopy.RateLimited {
			failReason = "多次限流（429），已停止继续重试（请在退避结束后重试或跳过）"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "【结果分页提示】任务 %s\n", taskID)
		fmt.Fprintf(&b, "上次加载 %s 未送达：%s（未重新测速或扣费）。\n", formatTextPageTag(curBackendAlias, curPageNum, curTotal, curUnitUncertain, curIsText, curRowStart, curRowEnd, curTotalRows), failReason)
		if hasAfter {
			if hasUncertainTotal {
				fmt.Fprintf(&b, "您可点击“重试本页”再次发送，或点击“跳过本页，加载下一页”继续查看剩余节点（剩余 %d 条）。", remRows)
			} else if remRows > 0 {
				fmt.Fprintf(&b, "您可点击“重试本页”再次发送，或点击“跳过本页，加载下一页”继续查看剩余页面（剩余 %d 页，共 %d 条节点）。", rem, remRows)
			} else {
				fmt.Fprintf(&b, "您可点击“重试本页”再次发送，或点击“跳过本页，加载下一页”继续查看剩余页面（剩余 %d 页）。", rem)
			}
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
	if hasUncertainTotal {
		fmt.Fprintf(&b, "结果页数超过单次自动发送上限（%d 页），剩余 %d 条节点未静默截断，均已完整保留（总页数将按编码上限动态确定）。\n", autoLimit, remRows)
	} else if remRows > 0 {
		fmt.Fprintf(&b, "结果总页数超过单次自动发送上限（%d 页），剩余 %d 页（共 %d 条节点）未静默截断，均已完整保留。\n", autoLimit, rem, remRows)
	} else {
		fmt.Fprintf(&b, "结果总页数超过单次自动发送上限（%d 页），剩余 %d 页未静默截断，均已完整保留。\n", autoLimit, rem)
	}
	fmt.Fprintf(&b, "下一待加载：%s（仅发起人本人可按需翻页，不会重新测速或扣费）。", formatTextPageTag(curBackendAlias, curPageNum, curTotal, curUnitUncertain, curIsText, curRowStart, curRowEnd, curTotalRows))
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: fmt.Sprintf("加载下一页 (%s)", formatBtnPageTag(curBackendAlias, curPageNum, curTotal, curUnitUncertain)), CallbackData: nextData},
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
	initialNotice string,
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
	parentCtx := s.retryCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	opCtx, opCancel := context.WithCancel(parentCtx)
	stored := false
	defer func() {
		if !stored {
			opCancel()
		}
	}()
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
		opCtx:           opCtx,
		opCancel:        opCancel,
		deliveredRev:    1,
		nextRev:         1,
		units:           overflowUnits,
		lastNotice:      initialNotice,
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
		stored = true
	}
}

// attemptEditResultPagerOnce performs ONE serialized EditMessageText of rp's pagination panel,
// strictly enforcing editRateLimitUntil, live zero-time M07 auth, verified message identity, and
// promoting deliveredRev/deliveredActions ONLY after EditMessageText succeeds (M14-R03-B).
func (s *Service) attemptEditResultPagerOnce(rp *resultPager, actor ExtractedActor) panelEditOutcome {
	rp.editMu.Lock()
	defer rp.editMu.Unlock()

	rp.mu.Lock()
	if rp.retired || (rp.opCtx != nil && rp.opCtx.Err() != nil) {
		rp.mu.Unlock()
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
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
	if s.isShuttingDown() || !s.now().Before(rp.expiresAt) || !actor.Identity.IsPrivateDM() {
		return panelEditOutcome{status: store.TelegramDeliverySuppressed}
	}
	if !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		s.retireResultPager(rp)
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
			rp.cancelOp()
		}
		return panelEditOutcome{status: store.TelegramDeliverySent}
	}
	if IsMessageNotModifiedError(eErr) {
		if isTerminalPanel {
			s.resultPagers.remove(rp.id)
			rp.cancelOp()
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
	if rp.retired || rp.editDeliveryUnknown || (rp.opCtx != nil && rp.opCtx.Err() != nil) {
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
			if rp.retired && !rp.busy {
				rp.units = nil
			}
			rp.mu.Unlock()
		}
	}()

	finishOrContinue := func(allowContinue bool) (time.Duration, bool) {
		rp.mu.Lock()
		defer rp.mu.Unlock()
		if allowContinue && !s.isShuttingDown() && !rp.retired && !rp.editDeliveryUnknown && rp.editRetryPending {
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
		if rp.retired && !rp.busy {
			rp.units = nil
		}
		finishedCleanly = true
		return 0, false
	}

	attempts := 0
	waitCtx := rp.opCtx
	if waitCtx == nil {
		waitCtx = s.retryCtx
	}
	for {
		if wait > 0 && !sleepContext(waitCtx, wait) {
			finishOrContinue(false)
			return
		}
		if s.isShuttingDown() || !s.now().Before(rp.expiresAt) || waitCtx.Err() != nil {
			finishOrContinue(false)
			return
		}
		rp.mu.Lock()
		if rp.retired || rp.editDeliveryUnknown {
			rp.editRetryActive = false
			rp.editRetryPending = false
			rp.editRetryWait = 0
			if rp.retired && !rp.busy {
				rp.units = nil
			}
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
		s.retireResultPager(rp)
		answer("分页入口已过期，请发送 /status 重新查看已持久化结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}
	// Live zero-time M07 recheck BEFORE answerCallbackQuery!
	// M14-R07-A: Upon confirmed loss of authorization (revoked/expired), permanently retire rp and
	// release cached views/pages so re-granting later CANNOT revive the old pager button!
	if !s.recheckResultReadAuth(ctx, actor.Scope, actor.Identity, rp.ownerID) {
		s.retireResultPager(rp)
		answer("当前权限已失效，原分页入口已作废；恢复授权后请私聊发送 /status 重新查看结果", true)
		return store.TelegramUpdateOutcomeRejected, true
	}

	nowMono := time.Now()
	rp.mu.Lock()
	if rp.closed || rp.retired {
		rp.mu.Unlock()
		answer("该分页提示已关闭或已作废，请私聊发送 /status 查看结果", true)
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

	// Extract target page identity for SQLite suppressed pre-check (M14-R07-B) before releasing rp.mu.
	var checkBackendID string
	var checkPageNum int
	if act.UnitIdx >= 0 && act.UnitIdx < len(rp.units) {
		u := rp.units[act.UnitIdx]
		if act.PageIdx >= 0 && act.PageIdx < len(u.Pages) {
			checkBackendID = u.BackendID
			checkPageNum = u.Pages[act.PageIdx].PageNum
		}
	}

	switch act.Kind {
	case pagerActClose:
		rp.closed = true
		rp.mu.Unlock()
		if remEditRL > 0 {
			answer("已关闭分页提示，限流退避结束后将自动更新面板", false)
			if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
				s.scheduleResultPagerEditRetry(rp, actor, remEditRL)
			} else {
				s.retireResultPager(rp)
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
				} else {
					s.retireResultPager(rp)
				}
			} else {
				answer("该页已处理，正在同步最新分页按钮…", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, 0)
				} else {
					s.retireResultPager(rp)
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
				} else {
					s.retireResultPager(rp)
				}
			} else {
				answer("上次加载该页失败，正在刷新重试/跳过选项…", false)
				if s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
					s.scheduleResultPagerEditRetry(rp, actor, 0)
				} else {
					s.retireResultPager(rp)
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
			} else {
				s.retireResultPager(rp)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		// M14-R02-C: Unified media rate-limit enforcement across Load, Retry, AND Skip!
		if remMediaRL > 0 {
			rp.mu.Unlock()
			answer("媒体上传正处于限流退避期，请等待退避结束后再操作", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.mu.Unlock()

		// M14-R07-B: Check persisted SQLite suppressed receipt BEFORE answering "正在加载…"!
		if s.hasPagerSuppressedReceipt(ctx, actor.Scope, rp, checkBackendID, checkPageNum) {
			s.retireResultPager(rp)
			answer("该结果投递已因权限变更被抑制，原分页入口已作废；请私聊发送 /status 重新查看已持久化结果（不会重新测速）", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if !s.claimResultPagerBusy(rp, tok.Revision) {
			answer("分页状态已变化或正在加载中，请稍候…", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}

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
			} else {
				s.retireResultPager(rp)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		if remMediaRL > 0 {
			rp.mu.Unlock()
			answer("媒体上传正处于限流退避期，请等待退避结束后再点击重试", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.mu.Unlock()

		if s.hasPagerSuppressedReceipt(ctx, actor.Scope, rp, checkBackendID, checkPageNum) {
			s.retireResultPager(rp)
			answer("该结果投递已因权限变更被抑制，原分页入口已作废；请私聊发送 /status 重新查看已持久化结果（不会重新测速）", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if !s.claimResultPagerBusy(rp, tok.Revision) {
			answer("分页状态已变化或正在加载中，请稍候…", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}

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
			} else {
				s.retireResultPager(rp)
			}
			return store.TelegramUpdateOutcomeCompleted, true
		}
		// M14-R02-C: Skip triggers uploading the next page — MUST enforce active media rate-limit backoff!
		if remMediaRL > 0 {
			rp.mu.Unlock()
			answer("媒体上传正处于限流退避期，请等待退避结束后再操作跳过", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}
		rp.mu.Unlock()

		if s.hasPagerSuppressedReceipt(ctx, actor.Scope, rp, checkBackendID, checkPageNum) {
			s.retireResultPager(rp)
			answer("该结果投递已因权限变更被抑制，原分页入口已作废；请私聊发送 /status 重新查看已持久化结果（不会重新测速）", true)
			return store.TelegramUpdateOutcomeRejected, true
		}
		if !s.claimResultPagerBusy(rp, tok.Revision) {
			answer("分页状态已变化或正在加载中，请稍候…", false)
			return store.TelegramUpdateOutcomeCompleted, true
		}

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

func (s *Service) hasPagerSuppressedReceipt(ctx context.Context, scope ChatScope, rp *resultPager, backendID string, pageNum int) bool {
	if s.store == nil || rp == nil || backendID == "" || pageNum < 1 {
		return false
	}
	pagerDestHash := s.computeResultDestHash(scope, rp.panelMessageID, "pager")
	rec, found, err := s.store.GetTelegramResultDelivery(ctx, s.botKeyHash, rp.taskID, pagerDestHash, backendID, pageNum, m13TextRenderVersion)
	return err == nil && found && rec.DeliveryStatus == store.TelegramDeliverySuppressed
}

func (s *Service) claimResultPagerBusy(rp *resultPager, expectRev int64) bool {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if rp.closed || rp.retired || rp.busy || rp.deliveredRev != expectRev {
		return false
	}
	if rp.mediaRateLimitRemainingLocked(time.Now()) > 0 {
		return false
	}
	rp.busy = true
	return true
}

func (s *Service) launchResultPagerAsync(rp *resultPager, fn func()) {
	s.dispatchMu.Lock()
	if s.dispatchClosed || s.isShuttingDown() {
		s.dispatchMu.Unlock()
		rp.mu.Lock()
		rp.busy = false
		if rp.retired && !rp.editRetryActive {
			rp.units = nil
		}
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
// (fixes M14-R01-B, M14-R02, M14-R02-C, M14-R03-A/B/C, M14-R07-A/B, M14-R08).
func (s *Service) runResultPagerAction(actor ExtractedActor, rp *resultPager, act resultPagerAction) {
	defer func() {
		rp.mu.Lock()
		rp.busy = false
		if rp.retired && !rp.editRetryActive {
			rp.units = nil
		}
		rp.mu.Unlock()
	}()

	// Live zero-time M07 recheck AFTER answerCallbackQuery completes!
	if s.isShuttingDown() || !actor.Identity.IsPrivateDM() {
		return
	}
	if !s.now().Before(rp.expiresAt) || !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		s.retireResultPager(rp)
		return
	}

	allowRetryFailed := false
	rp.mu.Lock()
	if rp.closed || rp.retired {
		rp.mu.Unlock()
		return
	}
	// Belt-and-suspenders M14-R02-C check: NEVER proceed with upload during an active media 429 backoff!
	if rp.mediaRateLimitRemainingLocked(time.Now()) > 0 {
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

	// Unified render + byte-cap repagination + complete-line text fallback (M14-R01-B, M14-R08-B)!
	// Pass rp.opCtx so retiring this pager cancels in-progress rendering immediately (M14-R07-C1/C2).
	prepCtx := rp.opCtx
	if prepCtx == nil {
		prepCtx = s.outboundCtx
	}
	prepared, canceled := s.prepareUnitPageForDelivery(prepCtx, curU, curPIdx, &rp.mu)
	if canceled || !rp.isActive() {
		prepared.Rendered.PNG = nil
		return
	}
	pageNum := prepared.PageNum

	// Post-render test hook + LIVE ZERO-TIME M07 RECHECK (A23 "绘图后撤权", M14-R07-A/B/C1/C2)!
	if !prepared.IsText && s.testAfterRenderPage != nil {
		s.testAfterRenderPage(rp.taskID, curU.BackendID, pageNum)
	}
	if !rp.isActive() || !s.recheckResultReadAuth(s.outboundCtx, actor.Scope, actor.Identity, rp.ownerID) {
		prepared.Rendered.PNG = nil
		s.retireResultPager(rp)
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
		// Reconcile state honestly based on persisted SQLite receipt — NEVER silently hang or revive suppressed!
		switch existing.DeliveryStatus {
		case store.TelegramDeliverySuppressed:
			s.retireResultPager(rp)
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
			s.outboundCtx, rp.opCtx, rp.isActive, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, curU.BackendID, pageNum, rp.seq, prepared.TextBody,
		)
	} else {
		deliveredStatus, broken, retryAfter = s.deliverPNGPageWithRetry(
			s.outboundCtx, rp.opCtx, rp.isActive, actor.Scope, actor.Identity, rp.ownerID, rp.taskID, pagerDestHash, curU.BackendID, curU.UnitOrdinal, rp.seq, curU.View, prepared.Rendered,
		)
	}
	prepared.Rendered.PNG = nil

	if deliveredStatus == store.TelegramDeliverySuppressed {
		// M14-R07-B/C1/C2: Permanently retire rp & release cached views on suppression so re-grant CANNOT revive it!
		s.retireResultPager(rp)
		return
	}
	if broken {
		s.retireResultPager(rp)
		return
	}
	// If rp was retired while the wire-in-flight HTTP request resolved (e.g. unknown or sent),
	// keep the truthful SQLite receipt intact and stop touching the retired panel!
	if !rp.isActive() {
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
