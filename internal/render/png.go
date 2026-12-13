package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"strings"

	"golang.org/x/image/font"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

var (
	ErrRendererNotReady      = errors.New("render: renderer is not initialized with a valid CJK font")
	ErrPixelLimitExceeded    = errors.New("render: planned canvas exceeds max_pixels_per_page")
	ErrDimensionExceeded     = errors.New("render: planned canvas exceeds max width or height")
	ErrEncodedBytesExceeded  = errors.New("render: encoded PNG exceeds max_encoded_bytes even at 1 row per page")
	ErrNoDisplayableUnitData = errors.New("render: unit has no displayable completed/usable rows for PNG rendering")
)

const (
	DefaultRowsPerPage      = 32
	DefaultMaxPixelsPerPage = int64(16_000_000)
	DefaultMaxCanvasWidth   = 4096
	DefaultMaxCanvasHeight  = 16000
	DefaultMaxEncodedBytes  = DefaultDocumentMaxBytes
)

// RenderOptions governs canvas dimensions, pagination, and strict pre-allocation limits (§4.2).
type RenderOptions struct {
	RowsPerPage      int
	MaxPixelsPerPage int64
	MaxWidth         int
	MaxHeight        int
	MaxEncodedBytes  int64
	RouteLimits      MediaRouteLimits
	// Optional explicit canvas overrides (still validated against MaxWidth/MaxHeight/MaxPixelsPerPage
	// BEFORE allocation; useful for exact boundary testing such as 3999 vs 4000 px and >20:1 aspect).
	CanvasWidth  int
	CanvasHeight int
}

// DefaultRenderOptions returns conservative §4.2 rendering bounds.
func DefaultRenderOptions() RenderOptions {
	return RenderOptions{
		RowsPerPage:      DefaultRowsPerPage,
		MaxPixelsPerPage: DefaultMaxPixelsPerPage,
		MaxWidth:         DefaultMaxCanvasWidth,
		MaxHeight:        DefaultMaxCanvasHeight,
		MaxEncodedBytes:  DefaultMaxEncodedBytes,
		RouteLimits:      DefaultMediaRouteLimits(),
	}
}

func normalizeRenderOptions(opts RenderOptions) RenderOptions {
	if opts.RowsPerPage <= 0 {
		opts.RowsPerPage = DefaultRowsPerPage
	}
	if opts.MaxPixelsPerPage <= 0 {
		opts.MaxPixelsPerPage = DefaultMaxPixelsPerPage
	}
	if opts.MaxWidth <= 0 {
		opts.MaxWidth = DefaultMaxCanvasWidth
	}
	if opts.MaxHeight <= 0 {
		opts.MaxHeight = DefaultMaxCanvasHeight
	}
	if opts.MaxEncodedBytes <= 0 {
		opts.MaxEncodedBytes = DefaultMaxEncodedBytes
	}
	if opts.RouteLimits.PhotoMaxDimension <= 0 {
		opts.RouteLimits = DefaultMediaRouteLimits()
	}
	return opts
}

// PagePlan describes the pre-calculated pagination slice and exact canvas size BEFORE allocating pixels.
type PagePlan struct {
	PageNum        int
	TotalPages     int
	TotalUncertain bool // true when later unrendered PNG pages may still dynamically re-paginate (M14-R08)
	RowStart       int
	RowEnd         int
	Width          int
	Height         int
}

// RenderedPage contains one encoded in-memory PNG page and its exact routing decision.
type RenderedPage struct {
	PageNum        int                `json:"page_num"`
	TotalPages     int                `json:"total_pages"`
	TotalUncertain bool               `json:"total_uncertain,omitempty"`
	RowStart       int                `json:"row_start"`
	RowEnd         int                `json:"row_end"`
	Width          int                `json:"width"`
	Height         int                `json:"height"`
	ByteSize       int                `json:"byte_size"`
	Route          MediaRouteDecision `json:"route"`
	PNG            []byte             `json:"-"`
}

// Renderer renders sanitized UnitResultViews into real in-memory PNGs using a validated local font
// bundle and a dedicated bounded concurrency pool (§4.1, §4.2).
type Renderer struct {
	fonts *FontBundle
	pool  *Pool
}

// NewRenderer creates a Renderer bound to a pre-validated FontBundle and dedicated Pool.
func NewRenderer(fonts *FontBundle, pool *Pool) (*Renderer, error) {
	if fonts == nil || fonts.Primary == nil {
		return nil, ErrRendererNotReady
	}
	if pool == nil {
		pool = NewPool(1)
	}
	return &Renderer{fonts: fonts, pool: pool}, nil
}

// Ready reports whether r has a validated CJK font bundle loaded.
func (r *Renderer) Ready() bool {
	return r != nil && r.fonts != nil && r.fonts.Primary != nil
}

// FontLabel returns the sanitized basename of the active CJK font (never full host path).
func (r *Renderer) FontLabel() string {
	if !r.Ready() {
		return ""
	}
	return r.fonts.PrimaryLabel
}

// Pool returns the dedicated bounded render pool.
func (r *Renderer) Pool() *Pool {
	if r == nil {
		return nil
	}
	return r.pool
}

const (
	layoutOuterPad  = 24
	layoutHeaderH   = 92
	layoutColHdrH   = 40
	layoutRowH      = 42
	layoutFooterH   = 62
	layoutBasePingW = 1040
	layoutBaseSpdW  = 1340
	layoutSparkSpdW = 1500
)

func computeBaseCanvasWidth(view UnitResultView, opts RenderOptions) int {
	if opts.CanvasWidth > 0 {
		return opts.CanvasWidth
	}
	if view.Mode == "speed" {
		if view.HasSpeedSeries {
			return layoutSparkSpdW
		}
		return layoutBaseSpdW
	}
	return layoutBasePingW
}

// PlanPagination calculates page boundaries and exact pixel dimensions BEFORE allocating any canvas (§4.2).
// It enforces RowsPerPage, MaxWidth, MaxHeight, and MaxPixelsPerPage strictly up front.
func PlanPagination(view UnitResultView, opts RenderOptions) ([]PagePlan, error) {
	opts = normalizeRenderOptions(opts)
	if !view.HasDisplayableData || len(view.Rows) == 0 {
		return nil, ErrNoDisplayableUnitData
	}

	w := computeBaseCanvasWidth(view, opts)
	if w <= 0 || w > opts.MaxWidth {
		return nil, fmt.Errorf("%w: width=%d max=%d", ErrDimensionExceeded, w, opts.MaxWidth)
	}
	chromeH := layoutOuterPad*2 + layoutHeaderH + layoutColHdrH + layoutFooterH

	// Compute maximum rows per page that fit inside both MaxHeight and MaxPixelsPerPage.
	maxRowsByHeight := (opts.MaxHeight - chromeH) / layoutRowH
	maxHeightByPixels := int(opts.MaxPixelsPerPage / int64(w))
	maxRowsByPixels := (maxHeightByPixels - chromeH) / layoutRowH

	effRows := opts.RowsPerPage
	if maxRowsByHeight < effRows {
		effRows = maxRowsByHeight
	}
	if maxRowsByPixels < effRows {
		effRows = maxRowsByPixels
	}
	if effRows < 1 {
		minH := chromeH + layoutRowH
		if opts.CanvasHeight > minH {
			minH = opts.CanvasHeight
		}
		if minH > opts.MaxHeight {
			return nil, fmt.Errorf("%w: min_height=%d max=%d", ErrDimensionExceeded, minH, opts.MaxHeight)
		}
		return nil, fmt.Errorf("%w: min_pixels=%d max=%d", ErrPixelLimitExceeded, int64(w)*int64(minH), opts.MaxPixelsPerPage)
	}

	totalRows := len(view.Rows)
	totalPages := (totalRows + effRows - 1) / effRows
	plans := make([]PagePlan, 0, totalPages)
	for p := 0; p < totalPages; p++ {
		start := p * effRows
		end := start + effRows
		if end > totalRows {
			end = totalRows
		}
		h := chromeH + (end-start)*layoutRowH
		if opts.CanvasHeight > 0 {
			if opts.CanvasHeight < h {
				h = chromeH + (end-start)*layoutRowH
			} else {
				h = opts.CanvasHeight
			}
		}
		if h > opts.MaxHeight {
			return nil, fmt.Errorf("%w: height=%d max=%d", ErrDimensionExceeded, h, opts.MaxHeight)
		}
		if int64(w)*int64(h) > opts.MaxPixelsPerPage {
			return nil, fmt.Errorf("%w: pixels=%d max=%d", ErrPixelLimitExceeded, int64(w)*int64(h), opts.MaxPixelsPerPage)
		}
		plans = append(plans, PagePlan{
			PageNum:    p + 1,
			TotalPages: totalPages,
			RowStart:   start,
			RowEnd:     end,
			Width:      w,
			Height:     h,
		})
	}
	return plans, nil
}

// PlanSlicePagination plans PNG pages for view.Rows[startRow:] using opts (typically with a reduced
// RowsPerPage), assigning sequential 1-based PageNum starting at startPageNum and TotalPages =
// (startPageNum - 1) + len(newPlans), while enforcing MaxWidth, MaxHeight, and MaxPixelsPerPage
// BEFORE allocating any canvas (M14-R01-A/B).
func PlanSlicePagination(view UnitResultView, startRow int, startPageNum int, opts RenderOptions) ([]PagePlan, error) {
	if startRow < 0 || startRow >= len(view.Rows) {
		return nil, ErrNoDisplayableUnitData
	}
	if startPageNum < 1 {
		startPageNum = 1
	}
	sub := view
	sub.Rows = view.Rows[startRow:]
	subPlans, err := PlanPagination(sub, opts)
	if err != nil {
		return nil, err
	}
	newTotal := (startPageNum - 1) + len(subPlans)
	out := make([]PagePlan, len(subPlans))
	for i, sp := range subPlans {
		sp.PageNum = startPageNum + i
		sp.TotalPages = newTotal
		sp.RowStart += startRow
		sp.RowEnd += startRow
		out[i] = sp
	}
	return out, nil
}

// RepaginateFromIndex preserves already-emitted prefix plans[:curIdx] unchanged and re-plans
// all remaining rows view.Rows[plans[curIdx].RowStart:] using newRowsPerPage while strictly
// re-validating MaxWidth, MaxHeight, and MaxPixelsPerPage BEFORE allocating any canvas (M14-R01-A/B).
func RepaginateFromIndex(view UnitResultView, plans []PagePlan, curIdx int, newRowsPerPage int, opts RenderOptions) ([]PagePlan, error) {
	if curIdx < 0 || curIdx >= len(plans) {
		return nil, ErrDimensionExceeded
	}
	if newRowsPerPage < 1 {
		newRowsPerPage = 1
	}
	opts = normalizeRenderOptions(opts)
	opts.RowsPerPage = newRowsPerPage

	subPlans, err := PlanSlicePagination(view, plans[curIdx].RowStart, curIdx+1, opts)
	if err != nil {
		return nil, err
	}
	out := make([]PagePlan, 0, curIdx+len(subPlans))
	out = append(out, plans[:curIdx]...)
	out = append(out, subPlans...)
	return out, nil
}

// RenderPage renders ONE pre-planned page inside the bounded render pool into an in-memory PNG.
func (r *Renderer) RenderPage(ctx context.Context, view UnitResultView, plan PagePlan, opts RenderOptions) (RenderedPage, error) {
	if !r.Ready() {
		return RenderedPage{}, ErrRendererNotReady
	}
	opts = normalizeRenderOptions(opts)
	if plan.Width <= 0 || plan.Height <= 0 {
		return RenderedPage{}, ErrDimensionExceeded
	}
	if plan.Width > opts.MaxWidth || plan.Height > opts.MaxHeight {
		return RenderedPage{}, fmt.Errorf("%w: %dx%d", ErrDimensionExceeded, plan.Width, plan.Height)
	}
	if int64(plan.Width)*int64(plan.Height) > opts.MaxPixelsPerPage {
		return RenderedPage{}, fmt.Errorf("%w: %dx%d", ErrPixelLimitExceeded, plan.Width, plan.Height)
	}
	if err := r.pool.Acquire(ctx); err != nil {
		return RenderedPage{}, err
	}
	defer r.pool.Release()

	if err := ctx.Err(); err != nil {
		return RenderedPage{}, err
	}

	img, err := r.drawPageImage(view, plan)
	if err != nil {
		return RenderedPage{}, err
	}
	if err := ctx.Err(); err != nil {
		return RenderedPage{}, err
	}

	var buf bytes.Buffer
	enc := &png.Encoder{CompressionLevel: png.DefaultCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return RenderedPage{}, fmt.Errorf("render: encode png: %w", err)
	}
	raw := buf.Bytes()
	route := SelectMediaRoute(plan.Width, plan.Height, int64(len(raw)), opts.RouteLimits)
	return RenderedPage{
		PageNum:        plan.PageNum,
		TotalPages:     plan.TotalPages,
		TotalUncertain: plan.TotalUncertain,
		RowStart:       plan.RowStart,
		RowEnd:         plan.RowEnd,
		Width:          plan.Width,
		Height:         plan.Height,
		ByteSize:       len(raw),
		Route:          route,
		PNG:            raw,
	}, nil
}

// RenderAllPages renders all pages of view, automatically re-paginating with fewer rows per page
// if an encoded PNG exceeds MaxEncodedBytes or RouteLimits.DocumentMaxBytes (§4.2, A23).
func (r *Renderer) RenderAllPages(ctx context.Context, view UnitResultView, opts RenderOptions) ([]RenderedPage, error) {
	if !r.Ready() {
		return nil, ErrRendererNotReady
	}
	opts = normalizeRenderOptions(opts)
	maxBytes := opts.MaxEncodedBytes
	if opts.RouteLimits.DocumentMaxBytes > 0 && opts.RouteLimits.DocumentMaxBytes < maxBytes {
		maxBytes = opts.RouteLimits.DocumentMaxBytes
	}

	curOpts := opts
	for {
		plans, err := PlanPagination(view, curOpts)
		if err != nil {
			return nil, err
		}
		pages := make([]RenderedPage, 0, len(plans))
		oversized := false
		maxRowsOnAnyPage := 0
		for _, pl := range plans {
			if n := pl.RowEnd - pl.RowStart; n > maxRowsOnAnyPage {
				maxRowsOnAnyPage = n
			}
			pg, rErr := r.RenderPage(ctx, view, pl, curOpts)
			if rErr != nil {
				return nil, rErr
			}
			if int64(pg.ByteSize) > maxBytes || pg.Route.NeedsRepagination {
				oversized = true
				break
			}
			pages = append(pages, pg)
		}
		if !oversized {
			return pages, nil
		}
		if maxRowsOnAnyPage <= 1 {
			return nil, ErrEncodedBytesExceeded
		}
		nextRows := maxRowsOnAnyPage / 2
		if nextRows < 1 {
			nextRows = 1
		}
		curOpts.RowsPerPage = nextRows
	}
}

// Theme palette: accessible high-contrast light layout with semantic colors paired with Chinese text.
var (
	colCanvasBg     = color.RGBA{R: 0xF1, G: 0xF5, B: 0xF9, A: 0xFF} // slate-100
	colCardBg       = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	colCardBorder   = color.RGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF} // slate-300
	colHeaderBg     = color.RGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF} // slate-900
	colHeaderTitle  = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	colHeaderSub    = color.RGBA{R: 0xCB, G: 0xD5, B: 0xE1, A: 0xFF}
	colColHdrBg     = color.RGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF} // slate-200
	colColHdrText   = color.RGBA{R: 0x1E, G: 0x29, B: 0x3B, A: 0xFF} // slate-800
	colRowEven      = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}
	colRowOdd       = color.RGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF} // slate-50
	colRowDivider   = color.RGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
	colTextPrimary  = color.RGBA{R: 0x0F, G: 0x17, B: 0x2A, A: 0xFF}
	colTextMuted    = color.RGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xFF} // slate-600
	colFooterBg     = color.RGBA{R: 0xF8, G: 0xFA, B: 0xFC, A: 0xFF}
	colGoodText     = color.RGBA{R: 0x15, G: 0x80, B: 0x3D, A: 0xFF}  // green-700
	colMidText      = color.RGBA{R: 0x03, G: 0x69, B: 0xA1, A: 0xFF}  // sky-700
	colWarnText     = color.RGBA{R: 0xB4, G: 0x53, B: 0x09, A: 0xFF}  // amber-700
	colBadText      = color.RGBA{R: 0xB9, G: 0x1C, B: 0x1C, A: 0xFF}  // red-700
	colSparkStroke  = color.RGBA{R: 0x02, G: 0x84, B: 0xC7, A: 0xFF}  // sky-600
	colSparkFill    = color.NRGBA{R: 0x7D, G: 0xD3, B: 0xFC, A: 0x66} // sky-300 translucent (non-premultiplied)
	colSparkGrid    = color.RGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
	colBadgeOKBg    = color.RGBA{R: 0xDC, G: 0xFC, B: 0xE7, A: 0xFF}
	colBadgeOKFg    = color.RGBA{R: 0x16, G: 0x65, B: 0x34, A: 0xFF}
	colBadgeWarnBg  = color.RGBA{R: 0xFE, G: 0xF3, B: 0xC7, A: 0xFF}
	colBadgeWarnFg  = color.RGBA{R: 0x92, G: 0x40, B: 0x0E, A: 0xFF}
	colBadgeFailBg  = color.RGBA{R: 0xFE, G: 0xE2, B: 0xE2, A: 0xFF}
	colBadgeFailFg  = color.RGBA{R: 0x99, G: 0x1B, B: 0x1B, A: 0xFF}
	colBadgeConfBg  = color.RGBA{R: 0xF3, G: 0xE8, B: 0xFF, A: 0xFF}
	colBadgeConfFg  = color.RGBA{R: 0x6B, G: 0x21, B: 0xA8, A: 0xFF}
	colBadgeMissBg  = color.RGBA{R: 0xE2, G: 0xE8, B: 0xF0, A: 0xFF}
	colBadgeMissFg  = color.RGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xFF}
	colHdrPillOKBg  = color.RGBA{R: 0x16, G: 0x65, B: 0x34, A: 0xFF}
	colHdrPillWrnBg = color.RGBA{R: 0xB4, G: 0x53, B: 0x09, A: 0xFF}
	colHdrPillErrBg = color.RGBA{R: 0x99, G: 0x1B, B: 0x1B, A: 0xFF}
)

type tableColumn struct {
	label   string
	x       int
	w       int
	alignR  bool
	isSpark bool
}

func computeTableColumns(cardX, cardW int, isSpeed, hasSpark bool) []tableColumn {
	innerX := cardX + 16
	innerW := cardW - 32

	idxW := 76
	rttW := 118
	httpW := 118
	avgW := 0
	maxW := 0
	sparkW := 0
	statusW := 162
	if isSpeed {
		avgW = 148
		maxW = 148
		if hasSpark {
			sparkW = 152
		}
	}
	fixedTotal := idxW + rttW + httpW + avgW + maxW + sparkW + statusW
	nameW := innerW - fixedTotal
	if nameW < 160 {
		nameW = 160
	}

	cols := make([]tableColumn, 0, 8)
	curX := innerX
	cols = append(cols, tableColumn{label: "idx", x: curX, w: idxW, alignR: true})
	curX += idxW
	cols = append(cols, tableColumn{label: "节点名称", x: curX + 14, w: nameW - 20})
	curX += nameW
	cols = append(cols, tableColumn{label: "RTT (ms)", x: curX, w: rttW - 10, alignR: true})
	curX += rttW
	cols = append(cols, tableColumn{label: "HTTP (ms)", x: curX, w: httpW - 10, alignR: true})
	curX += httpW
	if isSpeed {
		cols = append(cols, tableColumn{label: "均速", x: curX, w: avgW - 10, alignR: true})
		curX += avgW
		cols = append(cols, tableColumn{label: "峰值", x: curX, w: maxW - 10, alignR: true})
		curX += maxW
		if hasSpark {
			cols = append(cols, tableColumn{label: "逐秒趋势", x: curX + 10, w: sparkW - 20, isSpark: true})
			curX += sparkW
		}
	}
	cols = append(cols, tableColumn{label: "状态", x: curX + 10, w: statusW - 16})
	return cols
}

func (r *Renderer) drawPageImage(view UnitResultView, plan PagePlan) (*image.RGBA, error) {
	// Create fresh per-render font.Face instances (sfnt.Font is safe for concurrent readers; font.Face is not).
	titleFace, err := newOpenTypeFace(r.fonts.Primary, 21)
	if err != nil {
		return nil, err
	}
	defer func() { _ = titleFace.Close() }()

	subFace, err := newOpenTypeFace(r.fonts.Primary, 13.5)
	if err != nil {
		return nil, err
	}
	defer func() { _ = subFace.Close() }()

	bodyFace, err := newOpenTypeFace(r.fonts.Primary, 14.5)
	if err != nil {
		return nil, err
	}
	defer func() { _ = bodyFace.Close() }()

	numFont := r.fonts.Numeric
	if numFont == nil {
		numFont = r.fonts.Primary
	}
	numFace, err := newOpenTypeFace(numFont, 14.5)
	if err != nil {
		return nil, err
	}
	defer func() { _ = numFace.Close() }()

	smallFace, err := newOpenTypeFace(r.fonts.Primary, 12.5)
	if err != nil {
		return nil, err
	}
	defer func() { _ = smallFace.Close() }()

	img := image.NewRGBA(image.Rect(0, 0, plan.Width, plan.Height))
	draw.Draw(img, img.Bounds(), &image.Uniform{C: colCanvasBg}, image.Point{}, draw.Src)

	cardX := layoutOuterPad
	cardY := layoutOuterPad
	cardW := plan.Width - layoutOuterPad*2
	cardH := plan.Height - layoutOuterPad*2

	// Card background + crisp border.
	fillRect(img, cardX, cardY, cardW, cardH, colCardBg)
	strokeRect(img, cardX, cardY, cardW, cardH, colCardBorder)

	// 1. Header banner.
	fillRect(img, cardX, cardY, cardW, layoutHeaderH, colHeaderBg)
	titleStr := fmt.Sprintf("%s · %s · %s", view.Brand, view.BackendAlias, view.ModeLabel)
	drawLeftText(img, titleFace, r.fonts.Primary, cardX+20, cardY+34, cardW-220, colHeaderTitle, titleStr)

	// Status pill on top right of header banner.
	pillBg := colHdrPillOKBg
	switch view.Status {
	case "partial", "cancelled", "interrupted":
		pillBg = colHdrPillWrnBg
	case "failed":
		pillBg = colHdrPillErrBg
	}
	pillText := PrepareTextForFont(r.fonts.Primary, view.StatusLabel)
	pillW := measureTextPx(subFace, pillText) + 24
	if pillW < 76 {
		pillW = 76
	}
	pillX := cardX + cardW - 20 - pillW
	fillRoundedRect(img, pillX, cardY+14, pillW, 28, 6, pillBg)
	drawCenteredText(img, subFace, r.fonts.Primary, pillX, cardY+32, pillW, colHeaderTitle, pillText)

	// Header subtitle line (usable/total, sort, proven download params, page).
	var metaParts []string
	metaParts = append(metaParts, fmt.Sprintf("有效 %d/%d", view.UsableCount, view.TotalCount))
	metaParts = append(metaParts, "排序："+view.SortLabel)
	if view.Mode == "speed" && view.PlanProven && view.DurationS > 0 && view.Threads > 0 {
		metaParts = append(metaParts, fmt.Sprintf("计划：%d秒×%d线程", view.DurationS, view.Threads))
	}
	if plan.TotalUncertain {
		metaParts = append(metaParts, FormatPageLabel(plan.PageNum, plan.TotalPages, plan.RowStart, plan.RowEnd, len(view.Rows), true))
	} else if plan.TotalPages > 1 {
		metaParts = append(metaParts, FormatPageLabel(plan.PageNum, plan.TotalPages, plan.RowStart, plan.RowEnd, len(view.Rows), false))
	}
	if view.ReasonLabel != "" {
		metaParts = append(metaParts, "说明："+view.ReasonLabel)
	}
	drawLeftText(img, subFace, r.fonts.Primary, cardX+20, cardY+68, cardW-40, colHeaderSub, strings.Join(metaParts, "  |  "))

	// 2. Column headers (repeated on EVERY page with explicit units!).
	isSpeed := view.Mode == "speed"
	cols := computeTableColumns(cardX, cardW, isSpeed, view.HasSpeedSeries)
	cols[0].label = view.IndexLabel
	if isSpeed {
		cols[4].label = fmt.Sprintf("均速 (%s)", view.SpeedUnitLabel)
		cols[5].label = fmt.Sprintf("峰值 (%s)", view.SpeedUnitLabel)
	}
	colY := cardY + layoutHeaderH
	fillRect(img, cardX+1, colY, cardW-2, layoutColHdrH, colColHdrBg)
	fillRect(img, cardX+1, colY+layoutColHdrH-1, cardW-2, 1, colCardBorder)
	for _, c := range cols {
		if c.alignR {
			drawRightText(img, subFace, r.fonts.Primary, c.x+c.w, colY+25, c.w, colColHdrText, c.label)
		} else {
			drawLeftText(img, subFace, r.fonts.Primary, c.x, colY+25, c.w, colColHdrText, c.label)
		}
	}

	// 3. Data rows.
	digitW := TabularDigitWidth(numFace)
	rowsY := colY + layoutColHdrH
	pageRows := view.Rows[plan.RowStart:plan.RowEnd]

	// Determine global max B/s across this page's valid sparkline samples for readable relative scale.
	var pageMaxSparkBps float64
	if isSpeed && view.HasSpeedSeries {
		for _, row := range pageRows {
			for _, smp := range row.SpeedSeries {
				if smp.Valid && smp.Bps > pageMaxSparkBps {
					pageMaxSparkBps = smp.Bps
				}
			}
		}
	}

	for idx, row := range pageRows {
		ry := rowsY + idx*layoutRowH
		bg := colRowEven
		if idx%2 == 1 {
			bg = colRowOdd
		}
		fillRect(img, cardX+1, ry, cardW-2, layoutRowH, bg)
		fillRect(img, cardX+1, ry+layoutRowH-1, cardW-2, 1, colRowDivider)
		baseline := ry + 26

		// Col 0: Index (#1..) right-aligned tabular.
		drawTabularRightText(img, numFace, numFont, cols[0].x+cols[0].w, baseline, cols[0].w, digitW, colTextMuted, fmt.Sprintf("#%d", row.DisplayIndex))

		// Col 1: Sanitized node display name truncated by actual rendered pixel width!
		drawLeftText(img, bodyFace, r.fonts.Primary, cols[1].x, baseline, cols[1].w, colTextPrimary, row.Name)

		// Col 2: RTT (ms)
		drawMetricCell(img, numFace, bodyFace, numFont, r.fonts.Primary, cols[2].x+cols[2].w, baseline, cols[2].w, digitW, row.RTT, latencyCellColor(row.RTT))

		// Col 3: HTTP (ms)
		drawMetricCell(img, numFace, bodyFace, numFont, r.fonts.Primary, cols[3].x+cols[3].w, baseline, cols[3].w, digitW, row.HTTP, latencyCellColor(row.HTTP))

		statusColIdx := 4
		if isSpeed {
			drawMetricCell(img, numFace, bodyFace, numFont, r.fonts.Primary, cols[4].x+cols[4].w, baseline, cols[4].w, digitW, row.AvgSpeed, speedCellColor(row.AvgSpeed))
			drawMetricCell(img, numFace, bodyFace, numFont, r.fonts.Primary, cols[5].x+cols[5].w, baseline, cols[5].w, digitW, row.MaxSpeed, speedCellColor(row.MaxSpeed))
			statusColIdx = 6
			if view.HasSpeedSeries {
				drawSparklineCell(img, cols[6].x, ry+7, cols[6].w, layoutRowH-14, row.SpeedSeries, pageMaxSparkBps)
				statusColIdx = 7
			}
		}

		// Status badge (color + Chinese text!).
		badgeBg, badgeFg := statusBadgeColors(row.StatusKind)
		sc := cols[statusColIdx]
		fillRoundedRect(img, sc.x, ry+9, sc.w, layoutRowH-18, 5, badgeBg)
		drawCenteredText(img, smallFace, r.fonts.Primary, sc.x+4, ry+25, sc.w-8, badgeFg, row.StatusText)
	}

	// 4. Footer strip at bottom of card.
	footY := cardY + cardH - layoutFooterH
	fillRect(img, cardX+1, footY, cardW-2, layoutFooterH-1, colFooterBg)
	fillRect(img, cardX+1, footY, cardW-2, 1, colCardBorder)

	var line1Parts []string
	line1Parts = append(line1Parts, fmt.Sprintf("统计口径：有效为已完成且可用子集（完成 %d / 失败 %d / 冲突 %d / 缺失 %d）",
		view.CompletedCount, view.FailedCount, view.ConflictCount, view.MissingCount))
	if isSpeed {
		line1Parts = append(line1Parts, "速度单位："+view.SpeedUnitDesc)
	} else {
		line1Parts = append(line1Parts, "延迟单位：ms（不下载，工作量 0）")
	}
	if view.HasUDP && view.UDPNote != "" {
		line1Parts = append(line1Parts, view.UDPNote)
	}
	drawLeftText(img, smallFace, r.fonts.Primary, cardX+20, footY+24, cardW-40, colTextMuted, strings.Join(line1Parts, "  |  "))

	var line2Parts []string
	line2Parts = append(line2Parts, fmt.Sprintf("时间：%s %s", view.TimestampText, view.TimezoneName))
	line2Parts = append(line2Parts, "页码："+FormatPageLabel(plan.PageNum, plan.TotalPages, plan.RowStart, plan.RowEnd, len(view.Rows), plan.TotalUncertain))
	if view.HasCostSummary {
		if view.CostMismatch {
			line2Parts = append(line2Parts, fmt.Sprintf("账目：计划 %d 节点/%d 工作，结算 %d 节点/%d 工作",
				view.PlannedNodes, view.PlannedWork, view.SettledNodes, view.SettledWork))
		} else {
			line2Parts = append(line2Parts, fmt.Sprintf("账目：计划/结算 %d 节点/%d 工作",
				view.PlannedNodes, view.PlannedWork))
		}
	}
	drawLeftText(img, smallFace, r.fonts.Primary, cardX+20, footY+47, cardW-40, colTextMuted, strings.Join(line2Parts, "  |  "))

	return img, nil
}

func latencyCellColor(c MetricCellView) color.RGBA {
	if c.State != MetricOK || c.Raw == nil || *c.Raw <= 0 {
		if c.State == MetricFailed || c.State == MetricTimeout {
			return colBadText
		}
		return colTextMuted
	}
	ms := *c.Raw
	switch {
	case ms < 100:
		return colGoodText
	case ms <= 250:
		return colWarnText
	default:
		return colBadText
	}
}

func speedCellColor(c MetricCellView) color.RGBA {
	if c.State != MetricOK || c.Raw == nil || *c.Raw <= 0 {
		if c.State == MetricFailed || c.State == MetricTimeout {
			return colBadText
		}
		return colTextMuted
	}
	// Thresholds strictly on raw B/s (never formatted strings!): >=25 MB/s good, >=5 MB/s mid, <5 MB/s warn.
	bps := *c.Raw
	switch {
	case bps >= 25_000_000:
		return colGoodText
	case bps >= 5_000_000:
		return colMidText
	default:
		return colWarnText
	}
}

func statusBadgeColors(kind RowStatusKind) (bg, fg color.RGBA) {
	switch kind {
	case RowStatusOK:
		return colBadgeOKBg, colBadgeOKFg
	case RowStatusFailed:
		return colBadgeFailBg, colBadgeFailFg
	case RowStatusConflict:
		return colBadgeConfBg, colBadgeConfFg
	case RowStatusMissing:
		return colBadgeMissBg, colBadgeMissFg
	default:
		return colBadgeWarnBg, colBadgeWarnFg
	}
}

func drawMetricCell(
	img *image.RGBA,
	numFace, cjkFace font.Face,
	numFont, cjkFont *sfnt.Font,
	rightX, baselineY, maxW int,
	digitW fixed.Int26_6,
	cell MetricCellView,
	fg color.RGBA,
) {
	if cell.State == MetricOK {
		drawTabularRightText(img, numFace, numFont, rightX, baselineY, maxW, digitW, fg, cell.Display)
		return
	}
	drawRightText(img, cjkFace, cjkFont, rightX, baselineY, maxW, fg, cell.Display)
}

func measureTextPx(face font.Face, s string) int {
	d := &font.Drawer{Face: face}
	return d.MeasureString(s).Ceil()
}

func drawLeftText(img *image.RGBA, face font.Face, sf *sfnt.Font, x, baselineY, maxW int, fg color.RGBA, text string) {
	clipped := TruncateToPixelWidth(face, sf, text, maxW)
	if clipped == "" {
		return
	}
	d := &font.Drawer{
		Dst:  img,
		Src:  &image.Uniform{C: fg},
		Face: face,
		Dot:  fixed.P(x, baselineY),
	}
	d.DrawString(clipped)
}

func drawRightText(img *image.RGBA, face font.Face, sf *sfnt.Font, rightX, baselineY, maxW int, fg color.RGBA, text string) {
	clipped := TruncateToPixelWidth(face, sf, text, maxW)
	if clipped == "" {
		return
	}
	d := &font.Drawer{
		Dst:  img,
		Src:  &image.Uniform{C: fg},
		Face: face,
	}
	w := d.MeasureString(clipped)
	d.Dot = fixed.Point26_6{
		X: fixed.I(rightX) - w,
		Y: fixed.I(baselineY),
	}
	d.DrawString(clipped)
}

func drawCenteredText(img *image.RGBA, face font.Face, sf *sfnt.Font, x, baselineY, width int, fg color.RGBA, text string) {
	clipped := TruncateToPixelWidth(face, sf, text, width)
	if clipped == "" {
		return
	}
	d := &font.Drawer{
		Dst:  img,
		Src:  &image.Uniform{C: fg},
		Face: face,
	}
	w := d.MeasureString(clipped)
	d.Dot = fixed.Point26_6{
		X: fixed.I(x) + (fixed.I(width)-w)/2,
		Y: fixed.I(baselineY),
	}
	d.DrawString(clipped)
}

// drawTabularRightText renders text right-aligned with uniform cell width for ASCII digits '0'..'9'.
func drawTabularRightText(img *image.RGBA, face font.Face, sf *sfnt.Font, rightX, baselineY, maxW int, digitW fixed.Int26_6, fg color.RGBA, text string) {
	clipped := TruncateToPixelWidth(face, sf, text, maxW)
	if clipped == "" {
		return
	}
	if digitW <= 0 {
		drawRightText(img, face, sf, rightX, baselineY, maxW, fg, clipped)
		return
	}
	// Compute total tabular width first.
	runes := []rune(clipped)
	var total fixed.Int26_6
	for _, r := range runes {
		if r >= '0' && r <= '9' {
			total += digitW
		} else if adv, ok := face.GlyphAdvance(r); ok {
			total += adv
		}
	}
	curX := fixed.I(rightX) - total
	src := &image.Uniform{C: fg}
	d := &font.Drawer{Dst: img, Src: src, Face: face}
	for _, r := range runes {
		adv, ok := face.GlyphAdvance(r)
		if !ok {
			continue
		}
		if r >= '0' && r <= '9' {
			pad := (digitW - adv) / 2
			d.Dot = fixed.Point26_6{X: curX + pad, Y: fixed.I(baselineY)}
			d.DrawString(string(r))
			curX += digitW
		} else {
			d.Dot = fixed.Point26_6{X: curX, Y: fixed.I(baselineY)}
			d.DrawString(string(r))
			curX += adv
		}
	}
}

func fillRect(img *image.RGBA, x, y, w, h int, c color.RGBA) {
	if w <= 0 || h <= 0 {
		return
	}
	r := image.Rect(x, y, x+w, y+h).Intersect(img.Bounds())
	if r.Empty() {
		return
	}
	draw.Draw(img, r, &image.Uniform{C: c}, image.Point{}, draw.Src)
}

func strokeRect(img *image.RGBA, x, y, w, h int, c color.RGBA) {
	fillRect(img, x, y, w, 1, c)
	fillRect(img, x, y+h-1, w, 1, c)
	fillRect(img, x, y, 1, h, c)
	fillRect(img, x+w-1, y, 1, h, c)
}

func fillRoundedRect(img *image.RGBA, x, y, w, h, radius int, c color.RGBA) {
	if w <= 0 || h <= 0 {
		return
	}
	if radius <= 0 {
		fillRect(img, x, y, w, h, c)
		return
	}
	if radius*2 > w {
		radius = w / 2
	}
	if radius*2 > h {
		radius = h / 2
	}
	z := vector.NewRasterizer(w, h)
	fw, fh, fr := float32(w), float32(h), float32(radius)
	const k = 0.55228475 // cubic Bezier circle approximation
	ck := fr * k
	z.MoveTo(fr, 0)
	z.LineTo(fw-fr, 0)
	z.CubeTo(fw-fr+ck, 0, fw, fr-ck, fw, fr)
	z.LineTo(fw, fh-fr)
	z.CubeTo(fw, fh-fr+ck, fw-fr+ck, fh, fw-fr, fh)
	z.LineTo(fr, fh)
	z.CubeTo(fr-ck, fh, 0, fh-fr+ck, 0, fh-fr)
	z.LineTo(0, fr)
	z.CubeTo(0, fr-ck, fr-ck, 0, fr, 0)
	z.ClosePath()
	z.Draw(img, image.Rect(x, y, x+w, y+h), &image.Uniform{C: c}, image.Point{})
}

// drawSparklineCell renders a crisp mini speed trend graph for contiguous valid SPEED_PER_SECOND
// runs, leaving real gaps broken (NEVER interpolating or zero-filling missing seconds per §4.1).
func drawSparklineCell(img *image.RGBA, x, y, w, h int, samples []SpeedSample, maxBps float64) {
	if w < 12 || h < 8 {
		return
	}
	// Subtle baseline frame.
	fillRect(img, x, y+h-1, w, 1, colSparkGrid)
	if len(samples) < 2 || maxBps <= 0 {
		return
	}
	n := len(samples)
	stepX := float32(w-4) / float32(n-1)
	pointXY := func(i int, bps float64) (float32, float32) {
		px := float32(2) + float32(i)*stepX
		ratio := bps / maxBps
		if ratio > 1 {
			ratio = 1
		}
		if ratio < 0 {
			ratio = 0
		}
		py := float32(h-3) - float32(ratio)*float32(h-6)
		return px, py
	}

	// Render each contiguous valid segment independently so gaps stay visibly broken!
	for i := 0; i < n; {
		if !samples[i].Valid {
			i++
			continue
		}
		segStart := i
		for i < n && samples[i].Valid {
			i++
		}
		segEnd := i - 1
		if segEnd <= segStart {
			// Isolated single valid point -> draw a small crisp dot.
			px, py := pointXY(segStart, samples[segStart].Bps)
			fillRect(img, x+int(math.Round(float64(px)))-1, y+int(math.Round(float64(py)))-1, 3, 3, colSparkStroke)
			continue
		}

		// Area fill under this contiguous run.
		area := vector.NewRasterizer(w, h)
		sx, sy := pointXY(segStart, samples[segStart].Bps)
		area.MoveTo(sx, float32(h-2))
		area.LineTo(sx, sy)
		for j := segStart + 1; j <= segEnd; j++ {
			px, py := pointXY(j, samples[j].Bps)
			area.LineTo(px, py)
		}
		ex, _ := pointXY(segEnd, samples[segEnd].Bps)
		area.LineTo(ex, float32(h-2))
		area.ClosePath()
		area.Draw(img, image.Rect(x, y, x+w, y+h), &image.Uniform{C: colSparkFill}, image.Point{})

		// Stroke polyline along top edge (1.8px thick ribbon).
		stroke := vector.NewRasterizer(w, h)
		const halfThick float32 = 0.9
		for j := segStart; j < segEnd; j++ {
			x0, y0 := pointXY(j, samples[j].Bps)
			x1, y1 := pointXY(j+1, samples[j+1].Bps)
			dx, dy := x1-x0, y1-y0
			dist := float32(math.Hypot(float64(dx), float64(dy)))
			if dist < 0.001 {
				continue
			}
			nx := -dy / dist * halfThick
			ny := dx / dist * halfThick
			stroke.MoveTo(x0+nx, y0+ny)
			stroke.LineTo(x1+nx, y1+ny)
			stroke.LineTo(x1-nx, y1-ny)
			stroke.LineTo(x0-nx, y0-ny)
			stroke.ClosePath()
		}
		stroke.Draw(img, image.Rect(x, y, x+w, y+h), &image.Uniform{C: colSparkStroke}, image.Point{})
	}
}
