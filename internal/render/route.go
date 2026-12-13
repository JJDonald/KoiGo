package render

import (
	"fmt"
	"strings"
)

// MediaRoute identifies whether a rendered PNG should be uploaded via Telegram sendPhoto or sendDocument (§4.2).
type MediaRoute string

const (
	RoutePhoto    MediaRoute = "sendPhoto"
	RouteDocument MediaRoute = "sendDocument"
)

const (
	// DefaultPhotoMaxDimension is the Koipy-compatible strict upper threshold (W < 4000 && H < 4000).
	// It governs sendPhoto vs sendDocument selection and NEVER crops the canvas (§4.2).
	DefaultPhotoMaxDimension = 4000
	// TelegramPhotoMaxDimensionSum is Telegram Bot API's W + H <= 10000 photo constraint.
	TelegramPhotoMaxDimensionSum = 10000
	// TelegramPhotoMaxAspectRatio is Telegram Bot API's max(W/H, H/W) <= 20 photo constraint.
	TelegramPhotoMaxAspectRatio = 20.0
	// DefaultPhotoMaxBytes is Telegram Bot API's 10 MiB photo size limit.
	DefaultPhotoMaxBytes int64 = 10 << 20
	// DefaultDocumentMaxBytes is KoiGo's conservative PNG document byte cap (well below Telegram's 50 MB).
	DefaultDocumentMaxBytes int64 = 20 << 20
	// MaxTelegramCaptionRunes is Telegram Bot API's 1024-rune media caption limit.
	MaxTelegramCaptionRunes = 1024
)

// MediaRouteLimits configures photo-vs-document routing thresholds and encoded byte bounds.
type MediaRouteLimits struct {
	PhotoMaxDimension int
	PhotoMaxSumWH     int
	PhotoMaxAspect    float64
	PhotoMaxBytes     int64
	DocumentMaxBytes  int64
}

// DefaultMediaRouteLimits returns the conservative §4.2 Telegram + Koipy thresholds.
func DefaultMediaRouteLimits() MediaRouteLimits {
	return MediaRouteLimits{
		PhotoMaxDimension: DefaultPhotoMaxDimension,
		PhotoMaxSumWH:     TelegramPhotoMaxDimensionSum,
		PhotoMaxAspect:    TelegramPhotoMaxAspectRatio,
		PhotoMaxBytes:     DefaultPhotoMaxBytes,
		DocumentMaxBytes:  DefaultDocumentMaxBytes,
	}
}

// MediaRouteDecision describes the chosen Telegram upload method and the exact reason code.
type MediaRouteDecision struct {
	Route             MediaRoute `json:"route"`
	Reason            string     `json:"reason"`
	NeedsRepagination bool       `json:"needs_repagination"`
}

// SelectMediaRoute deterministically chooses sendPhoto vs sendDocument (or signals repagination)
// for a rendered PNG with dimensions (width, height) and encoded size byteLen (§4.2, A23).
//
// Rules:
//   - If byteLen > DocumentMaxBytes => NeedsRepagination = true (caller shrinks rows_per_page).
//   - sendPhoto requires ALL of:
//     1. width > 0 && height > 0
//     2. width < PhotoMaxDimension && height < PhotoMaxDimension (strictly < 4000; 3999 => photo, 4000 => document)
//     3. width + height <= PhotoMaxSumWH (10000)
//     4. max(width/height, height/width) <= PhotoMaxAspect (20.0)
//     5. byteLen <= PhotoMaxBytes (10 MiB)
//   - Otherwise => sendDocument (preserving original lossless PNG without cropping).
func SelectMediaRoute(width, height int, byteLen int64, limits MediaRouteLimits) MediaRouteDecision {
	if limits.PhotoMaxDimension <= 0 {
		limits.PhotoMaxDimension = DefaultPhotoMaxDimension
	}
	if limits.PhotoMaxSumWH <= 0 {
		limits.PhotoMaxSumWH = TelegramPhotoMaxDimensionSum
	}
	if limits.PhotoMaxAspect <= 0 {
		limits.PhotoMaxAspect = TelegramPhotoMaxAspectRatio
	}
	if limits.PhotoMaxBytes <= 0 {
		limits.PhotoMaxBytes = DefaultPhotoMaxBytes
	}
	if limits.DocumentMaxBytes <= 0 {
		limits.DocumentMaxBytes = DefaultDocumentMaxBytes
	}

	if byteLen > limits.DocumentMaxBytes {
		return MediaRouteDecision{
			Route:             RouteDocument,
			Reason:            "document_bytes_exceeded",
			NeedsRepagination: true,
		}
	}
	if width <= 0 || height <= 0 {
		return MediaRouteDecision{Route: RouteDocument, Reason: "invalid_dimensions"}
	}
	if width >= limits.PhotoMaxDimension || height >= limits.PhotoMaxDimension {
		return MediaRouteDecision{Route: RouteDocument, Reason: "dimension_at_or_above_photo_threshold"}
	}
	if width+height > limits.PhotoMaxSumWH {
		return MediaRouteDecision{Route: RouteDocument, Reason: "dimension_sum_exceeds_telegram_photo_limit"}
	}
	aspect := float64(width) / float64(height)
	if height > width {
		aspect = float64(height) / float64(width)
	}
	if aspect > limits.PhotoMaxAspect {
		return MediaRouteDecision{Route: RouteDocument, Reason: "aspect_ratio_exceeds_telegram_photo_limit"}
	}
	if byteLen > limits.PhotoMaxBytes {
		return MediaRouteDecision{Route: RouteDocument, Reason: "bytes_exceed_telegram_photo_limit"}
	}
	return MediaRouteDecision{Route: RoutePhoto, Reason: "within_photo_limits"}
}

// SafeResultFilename builds a strictly sanitized ASCII PNG basename such as "koigo-speed-01-p02.png".
// It NEVER embeds user-supplied filenames, URLs, private rule names, node names, or UIDs (§4.2).
func SafeResultFilename(mode string, backendOrdinal, pageNum int) string {
	tag := "ping"
	if strings.EqualFold(strings.TrimSpace(mode), "speed") {
		tag = "speed"
	}
	if backendOrdinal < 1 {
		backendOrdinal = 1
	}
	if pageNum < 1 {
		pageNum = 1
	}
	return fmt.Sprintf("koigo-%s-%02d-p%02d.png", tag, backendOrdinal, pageNum)
}

// FormatPageLabel builds a consistent, non-misleading page label shared across PNG headers/footers
// and Telegram captions (M14-R08). When totalUncertain is true (later unrendered PNG pages may still
// re-paginate dynamically under max_encoded_bytes), it omits any speculative "/N" denominator and shows
// the truthful 1-based current page plus exact row slice (e.g. "第 1 页（行 1-50/100）").
func FormatPageLabel(pageNum, totalPages, rowStart, rowEnd, totalRows int, totalUncertain bool) string {
	if pageNum < 1 {
		pageNum = 1
	}
	hasSlice := totalRows > 0 && rowEnd > rowStart
	if totalUncertain || totalPages <= 0 {
		if hasSlice {
			return fmt.Sprintf("第 %d 页（行 %d-%d/%d）", pageNum, rowStart+1, rowEnd, totalRows)
		}
		return fmt.Sprintf("第 %d 页", pageNum)
	}
	if totalPages > 1 && hasSlice {
		return fmt.Sprintf("第 %d/%d 页（行 %d-%d/%d）", pageNum, totalPages, rowStart+1, rowEnd, totalRows)
	}
	return fmt.Sprintf("第 %d/%d 页", pageNum, totalPages)
}

// FormatResultCaption builds a concise, strictly sanitized Chinese caption (<= 1024 runes)
// accompanying one rendered backend result PNG page (§4.1, §4.2).
// Pass totalPages <= 0 when the final total page count is not yet finalized (M14-R08).
func FormatResultCaption(view UnitResultView, pageNum, totalPages int) string {
	return FormatResultCaptionForPage(view, RenderedPage{
		PageNum:        pageNum,
		TotalPages:     totalPages,
		TotalUncertain: totalPages <= 0,
	})
}

// FormatResultCaptionForPage builds a concise, strictly sanitized Chinese caption (<= 1024 runes)
// matching the exact page numbering semantics rendered on pg's PNG canvas (M14-R08).
func FormatResultCaptionForPage(view UnitResultView, pg RenderedPage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s · %s · %s · %s", view.Brand, view.BackendAlias, view.ModeLabel, view.StatusLabel)
	if pg.TotalUncertain || pg.TotalPages > 1 {
		fmt.Fprintf(&b, " · %s", FormatPageLabel(pg.PageNum, pg.TotalPages, pg.RowStart, pg.RowEnd, len(view.Rows), pg.TotalUncertain))
	}
	fmt.Fprintf(&b, "\n有效 %d/%d · 排序：%s · 序号：%s",
		view.UsableCount, view.TotalCount, view.SortLabel, view.IndexLabel)
	if view.Mode == "speed" {
		if view.PlanProven && view.DurationS > 0 && view.Threads > 0 {
			fmt.Fprintf(&b, "\n参数：%d 秒 × %d 线程 · 单位：%s", view.DurationS, view.Threads, view.SpeedUnitDesc)
		} else {
			fmt.Fprintf(&b, "\n单位：%s", view.SpeedUnitDesc)
		}
	}
	if view.HasCostSummary && view.CostMismatch {
		fmt.Fprintf(&b, "\n账目：计划 %d/%d · 结算 %d/%d", view.PlannedNodes, view.PlannedWork, view.SettledNodes, view.SettledWork)
	}
	if view.HasUDP && view.UDPNote != "" {
		b.WriteString("\n注：" + view.UDPNote)
	}
	return truncateRunes(strings.TrimSpace(b.String()), MaxTelegramCaptionRunes)
}
