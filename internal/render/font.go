package render

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

const (
	// MaxLocalFontFileBytes bounds local font file reads to prevent memory DoS.
	MaxLocalFontFileBytes int64 = 48 << 20 // 48 MiB
)

var (
	ErrMissingResourcesRoot = errors.New("render: resources_root is not configured")
	ErrFontPathInvalid      = errors.New("render: font path must stay strictly within configured local resources_root")
	ErrFontNotFound         = errors.New("render: no valid local CJK font found in resources_root")
	ErrInsufficientCJKFont  = errors.New("render: font lacks required CJK/ASCII glyph coverage")
	ErrFontFileTooLarge     = errors.New("render: font file exceeds maximum allowed size")
)

// requiredProbeRunes verifies that a loaded font actually covers ASCII numerals/letters AND
// representative Chinese UI characters so KoiGo never renders an all-tofu PNG (§4.2).
const requiredProbeRunes = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz./-:%#() 测速节点延迟下载状态完成失败序号排序可用不可用平均峰值任务后端秒线程页单位时间统计有效"

// FontConfig configures strictly local font loading inside an explicitly allowed directory (§4.2).
type FontConfig struct {
	ResourcesRoot string // required explicit local directory
	FontPath      string // optional relative path inside ResourcesRoot (e.g. "fonts/NotoSansSC-Regular.otf")
	MonoFontPath  string // optional relative path inside ResourcesRoot for numeric columns
}

// FontBundle holds validated, read-only parsed OpenType/TrueType fonts safe for concurrent face creation.
type FontBundle struct {
	Primary      *sfnt.Font
	Numeric      *sfnt.Font // optional monospace numeric font; defaults to Primary
	PrimaryLabel string     // sanitized basename only (never full host path!)
	NumericLabel string     // sanitized basename only
}

// LoadFontBundle validates and loads local font file(s) strictly contained inside cfg.ResourcesRoot.
// Remote URLs, path traversal (".."), absolute paths outside ResourcesRoot, symlink escapes,
// corrupt files, and Latin-only fonts lacking Chinese glyph coverage are strictly rejected (§4.2).
func LoadFontBundle(cfg FontConfig) (*FontBundle, error) {
	rawRoot := strings.TrimSpace(cfg.ResourcesRoot)
	if rawRoot == "" {
		return nil, ErrMissingResourcesRoot
	}
	if looksLikeRemoteURL(rawRoot) {
		return nil, fmt.Errorf("%w: remote resources_root URL is forbidden", ErrFontPathInvalid)
	}
	absRoot, err := filepath.Abs(rawRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve resources_root: %v", ErrFontPathInvalid, err)
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: resources_root unavailable", ErrFontNotFound)
	}
	info, err := os.Stat(canonRoot)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: resources_root is not an accessible directory", ErrFontNotFound)
	}

	var primaryFont *sfnt.Font
	var primaryName string

	if fp := strings.TrimSpace(cfg.FontPath); fp != "" {
		resolved, rErr := resolveContainedFontPath(canonRoot, fp)
		if rErr != nil {
			return nil, rErr
		}
		f, pErr := loadAndVerifyCJKFont(resolved)
		if pErr != nil {
			return nil, pErr
		}
		primaryFont = f
		primaryName = filepath.Base(resolved)
	} else {
		f, name, sErr := scanFontsDirForCJK(canonRoot)
		if sErr != nil {
			return nil, sErr
		}
		primaryFont = f
		primaryName = name
	}

	numericFont := primaryFont
	numericName := primaryName
	if mp := strings.TrimSpace(cfg.MonoFontPath); mp != "" {
		resolved, rErr := resolveContainedFontPath(canonRoot, mp)
		if rErr != nil {
			return nil, rErr
		}
		f, pErr := loadAndVerifyASCIIFont(resolved)
		if pErr != nil {
			return nil, pErr
		}
		numericFont = f
		numericName = filepath.Base(resolved)
	}

	return &FontBundle{
		Primary:      primaryFont,
		Numeric:      numericFont,
		PrimaryLabel: primaryName,
		NumericLabel: numericName,
	}, nil
}

func looksLikeRemoteURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "ftp://") {
		return true
	}
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "file") {
		return true
	}
	return false
}

func isAllowedFontExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ttf", ".otf", ".ttc":
		return true
	default:
		return false
	}
}

// resolveContainedFontPath resolves relOrSub strictly inside canonRoot, rejecting URLs,
// absolute paths outside canonRoot, ".." segments, symlink escapes, and unsupported extensions.
func resolveContainedFontPath(canonRoot, rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || looksLikeRemoteURL(p) {
		return "", ErrFontPathInvalid
	}
	if strings.ContainsRune(p, 0) {
		return "", ErrFontPathInvalid
	}
	// Reject explicit absolute paths or upward traversal segments.
	if filepath.IsAbs(p) {
		return "", fmt.Errorf("%w: absolute font_path is forbidden; use a path relative to resources_root", ErrFontPathInvalid)
	}
	cleanRel := filepath.Clean(p)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path traversal is forbidden", ErrFontPathInvalid)
	}
	if !isAllowedFontExt(cleanRel) {
		return "", fmt.Errorf("%w: only local .ttf, .otf, or .ttc fonts are supported", ErrFontPathInvalid)
	}

	joined := filepath.Join(canonRoot, cleanRel)
	canonTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrFontNotFound
		}
		return "", fmt.Errorf("%w: font path resolution failed", ErrFontPathInvalid)
	}
	if !isPathWithinDir(canonRoot, canonTarget) {
		return "", fmt.Errorf("%w: symlink escapes resources_root", ErrFontPathInvalid)
	}
	st, err := os.Stat(canonTarget)
	if err != nil {
		return "", ErrFontNotFound
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%w: target is not a regular file", ErrFontPathInvalid)
	}
	if st.Size() <= 0 || st.Size() > MaxLocalFontFileBytes {
		return "", ErrFontFileTooLarge
	}
	return canonTarget, nil
}

func isPathWithinDir(canonDir, canonTarget string) bool {
	rel, err := filepath.Rel(canonDir, canonTarget)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func scanFontsDirForCJK(canonRoot string) (*sfnt.Font, string, error) {
	// Search <resources_root>/fonts first, then <resources_root> top-level regular font files.
	dirs := []string{filepath.Join(canonRoot, "fonts"), canonRoot}
	var lastCoverageErr error

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if isAllowedFontExt(e.Name()) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			rel, rErr := filepath.Rel(canonRoot, filepath.Join(dir, name))
			if rErr != nil {
				continue
			}
			resolved, cErr := resolveContainedFontPath(canonRoot, rel)
			if cErr != nil {
				continue
			}
			f, pErr := loadAndVerifyCJKFont(resolved)
			if pErr == nil {
				return f, filepath.Base(resolved), nil
			}
			if errors.Is(pErr, ErrInsufficientCJKFont) {
				lastCoverageErr = pErr
			}
		}
	}
	if lastCoverageErr != nil {
		return nil, "", lastCoverageErr
	}
	return nil, "", ErrFontNotFound
}

func readFontBytesBounded(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, ErrFontNotFound
	}
	if !st.Mode().IsRegular() {
		return nil, ErrFontPathInvalid
	}
	if st.Size() <= 0 || st.Size() > MaxLocalFontFileBytes {
		return nil, ErrFontFileTooLarge
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrFontNotFound
	}
	if int64(len(data)) > MaxLocalFontFileBytes {
		return nil, ErrFontFileTooLarge
	}
	return data, nil
}

func parseFontCandidates(path string) ([]*sfnt.Font, error) {
	data, err := readFontBytesBounded(path)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(filepath.Ext(path), ".ttc") {
		col, cErr := opentype.ParseCollection(data)
		if cErr != nil {
			return nil, fmt.Errorf("render: parse font collection failed: %w", cErr)
		}
		n := col.NumFonts()
		if n <= 0 {
			return nil, ErrFontNotFound
		}
		out := make([]*sfnt.Font, 0, n)
		for i := 0; i < n; i++ {
			f, fErr := col.Font(i)
			if fErr == nil && f != nil {
				out = append(out, f)
			}
		}
		if len(out) == 0 {
			return nil, ErrFontNotFound
		}
		return out, nil
	}
	f, err := opentype.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("render: parse font failed: %w", err)
	}
	return []*sfnt.Font{f}, nil
}

func loadAndVerifyCJKFont(path string) (*sfnt.Font, error) {
	candidates, err := parseFontCandidates(path)
	if err != nil {
		return nil, err
	}
	for _, f := range candidates {
		if hasAllGlyphs(f, requiredProbeRunes) {
			return f, nil
		}
	}
	return nil, ErrInsufficientCJKFont
}

func loadAndVerifyASCIIFont(path string) (*sfnt.Font, error) {
	candidates, err := parseFontCandidates(path)
	if err != nil {
		return nil, err
	}
	const asciiDigits = "0123456789./-%#msMBpbis() "
	for _, f := range candidates {
		if hasAllGlyphs(f, asciiDigits) {
			return f, nil
		}
	}
	return nil, fmt.Errorf("%w: numeric font lacks required ASCII digits", ErrInsufficientCJKFont)
}

// HasGlyph reports whether f maps rune r to a real non-.notdef glyph index.
func HasGlyph(f *sfnt.Font, r rune) bool {
	if f == nil {
		return false
	}
	var buf sfnt.Buffer
	idx, err := f.GlyphIndex(&buf, r)
	return err == nil && idx != 0
}

func hasAllGlyphs(f *sfnt.Font, probe string) bool {
	if f == nil {
		return false
	}
	var buf sfnt.Buffer
	for _, r := range probe {
		idx, err := f.GlyphIndex(&buf, r)
		if err != nil || idx == 0 {
			return false
		}
	}
	return true
}

// PrepareTextForFont sanitizes unsafe control/bidi chars and replaces runes missing from f
// (such as unmapped Emoji or rare private-use codepoints) with a safe visible placeholder
// supported by f so rendered PNGs never emit raw .notdef tofu boxes (§4.2).
func PrepareTextForFont(f *sfnt.Font, s string) string {
	clean := SanitizeDisplayText(s)
	if clean == "" || f == nil {
		return clean
	}
	var buf sfnt.Buffer
	fallback := "?"
	if idx, err := f.GlyphIndex(&buf, '?'); err != nil || idx == 0 {
		fallback = "*"
	}

	var b strings.Builder
	b.Grow(len(clean))
	lastWasFallback := false
	for _, r := range clean {
		idx, err := f.GlyphIndex(&buf, r)
		if err == nil && idx != 0 {
			b.WriteRune(r)
			lastWasFallback = false
			continue
		}
		// Collapse consecutive missing runes (e.g. multi-codepoint Emoji / ZWJ / regional indicator pairs)
		// into a single clean readable marker.
		if !lastWasFallback {
			b.WriteString(fallback)
			lastWasFallback = true
		}
	}
	return b.String()
}

// TruncateToPixelWidth truncates s to fit strictly within maxPx rendered pixels using actual
// glyph advances on face, appending an ellipsis ("…" or "...") without ever breaking UTF-8 (§4.2).
func TruncateToPixelWidth(face font.Face, f *sfnt.Font, s string, maxPx int) string {
	prepared := PrepareTextForFont(f, s)
	if prepared == "" || maxPx <= 0 || face == nil {
		return ""
	}
	maxFixed := fixed.I(maxPx)
	d := &font.Drawer{Face: face}
	if d.MeasureString(prepared) <= maxFixed {
		return prepared
	}

	ellipsis := "…"
	if !HasGlyph(f, '…') {
		ellipsis = "..."
	}
	ellWidth := d.MeasureString(ellipsis)
	if ellWidth >= maxFixed {
		return ""
	}
	budget := maxFixed - ellWidth

	runes := []rune(prepared)
	var b strings.Builder
	b.Grow(len(prepared))
	var acc fixed.Int26_6
	prev := rune(-1)
	for _, r := range runes {
		adv, ok := face.GlyphAdvance(r)
		if !ok {
			continue
		}
		var kern fixed.Int26_6
		if prev >= 0 {
			kern = face.Kern(prev, r)
		}
		if acc+kern+adv > budget {
			break
		}
		b.WriteRune(r)
		acc += kern + adv
		prev = r
	}
	// Ensure final output is valid UTF-8 and fits budget strictly.
	out := strings.TrimRight(b.String(), " ") + ellipsis
	if !utf8.ValidString(out) {
		return ellipsis
	}
	return out
}

// TabularDigitWidth computes the uniform advance cell width across ASCII digits '0'..'9'
// so numeric columns stay cleanly right-aligned even with proportional CJK fonts (§4.2).
func TabularDigitWidth(face font.Face) fixed.Int26_6 {
	var maxW fixed.Int26_6
	for r := '0'; r <= '9'; r++ {
		if adv, ok := face.GlyphAdvance(r); ok && adv > maxW {
			maxW = adv
		}
	}
	return maxW
}

func newOpenTypeFace(f *sfnt.Font, sizePt float64) (font.Face, error) {
	return opentype.NewFace(f, &opentype.FaceOptions{
		Size:    sizePt,
		DPI:     72,
		Hinting: font.HintingFull,
	})
}
