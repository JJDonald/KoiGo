package miaospeed

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MatrixDecodeStatus distinguishes valid results, unsupported/invalid entries, and parse errors.
type MatrixDecodeStatus string

const (
	MatrixStatusOK            MatrixDecodeStatus = "ok"
	MatrixStatusInvalid       MatrixDecodeStatus = "invalid_matrix"
	MatrixStatusEmptyPayload  MatrixDecodeStatus = "empty_payload"
	MatrixStatusDecodeError   MatrixDecodeStatus = "decode_error"
	MatrixStatusUnknownMatrix MatrixDecodeStatus = "unknown_matrix"
	MatrixStatusMissing       MatrixDecodeStatus = "missing"
)

// MatrixQuality classifies measurement usability independently from wire decode status (T10).
type MatrixQuality string

const (
	MatrixQualityValid       MatrixQuality = "valid"
	MatrixQualityNoData      MatrixQuality = "no_data"
	MatrixQualityUnsupported MatrixQuality = "unsupported"
	MatrixQualityDecodeError MatrixQuality = "decode_error"
	MatrixQualityMissing     MatrixQuality = "missing"
	MatrixQualityFailed      MatrixQuality = "failed"
)

// Enumerable quality/usability reason codes (T10) — describe observed data without guessing remote causes.
const (
	ReasonZeroLatency       = "zero_latency"
	ReasonZeroDownload      = "zero_download"
	ReasonZeroUpload        = "zero_upload"
	ReasonEmptyValues       = "empty_values"
	ReasonEmptyResult       = "empty_result"
	ReasonPacketLossFull    = "packet_loss_100"
	ReasonInvalidMatrix     = "invalid_matrix"
	ReasonUnknownMatrix     = "unknown_matrix"
	ReasonEmptyPayload      = "empty_payload"
	ReasonDecodeError       = "decode_error"
	ReasonScriptMissing     = "script_missing"
	ReasonScriptTimeout     = "script_timeout"
	ReasonScriptError       = "script_error"
	ReasonScriptNoResponse  = "script_no_response"
	ReasonMissingMatrix     = "missing_matrix"
	ReasonBackendInitFailed = "backend_init_failed"
	ReasonConflict          = "conflict"
	ReasonMissing           = "missing"
)

// Display text safety bounds and upstream Miaospeed script timeout semantics (M15 / R2).
const (
	MaxScriptKeyRunes   = 64
	MaxScriptTextRunes  = 128
	MaxScriptColorRunes = 32
	MaxGeoTextRunes     = 64

	// Upstream Miaospeed engine.RunWithTimeout clamps script execution timeout to [1000, 60000]ms.
	MinScriptTimeoutMs     uint64 = 1000
	DefaultScriptTimeoutMs uint64 = 10000
	MaxScriptTimeoutMs     uint64 = 60000

	// ScriptTimeoutToleranceMs tolerates minor timer/scheduling jitter when classifying empty-Text
	// TEST_SCRIPT payloads returned by upstream Miaospeed (vm.Interrupt vs JS error): if Text is
	// empty and TimeElapsed >= clampedEffectiveTimeout - 250ms, classify as script_timeout;
	// otherwise classify as script_error.
	ScriptTimeoutToleranceMs int64 = 250
)

// ClampScriptTimeoutMs normalizes a requested script timeout (ms) using upstream Miaospeed's
// [1000, 60000]ms engine clamp, defaulting 0 to DefaultScriptTimeoutMs (10000ms).
func ClampScriptTimeoutMs(timeoutMs uint64) int64 {
	if timeoutMs == 0 {
		return int64(DefaultScriptTimeoutMs)
	}
	if timeoutMs < MinScriptTimeoutMs {
		return int64(MinScriptTimeoutMs)
	}
	if timeoutMs > MaxScriptTimeoutMs {
		return int64(MaxScriptTimeoutMs)
	}
	return int64(timeoutMs)
}

// MissingScriptMatrix builds an explicit missing-quality DecodedMatrix for a requested TEST_SCRIPT
// entry omitted by the backend, preserving its requested script ID for strict column alignment.
func MissingScriptMatrix(scriptID string) DecodedMatrix {
	return DecodedMatrix{
		Type:          MatrixScriptTest,
		Status:        MatrixStatusMissing,
		Quality:       MatrixQualityMissing,
		QualityReason: ReasonMissingMatrix,
		Script: &ScriptResult{
			Key: SanitizeMatrixText(scriptID, MaxScriptKeyRunes),
		},
	}
}

// MissingMatrix builds an explicit missing-quality DecodedMatrix for a requested matrix that
// the backend omitted from its slot response (R09). Values remain nil (serialized as JSON null).
func MissingMatrix(t MatrixType) DecodedMatrix {
	dm := DecodedMatrix{
		Type:          t,
		Status:        MatrixStatusMissing,
		Quality:       MatrixQualityMissing,
		QualityReason: ReasonMissingMatrix,
	}
	switch t {
	case MatrixRTTPing, MatrixHTTPPing, MatrixMaxRTTPing, MatrixMaxHTTPPing,
		MatrixTotalRTTPing, MatrixTotalHTTPPing, MatrixSDRTT, MatrixSDHTTP:
		dm.Unit = "ms"
	case MatrixPacketLoss:
		dm.Unit = "percent"
	case MatrixAverageSpeed, MatrixMaxSpeed, MatrixPerSecondSpeed:
		dm.Unit = "B/s"
		dm.Capability = "download"
	case MatrixAverageUploadSpeed, MatrixMaxUploadSpeed, MatrixPerSecondUploadSpeed:
		dm.Unit = "B/s"
		dm.Capability = "upload"
	}
	return dm
}

// PerSecondSpeed matches Miaospeed PerSecondSpeedDS (unit: B/s).
// All samples in Speeds are retained without truncating to 20 entries.
type PerSecondSpeed struct {
	Max     uint64   `json:"max"`
	Average uint64   `json:"average"`
	Speeds  []uint64 `json:"speeds"`
}

// GeoInfo matches Miaospeed interfaces.GeoInfo JSON wire tags.
type GeoInfo struct {
	Org           string  `json:"organization,omitempty"`
	Lon           float32 `json:"longitude,omitempty"`
	Lat           float32 `json:"latitude,omitempty"`
	TimeZone      string  `json:"timezone,omitempty"`
	ISP           string  `json:"isp,omitempty"`
	ASN           int     `json:"asn,omitempty"`
	ASNOrg        string  `json:"asn_organization,omitempty"`
	Country       string  `json:"country,omitempty"`
	IP            string  `json:"ip,omitempty"`
	ContinentCode string  `json:"continent_code,omitempty"`
	CountryCode   string  `json:"country_code,omitempty"`
	StackType     string  `json:"stackType,omitempty"`
}

// RedactedCopy returns a copy of GeoInfo with its IP masked for non-privileged views.
func (g *GeoInfo) RedactedCopy() *GeoInfo {
	if g == nil {
		return nil
	}
	cp := *g
	cp.IP = MaskIP(cp.IP)
	return &cp
}

// MultiStacks matches Miaospeed interfaces.MultiStacks for GEOIP_INBOUND and GEOIP_OUTBOUND.
type MultiStacks struct {
	Domain    string     `json:"Domain,omitempty"`
	MainStack *GeoInfo   `json:"MainStack,omitempty"`
	IPv4Stack []*GeoInfo `json:"IPv4Stack,omitempty"`
	IPv6Stack []*GeoInfo `json:"IPv6Stack,omitempty"`
}

// RedactedCopy returns a deep copy with all IP addresses masked.
func (m *MultiStacks) RedactedCopy() *MultiStacks {
	if m == nil {
		return nil
	}
	cp := &MultiStacks{
		Domain:    m.Domain,
		MainStack: m.MainStack.RedactedCopy(),
	}
	if len(m.IPv4Stack) > 0 {
		cp.IPv4Stack = make([]*GeoInfo, len(m.IPv4Stack))
		for i, g := range m.IPv4Stack {
			cp.IPv4Stack[i] = g.RedactedCopy()
		}
	}
	if len(m.IPv6Stack) > 0 {
		cp.IPv6Stack = make([]*GeoInfo, len(m.IPv6Stack))
		for i, g := range m.IPv6Stack {
			cp.IPv6Stack[i] = g.RedactedCopy()
		}
	}
	return cp
}

// HijackResult matches Miaospeed interfaces.HijackDS.
type HijackResult struct {
	SpeedIP string `json:"SpeedIP"`
	RealIP  string `json:"RealIP"`
}

// RedactedCopy returns a copy with SpeedIP and RealIP masked.
func (h *HijackResult) RedactedCopy() *HijackResult {
	if h == nil {
		return nil
	}
	return &HijackResult{
		SpeedIP: MaskIP(h.SpeedIP),
		RealIP:  MaskIP(h.RealIP),
	}
}

// ScriptResult matches Miaospeed interfaces.ScriptTestDS.
type ScriptResult struct {
	Key         string `json:"Key"`
	Text        string `json:"Text"`
	Color       string `json:"Color,omitempty"`
	Background  string `json:"Background,omitempty"`
	TimeElapsed int64  `json:"TimeElapsed"`
}

// DecodedMatrix is the typed, unit-annotated result of decoding one MatrixResponse entry.
// Each matrix is decoded independently so per-column decode errors never discard sibling matrices.
type DecodedMatrix struct {
	Type          MatrixType         `json:"type"`
	Status        MatrixDecodeStatus `json:"status"`
	Quality       MatrixQuality      `json:"quality"`
	QualityReason string             `json:"quality_reason,omitempty"`
	Unit          string             `json:"unit,omitempty"`
	Capability    string             `json:"capability,omitempty"`
	DecodeError   string             `json:"decode_error,omitempty"`

	// Typed values — exactly one matching field is populated when Status == MatrixStatusOK.
	Uint16Value    *uint16         `json:"uint16_value,omitempty"`
	Uint16Values   []uint16        `json:"uint16_values,omitempty"`
	Uint64Value    *uint64         `json:"uint64_value,omitempty"`
	FloatValue     *float64        `json:"float_value,omitempty"`
	IntValues      []int           `json:"int_values,omitempty"`
	StringValue    *string         `json:"string_value,omitempty"`
	PerSecondSpeed *PerSecondSpeed `json:"per_second_speed,omitempty"`
	GeoIP          *MultiStacks    `json:"geoip,omitempty"`
	Hijack         *HijackResult   `json:"hijack,omitempty"`
	Script         *ScriptResult   `json:"script,omitempty"`
}

// DecodeMatrix parses a single MatrixResponse according to Miaospeed DS definitions, using
// DefaultScriptTimeoutMs (10000ms) when classifying empty-Text TEST_SCRIPT payloads.
// Speed values remain in B/s; packet loss remains in 0-100%; RTT/HTTP pings remain in ms.
func DecodeMatrix(raw MatrixResponse) DecodedMatrix {
	return DecodeMatrixWithScriptTimeouts(raw, nil)
}

// DecodeMatrixWithScriptTimeouts parses a single MatrixResponse using per-script effective timeouts
// (keyed by Script.ID) so empty-Text TEST_SCRIPT payloads returned by upstream Miaospeed can be
// accurately classified into script_timeout vs script_error.
func DecodeMatrixWithScriptTimeouts(raw MatrixResponse, scriptTimeouts map[string]uint64) DecodedMatrix {
	out := DecodedMatrix{
		Type: raw.Type,
	}

	if raw.Type == MatrixInvalid {
		out.Status = MatrixStatusInvalid
		out.Quality = MatrixQualityUnsupported
		out.QualityReason = ReasonInvalidMatrix
		return out
	}

	payload := strings.TrimSpace(raw.Payload)
	if payload == "" {
		out.Status = MatrixStatusEmptyPayload
		out.Quality = MatrixQualityDecodeError
		out.QualityReason = ReasonEmptyPayload
		out.DecodeError = "empty matrix payload"
		return out
	}

	switch raw.Type {
	case MatrixRTTPing, MatrixHTTPPing, MatrixMaxRTTPing, MatrixMaxHTTPPing:
		out.Unit = "ms"
		var ds struct {
			Value *uint16 `json:"Value"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Value == nil {
			return decodeErr(out, fmt.Errorf("missing numeric Value field"))
		}
		out.Uint16Value = ds.Value
		out.Status = MatrixStatusOK
		if *ds.Value == 0 {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonZeroLatency
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixTotalRTTPing, MatrixTotalHTTPPing:
		out.Unit = "ms"
		if err := rejectScalarValueMismatch([]byte(payload)); err != nil {
			return decodeErr(out, err)
		}
		var ds struct {
			Values []uint16 `json:"Values"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Values == nil {
			ds.Values = []uint16{}
		}
		out.Uint16Values = ds.Values
		out.Status = MatrixStatusOK
		if len(ds.Values) == 0 {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonEmptyValues
		} else {
			hasPos := false
			for _, v := range ds.Values {
				if v > 0 {
					hasPos = true
					break
				}
			}
			if hasPos {
				out.Quality = MatrixQualityValid
			} else {
				out.Quality = MatrixQualityNoData
				out.QualityReason = ReasonZeroLatency
			}
		}
		return out

	case MatrixSDRTT, MatrixSDHTTP:
		out.Unit = "ms"
		var ds struct {
			Value *float64 `json:"Value"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Value == nil {
			return decodeErr(out, fmt.Errorf("missing float Value field"))
		}
		out.FloatValue = ds.Value
		out.Status = MatrixStatusOK
		// 0.0 standard deviation is legally valid (e.g. single sample or identical samples).
		out.Quality = MatrixQualityValid
		return out

	case MatrixPacketLoss:
		out.Unit = "percent"
		var ds struct {
			Value *float64 `json:"Value"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Value == nil {
			return decodeErr(out, fmt.Errorf("missing packet loss Value field"))
		}
		out.FloatValue = ds.Value
		out.Status = MatrixStatusOK
		// 0% packet loss is legally valid; only 100% loss indicates complete probe failure.
		if *ds.Value >= 100 {
			out.Quality = MatrixQualityFailed
			out.QualityReason = ReasonPacketLossFull
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixHTTPCode:
		if err := rejectScalarValueMismatch([]byte(payload)); err != nil {
			return decodeErr(out, err)
		}
		var ds struct {
			Values []int `json:"Values"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Values == nil {
			ds.Values = []int{}
		}
		out.IntValues = ds.Values
		out.Status = MatrixStatusOK
		hasCode := false
		for _, v := range ds.Values {
			if v > 0 {
				hasCode = true
				break
			}
		}
		if hasCode {
			out.Quality = MatrixQualityValid
		} else {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonEmptyValues
		}
		return out

	case MatrixAverageSpeed, MatrixMaxSpeed, MatrixAverageUploadSpeed, MatrixMaxUploadSpeed:
		out.Unit = "B/s"
		if raw.Type.IsUpload() {
			out.Capability = "upload"
		} else {
			out.Capability = "download"
		}
		var ds struct {
			Value *uint64 `json:"Value"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Value == nil {
			return decodeErr(out, fmt.Errorf("missing speed Value field"))
		}
		out.Uint64Value = ds.Value
		out.Status = MatrixStatusOK
		if *ds.Value == 0 {
			out.Quality = MatrixQualityNoData
			if raw.Type.IsUpload() {
				out.QualityReason = ReasonZeroUpload
			} else {
				out.QualityReason = ReasonZeroDownload
			}
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixPerSecondSpeed, MatrixPerSecondUploadSpeed:
		out.Unit = "B/s"
		if raw.Type.IsUpload() {
			out.Capability = "upload"
		} else {
			out.Capability = "download"
		}
		var ds struct {
			Max     uint64   `json:"Max"`
			Average uint64   `json:"Average"`
			Speeds  []uint64 `json:"Speeds"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Speeds == nil {
			ds.Speeds = []uint64{}
		}
		out.PerSecondSpeed = &PerSecondSpeed{
			Max:     ds.Max,
			Average: ds.Average,
			Speeds:  ds.Speeds,
		}
		out.Status = MatrixStatusOK
		hasPos := ds.Average > 0 || ds.Max > 0
		if !hasPos {
			for _, sp := range ds.Speeds {
				if sp > 0 {
					hasPos = true
					break
				}
			}
		}
		if hasPos {
			out.Quality = MatrixQualityValid
		} else {
			out.Quality = MatrixQualityNoData
			if raw.Type.IsUpload() {
				out.QualityReason = ReasonZeroUpload
			} else {
				out.QualityReason = ReasonZeroDownload
			}
		}
		return out

	case MatrixUDPType:
		var ds struct {
			Value *string `json:"Value"`
		}
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		if ds.Value == nil {
			return decodeErr(out, fmt.Errorf("missing string Value field"))
		}
		out.StringValue = ds.Value
		out.Status = MatrixStatusOK
		if strings.TrimSpace(*ds.Value) == "" {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonEmptyResult
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixInboundGeoIP, MatrixOutboundGeoIP:
		var ds MultiStacks
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		sanitizeMultiStacks(&ds)
		out.GeoIP = &ds
		out.Status = MatrixStatusOK
		if ds.MainStack == nil && len(ds.IPv4Stack) == 0 && len(ds.IPv6Stack) == 0 {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonEmptyResult
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixHijack:
		var ds HijackResult
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
		}
		out.Hijack = &ds
		out.Status = MatrixStatusOK
		if strings.TrimSpace(ds.SpeedIP) == "" && strings.TrimSpace(ds.RealIP) == "" {
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonEmptyResult
		} else {
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixScriptTest:
		// Upstream Miaospeed interfaces.ScriptTestDS exposes strictly 5 wire fields:
		// Key, Text, Color, Background, and TimeElapsed. On vm.Interrupt timeout or JS
		// runtime/compile error, engine.RunWithTimeout returns empty Text with real TimeElapsed.
		var rawDS ScriptResult
		if err := json.Unmarshal([]byte(payload), &rawDS); err != nil {
			return decodeErr(out, err)
		}
		ds := ScriptResult{
			Key:         SanitizeMatrixText(rawDS.Key, MaxScriptKeyRunes),
			Text:        SanitizeMatrixText(rawDS.Text, MaxScriptTextRunes),
			Color:       SanitizeMatrixText(rawDS.Color, MaxScriptColorRunes),
			Background:  SanitizeMatrixText(rawDS.Background, MaxScriptColorRunes),
			TimeElapsed: rawDS.TimeElapsed,
		}
		if ds.Key == "" && ds.Text == "" && ds.TimeElapsed == 0 {
			out.Status = MatrixStatusDecodeError
			out.Quality = MatrixQualityDecodeError
			out.QualityReason = ReasonScriptMissing
			out.DecodeError = "script payload has empty Key and Text (script ID may not exist on backend)"
			out.Script = &ds
			return out
		}
		out.Script = &ds
		out.Status = MatrixStatusOK
		switch {
		case ds.Text == "":
			var reqTimeout uint64
			if scriptTimeouts != nil {
				reqTimeout = scriptTimeouts[ds.Key]
			}
			effTimeoutMs := ClampScriptTimeoutMs(reqTimeout)
			out.Quality = MatrixQualityFailed
			if ds.TimeElapsed >= effTimeoutMs-ScriptTimeoutToleranceMs {
				out.QualityReason = ReasonScriptTimeout
			} else {
				out.QualityReason = ReasonScriptError
			}
		case isScriptNoResponseText(ds.Text):
			// R1: Built-in scripts return "N/A" (or "N/A1"-"N/A5") when proxy/target fails to respond.
			// Keep ds.Text verbatim for display while marking the measurement unusable (no_data).
			out.Quality = MatrixQualityNoData
			out.QualityReason = ReasonScriptNoResponse
		case isExplicitScriptErrorText(ds.Text):
			out.Quality = MatrixQualityFailed
			out.QualityReason = ReasonScriptError
		case isExplicitScriptTimeoutText(ds.Text):
			out.Quality = MatrixQualityFailed
			out.QualityReason = ReasonScriptTimeout
		default:
			// Explicit detection conclusions after reaching the target (including "解锁(US)", "不解锁",
			// "失败", "失败(IP阻止)", "自制(JP)", "未知", "原生", "非原生", etc.) are valid (usable=true).
			out.Quality = MatrixQualityValid
		}
		return out

	case MatrixSleep:
		var obj map[string]any
		if err := json.Unmarshal([]byte(payload), &obj); err != nil {
			return decodeErr(out, err)
		}
		out.Status = MatrixStatusOK
		out.Quality = MatrixQualityValid
		return out

	default:
		out.Status = MatrixStatusUnknownMatrix
		out.Quality = MatrixQualityUnsupported
		out.QualityReason = ReasonUnknownMatrix
		out.DecodeError = fmt.Sprintf("unknown matrix type %q", raw.Type)
		return out
	}
}

func decodeErr(out DecodedMatrix, err error) DecodedMatrix {
	out.Status = MatrixStatusDecodeError
	out.Quality = MatrixQualityDecodeError
	out.QualityReason = ReasonDecodeError
	out.DecodeError = err.Error()
	return out
}

func rejectScalarValueMismatch(raw []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return err
	}
	_, hasValues := keys["Values"]
	_, hasValue := keys["Value"]
	if !hasValues && hasValue {
		return fmt.Errorf("expected array field \"Values\", got scalar field \"Value\"")
	}
	if !hasValues {
		return fmt.Errorf("missing array field \"Values\"")
	}
	return nil
}

// SanitizeMatrixText strips ASCII/C1 control characters, newlines, and Unicode BiDi override /
// zero-width spoofing runes from untrusted backend matrix text and bounds its rune length.
func SanitizeMatrixText(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := false
	for len(raw) > 0 {
		r, sz := utf8.DecodeRuneInString(raw)
		raw = raw[sz:]
		if r == utf8.RuneError && sz == 1 {
			continue
		}
		if r == '\t' || r == '\n' || r == '\r' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if isUnsafeMatrixRune(r) {
			continue
		}
		b.WriteRune(r)
		lastSpace = (r == ' ')
	}
	cleaned := strings.TrimSpace(b.String())
	if maxRunes > 0 && utf8.RuneCountInString(cleaned) > maxRunes {
		rs := []rune(cleaned)
		if maxRunes <= 1 {
			return string(rs[:maxRunes])
		}
		return string(rs[:maxRunes-1]) + "…"
	}
	return cleaned
}

func isUnsafeMatrixRune(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	switch {
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0xfeff:
		return true
	}
	return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)
}

func sanitizeGeoInfo(g *GeoInfo) {
	if g == nil {
		return
	}
	g.Org = SanitizeMatrixText(g.Org, MaxGeoTextRunes)
	g.TimeZone = SanitizeMatrixText(g.TimeZone, MaxGeoTextRunes)
	g.ISP = SanitizeMatrixText(g.ISP, MaxGeoTextRunes)
	g.ASNOrg = SanitizeMatrixText(g.ASNOrg, MaxGeoTextRunes)
	g.Country = SanitizeMatrixText(g.Country, MaxGeoTextRunes)
	g.IP = SanitizeMatrixText(g.IP, MaxGeoTextRunes)
	g.ContinentCode = SanitizeMatrixText(g.ContinentCode, 16)
	g.CountryCode = SanitizeMatrixText(g.CountryCode, 16)
	g.StackType = SanitizeMatrixText(g.StackType, 16)
}

func sanitizeMultiStacks(ms *MultiStacks) {
	if ms == nil {
		return
	}
	ms.Domain = SanitizeMatrixText(ms.Domain, MaxGeoTextRunes)
	sanitizeGeoInfo(ms.MainStack)
	for _, g := range ms.IPv4Stack {
		sanitizeGeoInfo(g)
	}
	for _, g := range ms.IPv6Stack {
		sanitizeGeoInfo(g)
	}
}

// isScriptNoResponseText matches case-insensitive "^N/A\d*$" (e.g. "N/A", "N/A1"-"N/A5"),
// which upstream builtin scripts emit when no HTTP response is received through the proxy.
func isScriptNoResponseText(sanitized string) bool {
	low := strings.ToLower(strings.TrimSpace(sanitized))
	if !strings.HasPrefix(low, "n/a") {
		return false
	}
	for i := 3; i < len(low); i++ {
		if low[i] < '0' || low[i] > '9' {
			return false
		}
	}
	return true
}

func isExplicitScriptTimeoutText(sanitized string) bool {
	low := strings.ToLower(strings.TrimSpace(sanitized))
	if low == "" {
		return false
	}
	switch low {
	case "timeout", "timed out", "script timeout", "execution timeout", "context deadline exceeded",
		"超时", "脚本超时", "执行超时":
		return true
	}
	for _, prefix := range []string{"timeout:", "timeout(", "script timeout:", "超时:", "超时(", "脚本超时:"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func isExplicitScriptErrorText(sanitized string) bool {
	low := strings.ToLower(strings.TrimSpace(sanitized))
	if low == "" {
		return false
	}
	switch low {
	case "脚本出错", "脚本异常", "脚本错误", "引擎错误", "引擎异常",
		"script error", "engine error", "goja error", "js error", "runtime error":
		return true
	}
	for _, prefix := range []string{
		"script error:", "engine error:", "goja error:", "js error:", "runtime error:",
		"syntaxerror:", "typeerror:", "referenceerror:", "rangeerror:", "evalerror:", "urierror:",
		"error:", "exception:", "脚本出错:", "脚本异常:", "脚本错误:", "引擎错误:",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// MaskIP obscures host bits of an IPv4 or IPv6 address for privacy-safe views.
// It is idempotent on already-masked IPv4 ("a.b.*.*"), IPv6 ("a:b:*:*:*:*:*:*"), and "***" values.
func MaskIP(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return ""
	}
	if isAlreadyMaskedIP(trimmed) {
		return trimmed
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "***"
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.*.*", b[0], b[1])
	}
	b := addr.As16()
	return fmt.Sprintf("%x:%x:*:*:*:*:*:*", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]))
}

func isAlreadyMaskedIP(s string) bool {
	if s == "***" {
		return true
	}
	// Check exact masked IPv4: "<0-255>.<0-255>.*.*"
	if parts := strings.Split(s, "."); len(parts) == 4 && parts[2] == "*" && parts[3] == "*" {
		a, err1 := strconv.Atoi(parts[0])
		b, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && a >= 0 && a <= 255 && b >= 0 && b <= 255 &&
			strconv.Itoa(a) == parts[0] && strconv.Itoa(b) == parts[1]
	}
	// Check exact masked IPv6: "<hex16>:<hex16>:*:*:*:*:*:*"
	if parts := strings.Split(s, ":"); len(parts) == 8 &&
		parts[2] == "*" && parts[3] == "*" && parts[4] == "*" && parts[5] == "*" && parts[6] == "*" && parts[7] == "*" {
		a, err1 := strconv.ParseUint(parts[0], 16, 16)
		b, err2 := strconv.ParseUint(parts[1], 16, 16)
		return err1 == nil && err2 == nil && len(parts[0]) >= 1 && len(parts[0]) <= 4 && len(parts[1]) >= 1 && len(parts[1]) <= 4 &&
			a <= 0xffff && b <= 0xffff
	}
	return false
}
