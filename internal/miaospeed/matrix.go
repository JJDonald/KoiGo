package miaospeed

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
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
	ReasonMissingMatrix     = "missing_matrix"
	ReasonBackendInitFailed = "backend_init_failed"
	ReasonConflict          = "conflict"
	ReasonMissing           = "missing"
)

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

// DecodeMatrix parses a single MatrixResponse according to Miaospeed DS definitions.
// Speed values remain in B/s; packet loss remains in 0-100%; RTT/HTTP pings remain in ms.
func DecodeMatrix(raw MatrixResponse) DecodedMatrix {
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
		var ds ScriptResult
		if err := json.Unmarshal([]byte(payload), &ds); err != nil {
			return decodeErr(out, err)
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
		// Non-empty script outcomes (including "不解锁") are valid measurements.
		out.Quality = MatrixQualityValid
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

// MaskIP obscures host bits of an IPv4 or IPv6 address for privacy-safe views.
func MaskIP(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return ""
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
