package miaospeed

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestM15ScriptValidationAndSeparation(t *testing.T) {
	baseReq := Request{
		Basics: RequestBasics{ID: "t1", Invoker: "100001"},
		Options: RequestOptions{
			Matrices: []MatrixEntry{
				{Type: MatrixScriptTest, Params: "script#0"},
				{Type: MatrixInboundGeoIP},
			},
		},
		Configs: RequestConfigs{
			ApiVersion: APIV2,
			Scripts: []Script{
				{ID: "script#0", Type: ScriptTypeMedia, Content: "function handler(){return {text:'ok'};}", TimeoutMillis: 5000},
				{ID: "GEOIP_INBOUND", Type: ScriptTypeIP, Content: "function handler(){return {country_code:'US'};}", TimeoutMillis: 5000},
			},
		},
		Vendor:         VendorClash,
		Nodes:          []RequestNode{{Name: "N1", Payload: "name: N1\ntype: ss\n"}},
		RandomSequence: "rand-1",
	}

	if res := ValidateRequest(baseReq, "tok", PreflightPolicy{}); !res.OK() {
		t.Fatalf("valid media+ip script request rejected: %v", res.Errors)
	}

	// TEST_SCRIPT MUST NOT reference a ScriptTypeIP script!
	badGeoRef := baseReq
	badGeoRef.Options.Matrices = []MatrixEntry{{Type: MatrixScriptTest, Params: "GEOIP_INBOUND"}}
	if res := ValidateRequest(badGeoRef, "tok", PreflightPolicy{}); res.OK() {
		t.Fatalf("TEST_SCRIPT referencing ScriptTypeIP must fail validation")
	}

	// Empty script content rejected (never fabricate empty JS).
	emptyContent := baseReq
	emptyContent.Configs.Scripts = []Script{{ID: "script#0", Type: ScriptTypeMedia, Content: "   "}}
	if res := ValidateRequest(emptyContent, "tok", PreflightPolicy{}); res.OK() {
		t.Fatalf("empty script Content must fail validation")
	}

	// Duplicate script ID rejected.
	dupID := baseReq
	dupID.Configs.Scripts = []Script{
		{ID: "script#0", Type: ScriptTypeMedia, Content: "a"},
		{ID: "script#0", Type: ScriptTypeMedia, Content: "b"},
	}
	if res := ValidateRequest(dupID, "tok", PreflightPolicy{}); res.OK() {
		t.Fatalf("duplicate script ID must fail validation")
	}

	// M15-R3: At most 1 ip-type GEO script is allowed per request.
	twoIP := baseReq
	twoIP.Configs.Scripts = []Script{
		{ID: "script#0", Type: ScriptTypeMedia, Content: "function handler(){return {text:'ok'};}", TimeoutMillis: 5000},
		{ID: "GEOIP_INBOUND", Type: ScriptTypeIP, Content: "function handler(){return {country_code:'US'};}", TimeoutMillis: 5000},
		{ID: "GEOIP_OUTBOUND", Type: ScriptTypeIP, Content: "function handler(){return {country_code:'JP'};}", TimeoutMillis: 5000},
	}
	if res := ValidateRequest(twoIP, "tok", PreflightPolicy{}); res.OK() {
		t.Fatalf("2 ip-type GEO scripts in Configs.Scripts must fail validation")
	}
}

func TestM15DecodeScriptStatusesSanitizationAndGeoSanitization(t *testing.T) {
	// 1. Valid business conclusions (including "不解锁", "失败", "失败(IP阻止)", "未知", "自制(JP)", "原生", "非原生").
	validTexts := []string{"解锁(US)", "不解锁", "失败", "失败(IP阻止)", "失败地区", "自制(JP)", "未知", "原生", "非原生", "JP"}
	for _, txt := range validTexts {
		dm := DecodeMatrix(MatrixResponse{
			Type:    MatrixScriptTest,
			Payload: `{"Key":"script#0","Text":"` + txt + `","Background":"186,230,126","TimeElapsed":120}`,
		})
		if dm.Status != MatrixStatusOK || dm.Quality != MatrixQualityValid || dm.QualityReason != "" {
			t.Fatalf("conclusion %q must be MatrixQualityValid, got %+v", txt, dm)
		}
		if dm.Script == nil || dm.Script.Text != txt {
			t.Fatalf("unexpected decoded script for %q: %+v", txt, dm.Script)
		}
	}

	// 1b. M15-R1: Case-insensitive "^N/A\d*$" (e.g. N/A, N/A1..N/A5) is unusable no_data / script_no_response,
	// preserving original Text verbatim even when TimeElapsed is large.
	naPayloads := []struct {
		payload  string
		wantText string
	}{
		{`{"Key":"script#0","Text":"N/A","Background":"142,140,142","TimeElapsed":15000}`, "N/A"},
		{`{"Key":"script#0","Text":"n/a","TimeElapsed":300}`, "n/a"},
		{`{"Key":"script#0","Text":"N/A1","TimeElapsed":120}`, "N/A1"},
		{`{"Key":"script#0","Text":"N/A5","TimeElapsed":200}`, "N/A5"},
		{`{"Key":"script#0","Text":"N/A12","TimeElapsed":200}`, "N/A12"},
	}
	for _, tc := range naPayloads {
		dm := DecodeMatrix(MatrixResponse{Type: MatrixScriptTest, Payload: tc.payload})
		if dm.Status != MatrixStatusOK || dm.Quality != MatrixQualityNoData || dm.QualityReason != ReasonScriptNoResponse {
			t.Fatalf("N/A payload %s: got status=%s quality=%s reason=%s", tc.payload, dm.Status, dm.Quality, dm.QualityReason)
		}
		if dm.Script == nil || dm.Script.Text != tc.wantText {
			t.Fatalf("N/A payload %s must preserve text %q verbatim, got %+v", tc.payload, tc.wantText, dm.Script)
		}
	}

	// 2. M15-R2: Upstream real 5-field wire payloads classify empty Text by effective per-script timeout,
	// and real catch text "脚本出错" as script_error (zero dependency on nonexistent Timeout/Error fields).
	timeoutCases := []struct {
		name     string
		payload  string
		timeouts map[string]uint64
	}{
		{"real_empty_default_10s", `{"Key":"script#0","Text":"","TimeElapsed":10003}`, nil},
		{"real_empty_within_tolerance", `{"Key":"script#0","Text":"","TimeElapsed":9750}`, nil},
		{"real_empty_custom_3s", `{"Key":"script#0","Text":"","TimeElapsed":2900}`, map[string]uint64{"script#0": 3000}},
		{"real_empty_clamped_1s", `{"Key":"script#0","Text":"","TimeElapsed":900}`, map[string]uint64{"script#0": 500}},
		{"explicit_text_timeout_cn", `{"Key":"script#0","Text":"脚本超时","TimeElapsed":5000}`, nil},
	}
	for _, tc := range timeoutCases {
		dm := DecodeMatrixWithScriptTimeouts(MatrixResponse{Type: MatrixScriptTest, Payload: tc.payload}, tc.timeouts)
		if dm.Status != MatrixStatusOK || dm.Quality != MatrixQualityFailed || dm.QualityReason != ReasonScriptTimeout {
			t.Fatalf("timeout case %s (%s): got status=%s quality=%s reason=%s", tc.name, tc.payload, dm.Status, dm.Quality, dm.QualityReason)
		}
	}

	errCases := []struct {
		name     string
		payload  string
		timeouts map[string]uint64
	}{
		{"real_empty_short_elapsed", `{"Key":"script#0","Text":"","TimeElapsed":3}`, nil},
		{"real_whitespace_short_elapsed", `{"Key":"script#0","Text":"  \n\t ","TimeElapsed":5}`, nil},
		{"real_empty_below_custom_timeout", `{"Key":"script#0","Text":"","TimeElapsed":1200}`, map[string]uint64{"script#0": 5000}},
		{"real_disney_catch_text", `{"Key":"script#0","Text":"脚本出错","TimeElapsed":12}`, nil},
		{"explicit_js_typeerror", `{"Key":"script#0","Text":"TypeError: undefined is not a function","TimeElapsed":12}`, nil},
	}
	for _, tc := range errCases {
		dm := DecodeMatrixWithScriptTimeouts(MatrixResponse{Type: MatrixScriptTest, Payload: tc.payload}, tc.timeouts)
		if dm.Status != MatrixStatusOK || dm.Quality != MatrixQualityFailed || dm.QualityReason != ReasonScriptError {
			t.Fatalf("error case %s (%s): got status=%s quality=%s reason=%s", tc.name, tc.payload, dm.Status, dm.Quality, dm.QualityReason)
		}
	}

	// Zero ScriptTestDS struct (missing script ID on backend) -> script_missing.
	missingScript := DecodeMatrix(MatrixResponse{Type: MatrixScriptTest, Payload: `{"Key":"","Text":"","TimeElapsed":0}`})
	if missingScript.Status != MatrixStatusDecodeError || missingScript.Quality != MatrixQualityDecodeError || missingScript.QualityReason != ReasonScriptMissing {
		t.Fatalf("zero script payload expected script_missing, got %+v", missingScript)
	}

	// 3. Control chars, newlines, BiDi override spoofing, and oversized text safely stripped & bounded.
	malicious := "解锁\x00\x07\x1b[31m\r\n\u202eEVIL\u2066\u200b" + strings.Repeat("Z", 300)
	dmMal := DecodeMatrix(MatrixResponse{
		Type:    MatrixScriptTest,
		Payload: `{"Key":"script#0\r\n\u202e","Text":"` + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(malicious, "\x00", `\u0000`), "\x07", `\u0007`), "\x1b", `\u001b`) + `","TimeElapsed":10}`,
	})
	// Re-encode with proper JSON escaping via helper check:
	_ = dmMal
	san := SanitizeMatrixText(malicious, MaxScriptTextRunes)
	if utf8.RuneCountInString(san) > MaxScriptTextRunes {
		t.Fatalf("sanitized text exceeded %d runes: %d", MaxScriptTextRunes, utf8.RuneCountInString(san))
	}
	for _, bad := range []string{"\x00", "\x07", "\x1b", "\r", "\n", "\u202e", "\u2066", "\u200b"} {
		if strings.Contains(san, bad) {
			t.Fatalf("sanitized text still contains forbidden char %q: %q", bad, san)
		}
	}
	if !strings.HasSuffix(san, "…") {
		t.Fatalf("expected truncated ellipsis on oversized text, got %q", san)
	}

	// 4. GEOIP control char / BiDi stripping + IP masking.
	dmGeo := DecodeMatrix(MatrixResponse{
		Type:    MatrixOutboundGeoIP,
		Payload: `{"Domain":"edge.example\r\n\u202e","MainStack":{"country_code":"US\u202e","organization":"Cloud\tFlare\nNet","asn":13335,"ip":"203.0.113.42"}}`,
	})
	if dmGeo.Quality != MatrixQualityValid || dmGeo.GeoIP == nil || dmGeo.GeoIP.MainStack == nil {
		t.Fatalf("unexpected geo decode: %+v", dmGeo)
	}
	if strings.ContainsAny(dmGeo.GeoIP.Domain, "\r\n\u202e") || strings.ContainsAny(dmGeo.GeoIP.MainStack.Org, "\r\n\t") || strings.Contains(dmGeo.GeoIP.MainStack.CountryCode, "\u202e") {
		t.Fatalf("geo text not sanitized: %+v", dmGeo.GeoIP)
	}
	red := dmGeo.GeoIP.RedactedCopy()
	if red.MainStack.IP != "203.0.*.*" {
		t.Fatalf("expected masked IP 203.0.*.*, got %q", red.MainStack.IP)
	}
	// MaskIP & RedactedCopy must be idempotent across Executor + Store + Render layers.
	red2 := red.RedactedCopy()
	if red2.MainStack.IP != "203.0.*.*" {
		t.Fatalf("expected idempotent masked IPv4 203.0.*.*, got %q", red2.MainStack.IP)
	}
	v6Masked := MaskIP("2001:db8::42")
	if v6Masked != "2001:db8:*:*:*:*:*:*" || MaskIP(v6Masked) != v6Masked {
		t.Fatalf("expected idempotent masked IPv6, got %q -> %q", v6Masked, MaskIP(v6Masked))
	}
}
