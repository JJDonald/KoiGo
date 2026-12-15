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
}

func TestM15DecodeScriptStatusesSanitizationAndGeoSanitization(t *testing.T) {
	// 1. Valid business conclusions (including "不解锁", "失败(IP阻止)", "自制(JP)", "原生", "非原生").
	validTexts := []string{"解锁(US)", "不解锁", "失败", "失败(IP阻止)", "失败地区", "自制(JP)", "原生", "非原生", "JP"}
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

	// 2. Explicit script timeout vs engine error vs missing vs empty result.
	timeoutPayloads := []string{
		`{"Key":"script#0","Text":"超时","TimeElapsed":5000}`,
		`{"Key":"script#0","Text":"Timeout","TimeElapsed":5000}`,
		`{"Key":"script#0","Text":"脚本超时","TimeElapsed":5000}`,
		`{"Key":"script#0","Text":"context deadline exceeded","TimeElapsed":5000}`,
		`{"Key":"script#0","Text":"","Timeout":true,"TimeElapsed":5000}`,
	}
	for _, p := range timeoutPayloads {
		dm := DecodeMatrix(MatrixResponse{Type: MatrixScriptTest, Payload: p})
		if dm.Quality != MatrixQualityFailed || dm.QualityReason != ReasonScriptTimeout {
			t.Fatalf("timeout payload %s: got quality=%s reason=%s", p, dm.Quality, dm.QualityReason)
		}
	}

	errPayloads := []string{
		`{"Key":"script#0","Text":"脚本出错","TimeElapsed":12}`,
		`{"Key":"script#0","Text":"脚本异常","TimeElapsed":12}`,
		`{"Key":"script#0","Text":"TypeError: undefined is not a function","TimeElapsed":12}`,
		`{"Key":"script#0","Text":"JS Error: reference error","TimeElapsed":12}`,
		`{"Key":"script#0","Text":"","Error":"goja panic","TimeElapsed":12}`,
	}
	for _, p := range errPayloads {
		dm := DecodeMatrix(MatrixResponse{Type: MatrixScriptTest, Payload: p})
		if dm.Quality != MatrixQualityFailed || dm.QualityReason != ReasonScriptError {
			t.Fatalf("error payload %s: got quality=%s reason=%s", p, dm.Quality, dm.QualityReason)
		}
	}

	emptyText := DecodeMatrix(MatrixResponse{Type: MatrixScriptTest, Payload: `{"Key":"script#0","Text":"  \n\t ","TimeElapsed":5}`})
	if emptyText.Quality != MatrixQualityNoData || emptyText.QualityReason != ReasonEmptyResult {
		t.Fatalf("empty script text: got quality=%s reason=%s", emptyText.Quality, emptyText.QualityReason)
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
