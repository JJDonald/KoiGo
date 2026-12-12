package miaospeed

import (
	"fmt"
	"strings"
	"testing"
)

func TestDecodeMatrixAllTypes(t *testing.T) {
	// Verify 35 per-second samples are all retained (never truncated to 20).
	speeds := make([]string, 35)
	for i := range speeds {
		speeds[i] = fmt.Sprintf("%d", (i+1)*100000)
	}
	perSecPayload := fmt.Sprintf(`{"Max":3500000,"Average":1800000,"Speeds":[%s]}`, strings.Join(speeds, ","))

	cases := []struct {
		name   string
		raw    MatrixResponse
		verify func(t *testing.T, d DecodedMatrix)
	}{
		{
			name: "TEST_PING_RTT",
			raw:  MatrixResponse{Type: MatrixRTTPing, Payload: `{"Value":28}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "ms" || d.Uint16Value == nil || *d.Uint16Value != 28 {
					t.Fatalf("unexpected decoded RTT: %+v", d)
				}
			},
		},
		{
			name: "TEST_PING_CONN",
			raw:  MatrixResponse{Type: MatrixHTTPPing, Payload: `{"Value":115}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "ms" || d.Uint16Value == nil || *d.Uint16Value != 115 {
					t.Fatalf("unexpected decoded HTTP ping: %+v", d)
				}
			},
		},
		{
			name: "TEST_PING_TOTAL_RTT Values array",
			raw:  MatrixResponse{Type: MatrixTotalRTTPing, Payload: `{"Values":[20,25,30]}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "ms" || len(d.Uint16Values) != 3 || d.Uint16Values[2] != 30 {
					t.Fatalf("unexpected decoded TotalRTT: %+v", d)
				}
			},
		},
		{
			name: "TEST_PING_TOTAL_CONN rejects scalar Value mismatch",
			raw:  MatrixResponse{Type: MatrixTotalHTTPPing, Payload: `{"Value":99}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusDecodeError || !strings.Contains(d.DecodeError, "Values") {
					t.Fatalf("expected decode error for scalar Value, got %+v", d)
				}
			},
		},
		{
			name: "TEST_PING_SD_RTT float",
			raw:  MatrixResponse{Type: MatrixSDRTT, Payload: `{"Value":3.25}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.FloatValue == nil || *d.FloatValue != 3.25 {
					t.Fatalf("unexpected decoded SDRTT: %+v", d)
				}
			},
		},
		{
			name: "TEST_PING_PACKET_LOSS keeps raw 0-100 percent",
			raw:  MatrixResponse{Type: MatrixPacketLoss, Payload: `{"Value":12.5}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "percent" || d.FloatValue == nil || *d.FloatValue != 12.5 {
					t.Fatalf("unexpected decoded packet loss: %+v", d)
				}
			},
		},
		{
			name: "TEST_HTTP_CODE Values array",
			raw:  MatrixResponse{Type: MatrixHTTPCode, Payload: `{"Values":[204,204]}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || len(d.IntValues) != 2 || d.IntValues[0] != 204 {
					t.Fatalf("unexpected decoded HTTP codes: %+v", d)
				}
			},
		},
		{
			name: "SPEED_AVERAGE stores raw B/s",
			raw:  MatrixResponse{Type: MatrixAverageSpeed, Payload: `{"Value":12500000}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "B/s" || d.Capability != "download" || d.Uint64Value == nil || *d.Uint64Value != 12500000 {
					t.Fatalf("unexpected decoded average speed: %+v", d)
				}
			},
		},
		{
			name: "SPEED_PER_SECOND retains all 35 samples",
			raw:  MatrixResponse{Type: MatrixPerSecondSpeed, Payload: perSecPayload},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Unit != "B/s" || d.PerSecondSpeed == nil || len(d.PerSecondSpeed.Speeds) != 35 {
					t.Fatalf("expected 35 per-second samples, got %+v", d)
				}
				if d.PerSecondSpeed.Max != 3500000 || d.PerSecondSpeed.Average != 1800000 {
					t.Fatalf("unexpected max/avg: %+v", d.PerSecondSpeed)
				}
			},
		},
		{
			name: "USPEED_AVERAGE tagged as upload capability",
			raw:  MatrixResponse{Type: MatrixAverageUploadSpeed, Payload: `{"Value":500000}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Capability != "upload" || d.Unit != "B/s" || *d.Uint64Value != 500000 {
					t.Fatalf("unexpected upload speed: %+v", d)
				}
			},
		},
		{
			name: "UDP_TYPE preserves raw string classification",
			raw:  MatrixResponse{Type: MatrixUDPType, Payload: `{"Value":"FullCone"}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.StringValue == nil || *d.StringValue != "FullCone" {
					t.Fatalf("unexpected UDP type: %+v", d)
				}
			},
		},
		{
			name: "GEOIP_OUTBOUND preserves dual stacks and supports redaction",
			raw:  MatrixResponse{Type: MatrixOutboundGeoIP, Payload: `{"Domain":"example.invalid","IPv4Stack":[{"ip":"203.0.113.42","country_code":"JP","asn":64512}],"IPv6Stack":[{"ip":"2001:db8:85a3::8a2e:370:7334","country_code":"JP"}]}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.GeoIP == nil || len(d.GeoIP.IPv4Stack) != 1 || len(d.GeoIP.IPv6Stack) != 1 {
					t.Fatalf("unexpected GeoIP: %+v", d)
				}
				redacted := d.GeoIP.RedactedCopy()
				if redacted.IPv4Stack[0].IP != "203.0.*.*" {
					t.Fatalf("unexpected masked IPv4: %q", redacted.IPv4Stack[0].IP)
				}
				if !strings.HasPrefix(redacted.IPv6Stack[0].IP, "2001:db8:*") {
					t.Fatalf("unexpected masked IPv6: %q", redacted.IPv6Stack[0].IP)
				}
			},
		},
		{
			name: "TEST_HIJACK_DETECTION decodes and redacts",
			raw:  MatrixResponse{Type: MatrixHijack, Payload: `{"SpeedIP":"198.51.100.10","RealIP":"203.0.113.20"}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Hijack == nil || d.Hijack.SpeedIP != "198.51.100.10" {
					t.Fatalf("unexpected Hijack: %+v", d)
				}
				red := d.Hijack.RedactedCopy()
				if red.SpeedIP != "198.51.*.*" || red.RealIP != "203.0.*.*" {
					t.Fatalf("unexpected redacted hijack: %+v", red)
				}
			},
		},
		{
			name: "TEST_SCRIPT valid result (including not unlocked)",
			raw:  MatrixResponse{Type: MatrixScriptTest, Payload: `{"Key":"netflix","Text":"不解锁","Color":"#ffffff","Background":"#ff0000","TimeElapsed":412}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusOK || d.Script == nil || d.Script.Key != "netflix" || d.Script.Text != "不解锁" || d.Script.TimeElapsed != 412 {
					t.Fatalf("unexpected Script: %+v", d)
				}
			},
		},
		{
			name: "TEST_SCRIPT empty key and text treated as error",
			raw:  MatrixResponse{Type: MatrixScriptTest, Payload: `{"Key":"","Text":"","TimeElapsed":0}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusDecodeError {
					t.Fatalf("expected decode error for missing script result, got %+v", d)
				}
			},
		},
		{
			name: "INVALID matrix",
			raw:  MatrixResponse{Type: MatrixInvalid, Payload: `{}`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusInvalid {
					t.Fatalf("expected invalid status, got %+v", d)
				}
			},
		},
		{
			name: "Malformed JSON reports per-matrix decode_error",
			raw:  MatrixResponse{Type: MatrixRTTPing, Payload: `{bad-json`},
			verify: func(t *testing.T, d DecodedMatrix) {
				if d.Status != MatrixStatusDecodeError || d.DecodeError == "" {
					t.Fatalf("expected decode_error, got %+v", d)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.verify(t, DecodeMatrix(tc.raw))
		})
	}
}
