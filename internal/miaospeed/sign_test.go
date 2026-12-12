package miaospeed

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestOfflineSignatureVectors independently constructs Go Request structs and verifies that
// BuildSigningProjection + SignRequest reproduce the exact byte lengths and SHA-512 URL-safe
// Base64 challenge digests documented in docs/miaospeed-protocol.md section 7.
func TestOfflineSignatureVectors(t *testing.T) {
	const (
		token      = "example"
		buildToken = "one|two"
	)

	baseReq := func(apiVersion APIVersion) Request {
		return Request{
			Basics: RequestBasics{
				ID:        "demo",
				Slave:     "local",
				SlaveName: "A&B",
				Invoker:   "0",
				Version:   "1.0",
			},
			Options: RequestOptions{
				Filter: "",
				Matrices: []MatrixEntry{
					{Type: MatrixRTTPing, Params: ""},
				},
			},
			Configs: RequestConfigs{
				STUNURL:           "",
				DownloadURL:       "",
				DownloadDuration:  3,
				DownloadThreading: 1,
				PingAverageOver:   1,
				PingAddress:       "",
				TaskRetry:         1,
				DNSServers:        []string{},
				TaskTimeout:       3000,
				Scripts:           []Script{},
				ApiVersion:        apiVersion,
			},
			// Non-empty Vendor & Challenge on input must be cleared in signing projection!
			Vendor: VendorClash,
			Nodes: []RequestNode{
				{Name: "示例", Payload: "name: 示例\n"},
			},
			RandomSequence: "demo-only",
			Challenge:      "should-be-cleared-in-projection",
		}
	}

	expectedV1JSON := `{"Basics":{"ID":"demo","Slave":"local","SlaveName":"A\u0026B","Invoker":"0","Version":"1.0"},"Options":{"Filter":"","Matrices":[{"Type":"TEST_PING_RTT","Params":""}]},"Configs":{"STUNURL":"","DownloadURL":"","DownloadDuration":3,"DownloadThreading":1,"PingAverageOver":1,"PingAddress":"","TaskRetry":1,"DNSServers":[],"TaskTimeout":3000,"Scripts":[]},"Vendor":"","Nodes":[{"Name":"示例","Payload":"name: 示例\n"}],"RandomSequence":"demo-only","Challenge":""}`

	cases := []struct {
		name          string
		apiVersion    APIVersion
		wantBytes     int
		wantChallenge string
		wantContains  string
	}{
		{
			name:          "API v1 projection",
			apiVersion:    APIV1,
			wantBytes:     462,
			wantChallenge: "RLfOSXrRZZG4vAWlmVdkQcwEN8-lH70fSAWtse0YdkQgGP8RO5Sm_ECqN3lrh_ZAcUddvpY18TOKgLt5B1lNbQ==",
			wantContains:  `"Scripts":[]}`,
		},
		{
			name:          "API v0 legacy uses v1 projection",
			apiVersion:    APIV0,
			wantBytes:     462,
			wantChallenge: "RLfOSXrRZZG4vAWlmVdkQcwEN8-lH70fSAWtse0YdkQgGP8RO5Sm_ECqN3lrh_ZAcUddvpY18TOKgLt5B1lNbQ==",
			wantContains:  `"Scripts":[]}`,
		},
		{
			name:          "API v2 projection",
			apiVersion:    APIV2,
			wantBytes:     477,
			wantChallenge: "WIKCdBLZa0Z0DKmAXW_M0ygbBzpg8FzOeRLLI7waR-NDrHf99PamU_Fa2itZ0Fho3ae7rl6kdCP4o6tm-SLJbQ==",
			wantContains:  `"Scripts":[],"ApiVersion":2}`,
		},
		{
			name:          "API v3 projection",
			apiVersion:    APIV3,
			wantBytes:     531,
			wantChallenge: "5iUiJiyi115rLxT5Z6OXiymMuIVPTDPqKrZ2qMC3XK8sfiJvQw97C5O86M7CCHdKT_Y67QrvosepQk-Li2U_GQ==",
			wantContains:  `"Scripts":[],"ApiVersion":3,"UploadURL":"","UploadDuration":0,"UploadThreading":0}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseReq(tc.apiVersion)
			challenge, signingBytes, err := SignRequest(req, token, buildToken)
			if err != nil {
				t.Fatalf("SignRequest(%v) unexpected error: %v", tc.apiVersion, err)
			}
			if tc.apiVersion == APIV1 && string(signingBytes) != expectedV1JSON {
				t.Fatalf("V1 signing JSON mismatch:\ngot:  %s\nwant: %s", string(signingBytes), expectedV1JSON)
			}
			if len(signingBytes) != tc.wantBytes {
				t.Fatalf("signing byte length = %d, want %d\npayload: %s", len(signingBytes), tc.wantBytes, string(signingBytes))
			}
			if !strings.Contains(string(signingBytes), tc.wantContains) {
				t.Fatalf("signing payload missing %q: %s", tc.wantContains, string(signingBytes))
			}
			if challenge != tc.wantChallenge {
				t.Fatalf("challenge = %q, want %q", challenge, tc.wantChallenge)
			}
		})
	}
}

func TestSigningProjectionEdgeCases(t *testing.T) {
	t.Run("nil slices normalize to empty JSON arrays", func(t *testing.T) {
		req := Request{
			Basics: RequestBasics{ID: "edge", Invoker: "1"},
			Options: RequestOptions{
				Matrices: nil,
			},
			Configs: RequestConfigs{
				DNSServers: nil,
				Scripts:    nil,
				ApiVersion: APIV2,
			},
			Nodes:          nil,
			RandomSequence: "seq-1",
		}
		b, err := BuildSigningProjection(req)
		if err != nil {
			t.Fatalf("BuildSigningProjection: %v", err)
		}
		s := string(b)
		for _, want := range []string{`"Matrices":[]`, `"DNSServers":[]`, `"Scripts":[]`, `"Nodes":[]`} {
			if !strings.Contains(s, want) {
				t.Fatalf("expected %s in projection, got %s", want, s)
			}
		}
		if strings.Contains(s, "null") {
			t.Fatalf("projection must not contain null for empty slices: %s", s)
		}
	})

	t.Run("HTML escaping, non-ASCII, multiline YAML and script content", func(t *testing.T) {
		req := Request{
			Basics: RequestBasics{
				ID:        "id<1>&2",
				Slave:     "s1",
				SlaveName: "节点<A>&\"B\"",
				Invoker:   "42",
				Version:   "0.1",
			},
			Options: RequestOptions{
				Matrices: []MatrixEntry{{Type: MatrixScriptTest, Params: "nf"}},
			},
			Configs: RequestConfigs{
				DownloadDuration:  3,
				DownloadThreading: 1,
				PingAverageOver:   2,
				TaskRetry:         1,
				DNSServers:        []string{"1.1.1.1"},
				TaskTimeout:       3000,
				Scripts: []Script{
					{
						ID:            "nf",
						Type:          ScriptTypeMedia,
						Content:       "function handler() { return a < b && c > d; }\n",
						TimeoutMillis: 5000,
					},
				},
				ApiVersion: APIV2,
			},
			Nodes: []RequestNode{
				{Name: "香港-01", Payload: "name: 香港-01\ntype: trojan\nserver: example.invalid\nport: 443\n"},
			},
			RandomSequence: "rand-edge-1",
		}
		b, err := BuildSigningProjection(req)
		if err != nil {
			t.Fatalf("BuildSigningProjection: %v", err)
		}
		s := string(b)
		for _, want := range []string{`\u003c`, `\u003e`, `\u0026`, `香港-01`, `\n`, `"TimeoutMillis":5000`} {
			if !strings.Contains(s, want) {
				t.Fatalf("expected %q in projection, got %s", want, s)
			}
		}
		// Verify round-trip valid JSON.
		var check map[string]any
		if err := json.Unmarshal(b, &check); err != nil {
			t.Fatalf("projection is not valid JSON: %v", err)
		}
	})

	t.Run("empty buildToken uses SOME_TOKEN segment consistently", func(t *testing.T) {
		c1 := HashChallenge("secret", "", "payload")
		c2 := HashChallenge("secret", "SOME_TOKEN", "payload")
		if c1 != c2 {
			t.Fatalf("empty buildToken (%s) should match SOME_TOKEN (%s)", c1, c2)
		}
		c3 := HashChallenge("secret", "  a| |b  ", "payload")
		c4 := HashChallenge("secret", "a| |b", "payload")
		if c3 != c4 {
			t.Fatalf("outer whitespace trim mismatch: %s vs %s", c3, c4)
		}
		c5 := HashChallenge("secret", "a||b", "payload")
		c6 := HashChallenge("secret", "a|SOME_TOKEN|b", "payload")
		if c5 != c6 {
			t.Fatalf("empty middle segment should map to SOME_TOKEN: %s vs %s", c5, c6)
		}
	})

	t.Run("rejects empty RandomSequence, empty token, and API v4/unknown", func(t *testing.T) {
		base := Request{
			Basics:         RequestBasics{ID: "x", Invoker: "1"},
			Configs:        RequestConfigs{ApiVersion: APIV1},
			RandomSequence: "non-empty",
		}
		if _, _, err := SignRequest(base, "", "one"); err == nil {
			t.Fatal("expected error for empty token")
		}
		noRand := base
		noRand.RandomSequence = ""
		if _, _, err := SignRequest(noRand, "tok", "one"); err == nil {
			t.Fatal("expected error for empty RandomSequence")
		}
		v4 := base
		v4.Configs.ApiVersion = APIVersion(4)
		if _, _, err := SignRequest(v4, "tok", "one"); err == nil {
			t.Fatal("expected error for unsupported API v4")
		}
		neg := base
		neg.Configs.ApiVersion = APIVersion(-1)
		if _, _, err := SignRequest(neg, "tok", "one"); err == nil {
			t.Fatal("expected error for negative API version")
		}
	})
}

func TestMarshalWireRequest(t *testing.T) {
	req := Request{
		Basics: RequestBasics{
			ID:        "demo",
			Slave:     "local",
			SlaveName: "A&B",
			Invoker:   "0",
			Version:   "1.0",
		},
		Options: RequestOptions{
			Matrices: []MatrixEntry{{Type: MatrixRTTPing}},
		},
		Configs: RequestConfigs{
			DownloadDuration:  3,
			DownloadThreading: 1,
			PingAverageOver:   1,
			TaskRetry:         1,
			TaskTimeout:       3000,
			ApiVersion:        APIV1,
		},
		Vendor:         VendorClash,
		Nodes:          []RequestNode{{Name: "示例", Payload: "name: 示例\n"}},
		RandomSequence: "demo-only",
	}

	// API v1 default sends ApiVersion:1 on wire while Challenge is signed with V1 projection (without ApiVersion).
	wire, challenge, err := MarshalWireRequest(req, "example", "one|two", MarshalOptions{})
	if err != nil {
		t.Fatalf("MarshalWireRequest v1: %v", err)
	}
	wantV1Challenge := "RLfOSXrRZZG4vAWlmVdkQcwEN8-lH70fSAWtse0YdkQgGP8RO5Sm_ECqN3lrh_ZAcUddvpY18TOKgLt5B1lNbQ=="
	if challenge != wantV1Challenge {
		t.Fatalf("v1 challenge = %q, want %q", challenge, wantV1Challenge)
	}
	wireStr := string(wire)
	if !strings.Contains(wireStr, `"Vendor":"Clash"`) {
		t.Fatalf("wire request must include Vendor=Clash: %s", wireStr)
	}
	if !strings.Contains(wireStr, `"Challenge":"`+wantV1Challenge+`"`) {
		t.Fatalf("wire request must include computed Challenge: %s", wireStr)
	}
	if !strings.Contains(wireStr, `"ApiVersion":1`) {
		t.Fatalf("default v1 wire request should carry ApiVersion:1: %s", wireStr)
	}

	// API v1 with OmitV1ApiVersionOnWire omits ApiVersion on wire and keeps exact same Challenge.
	wireOmit, challengeOmit, err := MarshalWireRequest(req, "example", "one|two", MarshalOptions{OmitV1ApiVersionOnWire: true})
	if err != nil {
		t.Fatalf("MarshalWireRequest v1 omit: %v", err)
	}
	if challengeOmit != wantV1Challenge {
		t.Fatalf("v1 omit challenge = %q, want %q", challengeOmit, wantV1Challenge)
	}
	if strings.Contains(string(wireOmit), `"ApiVersion"`) {
		t.Fatalf("v1 omit wire request must not include ApiVersion: %s", string(wireOmit))
	}

	// API v3 is blocked on wire unless AllowAPIV3Wire is explicitly enabled.
	v3 := req
	v3.Configs.ApiVersion = APIV3
	if _, _, err := MarshalWireRequest(v3, "example", "one|two", MarshalOptions{}); err == nil {
		t.Fatal("expected API v3 wire emission to be blocked by default")
	}
}

func TestValidateRequest(t *testing.T) {
	validReq := Request{
		Basics: RequestBasics{ID: "t1", Invoker: "100"},
		Options: RequestOptions{
			Matrices: []MatrixEntry{{Type: MatrixRTTPing}, {Type: MatrixAverageSpeed}},
		},
		Configs: RequestConfigs{
			DownloadURL:       "DYNAMIC:INTL",
			DownloadDuration:  5,
			DownloadThreading: 2,
			PingAverageOver:   3,
			TaskRetry:         2,
			TaskTimeout:       3000,
			ApiVersion:        APIV2,
		},
		Vendor:         VendorClash,
		Nodes:          []RequestNode{{Name: "n1", Payload: "name: n1\ntype: ss\nserver: 192.0.2.1\nport: 443\n"}},
		RandomSequence: "rnd-1",
	}

	if res := ValidateRequest(validReq, "tok", PreflightPolicy{}); !res.OK() {
		t.Fatalf("expected valid request, got errors: %v", res.Errors)
	}

	// Disallow DYNAMIC:ALL on API v2.
	dynAll := validReq
	dynAll.Configs.DownloadURL = "DYNAMIC:ALL"
	if res := ValidateRequest(dynAll, "tok", PreflightPolicy{}); res.OK() {
		t.Fatal("expected error for DYNAMIC:ALL on API v2")
	}

	// Disallow full subscription YAML in node payload.
	subPayload := validReq
	subPayload.Nodes = []RequestNode{{Name: "bad", Payload: "proxies:\n  - name: a\n"}}
	if res := ValidateRequest(subPayload, "tok", PreflightPolicy{}); res.OK() {
		t.Fatal("expected error when passing full Clash subscription as node payload")
	}

	// Disallow upload matrix on API v2.
	upReq := validReq
	upReq.Options.Matrices = []MatrixEntry{{Type: MatrixAverageUploadSpeed}}
	if res := ValidateRequest(upReq, "tok", PreflightPolicy{}); res.OK() {
		t.Fatal("expected error for upload matrix on API v2")
	}

	// Disallow API v4.
	v4 := validReq
	v4.Configs.ApiVersion = 4
	if res := ValidateRequest(v4, "tok", PreflightPolicy{}); res.OK() {
		t.Fatal("expected error for API v4")
	}

	// Warn on Check() out-of-bounds duration & high threads & TEST_PING_MAX_CONN.
	warnReq := validReq
	warnReq.Configs.DownloadDuration = 45
	warnReq.Configs.DownloadThreading = 16
	warnReq.Options.Matrices = append(warnReq.Options.Matrices, MatrixEntry{Type: MatrixMaxHTTPPing})
	res := ValidateRequest(warnReq, "tok", PreflightPolicy{})
	if !res.OK() {
		t.Fatalf("unexpected blocking errors: %v", res.Errors)
	}
	if len(res.Warnings) < 3 {
		t.Fatalf("expected at least 3 warnings, got %+v", res.Warnings)
	}
}
