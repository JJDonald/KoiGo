package miaospeed

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseResponseFrame(t *testing.T) {
	t.Run("API v2 queuing frame with keyed empty ProxyInfo is NOT node 0", func(t *testing.T) {
		raw := `{"ID":"r1","MiaoSpeedVersion":"4.8.0","Progress":{"Index":0,"Queuing":2,"Record":{"Grouping":"","ProxyInfo":{"Name":"","Address":"","Type":""},"InvokeDuration":0,"Matrices":null}}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameQueuing {
			t.Fatalf("Kind = %q, want %q", f.Kind, FrameQueuing)
		}
		if f.Queuing != 2 || f.ID != "r1" || f.MiaoSpeedVersion != "4.8.0" {
			t.Fatalf("unexpected frame metadata: %+v", f)
		}
	})

	t.Run("Queuing=0 with completely zero Record is still queuing frame", func(t *testing.T) {
		raw := `{"ID":"r1","Progress":{"Index":0,"Queuing":0,"Record":{"Grouping":"","ProxyInfo":{"Name":"","Address":"","Type":""},"InvokeDuration":0,"Matrices":[]}}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameQueuing {
			t.Fatalf("Kind = %q, want %q", f.Kind, FrameQueuing)
		}
	})

	t.Run("Real node 0 with Index=0 and Queuing=0 is FrameNodeProgress", func(t *testing.T) {
		raw := `{"ID":"r1","Progress":{"Index":0,"Queuing":0,"Record":{"ProxyInfo":{"Name":"示例","Type":"Trojan"},"InvokeDuration":103,"Matrices":[{"Type":"TEST_PING_RTT","Payload":"{\"Value\":28}"}]}}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameNodeProgress || f.ProgressIndex != 0 || f.Record == nil || f.Record.InvokeDuration != 103 {
			t.Fatalf("unexpected node 0 progress: %+v", f)
		}
	})

	t.Run("Backend init failure InvokeDuration=-1 is FrameNodeProgress, not queuing", func(t *testing.T) {
		raw := `{"ID":"r1","Progress":{"Index":0,"Queuing":0,"Record":{"Grouping":"","ProxyInfo":{"Name":"","Address":"","Type":""},"InvokeDuration":-1,"Matrices":[]}}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameNodeProgress || f.Record == nil || !f.Record.IsBackendInitFailure() {
			t.Fatalf("expected FrameNodeProgress with IsBackendInitFailure=true, got %+v", f)
		}
	})

	t.Run("Error frame takes precedence even without ID or with Result present", func(t *testing.T) {
		raw := `{"Error":"cannot verify the request, please check your token","Result":{"Results":[]}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameError || f.Error != "cannot verify the request, please check your token" {
			t.Fatalf("unexpected error frame: %+v", f)
		}
	})

	t.Run("Result frame scrubs sensitive echoed Request payload", func(t *testing.T) {
		raw := `{"ID":"r1","MiaoSpeedVersion":"4.8.0","Result":{"Request":{"Basics":{"ID":"demo","Slave":"s1"},"Options":{"Matrices":[{"Type":"TEST_PING_RTT","Params":""}]},"Configs":{"ApiVersion":2,"Scripts":[{"ID":"s","Content":"SECRET_SCRIPT_CODE"}]},"Nodes":[{"Name":"n1","Payload":"password: TOP_SECRET_NODE_PASSWORD"}]},"Results":[{"ProxyInfo":{"Name":"n1","Type":"Trojan"},"InvokeDuration":55,"Matrices":[{"Type":"TEST_PING_RTT","Payload":"{\"Value\":22}"}]}]}}`
		f, err := ParseResponseFrame([]byte(raw))
		if err != nil {
			t.Fatalf("ParseResponseFrame: %v", err)
		}
		if f.Kind != FrameResult || len(f.FinalResults) != 1 {
			t.Fatalf("unexpected result frame: %+v", f)
		}
		if f.ResultSummary == nil || f.ResultSummary.NodeCount != 1 || f.ResultSummary.APIVersion != APIV2 {
			t.Fatalf("unexpected ResultSummary: %+v", f.ResultSummary)
		}
		serialized, _ := json.Marshal(f)
		if strings.Contains(string(serialized), "TOP_SECRET_NODE_PASSWORD") || strings.Contains(string(serialized), "SECRET_SCRIPT_CODE") {
			t.Fatalf("sensitive echoed Request leaked into ParsedFrame: %s", string(serialized))
		}
	})
}
