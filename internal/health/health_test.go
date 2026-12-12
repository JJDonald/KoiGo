package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/gorilla/websocket"
)

func TestHealthTrackerHysteresisAdminAndAuthError(t *testing.T) {
	tr := NewTracker(3, 2)
	tr.Register("east", true)

	// Initial unknown is schedulable.
	if !tr.IsSchedulable("east") {
		t.Fatal("initial unknown backend must be schedulable")
	}

	// 2 failures still unknown/schedulable; 3rd failure transitions to unhealthy.
	tr.RecordProbeFailure("east", time.Now())
	tr.RecordProbeFailure("east", time.Now())
	if !tr.IsSchedulable("east") {
		t.Fatal("2 failures should not yet hide backend")
	}
	tr.RecordProbeFailure("east", time.Now())
	if tr.IsSchedulable("east") {
		t.Fatal("3 consecutive failures must mark backend unhealthy and hidden")
	}

	// 1 success not enough to recover; 2nd consecutive success recovers to healthy.
	tr.RecordProbeSuccess("east", 15*time.Millisecond, time.Now())
	if tr.IsSchedulable("east") {
		t.Fatal("1 success should not recover unhealthy backend (threshold=2)")
	}
	tr.RecordProbeSuccess("east", 12*time.Millisecond, time.Now())
	if !tr.IsSchedulable("east") {
		t.Fatal("2 consecutive successes must recover backend to healthy")
	}
	st, _ := tr.Snapshot("east")
	if st.Health != StateHealthy || st.LastHandshakeMs != 12 {
		t.Fatalf("unexpected healthy snapshot: %+v", st)
	}

	// Admin disable cannot be overridden by probe successes.
	tr.SetAdminEnabled("east", false)
	tr.RecordProbeSuccess("east", 5*time.Millisecond, time.Now())
	tr.RecordProbeSuccess("east", 5*time.Millisecond, time.Now())
	if tr.IsSchedulable("east") {
		t.Fatal("admin-disabled backend must not be re-enabled by probes")
	}

	// Re-enable admin, then auth_error must NOT be cleared by connectivity probes OR late older task success (R07).
	tr.SetAdminEnabled("east", true)
	genBeforeAuth := tr.Generation("east")
	tr.RecordAuthFailure("east")
	if tr.IsSchedulable("east") {
		t.Fatal("auth_error backend must not be schedulable")
	}
	tr.RecordProbeSuccess("east", 5*time.Millisecond, time.Now())
	tr.RecordProbeSuccess("east", 5*time.Millisecond, time.Now())
	if tr.IsSchedulable("east") {
		t.Fatal("connectivity probes must not clear auth_error")
	}
	// Late-arriving success from a task started before auth_error must NOT clear auth_error or overwrite LastTaskStatus.
	tr.RecordTaskStatusWithGen("east", genBeforeAuth, "succeeded")
	stAuth, _ := tr.Snapshot("east")
	if stAuth.Health != StateAuthError || stAuth.LastTaskStatus != "auth_error" || stAuth.IsSchedulable() {
		t.Fatalf("stale task success overwrote auth_error: %+v", stAuth)
	}
	// Explicit admin reset clears auth_error back to unknown.
	tr.ResetAuthError("east")
	if !tr.IsSchedulable("east") {
		t.Fatal("explicit ResetAuthError must allow scheduling again")
	}
}

func TestHandshakeProbeSendsZeroTaskBytesAndStopsCleanly(t *testing.T) {
	var msgCount atomic.Int32
	var upgradeCount atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		upgradeCount.Add(1)
		defer conn.Close()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			msgCount.Add(1)
		}
	}))
	defer srv.Close()

	tr := NewTracker(3, 2)
	tr.Register("east", true)
	prober := NewProber(tr, []ProbeTarget{{
		BackendID: "east",
		Endpoint: miaospeed.EndpointConfig{
			Address:     "ws" + strings.TrimPrefix(srv.URL, "http"),
			Token:       "MUST_NOT_BE_SENT",
			DialTimeout: 2 * time.Second,
		},
	}}, 40*time.Millisecond, 2*time.Second, nil)

	prober.Start(context.Background())
	time.Sleep(110 * time.Millisecond)
	prober.Stop()

	if upgradeCount.Load() < 1 {
		t.Fatalf("expected at least 1 probe upgrade, got %d", upgradeCount.Load())
	}
	if msgCount.Load() != 0 {
		t.Fatalf("probe must send 0 task messages, got %d", msgCount.Load())
	}
	st, _ := tr.Snapshot("east")
	if st.Health != StateHealthy {
		t.Fatalf("expected healthy after successful handshake probes, got %s", st.Health)
	}
}
