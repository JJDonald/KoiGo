package health

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/gorilla/websocket"
)

// State represents the connectivity/configuration health status of one Miaospeed backend (T06).
type State string

const (
	StateUnknown   State = "unknown"
	StateHealthy   State = "healthy"
	StateUnhealthy State = "unhealthy"
	StateAuthError State = "auth_error"
)

const (
	DefaultFailureThreshold = 3
	DefaultSuccessThreshold = 2
	DefaultProbeInterval    = 30 * time.Second
	DefaultProbeTimeout     = 5 * time.Second
)

// BackendStatus separates admin enablement, probe health, and last real task state.
type BackendStatus struct {
	BackendID            string
	AdminEnabled         bool
	Health               State
	LastTaskStatus       string
	LastHandshakeMs      int64
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	LastProbeAt          *time.Time
	Generation           uint64
	AuthErrorGen         uint64
}

// IsSchedulable reports whether this snapshot is both admin-enabled and in a schedulable state.
func (s BackendStatus) IsSchedulable() bool {
	return s.AdminEnabled && (s.Health == StateUnknown || s.Health == StateHealthy)
}

// Tracker maintains independent admin/health/task state per backend with hysteresis thresholds.
type Tracker struct {
	mu               sync.RWMutex
	states           map[string]*BackendStatus
	failureThreshold int
	successThreshold int
}

// NewTracker creates a health Tracker with the T06 defaults (3 failures -> unhealthy, 2 successes -> healthy).
func NewTracker(failureThreshold, successThreshold int) *Tracker {
	if failureThreshold <= 0 {
		failureThreshold = DefaultFailureThreshold
	}
	if successThreshold <= 0 {
		successThreshold = DefaultSuccessThreshold
	}
	return &Tracker{
		states:           make(map[string]*BackendStatus),
		failureThreshold: failureThreshold,
		successThreshold: successThreshold,
	}
}

// Register initializes a backend with initial health "unknown" and the admin-configured enabled flag.
func (t *Tracker) Register(backendID string, adminEnabled bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.states[backendID] = &BackendStatus{
		BackendID:    backendID,
		AdminEnabled: adminEnabled,
		Health:       StateUnknown,
	}
}

// SetAdminEnabled updates administrative enablement without being overwritten by probes.
func (t *Tracker) SetAdminEnabled(backendID string, enabled bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.states[backendID]; ok {
		st.AdminEnabled = enabled
	}
}

// IsSchedulable reports whether a backend is both admin-enabled and in a schedulable health state (unknown or healthy).
func (t *Tracker) IsSchedulable(backendID string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.states[backendID]
	if !ok {
		return false
	}
	return st.IsSchedulable()
}

// Generation returns the current monotonic state generation for backendID (0 if unknown).
func (t *Tracker) Generation(backendID string) uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if st, ok := t.states[backendID]; ok {
		return st.Generation
	}
	return 0
}

// Snapshot returns a copy of BackendStatus for backendID.
func (t *Tracker) Snapshot(backendID string) (BackendStatus, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.states[backendID]
	if !ok {
		return BackendStatus{}, false
	}
	cp := *st
	if st.LastProbeAt != nil {
		ts := *st.LastProbeAt
		cp.LastProbeAt = &ts
	}
	return cp, true
}

// RecordProbeSuccess applies one successful connectivity handshake probe.
// Never overrides AdminEnabled=false and never clears auth_error (probes do not send credentials).
func (t *Tracker) RecordProbeSuccess(backendID string, handshakeDur time.Duration, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[backendID]
	if !ok {
		return
	}
	ts := now
	st.LastProbeAt = &ts
	st.LastHandshakeMs = handshakeDur.Milliseconds()
	st.ConsecutiveFailures = 0
	st.ConsecutiveSuccesses++
	if st.Health == StateAuthError {
		// Auth errors require config verification; connectivity handshake alone does not clear auth_error.
		return
	}
	if st.Health == StateUnknown {
		st.Health = StateHealthy
		return
	}
	if st.Health == StateUnhealthy && st.ConsecutiveSuccesses >= t.successThreshold {
		st.Health = StateHealthy
	}
}

// RecordProbeFailure applies one connectivity handshake failure.
// Transitions to unhealthy after failureThreshold consecutive failures (default 3).
func (t *Tracker) RecordProbeFailure(backendID string, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[backendID]
	if !ok {
		return
	}
	ts := now
	st.LastProbeAt = &ts
	st.ConsecutiveSuccesses = 0
	st.ConsecutiveFailures++
	if st.Health == StateAuthError {
		return
	}
	if st.ConsecutiveFailures >= t.failureThreshold {
		st.Health = StateUnhealthy
	}
}

// RecordAuthFailure marks a backend as needing config inspection after a real task authentication error.
// Increments the backend's state generation so older in-flight tasks cannot clear or overwrite it (R07).
// Never triggers automatic credential retry.
func (t *Tracker) RecordAuthFailure(backendID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.states[backendID]; ok {
		st.Generation++
		st.AuthErrorGen = st.Generation
		st.Health = StateAuthError
		st.LastTaskStatus = "auth_error"
		st.ConsecutiveSuccesses = 0
	}
}

// ResetAuthError clears auth_error after explicit administrative verification/reconfiguration.
func (t *Tracker) ResetAuthError(backendID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.states[backendID]; ok && st.Health == StateAuthError {
		st.Generation++
		st.Health = StateUnknown
		st.ConsecutiveFailures = 0
		st.ConsecutiveSuccesses = 0
	}
}

// RecordTaskStatus records the outcome of a real task execution without clearing an active auth_error.
func (t *Tracker) RecordTaskStatus(backendID, status string) {
	t.RecordTaskStatusWithGen(backendID, 0, status)
}

// RecordTaskStatusWithGen records a real task outcome guarded by the task's claim-time generation (R07).
// Stale tasks started before a newer auth_error NEVER clear auth_error or overwrite LastTaskStatus.
func (t *Tracker) RecordTaskStatusWithGen(backendID string, startGen uint64, status string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[backendID]
	if !ok {
		return
	}
	if st.Health == StateAuthError {
		// Auth errors require config inspection / explicit reset; neither connectivity probes nor
		// stale in-flight tasks may silently erase StateAuthError.
		if startGen > st.AuthErrorGen {
			st.LastTaskStatus = status
		}
		return
	}
	st.LastTaskStatus = status
}

// ProbeTarget defines one admin-authorized backend endpoint for limited handshake probing.
type ProbeTarget struct {
	BackendID string
	Endpoint  miaospeed.EndpointConfig
}

// ProbeFunc executes one limited handshake probe (no task/nodes/credentials submitted) and returns handshake latency.
type ProbeFunc func(ctx context.Context, target ProbeTarget) (time.Duration, error)

// HandshakeProbe performs a restricted WebSocket upgrade handshake against an admin-configured
// endpoint and immediately closes the connection without sending any request, nodes, or token.
func HandshakeProbe(ctx context.Context, target ProbeTarget) (time.Duration, error) {
	ep := target.Endpoint
	// Strip credentials from probe config as defense-in-depth; probes never sign or send tasks.
	ep.Token = ""
	ep.BuildToken = ""
	wsURL, err := miaospeed.BuildWSURL(ep)
	if err != nil {
		return 0, err
	}
	dialer := &websocket.Dialer{
		HandshakeTimeout: DefaultProbeTimeout,
	}
	if ep.DialTimeout > 0 && ep.DialTimeout < DefaultProbeTimeout {
		dialer.HandshakeTimeout = ep.DialTimeout
	}
	if wsURL.Scheme == "wss" {
		tlsCfg, err := miaospeed.BuildTLSConfig(ep, wsURL.Host)
		if err != nil {
			return 0, err
		}
		dialer.TLSClientConfig = tlsCfg
	}
	if ep.HTTPProxy != "" {
		// Validate proxy via NewClient rules; reject unsupported proxy schemes consistently.
		if _, err := miaospeed.NewClient(ep); err != nil {
			return 0, err
		}
		if pu, err := url.Parse(ep.HTTPProxy); err == nil {
			dialer.Proxy = http.ProxyURL(pu)
		}
	}

	start := time.Now()
	conn, resp, err := dialer.DialContext(ctx, wsURL.String(), ep.Headers)
	dur := time.Since(start)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return dur, err
	}
	// Close immediately after WS upgrade; never write any Miaospeed JSON task frame!
	_ = conn.Close()
	return dur, nil
}

// Prober runs periodic handshake probes when explicitly enabled and stops cleanly on Shutdown.
type Prober struct {
	tracker  *Tracker
	targets  []ProbeTarget
	interval time.Duration
	timeout  time.Duration
	probeFn  ProbeFunc

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewProber creates a Prober (not started until Start is called).
func NewProber(tracker *Tracker, targets []ProbeTarget, interval, timeout time.Duration, fn ProbeFunc) *Prober {
	if interval <= 0 {
		interval = DefaultProbeInterval
	}
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	if fn == nil {
		fn = HandshakeProbe
	}
	return &Prober{
		tracker:  tracker,
		targets:  append([]ProbeTarget(nil), targets...),
		interval: interval,
		timeout:  timeout,
		probeFn:  fn,
	}
}

// ProbeOnce runs one synchronous probe pass across all admin-enabled targets (skipping auth_error targets).
func (p *Prober) ProbeOnce(ctx context.Context) {
	for _, target := range p.targets {
		if ctx.Err() != nil {
			return
		}
		st, ok := p.tracker.Snapshot(target.BackendID)
		if !ok || !st.AdminEnabled || st.Health == StateAuthError {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, p.timeout)
		dur, err := p.probeFn(pctx, target)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			p.tracker.RecordProbeFailure(target.BackendID, time.Now().UTC())
		} else {
			p.tracker.RecordProbeSuccess(target.BackendID, dur, time.Now().UTC())
		}
	}
}

// Start launches the background probe loop. Call Stop to cancel and wait for clean exit.
func (p *Prober) Start(parentCtx context.Context) {
	ctx, cancel := context.WithCancel(parentCtx)
	p.cancel = cancel
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.ProbeOnce(ctx)
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.ProbeOnce(ctx)
			}
		}
	}()
}

// Stop cancels all in-flight probes and blocks until the probe goroutine exits cleanly.
func (p *Prober) Stop() {
	if p == nil {
		return
	}
	if p.cancel != nil {
		p.cancel()
	}
	p.wg.Wait()
}
