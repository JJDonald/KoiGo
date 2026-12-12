package scheduler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
)

var (
	ErrServiceStopping    = errors.New("scheduler: service is shutting down")
	ErrStorageDegraded    = errors.New("scheduler: storage write failure detected; dispatch halted")
	ErrBackendUnavailable = errors.New("scheduler: backend is unavailable")
	ErrBackendUnknown     = errors.New("scheduler: unknown backend")
)

const (
	DefaultGlobalConcurrency    = 2
	DefaultBackendConcurrency   = 1
	DefaultPrincipalConcurrency = 1
)

// BackendSpec defines one admin-configured forward Miaospeed backend (API 1 or 2 only in v0.2).
type BackendSpec struct {
	ID                   string
	Name                 string
	AdminEnabled         bool
	AllowedModes         []string
	APIVersion           miaospeed.APIVersion
	Invoker              string
	Endpoint             miaospeed.EndpointConfig
	MaxConcurrency       int
	PingAddress          string
	PingAverageOver      uint16
	DownloadURL          string
	MaxDownloadDurationS int64
	MaxDownloadThreads   uint
	TaskRetry            uint
	TaskTimeoutMs        uint
}

// BackendRuntime is the validated runtime registry entry for one backend.
type BackendRuntime struct {
	Spec   BackendSpec
	Client *miaospeed.Client
	Modes  map[string]struct{}
}

// PublicBackendInfo is the safe public representation returned by GET /v1/backends.
type PublicBackendInfo struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Health string   `json:"health"`
	Modes  []string `json:"modes"`
}

// SubmitRequest carries a validated, authenticated task submission for atomic admission and scheduling.
type SubmitRequest struct {
	Principal         *access.Principal
	IdemHash          string
	RequestHash       string
	LegacyIdemHash    string
	LegacyRequestHash string
	Mode              string
	BackendIDs        []string
	Nodes             []miaospeed.RequestNode
	SourceKind        string
	DownloadDuration  int64
	DownloadThreads   uint
}

type taskPayload struct {
	ownerID          string
	mode             string
	nodes            []miaospeed.RequestNode
	downloadDuration int64
	downloadThreads  uint
}

type queuedUnit struct {
	taskID         string
	unitID         string
	ownerID        string
	principalLimit int
	backendID      string
	ordinal        int
}

// Scheduler coordinates multi-backend task execution with shared global, per-backend,
// and per-principal concurrency limits, reusing v0.1 task.Executor per execution unit.
type Scheduler struct {
	store     *store.Store
	broker    *events.Broker
	health    *health.Tracker
	globalMax int

	backends     map[string]*BackendRuntime
	backendOrder []string

	mu              sync.Mutex
	globalActive    int
	backendActive   map[string]int
	principalActive map[string]int
	principalOrder  []string
	rrIdx           int
	queues          map[string][]*queuedUnit
	payloads        map[string]*taskPayload
	cancellingTasks map[string]bool
	runningCancels  map[string]context.CancelFunc
	shuttingDown    bool
	storageFault    bool
	storageFaultErr error
	degradedFlag    atomic.Bool

	runCtx     context.Context
	runCancel  context.CancelFunc
	wakeCh     chan struct{}
	dispatchWG sync.WaitGroup
	workerWG   sync.WaitGroup
	startOnce  sync.Once
	stopOnce   sync.Once
}

// New validates all backend specifications (unique IDs, forward API 1/2 only, valid WS/TLS/proxy)
// and creates a Scheduler ready to Start.
func New(st *store.Store, broker *events.Broker, tracker *health.Tracker, globalMax int, specs []BackendSpec) (*Scheduler, error) {
	if st == nil {
		return nil, errors.New("scheduler: store is required")
	}
	if len(specs) == 0 {
		return nil, errors.New("scheduler: at least one backend must be configured")
	}
	if globalMax <= 0 {
		globalMax = DefaultGlobalConcurrency
	}
	if tracker == nil {
		tracker = health.NewTracker(health.DefaultFailureThreshold, health.DefaultSuccessThreshold)
	}

	backends := make(map[string]*BackendRuntime, len(specs))
	order := make([]string, 0, len(specs))

	for i, sp := range specs {
		id := strings.TrimSpace(sp.ID)
		if id == "" {
			return nil, fmt.Errorf("scheduler: backends[%d].id is required", i)
		}
		if _, dup := backends[id]; dup {
			return nil, fmt.Errorf("scheduler: duplicate backend_id %q", id)
		}
		if sp.APIVersion != miaospeed.APIV1 && sp.APIVersion != miaospeed.APIV2 {
			return nil, fmt.Errorf("scheduler: backend %q api_version=%d unsupported (v0.2 allows forward API 1 or 2 only)", id, sp.APIVersion)
		}
		if strings.TrimSpace(sp.Invoker) == "" {
			return nil, fmt.Errorf("scheduler: backend %q invoker is required", id)
		}
		if strings.TrimSpace(sp.Endpoint.Token) == "" {
			return nil, fmt.Errorf("scheduler: backend %q token is required", id)
		}
		if sp.MaxConcurrency <= 0 {
			sp.MaxConcurrency = DefaultBackendConcurrency
		}
		if sp.PingAverageOver == 0 {
			sp.PingAverageOver = 1
		}
		if sp.TaskRetry == 0 {
			sp.TaskRetry = 1
		}
		if sp.TaskTimeoutMs == 0 {
			sp.TaskTimeoutMs = miaospeed.DefaultTaskTimeoutMs
		}
		if sp.MaxDownloadDurationS <= 0 || sp.MaxDownloadDurationS > miaospeed.MaxDownloadDurationSec {
			sp.MaxDownloadDurationS = miaospeed.MaxDownloadDurationSec
		}
		if sp.MaxDownloadThreads == 0 || sp.MaxDownloadThreads > miaospeed.MaxDownloadThreading {
			sp.MaxDownloadThreads = miaospeed.MaxDownloadThreading
		}

		modes := make(map[string]struct{}, len(sp.AllowedModes))
		normModes := make([]string, 0, len(sp.AllowedModes))
		for _, m := range sp.AllowedModes {
			m = strings.ToLower(strings.TrimSpace(m))
			if m == "" {
				continue
			}
			if m != task.ModePing && m != task.ModeSpeed {
				return nil, fmt.Errorf("scheduler: backend %q unsupported mode %q", id, m)
			}
			if _, ok := modes[m]; !ok {
				modes[m] = struct{}{}
				normModes = append(normModes, m)
			}
		}
		if len(normModes) == 0 {
			modes[task.ModePing] = struct{}{}
			normModes = []string{task.ModePing}
		}
		sp.ID = id
		sp.AllowedModes = normModes

		if _, hasSpeed := modes[task.ModeSpeed]; hasSpeed && sp.APIVersion == miaospeed.APIV2 && strings.EqualFold(strings.TrimSpace(sp.DownloadURL), "DYNAMIC:ALL") {
			return nil, fmt.Errorf("scheduler: backend %q cannot use DYNAMIC:ALL on API v2", id)
		}

		client, err := miaospeed.NewClient(sp.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("scheduler: backend %q endpoint error: %w", id, err)
		}

		backends[id] = &BackendRuntime{
			Spec:   sp,
			Client: client,
			Modes:  modes,
		}
		order = append(order, id)
		tracker.Register(id, sp.AdminEnabled)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	return &Scheduler{
		store:           st,
		broker:          broker,
		health:          tracker,
		globalMax:       globalMax,
		backends:        backends,
		backendOrder:    order,
		backendActive:   make(map[string]int),
		principalActive: make(map[string]int),
		queues:          make(map[string][]*queuedUnit),
		payloads:        make(map[string]*taskPayload),
		cancellingTasks: make(map[string]bool),
		runningCancels:  make(map[string]context.CancelFunc),
		runCtx:          runCtx,
		runCancel:       runCancel,
		wakeCh:          make(chan struct{}, 1),
	}, nil
}

// Start launches the background scheduling loop.
func (s *Scheduler) Start() {
	s.startOnce.Do(func() {
		s.dispatchWG.Add(1)
		go func() {
			defer s.dispatchWG.Done()
			s.dispatchLoop()
		}()
	})
}

// Health returns the scheduler's health Tracker.
func (s *Scheduler) Health() *health.Tracker {
	return s.health
}

// ProbeTargets returns admin-configured probe targets for optional T06 Prober.
func (s *Scheduler) ProbeTargets() []health.ProbeTarget {
	out := make([]health.ProbeTarget, 0, len(s.backendOrder))
	for _, id := range s.backendOrder {
		b := s.backends[id]
		out = append(out, health.ProbeTarget{
			BackendID: id,
			Endpoint:  b.Spec.Endpoint,
		})
	}
	return out
}

// Backend returns the registered BackendRuntime by ID.
func (s *Scheduler) Backend(id string) (*BackendRuntime, bool) {
	b, ok := s.backends[id]
	return b, ok
}

// IsStorageDegraded reports whether a critical SQLite write error has halted new dispatching (R06).
func (s *Scheduler) IsStorageDegraded() bool {
	return s.degradedFlag.Load()
}

// StorageFault returns the first storage write error that tripped degradation, or nil if healthy.
func (s *Scheduler) StorageFault() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storageFaultErr
}

func (s *Scheduler) tripStorageFault(op string, err error) {
	if err == nil {
		return
	}
	s.degradedFlag.Store(true)
	s.mu.Lock()
	if !s.storageFault {
		s.storageFault = true
		s.storageFaultErr = fmt.Errorf("storage fault during %s: %w", op, err)
	}
	// Stop all further queued dispatches immediately; leave DB state cleanly recoverable on restart.
	s.queues = make(map[string][]*queuedUnit)
	s.principalOrder = nil
	s.rrIdx = 0
	s.mu.Unlock()
	s.wake()
}

func (s *Scheduler) isDispatchHalted() bool {
	s.mu.Lock()
	halted := s.shuttingDown || s.storageFault
	s.mu.Unlock()
	return halted
}

// ListVisibleBackends returns only backends that are both schedulable (admin-enabled & healthy/unknown)
// and authorized for principal p, using a single consistent health snapshot per backend (R07).
func (s *Scheduler) ListVisibleBackends(p *access.Principal) []PublicBackendInfo {
	items := make([]PublicBackendInfo, 0, len(s.backendOrder))
	for _, id := range s.backendOrder {
		if !p.CanAccessBackend(id) {
			continue
		}
		st, ok := s.health.Snapshot(id)
		if !ok || !st.IsSchedulable() {
			continue
		}
		b := s.backends[id]
		allowedModes := make([]string, 0, len(b.Spec.AllowedModes))
		for _, m := range b.Spec.AllowedModes {
			if p.CanUseMode(m) {
				allowedModes = append(allowedModes, m)
			}
		}
		if len(allowedModes) == 0 {
			continue
		}
		items = append(items, PublicBackendInfo{
			ID:     b.Spec.ID,
			Name:   b.Spec.Name,
			Health: string(st.Health),
			Modes:  allowedModes,
		})
	}
	return items
}

// SubmitTask validates backend availability, admits the task atomically into SQLite, keeps raw nodes
// only in memory until completion, publishes post-commit events, and wakes the scheduler.
func (s *Scheduler) SubmitTask(ctx context.Context, req SubmitRequest) (store.AdmitResult, error) {
	s.mu.Lock()
	if s.shuttingDown {
		s.mu.Unlock()
		return store.AdmitResult{}, ErrServiceStopping
	}
	if s.storageFault {
		s.mu.Unlock()
		return store.AdmitResult{}, ErrStorageDegraded
	}
	s.mu.Unlock()

	for _, bid := range req.BackendIDs {
		if _, ok := s.backends[bid]; !ok {
			return store.AdmitResult{}, fmt.Errorf("%w: %s", ErrBackendUnknown, bid)
		}
		if !s.health.IsSchedulable(bid) {
			return store.AdmitResult{}, fmt.Errorf("%w: %s", ErrBackendUnavailable, bid)
		}
	}

	aliases := make([]string, len(req.Nodes))
	for i, n := range req.Nodes {
		aliases[i] = store.SanitizeDisplayAlias(n.Name, i)
	}

	pubOpts := store.PublicTaskOptions{
		BackendIDs:       append([]string(nil), req.BackendIDs...),
		NodeCount:        len(req.Nodes),
		SourceKind:       req.SourceKind,
		DownloadDuration: req.DownloadDuration,
		DownloadThreads:  req.DownloadThreads,
	}

	admitRes, err := s.store.AdmitTask(ctx, store.AdmitInput{
		OwnerID:           req.Principal.ID,
		IdemHash:          req.IdemHash,
		RequestHash:       req.RequestHash,
		LegacyIdemHash:    req.LegacyIdemHash,
		LegacyRequestHash: req.LegacyRequestHash,
		Mode:              req.Mode,
		BackendIDs:        req.BackendIDs,
		DisplayAliases:    aliases,
		PublicOptions:     pubOpts,
		DownloadDuration:  req.DownloadDuration,
		DownloadThreads:   req.DownloadThreads,
		Limits:            req.Principal.QuotaLimits(),
		Now:               time.Now().UTC(),
	})
	if err != nil {
		// R06: Genuine SQLite write/commit faults halt dispatching; business errors (409/429) and
		// caller request cancellation do NOT trip global degradation.
		if store.IsWriteError(err) {
			s.tripStorageFault("admit_task", err)
		}
		return store.AdmitResult{}, err
	}
	if admitRes.Replayed {
		return admitRes, nil
	}

	// Copy raw nodes into volatile memory only; deleted once the last unit terminates.
	nodesCopy := make([]miaospeed.RequestNode, len(req.Nodes))
	copy(nodesCopy, req.Nodes)

	pLimit := req.Principal.MaxConcurrency
	if pLimit <= 0 {
		pLimit = DefaultPrincipalConcurrency
	}

	s.mu.Lock()
	if s.shuttingDown || s.storageFault {
		s.mu.Unlock()
		// Shutdown or storage fault raced right after commit: never start dispatching.
		s.broker.Publish(admitRes.Events...)
		return admitRes, nil
	}
	s.payloads[admitRes.Task.ID] = &taskPayload{
		ownerID:          req.Principal.ID,
		mode:             req.Mode,
		nodes:            nodesCopy,
		downloadDuration: req.DownloadDuration,
		downloadThreads:  req.DownloadThreads,
	}
	if _, exists := s.queues[req.Principal.ID]; !exists {
		s.principalOrder = append(s.principalOrder, req.Principal.ID)
	}
	for ord, bid := range req.BackendIDs {
		s.queues[req.Principal.ID] = append(s.queues[req.Principal.ID], &queuedUnit{
			taskID:         admitRes.Task.ID,
			unitID:         admitRes.UnitIDs[ord],
			ownerID:        req.Principal.ID,
			principalLimit: pLimit,
			backendID:      bid,
			ordinal:        ord,
		})
	}
	s.mu.Unlock()

	s.broker.Publish(admitRes.Events...)
	s.wake()
	return admitRes, nil
}

// CancelTask atomically records cancellation, releases queued units/quotas, publishes committed events,
// and signals all active running connections for this task.
func (s *Scheduler) CancelTask(ctx context.Context, ownerID, taskID string) (store.CancelResult, error) {
	res, err := s.store.RequestCancel(ctx, ownerID, taskID, time.Now().UTC())
	if err != nil {
		// R06: Genuine SQLite write/commit failures during cancel MUST halt further dispatching
		// and surface service degradation, while keeping the cancel failure error intact (never faking cancelled).
		// Ordinary ErrNotFound (404) and caller request cancellation do NOT trip degradation.
		if store.IsWriteError(err) {
			s.tripStorageFault("request_cancel", err)
		}
		return store.CancelResult{}, err
	}
	s.broker.Publish(res.Events...)

	var cancelsToCall []context.CancelFunc
	s.mu.Lock()
	// Purge queued units belonging to taskID.
	if q := s.queues[ownerID]; len(q) > 0 {
		kept := q[:0]
		for _, u := range q {
			if u.taskID != taskID {
				kept = append(kept, u)
			}
		}
		if len(kept) == 0 {
			delete(s.queues, ownerID)
			s.removePrincipalOrderLocked(ownerID)
		} else {
			s.queues[ownerID] = kept
		}
	}
	if !res.TaskNowTerminal {
		s.cancellingTasks[taskID] = true
		for _, uid := range res.RunningUnitIDs {
			if cf, ok := s.runningCancels[uid]; ok {
				cancelsToCall = append(cancelsToCall, cf)
			}
		}
	} else {
		delete(s.payloads, taskID)
		delete(s.cancellingTasks, taskID)
	}
	s.mu.Unlock()

	for _, cf := range cancelsToCall {
		cf()
	}
	s.wake()
	return res, nil
}

// BeginShutdown immediately prohibits new task admissions and new unit claims, clears pending
// in-memory dispatch queues so queued units will NEVER be dialed, and cancels all active unit
// execution contexts (R01). Safe to call multiple times.
func (s *Scheduler) BeginShutdown() {
	var activeCancels []context.CancelFunc
	s.mu.Lock()
	s.shuttingDown = true
	s.queues = make(map[string][]*queuedUnit)
	s.principalOrder = nil
	s.rrIdx = 0
	for _, cf := range s.runningCancels {
		activeCancels = append(activeCancels, cf)
	}
	s.mu.Unlock()

	s.runCancel()
	for _, cf := range activeCancels {
		cf()
	}
	s.wake()
}

// Shutdown stops accepting new tasks, halts dispatch of queued units, aborts active connections
// so they flush received slots, waits for workers to exit, and marks any remaining queued tasks interrupted.
func (s *Scheduler) Shutdown(ctx context.Context) error {
	var errOut error
	s.stopOnce.Do(func() {
		s.BeginShutdown()

		dispatchDone := make(chan struct{})
		go func() {
			s.dispatchWG.Wait()
			close(dispatchDone)
		}()
		select {
		case <-dispatchDone:
		case <-ctx.Done():
			errOut = ctx.Err()
		}

		workersDone := make(chan struct{})
		go func() {
			s.workerWG.Wait()
			close(workersDone)
		}()
		select {
		case <-workersDone:
		case <-ctx.Done():
			if errOut == nil {
				errOut = ctx.Err()
			}
		}

		// Finalize any remaining queued/non-terminal tasks cleanly as interrupted/cancelled ONLY once
		// workers have exited (or respecting shutdown deadline).
		if errOut == nil {
			recCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := s.store.RecoverOnStartup(recCtx, time.Now().UTC()); err != nil {
				errOut = err
			}
		}

		s.mu.Lock()
		s.payloads = make(map[string]*taskPayload)
		s.queues = make(map[string][]*queuedUnit)
		s.principalOrder = nil
		s.cancellingTasks = make(map[string]bool)
		s.mu.Unlock()
	})
	return errOut
}

func (s *Scheduler) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *Scheduler) dispatchLoop() {
	for {
		for {
			u, unavailable := s.nextSchedulableLocked()
			if unavailable != nil {
				s.failUnavailableQueuedUnit(unavailable)
				continue
			}
			if u == nil {
				break
			}
			s.claimAndLaunch(u)
		}

		select {
		case <-s.runCtx.Done():
			return
		case <-s.wakeCh:
		}
	}
}

// nextSchedulableLocked performs one fair round-robin scheduling step under s.mu:
//   - Checks global, per-principal, and per-backend limits simultaneously.
//   - Busy backends never block other schedulable units.
//   - Queued units whose backend became unavailable are returned via unavailable (never rerouted).
func (s *Scheduler) nextSchedulableLocked() (runnable *queuedUnit, unavailable *queuedUnit) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.shuttingDown || s.storageFault || len(s.principalOrder) == 0 {
		return nil, nil
	}

	// First check for any queued unit whose backend became unavailable/disabled so it fails promptly without occupying a slot.
	for _, pid := range s.principalOrder {
		q := s.queues[pid]
		for idx, u := range q {
			if !s.health.IsSchedulable(u.backendID) {
				s.removeQueuedUnitLocked(pid, idx)
				return nil, u
			}
		}
	}

	if s.globalActive >= s.globalMax {
		return nil, nil
	}

	n := len(s.principalOrder)
	if s.rrIdx >= n {
		s.rrIdx = 0
	}
	for step := 0; step < n; step++ {
		pIdx := (s.rrIdx + step) % n
		pid := s.principalOrder[pIdx]
		q := s.queues[pid]
		if len(q) == 0 {
			continue
		}
		pLimit := q[0].principalLimit
		if s.principalActive[pid] >= pLimit {
			continue
		}
		for uIdx, u := range q {
			b := s.backends[u.backendID]
			if b == nil {
				continue
			}
			if s.backendActive[u.backendID] < b.Spec.MaxConcurrency {
				// Reserve concurrency slots atomically with dequeue decision.
				prevPrincipals := len(s.principalOrder)
				s.removeQueuedUnitLocked(pid, uIdx)
				s.globalActive++
				s.backendActive[u.backendID]++
				s.principalActive[pid]++
				if len(s.principalOrder) > 0 {
					if len(s.principalOrder) < prevPrincipals {
						// R08: Current principal was removed when its queue emptied, so pIdx already
						// points to the immediately following principal in principalOrder.
						s.rrIdx = pIdx % len(s.principalOrder)
					} else {
						s.rrIdx = (pIdx + 1) % len(s.principalOrder)
					}
				} else {
					s.rrIdx = 0
				}
				return u, nil
			}
		}
	}
	return nil, nil
}

func (s *Scheduler) removeQueuedUnitLocked(pid string, idx int) {
	q := s.queues[pid]
	q = append(q[:idx], q[idx+1:]...)
	if len(q) == 0 {
		delete(s.queues, pid)
		s.removePrincipalOrderLocked(pid)
	} else {
		s.queues[pid] = q
	}
}

func (s *Scheduler) removePrincipalOrderLocked(pid string) {
	for i, id := range s.principalOrder {
		if id == pid {
			s.principalOrder = append(s.principalOrder[:i], s.principalOrder[i+1:]...)
			if s.rrIdx > i {
				s.rrIdx--
			}
			if s.rrIdx >= len(s.principalOrder) {
				s.rrIdx = 0
			}
			return
		}
	}
}

func (s *Scheduler) releaseSlots(ownerID, backendID string) {
	s.mu.Lock()
	s.globalActive--
	s.backendActive[backendID]--
	if s.backendActive[backendID] <= 0 {
		delete(s.backendActive, backendID)
	}
	s.principalActive[ownerID]--
	if s.principalActive[ownerID] <= 0 {
		delete(s.principalActive, ownerID)
	}
	s.mu.Unlock()
	s.wake()
}

func (s *Scheduler) failUnavailableQueuedUnit(u *queuedUnit) {
	finishCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs, taskTerminal, err := s.store.FinishUnit(finishCtx, store.FinishUnitInput{
		TaskID:     u.taskID,
		UnitID:     u.unitID,
		Status:     store.TaskFailed,
		ReasonCode: "backend_unavailable",
		Now:        time.Now().UTC(),
	})
	if err != nil {
		s.tripStorageFault("fail_unavailable_unit", err)
		return
	}
	s.broker.Publish(evs...)
	if taskTerminal {
		s.mu.Lock()
		delete(s.payloads, u.taskID)
		delete(s.cancellingTasks, u.taskID)
		s.mu.Unlock()
	}
}

func (s *Scheduler) claimAndLaunch(u *queuedUnit) {
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			s.releaseSlots(u.ownerID, u.backendID)
		})
	}

	if s.isDispatchHalted() {
		release()
		return
	}

	var startGen uint64
	claimCtx, cancelClaim := context.WithTimeout(context.Background(), 5*time.Second)
	// R07: Atomically re-check dispatch halt and backend health INSIDE the SQLite claim transaction
	// before transitioning unit status to running or converting quota from reserved to used.
	claimRes, err := s.store.ClaimUnitIf(claimCtx, u.unitID, time.Now().UTC(), func(backendID string) bool {
		if s.isDispatchHalted() {
			return false
		}
		st, ok := s.health.Snapshot(backendID)
		if !ok || !st.IsSchedulable() {
			return false
		}
		startGen = st.Generation
		return true
	})
	cancelClaim()
	if err != nil {
		// R06: Storage error during claim halts new dispatch, releases local slot, and NEVER dials.
		s.tripStorageFault("claim_unit", err)
		release()
		return
	}
	if !claimRes.Claimed {
		if claimRes.RejectedUnavailable && !s.isDispatchHalted() {
			// Backend became unavailable after dequeue and before claim: fail queued unit, release reserved quota, zero dials, never reroute.
			s.failUnavailableQueuedUnit(u)
		}
		release()
		return
	}
	s.broker.Publish(claimRes.Events...)

	unitCtx, cancelUnit := context.WithCancel(s.runCtx)

	s.mu.Lock()
	if s.shuttingDown || s.cancellingTasks[u.taskID] {
		cancelUnit()
	}
	s.runningCancels[u.unitID] = cancelUnit
	payload := s.payloads[u.taskID]
	s.mu.Unlock()

	s.workerWG.Add(1)
	go func() {
		defer s.workerWG.Done()
		defer release()
		defer func() {
			cancelUnit()
			s.mu.Lock()
			delete(s.runningCancels, u.unitID)
			s.mu.Unlock()
		}()
		s.executeUnit(unitCtx, u, payload, startGen)
	}()
}

func (s *Scheduler) executeUnit(unitCtx context.Context, u *queuedUnit, payload *taskPayload, startGen uint64) {
	b := s.backends[u.backendID]
	if b == nil || payload == nil {
		s.finishUnitSafe(store.FinishUnitInput{
			TaskID:     u.taskID,
			UnitID:     u.unitID,
			Status:     store.TaskFailed,
			ReasonCode: "internal_missing_payload",
			Now:        time.Now().UTC(),
		})
		return
	}

	var matrices []miaospeed.MatrixEntry
	if payload.mode == task.ModeSpeed {
		matrices = []miaospeed.MatrixEntry{
			{Type: miaospeed.MatrixRTTPing},
			{Type: miaospeed.MatrixHTTPPing},
			{Type: miaospeed.MatrixAverageSpeed},
			{Type: miaospeed.MatrixMaxSpeed},
			{Type: miaospeed.MatrixPerSecondSpeed},
		}
	} else {
		matrices = []miaospeed.MatrixEntry{
			{Type: miaospeed.MatrixRTTPing},
			{Type: miaospeed.MatrixHTTPPing},
		}
	}

	randSeq, err := miaospeed.GenerateRandomSequence()
	if err != nil {
		s.finishUnitSafe(store.FinishUnitInput{
			TaskID:     u.taskID,
			UnitID:     u.unitID,
			Status:     store.TaskFailed,
			ReasonCode: "random_sequence_error",
			Now:        time.Now().UTC(),
		})
		return
	}

	req := miaospeed.Request{
		Basics: miaospeed.RequestBasics{
			ID:        u.unitID,
			Slave:     b.Spec.ID,
			SlaveName: b.Spec.Name,
			Invoker:   b.Spec.Invoker,
			Version:   "0.2.0-dev",
		},
		Options: miaospeed.RequestOptions{
			Matrices: matrices,
		},
		Configs: miaospeed.RequestConfigs{
			DownloadURL:       b.Spec.DownloadURL,
			DownloadDuration:  payload.downloadDuration,
			DownloadThreading: payload.downloadThreads,
			PingAverageOver:   b.Spec.PingAverageOver,
			PingAddress:       b.Spec.PingAddress,
			TaskRetry:         b.Spec.TaskRetry,
			DNSServers:        []string{},
			TaskTimeout:       b.Spec.TaskTimeoutMs,
			Scripts:           []miaospeed.Script{},
			ApiVersion:        b.Spec.APIVersion,
		},
		Vendor:         miaospeed.VendorClash,
		Nodes:          payload.nodes,
		RandomSequence: randSeq,
	}

	var progressStoreErr atomic.Value
	exec := task.NewExecutor(task.MiaospeedClientAdapter{Client: b.Client})
	rep := exec.Execute(unitCtx, task.ExecuteInput{
		TaskID:      u.taskID,
		UnitID:      u.unitID,
		Mode:        payload.mode,
		BackendID:   b.Spec.ID,
		BackendName: b.Spec.Name,
		Token:       b.Spec.Endpoint.Token,
		Request:     req,
		RedactIPs:   true,
		OnQueueUpdated: func(queuing int, snap task.MergerSnapshot) error {
			dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ev, err := s.store.RecordQueueUpdate(dbCtx, u.taskID, u.unitID, queuing, time.Now().UTC())
			if err != nil {
				progressStoreErr.Store(err)
				s.tripStorageFault("record_queue_update", err)
				return err
			}
			s.broker.Publish(ev)
			return nil
		},
		OnSlotMerged: func(slot task.SlotResult, snap task.MergerSnapshot) error {
			dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ev, err := s.store.RecordSlotUpdate(dbCtx, u.taskID, u.unitID, slot, snap.Stats, time.Now().UTC())
			if err != nil {
				progressStoreErr.Store(err)
				s.tripStorageFault("record_slot_update", err)
				return err
			}
			s.broker.Publish(ev)
			return nil
		},
	})

	authFailed := isAuthFailure(rep)
	if authFailed {
		s.health.RecordAuthFailure(u.backendID)
	}

	s.mu.Lock()
	userCancelling := s.cancellingTasks[u.taskID]
	shuttingDown := s.shuttingDown
	s.mu.Unlock()

	var unitStatus store.TaskStatus
	var reason string
	if progressStoreErr.Load() != nil {
		// R06: Progress persistence failed -> never report success; finalize as failed(storage_write_failed) if possible.
		unitStatus = store.TaskFailed
		reason = "storage_write_failed"
	} else {
		interrupted := shuttingDown && !userCancelling && (!rep.FinalFrameReceived || rep.Status == task.StatusCancelled)
		unitStatus, reason = store.ComputeUnitBusinessStatus(rep, userCancelling, interrupted)
	}
	if !authFailed {
		s.health.RecordTaskStatusWithGen(u.backendID, startGen, string(unitStatus))
	}

	protoSt := string(rep.Status)
	s.finishUnitSafe(store.FinishUnitInput{
		TaskID:                u.taskID,
		UnitID:                u.unitID,
		Mode:                  payload.mode,
		Status:                unitStatus,
		ProtocolStatus:        &protoSt,
		FinalFrameReceived:    rep.FinalFrameReceived,
		FinalFrameIncomplete:  rep.FinalFrameIncomplete,
		RemoteCancelConfirmed: rep.RemoteCancelConfirmed,
		ReasonCode:            reason,
		Stats:                 store.StatsToPublic(rep.Stats),
		FinalSlots:            rep.Slots,
		Now:                   time.Now().UTC(),
	})
}

func (s *Scheduler) finishUnitSafe(in store.FinishUnitInput) {
	finishCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs, taskTerminal, err := s.store.FinishUnit(finishCtx, in)
	if err != nil {
		// R06: FinishUnit failure halts new dispatching and never publishes uncommitted events.
		s.tripStorageFault("finish_unit", err)
		return
	}
	s.broker.Publish(evs...)
	if taskTerminal {
		s.mu.Lock()
		delete(s.payloads, in.TaskID)
		delete(s.cancellingTasks, in.TaskID)
		s.mu.Unlock()
	}
}

// isAuthFailure identifies explicit backend or WebSocket-handshake authentication rejections (R07).
// Plain network timeouts, EOFs, DNS errors, and 5xx responses are NEVER classified as auth failures.
func isAuthFailure(rep task.Report) bool {
	if rep.TransportHTTPStatus == http.StatusUnauthorized || rep.TransportHTTPStatus == http.StatusForbidden {
		return true
	}
	if rep.BackendError != "" {
		lower := strings.ToLower(rep.BackendError)
		if isAuthErrorMessage(lower) {
			return true
		}
	}
	if rep.TransportError != "" {
		lower := strings.ToLower(rep.TransportError)
		// Never treat timeouts as authentication errors.
		if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
			return false
		}
		if strings.Contains(lower, "401 unauthorized") || strings.Contains(lower, "403 forbidden") || isAuthErrorMessage(lower) {
			return true
		}
	}
	return false
}

func isAuthErrorMessage(lower string) bool {
	return strings.Contains(lower, "cannot verify") ||
		strings.Contains(lower, "check your token") ||
		strings.Contains(lower, "not in the whitelist") ||
		strings.Contains(lower, "invalid token") ||
		strings.Contains(lower, "invalid signature") ||
		strings.Contains(lower, "authentication failed") ||
		strings.Contains(lower, "invalid websocket path")
}
