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

	// Bounded pre-transaction claim wait timeout retry policy (A1 / OPUS-006).
	DefaultClaimTimeout         = 5 * time.Second
	DefaultClaimWaitMaxRetries  = 3
	DefaultClaimWaitBaseBackoff = 100 * time.Millisecond
	DefaultClaimWaitMaxBackoff  = 1 * time.Second
)

// DispatchPhase describes the observable scheduling phase of one unit without modifying
// existing external HTTP v1 TaskStatus enums (`queued`/`running`/terminal).
type DispatchPhase string

const (
	PhaseWaitingPredecessor DispatchPhase = "waiting_predecessor"
	PhaseWaitingCapacity    DispatchPhase = "waiting_capacity"
	PhaseQueued             DispatchPhase = "queued"
	PhaseRunning            DispatchPhase = "running"
	PhaseTerminal           DispatchPhase = "terminal"
)

// UnitDispatchState is the sanitized, read-only scheduling phase snapshot for one unit (Spec §5.2.4).
type UnitDispatchState struct {
	UnitID            string        `json:"unit_id"`
	BackendID         string        `json:"backend_id"`
	Ordinal           int           `json:"ordinal"`
	DispatchMode      string        `json:"dispatch_mode,omitempty"`
	Phase             DispatchPhase `json:"phase"`
	PredecessorUnitID string        `json:"predecessor_unit_id,omitempty"`
	GateReleased      bool          `json:"gate_released"`
	ReasonCode        string        `json:"reason_code,omitempty"`
}

// BackendSpec defines one admin-configured forward Miaospeed backend (API 1 or 2 only in v0.2/v0.3.3).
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
	STUNURL              string
	DownloadURL          string
	HasFixedDownloadURL  bool     // when true, backend DownloadURL is fixed and NOT overwritten by speedFiles
	DNSServers           []string // nil = unspecified; empty non-nil slice = explicit empty list
	HasExplicitDNS       bool
	SupportsUDP          bool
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

// UnitExecutionSpec defines the exact per-backend protocol request projection and quota cost
// for one execution unit (M11 Spec §1.1 & §5.1).
type UnitExecutionSpec struct {
	BackendID        string
	Mode             string
	Matrices         []miaospeed.MatrixEntry
	Scripts          []miaospeed.Script         // volatile in-memory verified gojajs wire payloads (never persisted to SQLite)
	ScriptManifests  []store.TaskScriptManifest // sanitized deduplicated manifests persisted to schema v9 task_scripts/unit_scripts
	DownloadURL      string
	DownloadDuration int64
	DownloadThreads  uint
	PingAddress      string
	PingAverageOver  uint16
	STUNURL          string
	TaskRetry        uint
	TaskTimeoutMs    uint
	DNSServers       []string // exact per-backend resolved DNS list (never hardcoded empty)
	NodeCost         int
	WorkCost         int
}

// SubmitRequest carries a validated, authenticated task submission for atomic admission and scheduling.
type SubmitRequest struct {
	Principal        *access.Principal
	IdemHash         string
	RequestHash      string
	LegacyIdem       *store.LegacyIdemCheck
	Mode             string
	BackendIDs       []string
	Units            []UnitExecutionSpec      // optional M11 per-backend execution specs (len == len(BackendIDs) when set)
	DispatchMode     string                   // "" (legacy v0.2) | "sequential" | "pipeline" | "concurrent"
	TelegramAuth     *store.TelegramAuthCheck // optional M11 live in-tx auth check for Admit & Claim
	Nodes            []miaospeed.RequestNode
	SourceKind       string
	SnapshotRef      string // optional opaque "snap_..." persisted on tasks.public_options_json (M11)
	DownloadDuration int64
	DownloadThreads  uint
}

type taskPayload struct {
	ownerID          string
	mode             string
	nodes            []miaospeed.RequestNode
	downloadDuration int64
	downloadThreads  uint
	dispatchMode     string
	telegramAuth     *store.TelegramAuthCheck
	unitSpecs        map[string]UnitExecutionSpec
	releasedNext     map[int]bool // ordinal -> true once predecessor has released ordinal+1
}

type queuedUnit struct {
	taskID            string
	unitID            string
	ownerID           string
	principalLimit    int
	backendID         string
	ordinal           int
	dispatchMode      string
	predecessorUnitID string
	claimWaitRetries  int
	notBefore         time.Time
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
	waitingUnits    map[string][]*queuedUnit // taskID -> predecessor-gated units (occupy ZERO execution slots!)
	payloads        map[string]*taskPayload
	cancellingTasks map[string]bool
	abortedTasks    map[string]string // taskID -> auth abort reason (blocks successor release & remaining claims)
	runningCancels  map[string]context.CancelFunc
	taskUnits       map[string][]*UnitDispatchState
	unitStateByID   map[string]*UnitDispatchState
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

	// Package-internal claim wait retry parameters (defaults keep 5s timeout & bounded backoff).
	claimTimeout         time.Duration
	claimWaitMaxRetries  int
	claimWaitBaseBackoff time.Duration
	claimWaitMaxBackoff  time.Duration
	beforeClaimHook      func(u *queuedUnit)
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
		store:                st,
		broker:               broker,
		health:               tracker,
		globalMax:            globalMax,
		backends:             backends,
		backendOrder:         order,
		backendActive:        make(map[string]int),
		principalActive:      make(map[string]int),
		queues:               make(map[string][]*queuedUnit),
		waitingUnits:         make(map[string][]*queuedUnit),
		payloads:             make(map[string]*taskPayload),
		cancellingTasks:      make(map[string]bool),
		abortedTasks:         make(map[string]string),
		runningCancels:       make(map[string]context.CancelFunc),
		taskUnits:            make(map[string][]*UnitDispatchState),
		unitStateByID:        make(map[string]*UnitDispatchState),
		runCtx:               runCtx,
		runCancel:            runCancel,
		wakeCh:               make(chan struct{}, 1),
		claimTimeout:         DefaultClaimTimeout,
		claimWaitMaxRetries:  DefaultClaimWaitMaxRetries,
		claimWaitBaseBackoff: DefaultClaimWaitBaseBackoff,
		claimWaitMaxBackoff:  DefaultClaimWaitMaxBackoff,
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
	s.waitingUnits = make(map[string][]*queuedUnit)
	s.principalOrder = nil
	s.rrIdx = 0
	s.mu.Unlock()
	s.wake()
}

// UnitDispatchStates returns a thread-safe snapshot of each unit's observable dispatch phase
// (`waiting_predecessor`, `waiting_capacity`, `queued`, `running`, `terminal`) for taskID (Spec §5.2.4).
func (s *Scheduler) UnitDispatchStates(taskID string) []UnitDispatchState {
	s.mu.Lock()
	defer s.mu.Unlock()
	states := s.taskUnits[taskID]
	if len(states) == 0 {
		return nil
	}
	out := make([]UnitDispatchState, len(states))
	for i, st := range states {
		cp := *st
		if cp.Phase == PhaseQueued {
			// Distinguish gate-open queued units currently waiting for concurrency capacity.
			if u := s.findQueuedUnitLocked(cp.UnitID); u != nil {
				b := s.backends[u.backendID]
				if s.globalActive >= s.globalMax ||
					s.principalActive[u.ownerID] >= u.principalLimit ||
					(b != nil && s.backendActive[u.backendID] >= b.Spec.MaxConcurrency) {
					cp.Phase = PhaseWaitingCapacity
				}
			}
		}
		out[i] = cp
	}
	return out
}

func (s *Scheduler) findQueuedUnitLocked(unitID string) *queuedUnit {
	for _, q := range s.queues {
		for _, u := range q {
			if u.unitID == unitID {
				return u
			}
		}
	}
	return nil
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

	// R03: Check already-committed idempotency replay BEFORE backend health/schedulability checks
	// so replaying an already-committed task succeeds even if a target backend was later disabled.
	if req.Principal != nil && req.IdemHash != "" && req.RequestHash != "" {
		brief, found, lErr := s.store.LookupIdempotency(ctx, req.Principal.ID, req.IdemHash, req.RequestHash, req.LegacyIdem)
		if lErr != nil {
			return store.AdmitResult{}, lErr
		}
		if found {
			return store.AdmitResult{Replayed: true, Task: brief}, nil
		}
	}

	for _, bid := range req.BackendIDs {
		b, ok := s.backends[bid]
		if !ok {
			return store.AdmitResult{}, fmt.Errorf("%w: %s", ErrBackendUnknown, bid)
		}
		// R01 defense-in-depth: for Telegram-authorized submissions, re-verify live principal
		// backend & mode permissions before admitting a brand-new task.
		if req.TelegramAuth != nil {
			if req.Principal == nil || !req.Principal.CanAccessBackend(bid) || !req.Principal.CanUseMode(req.Mode) {
				return store.AdmitResult{}, store.ErrAuthDenied
			}
			if _, modeOK := b.Modes[req.Mode]; !modeOK {
				return store.AdmitResult{}, store.ErrAuthDenied
			}
		}
		if !s.health.IsSchedulable(bid) {
			return store.AdmitResult{}, fmt.Errorf("%w: %s", ErrBackendUnavailable, bid)
		}
	}

	dispatchMode := strings.ToLower(strings.TrimSpace(req.DispatchMode))
	switch dispatchMode {
	case "", "sequential", "pipeline", "concurrent":
	default:
		// Conservative fallback: unrecognized dispatch mode NEVER widens concurrency.
		dispatchMode = "pipeline"
	}

	var admitUnitSpecs []store.AdmitUnitSpec
	if len(req.Units) > 0 {
		if len(req.Units) != len(req.BackendIDs) {
			return store.AdmitResult{}, errors.New("scheduler: units length must match backend_ids length")
		}
		admitUnitSpecs = make([]store.AdmitUnitSpec, len(req.Units))
		for i, us := range req.Units {
			if us.BackendID != req.BackendIDs[i] {
				return store.AdmitResult{}, errors.New("scheduler: units backend order mismatch")
			}
			admitUnitSpecs[i] = store.AdmitUnitSpec{
				BackendID:        us.BackendID,
				Mode:             us.Mode,
				NodeCost:         us.NodeCost,
				WorkCost:         us.WorkCost,
				DownloadDuration: us.DownloadDuration,
				DownloadThreads:  us.DownloadThreads,
				Scripts:          append([]store.TaskScriptManifest(nil), us.ScriptManifests...),
			}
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
		SnapshotRef:      req.SnapshotRef,
		DownloadDuration: req.DownloadDuration,
		DownloadThreads:  req.DownloadThreads,
	}

	// Pass zero Now when TelegramAuth is attached so SQLite evaluates live UTC time INSIDE the write tx!
	var admitNow time.Time
	if req.TelegramAuth == nil {
		admitNow = time.Now().UTC()
	}

	admitRes, err := s.store.AdmitTask(ctx, store.AdmitInput{
		OwnerID:          req.Principal.ID,
		IdemHash:         req.IdemHash,
		RequestHash:      req.RequestHash,
		LegacyIdem:       req.LegacyIdem,
		Mode:             req.Mode,
		BackendIDs:       req.BackendIDs,
		UnitSpecs:        admitUnitSpecs,
		TelegramAuth:     req.TelegramAuth,
		DisplayAliases:   aliases,
		PublicOptions:    pubOpts,
		DownloadDuration: req.DownloadDuration,
		DownloadThreads:  req.DownloadThreads,
		Limits:           req.Principal.QuotaLimits(),
		Now:              admitNow,
	})
	if err != nil {
		// R06: Genuine SQLite write/commit faults halt dispatching; business errors (409/429/auth/stale) and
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

	unitSpecsMap := make(map[string]UnitExecutionSpec, len(req.Units))
	for ord, us := range req.Units {
		cp := us
		cp.Matrices = append([]miaospeed.MatrixEntry(nil), us.Matrices...)
		if us.Scripts != nil {
			cp.Scripts = append([]miaospeed.Script(nil), us.Scripts...)
		}
		if us.ScriptManifests != nil {
			cp.ScriptManifests = append([]store.TaskScriptManifest(nil), us.ScriptManifests...)
		}
		if us.DNSServers != nil {
			cp.DNSServers = append([]string(nil), us.DNSServers...)
		}
		unitSpecsMap[admitRes.UnitIDs[ord]] = cp
	}

	// At claim time, check live EffectiveUse/expiry (do NOT fail if admin merely extended expiry unless caller required revision).
	var claimAuth *store.TelegramAuthCheck
	if req.TelegramAuth != nil {
		ac := *req.TelegramAuth
		ac.RequireRevision = false
		claimAuth = &ac
	}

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
		dispatchMode:     dispatchMode,
		telegramAuth:     claimAuth,
		unitSpecs:        unitSpecsMap,
		releasedNext:     make(map[int]bool),
	}

	gated := (dispatchMode == "sequential" || dispatchMode == "pipeline") && len(req.BackendIDs) > 1
	states := make([]*UnitDispatchState, len(req.BackendIDs))

	for ord, bid := range req.BackendIDs {
		uid := admitRes.UnitIDs[ord]
		predUID := ""
		if gated && ord > 0 {
			predUID = admitRes.UnitIDs[ord-1]
		}
		qu := &queuedUnit{
			taskID:            admitRes.Task.ID,
			unitID:            uid,
			ownerID:           req.Principal.ID,
			principalLimit:    pLimit,
			backendID:         bid,
			ordinal:           ord,
			dispatchMode:      dispatchMode,
			predecessorUnitID: predUID,
		}
		if gated && ord > 0 {
			// Predecessor-gated units stay in waitingUnits and NEVER occupy concurrency slots!
			s.waitingUnits[admitRes.Task.ID] = append(s.waitingUnits[admitRes.Task.ID], qu)
			st := &UnitDispatchState{
				UnitID:            uid,
				BackendID:         bid,
				Ordinal:           ord,
				DispatchMode:      dispatchMode,
				Phase:             PhaseWaitingPredecessor,
				PredecessorUnitID: predUID,
				GateReleased:      false,
			}
			states[ord] = st
			s.unitStateByID[uid] = st
		} else {
			if _, exists := s.queues[req.Principal.ID]; !exists {
				s.principalOrder = append(s.principalOrder, req.Principal.ID)
			}
			s.queues[req.Principal.ID] = append(s.queues[req.Principal.ID], qu)
			st := &UnitDispatchState{
				UnitID:       uid,
				BackendID:    bid,
				Ordinal:      ord,
				DispatchMode: dispatchMode,
				Phase:        PhaseQueued,
				GateReleased: true,
			}
			states[ord] = st
			s.unitStateByID[uid] = st
		}
	}
	s.taskUnits[admitRes.Task.ID] = states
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
	// Purge queued AND predecessor-waiting units belonging to taskID.
	if q := s.queues[ownerID]; len(q) > 0 {
		kept := q[:0]
		for _, u := range q {
			if u.taskID != taskID {
				kept = append(kept, u)
			} else if st := s.unitStateByID[u.unitID]; st != nil {
				st.Phase = PhaseTerminal
				st.ReasonCode = "cancelled_while_queued"
			}
		}
		if len(kept) == 0 {
			delete(s.queues, ownerID)
			s.removePrincipalOrderLocked(ownerID)
		} else {
			s.queues[ownerID] = kept
		}
	}
	if wu := s.waitingUnits[taskID]; len(wu) > 0 {
		for _, u := range wu {
			if st := s.unitStateByID[u.unitID]; st != nil {
				st.Phase = PhaseTerminal
				st.ReasonCode = "cancelled_while_queued"
			}
		}
		delete(s.waitingUnits, taskID)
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
		delete(s.abortedTasks, taskID)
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
	s.waitingUnits = make(map[string][]*queuedUnit)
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
		s.waitingUnits = make(map[string][]*queuedUnit)
		s.principalOrder = nil
		s.cancellingTasks = make(map[string]bool)
		s.abortedTasks = make(map[string]string)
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
		var nextRetryAt time.Time
		for {
			u, unavailable, earliestRetry := s.nextSchedulableWithRetryLocked()
			if unavailable != nil {
				s.failUnavailableQueuedUnit(unavailable)
				continue
			}
			if u == nil {
				nextRetryAt = earliestRetry
				break
			}
			s.claimAndLaunch(u)
		}

		if !nextRetryAt.IsZero() {
			wait := time.Until(nextRetryAt)
			if wait <= 0 {
				continue
			}
			timer := time.NewTimer(wait)
			select {
			case <-s.runCtx.Done():
				timer.Stop()
				return
			case <-s.wakeCh:
				timer.Stop()
			case <-timer.C:
			}
			continue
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
	u, unavail, _ := s.nextSchedulableWithRetryLocked()
	return u, unavail
}

func (s *Scheduler) nextSchedulableWithRetryLocked() (runnable *queuedUnit, unavailable *queuedUnit, earliestNotBefore time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.shuttingDown || s.storageFault || len(s.principalOrder) == 0 {
		return nil, nil, time.Time{}
	}

	// First check for any queued unit whose backend became unavailable/disabled so it fails promptly without occupying a slot.
	for _, pid := range s.principalOrder {
		q := s.queues[pid]
		for idx, u := range q {
			if !s.health.IsSchedulable(u.backendID) {
				s.removeQueuedUnitLocked(pid, idx)
				return nil, u, time.Time{}
			}
		}
	}

	if s.globalActive >= s.globalMax {
		return nil, nil, time.Time{}
	}

	now := time.Now()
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
			if s.backendActive[u.backendID] >= b.Spec.MaxConcurrency {
				continue
			}
			if !u.notBefore.IsZero() && now.Before(u.notBefore) {
				if earliestNotBefore.IsZero() || u.notBefore.Before(earliestNotBefore) {
					earliestNotBefore = u.notBefore
				}
				continue
			}
			// Reserve concurrency slots atomically with dequeue decision.
			prevPrincipals := len(s.principalOrder)
			s.removeQueuedUnitLocked(pid, uIdx)
			u.notBefore = time.Time{}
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
			return u, nil, time.Time{}
		}
	}
	return nil, nil, earliestNotBefore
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

func (s *Scheduler) releaseSlotsLocked(ownerID, backendID string) {
	s.globalActive--
	s.backendActive[backendID]--
	if s.backendActive[backendID] <= 0 {
		delete(s.backendActive, backendID)
	}
	s.principalActive[ownerID]--
	if s.principalActive[ownerID] <= 0 {
		delete(s.principalActive, ownerID)
	}
}

func (s *Scheduler) releaseSlots(ownerID, backendID string) {
	s.mu.Lock()
	s.releaseSlotsLocked(ownerID, backendID)
	s.mu.Unlock()
	s.wake()
}

func (s *Scheduler) effectiveClaimTimeout() time.Duration {
	if s.claimTimeout > 0 {
		return s.claimTimeout
	}
	return DefaultClaimTimeout
}

func (s *Scheduler) effectiveClaimWaitMaxRetries() int {
	if s.claimWaitMaxRetries > 0 {
		return s.claimWaitMaxRetries
	}
	return DefaultClaimWaitMaxRetries
}

func (s *Scheduler) claimWaitBackoff(attempt int) time.Duration {
	base := s.claimWaitBaseBackoff
	if base <= 0 {
		base = DefaultClaimWaitBaseBackoff
	}
	maxB := s.claimWaitMaxBackoff
	if maxB <= 0 {
		maxB = DefaultClaimWaitMaxBackoff
	}
	d := base
	for i := 1; i < attempt && d < maxB; i++ {
		d *= 2
	}
	if d > maxB {
		d = maxB
	}
	return d
}

// handleClaimWaitTimeout performs bounded requeue-with-backoff when ClaimUnitWithAuth timed out
// strictly before beginning a SQLite transaction (store.ErrClaimWaitTimeout).
// It atomically releases all concurrency slots and returns the unit to the tail of its principal
// queue (unless shutdown/cancel/abort/storageFault already occurred). Returns false when the
// retry budget is exhausted so the caller enters explicit recoverable R06 storage degradation.
func (s *Scheduler) handleClaimWaitTimeout(u *queuedUnit, releaseLocked func()) bool {
	maxRetries := s.effectiveClaimWaitMaxRetries()

	s.mu.Lock()
	active := !s.shuttingDown && !s.storageFault &&
		!s.cancellingTasks[u.taskID] &&
		s.abortedTasks[u.taskID] == "" &&
		s.payloads[u.taskID] != nil
	if !active {
		if st := s.unitStateByID[u.unitID]; st != nil && st.Phase != PhaseTerminal {
			if s.cancellingTasks[u.taskID] || s.payloads[u.taskID] == nil {
				st.Phase = PhaseTerminal
				if st.ReasonCode == "" {
					st.ReasonCode = "cancelled_while_queued"
				}
			} else if reason := s.abortedTasks[u.taskID]; reason != "" {
				st.Phase = PhaseTerminal
				if st.ReasonCode == "" {
					st.ReasonCode = reason
				}
			}
		}
		releaseLocked()
		s.mu.Unlock()
		s.wake()
		return true
	}

	if u.claimWaitRetries >= maxRetries {
		s.mu.Unlock()
		return false
	}

	u.claimWaitRetries++
	u.notBefore = time.Now().Add(s.claimWaitBackoff(u.claimWaitRetries))
	if _, exists := s.queues[u.ownerID]; !exists {
		s.principalOrder = append(s.principalOrder, u.ownerID)
	}
	s.queues[u.ownerID] = append(s.queues[u.ownerID], u)
	if st := s.unitStateByID[u.unitID]; st != nil {
		st.Phase = PhaseQueued
	}
	releaseLocked()
	s.mu.Unlock()
	s.wake()
	return true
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
	persistedStatus, persistedReason, committed := store.CommittedUnitFinish(evs, u.unitID)
	if !committed {
		// Duplicate/already-terminal unit: do NOT overwrite in-memory reason or unlock successor (A2-R1).
		s.mu.Lock()
		if st := s.unitStateByID[u.unitID]; st != nil && st.Phase != PhaseTerminal {
			st.Phase = PhaseTerminal
		}
		if taskTerminal {
			delete(s.payloads, u.taskID)
			delete(s.cancellingTasks, u.taskID)
			delete(s.abortedTasks, u.taskID)
			delete(s.waitingUnits, u.taskID)
		}
		s.mu.Unlock()
		return
	}
	s.broker.Publish(evs...)
	s.mu.Lock()
	if st := s.unitStateByID[u.unitID]; st != nil {
		st.Phase = PhaseTerminal
		st.ReasonCode = persistedReason
	}
	if taskTerminal {
		delete(s.payloads, u.taskID)
		delete(s.cancellingTasks, u.taskID)
		delete(s.abortedTasks, u.taskID)
		delete(s.waitingUnits, u.taskID)
	}
	s.mu.Unlock()
	// Normal single-unit unavailability (when genuinely committed as failed, not cancelled) advances successor.
	if !taskTerminal && shouldReleaseSuccessorOnCommittedFinish(u, persistedStatus, persistedReason) {
		s.releaseNextUnit(u.taskID, u.ordinal)
	}
}

// releaseNextUnit unlocks strictly ordinal == predOrdinal + 1 ONCE in event-driven sequential/pipeline mode.
// Duplicate slot events, re-emitted frames, cancellations, auth revocations, shutdown, and storage faults
// can NEVER unlock a successor or skip ahead to predOrdinal + 2 (Spec §5.2.1–5.2.2).
func (s *Scheduler) releaseNextUnit(taskID string, predOrdinal int) {
	woke := false
	s.mu.Lock()
	if s.shuttingDown || s.storageFault || s.cancellingTasks[taskID] || s.abortedTasks[taskID] != "" {
		s.mu.Unlock()
		return
	}
	payload := s.payloads[taskID]
	if payload == nil || payload.releasedNext[predOrdinal] {
		s.mu.Unlock()
		return
	}
	payload.releasedNext[predOrdinal] = true

	targetOrdinal := predOrdinal + 1
	wu := s.waitingUnits[taskID]
	for idx, next := range wu {
		if next.ordinal == targetOrdinal {
			wu = append(wu[:idx], wu[idx+1:]...)
			if len(wu) == 0 {
				delete(s.waitingUnits, taskID)
			} else {
				s.waitingUnits[taskID] = wu
			}
			if _, exists := s.queues[next.ownerID]; !exists {
				s.principalOrder = append(s.principalOrder, next.ownerID)
			}
			s.queues[next.ownerID] = append(s.queues[next.ownerID], next)
			if st := s.unitStateByID[next.unitID]; st != nil {
				st.Phase = PhaseQueued
				st.GateReleased = true
			}
			woke = true
			break
		}
	}
	s.mu.Unlock()
	if woke {
		s.wake()
	}
}

func (s *Scheduler) abortTaskForAuthFailure(u *queuedUnit, authReason string) {
	s.mu.Lock()
	s.abortedTasks[u.taskID] = authReason
	// Purge all remaining queued and waiting units of this task so ZERO of them will ever be dialed.
	if q := s.queues[u.ownerID]; len(q) > 0 {
		kept := q[:0]
		for _, qu := range q {
			if qu.taskID != u.taskID {
				kept = append(kept, qu)
			} else if st := s.unitStateByID[qu.unitID]; st != nil {
				st.Phase = PhaseTerminal
				st.ReasonCode = authReason
			}
		}
		if len(kept) == 0 {
			delete(s.queues, u.ownerID)
			s.removePrincipalOrderLocked(u.ownerID)
		} else {
			s.queues[u.ownerID] = kept
		}
	}
	if wu := s.waitingUnits[u.taskID]; len(wu) > 0 {
		for _, qu := range wu {
			if st := s.unitStateByID[qu.unitID]; st != nil {
				st.Phase = PhaseTerminal
				st.ReasonCode = authReason
			}
		}
		delete(s.waitingUnits, u.taskID)
	}
	if st := s.unitStateByID[u.unitID]; st != nil {
		st.Phase = PhaseTerminal
		st.ReasonCode = authReason
	}
	s.mu.Unlock()

	abortCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs, taskTerminal, err := s.store.AbortQueuedUnitsForAuth(abortCtx, u.taskID, authReason, time.Time{})
	if err != nil {
		s.tripStorageFault("abort_queued_for_auth", err)
		return
	}
	s.broker.Publish(evs...)
	if taskTerminal {
		s.mu.Lock()
		delete(s.payloads, u.taskID)
		delete(s.cancellingTasks, u.taskID)
		delete(s.abortedTasks, u.taskID)
		s.mu.Unlock()
	}
}

func (s *Scheduler) claimAndLaunch(u *queuedUnit) {
	var releaseOnce sync.Once
	releaseLocked := func() {
		releaseOnce.Do(func() {
			s.releaseSlotsLocked(u.ownerID, u.backendID)
		})
	}
	release := func() {
		releaseOnce.Do(func() {
			s.releaseSlots(u.ownerID, u.backendID)
		})
	}

	if s.isDispatchHalted() {
		release()
		return
	}

	s.mu.Lock()
	payload := s.payloads[u.taskID]
	var claimAuth *store.TelegramAuthCheck
	if payload != nil {
		claimAuth = payload.telegramAuth
	}
	alreadyAborted := s.abortedTasks[u.taskID] != "" || s.cancellingTasks[u.taskID] || payload == nil
	if alreadyAborted {
		if st := s.unitStateByID[u.unitID]; st != nil && st.Phase != PhaseTerminal {
			st.Phase = PhaseTerminal
			if st.ReasonCode == "" {
				if reason := s.abortedTasks[u.taskID]; reason != "" {
					st.ReasonCode = reason
				} else {
					st.ReasonCode = "cancelled_while_queued"
				}
			}
		}
	}
	hook := s.beforeClaimHook
	s.mu.Unlock()
	if alreadyAborted {
		release()
		return
	}

	if hook != nil {
		hook(u)
	}

	var startGen uint64
	claimCtx, cancelClaim := context.WithTimeout(s.runCtx, s.effectiveClaimTimeout())
	// Pass zero Now when TelegramAuth is attached so SQLite evaluates live UTC time INSIDE the claim tx!
	var claimNow time.Time
	if claimAuth == nil {
		claimNow = time.Now().UTC()
	}
	// R07 + M11: Atomically re-check live Telegram auth (on the SAME SQLite tx!), dispatch halt,
	// and backend health BEFORE transitioning unit status to running or converting reserved quota to used.
	claimRes, err := s.store.ClaimUnitWithAuth(claimCtx, u.unitID, claimNow, claimAuth, func(backendID string) bool {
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
		if errors.Is(err, context.Canceled) && s.isDispatchHalted() {
			// Shutdown or storage fault cancelled s.runCtx strictly before claim tx began.
			release()
			return
		}
		if store.IsClaimWaitTimeout(err) {
			// A1 (OPUS-006): Confirmed pre-transaction wait timeout (no SQL executed, zero commit side effects).
			// Requeue with bounded backoff and immediately release concurrency slots; trip R06 only if exhausted.
			if s.handleClaimWaitTimeout(u, releaseLocked) {
				return
			}
			s.tripStorageFault("claim_unit_wait_exhausted", err)
			release()
			return
		}
		// R06: Real storage write fault, in-tx failure, or commit-unknown error halts new dispatch,
		// releases local slot, and NEVER dials or retries.
		s.tripStorageFault("claim_unit", err)
		release()
		return
	}
	if !claimRes.Claimed {
		if claimRes.RejectedAuth && !s.isDispatchHalted() {
			// Live authorization revoked/expired before claim: abort queued/waiting units, release reserved quota ONCE, zero dials!
			s.abortTaskForAuthFailure(u, claimRes.AuthReason)
		} else if claimRes.RejectedUnavailable && !s.isDispatchHalted() {
			// Backend became unavailable after dequeue and before claim: fail queued unit, release reserved quota, zero dials, never reroute.
			s.failUnavailableQueuedUnit(u)
		} else if !s.isDispatchHalted() {
			s.mu.Lock()
			if st := s.unitStateByID[u.unitID]; st != nil && st.Phase != PhaseTerminal {
				st.Phase = PhaseTerminal
				if st.ReasonCode == "" && (s.cancellingTasks[u.taskID] || s.payloads[u.taskID] == nil) {
					st.ReasonCode = "cancelled_while_queued"
				}
			}
			s.mu.Unlock()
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
	if st := s.unitStateByID[u.unitID]; st != nil {
		st.Phase = PhaseRunning
	}
	payload = s.payloads[u.taskID]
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
		s.finishUnitSafe(u, store.FinishUnitInput{
			TaskID:     u.taskID,
			UnitID:     u.unitID,
			Status:     store.TaskFailed,
			ReasonCode: "internal_missing_payload",
			Now:        time.Now().UTC(),
		})
		return
	}

	unitMode := payload.mode
	var (
		matrices      []miaospeed.MatrixEntry
		downloadURL   string
		downloadDur   int64
		downloadThr   uint
		pingAddr      string
		pingAvgOver   uint16
		stunURL       string
		taskRetry     uint
		taskTimeoutMs uint
		dnsServers    []string
		scripts       = []miaospeed.Script{}
	)

	if us, hasSpec := payload.unitSpecs[u.unitID]; hasSpec {
		// M11/M15 per-backend UnitExecutionSpec projection (exact per-backend matrices, verified scripts,
		// duration/threads, and resolved DNSServers).
		unitMode = us.Mode
		matrices = append([]miaospeed.MatrixEntry(nil), us.Matrices...)
		if len(us.Scripts) > 0 {
			scripts = append([]miaospeed.Script(nil), us.Scripts...)
		}
		if unitMode == task.ModeSpeed {
			downloadURL = us.DownloadURL
			downloadDur = us.DownloadDuration
			downloadThr = us.DownloadThreads
		}
		pingAddr = us.PingAddress
		pingAvgOver = us.PingAverageOver
		stunURL = us.STUNURL
		taskRetry = us.TaskRetry
		taskTimeoutMs = us.TaskTimeoutMs
		if us.DNSServers != nil {
			dnsServers = append([]string(nil), us.DNSServers...)
		} else {
			dnsServers = []string{}
		}
	} else {
		// Legacy v0.2 HTTP API path: preserve 100% identical default matrix & config projection.
		if payload.mode == task.ModeSpeed {
			matrices = []miaospeed.MatrixEntry{
				{Type: miaospeed.MatrixRTTPing},
				{Type: miaospeed.MatrixHTTPPing},
				{Type: miaospeed.MatrixAverageSpeed},
				{Type: miaospeed.MatrixMaxSpeed},
				{Type: miaospeed.MatrixPerSecondSpeed},
			}
			downloadURL = b.Spec.DownloadURL
			downloadDur = payload.downloadDuration
			downloadThr = payload.downloadThreads
		} else {
			matrices = []miaospeed.MatrixEntry{
				{Type: miaospeed.MatrixRTTPing},
				{Type: miaospeed.MatrixHTTPPing},
			}
			downloadURL = b.Spec.DownloadURL
		}
		pingAddr = b.Spec.PingAddress
		pingAvgOver = b.Spec.PingAverageOver
		stunURL = b.Spec.STUNURL
		taskRetry = b.Spec.TaskRetry
		taskTimeoutMs = b.Spec.TaskTimeoutMs
		if b.Spec.HasExplicitDNS || len(b.Spec.DNSServers) > 0 {
			dnsServers = append([]string(nil), b.Spec.DNSServers...)
		} else {
			dnsServers = []string{}
		}
	}

	randSeq, err := miaospeed.GenerateRandomSequence()
	if err != nil {
		s.finishUnitSafe(u, store.FinishUnitInput{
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
			Version:   "0.3.3-dev",
		},
		Options: miaospeed.RequestOptions{
			Matrices: matrices,
		},
		Configs: miaospeed.RequestConfigs{
			STUNURL:           stunURL,
			DownloadURL:       downloadURL,
			DownloadDuration:  downloadDur,
			DownloadThreading: downloadThr,
			PingAverageOver:   pingAvgOver,
			PingAddress:       pingAddr,
			TaskRetry:         taskRetry,
			DNSServers:        dnsServers,
			TaskTimeout:       taskTimeoutMs,
			Scripts:           scripts,
			ApiVersion:        b.Spec.APIVersion,
		},
		Vendor:         miaospeed.VendorClash,
		Nodes:          payload.nodes,
		RandomSequence: randSeq,
	}

	execMode := unitMode
	if execMode == task.ModePing {
		hasLatency := false
		for _, me := range matrices {
			if me.Type == miaospeed.MatrixRTTPing || me.Type == miaospeed.MatrixHTTPPing {
				hasLatency = true
				break
			}
		}
		if !hasLatency {
			execMode = task.ModeCustom
		}
	}

	var progressStoreErr atomic.Value
	exec := task.NewExecutor(task.MiaospeedClientAdapter{Client: b.Client})
	rep := exec.Execute(unitCtx, task.ExecuteInput{
		TaskID:      u.taskID,
		UnitID:      u.unitID,
		Mode:        execMode,
		BackendID:   b.Spec.ID,
		BackendName: b.Spec.Name,
		Token:       b.Spec.Endpoint.Token,
		Request:     req,
		RedactIPs:   true,
		OnQueueUpdated: func(queuing int, snap task.MergerSnapshot) error {
			// Queuing frames NEVER trigger pipeline successor release (Spec §5.2.1)!
			dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ev, err := s.store.RecordQueueUpdate(dbCtx, u.taskID, u.unitID, queuing, time.Now().UTC())
			if err != nil {
				progressStoreErr.Store(err)
				s.tripStorageFault("record_queue_update", err)
				return err
			}
			if !ev.Committed() {
				// Late/stale update after unit or task left running state: zero Broker publish, zero fault (A2 / OPUS-008).
				return nil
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
			if !ev.Committed() {
				// Late/stale update ignored by store: MUST NOT publish to Broker, unlock pipeline successor, or trip storage fault (A2 / OPUS-008).
				return nil
			}
			s.broker.Publish(ev)
			// Pipeline mode: release immediate successor ONLY AFTER the first genuine completed/failed/conflict
			// slot at ANY input_index is merged AND committed in SQLite (strictly once per predecessor unit!).
			if u.dispatchMode == "pipeline" && slot.Status != task.SlotPending {
				s.releaseNextUnit(u.taskID, u.ordinal)
			}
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
	s.finishUnitSafe(u, store.FinishUnitInput{
		TaskID:                u.taskID,
		UnitID:                u.unitID,
		Mode:                  unitMode,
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

// shouldReleaseSuccessorOnCommittedFinish decides whether a genuinely committed unit.finished
// transition may unlock the immediate sequential/pipeline successor (Spec §5.2, A2-R1).
// Only committed succeeded, partial, or normal failed transitions (excluding storage_write_failed)
// may advance the gate; cancelled, interrupted, and duplicate/uncommitted finishes NEVER do.
func shouldReleaseSuccessorOnCommittedFinish(u *queuedUnit, persistedStatus store.TaskStatus, persistedReason string) bool {
	if u == nil {
		return false
	}
	if u.dispatchMode != "sequential" && u.dispatchMode != "pipeline" {
		return false
	}
	switch persistedStatus {
	case store.TaskSucceeded, store.TaskPartial:
		return true
	case store.TaskFailed:
		return persistedReason != "storage_write_failed"
	default:
		return false
	}
}

func (s *Scheduler) finishUnitSafe(u *queuedUnit, in store.FinishUnitInput) {
	finishCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs, taskTerminal, err := s.store.FinishUnit(finishCtx, in)
	if err != nil {
		// R06: FinishUnit failure halts new dispatching and never publishes uncommitted events.
		s.tripStorageFault("finish_unit", err)
		return
	}
	persistedStatus, persistedReason, committed := store.CommittedUnitFinish(evs, in.UnitID)
	if !committed {
		// A2-R1: Duplicate/late FinishUnit on an already-terminal unit committed zero state transitions.
		// Never overwrite in-memory ReasonCode with stale report data, never publish, and never release successor.
		s.mu.Lock()
		if st := s.unitStateByID[in.UnitID]; st != nil && st.Phase != PhaseTerminal {
			st.Phase = PhaseTerminal
		}
		if taskTerminal {
			delete(s.payloads, in.TaskID)
			delete(s.cancellingTasks, in.TaskID)
			delete(s.abortedTasks, in.TaskID)
			delete(s.waitingUnits, in.TaskID)
		}
		s.mu.Unlock()
		return
	}
	s.broker.Publish(evs...)

	s.mu.Lock()
	if st := s.unitStateByID[in.UnitID]; st != nil {
		st.Phase = PhaseTerminal
		st.ReasonCode = persistedReason
	}
	if taskTerminal {
		delete(s.payloads, in.TaskID)
		delete(s.cancellingTasks, in.TaskID)
		delete(s.abortedTasks, in.TaskID)
		delete(s.waitingUnits, in.TaskID)
	}
	s.mu.Unlock()

	// Event-driven successor release AFTER a genuine committed FinishUnit transition:
	//   - sequential: releases immediate successor on committed normal terminal state (including normal failure!).
	//   - pipeline: releases immediate successor if predecessor terminated normally before producing any slot (no-op if already released!).
	// NEVER releases on duplicate/uncommitted finish, persisted cancellation/interruption, storage fault, or auth abort!
	if !taskTerminal && shouldReleaseSuccessorOnCommittedFinish(u, persistedStatus, persistedReason) {
		s.releaseNextUnit(in.TaskID, u.ordinal)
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
