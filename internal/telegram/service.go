package telegram

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/render"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	defaultWorkerCount      = 4
	maxSendRateLimitRetries = 3

	// DefaultLongIdleResetThreshold is the default idle duration after which a persisted
	// polling cursor triggers a proactive offset=0 re-anchor request before getUpdates (M12 R05).
	DefaultLongIdleResetThreshold = 7 * 24 * time.Hour

	defaultReceiptRetention    = 14 * 24 * time.Hour
	defaultStartupPruneMaxRows = 200
	defaultPagerReapInterval   = 30 * time.Second
)

var (
	// ErrInvalidServiceConfig indicates missing or invalid dependencies in ServiceOptions.
	ErrInvalidServiceConfig = errors.New("telegram: invalid service configuration")
	// ErrNotBot indicates getMe returned is_bot=false.
	ErrNotBot = errors.New("telegram: getMe returned is_bot=false")
	// ErrBotIDMismatch indicates getMe.id did not match configured expected_bot_id.
	ErrBotIDMismatch = errors.New("telegram: getMe id does not match expected_bot_id")
	// ErrWebhookActive indicates an active webhook is configured on the bot; polling refuses without calling deleteWebhook.
	ErrWebhookActive = errors.New("telegram: active webhook detected; polling refused without calling deleteWebhook")
	// ErrAlreadyStarted indicates Start was called more than once on the same Service instance.
	ErrAlreadyStarted = errors.New("telegram: service already started")
	// ErrServiceClosed indicates the Service is shutting down or closed.
	ErrServiceClosed = errors.New("telegram: service is shutting down or closed")

	errSendSuppressed   = errors.New("telegram: outbound message suppressed after recheck")
	errSendBackoffStore = errors.New("telegram: send backoff store error")
)

// ServiceOptions configures an M12/M13 Telegram Bot core runtime Service.
// When Admitter, Scheduler, Broker, and SourceReader are supplied (and PreviewOnly is false),
// the service runs the full M13 text closed loop; otherwise it runs in M12 preview-only mode.
type ServiceOptions struct {
	Config            config.ResolvedTelegramConfig
	Store             *store.Store
	Authorizer        *access.TelegramAuthorizer
	Catalog           *migrate.StaticCatalog
	Resolver          *command.Resolver
	Client            BotAPI                // optional DI; nil builds NewHTTPClient targeting DefaultAPIBaseURL
	Logger            io.Writer             // optional sanitized log writer (never logs tokens, raw UIDs, URLs, rule names, or raw updates)
	Clock             func() time.Time      // optional test clock ONLY for session TTLs & long-idle cursor timing; NEVER passed to M07 auth or M09 Resolve!
	PageSize          int                   // default 8
	PreviewItems      []string              // optional sanitized fallback candidate aliases when backend catalog is empty
	CompatOverride    *BotCompatibilityInfo // optional explicit Koipy bot compat flags (overrides auto-detection)
	WorkerCount       int                   // bounded async handler concurrency (default 4)
	RetryBaseDelay    time.Duration         // optional transient poll retry base delay (default 50ms)
	RetryMaxDelay     time.Duration         // optional transient poll retry max delay (default 2s)
	LongIdleThreshold time.Duration         // optional long-idle cursor re-anchor threshold (default DefaultLongIdleResetThreshold)

	// Optional M13 execution runtime dependencies (when omitted, Service stays in M12 preview-only mode).
	PreviewOnly         bool
	Admitter            *command.Admitter
	Scheduler           *scheduler.Scheduler
	Broker              *events.Broker
	Health              *health.Tracker
	SourceReader        command.SourceReader
	SubconverterPolicy  *importer.SubconverterPolicy
	SubStoreAliases     []string // optional enabled Sub-Store resource aliases configured on serve
	RuntimeDiagnostics  []RuntimeDiagnostic
	ProgressMinInterval time.Duration // optional override for tests (defaults to Config.ProgressMinInterval or 3s)

	// Optional M14 rendering dependency overrides (when nil, initialized strictly from Config.ResourcesRoot & RenderLimits).
	Renderer              *render.Renderer
	RenderOptionsOverride *render.RenderOptions
	OnUnitViewRendered    func(render.DesensitizedViewSummary) // optional read-only runtime view audit hook (M14-R06)
	PagerTTL              time.Duration                        // optional on-demand result pager TTL (default 10m)
	PagerReapInterval     time.Duration                        // optional expired pager/status panel background GC interval (default 30s)
}

// ServiceStats holds thread-safe, strictly sanitized operational counters.
type ServiceStats struct {
	UpdatesReceived    int64
	UpdatesProcessed   int64
	UpdatesDeduped     int64
	UpdatesIgnored     int64
	CallbacksAnswered  int64
	CallbacksDeduped   int64
	CallbacksRejected  int64
	SessionsCreated    int64
	SessionsConfirmed  int64
	SessionsCancelled  int64
	SessionsExpired    int64
	MessagesSent       int64
	MessagesEdited     int64
	PreparesStarted    int64
	PreparesSucceeded  int64
	PreparesBlocked    int64
	TasksAdmitted      int64
	TasksReplayed      int64
	TasksCancelled     int64
	ResultsDelivered   int64
	ResultsSuppressed  int64
	GetFileCalls       int64
	FileDownloads      int64
	MediaPhotosSent    int64
	MediaDocumentsSent int64
	RenderFallbacks    int64
}

type atomicStats struct {
	updatesReceived    atomic.Int64
	updatesProcessed   atomic.Int64
	updatesDeduped     atomic.Int64
	updatesIgnored     atomic.Int64
	callbacksAnswered  atomic.Int64
	callbacksDeduped   atomic.Int64
	callbacksRejected  atomic.Int64
	sessionsCreated    atomic.Int64
	sessionsConfirmed  atomic.Int64
	sessionsCancelled  atomic.Int64
	sessionsExpired    atomic.Int64
	messagesSent       atomic.Int64
	messagesEdited     atomic.Int64
	preparesStarted    atomic.Int64
	preparesSucceeded  atomic.Int64
	preparesBlocked    atomic.Int64
	tasksAdmitted      atomic.Int64
	tasksReplayed      atomic.Int64
	tasksCancelled     atomic.Int64
	resultsDelivered   atomic.Int64
	resultsSuppressed  atomic.Int64
	getFileCalls       atomic.Int64
	fileDownloads      atomic.Int64
	mediaPhotosSent    atomic.Int64
	mediaDocumentsSent atomic.Int64
	renderFallbacks    atomic.Int64
}

func (a *atomicStats) snapshot() ServiceStats {
	return ServiceStats{
		UpdatesReceived:    a.updatesReceived.Load(),
		UpdatesProcessed:   a.updatesProcessed.Load(),
		UpdatesDeduped:     a.updatesDeduped.Load(),
		UpdatesIgnored:     a.updatesIgnored.Load(),
		CallbacksAnswered:  a.callbacksAnswered.Load(),
		CallbacksDeduped:   a.callbacksDeduped.Load(),
		CallbacksRejected:  a.callbacksRejected.Load(),
		SessionsCreated:    a.sessionsCreated.Load(),
		SessionsConfirmed:  a.sessionsConfirmed.Load(),
		SessionsCancelled:  a.sessionsCancelled.Load(),
		SessionsExpired:    a.sessionsExpired.Load(),
		MessagesSent:       a.messagesSent.Load(),
		MessagesEdited:     a.messagesEdited.Load(),
		PreparesStarted:    a.preparesStarted.Load(),
		PreparesSucceeded:  a.preparesSucceeded.Load(),
		PreparesBlocked:    a.preparesBlocked.Load(),
		TasksAdmitted:      a.tasksAdmitted.Load(),
		TasksReplayed:      a.tasksReplayed.Load(),
		TasksCancelled:     a.tasksCancelled.Load(),
		ResultsDelivered:   a.resultsDelivered.Load(),
		ResultsSuppressed:  a.resultsSuppressed.Load(),
		GetFileCalls:       a.getFileCalls.Load(),
		FileDownloads:      a.fileDownloads.Load(),
		MediaPhotosSent:    a.mediaPhotosSent.Load(),
		MediaDocumentsSent: a.mediaDocumentsSent.Load(),
		RenderFallbacks:    a.renderFallbacks.Load(),
	}
}

// Service implements the M12 Telegram Bot core runtime: startup preflight,
// single-poller safe offset management, trusted identity routing, built-in
// basic commands, M09 candidate preview routing, and strict button sessions.
type Service struct {
	cfg         config.ResolvedTelegramConfig
	botID       int64
	store       *store.Store
	authorizer  *access.TelegramAuthorizer
	catalog     *migrate.StaticCatalog
	resolver    *command.Resolver
	client      BotAPI
	fileClient  FileBotAPI
	mediaClient MediaBotAPI

	// Optional M14 basic PNG rendering components.
	renderer             *render.Renderer
	renderFallbackReason string
	renderSpeedUnit      render.SpeedUnit
	renderLocation       *time.Location
	renderOptsOverride   *render.RenderOptions
	onUnitViewRendered   func(render.DesensitizedViewSummary)
	pagerTTL             time.Duration
	pagerReapInterval    time.Duration

	// Optional M13 execution runtime components.
	previewOnly         bool
	admitter            *command.Admitter
	scheduler           *scheduler.Scheduler
	broker              *events.Broker
	health              *health.Tracker
	sourceReader        command.SourceReader
	subconverterPolicy  importer.SubconverterPolicy
	subStoreAliases     []string
	runtimeDiagnostics  []RuntimeDiagnostic
	progressMinInterval time.Duration

	botKeyHash     string
	callbackSecret []byte
	sessionSecret  []byte
	idemSecret     []byte

	clock             func() time.Time
	pageSize          int
	previewItems      []string
	compatInfo        BotCompatibilityInfo
	retryBaseDelay    time.Duration
	retryMaxDelay     time.Duration
	longIdleThreshold time.Duration

	loggerMu         sync.Mutex
	logger           io.Writer
	tokenRedactor    *miaospeed.Redactor
	endpointRedactor *miaospeed.Redactor

	sessions     *sessionManager
	statusPanels *statusPanelManager
	resultPagers *resultPagerManager
	stats        atomicStats

	lifecycleMu    sync.Mutex
	started        bool
	botUser        User
	pollCancel     context.CancelFunc
	pollDone       chan struct{}
	outboundCtx    context.Context
	outboundCancel context.CancelFunc
	retryCtx       context.Context
	retryCancel    context.CancelFunc
	prepareCtx     context.Context
	prepareCancel  context.CancelFunc
	subCtx         context.Context
	subCancel      context.CancelFunc

	ready          atomic.Bool
	shuttingDown   atomic.Bool
	errCh          chan error
	maxWorkers     int
	workerSem      chan struct{}
	dispatchMu     sync.Mutex
	dispatchClosed bool
	handlerWG      sync.WaitGroup
	bgWG           sync.WaitGroup

	// testBeforeDispatch is an optional unexported hook (nil in production) invoked
	// immediately before handling an update inside a worker goroutine.
	testBeforeDispatch func(Update)
	// testBeforeAdmit is an optional unexported hook (nil in production) for deterministic
	// Confirm-vs-Cancel / lock-wait tests in M13.
	testBeforeAdmit func(sessionID string)
	// testBeforeResultPage is an optional unexported hook (nil in production) invoked before
	// each terminal result page delivery for deterministic mid-delivery revocation tests (A21).
	testBeforeResultPage func(taskID, backendID string, pageIndex int)
	// testAfterRenderPage is an optional unexported hook (nil in production) invoked immediately
	// after PNG rendering completes and before live M07 auth recheck / media upload (A23).
	testAfterRenderPage func(taskID, backendID string, pageIndex int)
}

// NewService constructs a validated M12 Telegram Bot Service without performing network I/O.
func NewService(opts ServiceOptions) (*Service, error) {
	if !opts.Config.Enabled {
		return nil, fmt.Errorf("%w: telegram is disabled in config", ErrInvalidServiceConfig)
	}
	if opts.Config.ExpectedBotID <= 0 {
		return nil, fmt.Errorf("%w: expected_bot_id must be a positive 64-bit integer", ErrInvalidServiceConfig)
	}
	if len(opts.Config.HMACRoot) == 0 {
		return nil, fmt.Errorf("%w: hmac root secret is required", ErrInvalidServiceConfig)
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidServiceConfig)
	}
	if opts.Authorizer == nil {
		return nil, fmt.Errorf("%w: M07 TelegramAuthorizer is required", ErrInvalidServiceConfig)
	}
	if opts.Catalog == nil {
		return nil, fmt.Errorf("%w: static catalog is required", ErrInvalidServiceConfig)
	}
	if opts.Resolver == nil {
		return nil, fmt.Errorf("%w: M09 command Resolver is required", ErrInvalidServiceConfig)
	}

	cfg := opts.Config
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = config.DefaultTelegramSessionTTL
	}
	if cfg.ConfirmTTL <= 0 {
		cfg.ConfirmTTL = config.DefaultTelegramConfirmTTL
	}
	if cfg.DraftMaxTTL <= 0 {
		cfg.DraftMaxTTL = config.DefaultTelegramDraftMaxTTL
	}
	if cfg.DraftMaxTTL < cfg.SessionTTL {
		cfg.DraftMaxTTL = cfg.SessionTTL
	}
	if cfg.PollTimeout <= 0 {
		cfg.PollTimeout = config.DefaultTelegramPollTimeout
	}

	client := opts.Client
	if client == nil {
		httpClient, err := NewHTTPClient(ClientOptions{
			Token:     cfg.Token,
			BaseURL:   DefaultAPIBaseURL,
			HTTPProxy: cfg.HTTPProxy,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: build Bot API client: %v", ErrInvalidServiceConfig, err)
		}
		client = httpClient
	}

	pageSize := opts.PageSize
	if pageSize <= 0 {
		pageSize = defaultPanelPageSize
	}
	workerCount := opts.WorkerCount
	if workerCount <= 0 {
		workerCount = defaultWorkerCount
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultRetryBaseDelay
	}
	retryMax := opts.RetryMaxDelay
	if retryMax < retryBase {
		retryMax = defaultRetryMaxDelay
		if retryMax < retryBase {
			retryMax = retryBase
		}
	}
	longIdleThreshold := opts.LongIdleThreshold
	if longIdleThreshold <= 0 {
		longIdleThreshold = DefaultLongIdleResetThreshold
	}

	compat := ExtractBotCompatibility(cfg.CatalogPath, opts.Catalog)
	if opts.CompatOverride != nil {
		compat = *opts.CompatOverride
	}

	previewItems := make([]string, 0, len(opts.PreviewItems))
	for _, it := range opts.PreviewItems {
		if trimmed := strings.TrimSpace(it); trimmed != "" {
			previewItems = append(previewItems, trimmed)
		}
	}

	tokenRedactor, endpointRedactor := buildTelegramRedactors(cfg.Token, cfg.HTTPProxy)
	outboundCtx, outboundCancel := context.WithCancel(context.Background())
	retryCtx, retryCancel := context.WithCancel(outboundCtx)
	prepareCtx, prepareCancel := context.WithCancel(outboundCtx)
	subCtx, subCancel := context.WithCancel(outboundCtx)

	progressInterval := opts.ProgressMinInterval
	if progressInterval <= 0 {
		progressInterval = cfg.ProgressMinInterval
	}
	if progressInterval <= 0 {
		progressInterval = config.DefaultTelegramProgressMinInterval
	}
	var subCvtPolicy importer.SubconverterPolicy
	if opts.SubconverterPolicy != nil {
		subCvtPolicy = *opts.SubconverterPolicy
	} else {
		subCvtPolicy = importer.SubconverterPolicy{
			Enabled:     false,
			BuiltinMode: opts.Catalog != nil && opts.Catalog.SubconverterHasBuiltin,
		}
	}
	var fileClient FileBotAPI
	if fc, ok := client.(FileBotAPI); ok {
		fileClient = fc
	}
	var mediaClient MediaBotAPI
	if mc, ok := client.(MediaBotAPI); ok {
		mediaClient = mc
	}

	m14Renderer, renderFallbackReason := initM14Renderer(cfg, opts.Renderer)
	speedUnit, okUnit := render.ParseSpeedUnit(cfg.Policy.RenderLimits.SpeedUnit)
	if !okUnit {
		speedUnit = render.SpeedUnitDecimalMBps
	}
	renderLoc := time.UTC
	if tz := strings.TrimSpace(cfg.Policy.RenderLimits.Timezone); tz != "" {
		if loaded, tzErr := time.LoadLocation(tz); tzErr == nil && loaded != nil {
			renderLoc = loaded
		}
	}
	var renderOptsCopy *render.RenderOptions
	if opts.RenderOptionsOverride != nil {
		cp := *opts.RenderOptionsOverride
		renderOptsCopy = &cp
	}
	pagerTTL := opts.PagerTTL
	if pagerTTL <= 0 {
		pagerTTL = m14PagerSessionTTL
	}
	pagerReapInterval := opts.PagerReapInterval
	if pagerReapInterval <= 0 {
		pagerReapInterval = defaultPagerReapInterval
	}

	svc := &Service{
		cfg:                  cfg,
		botID:                cfg.ExpectedBotID,
		store:                opts.Store,
		authorizer:           opts.Authorizer,
		catalog:              opts.Catalog,
		resolver:             opts.Resolver,
		client:               client,
		fileClient:           fileClient,
		mediaClient:          mediaClient,
		renderer:             m14Renderer,
		renderFallbackReason: renderFallbackReason,
		renderSpeedUnit:      speedUnit,
		renderLocation:       renderLoc,
		renderOptsOverride:   renderOptsCopy,
		onUnitViewRendered:   opts.OnUnitViewRendered,
		pagerTTL:             pagerTTL,
		pagerReapInterval:    pagerReapInterval,
		previewOnly:          opts.PreviewOnly,
		admitter:             opts.Admitter,
		scheduler:            opts.Scheduler,
		broker:               opts.Broker,
		health:               opts.Health,
		sourceReader:         opts.SourceReader,
		subconverterPolicy:   subCvtPolicy,
		subStoreAliases:      append([]string(nil), opts.SubStoreAliases...),
		runtimeDiagnostics:   append([]RuntimeDiagnostic(nil), opts.RuntimeDiagnostics...),
		progressMinInterval:  progressInterval,
		botKeyHash:           ComputeBotKeyHash(cfg.HMACRoot, cfg.ExpectedBotID),
		callbackSecret:       config.DeriveTelegramDomainSecret(cfg.HMACRoot, config.TelegramHMACDomainCallback),
		sessionSecret:        config.DeriveTelegramDomainSecret(cfg.HMACRoot, config.TelegramHMACDomainSession),
		idemSecret:           config.DeriveTelegramDomainSecret(cfg.HMACRoot, config.TelegramHMACDomainIdempotency),
		clock:                opts.Clock,
		pageSize:             pageSize,
		previewItems:         previewItems,
		compatInfo:           compat,
		retryBaseDelay:       retryBase,
		retryMaxDelay:        retryMax,
		longIdleThreshold:    longIdleThreshold,
		logger:               opts.Logger,
		tokenRedactor:        tokenRedactor,
		endpointRedactor:     endpointRedactor,
		sessions:             newSessionManager(),
		statusPanels:         newStatusPanelManager(),
		resultPagers:         newResultPagerManager(),
		outboundCtx:          outboundCtx,
		outboundCancel:       outboundCancel,
		retryCtx:             retryCtx,
		retryCancel:          retryCancel,
		prepareCtx:           prepareCtx,
		prepareCancel:        prepareCancel,
		subCtx:               subCtx,
		subCancel:            subCancel,
		errCh:                make(chan error, 1),
		maxWorkers:           workerCount,
		workerSem:            make(chan struct{}, workerCount),
	}
	if svc.renderer != nil && svc.renderer.Ready() {
		svc.logf("m14 png renderer ready (font=%s)", svc.renderer.FontLabel())
	} else if strings.TrimSpace(cfg.ResourcesRoot) != "" && renderFallbackReason != "" {
		svc.logf("m14 png renderer unavailable (%s); falling back to safe text delivery", renderFallbackReason)
	}
	// V034-R01: Surface sanitized non-blocking configuration alignment diagnostics to maintainer logs
	// instead of silently retaining them only inside Service.
	for _, d := range svc.runtimeDiagnostics {
		if d.BackendID != "" {
			svc.logf("runtime alignment [%s] %s (%s): %s", d.Severity, d.Code, d.BackendID, d.Message)
		} else {
			svc.logf("runtime alignment [%s] %s: %s", d.Severity, d.Code, d.Message)
		}
	}
	return svc, nil
}

// RuntimeDiagnostics returns a defensive copy of the sanitized startup configuration alignment
// diagnostics recorded on this Service (V034-R01).
func (s *Service) RuntimeDiagnostics() []RuntimeDiagnostic {
	if s == nil || len(s.runtimeDiagnostics) == 0 {
		return nil
	}
	return append([]RuntimeDiagnostic(nil), s.runtimeDiagnostics...)
}

// isExecutionEnabled reports whether M13 real execution (Prepare -> Confirm -> Admit ->
// shared Scheduler/Broker -> safe text result delivery) is active on this Service.
// When false, Service operates strictly in M12 preview-only mode.
func (s *Service) isExecutionEnabled() bool {
	return s != nil && !s.previewOnly && s.admitter != nil && s.scheduler != nil && s.broker != nil && s.sourceReader != nil
}

// Start runs strict fail-closed preflight checks and, only if all checks pass,
// launches strictly ONE long-polling goroutine for this Bot.
// On any preflight failure, Ready() remains false, zero retries occur, and zero
// forbidden methods (such as deleteWebhook or setMyCommands) are called.
func (s *Service) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.lifecycleMu.Lock()
	if s.shuttingDown.Load() {
		s.lifecycleMu.Unlock()
		return ErrServiceClosed
	}
	if s.started {
		s.lifecycleMu.Unlock()
		return ErrAlreadyStarted
	}
	s.lifecycleMu.Unlock()

	// 1. Verify store and encryption keyring under active store (read-only).
	if s.cfg.Keys == nil {
		return fmt.Errorf("telegram preflight: %w", store.ErrWrongKey)
	}
	if err := s.store.VerifyCryptoKeyRing(ctx, s.cfg.Keys); err != nil {
		return fmt.Errorf("telegram preflight: database key verification failed: %w", err)
	}

	// 2. Verify Bot identity via getMe (zero retries on auth failure, zero SQLite writes before verification!).
	me, err := s.client.GetMe(ctx)
	if err != nil {
		return fmt.Errorf("telegram preflight: getMe failed: %w", s.sanitizeError(err))
	}
	if !me.IsBot {
		return fmt.Errorf("telegram preflight: %w", ErrNotBot)
	}
	if me.ID != s.botID {
		return fmt.Errorf("telegram preflight: %w", ErrBotIDMismatch)
	}

	// 3. Verify no active webhook exists via getWebhookInfo (NEVER call deleteWebhook!).
	wh, err := s.client.GetWebhookInfo(ctx)
	if err != nil {
		return fmt.Errorf("telegram preflight: getWebhookInfo failed: %w", s.sanitizeError(err))
	}
	if strings.TrimSpace(wh.URL) != "" {
		return fmt.Errorf("telegram preflight: %w", ErrWebhookActive)
	}

	// 4. Load persisted polling cursor (defaults to offset=0; NEVER negative, NEVER drops backlog)
	// and check proactive long-idle re-anchoring (R05) plus incomplete update recovery (R02).
	cur, hasCursor, err := s.store.GetTelegramBotCursor(ctx, s.botKeyHash)
	if err != nil {
		return fmt.Errorf("telegram preflight: load polling cursor failed: %w", err)
	}
	now := s.now()
	initialOffset := int64(0)
	persistedCursorOffset := int64(0)
	persistedLastUpdateID := int64(0)
	initialReanchor := false
	lastActivityAt := now
	if hasCursor {
		persistedCursorOffset = cur.NextOffset
		persistedLastUpdateID = cur.LastUpdateID
		if !cur.UpdatedAt.IsZero() {
			lastActivityAt = cur.UpdatedAt
		}
		if cur.NextOffset > 0 && !cur.UpdatedAt.IsZero() && now.Sub(cur.UpdatedAt) >= s.longIdleThreshold {
			initialReanchor = true
			initialOffset = 0
		} else if cur.NextOffset > 0 {
			initialOffset = cur.NextOffset
		}
	}

	minIncomplete, hasIncomplete, err := s.store.MinIncompleteTelegramUpdateID(ctx, s.botKeyHash)
	if err != nil {
		return fmt.Errorf("telegram preflight: check incomplete update receipts failed: %w", err)
	}
	if hasIncomplete && !initialReanchor && (initialOffset == 0 || minIncomplete < initialOffset) {
		initialOffset = minIncomplete
	}

	// 5. All read-only preflight checks passed: now mark any pre-restart uncommitted draft sessions
	// as restart_invalidated (failed preflight performs zero SQLite writes) and run bounded cleanup.
	if _, err := s.store.InvalidateActiveTelegramSessionsOnStartup(ctx, s.botKeyHash, time.Now().UTC()); err != nil {
		return fmt.Errorf("telegram preflight: invalidate prior sessions failed: %w", err)
	}
	if _, pErr := s.store.PruneExpiredTelegramReceipts(ctx, s.botKeyHash, now.Add(-defaultReceiptRetention), defaultStartupPruneMaxRows); pErr != nil {
		s.logf("startup receipt prune skipped: %s", s.redactErr(pErr))
	}

	s.lifecycleMu.Lock()
	if s.shuttingDown.Load() {
		s.lifecycleMu.Unlock()
		return ErrServiceClosed
	}
	if s.started {
		s.lifecycleMu.Unlock()
		return ErrAlreadyStarted
	}
	pollCtx, pollCancel := context.WithCancel(ctx)
	s.botUser = me
	s.pollCancel = pollCancel
	s.pollDone = make(chan struct{})
	s.started = true
	s.ready.Store(true)
	s.lifecycleMu.Unlock()

	s.logf("startup preflight passed; polling started (offset=%d reanchor=%t)", initialOffset, initialReanchor)
	s.bgWG.Add(1)
	go s.runExpiredPanelReaper()
	go s.runPoller(pollCtx, initialOffset, persistedCursorOffset, persistedLastUpdateID, hasCursor, initialReanchor, lastActivityAt)
	return nil
}

// BeginShutdown immediately stops accepting new updates, blocks new confirmations,
// marks Ready() false, seals handler dispatch, cancels retry backoffs, and cancels the polling context.
func (s *Service) BeginShutdown() {
	s.shuttingDown.Store(true)
	s.ready.Store(false)

	s.dispatchMu.Lock()
	s.dispatchClosed = true
	s.dispatchMu.Unlock()

	if s.retryCancel != nil {
		s.retryCancel()
	}
	if s.prepareCancel != nil {
		s.prepareCancel()
	}

	s.lifecycleMu.Lock()
	cancel := s.pollCancel
	s.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Shutdown performs ordered graceful shutdown within ctx's deadline:
//  1. Immediately stop accepting new updates and block new confirmations.
//  2. Cancel polling context and wait for the polling goroutine to exit.
//  3. Clear all in-memory sessions.
//  4. Bounded drain of in-flight handlers and outbound sends within ctx.
//  5. Release outbound context and return cleanly.
func (s *Service) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.BeginShutdown()

	s.lifecycleMu.Lock()
	started := s.started
	pollDone := s.pollDone
	s.lifecycleMu.Unlock()

	var shutdownErr error
	if started && pollDone != nil {
		select {
		case <-pollDone:
		case <-ctx.Done():
			shutdownErr = ctx.Err()
		}
	}

	// Ensure dispatch barrier is closed before handlerWG.Wait() (belt-and-suspenders with BeginShutdown).
	s.dispatchMu.Lock()
	s.dispatchClosed = true
	s.dispatchMu.Unlock()

	// Cancel Broker subscriptions and clear all in-memory interactive sessions & status panels.
	if s.subCancel != nil {
		s.subCancel()
	}
	s.sessions.clearAll()
	if s.statusPanels != nil {
		s.statusPanels.clearAll()
	}
	if s.resultPagers != nil {
		s.resultPagers.clearAll()
	}

	drainDone := make(chan struct{})
	go func() {
		s.handlerWG.Wait()
		s.bgWG.Wait()
		close(drainDone)
	}()

	select {
	case <-drainDone:
	case <-ctx.Done():
		s.outboundCancel()
		if shutdownErr == nil {
			shutdownErr = ctx.Err()
		}
		<-drainDone
	}

	s.outboundCancel()
	s.logf("shutdown complete")
	return shutdownErr
}

// Ready reports whether startup preflight passed and polling is currently active.
func (s *Service) Ready() bool {
	return s.ready.Load()
}

// BotUser returns the verified Bot User returned by getMe during preflight.
func (s *Service) BotUser() User {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	return s.botUser
}

// Err returns a channel that receives a fatal runtime polling error (such as 401 or 409).
func (s *Service) Err() <-chan error {
	return s.errCh
}

// Stats returns a thread-safe snapshot of sanitized operational counters.
func (s *Service) Stats() ServiceStats {
	return s.stats.snapshot()
}

// CompatInfo returns the detected non-secret Koipy compatibility flags.
func (s *Service) CompatInfo() BotCompatibilityInfo {
	return s.compatInfo
}

// CompatNotes returns the deterministic sanitized Simplified Chinese compatibility notes.
func (s *Service) CompatNotes() []string {
	return s.compatInfo.Notes()
}

// ActiveSessionCount returns the number of currently active in-memory interactive sessions.
func (s *Service) ActiveSessionCount() int {
	return s.sessions.activeCount()
}

// ActiveResultPagerCount returns the number of currently active in-memory M14 on-demand result pagers.
func (s *Service) ActiveResultPagerCount() int {
	if s.resultPagers == nil {
		return 0
	}
	return s.resultPagers.count()
}

// ActiveStatusPanelCount returns the number of currently active in-memory /status panels.
func (s *Service) ActiveStatusPanelCount() int {
	if s.statusPanels == nil {
		return 0
	}
	return s.statusPanels.count()
}

// runExpiredPanelReaper periodically reclaims unclicked expired result pagers and /status panels
// without waiting for a user click (M14-R06).
func (s *Service) runExpiredPanelReaper() {
	defer s.bgWG.Done()
	interval := s.pagerReapInterval
	if interval <= 0 {
		interval = defaultPagerReapInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.subCtx.Done():
			return
		case <-ticker.C:
			now := s.now()
			if s.resultPagers != nil {
				s.resultPagers.pruneExpired(now)
			}
			if s.statusPanels != nil {
				s.statusPanels.pruneExpired(now)
			}
		}
	}
}

// BotKeyHash returns the restart-stable, domain-separated keyed hash for this Bot identity.
func (s *Service) BotKeyHash() string {
	return s.botKeyHash
}

func (s *Service) isShuttingDown() bool {
	return s.shuttingDown.Load()
}

// now returns current UTC time strictly for session TTL checks (NEVER passed to M07 auth!).
func (s *Service) now() time.Time {
	if s.clock != nil {
		return s.clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) reportFatalErr(err error) {
	if err == nil {
		return
	}
	sanitized := s.sanitizeError(err)
	select {
	case s.errCh <- sanitized:
	default:
	}
}

func (s *Service) sendTextMessage(
	ctx context.Context,
	scope ChatScope,
	text string,
	markup *InlineKeyboardMarkup,
	replyToOrigin bool,
) (Message, error) {
	params := SendMessageParams{
		ChatID:             scope.ChatID,
		MessageThreadID:    scope.EffectiveThreadID(),
		Text:               truncateRunes(text, MaxMessageTextRunes),
		LinkPreviewOptions: &LinkPreviewOptions{IsDisabled: true},
		ProtectContent:     s.cfg.ProtectContent,
		ReplyMarkup:        markup,
	}
	if replyToOrigin && scope.MessageID > 0 {
		params.ReplyParameters = &ReplyParameters{
			MessageID:                scope.MessageID,
			AllowSendingWithoutReply: true,
		}
	}
	msg, err := s.client.SendMessage(ctx, params)
	if err != nil {
		s.logf("sendMessage failed: %s", s.redactErr(err))
		return Message{}, err
	}
	if msg.MessageID <= 0 || msg.Chat.ID != scope.ChatID {
		s.logf("sendMessage returned invalid or mismatched message identity")
		return Message{}, ErrUncertainResponse
	}
	s.stats.messagesSent.Add(1)
	return msg, nil
}

func (s *Service) sleepRetryWait(ctx context.Context, d time.Duration) bool {
	if s.isShuttingDown() || ctx.Err() != nil {
		return false
	}
	if s.retryCtx != nil && s.retryCtx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	var retryDone <-chan struct{}
	if s.retryCtx != nil {
		retryDone = s.retryCtx.Done()
	}
	select {
	case <-timer.C:
		return !s.isShuttingDown() && ctx.Err() == nil
	case <-ctx.Done():
		return false
	case <-retryDone:
		return false
	}
}

type dynamicSendPayload struct {
	Text   string
	Markup *InlineKeyboardMarkup
	Skip   bool // true => discard obsolete/superseded outbound message without sending
}

func (s *Service) sendTextMessageWithRateLimitRetry(
	ctx context.Context,
	scope ChatScope,
	text string,
	markup *InlineKeyboardMarkup,
	replyToOrigin bool,
	recheckAuth func(context.Context) bool,
) (Message, error, time.Duration) {
	return s.sendDynamicTextMessageWithRateLimitRetry(ctx, scope, replyToOrigin, recheckAuth, func(context.Context, int) (dynamicSendPayload, error) {
		return dynamicSendPayload{Text: text, Markup: markup}, nil
	})
}

// sendDynamicTextMessageWithRateLimitRetry executes outbound sendMessage with:
//   - R06-A2/A3 cross-restart persisted retry_not_before backoff handling,
//   - M13-R08-A unconditional live recheckAuth BEFORE the FIRST send attempt (even with no prior
//     backoff row) AND BEFORE every post-429 retry attempt,
//   - M13-R08-B fresh dynamic payload construction immediately before EVERY actual send attempt
//     (supporting Skip=true to cleanly discard stale dynamic progress that entered terminal).
func (s *Service) sendDynamicTextMessageWithRateLimitRetry(
	ctx context.Context,
	scope ChatScope,
	replyToOrigin bool,
	recheckAuth func(context.Context) bool,
	buildPayload func(ctx context.Context, attempt int) (dynamicSendPayload, error),
) (Message, error, time.Duration) {
	originKey := ""
	if scope.MessageID > 0 {
		originKey = ComputeOriginMessageKey(s.idemSecret, s.botID, scope.ChatID, scope.EffectiveThreadID(), scope.MessageID)
	}
	hadBackoff := false
	recordedBackoff := false

	clearBackoff := func() {
		if s.store == nil || originKey == "" || (!hadBackoff && !recordedBackoff) {
			return
		}
		if dErr := s.store.ClearTelegramOriginSendBackoff(s.outboundCtx, s.botKeyHash, originKey, s.now()); dErr != nil && !s.isShuttingDown() {
			s.logf("clear sendMessage backoff failed: %s", s.redactErr(dErr))
		}
	}

	checkReadyAndBuild := func(attempt int) (dynamicSendPayload, error) {
		if s.isShuttingDown() {
			return dynamicSendPayload{}, ErrServiceClosed
		}
		if ctx.Err() != nil {
			return dynamicSendPayload{}, ctx.Err()
		}
		if recheckAuth != nil && !recheckAuth(ctx) {
			if s.isShuttingDown() {
				return dynamicSendPayload{}, ErrServiceClosed
			}
			if ctx.Err() != nil {
				return dynamicSendPayload{}, ctx.Err()
			}
			clearBackoff()
			return dynamicSendPayload{}, errSendSuppressed
		}
		if s.isShuttingDown() {
			return dynamicSendPayload{}, ErrServiceClosed
		}
		if ctx.Err() != nil {
			return dynamicSendPayload{}, ctx.Err()
		}
		payload, bErr := buildPayload(ctx, attempt)
		if bErr != nil {
			if !errors.Is(bErr, ErrServiceClosed) && !errors.Is(bErr, context.Canceled) && !s.isShuttingDown() {
				clearBackoff()
			}
			return dynamicSendPayload{}, bErr
		}
		if payload.Skip {
			clearBackoff()
			return dynamicSendPayload{}, errSendSuppressed
		}
		// Final live auth gate right after dynamic DB reads (in case auth changed during DB read).
		if recheckAuth != nil && !recheckAuth(ctx) {
			if s.isShuttingDown() {
				return dynamicSendPayload{}, ErrServiceClosed
			}
			if ctx.Err() != nil {
				return dynamicSendPayload{}, ctx.Err()
			}
			clearBackoff()
			return dynamicSendPayload{}, errSendSuppressed
		}
		return payload, nil
	}

	// R06-A2/A3: Honor any persisted cross-restart sendMessage 429 retry_not_before deadline
	// for this origin message across BOTH telegram_send_backoffs and active pre-delivery
	// telegram_origin_receipts without deleting or retiring any row before sleeping
	// (double-crash safe) and without creating origin/session rows for plain replies.
	if s.store != nil && originKey != "" {
		retryNotBefore, found, bErr := s.store.GetEffectiveTelegramSendBackoff(ctx, s.botKeyHash, originKey)
		if bErr != nil {
			if s.isShuttingDown() {
				return Message{}, ErrServiceClosed, 0
			}
			if ctx.Err() != nil {
				return Message{}, ctx.Err(), 0
			}
			s.logf("load sendMessage backoff failed: %s", s.redactErr(bErr))
			return Message{}, fmt.Errorf("%w: %w", errSendBackoffStore, bErr), 0
		}
		if found {
			hadBackoff = true
			remaining := retryNotBefore.Sub(time.Now().UTC())
			if remaining > 0 {
				s.logf("sendMessage honoring persisted retry_not_before (remaining=%s)", remaining)
				if !s.sleepRetryWait(ctx, remaining) {
					if s.isShuttingDown() {
						return Message{}, ErrServiceClosed, 0
					}
					if ctx.Err() != nil {
						return Message{}, ctx.Err(), 0
					}
					return Message{}, ErrServiceClosed, 0
				}
			}
		}
	}

	// M13-R08-A/B: Always run live auth check + fresh payload build BEFORE the first send attempt!
	payload, prepErr := checkReadyAndBuild(0)
	if prepErr != nil {
		return Message{}, prepErr, 0
	}

	msg, err := s.sendTextMessage(ctx, scope, payload.Text, payload.Markup, replyToOrigin)
	if err == nil {
		clearBackoff()
		return msg, nil, 0
	}
	if !isExplicitRateLimit(err) {
		if !errors.Is(err, ErrServiceClosed) && !errors.Is(err, context.Canceled) && !s.isShuttingDown() {
			clearBackoff()
		}
		return Message{}, err, 0
	}

	for attempt := 0; attempt < maxSendRateLimitRetries; attempt++ {
		wait := extractRetryAfter(err)
		retryNotBefore := time.Now().UTC().Add(wait)
		if s.store != nil && originKey != "" {
			if uErr := s.store.UpsertTelegramSendBackoff(s.outboundCtx, s.botKeyHash, originKey, retryNotBefore, s.now()); uErr != nil {
				if s.isShuttingDown() {
					return Message{}, ErrServiceClosed, 0
				}
				if ctx.Err() != nil {
					return Message{}, ctx.Err(), 0
				}
				s.logf("persist sendMessage backoff failed: %s", s.redactErr(uErr))
				return Message{}, fmt.Errorf("%w: %w", errSendBackoffStore, uErr), wait
			}
			recordedBackoff = true
		}

		s.logf("sendMessage rate limited (attempt=%d/%d retry_after=%s): %s", attempt+1, maxSendRateLimitRetries, wait, s.redactErr(err))
		if !s.sleepRetryWait(ctx, wait) {
			if s.isShuttingDown() {
				return Message{}, ErrServiceClosed, 0
			}
			if ctx.Err() != nil {
				return Message{}, ctx.Err(), 0
			}
			return Message{}, ErrServiceClosed, 0
		}

		// M13-R08-A/B: Re-verify live auth + rebuild fresh dynamic payload right before every retry!
		retryPayload, retryPrepErr := checkReadyAndBuild(attempt + 1)
		if retryPrepErr != nil {
			return Message{}, retryPrepErr, 0
		}

		msg, err = s.sendTextMessage(ctx, scope, retryPayload.Text, retryPayload.Markup, replyToOrigin)
		if err == nil {
			clearBackoff()
			return msg, nil, 0
		}
		if !isExplicitRateLimit(err) {
			if !errors.Is(err, ErrServiceClosed) && !errors.Is(err, context.Canceled) && !s.isShuttingDown() {
				clearBackoff()
			}
			return Message{}, err, 0
		}
	}

	finalWait := extractRetryAfter(err)
	if s.store != nil && originKey != "" {
		finalRetryNotBefore := time.Now().UTC().Add(finalWait)
		if uErr := s.store.UpsertTelegramSendBackoff(s.outboundCtx, s.botKeyHash, originKey, finalRetryNotBefore, s.now()); uErr != nil && !s.isShuttingDown() {
			s.logf("persist final sendMessage backoff failed: %s", s.redactErr(uErr))
		}
	}
	return Message{}, err, finalWait
}

func (s *Service) classifySendOutcome(sendErr error, successOutcome string, retryAfter time.Duration) (string, bool, time.Duration) {
	if sendErr == nil {
		return successOutcome, true, 0
	}
	if errors.Is(sendErr, errSendSuppressed) {
		return store.TelegramUpdateOutcomeRejected, true, 0
	}
	if errors.Is(sendErr, errSendBackoffStore) {
		return "", false, retryAfter
	}
	if errors.Is(sendErr, ErrServiceClosed) || errors.Is(sendErr, context.Canceled) || s.isShuttingDown() {
		return "", false, 0
	}
	if isExplicitRateLimit(sendErr) {
		if retryAfter <= 0 {
			retryAfter = extractRetryAfter(sendErr)
		}
		return "", false, retryAfter
	}
	if classifySendErrorDeliveryStatus(sendErr) == store.TelegramDeliveryUnknown {
		return store.TelegramUpdateOutcomeDeliveryUnknown, true, 0
	}
	return store.TelegramUpdateOutcomeRejected, true, 0
}

func isExplicitRateLimit(err error) bool {
	return errors.Is(err, ErrRateLimited) && IsExplicitTelegramRejection(err)
}

func (s *Service) logf(format string, args ...any) {
	if s.logger == nil {
		return
	}
	line := fmt.Sprintf("[telegram] "+format+"\n", args...)
	line = s.redactString(line)
	s.loggerMu.Lock()
	_, _ = io.WriteString(s.logger, line)
	s.loggerMu.Unlock()
}

func (s *Service) redactErr(err error) string {
	if err == nil {
		return ""
	}
	return s.redactString(err.Error())
}

func (s *Service) sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var safeCause error
	switch {
	case errors.Is(err, ErrUnauthorized):
		safeCause = ErrUnauthorized
	case errors.Is(err, ErrForbidden):
		safeCause = ErrForbidden
	case errors.Is(err, ErrPollingConflict):
		safeCause = ErrPollingConflict
	case errors.Is(err, ErrRateLimited):
		safeCause = ErrRateLimited
	case errors.Is(err, context.Canceled):
		safeCause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		safeCause = context.DeadlineExceeded
	}
	return &redactedError{
		msg:   s.redactString(err.Error()),
		cause: safeCause,
	}
}

func (s *Service) redactString(raw string) string {
	out := botTokenPathPattern.ReplaceAllString(raw, `${1}[REDACTED]`)
	if s.endpointRedactor != nil {
		out = s.endpointRedactor.RedactString(out)
	}
	if s.tokenRedactor != nil {
		out = s.tokenRedactor.RedactString(out)
	}
	return out
}
