package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/command"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/management"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/migrate"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/telegram"
)

// serveRuntimeHooks carries optional in-process test dependency injection hooks.
// Production CLI calls always pass the zero value so Telegram targets the official
// HTTPS Bot API endpoint (telegram.DefaultAPIBaseURL) with full formal M13 execution runtime.
type serveRuntimeHooks struct {
	telegramClientFactory    func(config.ResolvedTelegramConfig) (telegram.BotAPI, error)
	telegramSourceReader     func(*importer.Service) command.SourceReader
	telegramClock            func() time.Time
	telegramPageSize         int
	telegramProgressInterval time.Duration
	telegramPreviewOnly      bool
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

var telegramBotTokenPathPattern = regexp.MustCompile(`(?i)(/bot)([^/\s"'<>]+)`)

func sanitizeTelegramErr(cfg config.ResolvedTelegramConfig, err error) string {
	if err == nil {
		return ""
	}
	return sanitizeTelegramString(cfg, err.Error())
}

func sanitizeTelegramString(cfg config.ResolvedTelegramConfig, raw string) string {
	out := telegramBotTokenPathPattern.ReplaceAllString(raw, `${1}[REDACTED]`)
	secrets := make([]string, 0, 12)
	if tok := strings.TrimSpace(cfg.Token); tok != "" {
		secrets = append(secrets, tok, "bot"+tok, url.PathEscape(tok), url.QueryEscape(tok))
		if colon := strings.IndexByte(tok, ':'); colon >= 0 {
			if secretPart := strings.TrimSpace(tok[colon+1:]); len(secretPart) >= 4 {
				secrets = append(secrets, secretPart, url.PathEscape(secretPart), url.QueryEscape(secretPart))
			}
		}
	}
	if rawProxy := strings.TrimSpace(cfg.HTTPProxy); rawProxy != "" {
		secrets = append(secrets, rawProxy)
		if u, err := url.Parse(rawProxy); err == nil && u.User != nil {
			if user := u.User.Username(); user != "" {
				secrets = append(secrets, u.User.String()+"@")
			}
			if pass, ok := u.User.Password(); ok && pass != "" {
				secrets = append(secrets, pass, url.QueryEscape(pass), url.PathEscape(pass))
			}
		}
	}
	if len(secrets) > 0 {
		out = miaospeed.NewRedactor(secrets...).RedactString(out)
	}
	if cfg.Token != "" || cfg.HTTPProxy != "" {
		out = miaospeed.NewRedactorForEndpoint(cfg.Token, "", cfg.HTTPProxy).RedactString(out)
	}
	return out
}

func serveCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return serveCommandWithHooks(ctx, args, stdout, stderr, serveRuntimeHooks{})
}

func serveCommandWithHooks(ctx context.Context, args []string, stdout, stderr io.Writer, hooks serveRuntimeHooks) int {
	if stderr == nil {
		stderr = io.Discard
	}
	safeStderr := &lockedWriter{w: stderr}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(safeStderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "Path to admin private serve config file (YAML or JSON)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitFailed
	}
	if strings.TrimSpace(configPath) == "" {
		fmt.Fprintln(safeStderr, "serve: --config is required")
		return exitFailed
	}

	cfg, err := config.LoadServeFile(configPath)
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: %v\n", err)
		return exitFailed
	}

	auth, err := access.NewAuthorizer(cfg.Principals)
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: %v\n", err)
		return exitFailed
	}

	if cfg.Management.Enabled {
		// Strictly verify BEFORE store.Open that the target isolated DB already exists and is initialized
		// with matching key checks, avoiding silently creating or upgrading an uninitialized DB.
		if err := store.PrecheckInitializedManagementDB(ctx, cfg.DBPath, cfg.Management.Keys); err != nil {
			fmt.Fprintf(safeStderr, "serve: management database precheck failed: %v\n", err)
			return exitFailed
		}
	}

	if cfg.Telegram.Enabled {
		// Independently verify BEFORE store.Open that the target isolated DB already exists and is
		// initialized with matching M06 key checks even when M08 management is disabled.
		if err := store.PrecheckInitializedTelegramDB(ctx, cfg.DBPath, cfg.Telegram.Keys); err != nil {
			fmt.Fprintf(safeStderr, "serve: telegram database precheck failed: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
	}

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: open database: %v\n", err)
		return exitFailed
	}
	defer func() { _ = st.Close() }()

	if cfg.Management.Enabled {
		// Re-verify under the held exclusive process lock to prevent TOCTOU replacement.
		if err := st.VerifyCryptoKeyRing(ctx, cfg.Management.Keys); err != nil {
			fmt.Fprintf(safeStderr, "serve: management database key verification failed: %v\n", err)
			return exitFailed
		}
	}

	if cfg.Telegram.Enabled {
		// Re-verify under the held exclusive process lock to prevent TOCTOU DB replacement.
		if err := st.VerifyCryptoKeyRing(ctx, cfg.Telegram.Keys); err != nil {
			fmt.Fprintf(safeStderr, "serve: telegram database key verification failed: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
	}

	// Crash recovery MUST complete strictly ONCE before opening listeners or polling.
	recRep, err := st.RecoverOnStartup(ctx, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: startup recovery failed: %v\n", err)
		return exitFailed
	}
	if recRep.RecoveredTasks > 0 {
		fmt.Fprintf(safeStderr, "[serve] recovered %d non-terminal task(s) (%d interrupted unit(s), %d cancelled unit(s), %d reserved quota released)\n",
			recRep.RecoveredTasks, recRep.InterruptedUnits, recRep.CancelledUnits, recRep.ReleasedQuotaRows)
	}

	broker := events.NewBroker(cfg.SSEBufferSize)
	tracker := health.NewTracker(cfg.HealthFailThresh, cfg.HealthSuccThresh)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: init scheduler: %v\n", err)
		return exitFailed
	}

	imp, err := importer.New(importer.Options{
		Subscription:      cfg.SubscriptionImport,
		SubStore:          cfg.SubStore,
		SubStoreAuthToken: cfg.SubStoreAuthToken,
	})
	if err != nil {
		fmt.Fprintf(safeStderr, "serve: init importer: %v\n", err)
		return exitFailed
	}

	var tgSvc *telegram.Service
	if cfg.Telegram.Enabled {
		catalog, err := migrate.LoadStaticCatalog(migrate.Options{
			ConfigPath:    cfg.Telegram.CatalogPath,
			ResourcesRoot: cfg.Telegram.ResourcesRoot,
		})
		if err != nil {
			fmt.Fprintf(safeStderr, "serve: telegram load static catalog failed: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
		compatInfo := telegram.ExtractBotCompatibility(cfg.Telegram.CatalogPath, catalog)

		rtDiags, alignErr := telegram.ValidateRuntimeAlignment(cfg, catalog)
		if alignErr != nil {
			for _, d := range rtDiags {
				if d.BackendID != "" {
					fmt.Fprintf(safeStderr, "[serve] telegram alignment [%s] %s (%s): %s\n",
						d.Severity, d.Code, d.BackendID, sanitizeTelegramString(cfg.Telegram, d.Message))
				} else {
					fmt.Fprintf(safeStderr, "[serve] telegram alignment [%s] %s: %s\n",
						d.Severity, d.Code, sanitizeTelegramString(cfg.Telegram, d.Message))
				}
			}
			fmt.Fprintf(safeStderr, "serve: telegram runtime config alignment failed: %s\n", sanitizeTelegramErr(cfg.Telegram, alignErr))
			return exitFailed
		}

		tgAuth, err := access.NewTelegramAuthorizer(st, cfg.Telegram.Keys, cfg.Telegram.Policy.Access)
		if err != nil {
			fmt.Fprintf(safeStderr, "serve: init telegram authorizer: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
		resolver, err := command.NewResolver(catalog, tgAuth)
		if err != nil {
			fmt.Fprintf(safeStderr, "serve: init telegram command resolver: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}

		// Formal serve config-driven M13 execution assembly (§1.5):
		// AdmitPolicy, SubconverterPolicy, Admitter, and Resolver.BindExecutionRuntime all share
		// the exact same Scheduler, Store, Broker, HealthTracker, and Importer.
		admitPolicy := telegram.BuildAdmitPolicy(cfg)
		subCvtPolicy := telegram.BuildSubconverterPolicy(cfg, catalog)
		tgIdemSecret := cfg.Telegram.DeriveDomainSecret(config.TelegramHMACDomainIdempotency)
		admitter, err := command.NewAdmitter(catalog, tgAuth, cfg.Telegram.Keys, sched, st, tgIdemSecret, admitPolicy)
		if err != nil {
			fmt.Fprintf(safeStderr, "serve: init telegram admitter: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
		resolver.BindExecutionRuntime(sched, st, tgIdemSecret, admitPolicy)

		var srcReader command.SourceReader
		if hooks.telegramSourceReader != nil {
			srcReader = hooks.telegramSourceReader(imp)
		} else {
			srcReader, err = command.NewImporterSourceReader(imp)
			if err != nil {
				fmt.Fprintf(safeStderr, "serve: init telegram source reader: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
				return exitFailed
			}
		}

		var subStoreAliases []string
		if cfg.SubStore.Enabled {
			for _, res := range cfg.SubStore.Resources {
				if id := strings.TrimSpace(res.ID); id != "" {
					subStoreAliases = append(subStoreAliases, id)
				}
			}
		}

		var tgClient telegram.BotAPI
		if hooks.telegramClientFactory != nil {
			tgClient, err = hooks.telegramClientFactory(cfg.Telegram)
			if err != nil {
				fmt.Fprintf(safeStderr, "serve: init telegram client: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
				return exitFailed
			}
		}

		tgSvc, err = telegram.NewService(telegram.ServiceOptions{
			Config:              cfg.Telegram,
			Store:               st,
			Authorizer:          tgAuth,
			Catalog:             catalog,
			Resolver:            resolver,
			CompatOverride:      &compatInfo,
			Client:              tgClient,
			Logger:              safeStderr,
			Clock:               hooks.telegramClock,
			PageSize:            hooks.telegramPageSize,
			PreviewOnly:         hooks.telegramPreviewOnly,
			Admitter:            admitter,
			Scheduler:           sched,
			Broker:              broker,
			Health:              tracker,
			SourceReader:        srcReader,
			SubconverterPolicy:  &subCvtPolicy,
			SubStoreAliases:     subStoreAliases,
			RuntimeDiagnostics:  rtDiags,
			ProgressMinInterval: hooks.telegramProgressInterval,
		})
		if err != nil {
			fmt.Fprintf(safeStderr, "serve: init telegram service: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
	}

	sched.Start()

	var prober *health.Prober
	if cfg.HealthEnabled {
		prober = health.NewProber(tracker, sched.ProbeTargets(), cfg.HealthInterval, cfg.HealthTimeout, nil)
		prober.Start(ctx)
	}

	apiSrv := api.NewServer(api.Options{
		Store:           st,
		Authorizer:      auth,
		Scheduler:       sched,
		Broker:          broker,
		HMACSecret:      cfg.HMACSecret,
		MaxBodyBytes:    cfg.MaxRequestBodyBytes,
		SSEHeartbeat:    cfg.SSEHeartbeat,
		SSEWriteTimeout: cfg.SSEWriteTimeout,
		Importer:        imp,
	})

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		if prober != nil {
			prober.Stop()
		}
		sched.BeginShutdown()
		_ = sched.Shutdown(context.Background())
		fmt.Fprintf(safeStderr, "serve: listen %s: %v\n", cfg.Listen, err)
		return exitFailed
	}

	var (
		mgmtSrv     *management.Server
		mgmtLn      net.Listener
		mgmtHTTPSrv *http.Server
		mgmtErrCh   chan error
	)
	if cfg.Management.Enabled {
		mgmtSrv = management.NewServer(management.Options{
			Store:        st,
			Keys:         cfg.Management.Keys,
			Authorizer:   cfg.Management.Authorizer,
			MaxBodyBytes: cfg.Management.MaxBodyBytes,
		})
		mgmtLn, err = net.Listen("tcp", cfg.Management.Listen)
		if err != nil {
			_ = ln.Close()
			if prober != nil {
				prober.Stop()
			}
			sched.BeginShutdown()
			_ = sched.Shutdown(context.Background())
			fmt.Fprintf(safeStderr, "serve: management listen %s: %v\n", cfg.Management.Listen, err)
			return exitFailed
		}
		mgmtHTTPSrv = &http.Server{
			Handler:           mgmtSrv,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		mgmtErrCh = make(chan error, 1)
	}

	var (
		tgShutOnce  sync.Once
		tgShutErr   error
		tgWatchStop chan struct{}
		tgWatchDone chan struct{}
	)
	shutdownTelegram := func(sCtx context.Context) error {
		if tgSvc == nil {
			return nil
		}
		tgShutOnce.Do(func() {
			tgShutErr = tgSvc.Shutdown(sCtx)
		})
		return tgShutErr
	}

	if tgSvc != nil {
		// Fail-closed Bot preflight MUST succeed before claiming readiness or serving updates.
		if err := tgSvc.Start(ctx); err != nil {
			if mgmtLn != nil {
				_ = mgmtLn.Close()
			}
			_ = ln.Close()
			if prober != nil {
				prober.Stop()
			}
			sched.BeginShutdown()
			_ = sched.Shutdown(context.Background())
			fmt.Fprintf(safeStderr, "serve: telegram bot startup failed: %s\n", sanitizeTelegramErr(cfg.Telegram, err))
			return exitFailed
		}
		botHandle := strings.TrimPrefix(strings.TrimSpace(tgSvc.BotUser().Username), "@")
		if botHandle == "" {
			botHandle = "unknown"
		}
		fmt.Fprintf(safeStderr, "[serve] telegram bot polling ready (bot=@%s, protect_content=%t)\n", botHandle, cfg.Telegram.ProtectContent)

		tgWatchStop = make(chan struct{})
		tgWatchDone = make(chan struct{})
		go func() {
			defer close(tgWatchDone)
			select {
			case fatalErr := <-tgSvc.Err():
				if fatalErr != nil {
					tgSvc.BeginShutdown()
					botShutCtx, botCancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = shutdownTelegram(botShutCtx)
					botCancel()
					fmt.Fprintf(safeStderr, "[serve] telegram bot stopped due to fatal error (non-bot listeners unaffected): %s\n",
						sanitizeTelegramErr(cfg.Telegram, fatalErr))
				}
			case <-tgWatchStop:
			}
		}()
	}

	httpSrv := &http.Server{
		Handler:           apiSrv,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(safeStderr, "[serve] listening on %s (backends=%d, global_concurrency=%d)\n", ln.Addr().String(), len(cfg.Backends), cfg.GlobalConcurrency)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	if mgmtHTTPSrv != nil {
		go func() {
			fmt.Fprintf(safeStderr, "[serve] management listening on %s (callers=%d)\n", mgmtLn.Addr().String(), cfg.Management.CallerCount)
			if err := mgmtHTTPSrv.Serve(mgmtLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				mgmtErrCh <- err
				return
			}
			mgmtErrCh <- nil
		}()
	}

	beginAllShutdown := func() {
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		if mgmtSrv != nil {
			mgmtSrv.BeginShutdown()
		}
		if tgSvc != nil {
			tgSvc.BeginShutdown()
		}
	}

	var (
		serveErr     error
		mgmtServeErr error
		mainExited   bool
		mgmtExited   bool
	)
	select {
	case <-ctx.Done():
		// R01 / §2.1: IMMEDIATELY prohibit new admissions/claims/confirmations, cancel active units
		// and Bot polling, and release SSE connections BEFORE printing the shutdown notice or waiting for drain!
		beginAllShutdown()
		fmt.Fprintln(safeStderr, "[serve] shutting down gracefully...")
	case err := <-errCh:
		mainExited = true
		serveErr = err
		beginAllShutdown()
	case err := <-mgmtErrCh:
		mgmtExited = true
		mgmtServeErr = err
		beginAllShutdown()
	}

	// Coordinated parallel shutdown under a shared deadline:
	// HTTP listeners/in-flight drain, Telegram Bot drain/session clear, prober stop, and scheduler
	// worker flush/finalization run concurrently; SQLite is closed ONLY after all components complete.
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		httpErr     error
		mgmtHTTPErr error
		schedErr    error
		tgErr       error
		wg          sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if !mainExited {
			httpErr = httpSrv.Shutdown(shutCtx)
			if httpErr != nil {
				_ = httpSrv.Close()
			}
		}
	}()
	go func() {
		defer wg.Done()
		if prober != nil {
			prober.Stop()
		}
	}()
	go func() {
		defer wg.Done()
		schedErr = sched.Shutdown(shutCtx)
	}()
	if mgmtHTTPSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !mgmtExited {
				mgmtHTTPErr = mgmtHTTPSrv.Shutdown(shutCtx)
				if mgmtHTTPErr != nil {
					_ = mgmtHTTPSrv.Close()
				}
			}
		}()
	}
	if tgSvc != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tgErr = shutdownTelegram(shutCtx)
		}()
	}
	wg.Wait()

	if tgWatchStop != nil {
		close(tgWatchStop)
		<-tgWatchDone
	}
	if !mainExited {
		serveErr = <-errCh
	}
	if mgmtHTTPSrv != nil && !mgmtExited {
		mgmtServeErr = <-mgmtErrCh
	}
	closeErr := st.Close()
	if httpErr != nil || mgmtHTTPErr != nil || schedErr != nil || tgErr != nil || serveErr != nil || mgmtServeErr != nil || closeErr != nil {
		fmt.Fprintf(safeStderr, "serve: shutdown error (http=%v mgmt_http=%v sched=%v tg=%v serve=%v mgmt_serve=%v store=%v)\n",
			httpErr, mgmtHTTPErr, schedErr, tgErr, serveErr, mgmtServeErr, closeErr)
		return exitFailed
	}
	return exitOK
}
