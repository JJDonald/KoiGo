package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/events"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
)

func serveCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	fs.StringVar(&configPath, "config", "", "Path to admin private serve config file (YAML or JSON)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitFailed
	}
	if strings.TrimSpace(configPath) == "" {
		fmt.Fprintln(stderr, "serve: --config is required")
		return exitFailed
	}

	cfg, err := config.LoadServeFile(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitFailed
	}

	auth, err := access.NewAuthorizer(cfg.Principals)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitFailed
	}

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintf(stderr, "serve: open database: %v\n", err)
		return exitFailed
	}
	defer func() { _ = st.Close() }()

	// Crash recovery MUST complete before opening the HTTP listener.
	recRep, err := st.RecoverOnStartup(ctx, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "serve: startup recovery failed: %v\n", err)
		return exitFailed
	}
	if recRep.RecoveredTasks > 0 {
		fmt.Fprintf(stderr, "[serve] recovered %d non-terminal task(s) (%d interrupted unit(s), %d cancelled unit(s), %d reserved quota released)\n",
			recRep.RecoveredTasks, recRep.InterruptedUnits, recRep.CancelledUnits, recRep.ReleasedQuotaRows)
	}

	broker := events.NewBroker(cfg.SSEBufferSize)
	tracker := health.NewTracker(cfg.HealthFailThresh, cfg.HealthSuccThresh)
	sched, err := scheduler.New(st, broker, tracker, cfg.GlobalConcurrency, cfg.Backends)
	if err != nil {
		fmt.Fprintf(stderr, "serve: init scheduler: %v\n", err)
		return exitFailed
	}
	sched.Start()

	var prober *health.Prober
	if cfg.HealthEnabled {
		prober = health.NewProber(tracker, sched.ProbeTargets(), cfg.HealthInterval, cfg.HealthTimeout, nil)
		prober.Start(ctx)
	}

	imp, err := importer.New(importer.Options{
		Subscription:      cfg.SubscriptionImport,
		SubStore:          cfg.SubStore,
		SubStoreAuthToken: cfg.SubStoreAuthToken,
	})
	if err != nil {
		if prober != nil {
			prober.Stop()
		}
		_ = sched.Shutdown(context.Background())
		fmt.Fprintf(stderr, "serve: init importer: %v\n", err)
		return exitFailed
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
		_ = sched.Shutdown(context.Background())
		fmt.Fprintf(stderr, "serve: listen %s: %v\n", cfg.Listen, err)
		return exitFailed
	}

	httpSrv := &http.Server{
		Handler:           apiSrv,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(stderr, "[serve] listening on %s (backends=%d, global_concurrency=%d)\n", ln.Addr().String(), len(cfg.Backends), cfg.GlobalConcurrency)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		// R01: IMMEDIATELY prohibit new admissions/claims, cancel active units, and release SSE
		// connections BEFORE printing the shutdown notice or waiting for HTTP drain!
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		fmt.Fprintln(stderr, "[serve] shutting down gracefully...")
	case err := <-errCh:
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		if prober != nil {
			prober.Stop()
		}
		_ = sched.Shutdown(context.Background())
		if err != nil {
			fmt.Fprintf(stderr, "serve: http error: %v\n", err)
			return exitFailed
		}
		return exitOK
	}

	// Coordinated parallel shutdown under a shared deadline:
	// HTTP listener/in-flight drain, prober stop, and scheduler worker flush/finalization run
	// concurrently; SQLite is closed ONLY after all three have completed (no background DB writes).
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		httpErr  error
		schedErr error
		wg       sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		httpErr = httpSrv.Shutdown(shutCtx)
		if httpErr != nil {
			_ = httpSrv.Close()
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
	wg.Wait()

	serveErr := <-errCh
	closeErr := st.Close()
	if httpErr != nil || schedErr != nil || serveErr != nil || closeErr != nil {
		fmt.Fprintf(stderr, "serve: shutdown error (http=%v sched=%v serve=%v store=%v)\n", httpErr, schedErr, serveErr, closeErr)
		return exitFailed
	}
	return exitOK
}
