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
		Store:        st,
		Authorizer:   auth,
		Scheduler:    sched,
		Broker:       broker,
		HMACSecret:   cfg.HMACSecret,
		MaxBodyBytes: cfg.MaxRequestBodyBytes,
		SSEHeartbeat: cfg.SSEHeartbeat,
		Importer:     imp,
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
		ReadHeaderTimeout: 10 * time.Second,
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
		fmt.Fprintln(stderr, "[serve] shutting down gracefully...")
	case err := <-errCh:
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

	// Graceful shutdown order: stop accepting HTTP -> stop prober -> abort/flush scheduler -> close SQLite.
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	if prober != nil {
		prober.Stop()
	}
	_ = sched.Shutdown(shutCtx)
	<-errCh
	return exitOK
}
