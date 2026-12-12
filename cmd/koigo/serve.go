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
	"github.com/JJDonald/KoiGo/internal/management"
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

	if cfg.Management.Enabled {
		// Strictly verify BEFORE store.Open that the target isolated DB already exists and is initialized
		// with matching key checks, avoiding silently creating or upgrading an uninitialized DB.
		if err := store.PrecheckInitializedManagementDB(ctx, cfg.DBPath, cfg.Management.Keys); err != nil {
			fmt.Fprintf(stderr, "serve: management database precheck failed: %v\n", err)
			return exitFailed
		}
	}

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		fmt.Fprintf(stderr, "serve: open database: %v\n", err)
		return exitFailed
	}
	defer func() { _ = st.Close() }()

	if cfg.Management.Enabled {
		// Re-verify under the held exclusive process lock to prevent TOCTOU replacement.
		if err := st.VerifyCryptoKeyRing(ctx, cfg.Management.Keys); err != nil {
			fmt.Fprintf(stderr, "serve: management database key verification failed: %v\n", err)
			return exitFailed
		}
	}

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
			_ = sched.Shutdown(context.Background())
			fmt.Fprintf(stderr, "serve: management listen %s: %v\n", cfg.Management.Listen, err)
			return exitFailed
		}
		mgmtHTTPSrv = &http.Server{
			Handler:           mgmtSrv,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		mgmtErrCh = make(chan error, 1)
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

	if mgmtHTTPSrv != nil {
		go func() {
			fmt.Fprintf(stderr, "[serve] management listening on %s (callers=%d)\n", mgmtLn.Addr().String(), cfg.Management.CallerCount)
			if err := mgmtHTTPSrv.Serve(mgmtLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				mgmtErrCh <- err
				return
			}
			mgmtErrCh <- nil
		}()
	}

	var (
		serveErr     error
		mgmtServeErr error
		mainExited   bool
		mgmtExited   bool
	)
	select {
	case <-ctx.Done():
		// R01: IMMEDIATELY prohibit new admissions/claims, cancel active units, and release SSE
		// connections BEFORE printing the shutdown notice or waiting for HTTP drain!
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		if mgmtSrv != nil {
			mgmtSrv.BeginShutdown()
		}
		fmt.Fprintln(stderr, "[serve] shutting down gracefully...")
	case err := <-errCh:
		mainExited = true
		serveErr = err
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		if mgmtSrv != nil {
			mgmtSrv.BeginShutdown()
		}
	case err := <-mgmtErrCh:
		mgmtExited = true
		mgmtServeErr = err
		sched.BeginShutdown()
		apiSrv.BeginShutdown()
		if mgmtSrv != nil {
			mgmtSrv.BeginShutdown()
		}
	}

	// Coordinated parallel shutdown under a shared deadline:
	// HTTP listeners/in-flight drain, prober stop, and scheduler worker flush/finalization run
	// concurrently; SQLite is closed ONLY after all components have completed (no background DB writes).
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		httpErr     error
		mgmtHTTPErr error
		schedErr    error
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
	wg.Wait()

	if !mainExited {
		serveErr = <-errCh
	}
	if mgmtHTTPSrv != nil && !mgmtExited {
		mgmtServeErr = <-mgmtErrCh
	}
	closeErr := st.Close()
	if httpErr != nil || mgmtHTTPErr != nil || schedErr != nil || serveErr != nil || mgmtServeErr != nil || closeErr != nil {
		fmt.Fprintf(stderr, "serve: shutdown error (http=%v mgmt_http=%v sched=%v serve=%v mgmt_serve=%v store=%v)\n",
			httpErr, mgmtHTTPErr, schedErr, serveErr, mgmtServeErr, closeErr)
		return exitFailed
	}
	return exitOK
}
