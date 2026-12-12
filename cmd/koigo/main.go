package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/task"
)

const (
	appVersion = "0.2.0-dev"

	exitOK        = 0
	exitFailed    = 1
	exitPartial   = 2
	exitCancelled = 130
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := runMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func runMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitFailed
	}

	switch args[0] {
	case "run":
		return runCommand(ctx, args[1:], stdout, stderr)
	case "validate":
		return validateCommand(args[1:], stdout, stderr)
	case "serve":
		return serveCommand(ctx, args[1:], stdout, stderr)
	case "migrate":
		return migrateCommand(ctx, args[1:], stdout, stderr)
	case "version", "-v", "--version":
		return versionCommand(stdout)
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "koigo: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitFailed
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `KoiGo - Miaospeed control CLI, multi-backend task service, and Koipy read-only preflight

Usage:
  koigo run           --config <file> [--nodes <file>] [flags]   Run a single-backend test (JSON -> stdout, progress -> stderr)
  koigo validate      --config <file> [--nodes <file>] [flags]   Offline config, node, and signing projection preflight
  koigo serve         --config <file>                            Start single-instance HTTP/SSE multi-backend task service
  koigo migrate check --config <koipy.yaml> [--resources <root>] [--format text|json]
                                                                 Read-only offline compatibility check for Koipy config
  koigo migrate plan  --config <koipy.yaml> --target <trial.db> --key-env <ENV> --index-key-env <ENV> [--format text|json]
                                                                 Read-only dynamic migration plan (writes zero files)
  koigo migrate apply --config <koipy.yaml> --target <trial.db> --key-env <ENV> --index-key-env <ENV> --expect-plan <id> [--format text|json]
                                                                 Isolated single-transaction trial import into SQLite
  koigo version                                                  Print build and supported protocol version info

Run 'koigo <command> --help' for command-specific flags.`)
}

func versionCommand(stdout io.Writer) int {
	info := map[string]any{
		"name":                 "koigo",
		"version":              appVersion,
		"wire_client_version":  appVersion,
		"go_version":           runtime.Version(),
		"supported_api":        []int{1, 2},
		"legacy_opt_in_api":    []int{0},
		"forward_ws_only":      true,
		"upload_api_v3_status": "gated_off",
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return exitOK
}

type commonFlags struct {
	configPath     string
	nodesPath      string
	mode           string
	matricesCSV    string
	apiVersion     int
	hasAPIVersion  bool
	allowLegacyV0  bool
	duration       int64
	hasDuration    bool
	threads        uint
	hasThreads     bool
	downloadURL    string
	pingAddress    string
	pingAverage    uint64
	hasPingAverage bool
	taskRetry      uint
	hasTaskRetry   bool
	taskTimeoutMs  uint
	hasTaskTimeout bool
	dialTimeout    string
	idleTimeout    string
	totalTimeout   string
	taskID         string
	progressMode   string
	pretty         bool
	showFullIP     bool
}

func bindCommonFlags(fs *flag.FlagSet, f *commonFlags, includeRuntime bool) {
	fs.StringVar(&f.configPath, "config", "", "Path to local private config file (YAML or JSON)")
	fs.StringVar(&f.nodesPath, "nodes", "", "Path to local parsed nodes file (Clash YAML or structured YAML/JSON)")
	fs.StringVar(&f.mode, "mode", "", "Test mode preset: ping | speed | custom (default from config or ping)")
	fs.StringVar(&f.matricesCSV, "matrices", "", "Comma-separated matrix types (e.g. TEST_PING_RTT,TEST_PING_CONN,SPEED_AVERAGE,TEST_SCRIPT:nf)")
	fs.IntVar(&f.apiVersion, "api-version", -1, "Override Miaospeed API version (1 or 2; 0 requires --allow-legacy-v0)")
	fs.BoolVar(&f.allowLegacyV0, "allow-legacy-v0", false, "Explicitly permit legacy API v0 compatibility input")
	fs.Int64Var(&f.duration, "duration", -1, "Override download duration in seconds")
	fs.UintVar(&f.threads, "threads", 0, "Override download threading count")
	fs.StringVar(&f.downloadURL, "download-url", "", "Override download speed test URL")
	fs.StringVar(&f.pingAddress, "ping-address", "", "Override HTTP ping URL")
	fs.Uint64Var(&f.pingAverage, "ping-average-over", 0, "Override ping sample count (uint16: 0-65535)")
	fs.UintVar(&f.taskRetry, "task-retry", 0, "Override backend task retry count")
	fs.UintVar(&f.taskTimeoutMs, "task-timeout-ms", 0, "Override backend per-node TaskTimeout in milliseconds")
	fs.BoolVar(&f.pretty, "pretty", true, "Pretty-print JSON output on stdout")
	if includeRuntime {
		fs.StringVar(&f.dialTimeout, "dial-timeout", "", "Override WebSocket dial timeout (e.g. 10s)")
		fs.StringVar(&f.idleTimeout, "idle-timeout", "", "Override WebSocket per-frame idle timeout (e.g. 30s)")
		fs.StringVar(&f.totalTimeout, "timeout", "", "Override total execution deadline (e.g. 2m)")
		fs.StringVar(&f.taskID, "task-id", "", "Optional caller task ID label")
		fs.StringVar(&f.progressMode, "progress", "text", "Progress output format on stderr: text | jsonl | none")
		fs.BoolVar(&f.showFullIP, "show-full-ip", false, "Include unmasked IP addresses in stdout JSON (disabled by default)")
	}
}

func markExplicitFlags(fs *flag.FlagSet, f *commonFlags) {
	fs.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "api-version":
			f.hasAPIVersion = true
		case "duration":
			f.hasDuration = true
		case "threads":
			f.hasThreads = true
		case "ping-average-over":
			f.hasPingAverage = true
		case "task-retry":
			f.hasTaskRetry = true
		case "task-timeout-ms":
			f.hasTaskTimeout = true
		}
	})
}

func buildRequestFromConfig(cfg *config.ResolvedConfig, nodes []miaospeed.RequestNode, f *commonFlags) (miaospeed.Request, error) {
	d := cfg.Raw.Defaults

	mode := strings.ToLower(strings.TrimSpace(f.mode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(d.Mode))
	}
	if mode == "" {
		if f.matricesCSV != "" || len(d.Matrices) > 0 {
			mode = "custom"
		} else {
			mode = "ping"
		}
	}

	var matrices []miaospeed.MatrixEntry
	if strings.TrimSpace(f.matricesCSV) != "" {
		var err error
		matrices, err = config.ParseMatrixSpecList(strings.Split(f.matricesCSV, ","))
		if err != nil {
			return miaospeed.Request{}, err
		}
	} else {
		switch mode {
		case "ping":
			matrices = []miaospeed.MatrixEntry{
				{Type: miaospeed.MatrixRTTPing},
				{Type: miaospeed.MatrixHTTPPing},
			}
		case "speed":
			matrices = []miaospeed.MatrixEntry{
				{Type: miaospeed.MatrixRTTPing},
				{Type: miaospeed.MatrixHTTPPing},
				{Type: miaospeed.MatrixAverageSpeed},
				{Type: miaospeed.MatrixMaxSpeed},
				{Type: miaospeed.MatrixPerSecondSpeed},
			}
		case "custom":
			var err error
			matrices, err = config.ParseMatrixSpecList(d.Matrices)
			if err != nil {
				return miaospeed.Request{}, fmt.Errorf("mode=custom requires --matrices or defaults.matrices: %w", err)
			}
		default:
			return miaospeed.Request{}, fmt.Errorf("unsupported --mode %q (expected ping, speed, or custom)", mode)
		}
	}

	apiVer := cfg.APIVer
	if f.hasAPIVersion {
		apiVer = miaospeed.APIVersion(f.apiVersion)
	}
	if f.allowLegacyV0 {
		cfg.Endpoint.Preflight.AllowLegacyV0 = true
	}

	duration := d.DownloadDuration
	if duration == 0 {
		duration = miaospeed.DefaultDownloadDuration
	}
	if f.hasDuration {
		duration = f.duration
	}

	threads := d.DownloadThreading
	if threads == 0 {
		threads = miaospeed.DefaultDownloadThreading
	}
	if f.hasThreads {
		threads = f.threads
	}

	if d.PingAverageOver < 0 || d.PingAverageOver > math.MaxUint16 {
		return miaospeed.Request{}, fmt.Errorf("defaults.ping_average_over (%d) out of valid uint16 range [0, %d]", d.PingAverageOver, math.MaxUint16)
	}
	pingAvg := uint16(d.PingAverageOver)
	if pingAvg == 0 {
		pingAvg = 1
	}
	if f.hasPingAverage {
		if f.pingAverage > math.MaxUint16 {
			return miaospeed.Request{}, fmt.Errorf("--ping-average-over %d overflows uint16 range [0, %d]", f.pingAverage, math.MaxUint16)
		}
		pingAvg = uint16(f.pingAverage)
	}

	taskRetry := d.TaskRetry
	if taskRetry == 0 {
		taskRetry = 1
	}
	if f.hasTaskRetry {
		taskRetry = f.taskRetry
	}

	taskTimeout := d.TaskTimeoutMs
	if taskTimeout == 0 {
		taskTimeout = miaospeed.DefaultTaskTimeoutMs
	}
	if f.hasTaskTimeout {
		taskTimeout = f.taskTimeoutMs
	}

	downloadURL := d.DownloadURL
	if f.downloadURL != "" {
		downloadURL = f.downloadURL
	}
	pingAddress := d.PingAddress
	if f.pingAddress != "" {
		pingAddress = f.pingAddress
	}

	dnsServers := append([]string(nil), d.DNSServers...)
	if dnsServers == nil {
		dnsServers = []string{}
	}
	scripts := append([]miaospeed.Script(nil), cfg.Scripts...)
	if scripts == nil {
		scripts = []miaospeed.Script{}
	}

	randSeq, err := miaospeed.GenerateRandomSequence()
	if err != nil {
		return miaospeed.Request{}, err
	}

	taskID := strings.TrimSpace(f.taskID)
	if taskID == "" {
		taskID = fmt.Sprintf("koigo-%d", time.Now().UTC().UnixMilli())
	}

	return miaospeed.Request{
		Basics: miaospeed.RequestBasics{
			ID:        taskID,
			Slave:     cfg.Raw.Backend.ID,
			SlaveName: cfg.Raw.Backend.Name,
			Invoker:   cfg.Raw.Backend.Invoker,
			Version:   appVersion,
		},
		Options: miaospeed.RequestOptions{
			Filter:   "",
			Matrices: matrices,
		},
		Configs: miaospeed.RequestConfigs{
			STUNURL:           d.STUNURL,
			DownloadURL:       downloadURL,
			DownloadDuration:  duration,
			DownloadThreading: threads,
			PingAverageOver:   pingAvg,
			PingAddress:       pingAddress,
			TaskRetry:         taskRetry,
			DNSServers:        dnsServers,
			TaskTimeout:       taskTimeout,
			Scripts:           scripts,
			ApiVersion:        apiVer,
		},
		Vendor:         miaospeed.VendorClash,
		Nodes:          nodes,
		RandomSequence: randSeq,
	}, nil
}

func applyTimeoutOverrides(cfg *config.ResolvedConfig, f *commonFlags) error {
	if s := strings.TrimSpace(f.dialTimeout); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid --dial-timeout %q", s)
		}
		cfg.Endpoint.DialTimeout = d
	}
	if s := strings.TrimSpace(f.idleTimeout); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid --idle-timeout %q", s)
		}
		cfg.Endpoint.IdleTimeout = d
	}
	if s := strings.TrimSpace(f.totalTimeout); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid --timeout %q", s)
		}
		cfg.Endpoint.TotalTimeout = d
	}
	return nil
}

func validateCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f commonFlags
	bindCommonFlags(fs, &f, false)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitFailed
	}
	markExplicitFlags(fs, &f)

	if strings.TrimSpace(f.configPath) == "" {
		fmt.Fprintln(stderr, "validate: --config is required")
		return exitFailed
	}

	cfg, err := config.LoadFile(f.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "validate: %v\n", err)
		return exitFailed
	}
	redactor := miaospeed.NewRedactorForEndpoint(
		cfg.Endpoint.Token,
		cfg.Endpoint.BuildToken,
		cfg.Endpoint.HTTPProxy,
		cfg.Endpoint.Address,
		cfg.Raw.Defaults.DownloadURL,
		cfg.Raw.Defaults.PingAddress,
		f.downloadURL,
		f.pingAddress,
	)

	nodes, err := cfg.LoadNodes(f.nodesPath)
	if err != nil {
		fmt.Fprintf(stderr, "validate: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	req, err := buildRequestFromConfig(cfg, nodes, &f)
	if err != nil {
		fmt.Fprintf(stderr, "validate: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	preflight := miaospeed.ValidateRequest(req, cfg.Endpoint.Token, cfg.Endpoint.Preflight)
	if cfg.Endpoint.InsecureSkipVerify {
		preflight.Warnings = append(preflight.Warnings, miaospeed.PreflightWarning{
			Code:  "TLS_INSECURE_SKIP_VERIFY",
			Field: "backend.insecure_skip_verify",
			Note:  "TLS certificate verification is disabled; prefer setting backend.ca_cert_path for private CAs",
		})
	}

	if _, err := miaospeed.NewClient(cfg.Endpoint); err != nil {
		preflight.Errors = append(preflight.Errors, redactor.RedactString(err.Error()))
	}

	signingBytesLen := 0
	if preflight.OK() {
		if _, projBytes, err := miaospeed.SignRequest(req, cfg.Endpoint.Token, cfg.Endpoint.BuildToken); err != nil {
			preflight.Errors = append(preflight.Errors, redactor.RedactString(err.Error()))
		} else {
			signingBytesLen = len(projBytes)
		}
	}

	for i, e := range preflight.Errors {
		preflight.Errors[i] = redactor.RedactString(e)
	}
	for i, w := range preflight.Warnings {
		w.Note = redactor.RedactString(w.Note)
		preflight.Warnings[i] = w
	}

	summary := cfg.PublicSummary()
	summary.APIVersion = req.Configs.ApiVersion
	summary.AllowLegacyV0 = cfg.Endpoint.Preflight.AllowLegacyV0

	out := map[string]any{
		"ok":                       preflight.OK(),
		"backend":                  summary,
		"node_count":               len(nodes),
		"matrices":                 req.Options.Matrices,
		"signing_projection_bytes": signingBytesLen,
		"errors":                   preflight.Errors,
		"warnings":                 preflight.Warnings,
	}
	b, _ := config.MarshalJSONString(out, f.pretty)
	fmt.Fprintln(stdout, string(b))
	if !preflight.OK() {
		return exitFailed
	}
	return exitOK
}

func runCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f commonFlags
	bindCommonFlags(fs, &f, true)
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitOK
		}
		return exitFailed
	}
	markExplicitFlags(fs, &f)

	if strings.TrimSpace(f.configPath) == "" {
		fmt.Fprintln(stderr, "run: --config is required")
		return exitFailed
	}

	progressMode := strings.ToLower(strings.TrimSpace(f.progressMode))
	if progressMode != "text" && progressMode != "jsonl" && progressMode != "none" {
		fmt.Fprintf(stderr, "run: unsupported --progress %q (expected text, jsonl, or none)\n", progressMode)
		return exitFailed
	}

	cfg, err := config.LoadFile(f.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "run: %v\n", err)
		return exitFailed
	}
	redactor := miaospeed.NewRedactorForEndpoint(
		cfg.Endpoint.Token,
		cfg.Endpoint.BuildToken,
		cfg.Endpoint.HTTPProxy,
		cfg.Endpoint.Address,
		cfg.Raw.Defaults.DownloadURL,
		cfg.Raw.Defaults.PingAddress,
		f.downloadURL,
		f.pingAddress,
	)

	if err := applyTimeoutOverrides(cfg, &f); err != nil {
		fmt.Fprintf(stderr, "run: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	nodes, err := cfg.LoadNodes(f.nodesPath)
	if err != nil {
		fmt.Fprintf(stderr, "run: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	req, err := buildRequestFromConfig(cfg, nodes, &f)
	if err != nil {
		fmt.Fprintf(stderr, "run: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	client, err := miaospeed.NewClient(cfg.Endpoint)
	if err != nil {
		fmt.Fprintf(stderr, "run: %s\n", redactor.RedactString(err.Error()))
		return exitFailed
	}

	var extraWarns []miaospeed.PreflightWarning
	if cfg.Endpoint.InsecureSkipVerify {
		extraWarns = append(extraWarns, miaospeed.PreflightWarning{
			Code:  "TLS_INSECURE_SKIP_VERIFY",
			Field: "backend.insecure_skip_verify",
			Note:  "TLS certificate verification is disabled; prefer setting backend.ca_cert_path for private CAs",
		})
	}

	mode := strings.ToLower(strings.TrimSpace(f.mode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(cfg.Raw.Defaults.Mode))
	}

	exec := task.NewExecutor(task.MiaospeedClientAdapter{Client: client})
	report := exec.Execute(ctx, task.ExecuteInput{
		TaskID:              req.Basics.ID,
		Mode:                mode,
		BackendID:           cfg.Raw.Backend.ID,
		BackendName:         cfg.Raw.Backend.Name,
		Token:               cfg.Endpoint.Token,
		Request:             req,
		Preflight:           cfg.Endpoint.Preflight,
		ExtraPreflightWarns: extraWarns,
		RedactIPs:           !f.showFullIP,
		OnEvent: func(ev task.Event) {
			writeProgressEvent(stderr, progressMode, ev, redactor)
		},
	})

	if report.BackendError != "" && progressMode == "text" {
		fmt.Fprintf(stderr, "[error] backend: %s\n", redactor.RedactString(report.BackendError))
	}
	if report.TransportError != "" && progressMode == "text" {
		fmt.Fprintf(stderr, "[error] transport: %s\n", redactor.RedactString(report.TransportError))
	}

	// Never run global string replacement over marshaled JSON; sensitive fields are sanitized before marshaling.
	jsonBytes, err := config.MarshalJSONString(report, f.pretty)
	if err != nil {
		fmt.Fprintf(stderr, "run: encode JSON report: %v\n", err)
		return exitFailed
	}
	fmt.Fprintln(stdout, string(jsonBytes))

	switch report.Status {
	case task.StatusSucceeded:
		if report.FinalFrameMissing || report.FinalFrameIncomplete {
			return exitPartial
		}
		return exitOK
	case task.StatusPartial:
		return exitPartial
	case task.StatusCancelled:
		return exitCancelled
	default:
		return exitFailed
	}
}

func writeProgressEvent(w io.Writer, mode string, ev task.Event, redactor *miaospeed.Redactor) {
	if mode == "none" {
		return
	}
	if redactor != nil {
		if ev.Message != "" {
			ev.Message = redactor.RedactString(ev.Message)
		}
		if ev.Warning != nil {
			wCopy := *ev.Warning
			wCopy.Note = redactor.RedactString(wCopy.Note)
			ev.Warning = &wCopy
		}
	}
	if mode == "jsonl" {
		b, _ := json.Marshal(ev)
		fmt.Fprintln(w, string(b))
		return
	}

	// Human-readable progress lines on stderr.
	switch ev.Type {
	case task.EventQueued:
		fmt.Fprintf(w, "[queued] task=%s nodes=%d\n", ev.TaskID, ev.TotalNodes)
	case task.EventPreflightWarning:
		if ev.Warning != nil {
			if ev.Warning.RequestedValue != nil {
				fmt.Fprintf(w, "[warn] %s (%s requested=%v): %s\n", ev.Warning.Code, ev.Warning.Field, ev.Warning.RequestedValue, ev.Warning.Note)
			} else {
				fmt.Fprintf(w, "[warn] %s (%s): %s\n", ev.Warning.Code, ev.Warning.Field, ev.Warning.Note)
			}
		} else {
			fmt.Fprintf(w, "[warn] %s\n", ev.Message)
		}
	case task.EventStarted:
		fmt.Fprintf(w, "[running] task=%s submitting %d node(s)\n", ev.TaskID, ev.TotalNodes)
	case task.EventQueueUpdate:
		fmt.Fprintf(w, "[queue] remote=%s waiting=%d (%d/%d completed)\n", ev.RemoteTaskID, ev.Queuing, ev.CompletedCount, ev.TotalNodes)
	case task.EventSlotCompleted:
		idx := -1
		if ev.SlotIndex != nil {
			idx = *ev.SlotIndex
		}
		fmt.Fprintf(w, "[progress] %d/%d slot=%d name=%q status=%s\n", ev.CompletedCount, ev.TotalNodes, idx, ev.InputName, ev.SlotStatus)
	case task.EventSlotFailed:
		idx := -1
		if ev.SlotIndex != nil {
			idx = *ev.SlotIndex
		}
		fmt.Fprintf(w, "[node_failed] %d/%d slot=%d name=%q %s\n", ev.CompletedCount, ev.TotalNodes, idx, ev.InputName, ev.Message)
	case task.EventSlotDuplicate:
		idx := -1
		if ev.SlotIndex != nil {
			idx = *ev.SlotIndex
		}
		fmt.Fprintf(w, "[duplicate] slot=%d name=%q ignored (%d/%d)\n", idx, ev.InputName, ev.CompletedCount, ev.TotalNodes)
	case task.EventSlotConflict:
		idx := -1
		if ev.SlotIndex != nil {
			idx = *ev.SlotIndex
		}
		fmt.Fprintf(w, "[conflict] slot=%d name=%q %s\n", idx, ev.InputName, ev.Message)
	case task.EventOutOfBounds:
		fmt.Fprintf(w, "[warn] %s\n", ev.Message)
	case task.EventBackendError:
		fmt.Fprintf(w, "[backend_error] %s\n", ev.Message)
	case task.EventFinalReceived:
		fmt.Fprintf(w, "[final] remote=%s %s\n", ev.RemoteTaskID, ev.Message)
	case task.EventCancelled:
		fmt.Fprintf(w, "[cancelled] %s (completed=%d/%d, remote_cancel_confirmed=%v)\n",
			ev.Message, ev.CompletedCount, ev.TotalNodes, ev.RemoteCancelConfirmed)
	case task.EventFinished:
		fmt.Fprintf(w, "[done] status=%s completed=%d/%d\n", ev.Status, ev.CompletedCount, ev.TotalNodes)
	}
}
