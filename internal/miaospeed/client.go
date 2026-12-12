package miaospeed

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	DefaultDialTimeout  = 10 * time.Second
	DefaultWriteTimeout = 10 * time.Second
	DefaultIdleTimeout  = 30 * time.Second
)

// ConnectionStage identifies where a forward WebSocket lifecycle error occurred.
type ConnectionStage string

const (
	StagePreflight   ConnectionStage = "preflight"
	StageDialing     ConnectionStage = "dialing"
	StageWSUpgrade   ConnectionStage = "ws_upgrade"
	StageRequestSend ConnectionStage = "request_send"
	StageStreaming   ConnectionStage = "streaming"
	StageClosed      ConnectionStage = "closed"
)

// TransportError wraps connection/handshake/streaming failures with stage metadata and redacted text.
type TransportError struct {
	Stage      ConnectionStage
	HTTPStatus int
	Endpoint   string
	Message    string
	Err        error
}

func (e *TransportError) Error() string {
	if e.HTTPStatus > 0 {
		return fmt.Sprintf("miaospeed %s (%s, HTTP %d): %s", e.Stage, e.Endpoint, e.HTTPStatus, e.Message)
	}
	if e.Endpoint != "" {
		return fmt.Sprintf("miaospeed %s (%s): %s", e.Stage, e.Endpoint, e.Message)
	}
	return fmt.Sprintf("miaospeed %s: %s", e.Stage, e.Message)
}

func (e *TransportError) Unwrap() error {
	return e.Err
}

// EndpointConfig defines connection, TLS, proxy, timeout, and authentication settings for one forward Miaospeed backend.
type EndpointConfig struct {
	// Address is either "host:port" (scheme derived from TLS) or a full "ws://"/"wss://" URL.
	Address string
	// Path is appended/preserved as the WebSocket path (e.g. "/ws" or "/miaospeed/ws").
	Path string
	// TLS selects wss:// when Address has no explicit scheme. Ignored if Address specifies ws:// or wss://.
	TLS bool

	// TLS verification options. Certificates are verified by default (InsecureSkipVerify == false).
	ServerName         string
	CACertPath         string
	ClientCertPath     string
	ClientKeyPath      string
	InsecureSkipVerify bool

	// HTTPProxy optionally tunnels the WebSocket connection through an HTTP CONNECT proxy (http:// scheme).
	// Note: HTTPS proxy scheme (https://) is rejected in v0.1; wss:// backend targets work over http:// proxies.
	HTTPProxy string

	// Credentials used only for signing (never logged or returned in errors).
	Token      string
	BuildToken string

	// Separate client-side timeouts (distinct from backend RequestConfigs.TaskTimeout in ms).
	DialTimeout  time.Duration
	WriteTimeout time.Duration
	IdleTimeout  time.Duration
	TotalTimeout time.Duration

	Headers        http.Header
	MarshalOptions MarshalOptions
	Preflight      PreflightPolicy

	// NetDialContext optionally overrides the underlying TCP dialer (primarily for testing).
	NetDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// safeURLErrorReason extracts the underlying parse failure cause from *url.Error without echoing the raw URL.
func safeURLErrorReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "malformed URL syntax"
}

// BuildWSURL constructs the forward WebSocket URL without losing path or reverse proxy prefixes.
// Parse errors intentionally omit the raw address to prevent leaking embedded credentials or query tokens.
func BuildWSURL(cfg EndpointConfig) (*url.URL, error) {
	addr := strings.TrimSpace(cfg.Address)
	if addr == "" {
		return nil, errors.New("backend.address is required")
	}

	var u *url.URL
	if strings.Contains(addr, "://") {
		parsed, err := url.Parse(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid backend.address URL: %s", safeURLErrorReason(err))
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "ws" && scheme != "wss" {
			return nil, fmt.Errorf("invalid backend.address: unsupported WebSocket scheme %q (expected ws or wss)", parsed.Scheme)
		}
		if parsed.Host == "" {
			return nil, errors.New("invalid backend.address: URL must include host")
		}
		parsed.Scheme = scheme
		u = parsed
	} else {
		scheme := "ws"
		if cfg.TLS {
			scheme = "wss"
		}
		parsed, err := url.Parse(scheme + "://" + addr)
		if err != nil {
			return nil, fmt.Errorf("invalid backend.address: %s", safeURLErrorReason(err))
		}
		if parsed.Host == "" {
			return nil, errors.New("invalid backend.address: missing host")
		}
		u = parsed
	}

	if extraPath := strings.TrimSpace(cfg.Path); extraPath != "" {
		basePath := u.Path
		if basePath == "" || basePath == "/" {
			if !strings.HasPrefix(extraPath, "/") {
				extraPath = "/" + extraPath
			}
			u.Path = extraPath
		} else {
			// Preserve both reverse proxy prefix in Address and explicit Path cleanly.
			joined := strings.TrimRight(basePath, "/") + "/" + strings.TrimLeft(extraPath, "/")
			if strings.HasSuffix(extraPath, "/") && !strings.HasSuffix(joined, "/") {
				joined += "/"
			}
			u.Path = path.Clean(joined)
			if strings.HasSuffix(extraPath, "/") && u.Path != "/" {
				u.Path += "/"
			}
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

// BuildTLSConfig builds the client TLS configuration. Server certificates are verified by default.
func BuildTLSConfig(cfg EndpointConfig, host string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	if cfg.ServerName != "" {
		tlsCfg.ServerName = cfg.ServerName
	} else if host != "" {
		h := host
		if splitHost, _, err := net.SplitHostPort(host); err == nil {
			h = splitHost
		}
		tlsCfg.ServerName = h
	}

	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", cfg.CACertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse CA certificate %q: no valid PEM certificates found", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.ClientCertPath != "" || cfg.ClientKeyPath != "" {
		if cfg.ClientCertPath == "" || cfg.ClientKeyPath == "" {
			return nil, errors.New("both client_cert_path and client_key_path must be specified for mTLS")
		}
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client key pair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

// Client establishes dedicated forward WebSocket sessions to a Miaospeed backend.
type Client struct {
	cfg      EndpointConfig
	wsURL    *url.URL
	dialer   *websocket.Dialer
	redactor *Redactor
}

// NewClient validates endpoint transport settings (URL, TLS, proxy) and creates a reusable forward Client.
func NewClient(cfg EndpointConfig) (*Client, error) {
	redactor := NewRedactorForEndpoint(cfg.Token, cfg.BuildToken, cfg.HTTPProxy, cfg.Address)

	wsURL, err := BuildWSURL(cfg)
	if err != nil {
		return nil, &TransportError{
			Stage:   StagePreflight,
			Message: redactor.RedactString(err.Error()),
			Err:     redactor.RedactError(err),
		}
	}

	// Include any query credentials from the parsed WS URL as well.
	redactor = NewRedactorForEndpoint(cfg.Token, cfg.BuildToken, cfg.HTTPProxy, wsURL.String())

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}

	netDial := cfg.NetDialContext
	if netDial == nil {
		netDial = (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}

	dialer := &websocket.Dialer{
		HandshakeTimeout: dialTimeout,
		NetDialContext:   netDial,
	}

	if wsURL.Scheme == "wss" {
		tlsCfg, err := BuildTLSConfig(cfg, wsURL.Host)
		if err != nil {
			return nil, &TransportError{
				Stage:    StagePreflight,
				Endpoint: RedactURL(wsURL.String()),
				Message:  redactor.RedactString(err.Error()),
				Err:      redactor.RedactError(err),
			}
		}
		dialer.TLSClientConfig = tlsCfg
	}

	if proxyStr := strings.TrimSpace(cfg.HTTPProxy); proxyStr != "" {
		proxyURL, err := url.Parse(proxyStr)
		if err != nil {
			reason := safeURLErrorReason(err)
			return nil, &TransportError{
				Stage:    StagePreflight,
				Endpoint: RedactURL(wsURL.String()),
				Message:  "invalid backend.http_proxy URL: " + reason,
				Err:      errors.New(reason),
			}
		}
		if proxyURL.Host == "" {
			return nil, &TransportError{
				Stage:    StagePreflight,
				Endpoint: RedactURL(wsURL.String()),
				Message:  "HTTP proxy URL must include host",
			}
		}
		scheme := strings.ToLower(proxyURL.Scheme)
		if scheme == "https" {
			return nil, &TransportError{
				Stage:    StagePreflight,
				Endpoint: RedactURL(wsURL.String()),
				Message:  "HTTPS proxy scheme (https://) is not supported in v0.1 (gorilla/websocket only supports http:// CONNECT proxies; wss:// targets still use TLS end-to-end through an http:// proxy)",
			}
		}
		if scheme != "http" {
			return nil, &TransportError{
				Stage:    StagePreflight,
				Endpoint: RedactURL(wsURL.String()),
				Message:  fmt.Sprintf("unsupported proxy scheme %q (v0.1 supports http:// CONNECT proxies only)", proxyURL.Scheme),
			}
		}
		dialer.Proxy = http.ProxyURL(proxyURL)
	}

	cfg.DialTimeout = dialTimeout
	return &Client{
		cfg:      cfg,
		wsURL:    wsURL,
		dialer:   dialer,
		redactor: redactor,
	}, nil
}

// EndpointURL returns the safe, credential-redacted WebSocket URL string (no userinfo, query, or fragment).
func (c *Client) EndpointURL() string {
	return RedactURL(c.wsURL.String())
}

// Redactor returns the endpoint's secret redactor.
func (c *Client) Redactor() *Redactor {
	return c.redactor
}

// Session represents a single dedicated forward WebSocket connection executing one Miaospeed task.
type Session struct {
	conn         *websocket.Conn
	endpoint     string
	idleTimeout  time.Duration
	totalEnd     time.Time
	redactor     *Redactor
	dialDuration time.Duration

	closeOnce sync.Once
	closedCh  chan struct{}
}

func earliestDeadline(candidates ...time.Time) time.Time {
	var best time.Time
	for _, t := range candidates {
		if t.IsZero() {
			continue
		}
		if best.IsZero() || t.Before(best) {
			best = t
		}
	}
	return best
}

// DialAndSubmit validates and signs req, opens a fresh WebSocket connection, and sends the JSON request frame.
//
// Cancellation & deadline invariants:
//   - Dial, upgrade, and request write all obey the earliest of ctx deadline, TotalTimeout, and stage timeout.
//   - If ctx or TotalTimeout expires before WriteMessage begins, the upgraded connection is closed without sending the request.
//   - If ctx or TotalTimeout expires while WriteMessage is blocked, the underlying connection is immediately aborted to unblock it.
//   - Never retries automatically.
func (c *Client) DialAndSubmit(ctx context.Context, req Request) (*Session, error) {
	if req.RandomSequence == "" {
		seq, err := GenerateRandomSequence()
		if err != nil {
			return nil, err
		}
		req.RandomSequence = seq
	}

	preflight := ValidateRequest(req, c.cfg.Token, c.cfg.Preflight)
	if !preflight.OK() {
		return nil, &TransportError{
			Stage:    StagePreflight,
			Endpoint: c.EndpointURL(),
			Message:  c.redactor.RedactString(preflight.Err().Error()),
			Err:      c.redactor.RedactError(preflight.Err()),
		}
	}

	wireBytes, _, err := MarshalWireRequest(req, c.cfg.Token, c.cfg.BuildToken, c.cfg.MarshalOptions)
	if err != nil {
		return nil, &TransportError{
			Stage:    StagePreflight,
			Endpoint: c.EndpointURL(),
			Message:  c.redactor.RedactString(err.Error()),
			Err:      c.redactor.RedactError(err),
		}
	}

	// Enforce earliest deadline across parent ctx and TotalTimeout from the very start.
	runCtx := ctx
	var cancelRun context.CancelFunc
	var totalEnd time.Time
	if c.cfg.TotalTimeout > 0 {
		totalEnd = time.Now().Add(c.cfg.TotalTimeout)
		runCtx, cancelRun = context.WithDeadline(ctx, totalEnd)
		defer cancelRun()
	}

	if err := runCtx.Err(); err != nil {
		return nil, c.classifyPreOrDuringDialCancel(ctx, totalEnd, StageDialing, err)
	}

	dialCtx := runCtx
	var cancelDial context.CancelFunc
	if c.cfg.DialTimeout > 0 {
		dialEnd := earliestDeadline(time.Now().Add(c.cfg.DialTimeout), totalEnd)
		dialCtx, cancelDial = context.WithDeadline(runCtx, dialEnd)
		defer cancelDial()
	}

	// Track connections established during DialContext so cancellation or TotalTimeout
	// immediately aborts a blocked HTTP 101 Upgrade read (gorilla/websocket does not watch
	// ctx.Done() after setting the initial conn deadline). Detach cleanly before handing off.
	dialer := *c.dialer
	baseNetDial := dialer.NetDialContext
	var (
		hsMu        sync.Mutex
		hsConns     []net.Conn
		hsCompleted bool
	)
	dialer.NetDialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
		nc, err := baseNetDial(dctx, network, addr)
		if err != nil {
			return nil, err
		}
		hsMu.Lock()
		if hsCompleted || runCtx.Err() != nil {
			hsMu.Unlock()
			_ = nc.Close()
			if runCtx.Err() != nil {
				return nil, runCtx.Err()
			}
			return nil, context.Canceled
		}
		hsConns = append(hsConns, nc)
		hsMu.Unlock()
		return nc, nil
	}

	stopHSWatch := make(chan struct{})
	hsWatchDone := make(chan struct{})
	go func() {
		defer close(hsWatchDone)
		select {
		case <-runCtx.Done():
			hsMu.Lock()
			if !hsCompleted {
				for _, nc := range hsConns {
					_ = nc.Close()
				}
			}
			hsMu.Unlock()
		case <-stopHSWatch:
		}
	}()

	dialStart := time.Now()
	conn, resp, err := dialer.DialContext(dialCtx, c.wsURL.String(), c.cfg.Headers)
	dialDuration := time.Since(dialStart)

	hsMu.Lock()
	hsCompleted = true
	hsMu.Unlock()
	close(stopHSWatch)
	<-hsWatchDone

	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !totalEnd.IsZero() && (errors.Is(runCtx.Err(), context.DeadlineExceeded) || !time.Now().Before(totalEnd)) {
			return nil, &TransportError{
				Stage:    StageDialing,
				Endpoint: c.EndpointURL(),
				Message:  "total task deadline exceeded during dial/handshake",
				Err:      context.DeadlineExceeded,
			}
		}
		httpStatus := 0
		stage := StageDialing
		if resp != nil {
			httpStatus = resp.StatusCode
			stage = StageWSUpgrade
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		return nil, &TransportError{
			Stage:      stage,
			HTTPStatus: httpStatus,
			Endpoint:   c.EndpointURL(),
			Message:    c.redactor.RedactString(err.Error()),
			Err:        c.redactor.RedactError(err),
		}
	}

	// Guard right after upgrade: if cancelled or total deadline expired during handshake,
	// close immediately WITHOUT writing/submitting the request!
	if err := runCtx.Err(); err != nil {
		_ = conn.Close()
		return nil, c.classifyPreOrDuringDialCancel(ctx, totalEnd, StageRequestSend, err)
	}

	sess := &Session{
		conn:         conn,
		endpoint:     c.EndpointURL(),
		idleTimeout:  c.cfg.IdleTimeout,
		totalEnd:     totalEnd,
		redactor:     c.redactor,
		dialDuration: dialDuration,
		closedCh:     make(chan struct{}),
	}

	var ctxDL time.Time
	if dl, ok := runCtx.Deadline(); ok {
		ctxDL = dl
	}
	writeDeadline := earliestDeadline(time.Now().Add(c.cfg.WriteTimeout), ctxDL, totalEnd)
	_ = conn.SetWriteDeadline(writeDeadline)

	// Watch runCtx during WriteMessage so cancellation or TotalTimeout immediately aborts a blocked TCP write.
	stopWriteWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-runCtx.Done():
			sess.abort()
		case <-stopWriteWatch:
		case <-sess.closedCh:
		}
	}()

	writeErr := conn.WriteMessage(websocket.TextMessage, wireBytes)
	close(stopWriteWatch)
	<-watchDone

	if writeErr != nil {
		sess.abort()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !totalEnd.IsZero() && (errors.Is(runCtx.Err(), context.DeadlineExceeded) || !time.Now().Before(totalEnd)) {
			return nil, &TransportError{
				Stage:    StageRequestSend,
				Endpoint: sess.endpoint,
				Message:  "total task deadline exceeded while sending request (remote state unknown)",
				Err:      context.DeadlineExceeded,
			}
		}
		return nil, &TransportError{
			Stage:    StageRequestSend,
			Endpoint: sess.endpoint,
			Message:  c.redactor.RedactString(writeErr.Error()),
			Err:      c.redactor.RedactError(writeErr),
		}
	}

	return sess, nil
}

func (c *Client) classifyPreOrDuringDialCancel(parentCtx context.Context, totalEnd time.Time, stage ConnectionStage, err error) error {
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if !totalEnd.IsZero() && errors.Is(err, context.DeadlineExceeded) {
		return &TransportError{
			Stage:    stage,
			Endpoint: c.EndpointURL(),
			Message:  "total task deadline exceeded",
			Err:      context.DeadlineExceeded,
		}
	}
	return &TransportError{
		Stage:    stage,
		Endpoint: c.EndpointURL(),
		Message:  c.redactor.RedactString(err.Error()),
		Err:      c.redactor.RedactError(err),
	}
}

// DialDuration returns the WebSocket TCP/TLS/upgrade handshake latency (not node RTT).
func (s *Session) DialDuration() time.Duration {
	return s.dialDuration
}

// ReadFrame blocks until the next Miaospeed response frame arrives, the context is cancelled,
// or an idle/total timeout or transport disconnect occurs.
func (s *Session) ReadFrame(ctx context.Context) (ParsedFrame, error) {
	if err := ctx.Err(); err != nil {
		s.abort()
		return ParsedFrame{}, err
	}
	if !s.totalEnd.IsZero() && !time.Now().Before(s.totalEnd) {
		s.abort()
		return ParsedFrame{}, &TransportError{
			Stage:    StageStreaming,
			Endpoint: s.endpoint,
			Message:  "total task deadline exceeded",
			Err:      context.DeadlineExceeded,
		}
	}

	// Watch ctx cancellation so an in-flight ReadMessage unblocks immediately via abort().
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			s.abort()
		case <-stopWatch:
		case <-s.closedCh:
		}
	}()

	var ctxDL time.Time
	if dl, ok := ctx.Deadline(); ok {
		ctxDL = dl
	}
	deadline := earliestDeadline(time.Now().Add(s.idleTimeout), ctxDL, s.totalEnd)
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		close(stopWatch)
		<-watchDone
		if ctx.Err() != nil {
			return ParsedFrame{}, ctx.Err()
		}
		return ParsedFrame{}, &TransportError{
			Stage:    StageStreaming,
			Endpoint: s.endpoint,
			Message:  s.redactor.RedactString(err.Error()),
			Err:      s.redactor.RedactError(err),
		}
	}

	msgType, raw, err := s.conn.ReadMessage()
	close(stopWatch)
	<-watchDone

	if err != nil {
		if ctx.Err() != nil {
			return ParsedFrame{}, ctx.Err()
		}
		if !s.totalEnd.IsZero() && !time.Now().Before(s.totalEnd) {
			return ParsedFrame{}, &TransportError{
				Stage:    StageStreaming,
				Endpoint: s.endpoint,
				Message:  "total task deadline exceeded",
				Err:      context.DeadlineExceeded,
			}
		}
		return ParsedFrame{}, &TransportError{
			Stage:    StageStreaming,
			Endpoint: s.endpoint,
			Message:  s.redactor.RedactString(err.Error()),
			Err:      s.redactor.RedactError(err),
		}
	}
	if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
		return ParsedFrame{Kind: FrameUnknown}, nil
	}

	frame, err := ParseResponseFrame(raw)
	if err != nil {
		return ParsedFrame{}, &TransportError{
			Stage:    StageStreaming,
			Endpoint: s.endpoint,
			Message:  s.redactor.RedactString(err.Error()),
			Err:      cErrRedact(s.redactor, err),
		}
	}
	return frame, nil
}

func cErrRedact(r *Redactor, err error) error {
	if r == nil {
		return err
	}
	return r.RedactError(err)
}

// abort closes the underlying socket immediately without sending a WebSocket close control frame,
// ensuring concurrency-safe instantaneous unblocking of an in-flight WriteMessage or ReadMessage.
func (s *Session) abort() {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		if s.conn != nil {
			_ = s.conn.Close()
		}
	})
}

// Close closes the underlying WebSocket connection and releases resources.
// Closing the connection triggers Miaospeed's server-side cleanup of queued items,
// though the protocol provides no per-task remote stop acknowledgement.
func (s *Session) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		close(s.closedCh)
		if s.conn != nil {
			_ = s.conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
				time.Now().Add(200*time.Millisecond),
			)
			closeErr = s.conn.Close()
		}
	})
	return closeErr
}
