package importer

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

const (
	DefaultFetchTimeout = 10 * time.Second
	DefaultMaxBodyBytes = 2 << 20 // 2 MiB decompressed
	DefaultMaxNodes     = 200
	maxRedirectHops     = 3
)

var (
	errRedirectBlocked = errors.New("redirects are disabled")
	errNonPublicTarget = errors.New("resolved target IP is not a permitted public address")
)

type hostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type approvedPrefix struct {
	scheme string
	host   string // lowercase hostname[:port]
	path   string
}

// Service implements api.SourceImporter for P1 T07 (restricted HTTPS subscription import),
// unified node policy validation, and P1 T08 (optional Sub-Store adapter).
type Service struct {
	nodePolicy NodePolicy

	subEnabled        bool
	subApprovedHosts  map[string]struct{}
	subApprovedPrefix []approvedPrefix
	subTimeout        time.Duration
	subMaxBytes       int64
	subMaxNodes       int
	subAllowRedirects bool
	subClient         *http.Client

	subStore         SubStoreAdapter
	subStoreMaxNodes int

	resolver             hostResolver
	allowLoopbackForTest bool
}

// Options configures Service construction from resolved startup config.
type Options struct {
	Subscription          config.SubscriptionImportConfig
	SubStore              config.SubStoreConfig
	SubStoreAuthToken     string
	CustomSubStoreAdapter SubStoreAdapter

	// Test-only hooks (never configurable via YAML).
	testResolver     hostResolver
	testExtraRootCAs *x509.CertPool
	testAllowLoop    bool
}

// New constructs a validated importer Service.
func New(opts Options) (*Service, error) {
	sub := opts.Subscription
	timeout := DefaultFetchTimeout
	if strings.TrimSpace(sub.Timeout) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(sub.Timeout))
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("importer: invalid subscription_import.timeout %q", sub.Timeout)
		}
		timeout = d
	}
	maxBytes := sub.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	maxNodes := sub.MaxNodes
	if maxNodes <= 0 || maxNodes > DefaultMaxNodes {
		maxNodes = DefaultMaxNodes
	}

	approvedHosts := make(map[string]struct{}, len(sub.ApprovedHosts))
	for _, h := range sub.ApprovedHosts {
		norm := normalizeApprovedHost(h)
		if norm != "" {
			approvedHosts[norm] = struct{}{}
		}
	}
	approvedPrefixes := make([]approvedPrefix, 0, len(sub.ApprovedURLPrefixes))
	for _, rawP := range sub.ApprovedURLPrefixes {
		ap, err := parseApprovedPrefix(rawP)
		if err != nil {
			return nil, fmt.Errorf("importer: invalid approved_url_prefixes entry: %w", err)
		}
		approvedPrefixes = append(approvedPrefixes, ap)
	}

	tlsCfg, err := buildTLSConfig(sub.CACertPath, opts.testExtraRootCAs)
	if err != nil {
		return nil, fmt.Errorf("importer: subscription TLS config: %w", err)
	}

	res := opts.testResolver
	if res == nil {
		res = net.DefaultResolver
	}

	svc := &Service{
		nodePolicy:           NewNodePolicy(sub.AllowedNodeDomainSuffixes),
		subEnabled:           sub.Enabled,
		subApprovedHosts:     approvedHosts,
		subApprovedPrefix:    approvedPrefixes,
		subTimeout:           timeout,
		subMaxBytes:          maxBytes,
		subMaxNodes:          maxNodes,
		subAllowRedirects:    sub.AllowRedirects,
		subStoreMaxNodes:     DefaultMaxNodes,
		resolver:             res,
		allowLoopbackForTest: opts.testAllowLoop,
	}

	if opts.CustomSubStoreAdapter != nil {
		svc.subStore = opts.CustomSubStoreAdapter
		if opts.SubStore.MaxNodes > 0 && opts.SubStore.MaxNodes < svc.subStoreMaxNodes {
			svc.subStoreMaxNodes = opts.SubStore.MaxNodes
		}
	} else if opts.SubStore.Enabled {
		ssAdapter, err := NewHTTPSubStoreAdapter(opts.SubStore, opts.SubStoreAuthToken, opts.testExtraRootCAs)
		if err != nil {
			return nil, err
		}
		svc.subStore = ssAdapter
		if opts.SubStore.MaxNodes > 0 && opts.SubStore.MaxNodes < svc.subStoreMaxNodes {
			svc.subStoreMaxNodes = opts.SubStore.MaxNodes
		}
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never honor proxy env vars or external proxies.
		TLSClientConfig:       tlsCfg,
		DisableCompression:    true, // Explicitly bound decompressed bytes ourselves.
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext:           svc.safeDialContext,
	}
	svc.subClient = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !svc.subAllowRedirects {
				return errRedirectBlocked
			}
			if len(via) >= maxRedirectHops {
				return errRedirectBlocked
			}
			// Re-validate redirect target against HTTPS + admin/principal allowlists!
			principal, _ := req.Context().Value(principalCtxKey{}).(*access.Principal)
			if err := svc.authorizeSubscriptionURL(principal, req.URL); err != nil {
				return err
			}
			return nil
		},
	}

	return svc, nil
}

type principalCtxKey struct{}

// ValidateInlineNode enforces the unified T07 node policy on P0 inline Clash YAML payloads.
func (s *Service) ValidateInlineNode(payload string) error {
	return s.nodePolicy.ValidateNodeYAML(payload)
}

// ImportSubStoreSnapshot fetches a pre-authorized Sub-Store resource alias ONCE and synchronously
// extracts validated nodes AND validated subscription DNS metadata from that single bounded body.
func (s *Service) ImportSubStoreSnapshot(ctx context.Context, principal *access.Principal, resourceID string, principalMaxNodes int) (ImportedSnapshot, error) {
	if s.subStore == nil {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "substore_disabled",
			Message:    "substore adapter is not enabled",
		}
	}
	body, err := s.subStore.FetchResource(ctx, principal, resourceID)
	if err != nil {
		var ie *api.ImportError
		if errors.As(err, &ie) {
			return ImportedSnapshot{}, ie
		}
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "substore_fetch_failed",
			Message:    "failed to read resource from substore",
		}
	}
	effectiveMax := s.subStoreMaxNodes
	if principalMaxNodes > 0 && principalMaxNodes < effectiveMax {
		effectiveMax = principalMaxNodes
	}
	nodes, err := s.parseAndValidateNodes(body, effectiveMax)
	if err != nil {
		return ImportedSnapshot{}, err
	}
	dnsServers, dnsStatus, dnsReason := ExtractSafeSubscriptionDNS(body)
	return ImportedSnapshot{
		Nodes: nodes,
		DNS: SubscriptionDNS{
			Servers: dnsServers,
			Status:  dnsStatus,
			Reason:  dnsReason,
		},
	}, nil
}

// ImportSubStore fetches a pre-authorized Sub-Store resource alias on demand (read-only)
// and validates every resulting node through the unified T07 node filter and capacity caps (T08).
func (s *Service) ImportSubStore(ctx context.Context, principal *access.Principal, resourceID string, principalMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := s.ImportSubStoreSnapshot(ctx, principal, resourceID, principalMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

// ImportSubscriptionSnapshot fetches a restricted HTTPS Clash subscription ONCE and synchronously
// extracts validated nodes AND validated subscription DNS metadata from that single bounded response.
// All failures return safe *api.ImportError values without leaking URLs, bodies, or secrets.
func (s *Service) ImportSubscriptionSnapshot(ctx context.Context, principal *access.Principal, rawURL string, principalMaxNodes int) (ImportedSnapshot, error) {
	if !s.subEnabled {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subscription_import_disabled",
			Message:    "subscription import is not enabled",
		}
	}
	if principal == nil || !principal.AllowSubscriptionImport {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subscription_import_forbidden",
			Message:    "principal is not authorized for subscription import",
		}
	}

	u, err := parseStrictHTTPSURL(rawURL)
	if err != nil {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_subscription_url",
			Message:    "subscription URL must be a valid HTTPS URL without credentials",
		}
	}
	if err := s.authorizeSubscriptionURL(principal, u); err != nil {
		return ImportedSnapshot{}, err
	}

	reqCtx, cancel := context.WithTimeout(context.WithValue(ctx, principalCtxKey{}, principal), s.subTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_subscription_url",
			Message:    "failed to construct subscription request",
		}
	}
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", "KoiGo-Restricted-Importer/0.2")

	resp, err := s.subClient.Do(req)
	if err != nil {
		return ImportedSnapshot{}, classifyFetchError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "subscription_fetch_failed",
			Message:    "subscription upstream returned non-200 status",
		}
	}

	body, err := readBoundedBody(resp, s.subMaxBytes)
	if err != nil {
		return ImportedSnapshot{}, err
	}

	effectiveMax := s.subMaxNodes
	if principalMaxNodes > 0 && principalMaxNodes < effectiveMax {
		effectiveMax = principalMaxNodes
	}
	nodes, err := s.parseAndValidateNodes(body, effectiveMax)
	if err != nil {
		return ImportedSnapshot{}, err
	}
	dnsServers, dnsStatus, dnsReason := ExtractSafeSubscriptionDNS(body)
	return ImportedSnapshot{
		Nodes: nodes,
		DNS: SubscriptionDNS{
			Servers: dnsServers,
			Status:  dnsStatus,
			Reason:  dnsReason,
		},
	}, nil
}

// ImportSubscription fetches and validates a restricted HTTPS Clash subscription (T07).
// All failures return safe *api.ImportError values without leaking URLs, bodies, or secrets.
func (s *Service) ImportSubscription(ctx context.Context, principal *access.Principal, rawURL string, principalMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := s.ImportSubscriptionSnapshot(ctx, principal, rawURL, principalMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

func (s *Service) parseAndValidateNodes(body []byte, maxNodes int) ([]miaospeed.RequestNode, error) {
	nodes, err := config.ParseNodes(body)
	if err != nil {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "unsupported_node_format",
			Message:    "imported document is not a supported Clash node list",
		}
	}
	if len(nodes) == 0 {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "empty_node_list",
			Message:    "imported source contained zero nodes",
		}
	}
	if maxNodes <= 0 || maxNodes > DefaultMaxNodes {
		maxNodes = DefaultMaxNodes
	}
	if len(nodes) > maxNodes {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "node_count_exceeded",
			Message:    "imported node count exceeds permitted limit",
		}
	}

	// Whole-request validation: if any single node violates policy, reject the entire request.
	for _, n := range nodes {
		if err := s.nodePolicy.ValidateNodeYAML(n.Payload); err != nil {
			return nil, err
		}
	}
	return nodes, nil
}

func (s *Service) authorizeSubscriptionURL(principal *access.Principal, u *url.URL) error {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || strings.TrimSpace(u.Hostname()) == "" {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_subscription_url",
			Message:    "subscription URL must use HTTPS without embedded credentials",
		}
	}
	// Admin allowlist must explicitly approve the source (fail closed when empty).
	if !s.matchesAdminSource(u) {
		return &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subscription_source_forbidden",
			Message:    "subscription source is not on admin allowlist",
		}
	}
	// If principal specifies AllowedSubscriptionSources, URL must also match principal's allowlist.
	if principal != nil && len(principal.AllowedSubscriptionSources) > 0 {
		if !matchesPrincipalSources(u, principal.AllowedSubscriptionSources) {
			return &api.ImportError{
				HTTPStatus: http.StatusForbidden,
				Code:       "subscription_source_forbidden",
				Message:    "subscription source is not authorized for principal",
			}
		}
	}
	return nil
}

func (s *Service) matchesAdminSource(u *url.URL) bool {
	if len(s.subApprovedHosts) == 0 && len(s.subApprovedPrefix) == 0 {
		return false
	}
	hostOnly := strings.ToLower(u.Hostname())
	hostPort := strings.ToLower(u.Host)
	if _, ok := s.subApprovedHosts[hostOnly]; ok {
		return true
	}
	if _, ok := s.subApprovedHosts[hostPort]; ok {
		return true
	}
	for _, ap := range s.subApprovedPrefix {
		if matchApprovedPrefix(u, ap) {
			return true
		}
	}
	return false
}

func matchesPrincipalSources(u *url.URL, sources []string) bool {
	hostOnly := strings.ToLower(u.Hostname())
	hostPort := strings.ToLower(u.Host)
	for _, raw := range sources {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			ap, err := parseApprovedPrefix(raw)
			if err == nil && matchApprovedPrefix(u, ap) {
				return true
			}
			continue
		}
		norm := normalizeApprovedHost(raw)
		if norm == hostOnly || norm == hostPort {
			return true
		}
	}
	return false
}

func (s *Service) safeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{
		Timeout:   s.subTimeout,
		KeepAlive: 30 * time.Second,
	}

	var targetIPs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		if !s.isAllowedDialIP(literal) {
			return nil, errNonPublicTarget
		}
		targetIPs = []netip.Addr{literal.Unmap()}
	} else {
		ips, err := s.resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errNonPublicTarget
		}
		// Require EVERY resolved IP to satisfy the public IP policy before dialing any of them.
		targetIPs = make([]netip.Addr, 0, len(ips))
		for _, ipAddr := range ips {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok || !s.isAllowedDialIP(addr) {
				return nil, errNonPublicTarget
			}
			targetIPs = append(targetIPs, addr.Unmap())
		}
	}

	// Dial resolved IP literals directly to eliminate DNS-rebinding TOCTOU.
	var lastErr error
	for _, ip := range targetIPs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			lastErr = err
			continue
		}
		// Final verification on actual connected RemoteAddr.
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			if actual, ok := netip.AddrFromSlice(tcpAddr.IP); !ok || !s.isAllowedDialIP(actual) {
				_ = conn.Close()
				return nil, errNonPublicTarget
			}
		}
		return conn, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errNonPublicTarget
}

func (s *Service) isAllowedDialIP(addr netip.Addr) bool {
	if s.allowLoopbackForTest && addr.Unmap().IsLoopback() {
		return true
	}
	return IsPublicUnicastIP(addr)
}

func readBoundedBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	// Cap raw wire bytes generously above maxBytes while strictly capping decompressed output.
	wireCap := maxBytes*2 + 4096
	wireReader := io.LimitReader(resp.Body, wireCap)

	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	var reader io.Reader = wireReader
	switch ce {
	case "", "identity":
		// plain body
	case "gzip":
		gr, err := gzip.NewReader(wireReader)
		if err != nil {
			return nil, &api.ImportError{
				HTTPStatus: http.StatusBadGateway,
				Code:       "import_decompress_failed",
				Message:    "failed to decompress imported payload",
			}
		}
		defer gr.Close()
		reader = gr
	default:
		return nil, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "unsupported_content_encoding",
			Message:    "upstream used unsupported content encoding",
		}
	}

	data, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "import_read_failed",
			Message:    "failed to read imported payload",
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "import_payload_too_large",
			Message:    "imported decompressed payload exceeds size limit",
		}
	}
	return data, nil
}

func classifyFetchError(err error) error {
	var ie *api.ImportError
	if errors.As(err, &ie) {
		return ie
	}
	if errors.Is(err, errRedirectBlocked) {
		return &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "import_redirect_blocked",
			Message:    "redirects are not permitted for subscription import",
		}
	}
	if errors.Is(err, errNonPublicTarget) {
		return &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "forbidden_subscription_target",
			Message:    "subscription host resolved to a non-public IP address",
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "import_timeout",
			Message:    "subscription fetch timed out",
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "import_timeout",
			Message:    "subscription fetch timed out",
		}
	}
	return &api.ImportError{
		HTTPStatus: http.StatusBadGateway,
		Code:       "subscription_fetch_failed",
		Message:    "failed to fetch subscription from upstream",
	}
}

func parseStrictHTTPSURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\t ") {
		return nil, errors.New("empty or malformed URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("invalid scheme, credentials, or host")
	}
	return u, nil
}

func normalizeApprovedHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func parseApprovedPrefix(raw string) (approvedPrefix, error) {
	u, err := parseStrictHTTPSURL(raw)
	if err != nil {
		return approvedPrefix{}, err
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return approvedPrefix{
		scheme: "https",
		host:   strings.ToLower(u.Host),
		path:   p,
	}, nil
}

func matchApprovedPrefix(u *url.URL, ap approvedPrefix) bool {
	if !strings.EqualFold(u.Scheme, ap.scheme) {
		return false
	}
	if strings.ToLower(u.Host) != ap.host {
		return false
	}
	gotPath := u.EscapedPath()
	if gotPath == "" {
		gotPath = "/"
	}
	if ap.path == "/" {
		return true
	}
	if strings.HasSuffix(ap.path, "/") {
		return strings.HasPrefix(gotPath, ap.path)
	}
	return gotPath == ap.path || strings.HasPrefix(gotPath, ap.path+"/")
}

func buildTLSConfig(caCertPath string, extra *x509.CertPool) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(caCertPath) == "" && extra == nil {
		return cfg, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if extra != nil {
		// When running tests with httptest.NewTLSServer, use the test server's cert pool directly.
		pool = extra
	}
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_path: %w", err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("ca_cert_path contained no valid PEM certificates")
		}
	}
	cfg.RootCAs = pool
	return cfg, nil
}
