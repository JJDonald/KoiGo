package importer

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/config"
)

// SubStoreAdapter is a replaceable read-only provider interface for pre-authorized Sub-Store
// resources (T08). Implementations MUST only perform on-demand reads of admin-configured resource
// aliases and MUST never mutate Sub-Store state, trigger syncs, or expose raw secrets in errors.
type SubStoreAdapter interface {
	FetchResource(ctx context.Context, principal *access.Principal, resourceID string) ([]byte, error)
}

type subStoreResource struct {
	id                string
	targetURL         string
	allowedPrincipals map[string]struct{}
}

// HTTPSubStoreAdapter is the default read-only HTTP GET adapter for an admin-trusted Sub-Store instance.
type HTTPSubStoreAdapter struct {
	client     *http.Client
	timeout    time.Duration
	maxBytes   int64
	authHeader string
	authValue  string
	resources  map[string]subStoreResource
}

// NewHTTPSubStoreAdapter validates admin Sub-Store settings and constructs a read-only GET adapter.
func NewHTTPSubStoreAdapter(cfg config.SubStoreConfig, authToken string, testExtraRootCAs *x509.CertPool) (*HTTPSubStoreAdapter, error) {
	baseRaw := strings.TrimSpace(cfg.BaseURL)
	if baseRaw == "" {
		return nil, errors.New("importer: substore.base_url is required when substore is enabled")
	}
	baseURL, err := url.Parse(baseRaw)
	if err != nil {
		return nil, fmt.Errorf("importer: invalid substore.base_url: %w", err)
	}
	if baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return nil, errors.New("importer: substore.base_url must not contain credentials, query, or fragment")
	}
	if !isAllowedSubStoreBaseURL(baseURL) {
		return nil, errors.New("importer: substore.base_url must use https:// (or loopback http:// for local trusted service)")
	}

	timeout := DefaultFetchTimeout
	if strings.TrimSpace(cfg.Timeout) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(cfg.Timeout))
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("importer: invalid substore.timeout %q", cfg.Timeout)
		}
		timeout = d
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}

	resources := make(map[string]subStoreResource, len(cfg.Resources))
	for i, rc := range cfg.Resources {
		rid := strings.TrimSpace(rc.ID)
		if rid == "" || strings.ContainsAny(rid, "/\\ \t\r\n?#@") {
			return nil, fmt.Errorf("importer: substore.resources[%d].id %q is invalid", i, rc.ID)
		}
		if _, dup := resources[rid]; dup {
			return nil, fmt.Errorf("importer: duplicate substore resource id %q", rid)
		}
		targetURL, err := joinSubStoreResourceURL(baseURL, rc.Path)
		if err != nil {
			return nil, fmt.Errorf("importer: substore.resources[%d] (%q): %w", i, rid, err)
		}
		allowed := make(map[string]struct{}, len(rc.AllowedPrincipals))
		for _, pid := range rc.AllowedPrincipals {
			if pid = strings.TrimSpace(pid); pid != "" {
				allowed[pid] = struct{}{}
			}
		}
		resources[rid] = subStoreResource{
			id:                rid,
			targetURL:         targetURL,
			allowedPrincipals: allowed,
		}
	}

	tlsCfg, err := buildTLSConfig(cfg.CACertPath, testExtraRootCAs)
	if err != nil {
		return nil, fmt.Errorf("importer: substore TLS config: %w", err)
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never proxy through caller or env proxies.
		TLSClientConfig:       tlsCfg,
		DisableCompression:    true, // Explicitly bound decompressed bytes.
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errRedirectBlocked
		},
	}

	authHeader, authValue := buildSubStoreAuthHeader(cfg.AuthHeaderName, cfg.AuthScheme, authToken)

	return &HTTPSubStoreAdapter{
		client:     client,
		timeout:    timeout,
		maxBytes:   maxBytes,
		authHeader: authHeader,
		authValue:  authValue,
		resources:  resources,
	}, nil
}

// FetchResource verifies principal & alias authorization and executes a read-only GET on demand.
func (a *HTTPSubStoreAdapter) FetchResource(ctx context.Context, principal *access.Principal, resourceID string) ([]byte, error) {
	rid := strings.TrimSpace(resourceID)
	if rid == "" || strings.ContainsAny(rid, "/\\ \t\r\n?#@") {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "substore_resource_forbidden",
			Message:    "requested substore resource alias is not authorized",
		}
	}
	res, ok := a.resources[rid]
	if !ok || principal == nil || !principal.CanUseSubStoreResource(rid) {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "substore_resource_forbidden",
			Message:    "requested substore resource alias is not authorized",
		}
	}
	if len(res.allowedPrincipals) > 0 {
		if _, permitted := res.allowedPrincipals[principal.ID]; !permitted {
			return nil, &api.ImportError{
				HTTPStatus: http.StatusForbidden,
				Code:       "substore_resource_forbidden",
				Message:    "requested substore resource alias is not authorized",
			}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	// Strictly read-only HTTP GET to the admin-preconfigured URL; callers cannot inject paths or params.
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, res.targetURL, nil)
	if err != nil {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "substore_fetch_failed",
			Message:    "failed to construct substore request",
		}
	}
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", "KoiGo-SubStore-Reader/0.2")
	if a.authHeader != "" && a.authValue != "" {
		req.Header.Set(a.authHeader, a.authValue)
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, classifySubStoreFetchError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "substore_fetch_failed",
			Message:    "substore upstream returned non-200 status",
		}
	}

	return readBoundedBody(resp, a.maxBytes)
}

func classifySubStoreFetchError(err error) error {
	var ie *api.ImportError
	if errors.As(err, &ie) {
		return ie
	}
	if errors.Is(err, errRedirectBlocked) {
		return &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "substore_redirect_blocked",
			Message:    "redirects are not permitted for substore reads",
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "substore_timeout",
			Message:    "substore request timed out",
		}
	}
	return &api.ImportError{
		HTTPStatus: http.StatusBadGateway,
		Code:       "substore_fetch_failed",
		Message:    "failed to read resource from substore",
	}
}

func isAllowedSubStoreBaseURL(u *url.URL) bool {
	if u == nil || strings.TrimSpace(u.Hostname()) == "" {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	if strings.EqualFold(u.Scheme, "http") {
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if host == "localhost" {
			return true
		}
		if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
			return true
		}
	}
	return false
}

func joinSubStoreResourceURL(base *url.URL, rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || !strings.HasPrefix(p, "/") || strings.Contains(p, "://") || strings.ContainsAny(p, " \t\r\n") {
		return "", errors.New("resource path must start with '/' and not contain scheme or whitespace")
	}
	pathPart := p
	queryPart := ""
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		pathPart = p[:idx]
		queryPart = p[idx+1:]
	}
	if strings.Contains(pathPart, "..") || strings.Contains(pathPart, "\\") {
		return "", errors.New("resource path must not contain traversal segments")
	}
	u := *base
	basePath := strings.TrimSuffix(u.Path, "/")
	u.Path = basePath + pathPart
	u.RawPath = ""
	u.RawQuery = queryPart
	u.Fragment = ""
	return u.String(), nil
}

func buildSubStoreAuthHeader(headerName, scheme, token string) (string, string) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return "", ""
	}
	hdr := strings.TrimSpace(headerName)
	if hdr == "" {
		hdr = "Authorization"
	}
	sch := strings.TrimSpace(scheme)
	if strings.EqualFold(sch, "none") {
		return hdr, tok
	}
	if sch != "" {
		return hdr, sch + " " + tok
	}
	if strings.EqualFold(hdr, "Authorization") {
		return hdr, "Bearer " + tok
	}
	return hdr, tok
}
