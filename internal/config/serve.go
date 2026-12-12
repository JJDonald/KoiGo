package config

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/health"
	"github.com/JJDonald/KoiGo/internal/management"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"github.com/JJDonald/KoiGo/internal/scheduler"
	"github.com/JJDonald/KoiGo/internal/store"
	"gopkg.in/yaml.v3"
)

const (
	DefaultServeListen        = "127.0.0.1:8787"
	DefaultMaxRequestBodySize = 1 << 20 // 1 MiB
	DefaultSSEHeartbeat       = 15 * time.Second
	DefaultSSEWriteTimeout    = 10 * time.Second
	DefaultSSEBufferSize      = 32
)

// ServeFileConfig is the admin-provided private startup configuration for `koigo serve`.
type ServeFileConfig struct {
	Listen              string                   `yaml:"listen" json:"listen"`
	DBPath              string                   `yaml:"db_path" json:"db_path"`
	HMACSecretEnv       string                   `yaml:"hmac_secret_env" json:"hmac_secret_env"`
	GlobalConcurrency   int                      `yaml:"global_concurrency" json:"global_concurrency"`
	MaxRequestBodyBytes int64                    `yaml:"max_request_body_bytes" json:"max_request_body_bytes"`
	SSEHeartbeat        string                   `yaml:"sse_heartbeat_interval" json:"sse_heartbeat_interval"`
	SSEWriteTimeout     string                   `yaml:"sse_write_timeout" json:"sse_write_timeout"`
	SSEBufferSize       int                      `yaml:"sse_buffer_size" json:"sse_buffer_size"`
	HealthCheck         HealthCheckConfig        `yaml:"health_check" json:"health_check"`
	Principals          []access.PrincipalConfig `yaml:"principals" json:"principals"`
	Backends            []ServeBackendConfig     `yaml:"backends" json:"backends"`
	SubscriptionImport  SubscriptionImportConfig `yaml:"subscription_import" json:"subscription_import"`
	SubStore            SubStoreConfig           `yaml:"substore" json:"substore"`
	Management          ManagementConfig         `yaml:"management" json:"management"`
	Telegram            TelegramConfig           `yaml:"telegram" json:"telegram"`
}

// ManagementConfig configures the optional M08 loopback-only single-subject portal grant listener
// (disabled by default; never shares task API Bearer tokens or mounts routes on the task listener).
type ManagementConfig struct {
	Enabled      bool                      `yaml:"enabled" json:"enabled"`
	Listen       string                    `yaml:"listen" json:"listen"`
	DBPath       string                    `yaml:"db_path" json:"db_path"`
	DataKeyEnv   string                    `yaml:"data_key_env" json:"data_key_env"`
	IndexKeyEnv  string                    `yaml:"index_key_env" json:"index_key_env"`
	MaxBodyBytes int64                     `yaml:"max_body_bytes" json:"max_body_bytes"`
	Callers      []management.CallerConfig `yaml:"callers" json:"callers"`
}

// ResolvedManagementConfig holds validated runtime values for the M08 management listener.
type ResolvedManagementConfig struct {
	Enabled      bool
	Listen       string
	DBPath       string
	Keys         *store.CryptoKeyRing
	Authorizer   *management.Authorizer
	MaxBodyBytes int64
	CallerCount  int
}

// HealthCheckConfig configures optional T06 limited WebSocket handshake probing (disabled by default).
type HealthCheckConfig struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Interval         string `yaml:"interval" json:"interval"`
	Timeout          string `yaml:"timeout" json:"timeout"`
	FailureThreshold int    `yaml:"failure_threshold" json:"failure_threshold"`
	SuccessThreshold int    `yaml:"success_threshold" json:"success_threshold"`
}

// ServeBackendConfig defines one admin-managed forward Miaospeed backend for `koigo serve`.
type ServeBackendConfig struct {
	ID                   string    `yaml:"id" json:"id"`
	Name                 string    `yaml:"name" json:"name"`
	Enabled              *bool     `yaml:"enabled" json:"enabled"`
	AllowedModes         []string  `yaml:"allowed_modes" json:"allowed_modes"`
	APIVersion           *int      `yaml:"api_version" json:"api_version"`
	Invoker              string    `yaml:"invoker" json:"invoker"`
	Address              string    `yaml:"address" json:"address"`
	Path                 string    `yaml:"path" json:"path"`
	TLS                  *bool     `yaml:"tls" json:"tls"`
	ServerName           string    `yaml:"server_name" json:"server_name"`
	CACertPath           string    `yaml:"ca_cert_path" json:"ca_cert_path"`
	ClientCertPath       string    `yaml:"client_cert_path" json:"client_cert_path"`
	ClientKeyPath        string    `yaml:"client_key_path" json:"client_key_path"`
	InsecureSkipVerify   bool      `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
	HTTPProxy            string    `yaml:"http_proxy" json:"http_proxy"`
	HTTPProxyEnv         string    `yaml:"http_proxy_env" json:"http_proxy_env"`
	Token                string    `yaml:"token" json:"token"`
	TokenEnv             string    `yaml:"token_env" json:"token_env"`
	BuildToken           string    `yaml:"build_token" json:"build_token"`
	BuildTokenEnv        string    `yaml:"build_token_env" json:"build_token_env"`
	OmitV1ApiVersionWire bool      `yaml:"omit_v1_api_version_on_wire" json:"omit_v1_api_version_on_wire"`
	MaxConcurrency       int       `yaml:"max_concurrency" json:"max_concurrency"`
	PingAddress          string    `yaml:"ping_address" json:"ping_address"`
	PingAverageOver      int64     `yaml:"ping_average_over" json:"ping_average_over"`
	DownloadURL          string    `yaml:"download_url" json:"download_url"`
	MaxDownloadDurationS int64     `yaml:"max_download_duration_s" json:"max_download_duration_s"`
	MaxDownloadThreads   uint      `yaml:"max_download_threads" json:"max_download_threads"`
	TaskRetry            uint      `yaml:"task_retry" json:"task_retry"`
	TaskTimeoutMs        uint      `yaml:"task_timeout_ms" json:"task_timeout_ms"`
	DialTimeout          string    `yaml:"dial_timeout" json:"dial_timeout"`
	WriteTimeout         string    `yaml:"write_timeout" json:"write_timeout"`
	IdleTimeout          string    `yaml:"idle_timeout" json:"idle_timeout"`
	TotalTimeout         string    `yaml:"total_timeout" json:"total_timeout"`
	SupportsUDP          *bool     `yaml:"supports_udp" json:"supports_udp"`
	FixedDownloadURL     *bool     `yaml:"fixed_download_url" json:"fixed_download_url"`
	DNSServers           *[]string `yaml:"dns_servers" json:"dns_servers"`
	STUNURL              string    `yaml:"stun_url" json:"stun_url"`
	Hidden               bool      `yaml:"hidden" json:"hidden"`
}

// SubscriptionImportConfig configures optional P1 T07 restricted HTTPS subscription importing (disabled by default).
type SubscriptionImportConfig struct {
	Enabled                   bool     `yaml:"enabled" json:"enabled"`
	ApprovedHosts             []string `yaml:"approved_hosts" json:"approved_hosts"`
	ApprovedURLPrefixes       []string `yaml:"approved_url_prefixes" json:"approved_url_prefixes"`
	AllowedNodeDomainSuffixes []string `yaml:"allowed_node_domain_suffixes" json:"allowed_node_domain_suffixes"`
	Timeout                   string   `yaml:"timeout" json:"timeout"`
	MaxBytes                  int64    `yaml:"max_bytes" json:"max_bytes"`
	MaxNodes                  int      `yaml:"max_nodes" json:"max_nodes"`
	AllowRedirects            bool     `yaml:"allow_redirects" json:"allow_redirects"`
	CACertPath                string   `yaml:"ca_cert_path" json:"ca_cert_path"`
}

// SubStoreResourceConfig defines one pre-authorized Sub-Store resource alias (P1 T08).
type SubStoreResourceConfig struct {
	ID                string   `yaml:"id" json:"id"`
	Path              string   `yaml:"path" json:"path"`
	AllowedPrincipals []string `yaml:"allowed_principals" json:"allowed_principals"`
}

// SubStoreConfig configures optional P1 T08 read-only Sub-Store adapter (disabled by default).
type SubStoreConfig struct {
	Enabled        bool                     `yaml:"enabled" json:"enabled"`
	BaseURL        string                   `yaml:"base_url" json:"base_url"`
	AuthHeaderName string                   `yaml:"auth_header_name" json:"auth_header_name"`
	AuthTokenEnv   string                   `yaml:"auth_token_env" json:"auth_token_env"`
	AuthScheme     string                   `yaml:"auth_scheme" json:"auth_scheme"`
	Timeout        string                   `yaml:"timeout" json:"timeout"`
	MaxBytes       int64                    `yaml:"max_bytes" json:"max_bytes"`
	MaxNodes       int                      `yaml:"max_nodes" json:"max_nodes"`
	CACertPath     string                   `yaml:"ca_cert_path" json:"ca_cert_path"`
	Resources      []SubStoreResourceConfig `yaml:"resources" json:"resources"`
}

// ResolvedServeConfig holds validated runtime values for `koigo serve`.
type ResolvedServeConfig struct {
	BaseDir             string
	Listen              string
	DBPath              string
	HMACSecret          []byte
	GlobalConcurrency   int
	MaxRequestBodyBytes int64
	SSEHeartbeat        time.Duration
	SSEWriteTimeout     time.Duration
	SSEBufferSize       int
	HealthEnabled       bool
	HealthInterval      time.Duration
	HealthTimeout       time.Duration
	HealthFailThresh    int
	HealthSuccThresh    int
	Principals          []access.PrincipalConfig
	Backends            []scheduler.BackendSpec
	BackendCapabilities map[string]ResolvedBackendCapability
	SubscriptionImport  SubscriptionImportConfig
	SubStore            SubStoreConfig
	SubStoreAuthToken   string
	Management          ResolvedManagementConfig
	Telegram            ResolvedTelegramConfig
}

// LoadServeFile loads and validates a `koigo serve` YAML/JSON config file.
func LoadServeFile(path string) (*ResolvedServeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read serve config %q: %w", path, err)
	}
	return ParseServeConfig(data, filepath.Dir(path))
}

// ParseServeConfig validates all startup settings and resolves env-backed secrets strictly.
func ParseServeConfig(data []byte, baseDir string) (*ResolvedServeConfig, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	var fc ServeFileConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil {
		return nil, fmt.Errorf("parse serve config: %w", err)
	}

	listen := strings.TrimSpace(fc.Listen)
	if listen == "" {
		listen = DefaultServeListen
	}
	dbPath := resolveRelativePath(baseDir, fc.DBPath)
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("serve config: db_path is required")
	}

	hmacEnv := strings.TrimSpace(fc.HMACSecretEnv)
	if hmacEnv == "" {
		return nil, errors.New("serve config: hmac_secret_env is required")
	}
	hmacSecret, ok := os.LookupEnv(hmacEnv)
	if !ok || len(strings.TrimSpace(hmacSecret)) < 16 {
		return nil, fmt.Errorf("serve config: hmac_secret_env %q is unset or shorter than 16 characters", hmacEnv)
	}

	globalConc := fc.GlobalConcurrency
	if globalConc <= 0 {
		globalConc = scheduler.DefaultGlobalConcurrency
	}
	maxBody := fc.MaxRequestBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxRequestBodySize
	}
	sseHeartbeat, err := parseOptionalDuration(fc.SSEHeartbeat, DefaultSSEHeartbeat)
	if err != nil {
		return nil, fmt.Errorf("serve config sse_heartbeat_interval: %w", err)
	}
	sseWriteTimeout, err := parseOptionalDuration(fc.SSEWriteTimeout, DefaultSSEWriteTimeout)
	if err != nil {
		return nil, fmt.Errorf("serve config sse_write_timeout: %w", err)
	}
	sseBuf := fc.SSEBufferSize
	if sseBuf <= 0 {
		sseBuf = DefaultSSEBufferSize
	}

	healthInterval, err := parseOptionalDuration(fc.HealthCheck.Interval, health.DefaultProbeInterval)
	if err != nil {
		return nil, fmt.Errorf("serve config health_check.interval: %w", err)
	}
	healthTimeout, err := parseOptionalDuration(fc.HealthCheck.Timeout, health.DefaultProbeTimeout)
	if err != nil {
		return nil, fmt.Errorf("serve config health_check.timeout: %w", err)
	}
	healthFail := fc.HealthCheck.FailureThreshold
	if healthFail <= 0 {
		healthFail = health.DefaultFailureThreshold
	}
	healthSucc := fc.HealthCheck.SuccessThreshold
	if healthSucc <= 0 {
		healthSucc = health.DefaultSuccessThreshold
	}

	if len(fc.Backends) == 0 {
		return nil, errors.New("serve config: at least one backend is required")
	}

	backends := make([]scheduler.BackendSpec, 0, len(fc.Backends))
	backendCaps := make(map[string]ResolvedBackendCapability, len(fc.Backends))
	for i, b := range fc.Backends {
		backendID := strings.TrimSpace(b.ID)
		if backendID == "" {
			return nil, fmt.Errorf("serve config: backends[%d].id is required", i)
		}
		if _, dup := backendCaps[backendID]; dup {
			return nil, fmt.Errorf("serve config: duplicate backend id %q", backendID)
		}

		capMeta, err := resolveBackendCapability(i, backendID, b)
		if err != nil {
			return nil, err
		}
		backendCaps[backendID] = capMeta

		token, err := resolveConfigSecret(fmt.Sprintf("backends[%d].token_env", i), b.Token, b.TokenEnv)
		if err != nil {
			return nil, err
		}
		buildToken, err := resolveConfigSecret(fmt.Sprintf("backends[%d].build_token_env", i), b.BuildToken, b.BuildTokenEnv)
		if err != nil {
			return nil, err
		}
		proxyURL, err := resolveConfigSecret(fmt.Sprintf("backends[%d].http_proxy_env", i), b.HTTPProxy, b.HTTPProxyEnv)
		if err != nil {
			return nil, err
		}
		if b.PingAverageOver < 0 || b.PingAverageOver > math.MaxUint16 {
			return nil, fmt.Errorf("backends[%d].ping_average_over (%d) out of uint16 range", i, b.PingAverageOver)
		}

		useTLS := true
		if b.TLS != nil {
			useTLS = *b.TLS
		} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.Address)), "ws://") {
			useTLS = false
		}
		enabled := true
		if b.Enabled != nil {
			enabled = *b.Enabled
		}
		apiVer := miaospeed.APIV1
		if b.APIVersion != nil {
			apiVer = miaospeed.APIVersion(*b.APIVersion)
		}

		dialTimeout, err := parseOptionalDuration(b.DialTimeout, miaospeed.DefaultDialTimeout)
		if err != nil {
			return nil, fmt.Errorf("backends[%d].dial_timeout: %w", i, err)
		}
		writeTimeout, err := parseOptionalDuration(b.WriteTimeout, miaospeed.DefaultWriteTimeout)
		if err != nil {
			return nil, fmt.Errorf("backends[%d].write_timeout: %w", i, err)
		}
		idleTimeout, err := parseOptionalDuration(b.IdleTimeout, miaospeed.DefaultIdleTimeout)
		if err != nil {
			return nil, fmt.Errorf("backends[%d].idle_timeout: %w", i, err)
		}
		totalTimeout, err := parseOptionalDuration(b.TotalTimeout, 0)
		if err != nil {
			return nil, fmt.Errorf("backends[%d].total_timeout: %w", i, err)
		}

		var specDNS []string
		if capMeta.HasExplicitDNS {
			specDNS = make([]string, len(capMeta.DNSServers))
			copy(specDNS, capMeta.DNSServers)
		}

		backends = append(backends, scheduler.BackendSpec{
			ID:           backendID,
			Name:         b.Name,
			AdminEnabled: enabled,
			AllowedModes: b.AllowedModes,
			APIVersion:   apiVer,
			Invoker:      b.Invoker,
			Endpoint: miaospeed.EndpointConfig{
				Address:            b.Address,
				Path:               b.Path,
				TLS:                useTLS,
				ServerName:         b.ServerName,
				CACertPath:         resolveRelativePath(baseDir, b.CACertPath),
				ClientCertPath:     resolveRelativePath(baseDir, b.ClientCertPath),
				ClientKeyPath:      resolveRelativePath(baseDir, b.ClientKeyPath),
				InsecureSkipVerify: b.InsecureSkipVerify,
				HTTPProxy:          proxyURL,
				Token:              token,
				BuildToken:         buildToken,
				DialTimeout:        dialTimeout,
				WriteTimeout:       writeTimeout,
				IdleTimeout:        idleTimeout,
				TotalTimeout:       totalTimeout,
				MarshalOptions: miaospeed.MarshalOptions{
					OmitV1ApiVersionOnWire: b.OmitV1ApiVersionWire,
				},
			},
			MaxConcurrency:       b.MaxConcurrency,
			PingAddress:          b.PingAddress,
			PingAverageOver:      uint16(b.PingAverageOver),
			STUNURL:              capMeta.STUNURL,
			DownloadURL:          b.DownloadURL,
			HasFixedDownloadURL:  capMeta.FixedDownloadURL,
			DNSServers:           specDNS,
			HasExplicitDNS:       capMeta.HasExplicitDNS,
			SupportsUDP:          capMeta.SupportsUDP,
			MaxDownloadDurationS: b.MaxDownloadDurationS,
			MaxDownloadThreads:   b.MaxDownloadThreads,
			TaskRetry:            b.TaskRetry,
			TaskTimeoutMs:        b.TaskTimeoutMs,
		})
	}

	subCfg := fc.SubscriptionImport
	subCfg.CACertPath = resolveRelativePath(baseDir, subCfg.CACertPath)

	ssCfg := fc.SubStore
	ssCfg.CACertPath = resolveRelativePath(baseDir, ssCfg.CACertPath)
	ssToken := ""
	if ssCfg.Enabled && strings.TrimSpace(ssCfg.AuthTokenEnv) != "" {
		v, ok := os.LookupEnv(strings.TrimSpace(ssCfg.AuthTokenEnv))
		if !ok || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("serve config: substore.auth_token_env %q is unset or empty", ssCfg.AuthTokenEnv)
		}
		ssToken = v
	}

	resolvedMgmt, err := resolveManagementConfig(fc.Management, baseDir, listen, dbPath, hmacEnv, hmacSecret, fc.Principals)
	if err != nil {
		return nil, err
	}

	resolvedTelegram, err := resolveTelegramConfig(
		fc.Telegram,
		baseDir,
		dbPath,
		hmacEnv,
		hmacSecret,
		fc.Principals,
		fc.Management,
		resolvedMgmt,
		backendCaps,
	)
	if err != nil {
		return nil, err
	}

	return &ResolvedServeConfig{
		BaseDir:             baseDir,
		Listen:              listen,
		DBPath:              dbPath,
		HMACSecret:          []byte(hmacSecret),
		GlobalConcurrency:   globalConc,
		MaxRequestBodyBytes: maxBody,
		SSEHeartbeat:        sseHeartbeat,
		SSEWriteTimeout:     sseWriteTimeout,
		SSEBufferSize:       sseBuf,
		HealthEnabled:       fc.HealthCheck.Enabled,
		HealthInterval:      healthInterval,
		HealthTimeout:       healthTimeout,
		HealthFailThresh:    healthFail,
		HealthSuccThresh:    healthSucc,
		Principals:          fc.Principals,
		Backends:            backends,
		BackendCapabilities: backendCaps,
		SubscriptionImport:  subCfg,
		SubStore:            ssCfg,
		SubStoreAuthToken:   ssToken,
		Management:          resolvedMgmt,
		Telegram:            resolvedTelegram,
	}, nil
}

func resolveManagementConfig(
	mc ManagementConfig,
	baseDir, mainListen, mainDBPath, hmacEnv, hmacSecret string,
	principals []access.PrincipalConfig,
) (ResolvedManagementConfig, error) {
	if !mc.Enabled {
		return ResolvedManagementConfig{Enabled: false}, nil
	}

	mgmtListen := strings.TrimSpace(mc.Listen)
	if _, _, err := management.ValidateLoopbackListenAddr(mgmtListen); err != nil {
		return ResolvedManagementConfig{}, fmt.Errorf("serve config management.listen: %w", err)
	}
	if management.ListenAddrsConflict(mainListen, mgmtListen) {
		return ResolvedManagementConfig{}, fmt.Errorf("serve config management.listen %q conflicts with main listen %q; management must use an independent loopback port", mgmtListen, mainListen)
	}

	if strings.TrimSpace(mc.DBPath) == "" {
		return ResolvedManagementConfig{}, errors.New("serve config management.db_path is required when management is enabled (must explicitly bind to the initialized isolated database)")
	}
	mgmtDBPath := resolveRelativePath(baseDir, mc.DBPath)
	sameDB, err := sameCanonicalDBPath(mainDBPath, mgmtDBPath)
	if err != nil {
		return ResolvedManagementConfig{}, fmt.Errorf("serve config management.db_path: %w", err)
	}
	if !sameDB {
		return ResolvedManagementConfig{}, errors.New("serve config management.db_path must explicitly match serve db_path so a single instance holds the exclusive SQLite lock")
	}

	dataKeyEnv := strings.TrimSpace(mc.DataKeyEnv)
	indexKeyEnv := strings.TrimSpace(mc.IndexKeyEnv)
	keys, err := store.LoadCryptoKeyRingFromEnv(dataKeyEnv, indexKeyEnv)
	if err != nil {
		return ResolvedManagementConfig{}, fmt.Errorf("serve config management keys: %w", err)
	}

	rawDataKey, _ := os.LookupEnv(dataKeyEnv)
	rawIndexKey, _ := os.LookupEnv(indexKeyEnv)
	hmacDigest := management.TokenDigest(hmacSecret)
	dataKeyDigest := management.TokenDigest(rawDataKey)
	indexKeyDigest := management.TokenDigest(rawIndexKey)

	if dataKeyEnv == hmacEnv || indexKeyEnv == hmacEnv ||
		subtle.ConstantTimeCompare(dataKeyDigest[:], hmacDigest[:]) == 1 ||
		subtle.ConstantTimeCompare(indexKeyDigest[:], hmacDigest[:]) == 1 {
		return ResolvedManagementConfig{}, errors.New("serve config management data_key_env/index_key_env must not reuse hmac_secret_env")
	}

	forbiddenDigests := make([][32]byte, 0, len(principals)+3)
	forbiddenDigests = append(forbiddenDigests, hmacDigest, dataKeyDigest, indexKeyDigest)
	forbiddenEnvNames := map[string]struct{}{
		hmacEnv:     {},
		dataKeyEnv:  {},
		indexKeyEnv: {},
	}
	for _, p := range principals {
		envName := strings.TrimSpace(p.TokenEnv)
		if envName == "" {
			continue
		}
		forbiddenEnvNames[envName] = struct{}{}
		if rawTok, ok := os.LookupEnv(envName); ok && strings.TrimSpace(rawTok) != "" {
			pDigest := management.TokenDigest(rawTok)
			if subtle.ConstantTimeCompare(dataKeyDigest[:], pDigest[:]) == 1 ||
				subtle.ConstantTimeCompare(indexKeyDigest[:], pDigest[:]) == 1 {
				return ResolvedManagementConfig{}, errors.New("serve config management encryption keys must not reuse task API principal tokens")
			}
			forbiddenDigests = append(forbiddenDigests, pDigest)
		}
	}

	for _, c := range mc.Callers {
		envName := strings.TrimSpace(c.TokenEnv)
		if _, reused := forbiddenEnvNames[envName]; reused {
			return ResolvedManagementConfig{}, fmt.Errorf("serve config management caller %q token_env %q must be independent from task API principals, hmac_secret_env, and encryption keys", strings.TrimSpace(c.ID), envName)
		}
	}

	mgmtAuth, err := management.NewAuthorizer(mc.Callers, forbiddenDigests)
	if err != nil {
		return ResolvedManagementConfig{}, fmt.Errorf("serve config management: %w", err)
	}

	maxBody := mc.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = management.DefaultMaxBodyBytes
	}

	return ResolvedManagementConfig{
		Enabled:      true,
		Listen:       mgmtListen,
		DBPath:       mgmtDBPath,
		Keys:         keys,
		Authorizer:   mgmtAuth,
		MaxBodyBytes: maxBody,
		CallerCount:  len(mc.Callers),
	}, nil
}

func sameCanonicalDBPath(a, b string) (bool, error) {
	absA, err := filepath.Abs(a)
	if err != nil {
		return false, err
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		return false, err
	}
	cleanA := filepath.Clean(absA)
	cleanB := filepath.Clean(absB)
	if cleanA == cleanB {
		return true, nil
	}
	fiA, errA := os.Stat(cleanA)
	fiB, errB := os.Stat(cleanB)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true, nil
	}
	return false, nil
}
