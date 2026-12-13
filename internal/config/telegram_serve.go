package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/management"
	"github.com/JJDonald/KoiGo/internal/store"
)

const (
	// DefaultTelegramTransport is the only supported Telegram Bot update delivery mode in M12.
	DefaultTelegramTransport = "polling"

	DefaultTelegramSessionTTL          = 10 * time.Minute
	DefaultTelegramConfirmTTL          = 2 * time.Minute
	DefaultTelegramDraftMaxTTL         = 30 * time.Minute
	DefaultTelegramPollTimeout         = 25 * time.Second
	MinTelegramPollTimeout             = 1 * time.Second
	MaxTelegramPollTimeout             = 50 * time.Second
	DefaultTelegramProgressMinInterval = 3 * time.Second
	MinTelegramProgressMinInterval     = 1 * time.Second

	DefaultTelegramRenderRowsPerPage       = 32
	DefaultTelegramRenderMaxPixelsPerPage  = int64(16_000_000)
	DefaultTelegramRenderMaxConcurrency    = 1
	DefaultTelegramRenderMaxPagesPerTask   = 8
	DefaultTelegramRenderMaxEncodedBytes   = int64(20 << 20)
	MaxTelegramRenderEncodedBytes          = int64(50 << 20)
	DefaultTelegramRenderPhotoMaxDimension = 4000
	DefaultTelegramRenderSpeedUnit         = "decimal_mbps"
	DefaultTelegramRenderTimezone          = "UTC"

	// Explicit domain labels for service-HMAC-derived Telegram secrets (never derived from Bot Token).
	TelegramHMACDomainRoot        = "telegram-root"
	TelegramHMACDomainCallback    = "telegram-callback"
	TelegramHMACDomainIdempotency = "telegram-idempotency"
	TelegramHMACDomainSession     = "telegram-session"
	TelegramHMACDomainBotKey      = "telegram-bot-key"

	telegramDomainTag = "koigo-telegram-domain-v1"
)

// TelegramConfig configures the optional, default-disabled M12 Telegram Bot long-polling adapter.
// All secrets and proxy URLs MUST be supplied strictly via environment variable names (*_env).
type TelegramConfig struct {
	Enabled             bool                 `yaml:"enabled" json:"enabled"`
	Transport           string               `yaml:"transport" json:"transport"`
	TokenEnv            string               `yaml:"token_env" json:"token_env"`
	ExpectedBotID       string               `yaml:"expected_bot_id" json:"expected_bot_id"`
	CatalogPath         string               `yaml:"catalog_path" json:"catalog_path"`
	ResourcesRoot       string               `yaml:"resources_root" json:"resources_root"`
	DBPath              string               `yaml:"db_path" json:"db_path"`
	DataKeyEnv          string               `yaml:"data_key_env" json:"data_key_env"`
	IndexKeyEnv         string               `yaml:"index_key_env" json:"index_key_env"`
	HTTPProxyEnv        string               `yaml:"http_proxy_env" json:"http_proxy_env"`
	SessionTTL          string               `yaml:"session_ttl" json:"session_ttl"`
	ConfirmTTL          string               `yaml:"confirm_ttl" json:"confirm_ttl"`
	DraftMaxTTL         string               `yaml:"draft_max_ttl" json:"draft_max_ttl"`
	PollTimeout         string               `yaml:"poll_timeout" json:"poll_timeout"`
	ProgressMinInterval string               `yaml:"progress_min_interval" json:"progress_min_interval"`
	AllowedGroupIDs     []string             `yaml:"allowed_group_ids" json:"allowed_group_ids"`
	ProtectContent      *bool                `yaml:"protect_content" json:"protect_content"`
	Policy              TelegramPolicyConfig `yaml:"policy" json:"policy"`
}

// TelegramPolicyConfig defines strict execution bounds, trusted target allowlists,
// subconverter controls, and rendering limits for Telegram subjects (§1.5, §2.1).
type TelegramPolicyConfig struct {
	AllowedBackends              []string                   `yaml:"allowed_backends" json:"allowed_backends"`
	AllowedModes                 []string                   `yaml:"allowed_modes" json:"allowed_modes"`
	MaxConcurrency               int                        `yaml:"max_concurrency" json:"max_concurrency"`
	MaxQueueDepth                int                        `yaml:"max_queue_depth" json:"max_queue_depth"`
	MaxNodesPerTask              int                        `yaml:"max_nodes_per_task" json:"max_nodes_per_task"`
	DailyNodeUnitLimit           int                        `yaml:"daily_node_unit_limit" json:"daily_node_unit_limit"`
	DailyWorkLimit               int                        `yaml:"daily_work_limit" json:"daily_work_limit"`
	MaxDownloadDurationS         int64                      `yaml:"max_download_duration_s" json:"max_download_duration_s"`
	MaxDownloadThreads           uint                       `yaml:"max_download_threads" json:"max_download_threads"`
	AdminFullIPExempt            bool                       `yaml:"admin_full_ip_exempt" json:"admin_full_ip_exempt"`
	AllowedFullIPCommands        []string                   `yaml:"allowed_full_ip_commands" json:"allowed_full_ip_commands"`
	AllowSubscriptionImport      bool                       `yaml:"allow_subscription_import" json:"allow_subscription_import"`
	AllowedSubscriptionSources   []string                   `yaml:"allowed_subscription_sources" json:"allowed_subscription_sources"`
	AllowedSubStoreResources     []string                   `yaml:"allowed_substore_resources" json:"allowed_substore_resources"`
	TrustedDownloadURLs          []string                   `yaml:"trusted_download_urls" json:"trusted_download_urls"`
	TrustedPingURLs              []string                   `yaml:"trusted_ping_urls" json:"trusted_ping_urls"`
	TrustedSTUNURLs              []string                   `yaml:"trusted_stun_urls" json:"trusted_stun_urls"`
	AllowDynamicAll              bool                       `yaml:"allow_dynamic_all" json:"allow_dynamic_all"`
	AllowExternalSubconverter    bool                       `yaml:"allow_external_subconverter" json:"allow_external_subconverter"`
	AllowPrivateRuleSubconverter bool                       `yaml:"allow_private_rule_subconverter" json:"allow_private_rule_subconverter"`
	DefaultPingURL               string                     `yaml:"default_ping_url" json:"default_ping_url"`
	DefaultDownloadURL           string                     `yaml:"default_download_url" json:"default_download_url"`
	Subconverter                 TelegramSubconverterConfig `yaml:"subconverter" json:"subconverter"`
	RenderLimits                 TelegramRenderLimitsConfig `yaml:"render_limits" json:"render_limits"`
}

// TelegramSubconverterConfig configures optional 4-way-gated external subconverter forwarding
// for Telegram M13 Prepare (default disabled; never inherits raw Koipy subconverter config).
type TelegramSubconverterConfig struct {
	Template                 string   `yaml:"template" json:"template"`
	Host                     string   `yaml:"host" json:"host"`
	Port                     int      `yaml:"port" json:"port"`
	Target                   string   `yaml:"target" json:"target"`
	AllowedConverterHosts    []string `yaml:"allowed_converter_hosts" json:"allowed_converter_hosts"`
	AllowedConverterPrefixes []string `yaml:"allowed_converter_prefixes" json:"allowed_converter_prefixes"`
	AllowedForwardSources    []string `yaml:"allowed_forward_sources" json:"allowed_forward_sources"`
	AllowedOwners            []string `yaml:"allowed_owners" json:"allowed_owners"`
}

// ResolvedTelegramSubconverterConfig holds validated external subconverter policy values.
type ResolvedTelegramSubconverterConfig struct {
	Template                 string
	Host                     string
	Port                     int
	Target                   string
	AllowedConverterHosts    []string
	AllowedConverterPrefixes []string
	AllowedForwardSources    []string
	AllowedOwners            []string
}

// TelegramRenderLimitsConfig configures bounded canvas, concurrency, font, unit, and pagination limits for M14 rendering.
type TelegramRenderLimitsConfig struct {
	RowsPerPage       int    `yaml:"rows_per_page" json:"rows_per_page"`
	MaxPixelsPerPage  int64  `yaml:"max_pixels_per_page" json:"max_pixels_per_page"`
	MaxConcurrency    int    `yaml:"max_concurrency" json:"max_concurrency"`
	MaxPagesPerTask   int    `yaml:"max_pages_per_task" json:"max_pages_per_task"`
	FontPath          string `yaml:"font_path" json:"font_path"`
	MonoFontPath      string `yaml:"mono_font_path" json:"mono_font_path"`
	MaxEncodedBytes   int64  `yaml:"max_encoded_bytes" json:"max_encoded_bytes"`
	PhotoMaxDimension int    `yaml:"photo_max_dimension" json:"photo_max_dimension"`
	SpeedUnit         string `yaml:"speed_unit" json:"speed_unit"`
	Timezone          string `yaml:"timezone" json:"timezone"`
}

// ResolvedTelegramRenderLimits holds validated, defaulted rendering bounds for Telegram results.
type ResolvedTelegramRenderLimits struct {
	RowsPerPage       int
	MaxPixelsPerPage  int64
	MaxConcurrency    int
	MaxPagesPerTask   int
	FontPath          string
	MonoFontPath      string
	MaxEncodedBytes   int64
	PhotoMaxDimension int
	SpeedUnit         string
	Timezone          string
}

// ResolvedTelegramPolicy holds the validated M07 access policy alongside trusted target allowlists,
// subconverter controls, and bounded rendering limits.
type ResolvedTelegramPolicy struct {
	Access                       access.TelegramPolicy
	TrustedDownloadURLs          []string
	TrustedPingURLs              []string
	TrustedSTUNURLs              []string
	AllowDynamicAll              bool
	AllowExternalSubconverter    bool
	AllowPrivateRuleSubconverter bool
	DefaultPingURL               string
	DefaultDownloadURL           string
	Subconverter                 ResolvedTelegramSubconverterConfig
	RenderLimits                 ResolvedTelegramRenderLimits
}

// ResolvedBackendCapability captures explicit M12/M13 backend capability metadata keyed by exact backend ID.
// Omitted optional fields preserve v0.2 zero/unspecified semantics.
type ResolvedBackendCapability struct {
	ID                         string
	SupportsUDP                bool
	SupportsUDPConfigured      bool
	FixedDownloadURL           bool
	FixedDownloadURLConfigured bool
	DNSServers                 []string // nil when omitted; non-nil empty slice when explicitly `dns_servers: []`
	HasExplicitDNS             bool
	STUNURL                    string
	Hidden                     bool
}

// ResolvedTelegramConfig holds validated runtime values for the optional M12 Telegram Bot adapter.
// Raw token, proxy URL, HMAC root secret, and encryption keys are NEVER exposed by String() or GoString().
type ResolvedTelegramConfig struct {
	Enabled             bool
	Transport           string
	Token               string
	ExpectedBotID       int64
	CatalogPath         string
	ResourcesRoot       string
	DBPath              string
	Keys                *store.CryptoKeyRing
	HTTPProxy           string
	HMACRoot            []byte
	SessionTTL          time.Duration
	ConfirmTTL          time.Duration
	DraftMaxTTL         time.Duration
	PollTimeout         time.Duration
	ProgressMinInterval time.Duration
	AllowedGroupIDs     []int64
	ProtectContent      bool
	Policy              ResolvedTelegramPolicy
}

// String redacts raw Bot token, proxy URL, HMAC root, and raw encryption key material.
func (c ResolvedTelegramConfig) String() string {
	return fmt.Sprintf(
		"ResolvedTelegramConfig{enabled=%t,transport=%q,token_present=%t,hmac_root_present=%t,proxy_configured=%t,allowed_groups=%d,protect_content=%t,keys=%s}",
		c.Enabled,
		c.Transport,
		c.Token != "",
		len(c.HMACRoot) > 0,
		c.HTTPProxy != "",
		len(c.AllowedGroupIDs),
		c.ProtectContent,
		c.Keys.String(),
	)
}

// GoString redacts raw secrets in %#v formatted output.
func (c ResolvedTelegramConfig) GoString() string {
	return c.String()
}

// DeriveDomainSecret derives a domain-separated 32-byte HMAC-SHA256 key from c.HMACRoot.
// Returns nil if HMACRoot is empty (e.g. when Telegram is disabled).
func (c ResolvedTelegramConfig) DeriveDomainSecret(domain string) []byte {
	if len(c.HMACRoot) == 0 {
		return nil
	}
	return DeriveTelegramDomainSecret(c.HMACRoot, domain)
}

// IsGroupAllowed reports whether chatID is a negative group chat ID explicitly allowlisted in config.
func (c ResolvedTelegramConfig) IsGroupAllowed(chatID int64) bool {
	if chatID >= 0 {
		return false
	}
	for _, id := range c.AllowedGroupIDs {
		if id == chatID {
			return true
		}
	}
	return false
}

// DeriveTelegramDomainSecret derives a restart-stable, domain-separated 32-byte HMAC-SHA256 secret
// from the service HMAC root secret and an explicit domain label using tag "koigo-telegram-domain-v1".
// It MUST NEVER be called with a Telegram Bot Token.
func DeriveTelegramDomainSecret(hmacSecret []byte, domain string) []byte {
	mac := hmac.New(sha256.New, hmacSecret)
	_, _ = mac.Write([]byte(telegramDomainTag))
	_, _ = mac.Write([]byte{0})
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(domain)))
	_, _ = mac.Write(lenBuf[:])
	_, _ = mac.Write([]byte(domain))
	return mac.Sum(nil)
}

func resolveBackendCapability(idx int, id string, b ServeBackendConfig) (ResolvedBackendCapability, error) {
	capMeta := ResolvedBackendCapability{
		ID:      id,
		STUNURL: strings.TrimSpace(b.STUNURL),
		Hidden:  b.Hidden,
	}

	if b.SupportsUDP != nil {
		capMeta.SupportsUDPConfigured = true
		capMeta.SupportsUDP = *b.SupportsUDP
	}

	if b.FixedDownloadURL != nil {
		capMeta.FixedDownloadURLConfigured = true
		capMeta.FixedDownloadURL = *b.FixedDownloadURL
		if capMeta.FixedDownloadURL {
			dl := strings.TrimSpace(b.DownloadURL)
			if dl == "" {
				return ResolvedBackendCapability{}, fmt.Errorf("serve config: backends[%d] (%q) fixed_download_url is true but download_url is empty", idx, id)
			}
			if strings.EqualFold(dl, "DYNAMIC:ALL") {
				return ResolvedBackendCapability{}, fmt.Errorf("serve config: backends[%d] (%q) fixed_download_url cannot be true with DYNAMIC:ALL", idx, id)
			}
		}
	}

	if b.DNSServers != nil {
		capMeta.HasExplicitDNS = true
		dns := make([]string, 0, len(*b.DNSServers))
		for j, raw := range *b.DNSServers {
			entry := strings.TrimSpace(raw)
			if entry == "" {
				return ResolvedBackendCapability{}, fmt.Errorf("serve config: backends[%d] (%q) dns_servers[%d] must not be empty", idx, id, j)
			}
			dns = append(dns, entry)
		}
		capMeta.DNSServers = dns
	}

	return capMeta, nil
}

func resolveTelegramConfig(
	tc TelegramConfig,
	baseDir, mainDBPath, hmacEnv, hmacSecret string,
	principals []access.PrincipalConfig,
	mgmtCfg ManagementConfig,
	resolvedMgmt ResolvedManagementConfig,
	backendCaps map[string]ResolvedBackendCapability,
) (ResolvedTelegramConfig, error) {
	if !tc.Enabled {
		return ResolvedTelegramConfig{Enabled: false}, nil
	}

	transport := strings.ToLower(strings.TrimSpace(tc.Transport))
	if transport == "" {
		transport = DefaultTelegramTransport
	}
	if transport != DefaultTelegramTransport {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.transport %q is unsupported; only %q is allowed", strings.TrimSpace(tc.Transport), DefaultTelegramTransport)
	}

	rawBotID := strings.TrimSpace(tc.ExpectedBotID)
	if rawBotID == "" {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.expected_bot_id is required when telegram is enabled")
	}
	expectedBotID, err := access.ParseTelegramUID(rawBotID)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.expected_bot_id %q must be a positive 64-bit Telegram UID: %w", rawBotID, err)
	}

	if strings.TrimSpace(tc.CatalogPath) == "" {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.catalog_path is required when telegram is enabled")
	}
	catalogPath := resolveRelativePath(baseDir, tc.CatalogPath)
	resourcesRoot := resolveRelativePath(baseDir, tc.ResourcesRoot)

	tgDBPath := mainDBPath
	if strings.TrimSpace(tc.DBPath) != "" {
		candidateDBPath := resolveRelativePath(baseDir, tc.DBPath)
		sameDB, err := sameCanonicalDBPath(mainDBPath, candidateDBPath)
		if err != nil {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.db_path: %w", err)
		}
		if !sameDB {
			return ResolvedTelegramConfig{}, errors.New("serve config telegram.db_path must canonically match serve db_path so a single instance holds the exclusive SQLite lock")
		}
		tgDBPath = candidateDBPath
	}

	tokenEnv := strings.TrimSpace(tc.TokenEnv)
	if tokenEnv == "" {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env is required when telegram is enabled")
	}
	if !isValidEnvVarName(tokenEnv) {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.token_env %q is not a valid environment variable name", tokenEnv)
	}
	rawToken, ok := os.LookupEnv(tokenEnv)
	if !ok || strings.TrimSpace(rawToken) == "" {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.token_env %q is unset or empty", tokenEnv)
	}
	trimmedToken := strings.TrimSpace(rawToken)
	if strings.ContainsAny(trimmedToken, " \t\r\n") {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.token_env %q contains invalid whitespace or control characters", tokenEnv)
	}

	dataKeyEnv := strings.TrimSpace(tc.DataKeyEnv)
	indexKeyEnv := strings.TrimSpace(tc.IndexKeyEnv)
	if dataKeyEnv == "" {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.data_key_env is required when telegram is enabled")
	}
	if indexKeyEnv == "" {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.index_key_env is required when telegram is enabled")
	}
	keys, err := store.LoadCryptoKeyRingFromEnv(dataKeyEnv, indexKeyEnv)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram keys: %w", err)
	}

	rawDataKey, _ := os.LookupEnv(dataKeyEnv)
	rawIndexKey, _ := os.LookupEnv(indexKeyEnv)

	// Strict secret isolation: Bot token must not reuse hmac_secret_env or data/index keys.
	if tokenEnv == hmacEnv || secretValuesEqual(rawToken, hmacSecret) {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env must not reuse hmac_secret_env")
	}
	if tokenEnv == dataKeyEnv || tokenEnv == indexKeyEnv ||
		secretValuesEqual(rawToken, rawDataKey) || secretValuesEqual(rawToken, rawIndexKey) {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env must not reuse data_key_env or index_key_env")
	}

	// Strict key isolation: data/index keys must not reuse hmac_secret_env.
	if dataKeyEnv == hmacEnv || indexKeyEnv == hmacEnv ||
		secretValuesEqual(rawDataKey, hmacSecret) || secretValuesEqual(rawIndexKey, hmacSecret) {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram data_key_env/index_key_env must not reuse hmac_secret_env")
	}

	// Isolate Bot token and encryption keys from all task API principal tokens.
	for _, p := range principals {
		pEnv := strings.TrimSpace(p.TokenEnv)
		if pEnv == "" {
			continue
		}
		if tokenEnv == pEnv {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.token_env %q must not reuse task API principal token_env", tokenEnv)
		}
		if dataKeyEnv == pEnv || indexKeyEnv == pEnv {
			return ResolvedTelegramConfig{}, errors.New("serve config telegram encryption keys must not reuse task API principal token_env")
		}
		if pRaw, ok := os.LookupEnv(pEnv); ok && strings.TrimSpace(pRaw) != "" {
			if secretValuesEqual(rawToken, pRaw) {
				return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env must not reuse task API principal tokens")
			}
			if secretValuesEqual(rawDataKey, pRaw) || secretValuesEqual(rawIndexKey, pRaw) {
				return ResolvedTelegramConfig{}, errors.New("serve config telegram encryption keys must not reuse task API principal tokens")
			}
		}
	}

	// Isolate Bot token and encryption keys from all M08 management caller tokens.
	if mgmtCfg.Enabled {
		mgmtDataEnv := strings.TrimSpace(mgmtCfg.DataKeyEnv)
		mgmtIndexEnv := strings.TrimSpace(mgmtCfg.IndexKeyEnv)
		if tokenEnv == mgmtDataEnv || tokenEnv == mgmtIndexEnv {
			return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env must not reuse management encryption key env")
		}
	}
	for _, c := range mgmtCfg.Callers {
		cEnv := strings.TrimSpace(c.TokenEnv)
		if cEnv == "" {
			continue
		}
		if tokenEnv == cEnv {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.token_env %q must not reuse management caller token_env", tokenEnv)
		}
		if dataKeyEnv == cEnv || indexKeyEnv == cEnv {
			return ResolvedTelegramConfig{}, errors.New("serve config telegram encryption keys must not reuse management caller token_env")
		}
		if cRaw, ok := os.LookupEnv(cEnv); ok && strings.TrimSpace(cRaw) != "" {
			if secretValuesEqual(rawToken, cRaw) {
				return ResolvedTelegramConfig{}, errors.New("serve config telegram.token_env must not reuse management caller tokens")
			}
			if secretValuesEqual(rawDataKey, cRaw) || secretValuesEqual(rawIndexKey, cRaw) {
				return ResolvedTelegramConfig{}, errors.New("serve config telegram encryption keys must not reuse management caller tokens")
			}
		}
	}

	// When both management (M08) and Telegram (M12) are enabled, both MUST bind to the exact same keyring.
	if resolvedMgmt.Enabled {
		if resolvedMgmt.Keys == nil ||
			subtle.ConstantTimeCompare([]byte(keys.CombinedKeyCheck()), []byte(resolvedMgmt.Keys.CombinedKeyCheck())) != 1 {
			return ResolvedTelegramConfig{}, errors.New("serve config telegram data/index keys must match management keys when both management and telegram are enabled")
		}
	}

	// Optional dedicated Bot outbound HTTP/HTTPS proxy (never inherits backend/subscription/process proxies).
	proxyURL := ""
	if proxyEnv := strings.TrimSpace(tc.HTTPProxyEnv); proxyEnv != "" {
		if !isValidEnvVarName(proxyEnv) {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q is not a valid environment variable name", proxyEnv)
		}
		if proxyEnv == hmacEnv || proxyEnv == tokenEnv || proxyEnv == dataKeyEnv || proxyEnv == indexKeyEnv {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q must be independent from secrets and encryption keys", proxyEnv)
		}
		rawProxy, ok := os.LookupEnv(proxyEnv)
		if !ok || strings.TrimSpace(rawProxy) == "" {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q is unset or empty", proxyEnv)
		}
		trimmedProxy := strings.TrimSpace(rawProxy)
		if strings.ContainsAny(trimmedProxy, "\r\n") {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q contains invalid control characters", proxyEnv)
		}
		u, err := url.Parse(trimmedProxy)
		if err != nil {
			// Never include err or rawProxy: url.Parse errors can echo embedded proxy credentials.
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q must be a valid http or https proxy URL", proxyEnv)
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
			return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.http_proxy_env %q must use http or https scheme with a non-empty host", proxyEnv)
		}
		proxyURL = trimmedProxy
	}

	// Validate TTL and polling duration bounds.
	sessionTTL, err := parseOptionalDuration(tc.SessionTTL, DefaultTelegramSessionTTL)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.session_ttl: %w", err)
	}
	if sessionTTL <= 0 {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.session_ttl must be > 0")
	}

	confirmTTL, err := parseOptionalDuration(tc.ConfirmTTL, DefaultTelegramConfirmTTL)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.confirm_ttl: %w", err)
	}
	if confirmTTL <= 0 {
		return ResolvedTelegramConfig{}, errors.New("serve config telegram.confirm_ttl must be > 0")
	}

	draftMaxTTL, err := parseOptionalDuration(tc.DraftMaxTTL, DefaultTelegramDraftMaxTTL)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.draft_max_ttl: %w", err)
	}
	if draftMaxTTL < sessionTTL {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.draft_max_ttl (%s) must be >= session_ttl (%s)", draftMaxTTL, sessionTTL)
	}

	pollTimeout, err := parseOptionalDuration(tc.PollTimeout, DefaultTelegramPollTimeout)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.poll_timeout: %w", err)
	}
	if pollTimeout < MinTelegramPollTimeout || pollTimeout > MaxTelegramPollTimeout {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.poll_timeout (%s) must be within [%s, %s]", pollTimeout, MinTelegramPollTimeout, MaxTelegramPollTimeout)
	}

	progressMinInterval, err := parseOptionalDuration(tc.ProgressMinInterval, DefaultTelegramProgressMinInterval)
	if err != nil {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.progress_min_interval: %w", err)
	}
	if progressMinInterval < MinTelegramProgressMinInterval {
		return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.progress_min_interval (%s) must be >= %s", progressMinInterval, MinTelegramProgressMinInterval)
	}

	// Strictly parse and deduplicate optional allowed synthetic group chat IDs (negative int64 only).
	var allowedGroupIDs []int64
	if len(tc.AllowedGroupIDs) > 0 {
		seenGroups := make(map[int64]struct{}, len(tc.AllowedGroupIDs))
		allowedGroupIDs = make([]int64, 0, len(tc.AllowedGroupIDs))
		for i, raw := range tc.AllowedGroupIDs {
			s := strings.TrimSpace(raw)
			gid, err := access.ParseTelegramGroupChatID(s)
			if err != nil {
				return ResolvedTelegramConfig{}, fmt.Errorf("serve config telegram.allowed_group_ids[%d] %q must be a negative 64-bit Telegram group chat ID: %w", i, raw, err)
			}
			if _, dup := seenGroups[gid]; dup {
				continue
			}
			seenGroups[gid] = struct{}{}
			allowedGroupIDs = append(allowedGroupIDs, gid)
		}
	}

	protectContent := true
	if tc.ProtectContent != nil {
		protectContent = *tc.ProtectContent
	}

	policy, err := resolveTelegramPolicy(tc.Policy, backendCaps)
	if err != nil {
		return ResolvedTelegramConfig{}, err
	}

	// Derive restart-stable Telegram HMAC root strictly from service HMACSecret (NEVER from Bot Token).
	hmacRoot := DeriveTelegramDomainSecret([]byte(hmacSecret), TelegramHMACDomainRoot)

	return ResolvedTelegramConfig{
		Enabled:             true,
		Transport:           transport,
		Token:               trimmedToken,
		ExpectedBotID:       expectedBotID,
		CatalogPath:         catalogPath,
		ResourcesRoot:       resourcesRoot,
		DBPath:              tgDBPath,
		Keys:                keys,
		HTTPProxy:           proxyURL,
		HMACRoot:            hmacRoot,
		SessionTTL:          sessionTTL,
		ConfirmTTL:          confirmTTL,
		DraftMaxTTL:         draftMaxTTL,
		PollTimeout:         pollTimeout,
		ProgressMinInterval: progressMinInterval,
		AllowedGroupIDs:     allowedGroupIDs,
		ProtectContent:      protectContent,
		Policy:              policy,
	}, nil
}

func resolveTelegramPolicy(
	pc TelegramPolicyConfig,
	backendCaps map[string]ResolvedBackendCapability,
) (ResolvedTelegramPolicy, error) {
	if pc.MaxConcurrency < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.max_concurrency (%d) must be >= 0", pc.MaxConcurrency)
	}
	if pc.MaxQueueDepth < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.max_queue_depth (%d) must be >= 0", pc.MaxQueueDepth)
	}
	if pc.MaxNodesPerTask < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.max_nodes_per_task (%d) must be >= 0", pc.MaxNodesPerTask)
	}
	if pc.DailyNodeUnitLimit < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.daily_node_unit_limit (%d) must be >= 0", pc.DailyNodeUnitLimit)
	}
	if pc.DailyWorkLimit < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.daily_work_limit (%d) must be >= 0", pc.DailyWorkLimit)
	}
	if pc.MaxDownloadDurationS < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.max_download_duration_s (%d) must be >= 0", pc.MaxDownloadDurationS)
	}

	if pc.RenderLimits.RowsPerPage < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.rows_per_page (%d) must be >= 0", pc.RenderLimits.RowsPerPage)
	}
	if pc.RenderLimits.MaxPixelsPerPage < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.max_pixels_per_page (%d) must be >= 0", pc.RenderLimits.MaxPixelsPerPage)
	}
	if pc.RenderLimits.MaxConcurrency < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.max_concurrency (%d) must be >= 0", pc.RenderLimits.MaxConcurrency)
	}
	if pc.RenderLimits.MaxPagesPerTask < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.max_pages_per_task (%d) must be >= 0", pc.RenderLimits.MaxPagesPerTask)
	}
	if pc.RenderLimits.MaxEncodedBytes < 0 || pc.RenderLimits.MaxEncodedBytes > MaxTelegramRenderEncodedBytes {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.max_encoded_bytes (%d) must be within [0, %d]", pc.RenderLimits.MaxEncodedBytes, MaxTelegramRenderEncodedBytes)
	}
	if pc.RenderLimits.PhotoMaxDimension < 0 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.photo_max_dimension (%d) must be >= 0", pc.RenderLimits.PhotoMaxDimension)
	}
	normFontPath, err := validateRelativeRenderFontPath("telegram.policy.render_limits.font_path", pc.RenderLimits.FontPath)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	normMonoFontPath, err := validateRelativeRenderFontPath("telegram.policy.render_limits.mono_font_path", pc.RenderLimits.MonoFontPath)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	normSpeedUnit, err := normalizeRenderSpeedUnit(pc.RenderLimits.SpeedUnit)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	normTZ := strings.TrimSpace(pc.RenderLimits.Timezone)
	if normTZ == "" {
		normTZ = DefaultTelegramRenderTimezone
	}
	if _, tzErr := time.LoadLocation(normTZ); tzErr != nil {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.render_limits.timezone %q is invalid: %w", normTZ, tzErr)
	}

	var allowedBackends []string
	if len(pc.AllowedBackends) > 0 {
		seen := make(map[string]struct{}, len(pc.AllowedBackends))
		allowedBackends = make([]string, 0, len(pc.AllowedBackends))
		for i, raw := range pc.AllowedBackends {
			id := strings.TrimSpace(raw)
			if id == "" {
				return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.allowed_backends[%d] must not be empty", i)
			}
			if _, ok := backendCaps[id]; !ok {
				return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.allowed_backends[%d] references unknown backend id %q", i, id)
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			allowedBackends = append(allowedBackends, id)
		}
	}

	var allowedModes []string
	if len(pc.AllowedModes) > 0 {
		seen := make(map[string]struct{}, len(pc.AllowedModes))
		allowedModes = make([]string, 0, len(pc.AllowedModes))
		for i, raw := range pc.AllowedModes {
			mode := strings.ToLower(strings.TrimSpace(raw))
			if mode != "ping" && mode != "speed" {
				return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.allowed_modes[%d] %q is unsupported (only \"ping\" and \"speed\" are allowed)", i, raw)
			}
			if _, dup := seen[mode]; dup {
				continue
			}
			seen[mode] = struct{}{}
			allowedModes = append(allowedModes, mode)
		}
	}

	allowedFullIPCmds, err := normalizeNonEmptyStringList("telegram.policy.allowed_full_ip_commands", pc.AllowedFullIPCommands)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	allowedSubSources, err := normalizeNonEmptyStringList("telegram.policy.allowed_subscription_sources", pc.AllowedSubscriptionSources)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	allowedSubStoreRes, err := normalizeNonEmptyStringList("telegram.policy.allowed_substore_resources", pc.AllowedSubStoreResources)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	trustedDL, err := normalizeNonEmptyStringList("telegram.policy.trusted_download_urls", pc.TrustedDownloadURLs)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	trustedPing, err := normalizeNonEmptyStringList("telegram.policy.trusted_ping_urls", pc.TrustedPingURLs)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	trustedSTUN, err := normalizeNonEmptyStringList("telegram.policy.trusted_stun_urls", pc.TrustedSTUNURLs)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}

	defaultPingURL := strings.TrimSpace(pc.DefaultPingURL)
	if defaultPingURL != "" && len(trustedPing) > 0 && !containsExactString(trustedPing, defaultPingURL) {
		return ResolvedTelegramPolicy{}, errors.New("serve config telegram.policy.default_ping_url must be listed in trusted_ping_urls when trusted_ping_urls is configured")
	}
	defaultDownloadURL := strings.TrimSpace(pc.DefaultDownloadURL)
	if defaultDownloadURL != "" && len(trustedDL) > 0 && !containsExactString(trustedDL, defaultDownloadURL) {
		return ResolvedTelegramPolicy{}, errors.New("serve config telegram.policy.default_download_url must be listed in trusted_download_urls when trusted_download_urls is configured")
	}

	if pc.Subconverter.Port < 0 || pc.Subconverter.Port > 65535 {
		return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.subconverter.port (%d) must be within [0, 65535]", pc.Subconverter.Port)
	}
	subCvtHosts, err := normalizeNonEmptyStringList("telegram.policy.subconverter.allowed_converter_hosts", pc.Subconverter.AllowedConverterHosts)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	subCvtPrefixes, err := normalizeNonEmptyStringList("telegram.policy.subconverter.allowed_converter_prefixes", pc.Subconverter.AllowedConverterPrefixes)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	subCvtForwardSources, err := normalizeNonEmptyStringList("telegram.policy.subconverter.allowed_forward_sources", pc.Subconverter.AllowedForwardSources)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	subCvtOwners, err := normalizeNonEmptyStringList("telegram.policy.subconverter.allowed_owners", pc.Subconverter.AllowedOwners)
	if err != nil {
		return ResolvedTelegramPolicy{}, err
	}
	for i, owner := range subCvtOwners {
		if !strings.HasPrefix(owner, "tg:") || len(owner) <= 3 {
			return ResolvedTelegramPolicy{}, fmt.Errorf("serve config telegram.policy.subconverter.allowed_owners[%d] must be an opaque internal owner namespace id (tg:<id>), never a raw Telegram UID", i)
		}
	}
	resolvedSubCvt := ResolvedTelegramSubconverterConfig{
		Template:                 strings.TrimSpace(pc.Subconverter.Template),
		Host:                     strings.TrimSpace(pc.Subconverter.Host),
		Port:                     pc.Subconverter.Port,
		Target:                   strings.TrimSpace(pc.Subconverter.Target),
		AllowedConverterHosts:    subCvtHosts,
		AllowedConverterPrefixes: subCvtPrefixes,
		AllowedForwardSources:    subCvtForwardSources,
		AllowedOwners:            subCvtOwners,
	}

	rl := ResolvedTelegramRenderLimits{
		RowsPerPage:       pc.RenderLimits.RowsPerPage,
		MaxPixelsPerPage:  pc.RenderLimits.MaxPixelsPerPage,
		MaxConcurrency:    pc.RenderLimits.MaxConcurrency,
		MaxPagesPerTask:   pc.RenderLimits.MaxPagesPerTask,
		FontPath:          normFontPath,
		MonoFontPath:      normMonoFontPath,
		MaxEncodedBytes:   pc.RenderLimits.MaxEncodedBytes,
		PhotoMaxDimension: pc.RenderLimits.PhotoMaxDimension,
		SpeedUnit:         normSpeedUnit,
		Timezone:          normTZ,
	}
	if rl.RowsPerPage == 0 {
		rl.RowsPerPage = DefaultTelegramRenderRowsPerPage
	}
	if rl.MaxPixelsPerPage == 0 {
		rl.MaxPixelsPerPage = DefaultTelegramRenderMaxPixelsPerPage
	}
	if rl.MaxConcurrency == 0 {
		rl.MaxConcurrency = DefaultTelegramRenderMaxConcurrency
	}
	if rl.MaxPagesPerTask == 0 {
		rl.MaxPagesPerTask = DefaultTelegramRenderMaxPagesPerTask
	}
	if rl.MaxEncodedBytes == 0 {
		rl.MaxEncodedBytes = DefaultTelegramRenderMaxEncodedBytes
	}
	if rl.PhotoMaxDimension == 0 {
		rl.PhotoMaxDimension = DefaultTelegramRenderPhotoMaxDimension
	}

	return ResolvedTelegramPolicy{
		Access: access.TelegramPolicy{
			AllowedBackends:            allowedBackends,
			AllowedModes:               allowedModes,
			MaxConcurrency:             pc.MaxConcurrency,
			MaxQueueDepth:              pc.MaxQueueDepth,
			MaxNodesPerTask:            pc.MaxNodesPerTask,
			DailyNodeUnitLimit:         pc.DailyNodeUnitLimit,
			DailyWorkLimit:             pc.DailyWorkLimit,
			MaxDownloadDurationS:       pc.MaxDownloadDurationS,
			MaxDownloadThreads:         pc.MaxDownloadThreads,
			AdminFullIPExempt:          pc.AdminFullIPExempt,
			AllowedFullIPCommands:      allowedFullIPCmds,
			AllowSubscriptionImport:    pc.AllowSubscriptionImport,
			AllowedSubscriptionSources: allowedSubSources,
			AllowedSubStoreResources:   allowedSubStoreRes,
		},
		TrustedDownloadURLs:          trustedDL,
		TrustedPingURLs:              trustedPing,
		TrustedSTUNURLs:              trustedSTUN,
		AllowDynamicAll:              pc.AllowDynamicAll,
		AllowExternalSubconverter:    pc.AllowExternalSubconverter,
		AllowPrivateRuleSubconverter: pc.AllowPrivateRuleSubconverter,
		DefaultPingURL:               defaultPingURL,
		DefaultDownloadURL:           defaultDownloadURL,
		Subconverter:                 resolvedSubCvt,
		RenderLimits:                 rl,
	}, nil
}

func containsExactString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func normalizeNonEmptyStringList(field string, items []string) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for i, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("serve config %s[%d] must not be empty", field, i)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

func secretValuesEqual(a, b string) bool {
	da := management.TokenDigest(a)
	db := management.TokenDigest(b)
	if subtle.ConstantTimeCompare(da[:], db[:]) == 1 {
		return true
	}
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta != "" && tb != "" {
		dta := management.TokenDigest(ta)
		dtb := management.TokenDigest(tb)
		if subtle.ConstantTimeCompare(dta[:], dtb[:]) == 1 {
			return true
		}
	}
	return false
}

func isValidEnvVarName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func validateRelativeRenderFontPath(field, raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("serve config %s must not contain NUL bytes", field)
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "ftp://") {
		return "", fmt.Errorf("serve config %s must be a local relative path inside telegram.resources_root, never a URL", field)
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return "", fmt.Errorf("serve config %s must be relative to telegram.resources_root, never an absolute path", field)
	}
	clean := filepath.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("serve config %s must not traverse outside telegram.resources_root", field)
	}
	switch strings.ToLower(filepath.Ext(clean)) {
	case ".ttf", ".otf", ".ttc":
	default:
		return "", fmt.Errorf("serve config %s must reference a local .ttf, .otf, or .ttc font file", field)
	}
	return filepath.ToSlash(clean), nil
}

func normalizeRenderSpeedUnit(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "decimal_mbps", "mb/s", "mbs":
		return DefaultTelegramRenderSpeedUnit, nil
	case "mbps", "bit", "mbit/s":
		return "mbps", nil
	case "binary_mibps", "binary", "mib/s":
		return "binary_mibps", nil
	default:
		return "", fmt.Errorf("serve config telegram.policy.render_limits.speed_unit %q is invalid (allowed: decimal_mbps, mbps, binary_mibps)", strings.TrimSpace(raw))
	}
}
