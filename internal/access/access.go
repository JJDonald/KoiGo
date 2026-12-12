package access

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/JJDonald/KoiGo/internal/store"
)

var (
	ErrUnauthenticated = errors.New("access: authentication required")
	ErrForbidden       = errors.New("access: forbidden")
)

// PrincipalConfig is the admin-provided startup definition of one API caller principal.
// Tokens are read strictly from private environment variables (TokenEnv).
type PrincipalConfig struct {
	ID                         string   `yaml:"id" json:"id"`
	Name                       string   `yaml:"name" json:"name"`
	Role                       string   `yaml:"role" json:"role"`
	TokenEnv                   string   `yaml:"token_env" json:"token_env"`
	AllowedBackends            []string `yaml:"allowed_backends" json:"allowed_backends"`
	AllowedModes               []string `yaml:"allowed_modes" json:"allowed_modes"`
	MaxConcurrency             int      `yaml:"max_concurrency" json:"max_concurrency"`
	MaxQueueDepth              int      `yaml:"max_queue_depth" json:"max_queue_depth"`
	MaxNodesPerTask            int      `yaml:"max_nodes_per_task" json:"max_nodes_per_task"`
	DailyNodeUnitLimit         int      `yaml:"daily_node_unit_limit" json:"daily_node_unit_limit"`
	DailyWorkLimit             int      `yaml:"daily_work_limit" json:"daily_work_limit"`
	MaxDownloadDurationS       int64    `yaml:"max_download_duration_s" json:"max_download_duration_s"`
	MaxDownloadThreads         uint     `yaml:"max_download_threads" json:"max_download_threads"`
	AllowSubscriptionImport    bool     `yaml:"allow_subscription_import" json:"allow_subscription_import"`
	AllowedSubscriptionSources []string `yaml:"allowed_subscription_sources" json:"allowed_subscription_sources"`
	AllowedSubStoreResources   []string `yaml:"allowed_substore_resources" json:"allowed_substore_resources"`
}

// Principal is the validated, immutable runtime representation of an authenticated caller.
// Note: Role="admin" does NOT automatically unlock full unredacted IPs; v0.2 serves redacted views by default.
type Principal struct {
	ID                         string
	Name                       string
	Role                       string
	AllowedBackends            map[string]struct{}
	AllowedModes               map[string]struct{}
	MaxConcurrency             int
	MaxQueueDepth              int
	MaxNodesPerTask            int
	DailyNodeUnitLimit         int
	DailyWorkLimit             int
	MaxDownloadDurationS       int64
	MaxDownloadThreads         uint
	AllowSubscriptionImport    bool
	AllowedSubscriptionSources []string
	AllowedSubStoreResources   map[string]struct{}
}

// QuotaLimits returns the store-level quota constraints for this principal.
func (p *Principal) QuotaLimits() store.QuotaLimits {
	return store.QuotaLimits{
		MaxQueueDepth:      p.MaxQueueDepth,
		DailyNodeUnitLimit: p.DailyNodeUnitLimit,
		DailyWorkLimit:     p.DailyWorkLimit,
	}
}

// CanAccessBackend reports whether p is authorized to view or submit tasks to backendID.
func (p *Principal) CanAccessBackend(backendID string) bool {
	if p == nil {
		return false
	}
	_, ok := p.AllowedBackends[backendID]
	return ok
}

// CanUseMode reports whether p is authorized to run mode ("ping" or "speed").
func (p *Principal) CanUseMode(mode string) bool {
	if p == nil {
		return false
	}
	_, ok := p.AllowedModes[mode]
	return ok
}

// CanUseSubStoreResource reports whether p is authorized to use the named Sub-Store resource alias.
func (p *Principal) CanUseSubStoreResource(resourceID string) bool {
	if p == nil {
		return false
	}
	_, ok := p.AllowedSubStoreResources[resourceID]
	return ok
}

type tokenEntry struct {
	digest    [32]byte
	principal *Principal
}

// Authorizer maps Bearer tokens to immutable Principals using constant-time digest comparison.
type Authorizer struct {
	entries     []tokenEntry
	byPrincipal map[string]*Principal
}

// NewAuthorizer validates all principal configurations and loads their Bearer tokens strictly from env vars.
// Missing or empty token_env values fail startup cleanly.
func NewAuthorizer(configs []PrincipalConfig) (*Authorizer, error) {
	if len(configs) == 0 {
		return nil, errors.New("access: at least one principal must be configured")
	}
	auth := &Authorizer{
		entries:     make([]tokenEntry, 0, len(configs)),
		byPrincipal: make(map[string]*Principal, len(configs)),
	}
	seenDigests := make(map[[32]byte]string, len(configs))

	for i, c := range configs {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			return nil, fmt.Errorf("access: principals[%d].id is required", i)
		}
		if _, dup := auth.byPrincipal[id]; dup {
			return nil, fmt.Errorf("access: duplicate principal id %q", id)
		}

		envName := strings.TrimSpace(c.TokenEnv)
		if envName == "" {
			return nil, fmt.Errorf("access: principal %q requires token_env (tokens must come from private environment)", id)
		}
		rawTok, ok := os.LookupEnv(envName)
		if !ok || strings.TrimSpace(rawTok) == "" {
			return nil, fmt.Errorf("access: principal %q token_env %q is unset or empty", id, envName)
		}

		digest := sha256.Sum256([]byte(rawTok))
		if prevID, dup := seenDigests[digest]; dup {
			return nil, fmt.Errorf("access: principals %q and %q share the same Bearer token", prevID, id)
		}
		seenDigests[digest] = id

		role := strings.ToLower(strings.TrimSpace(c.Role))
		if role == "" {
			role = "user"
		}
		if role != "user" && role != "admin" {
			return nil, fmt.Errorf("access: principal %q has unsupported role %q", id, c.Role)
		}

		backends := make(map[string]struct{}, len(c.AllowedBackends))
		for _, b := range c.AllowedBackends {
			if b = strings.TrimSpace(b); b != "" {
				backends[b] = struct{}{}
			}
		}

		modes := make(map[string]struct{}, len(c.AllowedModes))
		for _, m := range c.AllowedModes {
			m = strings.ToLower(strings.TrimSpace(m))
			if m == "" {
				continue
			}
			if m != "ping" && m != "speed" {
				return nil, fmt.Errorf("access: principal %q has unsupported mode %q", id, m)
			}
			modes[m] = struct{}{}
		}
		if len(modes) == 0 {
			modes["ping"] = struct{}{}
		}

		maxConc := c.MaxConcurrency
		if maxConc <= 0 {
			maxConc = 1
		}
		maxQueue := c.MaxQueueDepth
		if maxQueue <= 0 {
			maxQueue = 4
		}
		maxNodes := c.MaxNodesPerTask
		if maxNodes <= 0 || maxNodes > 200 {
			maxNodes = 200
		}

		subSources := make([]string, 0, len(c.AllowedSubscriptionSources))
		for _, s := range c.AllowedSubscriptionSources {
			if s = strings.TrimSpace(s); s != "" {
				subSources = append(subSources, s)
			}
		}
		subStoreRes := make(map[string]struct{}, len(c.AllowedSubStoreResources))
		for _, r := range c.AllowedSubStoreResources {
			if r = strings.TrimSpace(r); r != "" {
				subStoreRes[r] = struct{}{}
			}
		}

		p := &Principal{
			ID:                         id,
			Name:                       c.Name,
			Role:                       role,
			AllowedBackends:            backends,
			AllowedModes:               modes,
			MaxConcurrency:             maxConc,
			MaxQueueDepth:              maxQueue,
			MaxNodesPerTask:            maxNodes,
			DailyNodeUnitLimit:         c.DailyNodeUnitLimit,
			DailyWorkLimit:             c.DailyWorkLimit,
			MaxDownloadDurationS:       c.MaxDownloadDurationS,
			MaxDownloadThreads:         c.MaxDownloadThreads,
			AllowSubscriptionImport:    c.AllowSubscriptionImport,
			AllowedSubscriptionSources: subSources,
			AllowedSubStoreResources:   subStoreRes,
		}
		auth.byPrincipal[id] = p
		auth.entries = append(auth.entries, tokenEntry{digest: digest, principal: p})
	}

	return auth, nil
}

// AuthenticateBearer validates an HTTP Authorization header containing "Bearer <token>".
// Scans all configured entries using constant-time SHA-256 comparison.
func (a *Authorizer) AuthenticateBearer(authHeader string) (*Principal, error) {
	if a == nil {
		return nil, ErrUnauthenticated
	}
	h := strings.TrimSpace(authHeader)
	if len(h) < 8 || !strings.EqualFold(h[:7], "Bearer ") {
		return nil, ErrUnauthenticated
	}
	token := strings.TrimSpace(h[7:])
	if token == "" {
		return nil, ErrUnauthenticated
	}
	gotDigest := sha256.Sum256([]byte(token))

	var matched *Principal
	for i := range a.entries {
		if subtle.ConstantTimeCompare(a.entries[i].digest[:], gotDigest[:]) == 1 {
			matched = a.entries[i].principal
		}
	}
	if matched == nil {
		return nil, ErrUnauthenticated
	}
	return matched, nil
}

// GetPrincipal looks up a principal by stable ID.
func (a *Authorizer) GetPrincipal(id string) (*Principal, bool) {
	if a == nil {
		return nil, false
	}
	p, ok := a.byPrincipal[id]
	return p, ok
}
