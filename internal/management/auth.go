package management

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	// ScopeGrantsLookup allows reading both `use` and `full_ip` grant fields in lookup responses.
	ScopeGrantsLookup = "grants:lookup"
	// ScopeGrantsLookupUse allows reading only `use` grant fields in lookup responses.
	ScopeGrantsLookupUse = "grants:lookup_use"
	// ScopeGrantsLookupFullIP allows reading only `full_ip` grant fields in lookup responses.
	ScopeGrantsLookupFullIP = "grants:lookup_full_ip"
	// ScopeGrantsChangeUse allows enabling/disabling `use` grants via POST /management/v1/grants/change.
	ScopeGrantsChangeUse = "grants:change_use"
	// ScopeGrantsChangeFullIP allows enabling/disabling `full_ip` grants via POST /management/v1/grants/change.
	ScopeGrantsChangeFullIP = "grants:change_full_ip"
	// ScopeGrantsReceipt allows reading caller-owned operation receipts via POST /management/v1/grants/receipt.
	ScopeGrantsReceipt = "grants:receipt"
)

var validScopes = map[string]struct{}{
	ScopeGrantsLookup:       {},
	ScopeGrantsLookupUse:    {},
	ScopeGrantsLookupFullIP: {},
	ScopeGrantsChangeUse:    {},
	ScopeGrantsChangeFullIP: {},
	ScopeGrantsReceipt:      {},
}

var (
	ErrUnauthenticated   = errors.New("management: authentication required")
	ErrForbidden         = errors.New("management: insufficient scope")
	ErrNonLoopbackListen = errors.New("management: listen address must be loopback-only")
)

// CallerConfig defines one independent portal/management API caller loaded from config.
// Tokens are read strictly from private environment variables (TokenEnv).
type CallerConfig struct {
	ID       string   `yaml:"id" json:"id"`
	TokenEnv string   `yaml:"token_env" json:"token_env"`
	Scopes   []string `yaml:"scopes" json:"scopes"`
}

// Caller is the validated, immutable runtime representation of an authenticated management caller.
type Caller struct {
	ID     string
	Scopes map[string]struct{}
}

// HasScope reports whether c was granted the exact management scope.
func (c *Caller) HasScope(scope string) bool {
	if c == nil {
		return false
	}
	_, ok := c.Scopes[scope]
	return ok
}

// CanLookupUse reports whether c may read general `use` grant fields in lookup responses.
func (c *Caller) CanLookupUse() bool {
	return c.HasScope(ScopeGrantsLookup) || c.HasScope(ScopeGrantsLookupUse)
}

// CanLookupFullIP reports whether c may read independent `full_ip` grant fields in lookup responses.
func (c *Caller) CanLookupFullIP() bool {
	return c.HasScope(ScopeGrantsLookup) || c.HasScope(ScopeGrantsLookupFullIP)
}

// CanLookupAny reports whether c has any authorized lookup scope.
func (c *Caller) CanLookupAny() bool {
	return c.CanLookupUse() || c.CanLookupFullIP()
}

// CanChangeUse reports whether c may mutate `use` grants.
func (c *Caller) CanChangeUse() bool {
	return c.HasScope(ScopeGrantsChangeUse)
}

// CanChangeFullIP reports whether c may mutate `full_ip` grants.
func (c *Caller) CanChangeFullIP() bool {
	return c.HasScope(ScopeGrantsChangeFullIP)
}

// CanChangeAny reports whether c has any authorized grant-change scope.
func (c *Caller) CanChangeAny() bool {
	return c.CanChangeUse() || c.CanChangeFullIP()
}

// CanReadReceipt reports whether c may query its own operation receipts.
func (c *Caller) CanReadReceipt() bool {
	return c.HasScope(ScopeGrantsReceipt)
}

type callerEntry struct {
	digest [32]byte
	caller *Caller
}

// Authorizer maps independent management Bearer tokens to Callers using constant-time SHA-256 comparison.
type Authorizer struct {
	entries  []callerEntry
	byCaller map[string]*Caller
}

// TokenDigest computes the SHA-256 digest of a raw secret for constant-time separation checks.
func TokenDigest(raw string) [32]byte {
	return sha256.Sum256([]byte(raw))
}

// NewAuthorizer validates all management caller definitions and loads their Bearer tokens strictly
// from environment variables. Any token matching forbiddenDigests (such as ordinary task API principal
// tokens, HMAC secrets, or DB encryption keys) is rejected at startup.
func NewAuthorizer(configs []CallerConfig, forbiddenDigests [][32]byte) (*Authorizer, error) {
	if len(configs) == 0 {
		return nil, errors.New("management: at least one caller must be configured when management is enabled")
	}
	auth := &Authorizer{
		entries:  make([]callerEntry, 0, len(configs)),
		byCaller: make(map[string]*Caller, len(configs)),
	}
	seenDigests := make([][32]byte, 0, len(configs))

	for i, c := range configs {
		id := strings.TrimSpace(c.ID)
		if id == "" || len(id) > 128 {
			return nil, fmt.Errorf("management: callers[%d].id must be 1-128 characters", i)
		}
		if _, dup := auth.byCaller[id]; dup {
			return nil, fmt.Errorf("management: duplicate caller id %q", id)
		}

		envName := strings.TrimSpace(c.TokenEnv)
		if !isValidEnvVarName(envName) {
			return nil, fmt.Errorf("management: caller %q requires a valid token_env environment variable name", id)
		}
		rawTok, ok := os.LookupEnv(envName)
		if !ok || strings.TrimSpace(rawTok) == "" {
			return nil, fmt.Errorf("management: caller %q token_env %q is unset or empty", id, envName)
		}

		digest := TokenDigest(rawTok)
		for _, forb := range forbiddenDigests {
			if subtle.ConstantTimeCompare(digest[:], forb[:]) == 1 {
				return nil, fmt.Errorf("management: caller %q Bearer token must be independent and must not reuse task API tokens or service secrets", id)
			}
		}
		for _, prev := range seenDigests {
			if subtle.ConstantTimeCompare(digest[:], prev[:]) == 1 {
				return nil, fmt.Errorf("management: caller %q shares a Bearer token with another management caller", id)
			}
		}
		seenDigests = append(seenDigests, digest)

		if len(c.Scopes) == 0 {
			return nil, fmt.Errorf("management: caller %q must declare at least one valid scope", id)
		}
		scopes := make(map[string]struct{}, len(c.Scopes))
		for _, rawScope := range c.Scopes {
			sc := strings.TrimSpace(rawScope)
			if _, ok := validScopes[sc]; !ok {
				return nil, fmt.Errorf("management: caller %q has unsupported scope %q", id, rawScope)
			}
			scopes[sc] = struct{}{}
		}

		caller := &Caller{
			ID:     id,
			Scopes: scopes,
		}
		auth.byCaller[id] = caller
		auth.entries = append(auth.entries, callerEntry{digest: digest, caller: caller})
	}

	return auth, nil
}

// AuthenticateBearer validates an HTTP Authorization header containing "Bearer <token>".
// Scans all configured entries using constant-time SHA-256 comparison.
func (a *Authorizer) AuthenticateBearer(authHeader string) (*Caller, error) {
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
	gotDigest := TokenDigest(token)

	var matched *Caller
	for i := range a.entries {
		if subtle.ConstantTimeCompare(a.entries[i].digest[:], gotDigest[:]) == 1 {
			matched = a.entries[i].caller
		}
	}
	if matched == nil {
		return nil, ErrUnauthenticated
	}
	return matched, nil
}

// ValidateLoopbackListenAddr verifies that addr is strictly a loopback TCP host:port address
// (127.0.0.0/8, ::1, or localhost) with an explicit numeric port 0..65535.
func ValidateLoopbackListenAddr(addr string) (string, int, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", 0, fmt.Errorf("%w: listen address is required", ErrNonLoopbackListen)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("%w: invalid host:port %q", ErrNonLoopbackListen, trimmed)
	}
	if host == "" {
		return "", 0, fmt.Errorf("%w: wildcard host is prohibited", ErrNonLoopbackListen)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("%w: invalid numeric port %q", ErrNonLoopbackListen, portStr)
	}

	if strings.EqualFold(host, "localhost") {
		return "localhost", port, nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", 0, fmt.Errorf("%w: host %q is not a loopback address", ErrNonLoopbackListen, host)
	}
	return ip.String(), port, nil
}

// ListenAddrsConflict reports whether two TCP listen addresses would bind the same non-zero port
// on overlapping interfaces (e.g. main ":8787" or "0.0.0.0:8787" vs management "127.0.0.1:8787").
func ListenAddrsConflict(mainAddr, mgmtAddr string) bool {
	mgmtHost, mgmtPort, err := ValidateLoopbackListenAddr(mgmtAddr)
	if err != nil || mgmtPort == 0 {
		return false
	}
	mainHost, mainPortStr, err := net.SplitHostPort(strings.TrimSpace(mainAddr))
	if err != nil {
		return false
	}
	mainPort, err := strconv.Atoi(mainPortStr)
	if err != nil || mainPort == 0 || mainPort != mgmtPort {
		return false
	}

	// Empty or unspecified wildcard main host overlaps loopback on the same port.
	if mainHost == "" || mainHost == "*" {
		return true
	}
	if mainIP := net.ParseIP(mainHost); mainIP != nil {
		if mainIP.IsUnspecified() {
			return true
		}
		if mgmtHost == "localhost" && mainIP.IsLoopback() {
			return true
		}
		return mainIP.String() == mgmtHost
	}
	if strings.EqualFold(mainHost, "localhost") {
		if mgmtHost == "localhost" {
			return true
		}
		if mgmtIP := net.ParseIP(mgmtHost); mgmtIP != nil && mgmtIP.IsLoopback() {
			return true
		}
	}
	return strings.EqualFold(mainHost, mgmtHost)
}

func isValidEnvVarName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}
