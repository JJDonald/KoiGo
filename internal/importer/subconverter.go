package importer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/api"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"gopkg.in/yaml.v3"
)

var (
	placeholderPattern = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
	directURIPrefixes  = []string{
		"ss://", "ssr://", "vmess://", "vless://", "trojan://",
		"hysteria://", "hysteria2://", "hy2://", "tuic://", "socks://", "socks5://",
	}
)

// SubconverterPolicy configures the optional, strictly controlled external subconverter template
// path (v0.3.3 Spec §4.3). It is COMPLETELY SEPARATE from Sub-Store and defaults to DISABLED.
//
// Four-way authorization is mandatory before forwarding ANY URL:
//  1. Enabled == true (and BuiltinMode == false; built-in converter returns unsupported)
//  2. Destination converter backend matches AllowedConverterHosts or AllowedConverterPrefixes
//  3. Caller OwnerID is explicitly listed in AllowedOwners
//  4. Source URL matches AllowedForwardSources (and if private_rule, AllowForwardPrivateURL == true)
type SubconverterPolicy struct {
	Enabled                  bool
	BuiltinMode              bool
	Template                 string // e.g. "https://$Host:$Port/sub?target=$Target&url=$EncodedURL"
	Host                     string // admin-approved server value for $Host
	Port                     int    // admin-approved server value for $Port
	Target                   string // admin-approved server value for $Target (e.g. "clash")
	AllowedConverterHosts    []string
	AllowedConverterPrefixes []string
	AllowedForwardSources    []string
	AllowedOwners            []string
	AllowForwardPrivateURL   bool
}

// HasTargetQueryParam reports whether rawURL ALREADY contains an actual query parameter named
// `target` (case-insensitive). Occurrences of "target" in the URL path, fragment, or inside another
// query parameter's value intentionally return false (Spec §4.3).
func HasTargetQueryParam(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.RawQuery == "" {
		return false
	}
	for _, seg := range strings.Split(u.RawQuery, "&") {
		if seg == "" {
			continue
		}
		rawKey := seg
		if eq := strings.IndexByte(seg, '='); eq >= 0 {
			rawKey = seg[:eq]
		}
		decKey, err := url.QueryUnescape(rawKey)
		if err != nil {
			decKey = rawKey
		}
		if strings.EqualFold(strings.TrimSpace(decKey), "target") {
			return true
		}
	}
	return false
}

// RenderSubconverterTemplate expands ONLY the 4 documented Koipy placeholders
// (`$Host`, `$Port`, `$Target`, `$EncodedURL`) using server-controlled values and single-pass
// URL query encoding of rawSourceURL. Unknown placeholders or unapproved destination converter
// URLs are rejected cleanly with safe *api.ImportError values (zero raw URL/secret leakage).
func RenderSubconverterTemplate(policy SubconverterPolicy, rawSourceURL string) (string, error) {
	tmpl := strings.TrimSpace(policy.Template)
	if tmpl == "" {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_template_missing",
			Message:    "subconverter template is not configured",
		}
	}

	// Reject any unknown $Placeholder before expansion.
	matches := placeholderPattern.FindAllString(tmpl, -1)
	hasEncodedURL := false
	for _, ph := range matches {
		switch ph {
		case "$Host", "$Port", "$Target":
			// allowed server-controlled placeholders
		case "$EncodedURL":
			hasEncodedURL = true
		default:
			return "", &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "subconverter_unknown_placeholder",
				Message:    "subconverter template contains an unknown placeholder",
			}
		}
	}
	if !hasEncodedURL {
		return "", &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "subconverter_template_missing_encoded_url",
			Message:    "subconverter template must include $EncodedURL",
		}
	}

	host := strings.TrimSpace(policy.Host)
	if strings.Contains(tmpl, "$Host") && (host == "" || strings.ContainsAny(host, " \t\r\n/@?#\\")) {
		return "", &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "subconverter_invalid_host",
			Message:    "subconverter $Host value is invalid",
		}
	}
	portStr := ""
	if strings.Contains(tmpl, "$Port") {
		if policy.Port < 1 || policy.Port > 65535 {
			return "", &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "subconverter_invalid_port",
				Message:    "subconverter $Port value must be between 1 and 65535",
			}
		}
		portStr = strconv.Itoa(policy.Port)
	}
	target := strings.TrimSpace(policy.Target)
	if strings.Contains(tmpl, "$Target") {
		if target == "" || strings.ContainsAny(target, " \t\r\n&?#/\\") {
			return "", &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "subconverter_invalid_target",
				Message:    "subconverter $Target value is invalid",
			}
		}
	}

	if _, err := parseStrictHTTPSURL(rawSourceURL); err != nil {
		return "", &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_subscription_url",
			Message:    "source URL for conversion must be a valid HTTPS URL without credentials",
		}
	}

	// Single-pass query encoding of the nested source URL as ONE parameter value (never double-encoded!).
	encodedSource := url.QueryEscape(strings.TrimSpace(rawSourceURL))

	rendered := strings.NewReplacer(
		"$Host", host,
		"$Port", portStr,
		"$Target", target,
		"$EncodedURL", encodedSource,
	).Replace(tmpl)

	u, err := parseStrictHTTPSURL(rendered)
	if err != nil {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_destination_invalid",
			Message:    "rendered subconverter URL must be a valid HTTPS URL without credentials",
		}
	}
	if !matchesConverterDestination(u, policy.AllowedConverterHosts, policy.AllowedConverterPrefixes) {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_destination_unapproved",
			Message:    "subconverter destination service is not on admin allowlist",
		}
	}
	return u.String(), nil
}

// AuthorizeConversion enforces the complete 4-way Spec §4.3 authorization check before any
// external subconverter request may be issued.
func AuthorizeConversion(policy SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string) (string, error) {
	if policy.BuiltinMode {
		return "", &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "subconverter_builtin_unsupported",
			Message:    "built-in subconverter is not supported; configure an approved external converter or disable conversion",
		}
	}
	if !policy.Enabled {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_disabled",
			Message:    "external subconverter forwarding is disabled by policy",
		}
	}
	if !containsExactTrimmed(policy.AllowedOwners, ownerID) {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_owner_unauthorized",
			Message:    "caller is not authorized to forward subscriptions to external subconverter",
		}
	}
	if isPrivateRule && !policy.AllowForwardPrivateURL {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_private_forward_forbidden",
			Message:    "forwarding private rule URLs to external subconverter is disabled by default",
		}
	}
	srcURL, err := parseStrictHTTPSURL(rawSourceURL)
	if err != nil {
		return "", &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_subscription_url",
			Message:    "source URL for conversion must be a valid HTTPS URL without credentials",
		}
	}
	if len(policy.AllowedForwardSources) == 0 || !matchesPrincipalSources(srcURL, policy.AllowedForwardSources) {
		return "", &api.ImportError{
			HTTPStatus: http.StatusForbidden,
			Code:       "subconverter_source_forward_forbidden",
			Message:    "source URL is not authorized for external subconverter forwarding",
		}
	}
	return RenderSubconverterTemplate(policy, rawSourceURL)
}

func matchesConverterDestination(u *url.URL, hosts []string, prefixes []string) bool {
	if len(hosts) == 0 && len(prefixes) == 0 {
		return false
	}
	hostOnly := strings.ToLower(u.Hostname())
	hostPort := strings.ToLower(u.Host)
	for _, h := range hosts {
		norm := normalizeApprovedHost(h)
		if norm != "" && (norm == hostOnly || norm == hostPort) {
			return true
		}
	}
	for _, rawP := range prefixes {
		ap, err := parseApprovedPrefix(rawP)
		if err == nil && matchApprovedPrefix(u, ap) {
			return true
		}
	}
	return false
}

func containsExactTrimmed(list []string, target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}
	for _, item := range list {
		if strings.TrimSpace(item) == t {
			return true
		}
	}
	return false
}

// MaxBodyBytes returns the configured bounded decompressed payload limit (default 2 MiB).
func (s *Service) MaxBodyBytes() int64 {
	if s == nil || s.subMaxBytes <= 0 {
		return DefaultMaxBodyBytes
	}
	return s.subMaxBytes
}

// InputHardMaxNodes returns the pre-filter raw node hard cap (default 200).
// Post-filter rules NEVER relax this input hard cap.
func (s *Service) InputHardMaxNodes() int {
	if s == nil || s.subMaxNodes <= 0 {
		return DefaultMaxNodes
	}
	return s.subMaxNodes
}

// NodePolicy returns the service's unified T07 node validation policy.
func (s *Service) NodePolicy() NodePolicy {
	if s == nil {
		return NodePolicy{}
	}
	return s.nodePolicy
}

// InspectUnsupportedDocumentContent detects age-encrypted armor, bare plaintext HTTP links, or
// bare direct proxy URIs inside raw document bytes so callers clearly distinguish "recognized" vs
// "readable" and NEVER forward them to a third-party converter to guess (Spec §4.1).
func InspectUnsupportedDocumentContent(body []byte) (code string, msg string, unsupported bool) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return "", "", false
	}
	if bytes.Contains(trimmed, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) || bytes.HasPrefix(trimmed, []byte("age-encryption.org/v1")) {
		return "source_age_encrypted_unsupported", "已识别 age 加密文档内容，当前未具备批准的解密实现且禁止转发给第三方转换", true
	}
	firstLine := string(trimmed)
	if nl := strings.IndexAny(firstLine, "\r\n"); nl >= 0 {
		firstLine = firstLine[:nl]
	}
	firstLower := strings.ToLower(strings.TrimSpace(firstLine))
	if strings.HasPrefix(firstLower, "http://") {
		return "source_plaintext_http_unsupported", "已识别明文 HTTP 内容，当前安全策略不支持读取且禁止发往第三方猜测转换", true
	}
	for _, pfx := range directURIPrefixes {
		if strings.HasPrefix(firstLower, pfx) {
			return "source_direct_uri_unsupported", "已识别直连协议 URI 内容，当前阶段不支持直接解析或发往第三方猜测转换", true
		}
	}
	return "", "", false
}

// SubscriptionDNS holds validated, safely-encoded public DNS metadata extracted synchronously
// from the same bounded subscription body (never raw unvalidated entries, never a second fetch).
type SubscriptionDNS struct {
	Servers []string
	Status  string // "absent" | "valid" | "invalid" | "unsupported"
	Reason  string
}

// ImportedSnapshot bundles validated nodes and validated subscription DNS metadata derived from
// a single bounded source payload (reply document, HTTPS subscription, external subconverter, or Sub-Store).
type ImportedSnapshot struct {
	Nodes []miaospeed.RequestNode
	DNS   SubscriptionDNS
}

// ParseAndValidateDocumentSnapshot validates an in-memory bounded document byte slice and
// synchronously extracts validated subscription DNS metadata from the same bytes.
func (s *Service) ParseAndValidateDocumentSnapshot(body []byte, hardMaxNodes int) (ImportedSnapshot, error) {
	maxBytes := s.MaxBodyBytes()
	if int64(len(body)) > maxBytes {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "import_payload_too_large",
			Message:    "document payload exceeds size limit",
		}
	}
	if code, msg, unsup := InspectUnsupportedDocumentContent(body); unsup {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       code,
			Message:    msg,
		}
	}
	effectiveMax := s.InputHardMaxNodes()
	if hardMaxNodes > 0 && hardMaxNodes < effectiveMax {
		effectiveMax = hardMaxNodes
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

// ParseAndValidateDocument validates an in-memory bounded document byte slice (e.g. a reply
// attachment) without ever interpreting filenames as host filesystem paths. Enforces body size,
// unsupported format detection (age/http/direct URI), Clash YAML parsing, pre-filter hard node
// cap, and unified T07 NodePolicy.
func (s *Service) ParseAndValidateDocument(body []byte, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := s.ParseAndValidateDocumentSnapshot(body, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

// ValidateLocalNodes validates already-parsed local nodes through the unified T07 NodePolicy
// and pre-filter input hard node cap.
func (s *Service) ValidateLocalNodes(nodes []miaospeed.RequestNode, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	if len(nodes) == 0 {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "empty_node_list",
			Message:    "local node input contained zero nodes",
		}
	}
	effectiveMax := s.InputHardMaxNodes()
	if hardMaxNodes > 0 && hardMaxNodes < effectiveMax {
		effectiveMax = hardMaxNodes
	}
	if len(nodes) > effectiveMax {
		return nil, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "node_count_exceeded",
			Message:    "local node count exceeds input hard limit",
		}
	}
	out := make([]miaospeed.RequestNode, len(nodes))
	for i, n := range nodes {
		if err := s.nodePolicy.ValidateNodeYAML(n.Payload); err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// ImportConvertedSubscriptionSnapshot fetches a pre-authorized external subconverter URL ONCE using
// the production SSRF-hardened HTTP transport and synchronously extracts validated nodes AND validated
// subscription DNS metadata from that single bounded response (never a second fetch).
func (s *Service) ImportConvertedSubscriptionSnapshot(ctx context.Context, principal *access.Principal, policy SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, hardMaxNodes int) (ImportedSnapshot, error) {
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
	renderedURL, err := AuthorizeConversion(policy, ownerID, isPrivateRule, rawSourceURL)
	if err != nil {
		return ImportedSnapshot{}, err
	}

	reqCtx, cancel := context.WithTimeout(context.WithValue(ctx, principalCtxKey{}, principal), s.subTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, renderedURL, nil)
	if err != nil {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "subconverter_destination_invalid",
			Message:    "failed to construct subconverter request",
		}
	}
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", "KoiGo-Restricted-Importer/0.3")

	// Share the production SSRF-hardened transport while enforcing destination allowlist on any allowed redirect hop.
	cvtClient := &http.Client{
		Transport: s.subClient.Transport,
		Timeout:   s.subTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !s.subAllowRedirects || len(via) >= maxRedirectHops {
				return errRedirectBlocked
			}
			if _, err := parseStrictHTTPSURL(req.URL.String()); err != nil {
				return &api.ImportError{
					HTTPStatus: http.StatusForbidden,
					Code:       "subconverter_destination_invalid",
					Message:    "subconverter redirect target is not a valid HTTPS URL",
				}
			}
			if !matchesConverterDestination(req.URL, policy.AllowedConverterHosts, policy.AllowedConverterPrefixes) {
				return &api.ImportError{
					HTTPStatus: http.StatusForbidden,
					Code:       "subconverter_destination_unapproved",
					Message:    "subconverter redirect target is not on admin allowlist",
				}
			}
			return nil
		},
	}

	resp, err := cvtClient.Do(req)
	if err != nil {
		return ImportedSnapshot{}, classifyFetchError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "subconverter_fetch_failed",
			Message:    "subconverter upstream returned non-200 status",
		}
	}

	body, err := readBoundedBody(resp, s.subMaxBytes)
	if err != nil {
		return ImportedSnapshot{}, err
	}
	if code, msg, unsup := InspectUnsupportedDocumentContent(body); unsup {
		return ImportedSnapshot{}, &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       code,
			Message:    msg,
		}
	}

	effectiveMax := s.InputHardMaxNodes()
	if hardMaxNodes > 0 && hardMaxNodes < effectiveMax {
		effectiveMax = hardMaxNodes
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

// ImportConvertedSubscription fetches a pre-authorized external subconverter URL using the exact
// same production HTTP transport, DNS public-IP dialer, redirect policy, timeout, 2 MiB body cap,
// and unified node validator as ImportSubscription.
func (s *Service) ImportConvertedSubscription(ctx context.Context, principal *access.Principal, policy SubconverterPolicy, ownerID string, isPrivateRule bool, rawSourceURL string, hardMaxNodes int) ([]miaospeed.RequestNode, error) {
	snap, err := s.ImportConvertedSubscriptionSnapshot(ctx, principal, policy, ownerID, isPrivateRule, rawSourceURL, hardMaxNodes)
	if err != nil {
		return nil, err
	}
	return snap.Nodes, nil
}

// ReadBoundedHTTPBody exposes the exact bounded decompressed HTTP body reader (2 MiB default, gzip
// bomb protection) for countable test/demo stand-ins without weakening production dialer checks.
func ReadBoundedHTTPBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("importer: nil HTTP response")
	}
	return readBoundedBody(resp, maxBytes)
}

// ErrNonPublicTarget reports whether err is the SSRF public-IP dial rejection.
func IsNonPublicTargetError(err error) bool {
	return errors.Is(err, errNonPublicTarget)
}

// ExtractSafeSubscriptionDNS inspects an optional top-level `dns:` section inside a Clash YAML
// subscription body and extracts ONLY safely-encoded public DNS server entries compatible with
// Miaospeed/Mihomo `DNSServers []string` (Spec §5.1).
//
// Status values:
//   - "absent":      no top-level `dns.nameserver` configured
//   - "valid":       one or more safely encoded public DNS servers extracted
//   - "invalid":     all configured entries were malformed or targeted non-public/local addresses
//   - "unsupported": entries used unsupported/unsafe encodings (e.g. dhcp://, system, interface suffix #eth0)
func ExtractSafeSubscriptionDNS(body []byte) (servers []string, status string, reason string) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, "absent", "subscription_dns_missing"
	}
	var root yaml.Node
	if err := yaml.Unmarshal(trimmed, &root); err != nil || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, "absent", "subscription_dns_missing"
	}
	doc := root.Content[0]
	var dnsNode *yaml.Node
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if strings.EqualFold(strings.TrimSpace(doc.Content[i].Value), "dns") {
			dnsNode = doc.Content[i+1]
			break
		}
	}
	if dnsNode == nil || dnsNode.Kind != yaml.MappingNode {
		return nil, "absent", "subscription_dns_missing"
	}

	var nsNode *yaml.Node
	for i := 0; i+1 < len(dnsNode.Content); i += 2 {
		if strings.EqualFold(strings.TrimSpace(dnsNode.Content[i].Value), "nameserver") {
			nsNode = dnsNode.Content[i+1]
			break
		}
	}
	if nsNode == nil || nsNode.Kind != yaml.SequenceNode || len(nsNode.Content) == 0 {
		return nil, "absent", "subscription_dns_missing"
	}

	seen := make(map[string]bool)
	sawUnsupported := false
	sawInvalid := false

	for _, elem := range nsNode.Content {
		if elem.Kind != yaml.ScalarNode {
			sawInvalid = true
			continue
		}
		enc, kind := validateAndEncodeSubDNS(elem.Value)
		switch kind {
		case "ok":
			if !seen[enc] {
				seen[enc] = true
				servers = append(servers, enc)
			}
		case "unsupported":
			sawUnsupported = true
		default:
			sawInvalid = true
		}
	}

	if len(servers) > 0 {
		if sawUnsupported {
			return servers, "valid", "subscription_dns_partial_unsupported_skipped"
		}
		return servers, "valid", ""
	}
	if sawUnsupported {
		return nil, "unsupported", "subscription_dns_encoding_unsupported"
	}
	if sawInvalid {
		return nil, "invalid", "subscription_dns_invalid_fallback_backend"
	}
	return nil, "absent", "subscription_dns_missing"
}

func validateAndEncodeSubDNS(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n;\"'`\\") {
		return "", "invalid"
	}
	lower := strings.ToLower(s)
	// Interface bindings (#eth0), dhcp://, system, rcode://, quic://, h3:// are unsupported encodings.
	if strings.Contains(s, "#") ||
		lower == "system" ||
		strings.HasPrefix(lower, "dhcp://") ||
		strings.HasPrefix(lower, "rcode://") ||
		strings.HasPrefix(lower, "quic://") ||
		strings.HasPrefix(lower, "h3://") {
		return "", "unsupported"
	}

	// Plain literal IP (e.g. "1.1.1.1" or "2606:4700:4700::1111") -> encode safely as host:53.
	if addr, err := netip.ParseAddr(s); err == nil {
		if !IsPublicUnicastIP(addr) {
			return "", "invalid"
		}
		return net.JoinHostPort(addr.Unmap().String(), "53"), "ok"
	}

	// Plain IP:port (e.g. "8.8.8.8:53").
	if !strings.Contains(s, "://") {
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			return "", "invalid"
		}
		portNum, pErr := strconv.Atoi(portStr)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return "", "invalid"
		}
		addr, aErr := netip.ParseAddr(host)
		if aErr != nil || !IsPublicUnicastIP(addr) {
			return "", "invalid"
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(portNum)), "ok"
	}

	// Explicit scheme: allow ONLY udp://, tcp://, tls://, https:// with public IP or valid non-forbidden domain.
	u, err := url.Parse(s)
	if err != nil || u.User != nil || strings.TrimSpace(u.Hostname()) == "" {
		return "", "invalid"
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "udp", "tcp", "tls", "https":
	default:
		return "", "unsupported"
	}
	host := strings.TrimSpace(u.Hostname())
	if addr, aErr := netip.ParseAddr(host); aErr == nil {
		if !IsPublicUnicastIP(addr) {
			return "", "invalid"
		}
		return u.String(), "ok"
	}
	normHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidDomainName(normHost) || isForbiddenDomain(normHost) {
		return "", "invalid"
	}
	return u.String(), "ok"
}

// FormatSafeImportError extracts a sanitized error code and message from an error (never echoing URLs).
func FormatSafeImportError(err error) (code string, msg string) {
	if err == nil {
		return "", ""
	}
	var ie *api.ImportError
	if errors.As(err, &ie) {
		return ie.Code, ie.Message
	}
	if errors.Is(err, context.Canceled) {
		return "import_cancelled", "输入读取已取消，未创建任务且未扣费"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "import_timeout", "输入读取超时，未创建任务且未扣费"
	}
	return fmt.Sprintf("import_failed"), "输入读取失败（细节已脱敏），未创建任务且未扣费"
}
