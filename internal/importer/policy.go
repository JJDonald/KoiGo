package importer

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/JJDonald/KoiGo/internal/api"
	"gopkg.in/yaml.v3"
)

var nonPublicPrefixes = mustParsePrefixes(
	// IPv4 special-use & non-globally-routable ranges (RFC 6890 / RFC 5737 / RFC 6598).
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	// IPv6 special-use & non-globally-routable ranges.
	"::/128",
	"::1/128",
	"100::/64",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsPublicUnicastIP reports whether addr is a strictly globally-routable public unicast IP.
// IPv4-mapped IPv6 addresses are unmapped and validated as IPv4.
// Loopback, RFC1918, CGNAT, link-local, ULA, multicast, unspecified, broadcast,
// NAT64/Teredo/6to4, benchmarking, and RFC 5737/3849 documentation ranges all return false.
func IsPublicUnicastIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// dangerousNodeKeys lists normalized (lowercase, '_' -> '-') Clash/Mihomo keys that can
// redirect traffic through local interfaces/chains, read local files, or execute scripts/plugins.
var dangerousNodeKeys = map[string]string{
	// Traffic redirection / chaining / local interface binding
	"dialer-proxy":   "traffic_redirection_option",
	"detour":         "traffic_redirection_option",
	"interface-name": "traffic_redirection_option",
	"routing-mark":   "traffic_redirection_option",
	"tproxy":         "traffic_redirection_option",
	"redirect":       "traffic_redirection_option",
	"tun":            "traffic_redirection_option",
	"ebpf":           "traffic_redirection_option",
	"iptables":       "traffic_redirection_option",
	// Local file / socket references
	"ca":               "file_reference_option",
	"ca-file":          "file_reference_option",
	"ca-cert":          "file_reference_option",
	"ca-path":          "file_reference_option",
	"certificate":      "file_reference_option",
	"cert":             "file_reference_option",
	"cert-file":        "file_reference_option",
	"cert-path":        "file_reference_option",
	"private-key":      "file_reference_option",
	"private-key-file": "file_reference_option",
	"key-file":         "file_reference_option",
	"key-path":         "file_reference_option",
	"tls-cert":         "file_reference_option",
	"tls-key":          "file_reference_option",
	"client-cert":      "file_reference_option",
	"client-key":       "file_reference_option",
	"config-file":      "file_reference_option",
	"config-path":      "file_reference_option",
	"file":             "file_reference_option",
	"file-path":        "file_reference_option",
	"unix-socket":      "file_reference_option",
	"unix-path":        "file_reference_option",
	"uds":              "file_reference_option",
	// External scripts / plugins / providers / controllers
	"script":              "external_script_option",
	"scripts":             "external_script_option",
	"plugin":              "external_script_option",
	"plugin-opts":         "external_script_option",
	"proxy-providers":     "external_script_option",
	"rule-providers":      "external_script_option",
	"providers":           "external_script_option",
	"external-controller": "external_script_option",
	"external-ui":         "external_script_option",
	"exec":                "external_script_option",
	"command":             "external_script_option",
	"cmd":                 "external_script_option",
}

// allowedProxyTypes is the explicit allowlist of Clash/Mihomo proxy protocols accepted by KoiGo v0.2 (R05).
// Any local/pseudo routing type (direct, reject, relay, dns, file, select, etc.) or unknown protocol
// string is rejected before task admission and quota reservation across inline, subscription, and Sub-Store.
var allowedProxyTypes = map[string]struct{}{
	"ss":        {},
	"ssr":       {},
	"vmess":     {},
	"vless":     {},
	"trojan":    {},
	"snell":     {},
	"socks5":    {},
	"http":      {},
	"hysteria":  {},
	"hysteria2": {},
	"tuic":      {},
	"wireguard": {},
	"anytls":    {},
	"mieru":     {},
}

// forbiddenDomainSuffixes are always rejected regardless of admin allowlists.
var forbiddenDomainSuffixes = []string{
	"localhost",
	"local",
	"internal",
	"localdomain",
	"lan",
	"home.arpa",
	"arpa",
}

// NodePolicy validates individual single-node Clash YAML payloads against T07 security constraints:
//   - No local file references, external scripts/plugins, or traffic-redirection options.
//   - Valid proxy type, server, and port (1..65535).
//   - Node server IP must be strictly public unicast.
//   - Node server domain names are DENIED BY DEFAULT (remote-DNS trust boundary: the remote
//     Miaospeed backend resolves node domains using its own resolver, so unconstrained domains
//     cannot be guaranteed public); only domains matching admin AllowedDomainSuffixes are allowed.
type NodePolicy struct {
	AllowedDomainSuffixes []string
}

// NewNodePolicy normalizes admin-configured domain suffixes.
func NewNodePolicy(allowedSuffixes []string) NodePolicy {
	norm := make([]string, 0, len(allowedSuffixes))
	for _, raw := range allowedSuffixes {
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimPrefix(s, ".")
		s = strings.TrimSuffix(s, ".")
		if s == "" || isForbiddenDomain(s) {
			continue
		}
		norm = append(norm, s)
	}
	return NodePolicy{AllowedDomainSuffixes: norm}
}

// ValidateNodeYAML checks a single-node Clash YAML payload against the node policy.
// Returned errors are safe *api.ImportError values containing zero raw node content.
func (p NodePolicy) ValidateNodeYAML(payload string) error {
	if strings.TrimSpace(payload) == "" {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_payload",
			Message:    "node payload is empty",
		}
	}
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(payload), &root); err != nil {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_payload",
			Message:    "node payload is not valid YAML",
		}
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_payload",
			Message:    "node payload must be a single YAML mapping",
		}
	}
	doc := root.Content[0]

	// Recursively reject dangerous keys, file:// URIs, and nested `proxies:` documents.
	if err := scanDangerousYAML(doc, true); err != nil {
		return err
	}

	proxyType := strings.ToLower(strings.TrimSpace(mappingScalar(doc, "type")))
	if proxyType == "" {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_payload",
			Message:    "node missing required type field",
		}
	}
	if _, supported := allowedProxyTypes[proxyType]; !supported {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "unsupported_node_type",
			Message:    "node proxy type is not supported",
		}
	}

	portStr := strings.TrimSpace(mappingScalar(doc, "port"))
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > math.MaxUint16 {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_port",
			Message:    "node port must be an integer between 1 and 65535",
		}
	}

	server := strings.TrimSpace(mappingScalar(doc, "server"))
	if err := p.ValidateNodeServer(server); err != nil {
		return err
	}
	return nil
}

// ValidateNodeServer enforces T07's target policy on a node's `server` field.
func (p NodePolicy) ValidateNodeServer(rawServer string) error {
	host := strings.TrimSpace(rawServer)
	if host == "" {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_target",
			Message:    "node server target is required",
		}
	}
	// Strip optional IPv6 brackets.
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	// Reject scheme/path/whitespace/control characters or embedded port confusion.
	if strings.ContainsAny(host, " \t\r\n/@?#\\") {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_target",
			Message:    "node server target contains invalid characters",
		}
	}

	// Literal IP check: must be strictly public unicast.
	if addr, err := netip.ParseAddr(host); err == nil {
		if !IsPublicUnicastIP(addr) {
			return &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "forbidden_node_target",
				Message:    "node server IP is not a permitted public target",
			}
		}
		return nil
	}

	// Reject IPv4 shorthand / numeric-only obfuscation (e.g., decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1).
	if looksLikeObfuscatedIP(host) {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "forbidden_node_target",
			Message:    "node server target uses disallowed numeric host notation",
		}
	}

	// Domain target check: enforce valid DNS name, reject local/internal domains, and require
	// an explicit admin-configured AllowedDomainSuffixes match (remote-DNS trust boundary).
	normHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidDomainName(normHost) || isForbiddenDomain(normHost) {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "forbidden_node_target",
			Message:    "node server domain is not a permitted target",
		}
	}
	if !p.matchesAllowedDomain(normHost) {
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "unconstrained_node_domain",
			Message:    "node server domain is not authorized by domain policy",
		}
	}
	return nil
}

func (p NodePolicy) matchesAllowedDomain(normHost string) bool {
	for _, suffix := range p.AllowedDomainSuffixes {
		if normHost == suffix || strings.HasSuffix(normHost, "."+suffix) {
			return true
		}
	}
	return false
}

func scanDangerousYAML(node *yaml.Node, topLevel bool) error {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, c := range node.Content {
			if err := scanDangerousYAML(c, topLevel); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			normKey := normalizeYAMLKey(kNode.Value)

			if topLevel && normKey == "proxies" {
				return &api.ImportError{
					HTTPStatus: http.StatusUnprocessableEntity,
					Code:       "invalid_node_payload",
					Message:    "node payload must represent a single node, not a proxies list",
				}
			}
			if reason, bad := dangerousNodeKeys[normKey]; bad {
				return &api.ImportError{
					HTTPStatus: http.StatusUnprocessableEntity,
					Code:       "forbidden_node_option",
					Message:    fmt.Sprintf("node contains disallowed option (%s)", reason),
				}
			}
			// Catch additional *-file / *-script / *-cert / *-key / *-path file-reference keys.
			if strings.HasSuffix(normKey, "-file") || strings.HasSuffix(normKey, "-script") ||
				strings.HasSuffix(normKey, "-cert-path") || strings.HasSuffix(normKey, "-key-path") {
				return &api.ImportError{
					HTTPStatus: http.StatusUnprocessableEntity,
					Code:       "forbidden_node_option",
					Message:    "node contains disallowed file or script option",
				}
			}
			if err := scanDangerousYAML(vNode, false); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if err := scanDangerousYAML(item, false); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		lower := strings.ToLower(strings.TrimSpace(node.Value))
		if strings.HasPrefix(lower, "file://") {
			return &api.ImportError{
				HTTPStatus: http.StatusUnprocessableEntity,
				Code:       "forbidden_node_option",
				Message:    "node payload must not reference local files",
			}
		}
	case yaml.AliasNode:
		return &api.ImportError{
			HTTPStatus: http.StatusUnprocessableEntity,
			Code:       "invalid_node_payload",
			Message:    "YAML aliases are not permitted in node payloads",
		}
	}
	return nil
}

func normalizeYAMLKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	return strings.ReplaceAll(k, "_", "-")
}

func mappingScalar(m *yaml.Node, key string) string {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if strings.EqualFold(strings.TrimSpace(m.Content[i].Value), key) {
			if m.Content[i+1].Kind == yaml.ScalarNode {
				return m.Content[i+1].Value
			}
			return ""
		}
	}
	return ""
}

func isForbiddenDomain(normHost string) bool {
	for _, s := range forbiddenDomainSuffixes {
		if normHost == s || strings.HasSuffix(normHost, "."+s) {
			return true
		}
	}
	return false
}

func looksLikeObfuscatedIP(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, l := range labels {
		if l == "" {
			return true
		}
		if _, err := strconv.ParseUint(l, 0, 64); err != nil {
			allNumeric = false
			break
		}
	}
	return allNumeric
}

func isValidDomainName(host string) bool {
	if len(host) < 3 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return false
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	// TLD must not be all-numeric.
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}

var _ error = (*api.ImportError)(nil)
var _ = errors.New
