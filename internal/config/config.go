package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/JJDonald/KoiGo/internal/miaospeed"
	"gopkg.in/yaml.v3"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// FileConfig is the local private configuration schema for KoiGo v0.1 CLI.
// Secrets may be provided directly or via *_env references so config files can stay secret-free.
type FileConfig struct {
	Backend   BackendConfig   `yaml:"backend" json:"backend"`
	Defaults  DefaultsConfig  `yaml:"defaults" json:"defaults"`
	NodesFile string          `yaml:"nodes_file" json:"nodes_file"`
	Nodes     []NodeInputItem `yaml:"nodes" json:"nodes"`
}

// BackendConfig describes one forward Miaospeed backend endpoint and its credentials.
type BackendConfig struct {
	ID   string `yaml:"id" json:"id"`
	Name string `yaml:"name" json:"name"`

	Address string `yaml:"address" json:"address"`
	Path    string `yaml:"path" json:"path"`
	TLS     *bool  `yaml:"tls" json:"tls"`

	ServerName         string `yaml:"server_name" json:"server_name"`
	CACertPath         string `yaml:"ca_cert_path" json:"ca_cert_path"`
	ClientCertPath     string `yaml:"client_cert_path" json:"client_cert_path"`
	ClientKeyPath      string `yaml:"client_key_path" json:"client_key_path"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`

	HTTPProxy    string `yaml:"http_proxy" json:"http_proxy"`
	HTTPProxyEnv string `yaml:"http_proxy_env" json:"http_proxy_env"`

	APIVersion           *int   `yaml:"api_version" json:"api_version"`
	AllowLegacyV0        bool   `yaml:"allow_legacy_v0" json:"allow_legacy_v0"`
	OmitV1ApiVersionWire bool   `yaml:"omit_v1_api_version_on_wire" json:"omit_v1_api_version_on_wire"`
	Invoker              string `yaml:"invoker" json:"invoker"`
	Token                string `yaml:"token" json:"token"`
	TokenEnv             string `yaml:"token_env" json:"token_env"`
	BuildToken           string `yaml:"build_token" json:"build_token"`
	BuildTokenEnv        string `yaml:"build_token_env" json:"build_token_env"`

	DialTimeout  string `yaml:"dial_timeout" json:"dial_timeout"`
	WriteTimeout string `yaml:"write_timeout" json:"write_timeout"`
	IdleTimeout  string `yaml:"idle_timeout" json:"idle_timeout"`
	TotalTimeout string `yaml:"total_timeout" json:"total_timeout"`
}

// ScriptConfig defines a backend script loaded either inline or from a local file.
type ScriptConfig struct {
	ID            string               `yaml:"id" json:"id"`
	Type          miaospeed.ScriptType `yaml:"type" json:"type"`
	Content       string               `yaml:"content" json:"content"`
	File          string               `yaml:"file" json:"file"`
	TimeoutMillis uint64               `yaml:"timeout_ms" json:"timeout_ms"`
}

// DefaultsConfig holds default task execution parameters for CLI runs.
type DefaultsConfig struct {
	Mode              string         `yaml:"mode" json:"mode"`
	Matrices          []string       `yaml:"matrices" json:"matrices"`
	STUNURL           string         `yaml:"stun_url" json:"stun_url"`
	DownloadURL       string         `yaml:"download_url" json:"download_url"`
	DownloadDuration  int64          `yaml:"download_duration" json:"download_duration"`
	DownloadThreading uint           `yaml:"download_threading" json:"download_threading"`
	PingAverageOver   int64          `yaml:"ping_average_over" json:"ping_average_over"`
	PingAddress       string         `yaml:"ping_address" json:"ping_address"`
	TaskRetry         uint           `yaml:"task_retry" json:"task_retry"`
	DNSServers        []string       `yaml:"dns_servers" json:"dns_servers"`
	TaskTimeoutMs     uint           `yaml:"task_timeout_ms" json:"task_timeout_ms"`
	Scripts           []ScriptConfig `yaml:"scripts" json:"scripts"`
}

// NodeInputItem represents an explicit pre-parsed node with a single-node YAML payload.
type NodeInputItem struct {
	Name    string `yaml:"name" json:"name"`
	Payload string `yaml:"payload" json:"payload"`
}

// ResolvedConfig holds the loaded, env-resolved configuration plus path metadata.
type ResolvedConfig struct {
	BaseDir  string
	Raw      FileConfig
	Endpoint miaospeed.EndpointConfig
	APIVer   miaospeed.APIVersion
	Scripts  []miaospeed.Script
}

// PublicSummary is a credential-free view of ResolvedConfig safe for logging or validate stdout.
type PublicSummary struct {
	BackendID          string               `json:"backend_id,omitempty"`
	BackendName        string               `json:"backend_name,omitempty"`
	Endpoint           string               `json:"endpoint"`
	TLS                bool                 `json:"tls"`
	InsecureSkipVerify bool                 `json:"insecure_skip_verify"`
	HasCustomCA        bool                 `json:"has_custom_ca"`
	HasMTLS            bool                 `json:"has_mtls"`
	HTTPProxy          string               `json:"http_proxy,omitempty"`
	APIVersion         miaospeed.APIVersion `json:"api_version"`
	AllowLegacyV0      bool                 `json:"allow_legacy_v0"`
	Invoker            string               `json:"invoker"`
	TokenPresent       bool                 `json:"token_present"`
	BuildTokenPresent  bool                 `json:"build_token_present"`
	DialTimeout        string               `json:"dial_timeout"`
	WriteTimeout       string               `json:"write_timeout"`
	IdleTimeout        string               `json:"idle_timeout"`
	TotalTimeout       string               `json:"total_timeout,omitempty"`
}

// LoadFile reads a local YAML or JSON configuration file and resolves environment secret references.
func LoadFile(path string) (*ResolvedConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", path, err)
	}
	baseDir := filepath.Dir(path)
	return ParseConfig(data, baseDir)
}

// ParseConfig parses YAML/JSON config bytes and resolves relative cert/script paths against baseDir.
func ParseConfig(data []byte, baseDir string) (*ResolvedConfig, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	b := fc.Backend
	token, err := resolveConfigSecret("backend.token_env", b.Token, b.TokenEnv)
	if err != nil {
		return nil, err
	}
	buildToken, err := resolveConfigSecret("backend.build_token_env", b.BuildToken, b.BuildTokenEnv)
	if err != nil {
		return nil, err
	}
	proxyURL, err := resolveConfigSecret("backend.http_proxy_env", b.HTTPProxy, b.HTTPProxyEnv)
	if err != nil {
		return nil, err
	}

	if fc.Defaults.PingAverageOver < 0 || fc.Defaults.PingAverageOver > math.MaxUint16 {
		return nil, fmt.Errorf("defaults.ping_average_over (%d) out of valid uint16 range [0, %d]", fc.Defaults.PingAverageOver, math.MaxUint16)
	}

	useTLS := true
	if b.TLS != nil {
		useTLS = *b.TLS
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.Address)), "ws://") {
		useTLS = false
	}

	apiVer := miaospeed.APIV1
	if b.APIVersion != nil {
		apiVer = miaospeed.APIVersion(*b.APIVersion)
	}

	dialTimeout, err := parseOptionalDuration(b.DialTimeout, miaospeed.DefaultDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("backend.dial_timeout: %w", err)
	}
	writeTimeout, err := parseOptionalDuration(b.WriteTimeout, miaospeed.DefaultWriteTimeout)
	if err != nil {
		return nil, fmt.Errorf("backend.write_timeout: %w", err)
	}
	idleTimeout, err := parseOptionalDuration(b.IdleTimeout, miaospeed.DefaultIdleTimeout)
	if err != nil {
		return nil, fmt.Errorf("backend.idle_timeout: %w", err)
	}
	totalTimeout, err := parseOptionalDuration(b.TotalTimeout, 0)
	if err != nil {
		return nil, fmt.Errorf("backend.total_timeout: %w", err)
	}

	scripts := make([]miaospeed.Script, 0, len(fc.Defaults.Scripts))
	for i, sc := range fc.Defaults.Scripts {
		content := sc.Content
		if content == "" && sc.File != "" {
			fp := resolveRelativePath(baseDir, sc.File)
			rawScript, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("defaults.scripts[%d] (%q): read file %q: %w", i, sc.ID, sc.File, err)
			}
			content = string(rawScript)
		}
		scripts = append(scripts, miaospeed.Script{
			ID:            sc.ID,
			Type:          sc.Type,
			Content:       content,
			TimeoutMillis: sc.TimeoutMillis,
		})
	}

	ep := miaospeed.EndpointConfig{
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
		Preflight: miaospeed.PreflightPolicy{
			AllowLegacyV0: b.AllowLegacyV0,
		},
	}

	return &ResolvedConfig{
		BaseDir:  baseDir,
		Raw:      fc,
		Endpoint: ep,
		APIVer:   apiVer,
		Scripts:  scripts,
	}, nil
}

// PublicSummary returns a secret-free summary suitable for diagnostics and `koigo validate`.
func (r *ResolvedConfig) PublicSummary() PublicSummary {
	epStr := ""
	useTLS := r.Endpoint.TLS
	if u, err := miaospeed.BuildWSURL(r.Endpoint); err == nil {
		epStr = miaospeed.RedactURL(u.String())
		useTLS = u.Scheme == "wss"
	}
	totalStr := ""
	if r.Endpoint.TotalTimeout > 0 {
		totalStr = r.Endpoint.TotalTimeout.String()
	}
	return PublicSummary{
		BackendID:          r.Raw.Backend.ID,
		BackendName:        r.Raw.Backend.Name,
		Endpoint:           epStr,
		TLS:                useTLS,
		InsecureSkipVerify: r.Endpoint.InsecureSkipVerify,
		HasCustomCA:        r.Endpoint.CACertPath != "",
		HasMTLS:            r.Endpoint.ClientCertPath != "" && r.Endpoint.ClientKeyPath != "",
		HTTPProxy:          miaospeed.RedactURL(r.Endpoint.HTTPProxy),
		APIVersion:         r.APIVer,
		AllowLegacyV0:      r.Endpoint.Preflight.AllowLegacyV0,
		Invoker:            r.Raw.Backend.Invoker,
		TokenPresent:       strings.TrimSpace(r.Endpoint.Token) != "",
		BuildTokenPresent:  strings.TrimSpace(r.Endpoint.BuildToken) != "",
		DialTimeout:        r.Endpoint.DialTimeout.String(),
		WriteTimeout:       r.Endpoint.WriteTimeout.String(),
		IdleTimeout:        r.Endpoint.IdleTimeout.String(),
		TotalTimeout:       totalStr,
	}
}

// LoadNodes loads locally parsed nodes from nodesFile (if non-empty), or from config.Raw.NodesFile / config.Raw.Nodes.
// Remote subscription URLs are intentionally rejected in v0.1.
func (r *ResolvedConfig) LoadNodes(overrideNodesFile string) ([]miaospeed.RequestNode, error) {
	targetFile := strings.TrimSpace(overrideNodesFile)
	if targetFile == "" && strings.TrimSpace(r.Raw.NodesFile) != "" {
		targetFile = resolveRelativePath(r.BaseDir, r.Raw.NodesFile)
	}
	if targetFile != "" {
		lower := strings.ToLower(targetFile)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			return nil, errors.New("remote subscription URLs are not supported in v0.1; pass a local parsed node file")
		}
		return LoadNodesFromFile(targetFile)
	}
	if len(r.Raw.Nodes) > 0 {
		nodes := make([]miaospeed.RequestNode, len(r.Raw.Nodes))
		for i, item := range r.Raw.Nodes {
			nodes[i] = miaospeed.RequestNode{
				Name:    item.Name,
				Payload: item.Payload,
			}
		}
		return nodes, nil
	}
	return nil, errors.New("no nodes configured (provide --nodes <file> or configure nodes_file / nodes in config)")
}

// LoadNodesFromFile reads a local Clash YAML (with `proxies:`) or KoiGo structured node list (YAML/JSON)
// and converts each proxy entry into an independent single-node YAML Payload string.
// Input order and duplicate display names are strictly preserved.
func LoadNodesFromFile(path string) ([]miaospeed.RequestNode, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read nodes file %q: %w", path, err)
	}
	return ParseNodes(data)
}

// ParseNodes parses either:
//  1. Clash YAML document containing a `proxies:` sequence (each item marshaled to its own single-node YAML string),
//  2. YAML/JSON object containing `nodes: [{name, payload}]`, or
//  3. YAML/JSON top-level array `[{name, payload}]` (or array of raw Clash proxy mappings).
func ParseNodes(data []byte) ([]miaospeed.RequestNode, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse nodes YAML/JSON: %w", err)
	}
	if len(root.Content) == 0 {
		return nil, errors.New("nodes file is empty")
	}
	doc := root.Content[0]

	switch doc.Kind {
	case yaml.MappingNode:
		if proxies := findMappingValue(doc, "proxies"); proxies != nil {
			if proxies.Kind != yaml.SequenceNode {
				return nil, errors.New("Clash 'proxies' field must be a sequence")
			}
			return parseClashProxySequence(proxies)
		}
		if nodesSeq := findMappingValue(doc, "nodes"); nodesSeq != nil {
			if nodesSeq.Kind != yaml.SequenceNode {
				return nil, errors.New("'nodes' field must be a sequence")
			}
			return parseStructuredOrClashSequence(nodesSeq)
		}
		// Single Clash proxy mapping directly in file.
		return parseClashProxySequence(&yaml.Node{
			Kind:    yaml.SequenceNode,
			Content: []*yaml.Node{doc},
		})

	case yaml.SequenceNode:
		return parseStructuredOrClashSequence(doc)

	default:
		return nil, errors.New("unsupported nodes file format (expected Clash YAML with 'proxies:' or list of nodes)")
	}
}

func parseStructuredOrClashSequence(seq *yaml.Node) ([]miaospeed.RequestNode, error) {
	if len(seq.Content) == 0 {
		return nil, errors.New("node list is empty")
	}
	out := make([]miaospeed.RequestNode, 0, len(seq.Content))
	for i, elem := range seq.Content {
		if elem.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("nodes[%d] must be a mapping", i)
		}
		if payloadNode := findMappingValue(elem, "payload"); payloadNode != nil {
			var item NodeInputItem
			if err := elem.Decode(&item); err != nil {
				return nil, fmt.Errorf("decode nodes[%d]: %w", i, err)
			}
			if item.Name == "" {
				item.Name = fmt.Sprintf("node-%d", i)
			}
			out = append(out, miaospeed.RequestNode{
				Name:    item.Name,
				Payload: item.Payload,
			})
			continue
		}
		// Fallback: treat element as a Clash proxy mapping and serialize that single node to YAML.
		rn, err := marshalSingleClashNode(elem, i)
		if err != nil {
			return nil, err
		}
		out = append(out, rn)
	}
	return out, nil
}

func parseClashProxySequence(seq *yaml.Node) ([]miaospeed.RequestNode, error) {
	if len(seq.Content) == 0 {
		return nil, errors.New("Clash 'proxies' list is empty")
	}
	out := make([]miaospeed.RequestNode, 0, len(seq.Content))
	for i, elem := range seq.Content {
		if elem.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("proxies[%d] must be a YAML mapping", i)
		}
		rn, err := marshalSingleClashNode(elem, i)
		if err != nil {
			return nil, err
		}
		out = append(out, rn)
	}
	return out, nil
}

func marshalSingleClashNode(node *yaml.Node, idx int) (miaospeed.RequestNode, error) {
	name := ""
	if nameNode := findMappingValue(node, "name"); nameNode != nil {
		name = nameNode.Value
	}
	if name == "" {
		name = fmt.Sprintf("node-%d", idx)
	}

	// Copy node with block style (0) so even JSON-formatted Clash input serializes to clean YAML.
	cp := *node
	cp.Style = 0
	var doc yaml.Node
	doc.Kind = yaml.DocumentNode
	doc.Content = []*yaml.Node{&cp}

	rawYAML, err := yaml.Marshal(&doc)
	if err != nil {
		return miaospeed.RequestNode{}, fmt.Errorf("marshal single node %d (%q) to YAML: %w", idx, name, err)
	}
	return miaospeed.RequestNode{
		Name:    name,
		Payload: string(rawYAML),
	}, nil
}

func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if strings.EqualFold(m.Content[i].Value, key) {
			return m.Content[i+1]
		}
	}
	return nil
}

func resolveConfigSecret(fieldName, inline, envKey string) (string, error) {
	if inline != "" {
		return inline, nil
	}
	envKey = strings.TrimSpace(envKey)
	if envKey == "" {
		return "", nil
	}
	val, ok := os.LookupEnv(envKey)
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("%s references environment variable %q which is unset or empty", fieldName, envKey)
	}
	return val, nil
}

func resolveRelativePath(baseDir, p string) string {
	p = strings.TrimSpace(p)
	if p == "" || baseDir == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func parseOptionalDuration(s string, def time.Duration) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("duration %q must be non-negative", s)
	}
	return d, nil
}

// ParseMatrixSpecList parses matrix strings such as "TEST_PING_RTT", "SPEED_AVERAGE", or "TEST_SCRIPT:netflix".
func ParseMatrixSpecList(items []string) ([]miaospeed.MatrixEntry, error) {
	out := make([]miaospeed.MatrixEntry, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if idx := strings.IndexByte(s, ':'); idx > 0 {
			mtype := miaospeed.MatrixType(strings.TrimSpace(s[:idx]))
			params := strings.TrimSpace(s[idx+1:])
			out = append(out, miaospeed.MatrixEntry{Type: mtype, Params: params})
		} else {
			out = append(out, miaospeed.MatrixEntry{Type: miaospeed.MatrixType(s)})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no matrices specified")
	}
	return out, nil
}

// MarshalJSONString marshals v as indented or compact JSON.
func MarshalJSONString(v any, pretty bool) ([]byte, error) {
	if pretty {
		return json.MarshalIndent(v, "", "  ")
	}
	return json.Marshal(v)
}
