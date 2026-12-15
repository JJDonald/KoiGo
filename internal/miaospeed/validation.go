package miaospeed

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// AirportR 4.8.0 (73799a5) SlaveRequestConfigsV1.Check() boundaries and fallback defaults.
const (
	MinDownloadDurationSec  int64 = 1
	MaxDownloadDurationSec  int64 = 30
	DefaultDownloadDuration int64 = 3

	MinDownloadThreading     uint = 1
	MaxDownloadThreading     uint = 32
	DefaultDownloadThreading uint = 1
	SequentialPingThreshold  uint = 8

	MinPingAverageOver uint16 = 1
	MaxPingAverageOver uint16 = 16

	MinTaskRetry     uint = 1
	MaxTaskRetry     uint = 10
	DefaultTaskRetry uint = 3

	MinTaskTimeoutMs     uint = 10
	MaxTaskTimeoutMs     uint = 10000
	DefaultTaskTimeoutMs uint = 5000
)

// PreflightPolicy controls strictness of v0.1 request validation.
type PreflightPolicy struct {
	// AllowLegacyV0 permits APIVersion 0 as legacy compatibility input (never auto-selected).
	AllowLegacyV0 bool
	// AllowAPIV3 permits APIVersion 3 (gated off in v0.1 unless explicitly enabled).
	AllowAPIV3 bool
}

// PreflightWarning records non-blocking compatibility or backend Check() notices.
type PreflightWarning struct {
	Code           string `json:"code"`
	Field          string `json:"field,omitempty"`
	RequestedValue any    `json:"requested_value,omitempty"`
	Note           string `json:"note"`
}

// PreflightResult summarizes blocking errors and non-blocking warnings from request validation.
type PreflightResult struct {
	Errors   []string           `json:"errors,omitempty"`
	Warnings []PreflightWarning `json:"warnings,omitempty"`
}

// OK reports whether there are no blocking preflight errors.
func (p PreflightResult) OK() bool {
	return len(p.Errors) == 0
}

// Err returns a combined error if there are blocking preflight errors, or nil if OK.
func (p PreflightResult) Err() error {
	if p.OK() {
		return nil
	}
	return fmt.Errorf("preflight validation failed: %s", strings.Join(p.Errors, "; "))
}

// ValidateRequest checks a Miaospeed Request against v0.1 protocol constraints and AirportR 4.8.0 Check() bounds.
func ValidateRequest(req Request, token string, policy PreflightPolicy) PreflightResult {
	var res PreflightResult

	if strings.TrimSpace(token) == "" {
		res.Errors = append(res.Errors, "backend token is required")
	}
	if strings.TrimSpace(req.Basics.Invoker) == "" {
		res.Errors = append(res.Errors, "Basics.Invoker is required")
	}
	if strings.TrimSpace(req.RandomSequence) == "" {
		res.Errors = append(res.Errors, "RandomSequence must be non-empty")
	}

	// API version validation (never guess or downgrade unknown versions).
	switch req.Configs.ApiVersion {
	case APIV1, APIV2:
		// Supported in v0.1.
	case APIV0:
		if !policy.AllowLegacyV0 {
			res.Errors = append(res.Errors, "API version 0 is legacy-only; set api_version=1 or 2 (or enable allow_legacy_v0 explicitly)")
		} else {
			res.Warnings = append(res.Warnings, PreflightWarning{
				Code:           "LEGACY_API_V0",
				Field:          "Configs.ApiVersion",
				RequestedValue: 0,
				Note:           "using legacy API v0 compatibility mode; wire request omits ApiVersion and signs with V1 projection",
			})
		}
	case APIV3:
		if !policy.AllowAPIV3 {
			res.Errors = append(res.Errors, "API version 3 (upload capability) is blocked by default in v0.1")
		}
	default:
		res.Errors = append(res.Errors, fmt.Sprintf("unsupported or unverified API version %d (v0.1 supports forward API 1 and 2; never guess v4)", req.Configs.ApiVersion))
	}

	// Vendor validation.
	vendor := req.Vendor
	if vendor == "" {
		vendor = VendorClash
	}
	if vendor != VendorClash && vendor != VendorLocal {
		res.Errors = append(res.Errors, fmt.Sprintf("unsupported Vendor %q (expected Clash or Local)", vendor))
	}

	// Matrices validation.
	if len(req.Options.Matrices) == 0 {
		res.Errors = append(res.Errors, "Options.Matrices must contain at least one matrix")
	}
	scriptIndex := make(map[string]Script, len(req.Configs.Scripts))
	ipScriptCount := 0
	for i, s := range req.Configs.Scripts {
		if strings.TrimSpace(s.ID) == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("Configs.Scripts[%d] has empty ID", i))
			continue
		}
		if _, dup := scriptIndex[s.ID]; dup {
			res.Errors = append(res.Errors, fmt.Sprintf("Configs.Scripts[%d]: duplicate script ID %q", i, s.ID))
			continue
		}
		if s.Type != ScriptTypeMedia && s.Type != ScriptTypeIP {
			res.Errors = append(res.Errors, fmt.Sprintf("Configs.Scripts[%d] (%q): unsupported script type %q (expected media or ip)", i, s.ID, s.Type))
			continue
		}
		if s.Type == ScriptTypeIP {
			ipScriptCount++
			if ipScriptCount > 1 {
				res.Errors = append(res.Errors, fmt.Sprintf("Configs.Scripts[%d] (%q): at most 1 ip-type GEO script is allowed per request (backend shares one GEO script for inbound and outbound)", i, s.ID))
				continue
			}
		}
		if strings.TrimSpace(s.Content) == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("Configs.Scripts[%d] (%q): script Content must be non-empty", i, s.ID))
			continue
		}
		scriptIndex[s.ID] = s
	}

	hasDownload := false
	hasUpload := false
	for i, m := range req.Options.Matrices {
		if !m.Type.IsKnown() {
			res.Errors = append(res.Errors, fmt.Sprintf("Options.Matrices[%d]: unknown matrix type %q", i, m.Type))
			continue
		}
		if m.Type == MatrixInvalid {
			res.Errors = append(res.Errors, fmt.Sprintf("Options.Matrices[%d]: INVALID matrix type is not allowed", i))
		}
		if m.Type == MatrixMaxHTTPPing {
			res.Warnings = append(res.Warnings, PreflightWarning{
				Code:           "MATRIX_UNREGISTERED_IN_480",
				Field:          fmt.Sprintf("Options.Matrices[%d]", i),
				RequestedValue: string(m.Type),
				Note:           "TEST_PING_MAX_CONN is commented out and unregistered in AirportR/miaospeed 4.8.0 (73799a5)",
			})
		}
		if m.Type.IsDownload() {
			hasDownload = true
		}
		if m.Type.IsUpload() {
			hasUpload = true
		}
		if m.Type == MatrixScriptTest {
			if strings.TrimSpace(m.Params) == "" {
				res.Errors = append(res.Errors, fmt.Sprintf("Options.Matrices[%d]: TEST_SCRIPT requires non-empty Params referencing Configs.Scripts[].ID", i))
			} else if sc, ok := scriptIndex[m.Params]; !ok {
				res.Errors = append(res.Errors, fmt.Sprintf("Options.Matrices[%d]: TEST_SCRIPT Params %q not found in Configs.Scripts", i, m.Params))
			} else if sc.Type != ScriptTypeMedia {
				res.Errors = append(res.Errors, fmt.Sprintf("Options.Matrices[%d]: TEST_SCRIPT Params %q references non-media script type %q", i, m.Params, sc.Type))
			}
		}
	}

	if hasUpload && req.Configs.ApiVersion < APIV3 {
		res.Errors = append(res.Errors, fmt.Sprintf("upload matrices require API v3 and backend upload support (current api_version=%d)", req.Configs.ApiVersion))
	}

	// Koipy doc constraint: DYNAMIC:ALL is not allowed on API v2.
	if req.Configs.ApiVersion == APIV2 && strings.EqualFold(strings.TrimSpace(req.Configs.DownloadURL), "DYNAMIC:ALL") {
		res.Errors = append(res.Errors, "Configs.DownloadURL=DYNAMIC:ALL is disallowed on API v2")
	}

	// Nodes validation.
	if len(req.Nodes) == 0 {
		res.Errors = append(res.Errors, "Nodes must contain at least one node")
	}
	for i, n := range req.Nodes {
		if strings.TrimSpace(n.Payload) == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("Nodes[%d] (%q): Payload must be non-empty", i, n.Name))
			continue
		}
		if vendor == VendorClash {
			if err := validateSingleClashNodeYAML(n.Payload); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("Nodes[%d] (%q): %v", i, n.Name, err))
			}
		}
	}

	// Non-blocking Check() boundary warnings (recorded rather than silently mutated so audit tracks requested vs backend fallback).
	if hasDownload {
		if req.Configs.DownloadDuration < MinDownloadDurationSec || req.Configs.DownloadDuration > MaxDownloadDurationSec {
			res.Warnings = append(res.Warnings, PreflightWarning{
				Code:           "DOWNLOAD_DURATION_OUT_OF_CHECK_BOUNDS",
				Field:          "Configs.DownloadDuration",
				RequestedValue: req.Configs.DownloadDuration,
				Note:           fmt.Sprintf("AirportR 4.8.0 Check() clamps out-of-range [1,30]s to default %ds", DefaultDownloadDuration),
			})
		}
		if req.Configs.DownloadThreading < MinDownloadThreading || req.Configs.DownloadThreading > MaxDownloadThreading {
			res.Warnings = append(res.Warnings, PreflightWarning{
				Code:           "DOWNLOAD_THREADING_OUT_OF_CHECK_BOUNDS",
				Field:          "Configs.DownloadThreading",
				RequestedValue: req.Configs.DownloadThreading,
				Note:           fmt.Sprintf("AirportR 4.8.0 Check() clamps out-of-range [1,32] to default %d", DefaultDownloadThreading),
			})
		} else if req.Configs.DownloadThreading > SequentialPingThreshold {
			res.Warnings = append(res.Warnings, PreflightWarning{
				Code:           "PING_SERIALIZED_BEFORE_SPEED",
				Field:          "Configs.DownloadThreading",
				RequestedValue: req.Configs.DownloadThreading,
				Note:           "when DownloadThreading > 8, AirportR 4.8.0 executes Ping sequentially before other macros",
			})
		}
	}
	if req.Configs.PingAverageOver != 0 && req.Configs.PingAverageOver > MaxPingAverageOver {
		res.Warnings = append(res.Warnings, PreflightWarning{
			Code:           "PING_AVERAGE_OVER_OUT_OF_CHECK_BOUNDS",
			Field:          "Configs.PingAverageOver",
			RequestedValue: req.Configs.PingAverageOver,
			Note:           "AirportR 4.8.0 Check() resets PingAverageOver outside [1,16] to 1",
		})
	}
	if req.Configs.TaskRetry != 0 && req.Configs.TaskRetry > MaxTaskRetry {
		res.Warnings = append(res.Warnings, PreflightWarning{
			Code:           "TASK_RETRY_OUT_OF_CHECK_BOUNDS",
			Field:          "Configs.TaskRetry",
			RequestedValue: req.Configs.TaskRetry,
			Note:           fmt.Sprintf("AirportR 4.8.0 Check() resets TaskRetry outside [1,10] to %d", DefaultTaskRetry),
		})
	}
	if req.Configs.TaskTimeout != 0 && (req.Configs.TaskTimeout < MinTaskTimeoutMs || req.Configs.TaskTimeout > MaxTaskTimeoutMs) {
		res.Warnings = append(res.Warnings, PreflightWarning{
			Code:           "TASK_TIMEOUT_OUT_OF_CHECK_BOUNDS",
			Field:          "Configs.TaskTimeout",
			RequestedValue: req.Configs.TaskTimeout,
			Note:           fmt.Sprintf("AirportR 4.8.0 Check() resets TaskTimeout outside [10,10000]ms to %dms", DefaultTaskTimeoutMs),
		})
	}

	return res
}

func validateSingleClashNodeYAML(payload string) error {
	var parsed any
	if err := yaml.Unmarshal([]byte(payload), &parsed); err != nil {
		return fmt.Errorf("Clash payload must be valid YAML: %w", err)
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		return fmt.Errorf("Clash payload must be a single node YAML mapping, not a list or scalar")
	}
	if _, hasProxies := m["proxies"]; hasProxies {
		return fmt.Errorf("Clash payload looks like an entire subscription (contains top-level 'proxies'); pass single-node YAML instead")
	}
	return nil
}
