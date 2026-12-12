package miaospeed

// APIVersion represents the Miaospeed request protocol API version.
type APIVersion int

const (
	// APIV0 is the legacy pre-versioned V1 input accepted only for backward compatibility.
	APIV0 APIVersion = 0
	// APIV1 is the default forward V1 protocol (10 base config fields in signing projection).
	APIV1 APIVersion = 1
	// APIV2 appends ApiVersion to Configs in the signing projection and may emit a zero-record queuing Progress frame.
	APIV2 APIVersion = 2
	// APIV3 appends UploadURL, UploadDuration, UploadThreading to Configs in the signing projection.
	// It is gated off by default in KoiGo v0.1 because upload speed requires explicit backend capability verification.
	APIV3 APIVersion = 3
)

// VendorType identifies the proxy vendor implementation on the Miaospeed backend.
type VendorType string

const (
	VendorClash   VendorType = "Clash"
	VendorLocal   VendorType = "Local"
	VendorInvalid VendorType = "Invalid"
)

// ScriptType identifies the script category in Miaospeed Configs.Scripts.
type ScriptType string

const (
	ScriptTypeMedia ScriptType = "media"
	ScriptTypeIP    ScriptType = "ip"
)

// MatrixType represents a Miaospeed test matrix identifier.
type MatrixType string

const (
	MatrixAverageSpeed         MatrixType = "SPEED_AVERAGE"
	MatrixMaxSpeed             MatrixType = "SPEED_MAX"
	MatrixPerSecondSpeed       MatrixType = "SPEED_PER_SECOND"
	MatrixAverageUploadSpeed   MatrixType = "USPEED_AVERAGE"
	MatrixMaxUploadSpeed       MatrixType = "USPEED_MAX"
	MatrixPerSecondUploadSpeed MatrixType = "USPEED_PER_SECOND"

	MatrixUDPType MatrixType = "UDP_TYPE"

	MatrixInboundGeoIP  MatrixType = "GEOIP_INBOUND"
	MatrixOutboundGeoIP MatrixType = "GEOIP_OUTBOUND"

	MatrixScriptTest     MatrixType = "TEST_SCRIPT"
	MatrixHTTPPing       MatrixType = "TEST_PING_CONN"
	MatrixRTTPing        MatrixType = "TEST_PING_RTT"
	MatrixMaxHTTPPing    MatrixType = "TEST_PING_MAX_CONN" // Unregistered in AirportR/miaospeed 4.8.0 (73799a5)
	MatrixMaxRTTPing     MatrixType = "TEST_PING_MAX_RTT"
	MatrixTotalHTTPPing  MatrixType = "TEST_PING_TOTAL_CONN"
	MatrixTotalRTTPing   MatrixType = "TEST_PING_TOTAL_RTT"
	MatrixSDRTT          MatrixType = "TEST_PING_SD_RTT"
	MatrixSDHTTP         MatrixType = "TEST_PING_SD_CONN"
	MatrixHTTPCode       MatrixType = "TEST_HTTP_CODE"
	MatrixPacketLoss     MatrixType = "TEST_PING_PACKET_LOSS"
	MatrixHijack         MatrixType = "TEST_HIJACK_DETECTION"
	MatrixSleep          MatrixType = "DEBUG_SLEEP"
	MatrixInvalid        MatrixType = "INVALID"
)

// IsKnown reports whether m is one of the 20 documented matrices, DEBUG_SLEEP, or INVALID.
func (m MatrixType) IsKnown() bool {
	switch m {
	case MatrixAverageSpeed, MatrixMaxSpeed, MatrixPerSecondSpeed,
		MatrixAverageUploadSpeed, MatrixMaxUploadSpeed, MatrixPerSecondUploadSpeed,
		MatrixUDPType, MatrixInboundGeoIP, MatrixOutboundGeoIP,
		MatrixScriptTest, MatrixHTTPPing, MatrixRTTPing,
		MatrixMaxHTTPPing, MatrixMaxRTTPing,
		MatrixTotalHTTPPing, MatrixTotalRTTPing,
		MatrixSDRTT, MatrixSDHTTP, MatrixHTTPCode, MatrixPacketLoss,
		MatrixHijack, MatrixSleep, MatrixInvalid:
		return true
	default:
		return false
	}
}

// IsRegisteredInAirportR480 reports whether the matrix is registered in AirportR/miaospeed@73799a5.
// Notably, TEST_PING_MAX_CONN is commented out and unregistered in that tag.
func (m MatrixType) IsRegisteredInAirportR480() bool {
	if !m.IsKnown() || m == MatrixInvalid || m == MatrixMaxHTTPPing {
		return false
	}
	return true
}

// IsUpload reports whether the matrix requests upload speed testing.
func (m MatrixType) IsUpload() bool {
	switch m {
	case MatrixAverageUploadSpeed, MatrixMaxUploadSpeed, MatrixPerSecondUploadSpeed:
		return true
	default:
		return false
	}
}

// IsDownload reports whether the matrix requests download speed testing.
func (m MatrixType) IsDownload() bool {
	switch m {
	case MatrixAverageSpeed, MatrixMaxSpeed, MatrixPerSecondSpeed:
		return true
	default:
		return false
	}
}

// RequestBasics carries caller identification metadata in a SlaveRequest.
// Field order matches AirportR/miaospeed interfaces.SlaveRequestBasics.
type RequestBasics struct {
	ID        string
	Slave     string
	SlaveName string
	Invoker   string
	Version   string
}

// MatrixEntry selects a matrix type and optional parameter (e.g., Script ID for TEST_SCRIPT).
// Field order matches AirportR/miaospeed interfaces.SlaveRequestMatrixEntry.
type MatrixEntry struct {
	Type   MatrixType
	Params string
}

// RequestOptions carries node filters and requested test matrices.
// Field order matches AirportR/miaospeed interfaces.SlaveRequestOptions.
type RequestOptions struct {
	Filter   string
	Matrices []MatrixEntry
}

// Script describes an executable backend script in Configs.Scripts.
// Field order matches AirportR/miaospeed interfaces.Script.
type Script struct {
	ID            string
	Type          ScriptType
	Content       string
	TimeoutMillis uint64
}

// RequestConfigs contains all Miaospeed task configuration parameters across API v1/v2/v3.
// Actual wire/signing projection selects the exact subset of fields required by ApiVersion.
type RequestConfigs struct {
	STUNURL           string
	DownloadURL       string
	DownloadDuration  int64
	DownloadThreading uint
	PingAverageOver   uint16
	PingAddress       string
	TaskRetry         uint
	DNSServers        []string
	TaskTimeout       uint
	Scripts           []Script

	ApiVersion APIVersion

	UploadURL       string
	UploadDuration  int64
	UploadThreading uint
}

// RequestNode represents a single proxy node sent to Miaospeed.
// In Clash vendor mode, Payload must be a single-node YAML string.
// Field order matches AirportR/miaospeed interfaces.SlaveRequestNode.
type RequestNode struct {
	Name    string
	Payload string
}

// Request is the KoiGo protocol-layer representation of a Miaospeed SlaveRequest.
type Request struct {
	Basics         RequestBasics
	Options        RequestOptions
	Configs        RequestConfigs
	Vendor         VendorType
	Nodes          []RequestNode
	RandomSequence string
	Challenge      string
}

// wireConfigsV1 preserves exact AirportR/miaospeed SlaveRequestConfigsV1 JSON field order.
type wireConfigsV1 struct {
	STUNURL           string
	DownloadURL       string
	DownloadDuration  int64
	DownloadThreading uint
	PingAverageOver   uint16
	PingAddress       string
	TaskRetry         uint
	DNSServers        []string
	TaskTimeout       uint
	Scripts           []Script
}

// wireConfigsV2 preserves exact AirportR/miaospeed SlaveRequestConfigsV2 JSON field order.
type wireConfigsV2 struct {
	wireConfigsV1
	ApiVersion int
}

// wireConfigsV3 preserves exact AirportR/miaospeed SlaveRequestConfigsV3 JSON field order.
type wireConfigsV3 struct {
	wireConfigsV2
	UploadURL       string
	UploadDuration  int64
	UploadThreading uint
}

// wireRequestV1 preserves exact AirportR/miaospeed SlaveRequestV1 JSON field order.
type wireRequestV1 struct {
	Basics         RequestBasics
	Options        RequestOptions
	Configs        wireConfigsV1
	Vendor         VendorType
	Nodes          []RequestNode
	RandomSequence string
	Challenge      string
}

// wireRequestV2 preserves exact AirportR/miaospeed SlaveRequestV2 JSON field order.
type wireRequestV2 struct {
	Basics         RequestBasics
	Options        RequestOptions
	Configs        wireConfigsV2
	Vendor         VendorType
	Nodes          []RequestNode
	RandomSequence string
	Challenge      string
}

// wireRequestV3 preserves exact AirportR/miaospeed SlaveRequest (V3) JSON field order.
type wireRequestV3 struct {
	Basics         RequestBasics
	Options        RequestOptions
	Configs        wireConfigsV3
	Vendor         VendorType
	Nodes          []RequestNode
	RandomSequence string
	Challenge      string
}

// ProxyInfo describes a parsed proxy reported by the Miaospeed backend.
type ProxyInfo struct {
	Name    string `json:"Name"`
	Address string `json:"Address"`
	Type    string `json:"Type"`
}

// IsZero reports whether all ProxyInfo fields are empty.
func (p ProxyInfo) IsZero() bool {
	return p.Name == "" && p.Address == "" && p.Type == ""
}

// MatrixResponse is a single raw matrix entry returned in a SlaveEntrySlot.
type MatrixResponse struct {
	Type    MatrixType `json:"Type"`
	Payload string     `json:"Payload"`
}

// SlaveEntrySlot is a single node execution record in Progress or Result.
type SlaveEntrySlot struct {
	Grouping       string           `json:"Grouping"`
	ProxyInfo      ProxyInfo        `json:"ProxyInfo"`
	InvokeDuration int64            `json:"InvokeDuration"`
	Matrices       []MatrixResponse `json:"Matrices"`
}

// IsZeroRecord reports whether the slot is completely zero-valued, which distinguishes
// an API v2+ queuing notification frame from a real node-0 result or init-failure record.
func (s SlaveEntrySlot) IsZeroRecord() bool {
	return s.Grouping == "" &&
		s.ProxyInfo.IsZero() &&
		s.InvokeDuration == 0 &&
		len(s.Matrices) == 0
}

// IsBackendInitFailure reports whether the slot matches AirportR/miaospeed TestingPollItem.Yield's
// initialization/panic failure sentinel (InvokeDuration == -1 and empty Matrices).
func (s SlaveEntrySlot) IsBackendInitFailure() bool {
	return s.InvokeDuration < 0 && len(s.Matrices) == 0
}

// SlaveProgress is the incremental progress payload of a SlaveResponse.
type SlaveProgress struct {
	Index   int            `json:"Index"`
	Record  SlaveEntrySlot `json:"Record"`
	Queuing int            `json:"Queuing"`
}

// SlaveTask is the final result payload of a SlaveResponse.
// Request is intentionally omitted from public logs/events because it echoes sensitive payloads.
type SlaveTask struct {
	Request *RequestSummary  `json:"-"`
	Results []SlaveEntrySlot `json:"Results"`
}

// RequestSummary holds non-sensitive metadata extracted from an echoed Result.Request.
type RequestSummary struct {
	BasicsID   string     `json:"basics_id,omitempty"`
	Slave      string     `json:"slave,omitempty"`
	APIVersion APIVersion `json:"api_version"`
	NodeCount  int        `json:"node_count"`
	MatrixCount int       `json:"matrix_count"`
}

// rawSlaveTask is used internally during JSON unmarshaling so we can inspect metadata
// while discarding sensitive echoed nodes/scripts/payloads immediately.
type rawSlaveTask struct {
	Request *struct {
		Basics struct {
			ID    string `json:"ID"`
			Slave string `json:"Slave"`
		} `json:"Basics"`
		Options struct {
			Matrices []MatrixEntry `json:"Matrices"`
		} `json:"Options"`
		Configs struct {
			ApiVersion APIVersion `json:"ApiVersion"`
		} `json:"Configs"`
		Nodes []struct {
			Name string `json:"Name"`
		} `json:"Nodes"`
	} `json:"Request"`
	Results []SlaveEntrySlot `json:"Results"`
}

// SlaveResponse is a single WebSocket JSON frame received from a Miaospeed backend.
type SlaveResponse struct {
	ID               string         `json:"ID"`
	MiaoSpeedVersion string         `json:"MiaoSpeedVersion"`
	Error            string         `json:"Error"`
	Result           *SlaveTask     `json:"Result"`
	Progress         *SlaveProgress `json:"Progress"`
}
