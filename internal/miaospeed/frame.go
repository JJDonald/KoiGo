package miaospeed

import (
	"encoding/json"
	"fmt"
)

// FrameKind classifies an incoming Miaospeed WebSocket SlaveResponse frame.
type FrameKind string

const (
	FrameError        FrameKind = "error"
	FrameQueuing      FrameKind = "queuing"
	FrameNodeProgress FrameKind = "node_progress"
	FrameResult       FrameKind = "result"
	FrameUnknown      FrameKind = "unknown"
)

// ParsedFrame is the classified, secret-scrubbed representation of one SlaveResponse frame.
type ParsedFrame struct {
	Kind             FrameKind
	ID               string
	MiaoSpeedVersion string
	Error            string

	// Populated on FrameQueuing and FrameNodeProgress.
	Queuing int

	// Populated on FrameNodeProgress.
	ProgressIndex int
	Record        *SlaveEntrySlot

	// Populated on FrameResult.
	ResultSummary *RequestSummary
	FinalResults  []SlaveEntrySlot
}

type rawSlaveResponse struct {
	ID               string         `json:"ID"`
	MiaoSpeedVersion string         `json:"MiaoSpeedVersion"`
	Error            string         `json:"Error"`
	Result           *rawSlaveTask  `json:"Result"`
	Progress         *SlaveProgress `json:"Progress"`
}

// ParseResponseFrame decodes a raw JSON frame from a Miaospeed backend and classifies it.
//
// Precedence (per docs/miaospeed-protocol.md section 4):
//  1. Non-empty Error -> FrameError (never swallowed by Progress/Result fields).
//  2. Non-nil Result -> FrameResult (echoed Request sensitive payloads are scrubbed immediately).
//  3. Non-nil Progress -> FrameQueuing if Record is completely zero-valued, else FrameNodeProgress.
//  4. Otherwise -> FrameUnknown.
func ParseResponseFrame(raw []byte) (ParsedFrame, error) {
	var wire rawSlaveResponse
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ParsedFrame{}, fmt.Errorf("miaospeed: decode SlaveResponse frame: %w", err)
	}

	frame := ParsedFrame{
		ID:               wire.ID,
		MiaoSpeedVersion: wire.MiaoSpeedVersion,
	}

	if wire.Error != "" {
		frame.Kind = FrameError
		frame.Error = wire.Error
		return frame, nil
	}

	if wire.Result != nil {
		frame.Kind = FrameResult
		frame.FinalResults = wire.Result.Results
		if wire.Result.Request != nil {
			frame.ResultSummary = &RequestSummary{
				BasicsID:    wire.Result.Request.Basics.ID,
				Slave:       wire.Result.Request.Basics.Slave,
				APIVersion:  wire.Result.Request.Configs.ApiVersion,
				NodeCount:   len(wire.Result.Request.Nodes),
				MatrixCount: len(wire.Result.Request.Options.Matrices),
			}
		}
		return frame, nil
	}

	if wire.Progress != nil {
		frame.Queuing = wire.Progress.Queuing
		if wire.Progress.Record.IsZeroRecord() {
			frame.Kind = FrameQueuing
			return frame, nil
		}
		rec := wire.Progress.Record
		frame.Kind = FrameNodeProgress
		frame.ProgressIndex = wire.Progress.Index
		frame.Record = &rec
		return frame, nil
	}

	frame.Kind = FrameUnknown
	return frame, nil
}
