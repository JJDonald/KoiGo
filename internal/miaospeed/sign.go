package miaospeed

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const emptyTokenPlaceholder = "SOME_TOKEN"

// MarshalOptions controls wire emission behavior without altering the signing projection.
type MarshalOptions struct {
	// OmitV1ApiVersionOnWire omits ApiVersion on the wire JSON when ApiVersion == APIV1.
	// By default (false), APIV1 explicitly sends ApiVersion:1 on the wire while signing with the V1 projection.
	// For APIV0, ApiVersion is always omitted on the wire.
	OmitV1ApiVersionOnWire bool

	// AllowAPIV3Wire permits marshaling API v3 requests. Kept false by default in v0.1 so
	// unverified upload-capable requests cannot be sent accidentally.
	AllowAPIV3Wire bool
}

// GenerateRandomSequence produces a cryptographically random non-empty token for RandomSequence.
func GenerateRandomSequence() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate random sequence: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// HashChallenge computes the Miaospeed cumulative SHA-512 challenge signature.
//
// Algorithm (matching AirportR/miaospeed utils/challenge.go):
//  1. Feed signingPayload bytes into a single SHA-512 hasher.
//  2. Build segment list: [token] + strings.Split(strings.TrimSpace(buildToken), "|").
//  3. For each segment (replacing empty segment "" with "SOME_TOKEN"), compute
//     hasher.Sum([]byte(segment)) — i.e., segment bytes concatenated with current raw digest —
//     and write the result back into the same running hasher without resetting.
//  4. Return base64.URLEncoding (with '=' padding) of the final SHA-512 digest.
func HashChallenge(token, buildToken, signingPayload string) string {
	segments := make([]string, 0, 4)
	segments = append(segments, token)
	segments = append(segments, strings.Split(strings.TrimSpace(buildToken), "|")...)

	hasher := sha512.New()
	_, _ = hasher.Write([]byte(signingPayload))

	for _, seg := range segments {
		if seg == "" {
			seg = emptyTokenPlaceholder
		}
		_, _ = hasher.Write(hasher.Sum([]byte(seg)))
	}

	return base64.URLEncoding.EncodeToString(hasher.Sum(nil))
}

func nonNilSlices(req Request) Request {
	out := req
	if out.Options.Matrices == nil {
		out.Options.Matrices = []MatrixEntry{}
	} else {
		copied := make([]MatrixEntry, len(out.Options.Matrices))
		copy(copied, out.Options.Matrices)
		out.Options.Matrices = copied
	}
	if out.Configs.DNSServers == nil {
		out.Configs.DNSServers = []string{}
	} else {
		copied := make([]string, len(out.Configs.DNSServers))
		copy(copied, out.Configs.DNSServers)
		out.Configs.DNSServers = copied
	}
	if out.Configs.Scripts == nil {
		out.Configs.Scripts = []Script{}
	} else {
		copied := make([]Script, len(out.Configs.Scripts))
		copy(copied, out.Configs.Scripts)
		out.Configs.Scripts = copied
	}
	if out.Nodes == nil {
		out.Nodes = []RequestNode{}
	} else {
		copied := make([]RequestNode, len(out.Nodes))
		copy(copied, out.Nodes)
		out.Nodes = copied
	}
	return out
}

func toWireConfigsV1(c RequestConfigs) wireConfigsV1 {
	return wireConfigsV1{
		STUNURL:           c.STUNURL,
		DownloadURL:       c.DownloadURL,
		DownloadDuration:  c.DownloadDuration,
		DownloadThreading: c.DownloadThreading,
		PingAverageOver:   c.PingAverageOver,
		PingAddress:       c.PingAddress,
		TaskRetry:         c.TaskRetry,
		DNSServers:        c.DNSServers,
		TaskTimeout:       c.TaskTimeout,
		Scripts:           c.Scripts,
	}
}

func toWireConfigsV2(c RequestConfigs) wireConfigsV2 {
	return wireConfigsV2{
		wireConfigsV1: toWireConfigsV1(c),
		ApiVersion:    int(c.ApiVersion),
	}
}

func toWireConfigsV3(c RequestConfigs) wireConfigsV3 {
	return wireConfigsV3{
		wireConfigsV2:   toWireConfigsV2(c),
		UploadURL:       c.UploadURL,
		UploadDuration:  c.UploadDuration,
		UploadThreading: c.UploadThreading,
	}
}

// BuildSigningProjection constructs the canonical compact UTF-8 JSON bytes used as input to HashChallenge.
//
// Key protocol invariants:
//   - Vendor and Challenge are forced to "" (matching Miaospeed Clone* behavior where Vendor is omitted in Clone).
//   - Empty slices are encoded as [] rather than null.
//   - RandomSequence must be non-empty; legacy V1 empty-RandomSequence compatibility path is rejected.
//   - API 0 and 1 project to V1 (10 base Configs fields, no ApiVersion, no upload fields).
//   - API 2 projects to V2 (10 base Configs fields + ApiVersion).
//   - API 3 projects to V3 (V2 + UploadURL, UploadDuration, UploadThreading).
//   - API 4 or any unknown version returns an error instead of guessing or producing a random challenge.
func BuildSigningProjection(req Request) ([]byte, error) {
	if strings.TrimSpace(req.RandomSequence) == "" {
		return nil, errors.New("miaospeed: RandomSequence must be non-empty (legacy empty-RandomSequence path is disallowed)")
	}

	norm := nonNilSlices(req)
	norm.Vendor = ""
	norm.Challenge = ""

	var wire any
	switch norm.Configs.ApiVersion {
	case APIV0, APIV1:
		wire = wireRequestV1{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV1(norm.Configs),
			Vendor:         "",
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      "",
		}
	case APIV2:
		wire = wireRequestV2{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV2(norm.Configs),
			Vendor:         "",
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      "",
		}
	case APIV3:
		wire = wireRequestV3{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV3(norm.Configs),
			Vendor:         "",
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      "",
		}
	default:
		return nil, fmt.Errorf("miaospeed: unsupported API version %d for signing projection (known projections: 0, 1, 2, 3)", norm.Configs.ApiVersion)
	}

	// encoding/json.Marshal uses compact UTF-8 with HTML escaping (&, <, >, U+2028, U+2029)
	// and exact struct declaration order, matching jsoniter.ConfigDefault.MarshalToString.
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("miaospeed: marshal signing projection: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	return []byte(trimmed), nil
}

// SignRequest computes the signing projection bytes and challenge signature for req.
// It requires a non-empty backend token (never silently allowing missing credentials).
func SignRequest(req Request, token, buildToken string) (challenge string, signingBytes []byte, err error) {
	if token == "" {
		return "", nil, errors.New("miaospeed: backend token must be non-empty")
	}
	signingBytes, err = BuildSigningProjection(req)
	if err != nil {
		return "", nil, err
	}
	challenge = HashChallenge(token, buildToken, string(signingBytes))
	return challenge, signingBytes, nil
}

// MarshalWireRequest signs req and marshals the final WebSocket JSON text payload with Vendor and Challenge populated.
func MarshalWireRequest(req Request, token, buildToken string, opts MarshalOptions) (wireBytes []byte, challenge string, err error) {
	if req.Configs.ApiVersion == APIV3 && !opts.AllowAPIV3Wire {
		return nil, "", errors.New("miaospeed: API v3 is disabled by default in v0.1 (requires verified upload capability gate)")
	}
	if req.Configs.ApiVersion != APIV0 && req.Configs.ApiVersion != APIV1 && req.Configs.ApiVersion != APIV2 && req.Configs.ApiVersion != APIV3 {
		return nil, "", fmt.Errorf("miaospeed: unsupported API version %d (refusing to guess or downgrade)", req.Configs.ApiVersion)
	}

	norm := nonNilSlices(req)
	if norm.Vendor == "" {
		norm.Vendor = VendorClash
	}

	challenge, _, err = SignRequest(norm, token, buildToken)
	if err != nil {
		return nil, "", err
	}
	norm.Challenge = challenge

	var wire any
	switch norm.Configs.ApiVersion {
	case APIV0:
		wire = wireRequestV1{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV1(norm.Configs),
			Vendor:         norm.Vendor,
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      norm.Challenge,
		}
	case APIV1:
		if opts.OmitV1ApiVersionOnWire {
			wire = wireRequestV1{
				Basics:         norm.Basics,
				Options:        norm.Options,
				Configs:        toWireConfigsV1(norm.Configs),
				Vendor:         norm.Vendor,
				Nodes:          norm.Nodes,
				RandomSequence: norm.RandomSequence,
				Challenge:      norm.Challenge,
			}
		} else {
			wire = wireRequestV2{
				Basics:         norm.Basics,
				Options:        norm.Options,
				Configs:        toWireConfigsV2(norm.Configs),
				Vendor:         norm.Vendor,
				Nodes:          norm.Nodes,
				RandomSequence: norm.RandomSequence,
				Challenge:      norm.Challenge,
			}
		}
	case APIV2:
		wire = wireRequestV2{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV2(norm.Configs),
			Vendor:         norm.Vendor,
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      norm.Challenge,
		}
	case APIV3:
		wire = wireRequestV3{
			Basics:         norm.Basics,
			Options:        norm.Options,
			Configs:        toWireConfigsV3(norm.Configs),
			Vendor:         norm.Vendor,
			Nodes:          norm.Nodes,
			RandomSequence: norm.RandomSequence,
			Challenge:      norm.Challenge,
		}
	}

	wireBytes, err = json.Marshal(wire)
	if err != nil {
		return nil, "", fmt.Errorf("miaospeed: marshal wire request: %w", err)
	}
	return wireBytes, challenge, nil
}
