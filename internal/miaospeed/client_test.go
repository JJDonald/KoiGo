package miaospeed

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestBuildWSURL(t *testing.T) {
	cases := []struct {
		name    string
		cfg     EndpointConfig
		want    string
		wantErr bool
	}{
		{
			name: "host:port with TLS and path",
			cfg:  EndpointConfig{Address: "slave.example.invalid:8765", Path: "/miaospeed/ws", TLS: true},
			want: "wss://slave.example.invalid:8765/miaospeed/ws",
		},
		{
			name: "host:port plaintext default root",
			cfg:  EndpointConfig{Address: "127.0.0.1:8765", TLS: false},
			want: "ws://127.0.0.1:8765/",
		},
		{
			name: "wss URL preserves reverse proxy prefix and appends path",
			cfg:  EndpointConfig{Address: "wss://edge.example.invalid/proxy/s1", Path: "/ws"},
			want: "wss://edge.example.invalid/proxy/s1/ws",
		},
		{
			name:    "rejects http scheme",
			cfg:     EndpointConfig{Address: "http://127.0.0.1:8765/ws"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := BuildWSURL(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", u)
				}
				return
			}
			if err != nil {
				t.Fatalf("BuildWSURL: %v", err)
			}
			if u.String() != tc.want {
				t.Fatalf("got %q, want %q", u.String(), tc.want)
			}
		})
	}
}

// verifyWireRequest mimics AirportR/miaospeed utils.GCFG.VerifyRequest against an incoming JSON frame.
func verifyWireRequest(raw []byte, token, buildToken string) (Request, bool, error) {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return Request{}, false, err
	}
	expected, _, err := SignRequest(req, token, buildToken)
	if err != nil {
		return req, false, err
	}
	return req, req.Challenge == expected, nil
}

func TestClientForwardSessionAPIv1Andv2(t *testing.T) {
	const (
		token      = "mock-secret-token"
		buildToken = "seg1|seg2"
	)

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxy/ws" {
			http.Error(w, "forbidden path", http.StatusForbidden)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		req, ok, err := verifyWireRequest(raw, token, buildToken)
		if err != nil || !ok {
			_ = conn.WriteJSON(map[string]any{"Error": "cannot verify the request, please check your token"})
			return
		}

		remoteID := "remote-task-01"
		// AirportR sends queuing frame when ApiVersion >= 2.
		if req.Configs.ApiVersion >= APIV2 {
			_ = conn.WriteJSON(map[string]any{
				"ID":               remoteID,
				"MiaoSpeedVersion": "4.8.0-mock",
				"Progress": map[string]any{
					"Index":   0,
					"Queuing": 1,
					"Record": map[string]any{
						"Grouping":       "",
						"ProxyInfo":      map[string]any{"Name": "", "Address": "", "Type": ""},
						"InvokeDuration": 0,
						"Matrices":       nil,
					},
				},
			})
		}

		results := make([]SlaveEntrySlot, 0, len(req.Nodes))
		for i, n := range req.Nodes {
			slot := SlaveEntrySlot{
				ProxyInfo:      ProxyInfo{Name: n.Name, Type: "Trojan"},
				InvokeDuration: int64(50 + i*10),
				Matrices: []MatrixResponse{
					{Type: MatrixRTTPing, Payload: `{"Value":32}`},
				},
			}
			results = append(results, slot)
			_ = conn.WriteJSON(map[string]any{
				"ID":               remoteID,
				"MiaoSpeedVersion": "4.8.0-mock",
				"Progress": map[string]any{
					"Index":   i,
					"Queuing": 0,
					"Record":  slot,
				},
			})
		}

		_ = conn.WriteJSON(map[string]any{
			"ID":               remoteID,
			"MiaoSpeedVersion": "4.8.0-mock",
			"Result": map[string]any{
				"Request": req,
				"Results": results,
			},
		})
	}))
	defer srv.Close()

	wsAddr := "ws" + strings.TrimPrefix(srv.URL, "http")

	for _, apiVer := range []APIVersion{APIV1, APIV2} {
		t.Run("api_v"+string(rune('0'+apiVer)), func(t *testing.T) {
			client, err := NewClient(EndpointConfig{
				Address:     wsAddr,
				Path:        "/proxy/ws",
				Token:       token,
				BuildToken:  buildToken,
				DialTimeout: 3 * time.Second,
				IdleTimeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			req := Request{
				Basics: RequestBasics{ID: "local-1", Slave: "s1", Invoker: "1001", Version: "0.1"},
				Options: RequestOptions{
					Matrices: []MatrixEntry{{Type: MatrixRTTPing}},
				},
				Configs: RequestConfigs{
					PingAverageOver: 1,
					TaskRetry:       1,
					TaskTimeout:     3000,
					ApiVersion:      apiVer,
				},
				Vendor: VendorClash,
				Nodes: []RequestNode{
					{Name: "Node-A", Payload: "name: Node-A\ntype: trojan\nserver: 192.0.2.1\nport: 443\n"},
				},
			}

			sess, err := client.DialAndSubmit(context.Background(), req)
			if err != nil {
				t.Fatalf("DialAndSubmit: %v", err)
			}
			defer sess.Close()

			var kinds []FrameKind
			for {
				f, err := sess.ReadFrame(context.Background())
				if err != nil {
					t.Fatalf("ReadFrame: %v", err)
				}
				kinds = append(kinds, f.Kind)
				if f.Kind == FrameResult {
					break
				}
			}

			if apiVer == APIV1 {
				if len(kinds) != 2 || kinds[0] != FrameNodeProgress || kinds[1] != FrameResult {
					t.Fatalf("API v1 frames = %v, want [node_progress result]", kinds)
				}
			} else {
				if len(kinds) != 3 || kinds[0] != FrameQueuing || kinds[1] != FrameNodeProgress || kinds[2] != FrameResult {
					t.Fatalf("API v2 frames = %v, want [queuing node_progress result]", kinds)
				}
			}
		})
	}

	t.Run("wrong token produces FrameError", func(t *testing.T) {
		client, err := NewClient(EndpointConfig{
			Address:    wsAddr,
			Path:       "/proxy/ws",
			Token:      "wrong-token",
			BuildToken: buildToken,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sess, err := client.DialAndSubmit(context.Background(), Request{
			Basics:  RequestBasics{ID: "bad-auth", Invoker: "1001"},
			Options: RequestOptions{Matrices: []MatrixEntry{{Type: MatrixRTTPing}}},
			Configs: RequestConfigs{ApiVersion: APIV2},
			Nodes:   []RequestNode{{Name: "n", Payload: "name: n\n"}},
		})
		if err != nil {
			t.Fatalf("DialAndSubmit: %v", err)
		}
		defer sess.Close()
		f, err := sess.ReadFrame(context.Background())
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if f.Kind != FrameError || !strings.Contains(f.Error, "cannot verify") {
			t.Fatalf("expected FrameError, got %+v", f)
		}
	})

	t.Run("HTTP 403 rejection surfaces StageWSUpgrade and HTTPStatus", func(t *testing.T) {
		client, err := NewClient(EndpointConfig{
			Address: wsAddr,
			Path:    "/wrong-path",
			Token:   token,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = client.DialAndSubmit(context.Background(), Request{
			Basics:  RequestBasics{ID: "bad-path", Invoker: "1001"},
			Options: RequestOptions{Matrices: []MatrixEntry{{Type: MatrixRTTPing}}},
			Configs: RequestConfigs{ApiVersion: APIV1},
			Nodes:   []RequestNode{{Name: "n", Payload: "name: n\n"}},
		})
		var te *TransportError
		if !errors.As(err, &te) || te.Stage != StageWSUpgrade || te.HTTPStatus != http.StatusForbidden {
			t.Fatalf("expected StageWSUpgrade HTTP 403, got %v", err)
		}
	})
}

func TestClientTLSDefaultVerifyAndCustomCA(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, _ = conn.ReadMessage()
		_ = conn.WriteJSON(map[string]any{"ID": "tls-ok", "Result": map[string]any{"Results": []any{}}})
	}))
	defer srv.Close()

	wssAddr := "wss" + strings.TrimPrefix(srv.URL, "https")
	req := Request{
		Basics:  RequestBasics{ID: "tls-test", Invoker: "1"},
		Options: RequestOptions{Matrices: []MatrixEntry{{Type: MatrixRTTPing}}},
		Configs: RequestConfigs{ApiVersion: APIV1},
		Nodes:   []RequestNode{{Name: "n1", Payload: "name: n1\n"}},
	}

	// Default TLS verifies certificates and MUST reject self-signed cert.
	strictClient, err := NewClient(EndpointConfig{
		Address:     wssAddr,
		Token:       "tok",
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := strictClient.DialAndSubmit(context.Background(), req); err == nil {
		t.Fatal("expected TLS certificate verification failure against untrusted self-signed cert")
	}

	// Providing the server's CA PEM must succeed cleanly without disabling verification.
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}

	caClient, err := NewClient(EndpointConfig{
		Address:     wssAddr,
		CACertPath:  caFile,
		Token:       "tok",
		DialTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient with CA: %v", err)
	}
	sess, err := caClient.DialAndSubmit(context.Background(), req)
	if err != nil {
		t.Fatalf("DialAndSubmit with custom CA: %v", err)
	}
	defer sess.Close()
	f, err := sess.ReadFrame(context.Background())
	if err != nil || f.Kind != FrameResult {
		t.Fatalf("expected FrameResult over verified TLS, got frame=%+v err=%v", f, err)
	}
}

func TestClientCancelReleasesConnectionAndRedactsProxySecrets(t *testing.T) {
	serverClosed := make(chan struct{})
	var closeOnce sync.Once
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			closeOnce.Do(func() { close(serverClosed) })
		}()
		// Read request then stall indefinitely until client closes.
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	client, err := NewClient(EndpointConfig{
		Address:     "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token:       "SUPER_SECRET_TOKEN_XYZ",
		BuildToken:  "SECRET_BUILD_SEG",
		DialTimeout: 3 * time.Second,
		IdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sess, err := client.DialAndSubmit(ctx, Request{
		Basics:  RequestBasics{ID: "cancel-me", Invoker: "1"},
		Options: RequestOptions{Matrices: []MatrixEntry{{Type: MatrixRTTPing}}},
		Configs: RequestConfigs{ApiVersion: APIV1},
		Nodes:   []RequestNode{{Name: "n1", Payload: "name: n1\n"}},
	})
	if err != nil {
		t.Fatalf("DialAndSubmit: %v", err)
	}
	defer sess.Close()

	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	_, err = sess.ReadFrame(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	select {
	case <-serverClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe WebSocket closure after client cancel")
	}

	// Verify proxy credential redaction on dial failure.
	badProxyClient, err := NewClient(EndpointConfig{
		Address:     "ws://127.0.0.1:1/ws",
		HTTPProxy:   "http://proxyuser:ULTRA_SECRET_PROXY_PASS@127.0.0.1:1",
		Token:       "SUPER_SECRET_TOKEN_XYZ",
		BuildToken:  "SECRET_BUILD_SEG",
		DialTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient bad proxy: %v", err)
	}
	_, err = badProxyClient.DialAndSubmit(context.Background(), Request{
		Basics:  RequestBasics{ID: "proxy-err", Invoker: "1"},
		Options: RequestOptions{Matrices: []MatrixEntry{{Type: MatrixRTTPing}}},
		Configs: RequestConfigs{ApiVersion: APIV1},
		Nodes:   []RequestNode{{Name: "n1", Payload: "name: n1\n"}},
	})
	if err == nil {
		t.Fatal("expected proxy dial error")
	}
	for _, secret := range []string{"ULTRA_SECRET_PROXY_PASS", "proxyuser", "SUPER_SECRET_TOKEN_XYZ", "SECRET_BUILD_SEG"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret %q: %s", secret, err.Error())
		}
	}
}
