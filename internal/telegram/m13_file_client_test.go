package telegram_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

func TestHTTPClientGetFileAndDownloadFileSecurity(t *testing.T) {
	const token = "900000001:SYNTH_M13_FILE_TOKEN_SECRET_XYZ"
	srv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: token,
		Me:            telegram.User{ID: 900000001, IsBot: true, Username: "m13_file_bot"},
		AllowGetFile:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:          token,
		BaseURL:        srv.URL(),
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Valid getFile + DownloadFile strictly via /bot<token>/getFile and /file/bot<token>/<path>.
	sample := []byte("proxies:\n  - name: HK Relay\n")
	srv.RegisterFile(fakeapi.RegisteredFile{
		FileID:   "doc_valid_1",
		FilePath: "documents/sub_valid_1.yaml",
		Content:  sample,
	})
	tf, err := client.GetFile(ctx, "doc_valid_1")
	if err != nil {
		t.Fatalf("GetFile(doc_valid_1) failed: %v", err)
	}
	got, err := client.DownloadFile(ctx, tf.FilePath, 4096)
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	if !bytes.Equal(got, sample) {
		t.Fatalf("downloaded content mismatch: got=%q want=%q", got, sample)
	}

	// 2. Missing file_size + chunked stream exceeding maxBytes MUST be rejected with ErrFileTooLarge!
	oversize := bytes.Repeat([]byte("A"), 2048)
	srv.RegisterFile(fakeapi.RegisteredFile{
		FileID:            "doc_chunked_big",
		FilePath:          "documents/chunked_big.yaml",
		Content:           oversize,
		OmitReportedSize:  true,
		OmitContentLength: true,
	})
	tfBig, err := client.GetFile(ctx, "doc_chunked_big")
	if err != nil || tfBig.FileSize != 0 {
		t.Fatalf("expected omitted file_size=0, got tf=%+v err=%v", tfBig, err)
	}
	if _, err := client.DownloadFile(ctx, tfBig.FilePath, 1024); !errors.Is(err, telegram.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on chunked stream exceeding limit, got %v", err)
	}

	// 3. Gzip bomb exceeding decompressed maxBytes MUST be rejected with ErrFileTooLarge!
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(bytes.Repeat([]byte("Z"), 8192))
	_ = gzw.Close()
	srv.RegisterFile(fakeapi.RegisteredFile{
		FileID:          "doc_gz_bomb",
		FilePath:        "documents/gz_bomb.yaml",
		Content:         gzBuf.Bytes(),
		ContentEncoding: "gzip",
	})
	tfGZ, err := client.GetFile(ctx, "doc_gz_bomb")
	if err != nil {
		t.Fatalf("GetFile(doc_gz_bomb): %v", err)
	}
	if _, err := client.DownloadFile(ctx, tfGZ.FilePath, 1024); !errors.Is(err, telegram.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge on gzip bomb, got %v", err)
	}

	// 4. 302 Redirect on /file/bot<token>/... MUST be rejected (never follow redirect with bot token)!
	srv.RegisterFile(fakeapi.RegisteredFile{
		FileID:           "doc_redir",
		FilePath:         "documents/redir.yaml",
		Content:          []byte("ignored"),
		RedirectLocation: "https://evil.example.invalid/steal",
	})
	tfRedir, err := client.GetFile(ctx, "doc_redir")
	if err != nil {
		t.Fatalf("GetFile(doc_redir): %v", err)
	}
	if _, err := client.DownloadFile(ctx, tfRedir.FilePath, 4096); !errors.Is(err, telegram.ErrFileDownloadRedirectForbidden) {
		t.Fatalf("expected ErrFileDownloadRedirectForbidden, got %v", err)
	}

	// 5. Path traversal, absolute URLs, and invalid file_id MUST be rejected locally before HTTP!
	for _, badPath := range []string{"../etc/passwd", "/abs/path", "https://evil.example.invalid/x", "a/../../b", "dir/file?x=1", ""} {
		if _, err := client.DownloadFile(ctx, badPath, 4096); !errors.Is(err, telegram.ErrInvalidFileRequest) {
			t.Fatalf("DownloadFile(%q) expected ErrInvalidFileRequest, got %v", badPath, err)
		}
	}
	for _, badID := range []string{"", "id with spaces", "../bad", "id?x=1"} {
		if _, err := client.GetFile(ctx, badID); !errors.Is(err, telegram.ErrInvalidFileRequest) {
			t.Fatalf("GetFile(%q) expected ErrInvalidFileRequest, got %v", badID, err)
		}
	}

	// 6. Transport failure errors MUST NEVER leak raw Bot Token or file_path!
	// Queue two drop faults so Go net/http's automatic keep-alive GET retry also fails.
	srv.EnqueueFileDownloadFault(fakeapi.FaultDropConnection())
	srv.EnqueueFileDownloadFault(fakeapi.FaultDropConnection())
	_, dropErr := client.DownloadFile(ctx, "documents/sub_valid_1.yaml", 4096)
	if dropErr == nil {
		t.Fatalf("expected error on dropped file download connection")
	}
	if strings.Contains(dropErr.Error(), token) || strings.Contains(dropErr.Error(), "SYNTH_M13_FILE_TOKEN_SECRET_XYZ") ||
		strings.Contains(dropErr.Error(), "sub_valid_1.yaml") {
		t.Fatalf("DownloadFile error leaked bot token or file_path: %q", dropErr.Error())
	}
}
