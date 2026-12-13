package telegram_test

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"

	"github.com/JJDonald/KoiGo/internal/telegram"
	"github.com/JJDonald/KoiGo/internal/telegram/fakeapi"
)

func makeTinyPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 0x10, G: 0x80, B: 0xC0, A: 0xFF})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestM14MediaClientMultipartValidationAndFaults(t *testing.T) {
	const token = "9007199254740993:SYNTHETIC_M14_MEDIA_TOKEN_SECRET"
	pngBytes := makeTinyPNG(t, 320, 180)

	// 1. Default AllowMedia=false keeps sendPhoto/sendDocument strictly forbidden (M12/M13 isolation).
	srvClosed, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: token,
		Me:            telegram.User{ID: 9007199254740993, IsBot: true, Username: "koigo_m14_test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvClosed.Close()

	cliClosed, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:   token,
		BaseURL: srvClosed.URL(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var _ telegram.MediaBotAPI = cliClosed

	if _, err := cliClosed.SendPhoto(context.Background(), telegram.SendPhotoParams{
		ChatID:   9007199254742001,
		Filename: "koigo-ping-01-p01.png",
		Photo:    pngBytes,
	}); !errors.Is(err, telegram.ErrForbidden) {
		t.Fatalf("AllowMedia=false sendPhoto got %v, want ErrForbidden", err)
	}
	if a := srvClosed.Audit(); a.ForbiddenCalls != 1 || len(a.ForbiddenMethods) != 1 || a.ForbiddenMethods[0] != "sendPhoto" {
		t.Fatalf("unexpected forbidden audit: %+v", a)
	}

	// 2. AllowMedia=true: valid sendPhoto and sendDocument uploads round-trip exact PNG bytes & metadata.
	srv, err := fakeapi.NewServer(fakeapi.ServerOptions{
		ExpectedToken: token,
		Me:            telegram.User{ID: 9007199254740993, IsBot: true, Username: "koigo_m14_test"},
		AllowMedia:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := telegram.NewHTTPClient(telegram.ClientOptions{
		Token:   token,
		BaseURL: srv.URL(),
	})
	if err != nil {
		t.Fatal(err)
	}

	msgPhoto, err := cli.SendPhoto(context.Background(), telegram.SendPhotoParams{
		ChatID:          9007199254742001,
		MessageThreadID: 77,
		Filename:        "koigo-ping-01-p01.png",
		Photo:           pngBytes,
		Caption:         "KoiGo · 香港 · 延迟测试",
		ProtectContent:  true,
	})
	if err != nil {
		t.Fatalf("SendPhoto: %v", err)
	}
	if msgPhoto.MessageID <= 0 || msgPhoto.Chat.ID != 9007199254742001 || !msgPhoto.ProtectContent {
		t.Fatalf("unexpected SendPhoto message: %+v", msgPhoto)
	}

	msgDoc, err := cli.SendDocument(context.Background(), telegram.SendDocumentParams{
		ChatID:         9007199254742001,
		Filename:       "koigo-speed-02-p03.png",
		Document:       pngBytes,
		Caption:        "KoiGo · 东京 · 下载测速（原图文件）",
		ProtectContent: true,
	})
	if err != nil {
		t.Fatalf("SendDocument: %v", err)
	}
	if msgDoc.MessageID <= msgPhoto.MessageID {
		t.Fatalf("expected strictly increasing message IDs: %d vs %d", msgPhoto.MessageID, msgDoc.MessageID)
	}

	audit := srv.Audit()
	if audit.SendPhotoCalls != 1 || audit.SendDocumentCalls != 1 || len(audit.UploadedMedia) != 2 {
		t.Fatalf("unexpected upload counts: photo=%d doc=%d uploaded=%d", audit.SendPhotoCalls, audit.SendDocumentCalls, len(audit.UploadedMedia))
	}
	u0 := audit.UploadedMedia[0]
	if u0.Method != "sendPhoto" || u0.FieldName != "photo" || u0.Filename != "koigo-ping-01-p01.png" ||
		u0.Width != 320 || u0.Height != 180 || !u0.ValidPNG || !u0.ProtectContent || u0.MessageThreadID != 77 ||
		!bytes.Equal(u0.PNG, pngBytes) {
		t.Fatalf("unexpected photo upload record: %+v", u0)
	}
	u1 := audit.UploadedMedia[1]
	if u1.Method != "sendDocument" || u1.FieldName != "document" || u1.Filename != "koigo-speed-02-p03.png" ||
		!u1.ValidPNG || !bytes.Equal(u1.PNG, pngBytes) {
		t.Fatalf("unexpected document upload record: %+v", u1)
	}

	// 3. Pre-send validation blocks invalid payloads BEFORE hitting HTTP.
	prePhotoCalls := srv.Audit().SendPhotoCalls
	badUploads := []telegram.SendPhotoParams{
		{ChatID: 0, Filename: "koigo-ping-01-p01.png", Photo: pngBytes},
		{ChatID: 123, Filename: "../escape.png", Photo: pngBytes},
		{ChatID: 123, Filename: "中文名.png", Photo: pngBytes},
		{ChatID: 123, Filename: "not-png.jpg", Photo: pngBytes},
		{ChatID: 123, Filename: "koigo-ping-01-p01.png", Photo: []byte("not-a-png")},
		{ChatID: 123, Filename: "koigo-ping-01-p01.png", Photo: pngBytes, Caption: strings.Repeat("字", 1025)},
	}
	for i, bp := range badUploads {
		if _, err := cli.SendPhoto(context.Background(), bp); !errors.Is(err, telegram.ErrInvalidMediaRequest) {
			t.Fatalf("bad upload[%d] got %v, want ErrInvalidMediaRequest", i, err)
		}
	}
	if srv.Audit().SendPhotoCalls != prePhotoCalls {
		t.Fatalf("invalid media params must not issue outbound HTTP calls")
	}

	// 4. Uncertain response & drop connection never leak bot token.
	srv.EnqueueSendPhotoFault(fakeapi.FaultOKTrueNullResult())
	if _, err := cli.SendPhoto(context.Background(), telegram.SendPhotoParams{
		ChatID: 9007199254742001, Filename: "koigo-ping-01-p01.png", Photo: pngBytes,
	}); !errors.Is(err, telegram.ErrUncertainResponse) {
		t.Fatalf("null result got %v, want ErrUncertainResponse", err)
	} else if strings.Contains(err.Error(), "SYNTHETIC_M14_MEDIA_TOKEN_SECRET") {
		t.Fatalf("error leaked bot token: %v", err)
	}

	srv.EnqueueSendDocumentFault(fakeapi.FaultDropConnection())
	if _, err := cli.SendDocument(context.Background(), telegram.SendDocumentParams{
		ChatID: 9007199254742001, Filename: "koigo-speed-01-p01.png", Document: pngBytes,
	}); err == nil {
		t.Fatalf("expected error on dropped connection")
	} else if strings.Contains(err.Error(), "SYNTHETIC_M14_MEDIA_TOKEN_SECRET") {
		t.Fatalf("transport error leaked bot token: %v", err)
	}
}
