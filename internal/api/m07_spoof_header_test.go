package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JJDonald/KoiGo/internal/store"
	"github.com/JJDonald/KoiGo/internal/task"
)

func TestNormalAPIIgnoresSpoofedTelegramUIDAndOwnerHeaders(t *testing.T) {
	env := newAPITestEnv(t, 16, 10*time.Second, false)
	defer env.Close()

	// Seed a task owned by an isolated Telegram namespace owner `tg:id_synthetic_owner`.
	tgOwner := "tg:id_synthetic_owner"
	adm, err := env.store.AdmitTask(context.Background(), store.AdmitInput{
		OwnerID:        tgOwner,
		IdemHash:       store.HMACHash([]byte("s"), tgOwner, "tg-k1"),
		RequestHash:    store.HMACHash([]byte("s"), "tg-r1"),
		Mode:           task.ModePing,
		BackendIDs:     []string{"east"},
		DisplayAliases: []string{"n0"},
		PublicOptions:  store.PublicTaskOptions{BackendIDs: []string{"east"}, NodeCount: 1, SourceKind: "inline"},
		Limits:         store.QuotaLimits{MaxQueueDepth: 5, DailyNodeUnitLimit: 100},
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unauthenticated request with spoofed Telegram UID / owner headers MUST still return 401.
	reqNoAuth, _ := http.NewRequest(http.MethodGet, env.httpServer.URL+"/v1/tasks/"+adm.Task.ID, nil)
	reqNoAuth.Header.Set("X-Telegram-UID", "9007199254740993")
	reqNoAuth.Header.Set("X-Owner-ID", tgOwner)
	resp1, err := http.DefaultClient.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with spoofed headers and no Bearer token, got %d", resp1.StatusCode)
	}

	// 2. Authenticated static Bearer principal (alice) sending spoofed X-Telegram-UID / X-Owner-ID headers
	//    MUST NOT access the TG owner's task (404) and MUST create tasks strictly under "alice"!
	reqSpoofGet, _ := http.NewRequest(http.MethodGet, env.httpServer.URL+"/v1/tasks/"+adm.Task.ID, nil)
	reqSpoofGet.Header.Set("Authorization", "Bearer alice-secret-token")
	reqSpoofGet.Header.Set("X-Telegram-UID", "9007199254740993")
	reqSpoofGet.Header.Set("X-Owner-ID", tgOwner)
	resp2, err := http.DefaultClient.Do(reqSpoofGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when Bearer user spoofs X-Telegram-UID/X-Owner-ID to read TG task, got %d", resp2.StatusCode)
	}

	// 3. Task created by Bearer alice with spoofed X-Owner-ID must belong strictly to "alice", NOT tgOwner.
	body := `{"backend_ids":["east"],"mode":"ping","source":{"kind":"inline","nodes":[{"name":"HK-01","payload":"name: HK-01\n"}]}}`
	reqCreate, _ := http.NewRequest(http.MethodPost, env.httpServer.URL+"/v1/tasks", strings.NewReader(body))
	reqCreate.Header.Set("Content-Type", "application/json")
	reqCreate.Header.Set("Authorization", "Bearer alice-secret-token")
	reqCreate.Header.Set("Idempotency-Key", "spoof-create-1")
	reqCreate.Header.Set("X-Telegram-UID", "9007199254740993")
	reqCreate.Header.Set("X-Owner-ID", tgOwner)
	resp3, err := http.DefaultClient.Do(reqCreate)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for alice's own task create, got %d", resp3.StatusCode)
	}
	tgTasks, _, _, _, err := env.store.ListTasks(context.Background(), tgOwner, 10, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tgTasks) != 1 || tgTasks[0].ID != adm.Task.ID {
		t.Fatalf("spoofed X-Owner-ID polluted tgOwner tasks: %+v", tgTasks)
	}
}
