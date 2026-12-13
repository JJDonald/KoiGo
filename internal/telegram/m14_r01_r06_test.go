package telegram

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"github.com/JJDonald/KoiGo/internal/render"
	"github.com/JJDonald/KoiGo/internal/store"
)

func buildSyntheticNodesYAML(n int, nameFn func(i int) string) string {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "  - name: %q\n    type: ss\n    server: n%d.example.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: pass-%d\n",
			nameFn(i), i, i)
	}
	return b.String()
}

func queryResultDeliveries(t *testing.T, dbPath string) []store.TelegramResultDelivery {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query(`SELECT task_id, backend_id, page_index, delivery_status, retry_not_before FROM telegram_result_deliveries ORDER BY backend_id, page_index`)
	if err != nil {
		t.Fatalf("query deliveries: %v", err)
	}
	defer func() { _ = rows.Close() }()

	var out []store.TelegramResultDelivery
	for rows.Next() {
		var r store.TelegramResultDelivery
		var retryUnix int64
		if err := rows.Scan(&r.TaskID, &r.BackendID, &r.PageIndex, &r.DeliveryStatus, &retryUnix); err != nil {
			t.Fatalf("scan delivery: %v", err)
		}
		if retryUnix > 0 {
			r.RetryNotBefore = time.Unix(retryUnix, 0).UTC()
		}
		out = append(out, r)
	}
	return out
}

func TestM14_R01A_SubsequentPageRepaginationAndCompleteLineTextSplit(t *testing.T) {
	// Build 100 synthetic nodes where page 1 (rows 0..49) has short uniform names (smaller PNG)
	// and page 2 (rows 50..99) has dense unique Chinese+ASCII names (larger PNG).
	nodes100 := buildSyntheticNodesYAML(100, func(i int) string {
		if i < 50 {
			return fmt.Sprintf("HK-%02d", i+1)
		}
		return fmt.Sprintf("香港专线高速测速节点_测试名称_%03d_%s_%d", i+1, strings.Repeat("中文标签", 3), (i*7919)%9973)
	})

	t.Run("subsequent_page_repagination", func(t *testing.T) {
		// 1. Measure baseline page 1 & page 2 PNG sizes with 50 rows/page.
		hBase := newM14Harness(t, m14HarnessOpts{
			fontMode:        "cjk",
			rowsPerPage:     50,
			maxPagesPerTask: 8,
			maxNodesPerTask: 120,
			nodesYAML:       nodes100,
		})
		hBase.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
		hBase.botSrv.waitFor(t, "baseline 2x50 PNG pages", 12*time.Second, func() bool {
			return len(hBase.botSrv.uploads) >= 2
		})
		_, _, _, _, baseUps := hBase.botSrv.snapshot()
		p1Size := int64(len(baseUps[0].PNG))
		p2Size := int64(len(baseUps[1].PNG))
		if p2Size <= p1Size {
			t.Fatalf("expected page 2 PNG (%d B) > page 1 PNG (%d B) to reproduce R01-A", p2Size, p1Size)
		}

		// Set max_encoded_bytes strictly BETWEEN page 1 and page 2 sizes!
		capBytes := p1Size + (p2Size-p1Size)/2
		if capBytes <= p1Size {
			capBytes = p1Size + 1
		}
		t.Logf("R01-A sizes: page1=%d B, page2=%d B, cap=%d B", p1Size, p2Size, capBytes)

		hCap := newM14Harness(t, m14HarnessOpts{
			fontMode:        "cjk",
			rowsPerPage:     50,
			maxPagesPerTask: 8,
			maxEncodedBytes: capBytes,
			maxNodesPerTask: 120,
			nodesYAML:       nodes100,
		})
		hCap.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
		hCap.botSrv.waitFor(t, "re-paginated page 1 + split page 2 & 3 PNGs", 12*time.Second, func() bool {
			return len(hCap.botSrv.uploads) >= 3
		})
		time.Sleep(250 * time.Millisecond)

		_, _, _, _, capUps := hCap.botSrv.snapshot()
		if len(capUps) < 3 {
			t.Fatalf("expected >= 3 PNG uploads after page 2 repagination, got %d", len(capUps))
		}
		for i, u := range capUps {
			if int64(len(u.PNG)) > capBytes {
				t.Fatalf("upload[%d] (%s) exceeded max_encoded_bytes (%d > %d)", i, u.Filename, len(u.PNG), capBytes)
			}
			assertUploadedPNGValidAndClean(t, u, m13TestBotToken)
		}
		// Verify DB has sent delivery receipts for every emitted page (1, 2, 3...).
		deliveries := queryResultDeliveries(t, hCap.cfg.DBPath)
		sentBeA := 0
		for _, d := range deliveries {
			if d.BackendID == "beA" && d.PageIndex >= 1 && d.DeliveryStatus == store.TelegramDeliverySent {
				sentBeA++
			}
		}
		if sentBeA != len(capUps) {
			t.Fatalf("DB sent count (%d) != actual uploaded pages (%d)", sentBeA, len(capUps))
		}
	})

	t.Run("text_fallback_complete_lines_zero_dropped_rows", func(t *testing.T) {
		// Force complete text fallback on 100 dense rows (50/page) via tiny max_encoded_bytes=100!
		oTiny := render.DefaultRenderOptions()
		oTiny.RowsPerPage = 50
		oTiny.MaxEncodedBytes = 100
		oTiny.RouteLimits.DocumentMaxBytes = 100

		hTxt := newM14Harness(t, m14HarnessOpts{
			fontMode:              "cjk",
			rowsPerPage:           50,
			maxPagesPerTask:       12,
			maxNodesPerTask:       120,
			nodesYAML:             nodes100,
			renderOptionsOverride: &oTiny,
		})
		hTxt.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o demo")
		hTxt.botSrv.waitFor(t, "all 100 rows delivered across complete-line text messages", 15*time.Second, func() bool {
			for _, m := range hTxt.botSrv.sentMsgs {
				if strings.Contains(m.Text, "#100 ") {
					return true
				}
			}
			return false
		})
		time.Sleep(250 * time.Millisecond)

		sent, _, _, _, ups := hTxt.botSrv.snapshot()
		if len(ups) != 0 {
			t.Fatalf("expected 0 oversized PNG uploads when max_encoded_bytes=100, got %d", len(ups))
		}
		seenRows := make(map[int]bool, 100)
		textPagesSent := 0
		for _, m := range sent {
			if !strings.Contains(m.Text, "【KoiGo · beA") {
				continue
			}
			textPagesSent++
			if rc := utf8.RuneCountInString(m.Text); rc > MaxMessageTextRunes {
				t.Fatalf("text fallback message exceeded %d runes: %d", MaxMessageTextRunes, rc)
			}
			for _, line := range strings.Split(m.Text, "\n") {
				if !strings.HasPrefix(line, "#") {
					continue
				}
				// Every single row line MUST be complete (NEVER truncated mid-line like #86!).
				if !strings.HasSuffix(line, "| 可用") {
					t.Fatalf("truncated row line detected in text fallback: %q", line)
				}
				fields := strings.Fields(line[1:])
				if len(fields) > 0 {
					idx := 0
					for _, ch := range fields[0] {
						idx = idx*10 + int(ch-'0')
					}
					seenRows[idx] = true
				}
			}
		}
		for want := 1; want <= 100; want++ {
			if !seenRows[want] {
				t.Fatalf("row #%d was silently dropped during text fallback (seen %d/100 across %d text pages)", want, len(seenRows), textPagesSent)
			}
		}
		deliveries := queryResultDeliveries(t, hTxt.cfg.DBPath)
		sentBeA := 0
		for _, d := range deliveries {
			if d.BackendID == "beA" && d.PageIndex >= 1 && d.DeliveryStatus == store.TelegramDeliverySent {
				sentBeA++
			}
		}
		if sentBeA != textPagesSent {
			t.Fatalf("expected distinct SQLite sent receipt per text chunk (%d != %d)", sentBeA, textPagesSent)
		}
	})
}

func TestM14_R01B_OnDemandPagerEnforcesMaxEncodedBytes(t *testing.T) {
	// Exact Astra M14-R01-B counterexample:
	// 5 nodes, rows_per_page=2, max_pages_per_task=1, tight max_encoded_bytes between 1-row and 2-row page 2 size!
	nodes5 := buildSyntheticNodesYAML(5, func(i int) string {
		if i < 2 {
			return fmt.Sprintf("N%d", i+1)
		}
		return fmt.Sprintf("香港专线按需翻页节点_%02d_超长中文测试标签_%d", i+1, (i+1)*137)
	})

	// Measure baseline 2-row page 2 PNG size and 1-row page 2 PNG size!
	hBase := newM14Harness(t, m14HarnessOpts{
		fontMode:        "cjk",
		rowsPerPage:     2,
		maxPagesPerTask: 8,
		nodesYAML:       nodes5,
	})
	hBase.sendCmdAndConfirm(m13TestAdminUID, "/speed?s=beA&sort=o demo")
	hBase.botSrv.waitFor(t, "baseline 3 speed pages", 8*time.Second, func() bool {
		return len(hBase.botSrv.uploads) >= 3
	})
	_, _, _, _, baseUps := hBase.botSrv.snapshot()
	p1Bytes := int64(len(baseUps[0].PNG))
	p2Bytes := int64(len(baseUps[1].PNG))
	// Set cap strictly below 2-row page 2 size (e.g., p2Bytes - 4000, still >= 1-row PNG size)
	// or if p1Bytes < p2Bytes, strictly between them so page 1 passes and on-demand page 2 MUST repaginate!
	capBytes := p2Bytes - 2000
	if p1Bytes < p2Bytes && capBytes <= p1Bytes {
		capBytes = p1Bytes + (p2Bytes-p1Bytes)/2
	}
	t.Logf("R01-B sizes: page1=%d B, page2(2rows)=%d B, cap=%d B", p1Bytes, p2Bytes, capBytes)

	h := newM14Harness(t, m14HarnessOpts{
		fontMode:        "cjk",
		rowsPerPage:     2,
		maxPagesPerTask: 1,
		maxEncodedBytes: capBytes,
		nodesYAML:       nodes5,
	})
	h.sendCmdAndConfirm(m13TestAdminUID, "/speed?s=beA&sort=o demo")

	var pagerMsgID int64
	var nextBtn string
	h.botSrv.waitFor(t, "page 1 + overflow pager panel", 8*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				nextBtn = d
				return true
			}
		}
		return false
	})

	// Click on-demand page 2! Must NEVER upload an oversized PNG > capBytes, and panel must advance cleanly through remaining re-paginated pages!
	h.waitButtonReady(t, pagerMsgID, nextBtn)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r01b_p2", m13TestAdminUID, pagerMsgID, nextBtn))
	var nextBtnAfterP2 string
	h.botSrv.waitFor(t, "on-demand page 2 delivered & panel edited", 8*time.Second, func() bool {
		if len(h.botSrv.uploads) < 2 {
			return false
		}
		for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
				if d := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					nextBtnAfterP2 = d
					return true
				}
			}
		}
		return false
	})
	// Walk remaining re-paginated pages (3/4, 4/4) to confirm zero dropped rows!
	curBtn := nextBtnAfterP2
	for step := 3; curBtn != "" && step <= 6; step++ {
		h.waitButtonReady(t, pagerMsgID, curBtn)
		prevEdits := len(h.botSrv.editedMsgs)
		h.botSrv.push(m14DMCallback(h.nextUpd(), fmt.Sprintf("cb_r01b_p%d", step), m13TestAdminUID, pagerMsgID, curBtn))
		curBtn = ""
		h.botSrv.waitFor(t, fmt.Sprintf("on-demand page %d delivered", step), 8*time.Second, func() bool {
			for i := len(h.botSrv.editedMsgs) - 1; i >= prevEdits; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
					if strings.Contains(h.botSrv.editedMsgs[i].Text, "已全部加载完成") {
						return true
					}
					if d := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
						curBtn = d
						return true
					}
				}
			}
			return false
		})
	}
	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) < 4 {
		t.Fatalf("expected >= 4 compliant PNG pages after 2-row page 2 split into 1-row pages (p1[2] + p2[1] + p3[1] + p4[1]), got %d", len(ups))
	}
	for i, u := range ups {
		if int64(len(u.PNG)) > capBytes {
			t.Fatalf("M14-R01-B VIOLATION: upload[%d] (%s via %s) = %d B > max_encoded_bytes %d B",
				i, u.Filename, u.Method, len(u.PNG), capBytes)
		}
		assertUploadedPNGValidAndClean(t, u, m13TestBotToken)
	}
}

func TestM14_R02_FourConsecutive429NeverFallsBackToDocumentOrBypassesBackoff(t *testing.T) {
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk"})
	rlFault := m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 1","parameters":{"retry_after":1}}`,
	}
	// Exact Astra M14-R02 counterexample: 4 consecutive 429 retry_after=1 on sendPhoto!
	for i := 0; i < 4; i++ {
		h.botSrv.enqueuePhotoFault(rlFault)
	}

	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
	h.botSrv.waitFor(t, "4 sendPhoto 429 attempts", 10*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 4
	})
	// Observe 600ms after the 4th 429 to confirm ZERO immediate sendDocument fallback!
	time.Sleep(600 * time.Millisecond)

	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) != 4 {
		t.Fatalf("expected exactly 4 upload attempts (all sendPhoto 429), got %d: %+v", len(ups), ups)
	}
	for i, u := range ups {
		if u.Method != "sendPhoto" || u.HTTPStatus != http.StatusTooManyRequests {
			t.Fatalf("upload[%d] got method=%s status=%d, want sendPhoto 429", i, u.Method, u.HTTPStatus)
		}
		if i > 0 {
			gap := u.Timestamp.Sub(ups[i-1].Timestamp)
			if gap < 900*time.Millisecond {
				t.Fatalf("upload[%d] bypassed retry_after=1s backoff: gap=%v", i, gap)
			}
		}
	}

	// Verify SQLite records rate_limited with future retry_not_before!
	deliveries := queryResultDeliveries(t, h.cfg.DBPath)
	foundRL := false
	for _, d := range deliveries {
		if d.BackendID == "beA" && d.PageIndex == 1 {
			if d.DeliveryStatus != store.TelegramDeliveryRateLimited {
				t.Fatalf("expected DB status rate_limited after 4x429, got %q", d.DeliveryStatus)
			}
			if d.RetryNotBefore.IsZero() {
				t.Fatalf("expected non-zero RetryNotBefore after 4x429")
			}
			foundRL = true
		}
	}
	if !foundRL {
		t.Fatalf("expected DB delivery record for beA page 1")
	}
}

func TestM14_R03A_OnDemand429DoesNotBlockSecondCallbackAnswer(t *testing.T) {
	// Exact Astra M14-R03-A counterexample:
	// On-demand page 2 hits 429 retry_after=2s; clicking again during the 2s wait MUST answer immediately (<< 2s)!
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

	var pagerMsgID int64
	var nextBtn string
	h.botSrv.waitFor(t, "page 1 + pagination panel", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				nextBtn = d
				return true
			}
		}
		return false
	})

	// Inject 429 retry_after=2 on on-demand page 2 sendPhoto.
	h.botSrv.enqueuePhotoFault(m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`,
	})

	h.waitButtonReady(t, pagerMsgID, nextBtn)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03a_click1", m13TestAdminUID, pagerMsgID, nextBtn))
	// Wait until page 2 hits the 429 (uploads grows from 1 -> 2)!
	h.botSrv.waitFor(t, "page 2 initial 429 hit", 5*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 2
	})

	// Immediately click the same button AGAIN while page 2 is sleeping 2s!
	push2At := time.Now()
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03a_click2", m13TestAdminUID, pagerMsgID, nextBtn))
	var ans2Time time.Time
	var ans2Text string
	h.botSrv.waitFor(t, "2nd callback answered non-blocking", 2*time.Second, func() bool {
		for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
			if h.botSrv.answers[i].CallbackQueryID == "cb_r03a_click2" {
				ans2Time = h.botSrv.answerTimes[i]
				ans2Text = h.botSrv.answers[i].Text
				return true
			}
		}
		return false
	})
	elapsed := ans2Time.Sub(push2At)
	t.Logf("R03-A 2nd click callback answer latency during 2s 429 wait: %v (text=%q)", elapsed, ans2Text)
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("M14-R03-A VIOLATION: 2nd callback answer was blocked by 429 wait: %v (want < 500ms)", elapsed)
	}

	// Wait for the original page 2 retry to complete cleanly after ~2s!
	h.botSrv.waitFor(t, "page 2 succeeds after 2s backoff", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 3
	})
	time.Sleep(200 * time.Millisecond)
	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) != 3 {
		t.Fatalf("expected 3 total uploads (p1 + p2_429 + p2_200), got %d (zero duplicate from 2nd click!)", len(ups))
	}
}

func TestM14_R03B_PagerEdit429PreservesVisibleButtonConsistencyAndBackoff(t *testing.T) {
	// Exact Astra M14-R03-B counterexample:
	// Page 2 succeeds, pager panel EditMessageText returns 429 retry_after=2s;
	// clicking still-visible Page 2 button during backoff MUST NOT send Page 3 and MUST NOT call EditMessageText early!
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

	var pagerMsgID int64
	var page2Btn string
	h.botSrv.waitFor(t, "page 1 + pagination panel", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
				pagerMsgID = h.botSrv.sentMsgIDs[i]
				page2Btn = d
				return true
			}
		}
		return false
	})

	// Inject 429 retry_after=2 on pager panel EditMessageText!
	h.botSrv.enqueueEditFaultForMsg(pagerMsgID, m14HTTPFault{
		HTTPStatus: http.StatusTooManyRequests,
		RawBody:    `{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 2","parameters":{"retry_after":2}}`,
	})

	// Click Page 2 -> Page 2 uploads HTTP 200 -> pager EditMessageText receives 429!
	h.waitButtonReady(t, pagerMsgID, page2Btn)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03b_p2", m13TestAdminUID, pagerMsgID, page2Btn))
	var edit429Time time.Time
	h.botSrv.waitFor(t, "page 2 uploaded + pager edit 429", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 2 {
			return false
		}
		for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID && h.botSrv.editStatuses[i] == http.StatusTooManyRequests {
				edit429Time = h.botSrv.editTimes[i]
				return true
			}
		}
		return false
	})

	// Click STILL-VISIBLE Page 2 button once Service has armed the 2s edit 429 backoff and released rp.busy!
	waitResultPagerEditBackoffReady(t, h.svc, page2Btn, 3*time.Second)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03b_visible_p2_again", m13TestAdminUID, pagerMsgID, page2Btn))
	h.botSrv.waitFor(t, "visible page 2 re-click answered", 2*time.Second, func() bool {
		for i := len(h.botSrv.answers) - 1; i >= 0; i-- {
			if h.botSrv.answers[i].CallbackQueryID == "cb_r03b_visible_p2_again" {
				return true
			}
		}
		return false
	})

	// Observe 400ms inside the 2s backoff: MUST have 0 Page 3 uploads and 0 premature EditMessageText!
	time.Sleep(400 * time.Millisecond)
	h.botSrv.mu.Lock()
	upsDuringBackoff := len(h.botSrv.uploads)
	pagerEditsDuringBackoff := 0
	for _, em := range h.botSrv.editedMsgs {
		if em.MessageID == pagerMsgID {
			pagerEditsDuringBackoff++
		}
	}
	h.botSrv.mu.Unlock()
	if upsDuringBackoff != 2 {
		t.Fatalf("M14-R03-B VIOLATION: clicking still-visible Page 2 button during edit 429 sent Page 3! uploads=%d", upsDuringBackoff)
	}
	if pagerEditsDuringBackoff != 1 {
		t.Fatalf("M14-R03-B VIOLATION: clicking still-visible Page 2 button bypassed edit 429 backoff! pagerEdits=%d", pagerEditsDuringBackoff)
	}

	// Wait for scheduled edit retry after ~2s to succeed and update panel to Page 3 button!
	var edit200Time time.Time
	var page3Btn string
	h.botSrv.waitFor(t, "scheduled pager edit retry succeeds after 2s", 5*time.Second, func() bool {
		for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
			if h.botSrv.editedMsgs[i].MessageID == pagerMsgID && h.botSrv.editStatuses[i] == http.StatusOK {
				if d := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					edit200Time = h.botSrv.editTimes[i]
					page3Btn = d
					return true
				}
			}
		}
		return false
	})
	editGap := edit200Time.Sub(edit429Time)
	t.Logf("R03-B pager edit 429 -> 200 retry gap: %v", editGap)
	if editGap < 1900*time.Millisecond {
		t.Fatalf("M14-R03-B VIOLATION: pager edit retry ran too early: %v < 1.9s", editGap)
	}

	// Now click the newly delivered Page 3 button -> Page 3 uploads cleanly!
	h.waitButtonReady(t, pagerMsgID, page3Btn)
	h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03b_p3", m13TestAdminUID, pagerMsgID, page3Btn))
	h.botSrv.waitFor(t, "page 3 uploaded after panel updated", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 3
	})
}

func TestM14_R03C_ExplicitFailedPageOffersRetryAndSkipWhileUnknownNeverRetries(t *testing.T) {
	badReq := m14HTTPFault{
		HTTPStatus: http.StatusBadRequest,
		RawBody:    `{"ok":false,"error_code":400,"description":"Bad Request: PHOTO_INVALID_DIMENSIONS"}`,
	}
	badDoc := m14HTTPFault{
		HTTPStatus: http.StatusBadRequest,
		RawBody:    `{"ok":false,"error_code":400,"description":"Bad Request: FILE_PARTS_INVALID"}`,
	}

	setupFailedPage2 := func(t *testing.T) (*m14Harness, int64, string, string) {
		t.Helper()
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		// Fail BOTH sendPhoto AND fallback sendDocument on page 2 -> DB failed!
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		h.botSrv.enqueuePhotoFault(badReq)
		h.botSrv.enqueueDocFault(badDoc)
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_fail_p2", m13TestAdminUID, pagerMsgID, p2Btn))

		var retryBtn, skipBtn string
		h.botSrv.waitFor(t, "failure recovery panel with 重试本页 & 跳过本页", 6*time.Second, func() bool {
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
					r := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "重试本页")
					sk := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "跳过本页")
					if r != "" && sk != "" {
						retryBtn = r
						skipBtn = sk
						return true
					}
				}
			}
			return false
		})
		h.waitButtonReady(t, pagerMsgID, retryBtn)

		// Verify DB recorded explicit failed for page 2!
		deliveries := queryResultDeliveries(t, h.cfg.DBPath)
		foundFailed := false
		for _, d := range deliveries {
			if d.BackendID == "beA" && d.PageIndex == 2 && d.DeliveryStatus == store.TelegramDeliveryFailed {
				foundFailed = true
			}
		}
		if !foundFailed {
			t.Fatalf("expected DB status failed for beA page 2, got %+v", deliveries)
		}
		return h, pagerMsgID, retryBtn, skipBtn
	}

	t.Run("explicit_failed_retry_then_page3", func(t *testing.T) {
		h, pagerMsgID, retryBtn, _ := setupFailedPage2(t)
		upsBefore := len(h.botSrv.uploads) // 1 (p1) + 1 (p2 photo 400) + 1 (p2 doc 400) = 3

		// Click 重试本页 -> Page 2 succeeds HTTP 200 and panel advances to Page 3!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_retry_p2", m13TestAdminUID, pagerMsgID, retryBtn))
		var p3Btn string
		h.botSrv.waitFor(t, "retry page 2 succeeds & panel shows page 3", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) <= upsBefore {
				return false
			}
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID {
					if d := m14FindButtonByPrefix(h.botSrv.editedMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
						p3Btn = d
						return true
					}
				}
			}
			return false
		})

		// Click Page 3 -> completes cleanly!
		h.waitButtonReady(t, pagerMsgID, p3Btn)
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_p3_after_retry", m13TestAdminUID, pagerMsgID, p3Btn))
		h.botSrv.waitFor(t, "page 3 succeeds & panel completed", 6*time.Second, func() bool {
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID && strings.Contains(h.botSrv.editedMsgs[i].Text, "已全部加载完成") {
					return true
				}
			}
			return false
		})
	})

	t.Run("explicit_failed_skip_to_page3", func(t *testing.T) {
		h, pagerMsgID, _, skipBtn := setupFailedPage2(t)
		upsBefore := len(h.botSrv.uploads)

		// Click 跳过本页，加载下一页 -> loads Page 3 directly (0 retry of failed page 2)!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_skip_p2", m13TestAdminUID, pagerMsgID, skipBtn))
		h.botSrv.waitFor(t, "skip loads page 3 & panel completes", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) <= upsBefore {
				return false
			}
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				if h.botSrv.editedMsgs[i].MessageID == pagerMsgID && strings.Contains(h.botSrv.editedMsgs[i].Text, "已全部加载完成") {
					return true
				}
			}
			return false
		})
		_, _, _, _, ups := h.botSrv.snapshot()
		lastUp := ups[len(ups)-1]
		if !strings.Contains(lastUp.Filename, "-p03.png") || lastUp.HTTPStatus != http.StatusOK {
			t.Fatalf("expected skip to upload page 3 (-p03.png 200), got fn=%s status=%d", lastUp.Filename, lastUp.HTTPStatus)
		}
	})

	t.Run("unknown_never_offers_retry_and_advances", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "page 1 + pagination panel", 6*time.Second, func() bool {
			if len(h.botSrv.uploads) < 1 {
				return false
			}
			for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
				if d := m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页"); d != "" {
					pagerMsgID = h.botSrv.sentMsgIDs[i]
					p2Btn = d
					return true
				}
			}
			return false
		})

		// Drop TCP connection on page 2 -> unknown!
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_unk_p2", m13TestAdminUID, pagerMsgID, p2Btn))

		var p3Btn string
		h.botSrv.waitFor(t, "unknown page 2 advances panel to page 3 with honest notice", 6*time.Second, func() bool {
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				em := h.botSrv.editedMsgs[i]
				if em.MessageID == pagerMsgID && strings.Contains(em.Text, "unknown") {
					if m14FindButtonByPrefix(em.ReplyMarkup, "重试本页") != "" {
						t.Errorf("unknown page MUST NEVER offer 重试本页 button!")
					}
					if d := m14FindButtonByPrefix(em.ReplyMarkup, "加载下一页"); d != "" {
						p3Btn = d
						return true
					}
				}
			}
			return false
		})
		// Verify zero blind retry of page 2 (only 2 uploads: p1 + dropped p2)!
		_, _, _, _, ups := h.botSrv.snapshot()
		if len(ups) != 2 {
			t.Fatalf("unknown page 2 MUST NOT blind-retry or switch to sendDocument: uploads=%d", len(ups))
		}
		// Click Page 3 -> succeeds!
		h.waitButtonReady(t, pagerMsgID, p3Btn)
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_r03c_p3_after_unk", m13TestAdminUID, pagerMsgID, p3Btn))
		h.botSrv.waitFor(t, "page 3 uploaded after unknown page 2", 6*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 3
		})
	})
}

func TestM14_R04_UnknownPageConsumesAutoPageBudget(t *testing.T) {
	// Exact Astra M14-R04 counterexample:
	// max_pages_per_task=1, 3 pages total; page 1 drops response (unknown) ->
	// MUST NOT auto-send page 2; MUST stop at 1 upload and emit owner pagination panel for page 2+!
	h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})
	h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})

	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

	var pagerFound bool
	h.botSrv.waitFor(t, "page 1 dropped (unknown) + overflow pagination panel", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页") != "" {
				pagerFound = true
				return true
			}
		}
		return false
	})
	// Observe 400ms to prove page 2 is NEVER auto-sent!
	time.Sleep(400 * time.Millisecond)

	_, _, _, _, ups := h.botSrv.snapshot()
	if len(ups) != 1 {
		t.Fatalf("M14-R04 VIOLATION: unknown page 1 failed to consume auto page budget (got %d auto uploads, want 1)", len(ups))
	}
	if !pagerFound {
		t.Fatalf("expected overflow pagination panel for page 2+")
	}
	deliveries := queryResultDeliveries(t, h.cfg.DBPath)
	foundUnk := false
	for _, d := range deliveries {
		if d.BackendID == "beA" && d.PageIndex == 1 && d.DeliveryStatus == store.TelegramDeliveryUnknown {
			foundUnk = true
		}
		if d.BackendID == "beA" && d.PageIndex >= 2 {
			t.Fatalf("M14-R04 VIOLATION: unexpected auto delivery row for page %d: %+v", d.PageIndex, d)
		}
	}
	if !foundUnk {
		t.Fatalf("expected DB delivery status unknown for page 1, got %+v", deliveries)
	}
}

func TestM14_R05_EndToEndSpeedTaskRTTSortPlacesUnusableZeroDownloadAtTail(t *testing.T) {
	// Exact Astra M14-R05 counterexample end-to-end:
	// Download task sorted by RTT ascending; node 0 has usable=false, zero_download, RTT=22ms,
	// while nodes 1..2 have usable=true, RTT=65ms, 85ms!
	var mu sync.Mutex
	var capturedViews []render.DesensitizedViewSummary

	h := newM14Harness(t, m14HarnessOpts{
		fontMode:            "cjk",
		zeroDownloadFastRTT: true,
		onUnitViewRendered: func(sum render.DesensitizedViewSummary) {
			mu.Lock()
			capturedViews = append(capturedViews, sum)
			mu.Unlock()
		},
	})

	h.sendCmdAndConfirm(m13TestAdminUID, "/speed?s=beA&sort=rtt&include=HK demo")
	h.botSrv.waitFor(t, "download PNG uploaded", 6*time.Second, func() bool {
		return len(h.botSrv.uploads) >= 1
	})

	mu.Lock()
	views := append([]render.DesensitizedViewSummary(nil), capturedViews...)
	mu.Unlock()
	if len(views) != 1 {
		t.Fatalf("expected 1 runtime rendered view, got %d", len(views))
	}
	v := views[0]
	if len(v.Rows) != 3 {
		t.Fatalf("expected 3 filtered HK rows, got %d", len(v.Rows))
	}
	// Usable nodes (input 1 @ 65ms, input 2 @ 85ms) MUST precede unusable zero_download node (input 0 @ 22ms)!
	if !v.Rows[0].Usable || !v.Rows[1].Usable {
		t.Fatalf("M14-R05 VIOLATION: usable nodes not placed before unusable node: %+v", v.Rows)
	}
	if v.Rows[2].InputIndex != 0 || v.Rows[2].Usable || v.Rows[2].RTT != "22ms" || v.Rows[2].AvgSpeed != "0.00 MB/s(无效)" {
		t.Fatalf("M14-R05 VIOLATION: zero_download fast-RTT node not placed strictly at tail: %+v", v.Rows)
	}
}

func TestM14_R06_UnclickedExpiredPagerReclaimedAndRuntimeViewAudit(t *testing.T) {
	var mu sync.Mutex
	var capturedViews []render.DesensitizedViewSummary

	h := newM14Harness(t, m14HarnessOpts{
		fontMode:          "cjk",
		rowsPerPage:       1,
		maxPagesPerTask:   1,
		pagerTTL:          120 * time.Millisecond,
		pagerReapInterval: 25 * time.Millisecond,
		onUnitViewRendered: func(sum render.DesensitizedViewSummary) {
			mu.Lock()
			capturedViews = append(capturedViews, sum)
			mu.Unlock()
		},
	})

	h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")
	h.botSrv.waitFor(t, "page 1 + overflow pager panel", 6*time.Second, func() bool {
		if len(h.botSrv.uploads) < 1 {
			return false
		}
		for i := len(h.botSrv.sentMsgs) - 1; i >= 0; i-- {
			if m14FindButtonByPrefix(h.botSrv.sentMsgs[i].ReplyMarkup, "加载下一页") != "" {
				return true
			}
		}
		return false
	})

	// Do NOT click the pagination panel; verify background GC reclaims it automatically after TTL!
	reclaimed := false
	for d := time.Now().Add(2 * time.Second); time.Now().Before(d); time.Sleep(25 * time.Millisecond) {
		if h.svc.ActiveResultPagerCount() == 0 {
			reclaimed = true
			break
		}
	}
	if !reclaimed {
		t.Fatalf("M14-R06 VIOLATION: unclicked expired resultPager was NOT reclaimed (active=%d)", h.svc.ActiveResultPagerCount())
	}

	mu.Lock()
	views := append([]render.DesensitizedViewSummary(nil), capturedViews...)
	mu.Unlock()
	if len(views) != 1 || !views[0].IndexProven || views[0].UnitID == "" || len(views[0].Rows) != 3 {
		t.Fatalf("M14-R06 runtime view audit hook incomplete: %+v", views)
	}
	for _, r := range views[0].Rows {
		if r.OriginalIndex == nil || r.RawRTTMs == nil || *r.RawRTTMs <= 0 {
			t.Fatalf("M14-R06 runtime row missing original_index or raw_rtt_ms: %+v", r)
		}
	}
}
