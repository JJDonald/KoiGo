package telegram

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// WaitPanelButtonCommittedForTest is a test-only bridge (compiled strictly under `go test`,
// never exported in production builds) allowing external `telegram_test` suites (e.g. M12)
// to wait until Service has actually committed the panel message ID, exact signed revision,
// and action map for btnData (A4 / OPUS-013).
func WaitPanelButtonCommittedForTest(t *testing.T, svc *Service, expectMsgID int64, btnData string, timeout time.Duration) {
	t.Helper()
	waitPanelButtonCommitted(t, svc, expectMsgID, btnData, true, timeout)
}

// waitPanelButtonCommitted waits (bounded, strictly obeying each panel's lock hierarchy) until
// Service has actually received and verified the Telegram HTTP 200 response for the message
// carrying btnData and committed its registration, message ID, exact signed revision
// (deliveredRev == tok.Revision for resultPager/statusPanel, >= tok.Revision for panelSession),
// and action map (V034-R04).
//
// Because 429 retries or failed attempts may consume candidate revisions, this helper NEVER
// guesses revision numbers — it decodes the exact signed tok.Revision and tok.Action from btnData.
// When waitIdle is true on a resultPager ("pg_"), it also waits until any prior background
// runResultPagerAction goroutine releases rp.busy.
func waitPanelButtonCommitted(t *testing.T, svc *Service, expectMsgID int64, btnData string, waitIdle bool, timeout time.Duration) {
	t.Helper()
	waitPanelButtonCommittedObserved(t, svc, expectMsgID, btnData, waitIdle, timeout, nil)
}

func waitPanelButtonCommittedObserved(t *testing.T, svc *Service, expectMsgID int64, btnData string, waitIdle bool, timeout time.Duration, onNotReady func()) {
	t.Helper()
	if svc == nil {
		t.Fatalf("waitPanelButtonCommitted: nil Service")
	}
	if strings.TrimSpace(btnData) == "" {
		t.Fatalf("waitPanelButtonCommitted: empty btnData")
	}
	tok, ok := VerifyCallbackToken(svc.callbackSecret, svc.botID, btnData)
	if !ok {
		t.Fatalf("waitPanelButtonCommitted: invalid callback token %q", btnData)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	var lastState string
	for {
		ready, desc := isPanelButtonCommitted(svc, tok, expectMsgID, waitIdle)
		if ready {
			return
		}
		if onNotReady != nil {
			onNotReady()
		}
		lastState = desc
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out waiting for panel button committed (sid=%s rev=%d act=%s msgID=%d waitIdle=%t): last=%s",
				tok.SessionID, tok.Revision, tok.Action, expectMsgID, waitIdle, lastState)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func isPanelButtonCommitted(svc *Service, tok CallbackToken, expectMsgID int64, waitIdle bool) (bool, string) {
	switch {
	case strings.HasPrefix(tok.SessionID, "pg_"):
		if svc.resultPagers == nil {
			return false, "resultPagers=nil"
		}
		rp := svc.resultPagers.get(tok.SessionID)
		if rp == nil {
			return false, "resultPager not registered yet"
		}
		rp.mu.Lock()
		msgID := rp.panelMessageID
		delRev := rp.deliveredRev
		_, hasAct := rp.deliveredActions[tok.Action]
		busy := rp.busy
		closed := rp.closed
		retired := rp.retired
		rp.mu.Unlock()
		if expectMsgID > 0 && msgID != expectMsgID {
			return false, fmt.Sprintf("resultPager msgID=%d want=%d", msgID, expectMsgID)
		}
		if closed || retired {
			return false, fmt.Sprintf("resultPager closed=%t retired=%t", closed, retired)
		}
		if delRev != tok.Revision || !hasAct {
			return false, fmt.Sprintf("resultPager deliveredRev=%d want=%d hasAct=%t busy=%t", delRev, tok.Revision, hasAct, busy)
		}
		if waitIdle && busy {
			return false, fmt.Sprintf("resultPager deliveredRev=%d committed but busy=true", delRev)
		}
		return true, ""

	case strings.HasPrefix(tok.SessionID, "st_"):
		if svc.statusPanels == nil {
			return false, "statusPanels=nil"
		}
		sp := svc.statusPanels.get(tok.SessionID)
		if sp == nil {
			return false, "statusPanel not registered yet"
		}
		sp.mu.Lock()
		msgID := sp.panelMessageID
		delRev := sp.deliveredRev
		_, hasAct := sp.deliveredActions[tok.Action]
		sp.mu.Unlock()
		if expectMsgID > 0 && msgID != expectMsgID {
			return false, fmt.Sprintf("statusPanel msgID=%d want=%d", msgID, expectMsgID)
		}
		if delRev != tok.Revision || !hasAct {
			return false, fmt.Sprintf("statusPanel deliveredRev=%d want=%d hasAct=%t", delRev, tok.Revision, hasAct)
		}
		return true, ""

	default:
		if svc.sessions == nil {
			return false, "sessions=nil"
		}
		ps := svc.sessions.get(tok.SessionID)
		if ps == nil {
			return false, "panelSession not registered yet"
		}
		select {
		case <-ps.readyCh:
		default:
			return false, "panelSession readyCh still open"
		}
		ps.mu.Lock()
		msgID := ps.panelMessageID
		delRev := ps.deliveredRev
		cleared := ps.cleared
		casInFlight := ps.casInFlight
		_, hasAct := ps.currentActions[tok.Action]
		ps.mu.Unlock()
		if cleared {
			return false, "panelSession cleared"
		}
		if casInFlight {
			return false, "panelSession casInFlight=true"
		}
		if expectMsgID > 0 && msgID != expectMsgID {
			return false, fmt.Sprintf("panelSession msgID=%d want=%d", msgID, expectMsgID)
		}
		if delRev < tok.Revision || !hasAct {
			return false, fmt.Sprintf("panelSession deliveredRev=%d want>=%d hasAct=%t", delRev, tok.Revision, hasAct)
		}
		return true, ""
	}
}

// waitResultPagerEditBackoffReady waits until Service has actually received a 429 EditMessageText
// response on the resultPager identified by btnData, armed editRateLimitUntil, and released rp.busy.
func waitResultPagerEditBackoffReady(t *testing.T, svc *Service, btnData string, timeout time.Duration) {
	t.Helper()
	tok, ok := VerifyCallbackToken(svc.callbackSecret, svc.botID, btnData)
	if !ok {
		t.Fatalf("waitResultPagerEditBackoffReady: invalid callback token %q", btnData)
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		if svc.resultPagers != nil {
			if rp := svc.resultPagers.get(tok.SessionID); rp != nil {
				rp.mu.Lock()
				armed := rp.editRateLimitRemainingLocked(time.Now()) > 0 && !rp.busy
				rp.mu.Unlock()
				if armed {
					return
				}
			}
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out waiting for resultPager edit 429 backoff armed (sid=%s)", tok.SessionID)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (h *m14Harness) waitButtonReady(t *testing.T, msgID int64, btnData string) {
	t.Helper()
	waitPanelButtonCommitted(t, h.svc, msgID, btnData, true, 5*time.Second)
}

func (h *m13HTTPHarness) waitButtonReady(t *testing.T, msgID int64, btnData string) {
	t.Helper()
	waitPanelButtonCommitted(t, h.svc, msgID, btnData, true, 5*time.Second)
}

func (h *m13TestHarness) waitButtonReady(t *testing.T, msgID int64, btnData string) {
	t.Helper()
	waitPanelButtonCommitted(t, h.svc, msgID, btnData, true, 5*time.Second)
}

// assertGatedCommitTransition proves with a deterministic response gate (zero minimum-duration
// wall-clock assertions; timeouts guard only against deadlock, A4 / N03):
//  1. While the mock HTTP server has recorded & broadcast the request but held the HTTP 200 response
//     on gate, isPanelButtonCommitted returns false AND waitPanelButtonCommitted stays blocked.
//  2. Once close(gate) releases the HTTP 200 response, waitPanelButtonCommitted unblocks and the
//     exact panel message ID, signed revision, action map, and idle state are committed.
func assertGatedCommitTransition(t *testing.T, svc *Service, msgID int64, btnData string, gate chan struct{}, label string) CallbackToken {
	t.Helper()
	tok, ok := VerifyCallbackToken(svc.callbackSecret, svc.botID, btnData)
	if !ok {
		t.Fatalf("%s: invalid callback token %q", label, btnData)
	}
	if ready, _ := isPanelButtonCommitted(svc, tok, msgID, true); ready {
		t.Fatalf("%s: target button was already committed before HTTP 200 response was released", label)
	}

	firstObservedBlocked := make(chan struct{})
	waitDone := make(chan struct{})
	var blockOnce sync.Once
	go func() {
		defer close(waitDone)
		waitPanelButtonCommittedObserved(t, svc, msgID, btnData, true, 5*time.Second, func() {
			blockOnce.Do(func() { close(firstObservedBlocked) })
		})
	}()

	// Prove the waiter actually ran and observed the uncommitted state while HTTP 200 is gated.
	select {
	case <-firstObservedBlocked:
	case <-waitDone:
		t.Fatalf("%s: waitPanelButtonCommitted returned before HTTP 200 gate was released", label)
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: timed out waiting for observer to enter gated wait", label)
	}
	if ready, _ := isPanelButtonCommitted(svc, tok, msgID, true); ready {
		t.Fatalf("%s: target button became committed while HTTP 200 gate was still held", label)
	}
	select {
	case <-waitDone:
		t.Fatalf("%s: waitPanelButtonCommitted exited while HTTP 200 gate was still held", label)
	default:
	}

	// Release the gated HTTP 200 response and confirm the waiter unblocks on real state commit.
	close(gate)
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: timed out waiting for panel button commit after releasing HTTP 200 gate", label)
	}

	if ready, desc := isPanelButtonCommitted(svc, tok, msgID, true); !ready {
		t.Fatalf("%s: expected button committed after gate release, got not ready: %s", label, desc)
	}
	return tok
}

// TestV034_R04_PanelReadinessSyncUnderDelayedHTTP200 verifies V034-R04 / A4 (N03) with deterministic
// controllable HTTP 200 response gates: the mock Telegram HTTP server appends audit records and
// broadcasts BEFORE holding the HTTP 200 response on a channel gate. Across both statusPanel
// (M13-R06) and resultPager (M14-R01B/R03C/R08B), we prove:
//   - While the response is gated, target registration / deliveredRev / deliveredActions / !busy
//     are NOT committed and waitPanelButtonCommitted remains blocked.
//   - Once released, message ID, exact signed revision, and action map commit cleanly, and
//     subsequent stale/active button interactions behave per contract.
func TestV034_R04_PanelReadinessSyncUnderDelayedHTTP200(t *testing.T) {
	t.Run("status_panel_send_and_429_recovery_edit_delayed_200", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 20 * time.Millisecond})

		sendGate := make(chan struct{})
		editGate := make(chan struct{})
		h.botHTTP.mu.Lock()
		h.botHTTP.postRecordSendGate = func(p SendMessageParams) <-chan struct{} {
			if strings.Contains(p.Text, "【本人近期测速任务 · /status】") {
				return sendGate
			}
			return nil
		}
		h.botHTTP.mu.Unlock()

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/status"))
		var stMsg m13HTTPBotAudit
		h.botHTTP.waitFor(t, "gated /status initial send recorded", 4*time.Second, func() bool {
			for i := len(h.botHTTP.sent) - 1; i >= 0; i-- {
				if strings.Contains(h.botHTTP.sent[i].Text, "【本人近期测速任务 · /status】") {
					stMsg = h.botHTTP.sent[i]
					return true
				}
			}
			return false
		})
		stPanelID := stMsg.MessageID
		refBtnRev1 := m13FindBtn(t, stMsg.ReplyMarkup, "刷新列表")

		// Site 1: Prove statusPanel registration is NOT committed while sendGate is held,
		// and commits exact message ID, signed revision, and action map once sendGate is released.
		tok1 := assertGatedCommitTransition(t, h.svc, stPanelID, refBtnRev1, sendGate, "status_panel_initial_send")
		sp := h.svc.statusPanels.get(tok1.SessionID)
		if sp == nil {
			t.Fatalf("statusPanel %s missing after sendGate release", tok1.SessionID)
		}
		sp.mu.Lock()
		spMsgID, spRev, spHasAct := sp.panelMessageID, sp.deliveredRev, sp.deliveredActions[tok1.Action] != (statusPanelAction{})
		sp.mu.Unlock()
		if spMsgID != stPanelID || spRev != tok1.Revision || !spHasAct {
			t.Fatalf("statusPanel initial commit mismatch: msgID=%d want=%d rev=%d want=%d hasAct=%t",
				spMsgID, stPanelID, spRev, tok1.Revision, spHasAct)
		}

		// Arm gate for the HTTP 200 recovery edit after 429 retry_after=1.
		h.botHTTP.mu.Lock()
		h.botHTTP.postRecordSendGate = nil
		h.botHTTP.postRecordEditGate = func(p EditMessageTextParams) <-chan struct{} {
			if p.MessageID == stPanelID {
				return editGate
			}
			return nil
		}
		h.botHTTP.mu.Unlock()

		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_v034_r04_st_ref1", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev1))
		h.botHTTP.waitFor(t, "gated /status 429 recovery edit recorded", 4*time.Second, func() bool {
			for _, ed := range h.botHTTP.edits {
				if ed.MessageID == stPanelID && ed.HTTPStatus == http.StatusOK {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		h.botHTTP.postRecordEditGate = nil
		var rev2Markup *InlineKeyboardMarkup
		for _, c := range h.botHTTP.calls {
			if c.Method == "editMessageText" && c.MessageID == stPanelID && c.HTTPStatus == http.StatusOK {
				rev2Markup = c.ReplyMarkup
				break
			}
		}
		h.botHTTP.mu.Unlock()
		refBtnRev2 := m13FindBtn(t, rev2Markup, "刷新列表")

		// Site 2: Prove recovery rev=2 is NOT committed while editGate is held,
		// then commits exact message ID, signed rev=2, and action map once editGate is released.
		tok2 := assertGatedCommitTransition(t, h.svc, stPanelID, refBtnRev2, editGate, "status_panel_429_recovery_edit")
		sp.mu.Lock()
		spMsgID, spRev, spHasAct = sp.panelMessageID, sp.deliveredRev, sp.deliveredActions[tok2.Action] != (statusPanelAction{})
		sp.mu.Unlock()
		if spMsgID != stPanelID || spRev != tok2.Revision || !spHasAct {
			t.Fatalf("statusPanel recovery commit mismatch: msgID=%d want=%d rev=%d want=%d hasAct=%t",
				spMsgID, stPanelID, spRev, tok2.Revision, spHasAct)
		}

		// Verify stale rev=1 is rejected as expired and active rev=2 succeeds!
		h.botHTTP.mu.Lock()
		ansBeforeOld := len(h.botHTTP.answers)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_v034_r04_st_old", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev1))
		h.botHTTP.waitFor(t, "stale rev=1 rejected after committed rev=2", 3*time.Second, func() bool {
			return len(h.botHTTP.answers) > ansBeforeOld
		})
		h.botHTTP.mu.Lock()
		staleAns := h.botHTTP.answers[len(h.botHTTP.answers)-1].Text
		h.botHTTP.mu.Unlock()
		if !strings.Contains(staleAns, "已过期") {
			t.Fatalf("V034-R04 regression: stale rev=1 not rejected as expired after gated HTTP 200 commit, got %q", staleAns)
		}

		h.botHTTP.mu.Lock()
		editsBeforeRev2 := len(h.botHTTP.edits)
		h.botHTTP.mu.Unlock()
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_v034_r04_st_rev2", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev2))
		h.botHTTP.waitFor(t, "rev=2 refresh succeeds", 3*time.Second, func() bool {
			return len(h.botHTTP.edits) > editsBeforeRev2
		})
	})

	t.Run("result_pager_send_edit_and_unknown_under_delayed_200", func(t *testing.T) {
		h := newM14Harness(t, m14HarnessOpts{fontMode: "cjk", rowsPerPage: 1, maxPagesPerTask: 1})

		pagerSendGate := make(chan struct{})
		pagerEditGate := make(chan struct{})
		h.botSrv.mu.Lock()
		h.botSrv.postRecordSendGate = func(p SendMessageParams) <-chan struct{} {
			if m14FindButtonByPrefix(p.ReplyMarkup, "加载下一页") != "" {
				return pagerSendGate
			}
			return nil
		}
		h.botSrv.mu.Unlock()

		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "gated pager sendMessage recorded", 8*time.Second, func() bool {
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

		// Site 3: Prove resultPager registration is NOT committed while pagerSendGate is held,
		// and commits exact message ID, signed revision, action map, and !busy once released.
		tokP2 := assertGatedCommitTransition(t, h.svc, pagerMsgID, p2Btn, pagerSendGate, "result_pager_initial_send")
		rp := h.svc.resultPagers.get(tokP2.SessionID)
		if rp == nil {
			t.Fatalf("resultPager %s missing after pagerSendGate release", tokP2.SessionID)
		}
		rp.mu.Lock()
		rpMsgID, rpRev, rpBusy := rp.panelMessageID, rp.deliveredRev, rp.busy
		_, rpHasAct := rp.deliveredActions[tokP2.Action]
		rp.mu.Unlock()
		if rpMsgID != pagerMsgID || rpRev != tokP2.Revision || !rpHasAct || rpBusy {
			t.Fatalf("resultPager initial commit mismatch: msgID=%d want=%d rev=%d want=%d hasAct=%t busy=%t",
				rpMsgID, pagerMsgID, rpRev, tokP2.Revision, rpHasAct, rpBusy)
		}

		// Arm gate for the unknown->page3 editMessageText HTTP 200 response.
		h.botSrv.mu.Lock()
		h.botSrv.postRecordSendGate = nil
		h.botSrv.postRecordEditGate = func(p EditMessageTextParams) <-chan struct{} {
			if p.MessageID == pagerMsgID && strings.Contains(p.Text, "unknown") && m14FindButtonByPrefix(p.ReplyMarkup, "加载下一页") != "" {
				return pagerEditGate
			}
			return nil
		}
		h.botSrv.mu.Unlock()

		// Drop connection on Page 2 -> unknown -> advances panel to Page 3 (HTTP 200 gated on pagerEditGate).
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_v034_r04_pg_unk", m13TestAdminUID, pagerMsgID, p2Btn))
		var p3Btn string
		h.botSrv.waitFor(t, "gated pager unknown->page3 edit recorded", 8*time.Second, func() bool {
			for i := len(h.botSrv.editedMsgs) - 1; i >= 0; i-- {
				em := h.botSrv.editedMsgs[i]
				if em.MessageID == pagerMsgID && strings.Contains(em.Text, "unknown") {
					if d := m14FindButtonByPrefix(em.ReplyMarkup, "加载下一页"); d != "" {
						p3Btn = d
						return true
					}
				}
			}
			return false
		})
		h.botSrv.mu.Lock()
		h.botSrv.postRecordEditGate = nil
		h.botSrv.mu.Unlock()

		// Site 4: Prove unknown->page3 edit + !rp.busy is NOT committed while pagerEditGate is held,
		// and commits exact message ID, signed revision, action map, and !busy once released.
		tokP3 := assertGatedCommitTransition(t, h.svc, pagerMsgID, p3Btn, pagerEditGate, "result_pager_unknown_page3_edit")
		rp.mu.Lock()
		rpMsgID, rpRev, rpBusy = rp.panelMessageID, rp.deliveredRev, rp.busy
		_, rpHasAct = rp.deliveredActions[tokP3.Action]
		rp.mu.Unlock()
		if rpMsgID != pagerMsgID || rpRev != tokP3.Revision || !rpHasAct || rpBusy {
			t.Fatalf("resultPager edit commit mismatch: msgID=%d want=%d rev=%d want=%d hasAct=%t busy=%t",
				rpMsgID, pagerMsgID, rpRev, tokP3.Revision, rpHasAct, rpBusy)
		}

		// Verify clicking Page 3 after committed transition uploads Page 3 cleanly!
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_v034_r04_pg_p3", m13TestAdminUID, pagerMsgID, p3Btn))
		h.botSrv.waitFor(t, "page 3 uploaded cleanly after gated edit commit", 8*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 3
		})
	})
}
