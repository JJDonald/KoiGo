package telegram

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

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

// TestV034_R04_PanelReadinessSyncUnderDelayedHTTP200 mirrors Astra's V034-R04 delayed-response
// overlay: the mock Telegram HTTP server appends audit records and broadcasts BEFORE holding
// HTTP 200 response delivery for 120ms. Under this intentional delay, waitButtonReady MUST
// reliably wait until Service actually receives HTTP 200 and commits registration / deliveredRev /
// deliveredActions / !busy across both statusPanel (M13-R06) and resultPager (M14-R01B/R03C/R08B).
func TestV034_R04_PanelReadinessSyncUnderDelayedHTTP200(t *testing.T) {
	t.Run("status_panel_send_and_429_recovery_edit_delayed_200", func(t *testing.T) {
		h := newM13HTTPHarness(t, m13HTTPHarnessOpts{progressInterval: 20 * time.Millisecond})
		h.botHTTP.mu.Lock()
		h.botHTTP.postRecordSuccessDelay = 120 * time.Millisecond
		h.botHTTP.mu.Unlock()

		h.botHTTP.push(m13DMUpdate(h.nextUpd(), h.nextMsg(), m13TestAdminUID, "/status"))
		var stMsg m13HTTPBotAudit
		h.botHTTP.waitFor(t, "delayed /status initial send", 4*time.Second, func() bool {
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

		// Immediately after broadcastLocked, HTTP 200 is still delayed 120ms so waitButtonReady
		// MUST block until Service actually receives HTTP 200 and calls statusPanels.put(sp).
		tWait1 := time.Now()
		h.waitButtonReady(t, stPanelID, refBtnRev1)
		if waited := time.Since(tWait1); waited < 50*time.Millisecond {
			t.Fatalf("expected waitButtonReady to wait through delayed HTTP 200 registration, waited=%v", waited)
		}

		// Inject 429 retry_after=1 -> recovery HTTP 200 edit is ALSO delayed 120ms after broadcastLocked!
		h.botHTTP.enqueueEdit429(1)
		h.botHTTP.push(m13CallbackUpdate(h.nextUpd(), "cb_v034_r04_st_ref1", m13TestAdminUID, m13TestAdminUID, stPanelID, refBtnRev1))
		h.botHTTP.waitFor(t, "delayed /status 429 recovery edit recorded", 4*time.Second, func() bool {
			for _, ed := range h.botHTTP.edits {
				if ed.MessageID == stPanelID && ed.HTTPStatus == http.StatusOK {
					return true
				}
			}
			return false
		})
		h.botHTTP.mu.Lock()
		var rev2Markup *InlineKeyboardMarkup
		for _, c := range h.botHTTP.calls {
			if c.Method == "editMessageText" && c.MessageID == stPanelID && c.HTTPStatus == http.StatusOK {
				rev2Markup = c.ReplyMarkup
				break
			}
		}
		h.botHTTP.mu.Unlock()
		refBtnRev2 := m13FindBtn(t, rev2Markup, "刷新列表")

		// Wait through the 120ms delayed HTTP 200 edit commit BEFORE clicking stale rev=1!
		tWait2 := time.Now()
		h.waitButtonReady(t, stPanelID, refBtnRev2)
		if waited := time.Since(tWait2); waited < 50*time.Millisecond {
			t.Fatalf("expected waitButtonReady to wait through delayed HTTP 200 edit commit, waited=%v", waited)
		}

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
			t.Fatalf("V034-R04 regression: stale rev=1 not rejected as expired after delayed HTTP 200 commit, got %q", staleAns)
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
		h.botSrv.mu.Lock()
		h.botSrv.postRecordSuccessDelay = 120 * time.Millisecond
		h.botSrv.mu.Unlock()

		h.sendCmdAndConfirm(m13TestAdminUID, "/ping?s=beA&sort=o&include=HK demo")

		var pagerMsgID int64
		var p2Btn string
		h.botSrv.waitFor(t, "delayed pager sendMessage", 8*time.Second, func() bool {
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

		// Wait through the 120ms delayed HTTP 200 sendMessage commit so resultPagers.put completes!
		tWaitSend := time.Now()
		h.waitButtonReady(t, pagerMsgID, p2Btn)
		if waited := time.Since(tWaitSend); waited < 50*time.Millisecond {
			t.Fatalf("expected waitButtonReady to wait through delayed pager sendMessage 200, waited=%v", waited)
		}

		// Drop connection on Page 2 -> unknown -> advances panel to Page 3 (whose HTTP 200 edit is ALSO delayed 120ms)!
		h.botSrv.enqueuePhotoFault(m14HTTPFault{DropConn: true})
		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_v034_r04_pg_unk", m13TestAdminUID, pagerMsgID, p2Btn))
		var p3Btn string
		h.botSrv.waitFor(t, "delayed pager unknown->page3 edit", 8*time.Second, func() bool {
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

		// Wait through the 120ms delayed HTTP 200 editMessageText commit + !rp.busy BEFORE clicking Page 3!
		tWaitEdit := time.Now()
		h.waitButtonReady(t, pagerMsgID, p3Btn)
		if waited := time.Since(tWaitEdit); waited < 50*time.Millisecond {
			t.Fatalf("expected waitButtonReady to wait through delayed pager editMessageText 200, waited=%v", waited)
		}

		h.botSrv.push(m14DMCallback(h.nextUpd(), "cb_v034_r04_pg_p3", m13TestAdminUID, pagerMsgID, p3Btn))
		h.botSrv.waitFor(t, "page 3 uploaded cleanly under delayed HTTP 200", 8*time.Second, func() bool {
			return len(h.botSrv.uploads) >= 3
		})
	})
}
