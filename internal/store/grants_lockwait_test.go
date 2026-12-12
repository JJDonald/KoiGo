package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openLockWaitTestStore(t *testing.T) (*Store, *CryptoKeyRing) {
	t.Helper()
	ctx := context.Background()
	dk := make([]byte, 32)
	ik := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatalf("rand.Read dk: %v", err)
	}
	if _, err := rand.Read(ik); err != nil {
		t.Fatalf("rand.Read ik: %v", err)
	}
	t.Setenv("TEST_LW_DATA_KEY", base64.StdEncoding.EncodeToString(dk))
	t.Setenv("TEST_LW_INDEX_KEY", base64.StdEncoding.EncodeToString(ik))
	keys, err := LoadCryptoKeyRingFromEnv("TEST_LW_DATA_KEY", "TEST_LW_INDEX_KEY")
	if err != nil {
		t.Fatalf("LoadCryptoKeyRingFromEnv: %v", err)
	}
	dbPath := filepath.Join(t.TempDir(), "private", "lockwait.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureIdentityKeyMetadata(ctx, keys, DBPurposeTrialMigration); err != nil {
		t.Fatalf("EnsureIdentityKeyMetadata: %v", err)
	}
	return st, keys
}

// holdStoreWriteLock starts an unrelated ChangeTelegramGrant transaction that acquires s.mu and
// pauses inside CommitHook until release() is called.
func holdStoreWriteLock(t *testing.T, st *Store, keys *CryptoKeyRing, blockerUID int64, idemKey string, nowFn func() time.Time) (release func()) {
	t.Helper()
	lockHeld := make(chan struct{})
	releaseCh := make(chan struct{})
	doneCh := make(chan error, 1)

	go func() {
		_, err := st.ChangeTelegramGrant(context.Background(), keys, GrantChangeInput{
			CallerID:         "lock-holder",
			IdempotencyKey:   idemKey,
			TelegramUID:      blockerUID,
			Permission:       PermissionUse,
			Enabled:          true,
			ExpectedRevision: 0,
			NowFunc:          nowFn,
			CommitHook: func(tx *sql.Tx) error {
				close(lockHeld)
				<-releaseCh
				return tx.Commit()
			},
		})
		doneCh <- err
	}()

	<-lockHeld
	return func() {
		close(releaseCh)
		if err := <-doneCh; err != nil {
			t.Fatalf("blocker tx failed: %v", err)
		}
	}
}

func TestChangeTelegramGrantLockWaitCrossExpiryAndRenewal(t *testing.T) {
	ctx := context.Background()

	t.Run("queued_use_renewal_crosses_expiry_clears_full_ip_deterministic", func(t *testing.T) {
		st, keys := openLockWaitTestStore(t)

		tExp := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
		var clockMu sync.Mutex
		curNow := tExp.Add(-597 * time.Millisecond)
		clockFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		setClock := func(ts time.Time) {
			clockMu.Lock()
			curNow = ts.UTC()
			clockMu.Unlock()
		}

		const targetUID int64 = 9007199254743001
		const blockerUID int64 = 9007199254743099

		// Seed use expiring at tExp and permanent full_ip.
		if _, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "lw-1-use",
			TelegramUID: targetUID, Permission: PermissionUse, Enabled: true,
			ExpiresAt: &tExp, ExpectedRevision: 0, NowFunc: clockFn,
		}); err != nil {
			t.Fatalf("seed use: %v", err)
		}
		if _, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "lw-1-ip",
			TelegramUID: targetUID, Permission: PermissionFullIP, Enabled: true,
			ExpectedRevision: 1, NowFunc: clockFn,
		}); err != nil {
			t.Fatalf("seed full_ip: %v", err)
		}

		// Hold write lock BEFORE expiry (tExp - 597ms).
		release := holdStoreWriteLock(t, st, keys, blockerUID, "lw-1-block", clockFn)

		// Enqueue target use renewal while clock is STILL tExp - 597ms!
		newExp := tExp.Add(10 * time.Minute)
		type resPair struct {
			res GrantChangeResult
			err error
		}
		resCh := make(chan resPair, 1)
		go func() {
			r, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
				CallerID: "portal", IdempotencyKey: "lw-1-renew",
				TelegramUID: targetUID, Permission: PermissionUse, Enabled: true,
				ExpiresAt: &newExp, ExpectedRevision: 2, NowFunc: clockFn,
			})
			resCh <- resPair{r, err}
		}()

		// Give goroutine time to block on s.mu.Lock() BEFORE expiry, then advance clock past expiry (+151ms) and release lock!
		time.Sleep(40 * time.Millisecond)
		setClock(tExp.Add(151 * time.Millisecond))
		release()

		got := <-resCh
		if got.err != nil {
			t.Fatalf("queued re-grant failed: %v", got.err)
		}
		if !got.res.Changed || got.res.Revision != 3 || got.res.ReasonCode != "regranted_use_and_cleared_stale_full_ip" {
			t.Fatalf("queued renewal across expiry must NOT return renewed_use; got %+v", got.res)
		}
		state, err := st.LookupTelegramGrantStateWithClock(ctx, keys, targetUID, clockFn)
		if err != nil {
			t.Fatalf("lookup after cross-expiry re-grant: %v", err)
		}
		if !state.EffectiveUse || state.FullIP.Enabled || state.EffectiveFullIP {
			t.Fatalf("stale full_ip must be cleared when lock wait crosses expiry; state=%+v", state)
		}
	})

	t.Run("queued_full_ip_grant_crosses_use_expiry_rejected_422_deterministic", func(t *testing.T) {
		st, keys := openLockWaitTestStore(t)

		tExp := time.Date(2026, 12, 12, 18, 5, 0, 0, time.UTC)
		var clockMu sync.Mutex
		curNow := tExp.Add(-597 * time.Millisecond)
		clockFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		setClock := func(ts time.Time) {
			clockMu.Lock()
			curNow = ts.UTC()
			clockMu.Unlock()
		}

		const targetUID int64 = 9007199254743002
		const blockerUID int64 = 9007199254743098

		if _, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "lw-2-use",
			TelegramUID: targetUID, Permission: PermissionUse, Enabled: true,
			ExpiresAt: &tExp, ExpectedRevision: 0, NowFunc: clockFn,
		}); err != nil {
			t.Fatalf("seed use: %v", err)
		}

		release := holdStoreWriteLock(t, st, keys, blockerUID, "lw-2-block", clockFn)

		errCh := make(chan error, 1)
		go func() {
			_, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
				CallerID: "portal", IdempotencyKey: "lw-2-ip",
				TelegramUID: targetUID, Permission: PermissionFullIP, Enabled: true,
				ExpectedRevision: 1, NowFunc: clockFn,
			})
			errCh <- err
		}()

		time.Sleep(40 * time.Millisecond)
		setClock(tExp.Add(151 * time.Millisecond))
		release()

		if err := <-errCh; !errors.Is(err, ErrUseRequiredForFullIP) {
			t.Fatalf("queued full_ip across use expiry must fail with ErrUseRequiredForFullIP, got %v", err)
		}
		state, err := st.LookupTelegramGrantStateWithClock(ctx, keys, targetUID, clockFn)
		if err != nil {
			t.Fatalf("lookup after rejected full_ip: %v", err)
		}
		if state.Revision != 1 || state.FullIP.Present || state.FullIP.Enabled || state.EffectiveFullIP {
			t.Fatalf("rejected full_ip must leave no grant or revision bump; state=%+v", state)
		}
		if _, err := st.GetGrantOperationReceipt(ctx, keys, "portal", "lw-2-ip"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("rejected full_ip must not record receipt, got err=%v", err)
		}
	})

	t.Run("queued_use_renewal_completes_within_validity_preserves_full_ip_deterministic", func(t *testing.T) {
		st, keys := openLockWaitTestStore(t)

		tExp := time.Date(2026, 12, 12, 18, 10, 0, 0, time.UTC)
		tFullIPExp := tExp.Add(-2 * time.Minute)
		var clockMu sync.Mutex
		curNow := tExp.Add(-5 * time.Minute)
		clockFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		setClock := func(ts time.Time) {
			clockMu.Lock()
			curNow = ts.UTC()
			clockMu.Unlock()
		}

		const targetUID int64 = 9007199254743003
		const blockerUID int64 = 9007199254743097

		if _, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "lw-3-use",
			TelegramUID: targetUID, Permission: PermissionUse, Enabled: true,
			ExpiresAt: &tExp, ExpectedRevision: 0, NowFunc: clockFn,
		}); err != nil {
			t.Fatalf("seed use: %v", err)
		}
		if _, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
			CallerID: "portal", IdempotencyKey: "lw-3-ip",
			TelegramUID: targetUID, Permission: PermissionFullIP, Enabled: true,
			ExpiresAt: &tFullIPExp, ExpectedRevision: 1, NowFunc: clockFn,
		}); err != nil {
			t.Fatalf("seed full_ip: %v", err)
		}

		release := holdStoreWriteLock(t, st, keys, blockerUID, "lw-3-block", clockFn)

		newExp := tExp.Add(30 * time.Minute)
		type resPair struct {
			res GrantChangeResult
			err error
		}
		resCh := make(chan resPair, 1)
		go func() {
			r, err := st.ChangeTelegramGrant(ctx, keys, GrantChangeInput{
				CallerID: "portal", IdempotencyKey: "lw-3-renew",
				TelegramUID: targetUID, Permission: PermissionUse, Enabled: true,
				ExpiresAt: &newExp, ExpectedRevision: 2, NowFunc: clockFn,
			})
			resCh <- resPair{r, err}
		}()

		// Advance clock while locked, but STILL strictly before both tFullIPExp and tExp!
		time.Sleep(40 * time.Millisecond)
		setClock(tExp.Add(-3 * time.Minute))
		release()

		got := <-resCh
		if got.err != nil {
			t.Fatalf("in-validity queued renewal failed: %v", got.err)
		}
		if !got.res.Changed || got.res.Revision != 3 || got.res.ReasonCode != "renewed_use" {
			t.Fatalf("expected renewed_use inside validity, got %+v", got.res)
		}
		state, err := st.LookupTelegramGrantStateWithClock(ctx, keys, targetUID, clockFn)
		if err != nil {
			t.Fatalf("lookup after in-validity renewal: %v", err)
		}
		if !state.EffectiveUse || !state.FullIP.Enabled || !state.EffectiveFullIP {
			t.Fatalf("in-validity renewal must preserve active full_ip; state=%+v", state)
		}
		if state.FullIP.ExpiresAt == nil || !state.FullIP.ExpiresAt.Equal(tFullIPExp) {
			t.Fatalf("in-validity renewal must NOT alter full_ip expiry; got=%v want=%v", state.FullIP.ExpiresAt, tFullIPExp)
		}
	})
}
