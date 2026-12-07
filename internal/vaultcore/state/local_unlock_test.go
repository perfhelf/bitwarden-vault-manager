package state

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func localUnlockFixture(t *testing.T, ring keyring.Store) (ServiceConfig, *Service, *vaultTestEnv) {
	t.Helper()
	env := newVaultTestEnv(t)
	cfg := ServiceConfig{
		Store:            store.NewFileStore(t.TempDir()),
		LocalUnlockStore: func() (keyring.Store, error) { return ring, nil },
		AccountID:        env.profileID, HTTPClient: env.server.Client(),
	}
	svc := openLocalUnlockFixture(t, cfg)
	if err := svc.Login(context.Background(), localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	return cfg, svc, env
}

func localUnlockLogin(env *vaultTestEnv) LoginRequest {
	return LoginRequest{ServerURL: env.server.URL, Email: env.email, MasterPassword: env.password}
}

func openLocalUnlockFixture(t *testing.T, cfg ServiceConfig) *Service {
	t.Helper()
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestFreshLoginRetiresOrphanedSlot(t *testing.T) {
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	slot := enrollmentSlot(svc.snapshot)
	if err := ring.Set(localUnlockServiceName, slot, []byte("orphan")); err != nil {
		t.Fatal(err)
	}
	cfg.Store = store.NewFileStore(t.TempDir())
	if err := openLocalUnlockFixture(t, cfg).Login(context.Background(), localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Get(localUnlockServiceName, slot); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("orphan slot after fresh login: %v", err)
	}
}

func TestAccountDepartureLocalUnlock(t *testing.T) {
	ctx := context.Background()
	cfg, svc, a := localUnlockFixture(t, keyring.NewMemory())
	pin := []byte("654321")
	b := newVaultTestEnv(t)
	if err := svc.SetLocalUnlockPassword(ctx, a.password, pin, true); err != nil {
		t.Fatal(err)
	}
	if err := svc.Login(ctx, localUnlockLogin(b)); !errors.Is(err, ErrDifferentAccount) {
		t.Fatalf("collision: %v", err)
	}
	b.profileID = "acct-b"
	svc.Lock()
	svc.ClearSessionEnrollment()
	if err := svc.Login(ctx, localUnlockLogin(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SwitchAccount(cfg.AccountID); err != nil {
		t.Fatal(err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatalf("lost A's persistent enrollment: %v", err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, a.password, pin, false); err != nil {
		t.Fatal(err)
	}
	attempt := svc.AuthAttempt()
	if _, err := svc.SwitchAccount("absent"); err == nil || svc.AuthAttempt() != attempt || svc.Status() != StatusUnlocked {
		t.Fatal("failed switch changed session")
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SwitchAccount(b.profileID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SwitchAccount(cfg.AccountID); err != nil {
		t.Fatal(err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("session enrollment survived switch: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, a.password); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, a.password, pin, false); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	svc.ClearSessionEnrollment()
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("session enrollment survived add: %v", err)
	}
}

func TestLocalUnlockLifecycle(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	password := []byte("钥匙放心使用")
	if got, err := svc.LocalUnlockStatus(); err != nil || got.Enabled {
		t.Fatalf("existing snapshot local unlock = %+v, %v", got, err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, []byte("wrong master password"), pin, true); err == nil {
		t.Fatal("enrolled with the wrong master password")
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, pin, true); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	env.server.Close()
	svc = openLocalUnlockFixture(t, cfg)
	if got, err := svc.LocalUnlockStatus(); err != nil || !got.Enabled {
		t.Fatalf("reopened local unlock = %+v, %v", got, err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if cipher, err := svc.GetCipher("c-1"); err != nil || cipher.Login == nil || cipher.Login.Password != "gh-secret" || !svc.LocalOnly() {
		t.Fatalf("reopened vault did not decrypt offline: %v", err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, password, true); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockInvalid) {
		t.Fatalf("old PIN: %v", err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, password); err != nil {
		t.Fatal(err)
	}

	if err := svc.DisableLocalUnlock(ctx, master); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, password); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("disabled password: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, master); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, password, true); err != nil {
		t.Fatal(err)
	}
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(ctx, nil); err != nil {
		t.Fatal(err)
	}
	assertSnapshotRejectsPIN(t, cfg, snap, password)
	if _, err := ring.Get(localUnlockServiceName, enrollmentSlot(snap)); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("local unlock envelope remains after logout: %v", err)
	}
}

func TestLocalUnlockCutoffPersists(t *testing.T) {
	ctx := context.Background()
	ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, master, pin, true); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	ring.beforeDelete = func() error { return errors.New("temporarily unavailable") }
	for try := 1; try <= localUnlockAttempts; try++ {
		if try == localUnlockAttempts {
			svc = openLocalUnlockFixture(t, cfg)
		}
		want := ErrLocalUnlockInvalid
		if try == localUnlockAttempts {
			want = ErrLocalUnlockDisabled
		}
		if err := svc.UnlockWithLocalCredential(ctx, []byte("654321")); !errors.Is(err, want) {
			t.Fatalf("wrong PIN on attempt %d: %v, want %v", try, err, want)
		}
	}
	if ring.Len() != 1 {
		t.Fatal("expected failed deletion")
	}
	ring.beforeDelete = nil
	svc = openLocalUnlockFixture(t, cfg)
	if st, err := svc.LocalUnlockStatus(); err != nil || st.Enabled || ring.Len() != 0 {
		t.Fatalf("read did not retire exhausted record: %+v, %v", st, err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("cutoff did not survive restart: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, master); err != nil {
		t.Fatalf("cooldown blocked master password: %v", err)
	}
	if ring.Len() != 0 {
		t.Fatal("persistent record survived cutoff")
	}
}

func TestLocalUnlockRejectsStaleCredentials(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, master, pin, true); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	unlockAttempt := WithAuthAttempt(ctx, svc.AuthAttempt())
	svc.RevokeAuthAttempts()
	if err := svc.UnlockWithLocalCredential(unlockAttempt, pin); !errors.Is(err, ErrLocked) {
		t.Fatalf("revoked attempt: %v", err)
	}
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name string
		edit func(*store.Snapshot)
	}{
		{"rotated key", func(s *store.Snapshot) { s.ProtectedKey = "another protected key" }},
		{"different server", func(s *store.Snapshot) { s.ServerURL = "https://other.example.com" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			modified := *snap
			change.edit(&modified)
			if err := cfg.Store.SaveSnapshot(&modified); err != nil {
				t.Fatal(err)
			}
			reopened := openLocalUnlockFixture(t, cfg)
			if got, err := reopened.LocalUnlockStatus(); err != nil || got.Enabled {
				t.Fatalf("stale credential displayed: %+v, %v", got, err)
			}
			if err := reopened.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
				t.Fatalf("stale credential used: %v", err)
			}
		})
	}
}

type blockingLocalKeyring struct {
	*keyring.Memory
	beforeDelete func() error
}

func (r *blockingLocalKeyring) Delete(service, account string) error {
	if r.beforeDelete != nil {
		if err := r.beforeDelete(); err != nil {
			return err
		}
	}
	return r.Memory.Delete(service, account)
}

func awaitLocalUnlockTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("local unlock operation blocked")
		var zero T
		return zero
	}
}

func TestValidateLocalUnlockPassword(t *testing.T) {
	for _, test := range []struct {
		password string
		valid    bool
	}{
		{"012345", true},
		{"0123456789012", true},
		{"coffee", true},
		{"钥匙放心使用", true},
		{"  abcdef  ", true},
		{strings.Repeat("界", 128), true},
		{"12345", false},
		{" abcde ", false},
		{"        ", false},
		{strings.Repeat("界", 129), false},
		{"abcdef\xff", false},
	} {
		if got := ValidateLocalUnlockPassword([]byte(test.password)) == nil; got != test.valid {
			t.Errorf("valid(%q) = %t, want %t", test.password, got, test.valid)
		}
	}
}

func TestLocalUnlockLateLogoutPreservesNewSignIn(t *testing.T) {
	ctx := context.Background()
	ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
	cfg, svc, env := localUnlockFixture(t, ring)
	cfg.Secrets = newMemSecretStore()
	svc = openLocalUnlockFixture(t, cfg)
	if err := svc.Login(ctx, localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, env.password, []byte("012345"), true); err != nil {
		t.Fatal(err)
	}

	deleting, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	blockLogout := sync.OnceFunc(func() {
		close(deleting)
		<-resume
	})
	ring.beforeDelete = func() error {
		blockLogout()
		return nil
	}
	logoutDone := make(chan error, 1)
	go func() { logoutDone <- svc.Logout(ctx, cfg.Secrets) }()
	awaitLocalUnlockTest(t, deleting)
	syncing := make(chan struct{})
	env.mu.Lock()
	env.onSync = func() { close(syncing) }
	env.mu.Unlock()
	loginDone := make(chan error, 1)
	go func() { loginDone <- svc.Login(ctx, localUnlockLogin(env)) }()
	awaitLocalUnlockTest(t, syncing)
	release()
	if err := awaitLocalUnlockTest(t, loginDone); err != nil {
		t.Fatalf("sign-in during old app password cleanup: %v", err)
	}
	if err := awaitLocalUnlockTest(t, logoutDone); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.loadRefreshToken(cfg.AccountID, env.server.URL); err != nil {
		t.Fatalf("late logout removed the new refresh token: %v", err)
	}
	if svc.TrustedServerURL(cfg.AccountID) != env.server.URL || svc.Status() != StatusUnlocked {
		t.Fatal("late logout changed the new sign-in")
	}
}

func TestLocalUnlockSessionOnly(t *testing.T) {
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	ctx := context.Background()
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, env.password, pin, false); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatal(err)
	}
	svc = openLocalUnlockFixture(t, cfg)
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) || ring.Len() != 0 {
		t.Fatalf("session enrollment survived restart: %v", err)
	}
}

func assertSnapshotRejectsPIN(t *testing.T, cfg ServiceConfig, old *store.Snapshot, pin []byte) {
	t.Helper()
	if err := cfg.Store.SaveSnapshot(old); err != nil {
		t.Fatal(err)
	}
	svc := openLocalUnlockFixture(t, cfg)
	if err := svc.UnlockWithLocalCredential(context.Background(), pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("restored snapshot unlocked: %v", err)
	}
}

func TestLocalUnlockRetiredOnRotation(t *testing.T) {
	for _, flow := range []string{"sync", "sso"} {
		t.Run(flow, func(t *testing.T) {
			cfg, svc, env := localUnlockFixture(t, keyring.NewMemory())
			ctx := context.Background()
			pin := []byte("012345")
			if err := svc.SetLocalUnlockPassword(ctx, env.password, pin, true); err != nil {
				t.Fatal(err)
			}
			old, err := cfg.Store.LoadSnapshot(cfg.AccountID)
			if err != nil {
				t.Fatal(err)
			}
			// Model the running service having loaded a pre-enrollment snapshot.
			stale := *old
			stale.LocalUnlock = nil
			svc.snapshot = &stale
			if flow == "sync" {
				op, err := svc.beginOp(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer op.end()
				err = op.commitSync(old.RawSyncJSON, &api.SyncResponse{Profile: api.Profile{Key: "rotated"}}, time.Now())
				if err != nil {
					t.Fatal(err)
				}
			} else {
				svc.Lock()
				updated := *old
				updated.LocalUnlock = nil
				updated.ProtectedKey = "rotated"
				_, err = svc.commitSSODurable(svc.AuthAttempt(), nil, old.AccountID, old.ServerURL, old.Email, &updated, &api.TokenResponse{})
				if err != nil {
					t.Fatal(err)
				}
			}
			assertSnapshotRejectsPIN(t, cfg, old, pin)
		})
	}
}

func TestLocalUnlockDisableReportsFailedDelete(t *testing.T) {
	ring := keyring.NewMemory()
	_, svc, env := localUnlockFixture(t, ring)
	ctx := context.Background()
	if err := svc.SetLocalUnlockPassword(ctx, env.password, []byte("123456"), true); err != nil {
		t.Fatal(err)
	}
	ring.Fail = errors.New("delete denied")
	if err := svc.DisableLocalUnlock(ctx, env.password); !errors.Is(err, ring.Fail) {
		t.Fatalf("disable: %v", err)
	}
	ring.Fail = nil
	if status, err := svc.LocalUnlockStatus(); err != nil || !status.Enabled {
		t.Fatalf("failed disable removed reference: %+v, %v", status, err)
	}
}

func TestLogoutRetriesRetirementAfterSnapshotRollback(t *testing.T) {
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	ctx := context.Background()
	pin := []byte("123456")
	if err := svc.SetLocalUnlockPassword(ctx, env.password, pin, true); err != nil {
		t.Fatal(err)
	}
	enrolled, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	stale := *enrolled
	stale.LocalUnlock = nil
	if err = cfg.Store.SaveSnapshot(&stale); err != nil {
		t.Fatal(err)
	}
	svc = openLocalUnlockFixture(t, cfg)
	if err = svc.UnlockWithPassword(ctx, env.password); err != nil {
		t.Fatal(err)
	}
	ring.Fail = errors.New("keyring denied")
	if err = svc.Logout(ctx, nil); !errors.Is(err, ring.Fail) || svc.Status() != StatusLocked || svc.Account().ID != cfg.AccountID || svc.userKey != nil {
		t.Fatalf("failed logout discarded account or kept key: %v", err)
	}
	ring.Fail = nil
	if err = svc.Logout(ctx, nil); err != nil || svc.Status() != StatusLoggedOut {
		t.Fatalf("retry: %v", err)
	}
	assertSnapshotRejectsPIN(t, cfg, enrolled, pin)
}
