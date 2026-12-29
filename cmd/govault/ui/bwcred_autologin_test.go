package ui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestBWCredAutoLoginPersistsAcrossRestartAndClearsOnLogout(t *testing.T) {
	dir := t.TempDir()
	autoStore := loginprofile.NewAutoLoginStore(dir)

	// 1. First login via dragged .bwcred file saves sealed Scheme B envelope.
	svc1 := newMockVaultService(state.StatusLoggedOut)
	svc1.password = "synthetic-master-password"
	var m1 *AppModel
	app1 := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m1 = NewAppModel(cx, svc1, PlatformHooks{
			PrefsKey:  "govault.test.bwcred.persist.1",
			AutoLogin: autoStore,
		})
		m1.MainWinVisible.Set(true)
		return MainWindowView(cx, m1)
	}, nsgotest.Size(1100, 720))

	blob, err := loginprofile.EncryptBWCred(loginprofile.BWCred{
		ServerURL:    "",
		Email:        "alice@example.com",
		ClientID:     "user.synthetic-id",
		ClientSecret: "synthetic-secret",
		Password:     "synthetic-master-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(t.TempDir(), "auto.bwcred")
	if err := os.WriteFile(credPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	app1.Post(func() { m1.DropLoginProfile([]string{"file://" + credPath}) })
	app1.WaitUntil(3*time.Second, func() bool { return m1.LockState.Get() == state.StatusUnlocked })

	acctID := svc1.Account().ID
	if !autoStore.Has(acctID) {
		t.Fatalf("expected auto-login envelope saved for %q", acctID)
	}

	// 2. Simulated cold restart (StatusLocked + same AutoLoginStore):
	// must auto-unlock directly without ever exposing lock-password.
	svc2 := newMockVaultService(state.StatusLocked)
	svc2.password = "synthetic-master-password"
	var m2 *AppModel
	app2 := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m2 = NewAppModel(cx, svc2, PlatformHooks{
			PrefsKey:  "govault.test.bwcred.persist.2",
			AutoLogin: autoStore,
		})
		m2.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.AccountID = acctID
			p.Email = "alice@example.com"
			p.ServerURL = loginprofile.DefaultBitwardenUSServerURL
			return p
		})
		m2.MainWinVisible.Set(true)
		return MainWindowView(cx, m2)
	}, nsgotest.Size(1100, 720))

	if app2.Exists("id:lock-password") || app2.Exists("id:lock-screen") {
		t.Fatal("master password lock screen must not appear for .bwcred auto-login account")
	}
	app2.WaitUntil(3*time.Second, func() bool { return m2.LockState.Get() == state.StatusUnlocked })

	// 3. Explicit Lock pauses on autologin-screen (no lock-password); reopening window auto-unlocks again.
	app2.Post(m2.Lock)
	app2.WaitFor("id:autologin-resume", 2*time.Second)
	if app2.Exists("id:lock-password") || app2.Exists("id:lock-screen") {
		t.Fatal("locked .bwcred account must not expose master password input")
	}

	app2.Post(func() { m2.SetMainWindowVisible(false) })
	app2.Settle()
	app2.Post(func() { m2.SetMainWindowVisible(true) })
	app2.WaitUntil(3*time.Second, func() bool { return m2.LockState.Get() == state.StatusUnlocked })

	// 4. Logout deletes saved auto-login envelope.
	app2.Post(func() { m2.ServiceLeftUnlocked(state.StatusLoggedOut) })
	app2.WaitUntil(2*time.Second, func() bool { return m2.LockState.Get() == state.StatusLoggedOut })
	if autoStore.Has(acctID) {
		t.Fatal("expected logout/forgetAccount to delete auto-login envelope")
	}
}

func TestBWCredAutoLoginFallsBackToAPIKeyAndCorruptShowsRetry(t *testing.T) {
	dir := t.TempDir()
	autoStore := loginprofile.NewAutoLoginStore(dir)
	acctID := newMockVaultService(state.StatusLocked).Account().ID
	if err := autoStore.Save(loginprofile.AutoLoginRecord{
		AccountID:    acctID,
		ServerURL:    loginprofile.DefaultBitwardenUSServerURL,
		Email:        "alice@example.com",
		ClientID:     "user.fallback",
		ClientSecret: "secret-fallback",
		Password:     "rotated-master-pw",
	}); err != nil {
		t.Fatal(err)
	}

	// Local UnlockWithPassword fails (different cached password) -> falls back to LoginWithAPIKey.
	svc := newMockVaultService(state.StatusLocked)
	svc.password = "old-cached-pw"
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:  "govault.test.bwcred.fallback",
			AutoLogin: autoStore,
		})
		m.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.AccountID = acctID
			p.Email = "alice@example.com"
			p.ServerURL = loginprofile.DefaultBitwardenUSServerURL
			return p
		})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 720))

	app.WaitUntil(3*time.Second, func() bool { return m.LockState.Get() == state.StatusUnlocked })
	svc.mu.RLock()
	calls := svc.loginAPIKeyCalls
	svc.mu.RUnlock()
	if calls != 1 {
		t.Fatalf("expected 1 LoginWithAPIKey fallback call, got %d", calls)
	}

	// Corrupt envelope -> shows autologin-error & autologin-retry, still no lock-password.
	corruptDir := t.TempDir()
	corruptStore := loginprofile.NewAutoLoginStore(corruptDir)
	if err := corruptStore.Save(loginprofile.AutoLoginRecord{
		AccountID:    acctID,
		ServerURL:    loginprofile.DefaultBitwardenUSServerURL,
		Email:        "alice@example.com",
		ClientID:     "user.x",
		ClientSecret: "sec-x",
		Password:     "pw-x",
	}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(corruptDir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".enc" {
			p := filepath.Join(corruptDir, e.Name())
			_ = os.WriteFile(p, []byte("corrupted"), 0o600)
		}
	}
	svcCorrupt := newMockVaultService(state.StatusLocked)
	var mc *AppModel
	appCorrupt := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		mc = NewAppModel(cx, svcCorrupt, PlatformHooks{
			PrefsKey:  "govault.test.bwcred.corrupt",
			AutoLogin: corruptStore,
		})
		mc.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.AccountID = acctID
			p.Email = "alice@example.com"
			p.ServerURL = loginprofile.DefaultBitwardenUSServerURL
			return p
		})
		mc.MainWinVisible.Set(true)
		return MainWindowView(cx, mc)
	}, nsgotest.Size(1100, 720))

	appCorrupt.WaitFor("id:autologin-error", 2*time.Second)
	appCorrupt.WaitFor("id:autologin-retry", 2*time.Second)
	if appCorrupt.Exists("id:lock-password") || appCorrupt.Exists("id:lock-screen") {
		t.Fatal("corrupt auto-login envelope must not expose master password lock screen")
	}
}

func TestPasswordLoginDoesNotPersistAutoLoginAndKeepsLockScreen(t *testing.T) {
	dir := t.TempDir()
	autoStore := loginprofile.NewAutoLoginStore(dir)
	svc := newMockVaultService(state.StatusLoggedOut)
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:  "govault.test.pw.noautologin",
			AutoLogin: autoStore,
		})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 720))

	app.Post(func() {
		m.LoginServer.Set(loginprofile.DefaultBitwardenUSServerURL)
		m.LoginEmail.Set("alice@example.com")
		m.LoginPassword.Set("master-password")
		m.Login()
	})
	app.WaitUntil(3*time.Second, func() bool { return m.LockState.Get() == state.StatusUnlocked })
	if autoStore.Has(svc.Account().ID) {
		t.Fatal("manual password login must not create .bwcred auto-login record")
	}
	app.Post(m.Lock)
	app.WaitFor("id:lock-password", 2*time.Second)
}
