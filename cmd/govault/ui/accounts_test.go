package ui

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestDelayedTouchIDDisableStaysWithInitiatingAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newMockVaultService(state.StatusUnlocked)
		started, release := make(chan string, 1), make(chan struct{})
		app, m, cx := startSecurityApp(t, svc, PlatformHooks{Secrets: noSecrets{}, SetAccountBiometric: func(id string, _ uint64, _ bool) error { started <- id; <-release; return nil }, SwitchAccount: func(id string) (*AccountSnapshotMeta, error) {
			svc.Lock()
			return &AccountSnapshotMeta{AccountID: id}, nil
		}})
		app.Post(func() {
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "A"; return p })
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
			m.ToggleBiometric(cx, false)
		})
		app.Settle()
		if id := <-started; id != "A" {
			t.Fatalf("worker targets %q", id)
		}
		app.Post(func() {
			m.SwitchAccount("B")
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
		})
		app.Settle()
		close(release)
		synctest.Wait()
		app.Settle()
		if !m.Prefs.Get().BiometricEnabled {
			t.Fatal("late disable changed B's opt-in")
		}
		if a, ok := m.Prefs.Get().OtherAccounts["A"]; !ok || a.BiometricEnabled {
			t.Fatal("late disable did not update A's opt-in")
		}
	})
}

func TestAccountPrefsV1AcrossRestart(t *testing.T) {
	var legacy UserPrefs
	if err := json.Unmarshal([]byte(`{"accountId":"A","autoLockMinutes":0,"sshAgentEnabled":true,"language":"de"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusLocked), PlatformHooks{})
	app.Post(func() {
		_ = m.Prefs.Set(legacy)
		selectID := func(id string) { m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = id; return p }) }
		selectID("B")
		if p := m.Prefs.Get(); p.AutoLockMinutes != 15 || p.SSHAgentEnabled || p.Language != "de" {
			t.Errorf("new account prefs: %+v", p)
		}
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AutoPromptBiometric = true; return p })
		selectID("A")
		data, err := json.Marshal(m.Prefs.Get())
		if err != nil {
			t.Error(err)
			return
		}
		var restarted UserPrefs
		if err = json.Unmarshal(data, &restarted); err != nil {
			t.Error(err)
			return
		}
		if restarted.AccountID != "A" || restarted.AutoLockMinutes != 0 || !restarted.SSHAgentEnabled || len(restarted.OtherAccounts) != 1 || !restarted.OtherAccounts["B"].AutoPromptBiometric {
			t.Errorf("restarted preferences: %+v", restarted)
		}
	})
	app.Settle()
}

func TestUnseenAccountDoesNotInheritLoggedOutFlatPrefs(t *testing.T) {
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusLocked), PlatformHooks{})
	var legacy UserPrefs
	if err := json.Unmarshal([]byte(`{"accountId":"","autoLockMinutes":0,"biometricEnabled":true,"sshAgentEnabled":true}`), &legacy); err != nil {
		t.Fatal(err)
	}
	app.Post(func() {
		_ = m.Prefs.Set(legacy)
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "B"; return p })
	})
	app.Settle()
	if p := m.Prefs.Get(); p.AccountPrefs != DefaultUserPrefs().AccountPrefs {
		t.Errorf("new account inherited stale settings: %+v", p.AccountPrefs)
	}
}

func TestLogoutConfirmationDoesNotFollowAccountOrSession(t *testing.T) {
	for _, change := range []string{"account", "session"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc := newMockVaultService(state.StatusLocked)
				app, m, cx := startSecurityApp(t, svc, PlatformHooks{})
				app.OnAlert = func(core.AlertConfig) int {
					if change == "account" {
						m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "B"; return p })
					} else {
						svc.RevokeAuthAttempts()
					}
					return 1
				}
				app.Post(func() { m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "A"; return p }); m.Logout(cx) })
				app.Settle()
				synctest.Wait()
				app.Settle()
				if svc.Status() != state.StatusLocked {
					t.Fatal("stale confirmation logged out the current vault")
				}
			})
		})
	}
}

func TestLockClearsInProgressSync(t *testing.T) {
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
	app.Post(func() { m.SyncState.Set(SyncInProgress); m.Lock() })
	app.Settle()
	if got := m.SyncState.Get(); got != SyncIdle {
		t.Fatalf("sync state after lock = %v", got)
	}
}

func TestLogoutSelectsOnlyRemainingVault(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	remaining := []AccountSnapshotMeta{{AccountID: "B"}}
	switches := 0
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{ListAccounts: func() []AccountSnapshotMeta { return remaining }, SwitchAccount: func(id string) (*AccountSnapshotMeta, error) {
		switches++
		svc.mu.Lock()
		svc.status = state.StatusLocked
		svc.mu.Unlock()
		return &AccountSnapshotMeta{AccountID: id}, nil
	}})
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "A"; return p })
		m.finishLogout(errors.New("cleanup denied"))
		if switches != 0 || m.Prefs.Get().AccountID != "A" || m.LockError.Get() == "" {
			t.Error("failed logout abandoned A")
		}
		_ = svc.Logout(context.Background(), nil)
		m.ServiceLeftUnlocked(state.StatusLoggedOut)
		m.finishLogout(nil)
		if switches != 1 || m.Prefs.Get().AccountID != "B" || m.LockState.Get() != state.StatusLocked {
			t.Error("did not select B exactly once")
		}
		remaining = nil
		_ = svc.Logout(context.Background(), nil)
		m.finishLogout(nil)
		if switches != 1 || m.Prefs.Get().AccountID != "" || m.LockState.Get() != state.StatusLoggedOut {
			t.Error("last logout did not return to sign-in")
		}
	})
	app.Settle()
}

func TestAccountSwitcher(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.trustedServer = "https://b.example.com"
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "alice@example.com", ServerURL: "https://a.example.com"},
		{AccountID: "acct-2", Email: "bob@example.com", ServerURL: "https://attacker.example"},
	}
	var switched []string
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:     "govault.accounts-test",
			ListAccounts: func() []AccountSnapshotMeta { return accounts },
			SwitchAccount: func(id string) (*AccountSnapshotMeta, error) {
				switched = append(switched, id)
				svc.Lock()
				for _, a := range accounts {
					if a.AccountID == id {
						return &a, nil
					}
				}
				return nil, errors.New("missing")
			},
			DiscoverSnapshot: func(id string) *AccountSnapshotMeta {
				for i := range accounts {
					if accounts[i].AccountID == id {
						return &accounts[i]
					}
				}
				return nil
			},
		})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	en := locales.In("en")
	run := func(fn func()) { app.Post(fn); app.Settle() }
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	run(func() {
		model.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.BiometricEnabled = true
			p.AutoLockMinutes = 0
			p.SSHAgentEnabled = true
			return p
		})
		model.SidebarFilter.Set(state.SearchFilter{FolderID: "a-private-folder"})
	})
	app.WaitFor("id:vault-shell", 2*time.Second)
	app.Find("id:account-switcher >> text:b.example.com")

	// The open account keeps its vault open.
	app.Press("id:account-switcher")
	app.ChoosePopup("alice@example.com (b.example.com)")
	app.Find("id:vault-shell")
	if len(switched) != 0 {
		t.Fatalf("choosing the open account switched to %v", switched)
	}

	app.Press("id:account-switcher")
	app.ChoosePopup("bob@example.com (b.example.com)")
	app.WaitFor("id:lock-screen", 2*time.Second)
	app.Find("id:lock-screen >> text:b.example.com")
	if p := model.Prefs.Get(); p.AccountID != "acct-2" || p.ServerURL != "https://b.example.com" || p.BiometricEnabled || p.AutoLockMinutes != 15 || p.SSHAgentEnabled || model.SidebarFilter.Get().FolderID != "" {
		t.Fatalf("after switching to acct-2: %+v", p)
	}

	app.Press("id:lock-logout")
	app.ChoosePopup("alice@example.com (b.example.com)")
	if p := model.Prefs.Get(); p.AccountID != "acct-1" || !p.BiometricEnabled || p.AutoLockMinutes != 0 || !p.SSHAgentEnabled {
		t.Fatalf("after switching back: %+v, want acct-1's biometric, SSH and auto-lock preferences", p)
	}

	app.Press("id:lock-logout")
	app.ChoosePopup(en.AddAccount())
	app.WaitFor("id:login-screen", 2*time.Second)
	if model.signInPinned() {
		t.Fatal("Add Account pins the sign-in to the locked account")
	}
	app.Find("id:login-back-to-unlock")
	app.Press("id:login-switch-account")
	app.ChoosePopup("bob@example.com (b.example.com)")
	app.WaitFor("id:lock-screen", 2*time.Second)
	if got := model.Prefs.Get().AccountID; got != "acct-2" || len(switched) != 3 {
		t.Fatalf("account %q after switching from the sign-in form, switched %v", got, switched)
	}

	app.Type("id:lock-password", "master-password")
	app.Press("id:lock-submit")
	app.WaitFor("id:vault-shell", 2*time.Second)
	run(func() { model.Route.Set(RouteSettings) })
	app.Press("id:settings-add-account")
	app.WaitFor("id:login-screen", 2*time.Second)
}

func TestAccountSwitchFailureKeepsVaultOpen(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "alice@example.com", ServerURL: "https://a.example.com"},
		{AccountID: "acct-2", Email: "bob@example.com", ServerURL: "https://b.example.com"},
	}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:      "govault.accounts-fail-test",
			ListAccounts:  func() []AccountSnapshotMeta { return accounts },
			SwitchAccount: func(string) (*AccountSnapshotMeta, error) { return nil, errors.New("snapshot missing") },
			DiscoverSnapshot: func(id string) *AccountSnapshotMeta {
				return &accounts[0]
			},
		})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	app.WaitFor("id:vault-shell", 2*time.Second)
	app.OnAlert = func(core.AlertConfig) int { return 1 }
	draft := &EditDraft{}
	run(func() { model.EditMode.Set(true); model.EditDraft.Set(draft); model.EditDirty.Set(true) })
	initialItems := model.FilteredItems.Len()
	if initialItems == 0 {
		t.Fatal("expected unlocked vault to have items")
	}

	app.Press("id:account-switcher")
	app.ChoosePopup("bob@example.com (b.example.com)")
	app.Settle()

	app.Find("id:vault-shell")
	if svc.Status() != state.StatusUnlocked || model.LockState.Get() != state.StatusUnlocked {
		t.Fatalf("failed switch locked the vault: svc=%v ui=%v", svc.Status(), model.LockState.Get())
	}
	if model.EditDraft.Get() != draft || !model.EditDirty.Get() {
		t.Fatal("failed switch discarded dirty draft")
	}
	if model.FilteredItems.Len() != initialItems {
		t.Fatalf("failed switch wiped items: got %d, want %d", model.FilteredItems.Len(), initialItems)
	}
}

func TestUSCloudAndSelfHostedLabels(t *testing.T) {
	const email = "same@example.com"
	accounts := []AccountSnapshotMeta{{AccountID: "cloud", Email: email}, {AccountID: "vw", Email: email, ServerURL: "https://vw.example.com"}}
	svc := newMockVaultService(state.StatusUnlocked)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m := NewAppModel(cx, svc, PlatformHooks{
			ListAccounts:  func() []AccountSnapshotMeta { return accounts },
			SwitchAccount: func(id string) (*AccountSnapshotMeta, error) { svc.Lock(); return PreferredSnapshot(accounts, id), nil },
		})
		m.MainWinVisible.Set(true)
		m.ApplySnapshotMeta(&accounts[0])
		m.RefreshVaultData()
		return MainWindowView(cx, m)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	app.Find("id:account-switcher >> text:bitwarden.com")
	app.Press("id:account-switcher")
	app.ChoosePopup(email + " (vw.example.com)")
	app.WaitFor("id:lock-screen >> text:vw.example.com", time.Second)
	app.Type("id:lock-password", "master-password")
	app.Press("id:lock-submit")
	app.WaitFor("id:account-switcher >> text:vw.example.com", time.Second)
	app.Press("id:account-switcher")
	app.ChoosePopup(email + " (bitwarden.com)")
	app.WaitFor("id:lock-screen >> text:bitwarden.com", time.Second)
}

func TestAddAccountClearsTwoFactorAndDuplicateEmailsShowHost(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	accounts := []AccountSnapshotMeta{
		{AccountID: "acct-1", Email: "same@example.com", ServerURL: "https://vault.bitwarden.com:443/"},
		{AccountID: "acct-2", Email: "Same@example.com", ServerURL: "https://vault.example.internal:8443/team"},
		{AccountID: "acct-3", Email: "same@example.com", ServerURL: "http://mixed.example/team"},
		{AccountID: "acct-4", Email: "same@example.com", ServerURL: "https://mixed.example/team"},
	}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:         "govault.accounts-dup-test",
			ListAccounts:     func() []AccountSnapshotMeta { return accounts },
			SwitchAccount:    func(string) (*AccountSnapshotMeta, error) { svc.Lock(); return &accounts[0], nil },
			DiscoverSnapshot: func(string) *AccountSnapshotMeta { return &accounts[0] },
		})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }

	var labels []string
	run(func() {
		for _, it := range model.accountItems() {
			labels = append(labels, it.Label)
		}
	})
	want := []string{"same@example.com (bitwarden.com)", "Same@example.com (vault.example.internal:8443/team)", "same@example.com (http://mixed.example/team)", "same@example.com (https://mixed.example/team)"}
	if !slices.Equal(labels, want) {
		t.Fatalf("duplicate email labels = %q, want %q", labels, want)
	}

	// AddAccount from a 2FA screen returns to the sign-in form.
	run(func() {
		model.ReSignIn.Set(true)
		model.TwoFactor.Set(&TwoFactorPrompt{Providers: []api.TwoFactorProvider{api.TwoFactorAuthenticator}})
		model.AddAccount()
	})
	app.WaitFor("id:login-screen", 2*time.Second)
	if model.TwoFactor.Get() != nil {
		t.Fatal("AddAccount left TwoFactor prompt active")
	}
}

func TestPersistentHelloPreservedAcrossAccountSwitch(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	receipts := map[string]bool{"acct-1": true}
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey:           "govault.accounts-hello-test",
			ClearSessionKey:    func() {},
			HasPersistentHello: func(id string) bool { return receipts[id] },
		})
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))
	run := func(fn func()) { app.Post(fn); app.Settle() }

	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	if p := model.Prefs.Get(); !p.PersistentHello || !p.BiometricEnabled {
		t.Fatalf("acct-1 prefs = %+v, want PersistentHello and BiometricEnabled true", p)
	}
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-2"; return p }) })
	if p := model.Prefs.Get(); p.PersistentHello || p.BiometricEnabled {
		t.Fatalf("acct-2 prefs = %+v, want PersistentHello and BiometricEnabled false", p)
	}
	run(func() { model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p }) })
	if p := model.Prefs.Get(); !p.PersistentHello || !p.BiometricEnabled {
		t.Fatalf("back to acct-1 prefs = %+v, want PersistentHello and BiometricEnabled restored", p)
	}
}
