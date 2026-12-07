package ui

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

type helloSecrets map[string][]byte

func (s helloSecrets) CopyUserKey(id string) []byte     { return bytes.Clone(s[id]) }
func (s helloSecrets) SetUserKey(id string, raw []byte) { s[id] = bytes.Clone(raw) }

func (s helloSecrets) Get(id string) (string, bool, error) { panic("unexpected string key read") }
func (s helloSecrets) Set(id, v string) error              { panic("unexpected string key write") }
func (s helloSecrets) Delete(id string) error              { delete(s, id); return nil }

type helloService struct{ *mockVaultService }

func (s helloService) EnableBiometricUnlock(keys store.SecretStore) error {
	keys.(store.SessionUserKeys).SetUserKey("acct-1", make([]byte, 64))
	return nil
}

func TestWindowsHelloAfterRestart(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	keys := helloSecrets{}
	app, m, root := startSecurityApp(t, svc, PlatformHooks{Secrets: keys, SessionKeyAvailable: func(id string) bool { return keys[id] != nil }, ClearSessionKey: func() { clear(keys) }})
	app.Post(func() {
		m.Core = helloService{svc}
		app.BiometricAvailability = core.BiometricWindowsHello
		m.RefreshBiometricAvailability()
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
	})
	app.WaitUntil(time.Second, m.CanUseBiometric)
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "B"; return p })
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
	})
	app.WaitFor("id:lock-password", time.Second)
	if app.Exists("id:lock-biometric") {
		t.Fatal("offered Hello before password unlock")
	}
	app.Post(func() { m.LockPassword.Set("master-password"); m.UnlockWithPassword() })
	app.WaitUntil(time.Second, func() bool { return m.LockState.Get() == state.StatusUnlocked })
	app.Post(m.Lock)
	app.WaitFor("id:lock-biometric", time.Second)
	for _, result := range []core.BiometricResult{core.BiometricCancelled, core.BiometricUnavailable, core.BiometricFailure, core.BiometricSuccess} {
		app.Post(func() { app.BiometricAnswer = result; m.UnlockWithBiometric(root); m.UnlockWithBiometric(root) })
		app.WaitUntil(time.Second, func() bool { return !m.LockBusy.Get() })
		if (svc.Status() == state.StatusUnlocked) != (result == core.BiometricSuccess) {
			t.Fatalf("status after result %v: %v", result, svc.Status())
		}
	}
	app.Post(func() { m.ToggleBiometric(root, false) })
	app.WaitUntil(time.Second, func() bool { return len(keys) == 0 && !m.Prefs.Get().BiometricEnabled })
	app.Post(func() { m.Hooks.EnrollHello = func(string, uint64, string) error { return ErrHelloUnsupported } })
	for _, logout := range []bool{false, true} {
		app.Post(func() {
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
			m.ToggleBiometric(root, true)
		})
		app.WaitUntil(time.Second, m.biometricUnlockReady)
		if m.Prefs.Get().PersistentHello {
			t.Fatal("unsupported provider marked session key persistent")
		}
		app.Post(func() {
			if logout {
				m.forgetAccount()
			} else {
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "other"; return p })
			}
		})
		app.WaitUntil(time.Second, func() bool { return len(keys) == 0 && !m.Prefs.Get().BiometricEnabled })
	}
}

func TestPersistentHelloFromColdStart(t *testing.T) {
	for _, change := range []string{"unlock", "cancel", "account", "logout"} {
		t.Run(change, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			returned := make(chan struct{})
			svc := newMockVaultService(state.StatusLocked)
			app, m, root := startSecurityApp(t, svc, PlatformHooks{Secrets: helloSecrets{}, SessionKeyAvailable: func(string) bool { return false }, ClearSessionKey: func() {}, UnlockHello: func(id, reason string) ([]byte, error) {
				close(started)
				<-release
				defer close(returned)
				if change == "cancel" {
					return nil, ErrBiometricCancelled
				}
				return make([]byte, 64), nil
			}})
			app.Post(func() {
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; p.PersistentHello = true; return p })
				m.BiometricKind.Set(core.BiometricWindowsHello)
				m.UnlockWithBiometric(root)
			})
			wait := func(ch chan struct{}) {
				app.WaitUntil(time.Second, func() bool {
					select {
					case <-ch:
						return true
					default:
						return false
					}
				})
			}
			wait(started)
			app.Post(func() {
				switch change {
				case "account":
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "other"; return p })
				case "logout":
					m.ServiceLeftUnlocked(state.StatusLoggedOut)
				}
				close(release)
			})
			wait(returned)
			app.WaitUntil(time.Second, func() bool { return !m.LockBusy.Get() })
			if (svc.Status() == state.StatusUnlocked) != (change == "unlock") || len(app.AuthenticationReasons) != 0 {
				t.Fatal("unexpected unlock or second prompt")
			}
		})
	}
}

func TestHelloEnableFailureIsVisible(t *testing.T) {
	app, m, root := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{Secrets: helloSecrets{}, SessionKeyAvailable: func(string) bool { return false }})
	const failure = "text:Could not turn on biometric unlock"
	app.Post(func() {
		m.BiometricKind.Set(core.BiometricWindowsHello)
		app.BiometricAnswer = core.BiometricCancelled
		m.ToggleBiometric(root, true)
	})
	app.Settle()
	if app.Exists(failure) {
		t.Fatal("reported explicit cancellation as a failure")
	}
	app.Post(func() { app.BiometricAnswer = core.BiometricUnavailable; m.ToggleBiometric(root, true) })
	app.WaitFor(failure, time.Second)
	if m.Prefs.Get().BiometricEnabled {
		t.Fatal("enabled unavailable Hello")
	}
}

func TestHelloWindowCloseAndReopen(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	var m *AppModel
	var root, window *core.Scope
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		root = cx
		m = NewAppModel(cx, svc, PlatformHooks{Secrets: helloSecrets{"acct-1": make([]byte, 64)}})
	}, nsgotest.Environment(core.Environment{OS: core.OSWindows}))
	open := func() *desktop.Window {
		return desktop.OpenWindow(root, desktop.WindowOptions{}, func(cx *core.Scope) core.Node { window = cx; return MainWindowView(cx, m) })
	}
	app.Post(func() {
		app.BiometricAnswer = core.BiometricSuccess
		m.BiometricKind.Set(core.BiometricWindowsHello)
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
		w := open()
		m.UnlockWithBiometric(window)
		if m.pendingBiometric == nil || !m.LockBusy.Get() {
			t.Error("no pending unlock")
		}
		w.Close()
		if m.pendingBiometric != nil || m.LockBusy.Get() {
			t.Error("closed window retained pending unlock")
		}
		open()
		m.UnlockWithBiometric(window)
	})
	app.WaitUntil(time.Second, func() bool { return m.LockState.Get() == state.StatusUnlocked })
	if len(app.AuthenticationReasons) != 1 {
		t.Fatal("closed window left an authentication request on another surface")
	}
}

func TestNativeHelloWindowCloseAndReopen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		oldKey := bytes.Repeat([]byte{0x5a}, 64)
		secondStarted, secondRelease := make(chan struct{}), make(chan struct{})
		svc := newMockVaultService(state.StatusLocked)
		started, release := make(chan struct{}), make(chan struct{})
		var root, window *core.Scope
		var m *AppModel
		var w *desktop.Window
		app := nsgotest.StartApp(t, func(cx *core.Scope) {
			root = cx
			m = NewAppModel(cx, svc, PlatformHooks{Secrets: helloSecrets{}, UnlockHello: func(string, string) ([]byte, error) { close(started); <-release; return oldKey, nil }})
		}, nsgotest.Environment(core.Environment{OS: core.OSWindows}))
		open := func() {
			w = desktop.OpenWindow(root, desktop.WindowOptions{}, func(cx *core.Scope) core.Node { window = cx; return MainWindowView(cx, m) })
		}
		app.Post(func() {
			open()
			m.BiometricKind.Set(core.BiometricWindowsHello)
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
			m.UpdatePrefs(func(p UserPrefs) UserPrefs {
				p.PersistentHello = true
				p.BiometricEnabled = true
				return p
			})
			m.UnlockWithBiometric(window)
		})
		app.Settle()
		<-started
		app.Post(func() {
			attempt := svc.AuthAttempt()
			w.Close()
			if m.pendingBiometric != nil || m.LockBusy.Get() || attempt == svc.AuthAttempt() {
				t.Error("closing window did not revoke native unlock")
			}
			open()
			m.Hooks.UnlockHello = func(string, string) ([]byte, error) {
				close(secondStarted)
				<-secondRelease
				return nil, ErrBiometricCancelled
			}
			m.UnlockWithBiometric(window)
		})
		app.Settle()
		<-secondStarted
		newPrompt := m.pendingBiometric
		close(release)
		// Let the old worker finish, then deliver its posted result while the new provider is blocked.
		synctest.Wait()
		app.Settle()
		if !bytes.Equal(oldKey, make([]byte, 64)) {
			t.Error("late provider result was not wiped")
		}
		if svc.Status() != state.StatusLocked {
			t.Error("closed window unlocked the vault")
		}
		if newPrompt == nil || m.pendingBiometric != newPrompt || !m.LockBusy.Get() {
			t.Error("late result disturbed the new prompt")
		}
		close(secondRelease)
		synctest.Wait()
		app.Settle()
		if m.LockBusy.Get() {
			t.Error("second prompt remained busy after cancellation")
		}
	})
}

func TestPendingHelloCannotUnlockAnotherSession(t *testing.T) {
	for _, change := range []string{"account", "lock", "logout"} {
		t.Run(change, func(t *testing.T) {
			svc := newMockVaultService(state.StatusLocked)
			keys := helloSecrets{"acct-1": make([]byte, 64)}
			app, m, root := startSecurityApp(t, svc, PlatformHooks{Secrets: keys})
			app.Post(func() {
				m.BiometricKind.Set(core.BiometricWindowsHello)
				app.BiometricAnswer = core.BiometricSuccess
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
				m.UnlockWithBiometric(root)
				switch change {
				case "account":
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-2"; return p })
				case "lock":
					m.Lock()
				case "logout":
					m.ServiceLeftUnlocked(state.StatusLoggedOut)
				}
			})
			app.WaitUntil(time.Second, func() bool { return m.pendingBiometric == nil && !m.LockBusy.Get() })
			if svc.Status() == state.StatusUnlocked {
				t.Fatal("stale Hello unlocked vault")
			}
		})
	}
}

func TestHelloRepromptConfinedToOneAccountAndLock(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	calls := 0
	for _, invalidate := range []string{"switch", "logout", "lock", "none"} {
		app.Post(func() {
			app.BiometricAnswer = core.BiometricSuccess
			m.BiometricKind.Set(core.BiometricWindowsHello)
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
			gate := func() { m.GateReprompt(root, &state.Cipher{Reprompt: 1}, "test", func() { calls++ }) }
			gate()
			gate()
			switch invalidate {
			case "switch":
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "other"; return p })
			case "logout":
				m.forgetAccount()
			case "lock":
				m.RevokePending()
			}
		})
		app.WaitUntil(time.Second, func() bool { return m.pendingBiometric == nil })
		want := 0
		if invalidate == "none" {
			want = 1
		}
		if calls != want {
			t.Fatalf("%s: allowed %d", invalidate, calls)
		}
	}
}
