package ui

import (
	"context"
	"encoding/base64"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type fakeAgentHost struct {
	mu      sync.Mutex
	running bool
	keys    []sshagent.Key
}

func (h *fakeAgentHost) SocketPath() string { return "/tmp/govault-test/ssh-agent.sock" }
func (h *fakeAgentHost) Start(sshagent.ConfirmSign) error {
	h.mu.Lock()
	h.running = true
	h.mu.Unlock()
	return nil
}
func (h *fakeAgentHost) Stop() { h.mu.Lock(); h.running, h.keys = false, nil; h.mu.Unlock() }
func (h *fakeAgentHost) SetKeys(k []sshagent.Key, _ bool) {
	h.mu.Lock()
	h.keys = k
	h.mu.Unlock()
}
func (h *fakeAgentHost) Lock() { h.Clear() }

func (h *fakeAgentHost) Clear() { h.SetKeys(nil, false) }

func (h *fakeAgentHost) state() (bool, []sshagent.Key) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.running, h.keys
}

type parkedAgent struct{ fakeAgentHost }

func (*parkedAgent) Lock() {} // Follow-vault-lock keeps public identities parked.

func TestAccountDepartureClearsParkedSSH(t *testing.T) {
	for _, action := range []string{"add", "switch"} {
		t.Run(action, func(t *testing.T) {
			svc := newMockVaultService(state.StatusLocked)
			host := &parkedAgent{}
			app, m, _ := startSecurityApp(t, svc, PlatformHooks{SSHAgent: host, SwitchAccount: func(id string) (*AccountSnapshotMeta, error) { return &AccountSnapshotMeta{AccountID: id}, nil }})
			app.Post(func() {
				host.SetKeys([]sshagent.Key{{}}, true)
				result := make(chan bool, 1)
				m.sshApproval.Set(&sshApproval{result: result})
				if action == "switch" {
					m.SwitchAccount("B")
				} else {
					m.AddAccount()
				}
				select {
				case approved := <-result:
					if approved {
						t.Error("approved old request")
					}
				default:
					t.Error("did not reject request")
				}
				if _, keys := host.state(); len(keys) != 0 {
					t.Error("retained parked identities")
				}
			})
			app.Settle()
		})
	}
}

func TestSSHAgentServesEligibleKeysWhileUnlocked(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	deleted := time.Now()
	for _, c := range []*state.Cipher{
		{ID: "ssh-ok", Name: "Deploy Key"},
		{ID: "ssh-reprompt", Name: "Reprompt Key", Reprompt: 1},
		{ID: "ssh-hidden", Name: "Hidden Key", HidePassword: true},
		{ID: "ssh-trash", Name: "Old Key", DeletedDate: &deleted},
	} {
		c.Type = api.CipherTypeSSHKey
		c.SSHKey = &state.SSHKey{PrivateKey: key.PrivateKey, PublicKey: key.PublicKey, KeyFingerprint: key.KeyFingerprint}
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	svc.ciphers["c-github"].PasswordHistory = []state.PasswordHistoryEntry{{Password: "old-gh-password", LastUsedDate: deleted}}

	host := &fakeAgentHost{}
	var model *AppModel
	var root *core.Scope
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		root = cx
		model = NewAppModel(cx, svc, PlatformHooks{SSHAgent: host})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 760))

	app.WaitFor("id:sidebar-type-ssh", 2*time.Second)
	if model.AllCounts.Get().SSHKey != 3 {
		t.Fatalf("SSHKey count = %d, want 3", model.AllCounts.Get().SSHKey)
	}
	if running, _ := host.state(); running {
		t.Fatal("ssh agent started while disabled")
	}

	app.Post(func() { model.SelectCipher(root, "ssh-ok") })
	app.WaitFor("id:detail-ssh-fingerprint", 2*time.Second)
	app.Find("id:detail-ssh-public")
	app.Find("id:detail-ssh-private-reveal")

	app.Post(func() { model.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-history-toggle", 2*time.Second)
	app.Press("id:detail-history-toggle")
	app.WaitFor("id:detail-history-0", 2*time.Second)

	app.Post(func() { model.Route.Set(RouteSettings) })
	app.WaitFor("id:settings-ssh-agent", 2*time.Second)
	app.Press("id:settings-ssh-agent")
	app.WaitUntil(2*time.Second, func() bool {
		running, keys := host.state()
		return running && len(keys) == 1 && keys[0].Comment == "Deploy Key"
	})
	app.Find("id:settings-ssh-agent-copy")

	app.Press("id:settings-ssh-agent")
	app.WaitUntil(2*time.Second, func() bool { running, _ := host.state(); return !running })
	app.Press("id:settings-ssh-agent")
	app.WaitUntil(2*time.Second, func() bool { _, keys := host.state(); return len(keys) == 1 })

	app.Post(model.Lock)
	app.WaitUntil(2*time.Second, func() bool {
		running, keys := host.state()
		return running && len(keys) == 0
	})
}

func TestSSHApprovalDialog(t *testing.T) {
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
		model.SetSSHAgentEnabled(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 760))

	request := sshagent.SignRequest{Comment: "Deploy Key", Fingerprint: "SHA256:test-fingerprint"}
	var late func()
	for _, action := range []string{"allow", "deny", "escape", "timeout"} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan bool, 1)
			go func() { result <- model.confirmSSHSign(ctx, request) }()
			app.WaitFor("id:ssh-sign-approval", 2*time.Second)
			app.Find("text:Deploy Key")
			app.Find("text:SHA256:test-fingerprint")
			if late != nil {
				app.Post(late)
				app.Settle()
				if model.sshApproval.Get() == nil {
					t.Fatal("stale callback resolved current prompt")
				}
			}
			app.Post(func() {
				dialog := approvalDialogFor(model.Scope, model, model.sshApproval.Get())
				late = dialog.Footer[1].(ui.Button).OnPress
			})
			app.Settle()
			switch action {
			case "allow", "deny":
				app.Press("id:ssh-sign-" + action)
			case "escape":
				app.Key("escape")
			case "timeout":
				cancel()
			}

			select {
			case approved := <-result:
				if approved != (action == "allow") {
					t.Fatalf("request approved = %v", approved)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no approval result")
			}
			app.WaitUntil(2*time.Second, func() bool { return model.sshApproval.Get() == nil })
		})
	}
}

func TestSSHApprovalFollowsVault(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{SSHAgent: &fakeAgentHost{}})
		model.SetSSHAgentEnabled(true)
		model.Route.Set(RouteSettings)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 760))
	app.Press("id:settings-ssh-follow-vault")
	app.WaitUntil(time.Second, func() bool { return model.Prefs.Get().SSHAgentFollowVault })
	start := func(locked bool) <-chan bool {
		result := make(chan bool, 1)
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result <- model.confirmSSHSign(ctx, sshagent.SignRequest{
				Fingerprint: "SHA256:test-fingerprint", Locked: locked,
			})
		}()
		return result
	}
	check := func(result <-chan bool, want bool) {
		t.Helper()
		var got bool
		app.WaitUntil(2*time.Second, func() bool {
			select {
			case got = <-result:
				return true
			default:
				return false
			}
		})
		if got != want {
			t.Fatalf("signature approval = %v, want %v", got, want)
		}
	}
	check(start(false), true)

	app.Post(model.Lock)
	app.WaitFor("id:lock-screen", 2*time.Second)
	app.Type("id:lock-password", "master-password")
	check(start(true), false)
	app.Key("enter")
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })
	app.Post(model.Lock)
	app.WaitFor("id:lock-screen", 2*time.Second)
	pending := start(true)
	app.WaitFor("id:ssh-unlock-notice", 2*time.Second)
	app.Find("text:Unlock to approve this SSH signing request")
	app.Press("id:ssh-unlock-deny")
	check(pending, false)

	pending = start(true)
	app.WaitFor("id:ssh-unlock-notice", 2*time.Second)
	app.Type("id:lock-password", "master-password")
	app.Press("id:lock-submit")
	check(pending, true)
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })
}

func TestSSHUnlockAutoPromptsBiometric(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	secrets := newTestSecretStore()
	_ = secrets.Set("userkey:acct-1", base64.StdEncoding.EncodeToString(make([]byte, 64)))

	var model *AppModel
	var root *core.Scope
	var mainWin *desktop.Window
	openMain := func() {
		if mainWin != nil && !mainWin.Closed() {
			mainWin.Focus()
			return
		}
		mainWin = desktop.OpenWindow(root, desktop.WindowOptions{Key: "main", Width: 1100, Height: 760}, func(cx *core.Scope) core.Node {
			win := desktop.CurrentWindow(cx)
			cx.Effect(func() {
				model.SetMainWindowVisible(win.Visible() && !desktop.Minimized(cx))
			})
			cx.Cleanup(func() { model.SetMainWindowVisible(false) })
			return MainWindowView(cx, model)
		})
		desktop.SetMainWindow(root, mainWin)
	}

	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		root = cx
		model = NewAppModel(cx, svc, PlatformHooks{
			Secrets:         secrets,
			SSHAgent:        &fakeAgentHost{},
			ShowSSHApproval: openMain,
		})
		model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
		model.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.BiometricEnabled = true
			p.AutoPromptBiometric = true
			p.SSHAgentEnabled = true
			p.SSHAgentFollowVault = true
			return p
		})
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.BiometricAvailability = core.BiometricFingerprint
	app.Post(model.RefreshBiometricAvailability)
	app.WaitUntil(2*time.Second, model.CanUseBiometric)

	startLocked := func() <-chan bool {
		result := make(chan bool, 1)
		go func() {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result <- model.confirmSSHSign(ctx, sshagent.SignRequest{
				Fingerprint: "SHA256:test-fingerprint", Locked: true,
			})
		}()
		return result
	}
	awaitResult := func(result <-chan bool, want bool) {
		t.Helper()
		var got bool
		app.WaitUntil(2*time.Second, func() bool {
			select {
			case got = <-result:
				return true
			default:
				return false
			}
		})
		if got != want {
			t.Fatalf("signature approval = %v, want %v", got, want)
		}
	}

	// Closed window opened by SSH request: cancel prompts once, does not loop, and keeps password fallback available.
	app.Post(func() { app.BiometricAnswer = core.BiometricCancelled })
	pending := startLocked()
	app.WaitUntil(2*time.Second, func() bool { return len(app.AuthenticationReasons) == 1 && !model.LockBusy.Get() })
	app.WaitFor("id:ssh-unlock-notice", 2*time.Second)
	app.Settle()
	if got := len(app.AuthenticationReasons); got != 1 {
		t.Fatalf("biometric prompts after closed-window cancel = %d, want 1", got)
	}
	if model.LockState.Get() != state.StatusLocked || model.sshApproval.Get() == nil {
		t.Fatalf("after cancel: state=%v prompt=%v", model.LockState.Get(), model.sshApproval.Get())
	}
	app.Type("id:lock-password", "master-password")
	app.Press("id:lock-submit")
	awaitResult(pending, true)
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })

	// Already-visible locked window raised by SSH request: cancel allows explicit deny without re-prompting.
	app.Post(func() {
		app.BiometricAnswer = core.BiometricCancelled
		model.Lock()
	})
	app.WaitFor("id:lock-screen", 2*time.Second)
	pending = startLocked()
	app.WaitUntil(2*time.Second, func() bool { return len(app.AuthenticationReasons) == 2 && !model.LockBusy.Get() })
	app.WaitFor("id:ssh-unlock-notice", 2*time.Second)
	app.Press("id:ssh-unlock-deny")
	awaitResult(pending, false)
	app.Settle()
	if got := len(app.AuthenticationReasons); got != 2 {
		t.Fatalf("biometric prompts after deny = %d, want 2", got)
	}

	// Already-visible locked window raised by SSH request: auto-prompts and unlocks.
	app.Post(func() { app.BiometricAnswer = core.BiometricSuccess })
	awaitResult(startLocked(), true)
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })
	if got := len(app.AuthenticationReasons); got != 3 {
		t.Fatalf("biometric prompts after visible-window unlock = %d, want 3", got)
	}

	// With AutoPromptBiometric disabled, SSH request shows notice without prompting.
	app.Post(func() {
		model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AutoPromptBiometric = false; return p })
		model.Lock()
	})
	app.WaitFor("id:lock-screen", 2*time.Second)
	pending = startLocked()
	app.WaitFor("id:ssh-unlock-notice", 2*time.Second)
	app.Settle()
	if got := len(app.AuthenticationReasons); got != 3 {
		t.Fatalf("biometric prompts with AutoPromptBiometric off = %d, want 3", got)
	}
	app.Press("id:ssh-unlock-deny")
	awaitResult(pending, false)

	// Persistent Windows Hello path on hidden window reopen.
	var helloCalls atomic.Int32
	app.Post(func() {
		mainWin.Hide()
		model.Hooks.UnlockHello = func(id, reason string) ([]byte, error) {
			helloCalls.Add(1)
			return make([]byte, 64), nil
		}
		model.BiometricKind.Set(core.BiometricWindowsHello)
		model.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.PersistentHello = true
			p.AutoPromptBiometric = true
			return p
		})
	})
	app.WaitUntil(2*time.Second, func() bool { return !model.MainWinVisible.Get() })
	awaitResult(startLocked(), true)
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })
	if got := helloCalls.Load(); got != 1 {
		t.Fatalf("Windows Hello prompts = %d, want 1", got)
	}
}
