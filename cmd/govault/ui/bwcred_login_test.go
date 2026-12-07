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

func TestBWCredDragDropAutoLogin_DefaultUSCloud(t *testing.T) {
	svc := newMockVaultService(state.StatusLoggedOut)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.bwcred.autologin"})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 720))

	app.WaitFor("id:login-drop-zone", 2*time.Second)

	blob, err := loginprofile.EncryptBWCred(loginprofile.BWCred{
		ServerURL:    "", // empty -> official US cloud
		Email:        "synthetic@example.com",
		ClientID:     "user.synthetic-client-id",
		ClientSecret: "synthetic-client-secret",
		Password:     "synthetic-master-password",
		CreatedAt:    "2026-12-07T00:00:00Z",
	})
	if err != nil {
		t.Fatalf("EncryptBWCred: %v", err)
	}
	p := filepath.Join(t.TempDir(), "synthetic.bwcred")
	if err := os.WriteFile(p, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate drag-enter on both outer window and inner drop zone, then drop.
	app.Post(func() {
		model.FileDragEnter()
		model.FileDragEnter()
	})
	app.Settle()
	if !model.LoginDropActive.Get() {
		t.Fatal("expected LoginDropActive=true during drag hover")
	}
	app.Post(func() { model.FileDragLeave() })
	app.Settle()
	if !model.LoginDropActive.Get() {
		t.Fatal("expected LoginDropActive to stay true while nested depth > 0")
	}

	app.Post(func() { model.DropLoginProfile([]string{"file://" + p}) })
	app.WaitUntil(3*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })

	if model.LoginDropActive.Get() {
		t.Fatal("expected LoginDropActive=false after drop")
	}
	if model.ProfileImportOpen.Get() {
		t.Fatal(".bwcred drop must not open the .gvprofile passphrase dialog")
	}

	svc.mu.RLock()
	calls := svc.loginAPIKeyCalls
	req := svc.lastAPIKeyReq
	svc.mu.RUnlock()
	if calls != 1 {
		t.Fatalf("LoginWithAPIKey calls = %d, want 1", calls)
	}
	if req.ServerURL != loginprofile.DefaultBitwardenUSServerURL ||
		req.Email != "synthetic@example.com" ||
		req.ClientID != "user.synthetic-client-id" ||
		req.ClientSecret != "synthetic-client-secret" {
		t.Fatalf("unexpected LoginWithAPIKey request: %+v", req)
	}
	if model.LoginPassword.Get() != "" || model.LoginClientSecret.Get() != "" {
		t.Fatal("sensitive credentials remained in UI state after .bwcred auto-login")
	}
}

func TestBWCredDragDropWithoutPasswordPopulatesFormWithoutAutoSubmit(t *testing.T) {
	svc := newMockVaultService(state.StatusLoggedOut)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.bwcred.nopw"})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 720))

	blob, err := loginprofile.EncryptBWCred(loginprofile.BWCred{
		ServerURL:    "https://vault.example.internal",
		Email:        "manual@example.com",
		ClientID:     "user.manual-id",
		ClientSecret: "manual-secret",
		Password:     "",
	})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "manual.bwcred")
	if err := os.WriteFile(p, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	app.Post(func() { model.DropLoginProfile([]string{"file://" + p}) })
	app.WaitUntil(3*time.Second, func() bool {
		return model.LoginAuthMode.Get() == AuthModeAPIKey && model.LoginClientID.Get() == "user.manual-id"
	})

	svc.mu.RLock()
	calls := svc.loginAPIKeyCalls
	svc.mu.RUnlock()
	if calls != 0 {
		t.Fatalf("expected 0 login calls when .bwcred has empty password, got %d", calls)
	}
	if model.LoginServer.Get() != "https://vault.example.internal" || model.LoginPreset.Get() != PresetSelfHosted {
		t.Fatalf("server=%q preset=%v", model.LoginServer.Get(), model.LoginPreset.Get())
	}
	if model.LoginEmail.Get() != "manual@example.com" || model.LoginClientSecret.Get() != "manual-secret" {
		t.Fatalf("email=%q secret=%q", model.LoginEmail.Get(), model.LoginClientSecret.Get())
	}
}

func TestBWCredDragDropErrorsAndPinnedAccountGuard(t *testing.T) {
	svc := newMockVaultService(state.StatusLoggedOut)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.bwcred.errors"})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 720))

	// Corrupt .bwcred file shows login error.
	badPath := filepath.Join(t.TempDir(), "broken.bwcred")
	if err := os.WriteFile(badPath, []byte("not-a-valid-bwcred-blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	app.Post(func() { model.DropLoginProfile([]string{"file://" + badPath}) })
	app.WaitFor("id:login-error", 2*time.Second)

	// Multi-file drop shows single-file error.
	app.Post(func() {
		model.LoginError.Set("")
		model.DropLoginProfile([]string{"file://" + badPath, "file://" + badPath})
	})
	app.WaitFor("id:login-error", 2*time.Second)

	// Pinned re-sign-in rejects different email (mockVaultService.Account() is alice@example.com).
	svc.mu.Lock()
	svc.status = state.StatusLocked
	svc.trustedServer = "https://vault.bitwarden.com"
	svc.mu.Unlock()
	app.Post(func() {
		model.LockState.Set(state.StatusLocked)
		model.ReSignIn.Set(true)
		model.ReSignInServer.Set("https://vault.bitwarden.com")
		model.LoginError.Set("")
	})
	app.Settle()

	otherBlob, err := loginprofile.EncryptBWCred(loginprofile.BWCred{
		ServerURL:    "",
		Email:        "other@example.com",
		ClientID:     "user.other",
		ClientSecret: "other-sec",
		Password:     "other-pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(t.TempDir(), "other.bwcred")
	if err := os.WriteFile(otherPath, otherBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	app.Post(func() { model.DropLoginProfile([]string{"file://" + otherPath}) })
	app.WaitFor("id:login-error", 2*time.Second)
	svc.mu.RLock()
	calls := svc.loginAPIKeyCalls
	svc.mu.RUnlock()
	if calls != 0 {
		t.Fatalf("pinned account mismatch must not trigger login, got %d calls", calls)
	}
}

func TestDesktopLoginLayoutFitsWithoutClipping(t *testing.T) {
	sizes := []struct {
		name string
		w, h core.Points
	}{
		{name: "default-1100x720", w: MainWindowWidth, h: MainWindowHeight},
		{name: "min-900x560", w: MainWindowMinWidth, h: MainWindowMinHeight},
		{name: "tall-932x1058", w: 932, h: 1058},
	}

	for _, sz := range sizes {
		t.Run(sz.name, func(t *testing.T) {
			svc := newMockVaultService(state.StatusLoggedOut)
			var model *AppModel
			app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
				model = NewAppModel(cx, svc, PlatformHooks{
					PrefsKey: "govault.test.layout." + sz.name,
					OpenDemo: func() {},
				})
				model.MainWinVisible.Set(true)
				return MainWindowView(cx, model)
			}, nsgotest.Size(sz.w, sz.h), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "zh-CN"}))

			checkFit := func(modeName string) {
				t.Helper()
				split := app.Find("id:login-desktop-card")
				left := app.Find("id:login-left-pane")
				right := app.Find("id:login-right-pane")
				drop := app.Find("id:login-drop-zone")
				submit := app.Find("id:login-submit")

				// Edge-to-edge full window split (NO floating centered card).
				if split.Frame.Size.Width != sz.w || split.Frame.Size.Height != sz.h {
					t.Fatalf("%s: split size = %vx%v, want full window %vx%v", modeName, split.Frame.Size.Width, split.Frame.Size.Height, sz.w, sz.h)
				}
				if left.Frame.Origin.X != 0 || left.Frame.Origin.Y != 0 || left.Frame.Size.Height != sz.h {
					t.Fatalf("%s: left pane frame = %+v, want flush full height %v", modeName, left.Frame, sz.h)
				}
				if right.Frame.Origin.Y != 0 || right.Frame.Size.Height != sz.h || left.Frame.Size.Width+1+right.Frame.Size.Width != sz.w {
					t.Fatalf("%s: right pane frame = %+v (left=%v), want flush full remaining width", modeName, right.Frame, left.Frame.Size.Width)
				}
				if drop.Frame.Size.Width <= 0 || drop.Frame.Size.Height <= 0 {
					t.Fatalf("%s: drop zone has degenerate size %+v", modeName, drop.Frame.Size)
				}
				if submit.Frame.Size.Width <= 0 || submit.Frame.Size.Height <= 0 {
					t.Fatalf("%s: submit button has degenerate size %+v", modeName, submit.Frame.Size)
				}
				if submit.Parent.Frame.Size.Height > sz.h-titleBarHeight {
					t.Fatalf("%s: right form height %v exceeds usable viewport %v", modeName, submit.Parent.Frame.Size.Height, sz.h-titleBarHeight)
				}
			}

			// 1. Master Password + Self-Hosted
			app.WaitFor("id:login-desktop-card", 2*time.Second)
			checkFit("password-self-hosted")

			// 2. API Key + Self-Hosted (tallest form state)
			app.Press("id:login-mode-apikey")
			app.WaitFor("id:login-client-id", 2*time.Second)
			app.Settle()
			checkFit("apikey-self-hosted")

			// 3. API Key + US Cloud preset
			app.Post(func() { model.SetServerPreset(PresetUS) })
			app.WaitForGone("id:login-server", 2*time.Second)
			checkFit("apikey-us-cloud")
		})
	}
}
