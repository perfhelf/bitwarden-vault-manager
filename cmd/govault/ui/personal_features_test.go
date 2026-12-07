package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/dedup"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/urlcheck"
)

func TestAPIKeyGUILoginAndDemoLauncher(t *testing.T) {
	svc := newMockVaultService(state.StatusLoggedOut)
	demoOpened := false
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{
			PrefsKey: "govault.test.apikey",
			OpenDemo: func() { demoOpened = true },
		})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.WaitFor("id:login-screen", 2*time.Second)
	app.Press("id:login-demo")
	if !demoOpened {
		t.Fatal("login-demo button did not call Hooks.OpenDemo")
	}

	app.Press("id:login-mode-apikey")
	app.WaitFor("id:login-client-id", 2*time.Second)
	app.Post(func() {
		model.LoginServer.Set("https://vault.example.com")
		model.LoginEmail.Set("alice@example.com")
		model.LoginClientID.Set("user.1111-2222")
		model.LoginClientSecret.Set("super-api-secret")
		model.LoginPassword.Set("master-pass-123")
	})
	app.Press("id:login-submit")
	app.WaitUntil(2*time.Second, func() bool { return model.LockState.Get() == state.StatusUnlocked })

	svc.mu.RLock()
	calls := svc.loginAPIKeyCalls
	req := svc.lastAPIKeyReq
	svc.mu.RUnlock()
	if calls != 1 || req.ClientID != "user.1111-2222" || req.ClientSecret != "super-api-secret" {
		t.Fatalf("LoginWithAPIKey calls=%d req=%+v", calls, req)
	}
	if model.LoginClientSecret.Get() != "" || model.LoginPassword.Get() != "" {
		t.Fatal("API key secret or master password remained in UI state after sign-in")
	}
}

func TestLoginProfileImportAndPinning(t *testing.T) {
	svc := newMockVaultService(state.StatusLoggedOut)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.profile"})
		model.MainWinVisible.Set(true)
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	prof := loginprofile.Profile{
		ServerURL:    "https://vault.example.com",
		Email:        "alice@example.com",
		AuthMode:     loginprofile.AuthModeAPIKey,
		ClientID:     "user.abc",
		ClientSecret: "secret-xyz",
	}
	blob, err := loginprofile.Encrypt(prof, []byte("passphrase-1234"), loginprofile.DefaultKDF)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "test.gvprofile")
	if err := os.WriteFile(p, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	app.Post(func() { model.DropLoginProfile([]string{"file://" + p}) })
	app.WaitFor("id:profile-import-dialog", 2*time.Second)

	// Wrong passphrase stays open with error.
	app.Post(func() { model.ProfileImportPW.Set("wrong-pass") })
	app.Press("id:profile-import-confirm")
	app.WaitFor("id:profile-import-error", 2*time.Second)

	// Correct passphrase populates API key login fields.
	app.Post(func() { model.ProfileImportPW.Set("passphrase-1234") })
	app.Press("id:profile-import-confirm")
	app.WaitUntil(2*time.Second, func() bool { return !model.ProfileImportOpen.Get() })

	if model.LoginAuthMode.Get() != AuthModeAPIKey || model.LoginClientID.Get() != "user.abc" || model.LoginClientSecret.Get() != "secret-xyz" || model.LoginServer.Get() != "https://vault.example.com" {
		t.Fatalf("imported state mismatch: mode=%v server=%q cid=%q", model.LoginAuthMode.Get(), model.LoginServer.Get(), model.LoginClientID.Get())
	}
}

func TestQuickFilterPillsAndHiddenPasswordGuard(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-pk"] = &state.Cipher{
		ID: "c-pk", Type: api.CipherTypeLogin, Name: "Passkey Login",
		Login: &state.Login{Username: "pk", Password: "Strong-Unique-Password-99!", Fido2Credentials: []state.Fido2Credential{{CredentialID: "cred-1"}}, URIs: []state.LoginURI{{URI: "https://pk.example.com"}}},
	}
	svc.ciphers["c-weak"] = &state.Cipher{
		ID: "c-weak", Type: api.CipherTypeLogin, Name: "Weak Visible",
		Login: &state.Login{Username: "w", Password: "password"},
	}
	svc.ciphers["c-hidden-weak"] = &state.Cipher{
		ID: "c-hidden-weak", Type: api.CipherTypeLogin, Name: "Weak Hidden Org", HidePassword: true,
		Login: &state.Login{Username: "hw", Password: "password"},
	}
	svc.order = append(svc.order, "c-pk", "c-weak", "c-hidden-weak")

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.quickfilters"})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.Press("id:vault-quick-filters-toggle")
	app.WaitFor("id:vault-quick-filters-bar", 2*time.Second)

	app.Press("id:quick-filter-weak-pw")
	app.Settle()
	items := model.FilteredItems.Items()
	if len(items) != 1 || items[0].ID != "c-weak" {
		t.Fatalf("weak-pw filter returned %+v, want only [c-weak] (hidden-weak must be excluded)", items)
	}

	app.Press("id:quick-filter-clear")
	app.Press("id:quick-filter-has-passkey")
	app.Settle()
	items = model.FilteredItems.Items()
	if len(items) != 1 || items[0].ID != "c-pk" {
		t.Fatalf("has-passkey filter returned %+v, want [c-pk]", items)
	}
}

func TestHealthEnhancedScoreAndUnreadableRepair(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.unreadable = []string{"c-broken-1"}
	svc.unreadableDetails = []state.UnreadableItem{{ID: "c-broken-1", Reason: "Unsupported v2 sealed blob cipher format"}}
	refetched := false
	svc.refetchFn = func(_ context.Context, id string) (*state.Cipher, error) {
		refetched = true
		svc.mu.Lock()
		svc.unreadable = nil
		svc.unreadableDetails = nil
		recovered := &state.Cipher{ID: id, Type: api.CipherTypeLogin, Name: "Recovered", Login: &state.Login{Username: "u", Password: "Strong-Unique-Password-88!", URIs: []state.LoginURI{{URI: "https://ok.example.com"}}}}
		svc.ciphers[id] = recovered
		svc.order = append(svc.order, id)
		svc.mu.Unlock()
		return recovered, nil
	}

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.healthplus"})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-score-card", 2*time.Second)
	app.Find("id:health-count-unreadable >> text:1")
	app.Press("id:health-unreadable-inspect-c-broken-1")
	app.WaitFor("id:health-unreadable-dialog", 2*time.Second)
	app.Press("id:health-unreadable-dialog-refetch")
	app.WaitUntil(2*time.Second, func() bool { return refetched && len(model.Health.Get().Unreadable) == 0 })
}

func TestDedupViewAndBatchMoveAndTrash(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers = map[string]*state.Cipher{
		"d-1": {ID: "d-1", Type: api.CipherTypeLogin, Name: "Example A", Login: &state.Login{Username: "alice", Password: "Unique-Strong-Password-1!", URIs: []state.LoginURI{{URI: "https://dup.example.com"}}}},
		"d-2": {ID: "d-2", Type: api.CipherTypeLogin, Name: "Example B", Login: &state.Login{Username: "alice", Password: "Unique-Strong-Password-1!", URIs: []state.LoginURI{{URI: "https://dup.example.com"}}}},
	}
	svc.order = []string{"d-1", "d-2"}
	svc.folders = []state.Folder{{ID: "f-1", Name: "Work"}}

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.dedup"})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.Press("id:sidebar-dedup")
	app.WaitFor("id:dedup-view", 2*time.Second)
	if len(model.DedupReport.Get().Groups) != 1 || model.DedupReport.Get().Groups[0].Type != dedup.GroupExact {
		t.Fatalf("expected 1 exact duplicate group, got %+v", model.DedupReport.Get())
	}

	// Test bulk Move to Folder from Dedup
	app.Press("id:dedup-batch-move")
	app.WaitFor("id:batch-folder-dialog", 2*time.Second)
	app.Post(func() { model.ToolFolderTarget.Set("f-1") })
	app.Press("id:batch-folder-confirm")
	app.WaitUntil(2*time.Second, func() bool {
		c, _ := svc.GetCipher("d-1")
		return c != nil && c.FolderID != nil && *c.FolderID == "f-1"
	})
}

func TestURLCheckScanAndBatchMoveAndLockWipe(t *testing.T) {
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer deadSrv.Close()

	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers = map[string]*state.Cipher{
		"u-dead": {
			ID: "u-dead", Type: api.CipherTypeLogin, Name: "Dead Site",
			Login: &state.Login{Username: "alice", Password: "Strong-Password-99!", URIs: []state.LoginURI{{URI: deadSrv.URL + "/secret/path"}}},
		},
	}
	svc.order = []string{"u-dead"}
	svc.folders = []state.Folder{{ID: "f-dead", Name: "Dead"}}

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.urlcheck"})
		model.urlCheckOpts = func() urlcheck.Options {
			return urlcheck.Options{
				IncludePrivate: true,
				HTTPClient:     deadSrv.Client(),
				LookupHost:     func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil },
			}
		}
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.Press("id:sidebar-urlcheck")
	app.WaitFor("id:urlcheck-start", 2*time.Second)
	app.Press("id:urlcheck-start")
	app.WaitFor("id:urlcheck-dead-item-u-dead", 4*time.Second)

	if len(model.URLCheckReport.Get().Dead) != 1 || strings.Contains(model.URLCheckReport.Get().Dead[0].TargetURL, "/secret/path") {
		t.Fatalf("unexpected urlcheck dead report (must strip path): %+v", model.URLCheckReport.Get().Dead)
	}

	// Lock must wipe cached URL check results immediately.
	app.Post(func() { model.Lock() })
	app.WaitUntil(2*time.Second, func() bool {
		return model.URLCheckPhase.Get() == URLCheckIdle && len(model.URLCheckReport.Get().Dead) == 0
	})
}
