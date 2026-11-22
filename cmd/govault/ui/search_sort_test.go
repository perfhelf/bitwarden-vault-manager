package ui

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func chooseSelectOption(t *testing.T, app *nsgotest.App, selectID string, index int) {
	t.Helper()
	app.Press("id:" + selectID)
	optSelector := fmt.Sprintf("id:%s-%d", selectID, index)
	app.WaitFor(optSelector, 2*time.Second)
	app.Press(optSelector)
}

func filteredIDs(m *AppModel) []string {
	n := m.FilteredItems.Len()
	ids := make([]string, 0, n)
	for i := range n {
		if it, ok := m.FilteredItems.At(i); ok {
			ids = append(ids, it.ID)
		}
	}
	return ids
}

func TestVaultListSortQuickFiltersPasskeyAndExpandedSearch(t *testing.T) {
	tOld := time.Date(2025, 1, 10, 9, 0, 0, 0, time.UTC)
	tMid := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 2, 1, 18, 0, 0, 0, time.UTC)
	folderID := "f-work"

	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers = map[string]*state.Cipher{
		"c-alpha": {
			ID:           "c-alpha",
			Type:         api.CipherTypeLogin,
			Name:         "Alpha Portal",
			FolderID:     &folderID,
			RevisionDate: &tOld,
			Login: &state.Login{
				Username:         "alice",
				Password:         "X9#vLm2!pQ7@zR4w&Kt6",
				TOTP:             "JBSWY3DPEHPK3PXP",
				URIs:             []state.LoginURI{{URI: "https://alpha.example.com"}},
				Fido2Credentials: []state.Fido2Credential{{RpID: "alpha.example.com"}},
			},
			Fields: []state.CustomField{
				{Name: "Environment", Value: "prod-us-east", Type: 0},
				{Name: "HiddenPIN", Value: "secret-hidden-pin", Type: 1},
			},
		},
		"c-beta": {
			ID:           "c-beta",
			Type:         api.CipherTypeLogin,
			Name:         "Beta Router",
			RevisionDate: &tNew,
			Login: &state.Login{
				Username: "admin",
				Password: "password",
				URIs:     []state.LoginURI{{URI: "http://router.example.com"}},
			},
		},
		"c-card": {
			ID:           "c-card",
			Type:         api.CipherTypeCard,
			Name:         "Delta Card",
			RevisionDate: &tMid,
			Card: &state.Card{
				CardholderName: "Alice Morgan",
				Brand:          "Visa",
				Number:         "4111 2222 3333 9876",
				Code:           "456",
			},
		},
		"c-zpk": {
			ID:           "c-zpk",
			Type:         api.CipherTypeLogin,
			Name:         "Zeta Passkey",
			RevisionDate: &tMid,
			Login: &state.Login{
				Username:         "zeta",
				Fido2Credentials: []state.Fido2Credential{{RpID: "zeta.example.com"}},
			},
		},
	}

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 820))

	app.WaitFor("id:vault-sort-select", 2*time.Second)

	// Default Name (A-Z)
	if got := filteredIDs(model); !slices.Equal(got, []string{"c-alpha", "c-beta", "c-card", "c-zpk"}) {
		t.Fatalf("default Name asc = %v", got)
	}

	// Switch to Name (Z-A)
	chooseSelectOption(t, app, "vault-sort-select", 1)
	app.WaitUntil(2*time.Second, func() bool {
		return slices.Equal(filteredIDs(model), []string{"c-zpk", "c-card", "c-beta", "c-alpha"})
	})

	// Switch to Recently modified
	chooseSelectOption(t, app, "vault-sort-select", 2)
	app.WaitUntil(2*time.Second, func() bool {
		got := filteredIDs(model)
		return len(got) == 4 && got[0] == "c-beta" && got[3] == "c-alpha"
	})

	// Switch to Oldest modified
	chooseSelectOption(t, app, "vault-sort-select", 3)
	app.WaitUntil(2*time.Second, func() bool {
		got := filteredIDs(model)
		return len(got) == 4 && got[0] == "c-alpha" && got[3] == "c-beta"
	})

	// Restore Name (A-Z) and verify HasPasskey summary badge field
	chooseSelectOption(t, app, "vault-sort-select", 0)
	app.WaitUntil(2*time.Second, func() bool {
		return model.ListSort.Get() == state.SortNameAsc
	})
	if first, ok := model.FilteredItems.At(0); !ok || !first.HasPasskey {
		t.Fatalf("c-alpha summary HasPasskey = %v (%v), want true", first.HasPasskey, ok)
	}

	// Open quick filters pill bar and verify each filter + AND composition + Clear
	app.Press("id:vault-filter-toggle")
	app.WaitFor("id:vault-quick-filters", 2*time.Second)

	app.Press("id:vault-qf-has-passkey")
	app.WaitUntil(2*time.Second, func() bool {
		return slices.Equal(filteredIDs(model), []string{"c-alpha", "c-zpk"})
	})

	app.Press("id:vault-qf-no-folder")
	app.WaitUntil(2*time.Second, func() bool {
		return slices.Equal(filteredIDs(model), []string{"c-zpk"})
	})

	app.Press("id:vault-qf-empty-pw")
	app.WaitUntil(2*time.Second, func() bool {
		return slices.Equal(filteredIDs(model), []string{"c-zpk"})
	})

	app.Press("id:vault-qf-has-totp")
	app.WaitUntil(2*time.Second, func() bool {
		return len(filteredIDs(model)) == 0
	})

	app.Press("id:vault-qf-clear")
	app.WaitUntil(2*time.Second, func() bool {
		return len(filteredIDs(model)) == 4
	})

	for _, id := range []string{"vault-qf-no-url", "vault-qf-http", "vault-qf-weak-pw"} {
		app.Press("id:" + id)
	}
	app.WaitUntil(2*time.Second, func() bool {
		return len(filteredIDs(model)) == 0
	})
	app.Press("id:vault-qf-clear")
	app.WaitUntil(2*time.Second, func() bool {
		return len(filteredIDs(model)) == 4
	})

	// Expanded non-secret search works, while hidden custom field & card CVV never match.
	app.Post(func() { model.SetSearchQuery("prod-us-east") })
	app.Settle()
	if got := filteredIDs(model); !slices.Equal(got, []string{"c-alpha"}) {
		t.Fatalf("custom field query = %v, want [c-alpha]", got)
	}

	app.Post(func() { model.SetSearchQuery("9876") })
	app.Settle()
	if got := filteredIDs(model); !slices.Equal(got, []string{"c-card"}) {
		t.Fatalf("card last-4 query = %v, want [c-card]", got)
	}

	app.Post(func() { model.SetSearchQuery("secret-hidden-pin") })
	app.Settle()
	if got := filteredIDs(model); len(got) != 0 {
		t.Fatalf("hidden custom field matched %v", got)
	}
}

func TestAppearanceAndLoginDemoLauncher(t *testing.T) {
	// Part 1: Settings appearance selector applies core.Appearance and persists preference.
	svc := newMockVaultService(state.StatusUnlocked)
	var unlockedModel *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		unlockedModel = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.test.appearance"})
		unlockedModel.MainWinVisible.Set(true)
		unlockedModel.RefreshVaultData()
		return MainWindowView(cx, unlockedModel)
	}, nsgotest.Size(1100, 820))

	app.Press("id:sidebar-settings")
	app.WaitFor("id:settings-appearance", 2*time.Second)

	chooseSelectOption(t, app, "settings-appearance", 2) // dark
	app.Settle()
	if got := unlockedModel.Prefs.Get().Appearance; got != "dark" {
		t.Fatalf("Prefs.Appearance = %q, want dark", got)
	}
	var gotApp core.Appearance
	app.Post(func() { gotApp = unlockedModel.Scope.Env().Appearance() })
	app.Settle()
	if gotApp != core.AppearanceDark {
		t.Fatalf("Scope.Env().Appearance() = %v, want AppearanceDark", gotApp)
	}

	chooseSelectOption(t, app, "settings-appearance", 1) // light
	app.Settle()
	app.Post(func() { gotApp = unlockedModel.Scope.Env().Appearance() })
	app.Settle()
	if gotApp != core.AppearanceLight {
		t.Fatalf("Scope.Env().Appearance() = %v, want AppearanceLight", gotApp)
	}

	// Part 2: Logged-out login screen theme toggle and Try Demo Vault launcher.
	loggedOut := newMockVaultService(state.StatusLoggedOut)
	demoLaunched := 0
	var loginModel *AppModel
	loginApp := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		loginModel = NewAppModel(cx, loggedOut, PlatformHooks{
			PrefsKey: "govault.test.login.appearance",
			OpenDemo: func() { demoLaunched++ },
		})
		return MainWindowView(cx, loginModel)
	}, nsgotest.Size(960, 760))

	loginApp.WaitFor("id:login-theme-toggle", 2*time.Second)
	loginApp.Press("id:login-theme-toggle") // system -> light
	loginApp.Settle()
	if got := loginModel.Prefs.Get().Appearance; got != "light" {
		t.Fatalf("after 1st cycle Appearance = %q, want light", got)
	}
	loginApp.Press("id:login-theme-toggle") // light -> dark
	loginApp.Settle()
	if got := loginModel.Prefs.Get().Appearance; got != "dark" {
		t.Fatalf("after 2nd cycle Appearance = %q, want dark", got)
	}
	loginApp.Press("id:login-theme-toggle") // dark -> system
	loginApp.Settle()
	if got := loginModel.Prefs.Get().Appearance; got != "system" {
		t.Fatalf("after 3rd cycle Appearance = %q, want system", got)
	}

	loginApp.WaitFor("id:login-demo-btn", 2*time.Second)
	loginApp.Press("id:login-demo-btn")
	if demoLaunched != 1 {
		t.Fatalf("demoLaunched = %d, want 1", demoLaunched)
	}

	// Part 3: Try Demo Vault is hidden during ReSignIn (CanReturnToUnlock == true).
	lockedSvc := newMockVaultService(state.StatusLocked)
	var lockedModel *AppModel
	resignApp := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		lockedModel = NewAppModel(cx, lockedSvc, PlatformHooks{
			PrefsKey: "govault.test.resignin",
			OpenDemo: func() {},
		})
		lockedModel.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.AccountID = "acct-1"
			p.Email = "user@example.com"
			return p
		})
		lockedModel.ReSignIn.Set(true)
		return MainWindowView(cx, lockedModel)
	}, nsgotest.Size(960, 760))

	resignApp.WaitFor("id:login-back-to-unlock", 2*time.Second)
	if resignApp.Query("id:login-demo-btn") != nil {
		t.Fatal("login-demo-btn should be hidden when CanReturnToUnlock is true")
	}
}
