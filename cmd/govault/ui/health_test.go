package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestHealthUnreadableInspectRefetchTrashAndPasskey(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.unreadable = []string{"u-refetch", "u-trash"}
	svc.unreadableDetails = []state.UnreadableItem{
		{ID: "u-refetch", Reason: "Unsupported v2 sealed blob cipher format"},
		{ID: "u-trash", Reason: "Unsupported v2 sealed blob cipher format"},
	}
	svc.refetchFn = func(id string) (*state.Cipher, error) {
		if id == "u-refetch" {
			return &state.Cipher{
				ID:    "u-refetch",
				Type:  api.CipherTypeLogin,
				Name:  "Recovered Login",
				Login: &state.Login{Username: "alice", Password: "VeryLongStrongPass!987#", URIs: []state.LoginURI{{URI: "https://example.com"}}},
			}, nil
		}
		return nil, state.ErrUnsupportedCipherFormat
	}
	svc.ciphers["pk-bad"] = &state.Cipher{
		ID:   "pk-bad",
		Type: api.CipherTypeLogin,
		Name: "GitHub Passkey",
		Login: &state.Login{
			Username: "octocat",
			URIs:     []state.LoginURI{{URI: "https://github.com"}},
			Fido2Credentials: []state.Fido2Credential{
				{RpID: "github.com", Unreadable: []string{"keyValue"}},
			},
		},
	}
	svc.order = append(svc.order, "pk-bad")

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	answers := []int{0, 1}
	app.OnAlert = func(core.AlertConfig) int {
		a := answers[0]
		answers = answers[1:]
		return a
	}

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)

	// Passkey unreadable issue renders with an Open button (not Move to Trash).
	app.WaitFor("id:health-unreadable-open-pk-bad", 2*time.Second)
	if app.Query("id:health-unreadable-trash-pk-bad") != nil {
		t.Fatal("readable item with unreadable passkey should not expose unreadable Move to Trash button")
	}

	// Open Details dialog and verify item ID and failure reason are shown.
	app.Press("id:health-unreadable-inspect-u-trash")
	app.WaitFor("id:health-unreadable-dialog", 2*time.Second)
	if got := app.Find("id:health-unreadable-dialog-id").Text; got != "u-trash" {
		t.Fatalf("dialog id = %q, want u-trash", got)
	}
	if got := app.Find("id:health-unreadable-dialog-reason").Text; !strings.Contains(got, "sealed blob") {
		t.Fatalf("dialog reason = %q, want sealed blob reason", got)
	}

	// Cancel Move to Trash alert first -> item stays unreadable.
	app.Press("id:health-unreadable-dialog-trash")
	if len(svc.UnreadableItems()) != 2 {
		t.Fatalf("cancelled trash should keep both unreadable items, got %v", svc.UnreadableItems())
	}

	// Confirm Move to Trash -> item is removed from unreadable list and dialog closes.
	app.Press("id:health-unreadable-dialog-trash")
	app.WaitForGone("id:health-unreadable-trash-u-trash", 2*time.Second)
	if len(svc.UnreadableItems()) != 1 || svc.UnreadableItems()[0] != "u-refetch" {
		t.Fatalf("after trash UnreadableItems = %v, want [u-refetch]", svc.UnreadableItems())
	}

	// Offline and LocalOnly guards disable Re-fetch and Move to Trash.
	app.Post(func() { model.SyncState.Set(SyncOffline) })
	app.Settle()
	if app.Enabled("id:health-unreadable-refetch-u-refetch") {
		t.Fatalf("offline refetch button should be disabled")
	}
	if app.Enabled("id:health-unreadable-trash-u-refetch") {
		t.Fatalf("offline move to trash button should be disabled")
	}

	app.Post(func() {
		model.SyncState.Set(SyncIdle)
		model.LocalOnly.Set(true)
	})
	app.Settle()
	if app.Enabled("id:health-unreadable-refetch-u-refetch") {
		t.Fatalf("local-only refetch button should be disabled")
	}

	// Back online -> Re-fetch recovers the cipher cleanly.
	app.Post(func() { model.LocalOnly.Set(false) })
	app.Settle()
	if !app.Enabled("id:health-unreadable-refetch-u-refetch") {
		t.Fatalf("online refetch button should be enabled")
	}
	app.Press("id:health-unreadable-refetch-u-refetch")
	app.WaitForGone("id:health-unreadable-refetch-u-refetch", 2*time.Second)
	if len(svc.UnreadableItems()) != 0 {
		t.Fatalf("after refetch UnreadableItems = %v, want empty", svc.UnreadableItems())
	}
	if got, err := svc.GetCipher("u-refetch"); err != nil || got.Name != "Recovered Login" {
		t.Fatalf("recovered cipher = (%+v, %v)", got, err)
	}
}

func TestHealthViewCountsAndOpensFlaggedItem(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "c-gitlab", Type: api.CipherTypeLogin, Name: "GitLab", Login: &state.Login{Password: "gh-secret-password"}})
	add(&state.Cipher{ID: "c-router", Type: api.CipherTypeLogin, Name: "Router", Login: &state.Login{Password: "admin", URIs: []state.LoginURI{{URI: "http://router.example.net"}}}})
	add(&state.Cipher{ID: "c-old-card", Type: api.CipherTypeCard, Name: "Old Card", Card: &state.Card{ExpMonth: "1", ExpYear: "2020"}})

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.WaitFor("id:sidebar-health >> text:6", 2*time.Second)
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	app.Find("id:health-score-card")
	app.Find("id:health-score-value")
	app.Find("id:health-score-tier")
	for id, want := range map[string]string{
		"reused":       "2",
		"weak":         "1",
		"empty":        "0",
		"stale":        "0",
		"cards":        "1",
		"unsecured":    "1",
		"missing-uri":  "1",
		"missing-name": "0",
		"unreadable":   "0",
	} {
		app.Find("id:health-count-" + id + " >> text:" + want)
	}
	app.Find("id:health-view >> text:Expired 01/2020")
	app.Find("id:health-view >> text:Checked on this device only. Nothing is sent to a server.")
	if app.Exists("id:health-view >> text:gh-secret-password") {
		t.Fatal("health view shows a raw password")
	}

	app.Press("id:health-view >> text:Router >> nth=0")
	app.WaitUntil(2*time.Second, func() bool { c := model.ActiveCipher.Get(); return c != nil && c.ID == "c-router" })
	app.WaitFor("id:detail-view >> text:Router", 2*time.Second)
	if model.Route.Get() != RouteVault || model.SelectedID.Get() != "c-router" {
		t.Fatalf("route=%v selected=%q", model.Route.Get(), model.SelectedID.Get())
	}

	app.Post(func() {
		svc.ciphers["c-router"].Login.Password = "x7#Kq9!vLm2@Pz4w&Rt8"
		svc.ciphers["c-router"].Login.URIs = []state.LoginURI{{URI: "https://router.example.net"}}
		svc.ciphers["c-gitlab"].Login.Password = "Unique-Strong-Pass-123!"
		svc.ciphers["c-gitlab"].Login.URIs = []state.LoginURI{{URI: "https://gitlab.example.com"}}
		svc.ciphers["c-old-card"].DeletedDate = &time.Time{}
		model.RefreshVaultData()
		model.Route.Set(RouteHealth)
	})
	app.WaitFor("id:health-all-clear", 2*time.Second)
	if got := app.Find("id:health-score-value").Text; got != "100" {
		t.Fatalf("health-score-value = %q, want 100", got)
	}
	if got := app.Find("id:health-score-tier").Text; got != "Strong" {
		t.Fatalf("health-score-tier = %q, want Strong", got)
	}
	if app.Exists("id:sidebar-health-badge") {
		t.Fatal("badge shown with no issues")
	}
}

func TestHealthExpandedCategoriesScoreAndUnreadableSync(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Login.Password = "Strong-Unique-GitHub-1!"
	old := time.Now().Add(-400 * 24 * time.Hour)
	svc.unreadable = []string{"u-item-1"}

	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID:   "c-empty",
		Type: api.CipherTypeLogin,
		Name: "Empty Entry",
		Login: &state.Login{
			Username: "empty@example.com",
			URIs:     []state.LoginURI{{URI: "https://empty.example.com"}},
		},
	})
	add(&state.Cipher{
		ID:   "c-passkey",
		Type: api.CipherTypeLogin,
		Name: "Passkey Entry",
		Login: &state.Login{
			Username:         "pk@example.com",
			URIs:             []state.LoginURI{{URI: "https://passkey.example.com"}},
			Fido2Credentials: []state.Fido2Credential{{CredentialID: "cred-1", RpID: "passkey.example.com"}},
		},
	})
	add(&state.Cipher{
		ID:   "c-stale",
		Type: api.CipherTypeLogin,
		Name: "Stale Entry",
		Login: &state.Login{
			Username:             "stale@example.com",
			Password:             "Unique-Strong-Stale-1!",
			PasswordRevisionDate: &old,
			URIs:                 []state.LoginURI{{URI: "https://stale.example.com"}},
		},
	})
	add(&state.Cipher{
		ID:   "c-no-uri",
		Type: api.CipherTypeLogin,
		Name: "Missing URI Entry",
		Login: &state.Login{
			Username: "nouri@example.com",
			Password: "Unique-Strong-NoURI-1!",
		},
	})
	add(&state.Cipher{
		ID:         "c-no-title",
		Type:       api.CipherTypeSecureNote,
		Name:       "",
		SecureNote: &state.SecureNote{},
	})

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)

	for id, want := range map[string]string{
		"empty":        "1",
		"stale":        "1",
		"missing-uri":  "1",
		"missing-name": "1",
		"unreadable":   "1",
	} {
		app.Find("id:health-count-" + id + " >> text:" + want + " >> nth=0")
	}
	app.Find("id:health-count-stale >> text:Stale (>1y)")
	if app.Exists("id:health-view >> text:Passkey Entry") {
		t.Fatal("passkey-only login should not appear as an empty password issue")
	}

	app.Find("id:health-score-card")
	if got := app.Find("id:health-score-value").Text; got != "73" {
		t.Fatalf("health-score-value = %q, want 73", got)
	}
	if got := app.Find("id:health-score-tier").Text; got != "Fair" {
		t.Fatalf("health-score-tier = %q, want Fair", got)
	}
	app.Find("id:health-breakdown-high >> text:High risk: 2")
	app.Find("id:health-breakdown-medium >> text:Medium risk: 1")
	app.Find("id:health-breakdown-low >> text:Low risk: 2")
	app.Find("id:health-unreadable-subtitle")
	app.Find("id:health-unreadable-sync")

	// Filter to Missing Title and check Untitled rendering.
	app.Press("id:health-count-missing-name")
	app.WaitForGone("id:health-view >> text:Stale Entry", 2*time.Second)
	app.Find("id:health-view >> text:Untitled")

	// Filter to Stale, open item, then use Back to verify HealthFilter restoration.
	app.Press("id:health-count-stale")
	app.WaitFor("id:health-view >> text:Stale Entry", 2*time.Second)
	app.WaitForGone("id:health-view >> text:Untitled", 2*time.Second)
	app.Press("id:health-view >> text:Stale Entry >> nth=0")
	app.WaitUntil(2*time.Second, func() bool {
		return model.Route.Get() == RouteVault && model.SelectedID.Get() == "c-stale"
	})
	app.Press("id:toolbar-back")
	app.WaitFor("id:health-view", 2*time.Second)
	if model.HealthFilter.Get() != HealthStale {
		t.Fatalf("HealthFilter after Back = %q, want %q", model.HealthFilter.Get(), HealthStale)
	}

	// Filter to Unreadable and trigger Sync Now.
	app.Press("id:health-count-unreadable")
	app.WaitFor("id:health-unreadable-item", 2*time.Second)
	app.Press("id:health-unreadable-sync")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		return svc.syncCalls == 1
	})
	app.WaitUntil(2*time.Second, func() bool { return model.SyncState.Get() == SyncIdle })
	app.Find("id:health-view >> text:Checked on this device only. Nothing is sent to a server.")
}
