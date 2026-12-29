package ui

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestItemActionButtonsShowTooltipsAndAccessibilityLabels(t *testing.T) {
	archivedAt := time.Now()
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-plain"] = &state.Cipher{
		ID:    "c-plain",
		Type:  api.CipherTypeLogin,
		Name:  "Plain Login",
		Login: &state.Login{Username: "alice", Password: "secret"},
	}
	svc.ciphers["c-fav-archived"] = &state.Cipher{
		ID:           "c-fav-archived",
		Type:         api.CipherTypeLogin,
		Name:         "Archived Favorite",
		Favorite:     true,
		ArchivedDate: &archivedAt,
		Login:        &state.Login{Username: "bob", Password: "secret"},
	}
	svc.order = append(svc.order, "c-plain", "c-fav-archived")

	var m *AppModel
	var root *core.Scope
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		root = cx
		m = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.detail-tooltip-test"})
		m.MainWinVisible.Set(true)
		m.RefreshVaultData()
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 720), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}))

	checkButton := func(id, want string) {
		t.Helper()
		btn := app.Find("id:" + id)
		p := btn.Props
		if p.Role != core.RoleButton || p.Label != want || p.Description != "" {
			t.Errorf("%s: role=%v label=%q description=%q; want RoleButton, %q, \"\"", id, p.Role, p.Label, p.Description, want)
		}
		before := len(app.Query("text:" + want))
		app.Hover("id:" + id)
		app.Advance(600 * time.Millisecond)
		app.WaitUntil(time.Second, func() bool { return len(app.Query("text:"+want)) > before })
		app.HoverOut()
		app.Advance(300 * time.Millisecond)
	}

	app.Post(func() { m.SelectCipher(root, "c-plain") })
	app.WaitFor("id:detail-archive", 2*time.Second)
	checkButton("detail-favorite", "Add to Favorites")
	checkButton("detail-archive", "Archive")
	checkButton("detail-clone", "Clone item")

	app.Post(func() { m.SelectCipher(root, "c-fav-archived") })
	app.WaitFor("id:detail-unarchive", 2*time.Second)
	checkButton("detail-favorite", "Remove from Favorites")
	checkButton("detail-unarchive", "Unarchive")
}
