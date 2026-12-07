package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/i18n"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/demo"
	"github.com/txchen/govault/cmd/govault/locales"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func roles(items []desktop.MenuItem) map[desktop.MenuRole]bool {
	out := map[desktop.MenuRole]bool{}
	for _, it := range items {
		out[it.Role] = true
		for r := range roles(it.Items) {
			out[r] = true
		}
	}
	return out
}

func TestApplicationMenuKeepsStandardRoles(t *testing.T) {
	mac := roles(applicationMenu(locales.In("en"), "darwin"))
	for _, r := range []desktop.MenuRole{
		desktop.MenuAbout, desktop.MenuHide, desktop.MenuHideOthers, desktop.MenuShowAll, desktop.MenuQuit,
		desktop.MenuUndo, desktop.MenuRedo, desktop.MenuCut, desktop.MenuCopy, desktop.MenuPaste, desktop.MenuSelectAll,
		desktop.MenuWindowMenu, desktop.MenuMinimize, desktop.MenuZoom, desktop.MenuClose,
	} {
		if !mac[r] {
			t.Errorf("macOS menu lacks role %v", r)
		}
	}
	for _, goos := range []string{"linux", "windows"} {
		menu := applicationMenu(locales.In("en"), goos)
		if len(menu) != 1 || roles(menu)[desktop.MenuCopy] {
			t.Fatalf("%s menu = %+v, want only the app items", goos, menu)
		}
	}
}

func TestNoAutoUpdateMenuAndShortcutsKept(t *testing.T) {
	en := locales.In("en")
	for _, goos := range []string{"darwin", "linux", "windows"} {
		for _, top := range applicationMenu(en, goos) {
			for _, sub := range top.Items {
				if strings.Contains(strings.ToLower(sub.Label), "update") {
					t.Fatalf("%s menu unexpectedly contains update entry %q", goos, sub.Label)
				}
			}
		}
	}
	for _, status := range []state.LockStatus{state.StatusLoggedOut, state.StatusUnlocked} {
		copies, closings := 0, 0
		var model *govaultui.AppModel
		app := nsgotest.StartApp(t, func(cx *core.Scope) {
			installApplicationMenu(cx, "darwin", nil)
			cx.SetMainView(func(cx *core.Scope) core.Node {
				model = govaultui.NewAppModel(cx, demo.NewService(status), govaultui.PlatformHooks{
					PrefsKey:   "govault.menu-test",
					CopySecret: func(string, time.Duration) (bool, error) { copies++; return true, nil },
				})
				model.MainWinVisible.Set(true)
				model.RefreshVaultData()
				desktop.CurrentWindow(cx).OnClosing(cx, func(*desktop.WindowClosing) { closings++ })
				return govaultui.MainWindowView(cx, model)
			})
		}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))

		if status != state.StatusUnlocked {
			continue
		}
		app.Post(func() { model.SelectCipher(model.Scope, "c-netflix") })
		app.WaitFor("id:detail-view", 2*time.Second)
		app.Key("mod+c")
		if copies != 1 {
			t.Fatalf("mod+c copied %d times with the app menu installed", copies)
		}
		app.Key("mod+w")
		if closings != 1 {
			t.Fatalf("mod+w ran %d close handlers", closings)
		}
	}
}

func TestMenusFollowTheLanguage(t *testing.T) {
	var shell *DesktopShell
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		installApplicationMenu(cx, "darwin", nil)
		cx.SetMainView(func(cx *core.Scope) core.Node {
			model := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{PrefsKey: "govault.menu-language-test"})
			shell = &DesktopShell{scope: cx, model: model}
			return govaultui.MainWindowView(cx, model)
		})
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}), nsgotest.Size(1100, 720))

	trayLabels := func() []string {
		var labels []string
		for _, it := range shell.trayMenu() {
			labels = append(labels, it.Label)
		}
		return labels
	}
	english, pseudo := locales.In("en"), locales.In(i18n.PseudoAccents)
	if got := trayLabels(); got[0] != english.OpenGoVault() {
		t.Fatalf("tray menu = %q", got)
	}
	for _, label := range trayLabels() {
		if strings.Contains(strings.ToLower(label), "update") {
			t.Fatalf("tray menu unexpectedly contains update entry: %q", label)
		}
	}

	app.Post(func() { shell.model.SetLanguage(i18n.PseudoAccents) })
	app.Settle()
	if got := trayLabels(); got[0] != pseudo.OpenGoVault() || got[len(got)-1] != pseudo.QuitGoVault() {
		t.Fatalf("tray menu = %q, want it in the pseudo locale", got)
	}
}

func TestAccountMenuInMenuBarAndTray(t *testing.T) {
	accounts := []govaultui.AccountSnapshotMeta{{AccountID: "acct-1", Email: "alice@example.com"}, {AccountID: "acct-2", Email: "bob@example.com"}}
	var switched []string
	var shell *DesktopShell
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		cx.SetMainView(func(cx *core.Scope) core.Node {
			model := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{
				PrefsKey:     "govault.account-menu-test",
				ListAccounts: func() []govaultui.AccountSnapshotMeta { return accounts },
				SwitchAccount: func(id string) (*govaultui.AccountSnapshotMeta, error) {
					switched = append(switched, id)
					return &accounts[1], nil
				},
				DiscoverSnapshot: func(id string) *govaultui.AccountSnapshotMeta { return &accounts[1] },
			})
			shell = &DesktopShell{scope: cx, model: model}
			return govaultui.MainWindowView(cx, model)
		})
		installApplicationMenu(cx, "darwin", func() []desktop.MenuItem { return shell.model.AccountMenuItems() })
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}), nsgotest.Size(1100, 720))

	en := locales.In("en")
	app.ChooseMenu(en.Account(), "bob@example.com (bitwarden.com)")
	if len(switched) != 1 || switched[0] != "acct-2" {
		t.Fatalf("Account menu switched to %v", switched)
	}
	var tray []string
	for _, it := range shell.trayMenu() {
		if it.Label == en.Account() {
			for _, sub := range it.Items {
				tray = append(tray, sub.Label)
			}
		}
	}
	if len(tray) != 4 || tray[0] != "alice@example.com (bitwarden.com)" || tray[3] != en.AddAccount() {
		t.Fatalf("tray Account menu = %q", tray)
	}
	if menu := applicationMenu(en, "darwin"); menu[len(menu)-1].Role != desktop.MenuWindowMenu {
		t.Fatal("the Window menu is no longer last")
	}
}

func TestApplicationMenuTracksUnlockedAccountAndSavedMembership(t *testing.T) {
	accounts := []govaultui.AccountSnapshotMeta{{AccountID: "A", Email: "alice@example.com"}}
	shell := &DesktopShell{}
	testApp := nsgotest.StartApp(t, func(cx *core.Scope) {
		shell.scope = cx
		shell.model = govaultui.NewAppModel(cx, demo.NewService(state.StatusLocked), govaultui.PlatformHooks{
			ListAccounts:  func() []govaultui.AccountSnapshotMeta { return accounts },
			SwitchAccount: func(string) (*govaultui.AccountSnapshotMeta, error) { panic("unexpected selection") },
		})
		shell.model.SyncAccountMetaFromSnapshot()
		installApplicationMenu(cx, "darwin", shell.accountMenu)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Locale: "en-US"}))
	items := func() []nsgotest.MenuItem {
		for _, item := range testApp.Menu {
			if item.Label == locales.In("en").Account() {
				return item.Items
			}
		}
		t.Fatal("Account menu missing")
		return nil
	}
	testApp.Settle()
	locked := items()[0].Icon
	testApp.Post(func() { shell.model.LockState.Set(state.StatusUnlocked) })
	testApp.Settle()
	if reflect.DeepEqual(locked, items()[0].Icon) {
		t.Fatal("unlock did not update the account icon")
	}
	testApp.Post(func() {
		accounts = append(accounts, govaultui.AccountSnapshotMeta{AccountID: "B", Email: "bob@example.com"})
		shell.model.SyncAccountMetaFromSnapshot()
	})
	testApp.Settle()
	if got := items(); len(got) != 4 || got[1].Label != "bob@example.com (bitwarden.com)" || !got[0].Checked {
		t.Fatalf("menu after saving B: %+v", got)
	}
}

func TestListAccountSnapshotsHandlesGlobDirAndTieBreaks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault[data]")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fs := store.NewFileStore(dir)
	for _, snap := range []*store.Snapshot{
		{SchemaVersion: store.CurrentSchemaVersion, AccountID: "acct-b", Email: "same@example.com", ServerURL: "https://b.example.com"},
		{SchemaVersion: store.CurrentSchemaVersion, AccountID: "acct-a", Email: "same@example.com", ServerURL: "https://a.example.com"},
	} {
		if err := fs.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
	}
	stamp := time.Unix(1700000000, 0)
	for _, id := range []string{"acct-a", "acct-b"} {
		if err := os.Chtimes(filepath.Join(dir, "vault_"+id+".enc.json"), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	lister := func() []govaultui.AccountSnapshotMeta { return ListAccountSnapshots(dir) }
	got := lister()
	if len(got) != 2 || got[0].AccountID != "acct-a" || got[1].AccountID != "acct-b" {
		t.Fatalf("ListAccountSnapshots = %+v, want [acct-a, acct-b]", got)
	}
	newest := stamp.Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "vault_acct-b.enc.json"), newest, newest); err != nil {
		t.Fatal(err)
	}
	// The metadata header is valid, but the vault itself cannot be loaded.
	bad := filepath.Join(dir, "vault_broken.enc.json")
	if err := os.WriteFile(bad, []byte(`{"schemaVersion":1,"accountId":"broken","revisionDate":123}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(bad, newest.Add(time.Hour), newest.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverAccountSnapshot(dir, "missing"); got == nil || got.AccountID != "acct-b" {
		t.Fatalf("fallback snapshot: %+v", got)
	}
	if err := fs.DeleteSnapshot("acct-a"); err != nil {
		t.Fatal(err)
	}
	got = lister()
	if len(got) != 1 || got[0].AccountID != "acct-b" {
		t.Fatalf("after deleting acct-a, lister = %+v, want [acct-b]", got)
	}
}
