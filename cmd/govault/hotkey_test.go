package main

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/demo"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestShortcutWindowToggle(t *testing.T) {
	for name, status := range map[string]state.LockStatus{"locked": state.StatusLocked, "unlocked": state.StatusUnlocked} {
		t.Run(name, func(t *testing.T) {
			var shell *DesktopShell
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				shell = &DesktopShell{scope: cx, model: govaultui.NewAppModel(cx, demo.NewService(status), govaultui.PlatformHooks{})}
				shell.OpenMainWindow()
			}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Lifecycle: core.LifecycleActive}), nsgotest.Size(1100, 720))
			app.Post(shell.toggleMainWindow)
			app.Settle()
			if shell.mainWin.Visible() {
				t.Fatal("active window did not hide")
			}
			app.Post(shell.toggleMainWindow)
			app.Settle()
			if !shell.mainWin.Visible() {
				t.Fatal("hidden window not shown")
			}
			ref := &shell.model.LockPasswordRef
			if status == state.StatusUnlocked {
				ref = &shell.model.SearchRef
			}
			app.SetEnvironment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Lifecycle: core.LifecycleInactive})
			app.Post(shell.toggleMainWindow)
			app.Settle()
			if !shell.mainWin.Visible() {
				t.Fatal("visible inactive window was hidden")
			}
			if !ref.HoldsFocus() {
				t.Fatal("wrong field focused")
			}
			if status == state.StatusUnlocked {
				app.Post(func() {
					shell.model.Route.Set(govaultui.RouteSettings)
					shell.model.BackupDialog.Set(govaultui.BackupExport)
				})
				app.Settle()
				window := app.Surface("title:GoVault Plus")
				window.Focus("id:backup-password")
				app.Post(shell.toggleMainWindow)
				app.Settle()
				if shell.model.Route.Get() != govaultui.RouteSettings || !window.Find("id:backup-password").Focused {
					t.Fatal("activation left Settings or moved focus out of the export dialog")
				}
			}
			app.SetEnvironment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop, Lifecycle: core.LifecycleActive})
			app.Post(func() { shell.model.SetShowTrayIcon(false); shell.toggleMainWindow() })
			app.Settle()
			if len(app.Window) == 0 || app.Window[len(app.Window)-1].Action != nsgotest.WindowMinimize {
				t.Fatalf("expected minimize, got %v", app.Window)
			}
		})
	}
}
