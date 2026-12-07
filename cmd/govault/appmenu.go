package main

import (
	"slices"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/txchen/govault/cmd/govault/locales"
)

// installApplicationMenu sets the menu bar for goos, again in each
// language the app shows as it changes. accounts, when not nil, gives the
// items of an Account menu, which is left out while it gives none.
func installApplicationMenu(app *core.Scope, goos string, accounts func() []desktop.MenuItem) {
	app.Effect(func() {
		msgs := locales.For(app)
		menu := applicationMenu(msgs, goos)
		if accounts != nil {
			if items := accounts(); len(items) > 0 {
				at := len(menu)
				if goos == "darwin" {
					at-- // before the Window menu
				}
				menu = slices.Insert(menu, at, desktop.MenuItem{Label: msgs.Account(), Items: items})
			}
		}
		desktop.SetApplicationMenu(app, menu)
	})
}

// applicationMenu is the menu bar for goos, in the language of msgs.
//
// On macOS it keeps the standard app, Edit and Window menus and their
// system shortcuts. The edit roles have no handlers of their own, so they go
// down the responder chain exactly as NSGo's default menu does. Elsewhere the
// window draws the menu bar itself; it stays hidden until Alt (see
// OpenMainWindow), so it only offers the app items.
func applicationMenu(msgs locales.Messages, goos string) []desktop.MenuItem {
	if goos != "darwin" {
		return []desktop.MenuItem{{Label: "GoVault Plus", Items: []desktop.MenuItem{
			{Role: desktop.MenuQuit},
		}}}
	}
	return []desktop.MenuItem{
		{Label: "GoVault Plus", Items: []desktop.MenuItem{
			{Role: desktop.MenuAbout},
			{Separator: true},
			{Role: desktop.MenuHide},
			{Role: desktop.MenuHideOthers},
			{Role: desktop.MenuShowAll},
			{Separator: true},
			{Role: desktop.MenuQuit},
		}},
		{Label: msgs.EditMenu(), Items: []desktop.MenuItem{
			{Role: desktop.MenuUndo},
			{Role: desktop.MenuRedo},
			{Separator: true},
			{Role: desktop.MenuCut},
			{Role: desktop.MenuCopy},
			{Role: desktop.MenuPaste},
			{Role: desktop.MenuSelectAll},
		}},
		{Label: msgs.WindowMenu(), Role: desktop.MenuWindowMenu, Items: []desktop.MenuItem{
			{Role: desktop.MenuMinimize},
			{Role: desktop.MenuZoom},
			{Separator: true},
			{Role: desktop.MenuClose},
		}},
	}
}
