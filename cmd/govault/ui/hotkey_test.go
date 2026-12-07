package ui

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
	"testing"
)

func TestGlobalShortcutRecorder(t *testing.T) {
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
		m.BindGlobalShortcut(cx, func() { t.Error("unexpected toggle") })
		return shortcutSettings(cx, m)
	}, nsgotest.Environment(core.Environment{OS: core.OSLinux, Idiom: core.IdiomDesktop}), nsgotest.HotKeyTaken("ctrl+k"), nsgotest.HotKeyUnsupported("alt+j"))
	if p := m.Prefs.Get(); p.GlobalHotkeyEnabled || p.GlobalShortcut != "" || m.shortcutHandle.Get() != nil {
		t.Fatal("unexpected default registration")
	}
	app.Press("id:settings-global-shortcut")
	app.Press("id:shortcut-recorder")
	app.KeyDown("ctrl")
	app.KeyUp("ctrl")
	app.Key("a")
	if !m.RecordingShortcut.Get() {
		t.Fatal("accepted bare key")
	}
	app.Key("ctrl+k")
	app.Find("text:Shortcut already in use")
	app.Press("id:shortcut-recorder")
	if m.shortcutHandle.Get() != nil {
		t.Fatal("registration not suspended")
	}
	app.Key("escape")
	app.Find("text:Shortcut already in use")
	app.Press("id:shortcut-recorder")
	app.Key("alt+j")
	app.Find("text:Shortcut not supported")
	app.Press("id:shortcut-recorder")
	app.Key("meta+f8")
	if m.shortcutHandle.Get().State() != core.HotKeyRegistered {
		t.Fatal("valid shortcut not registered")
	}
	app.Press("id:shortcut-recorder")
	app.Key("meta+f8")
	if m.RecordingShortcut.Get() || m.shortcutHandle.Get().State() != core.HotKeyRegistered {
		t.Fatal("could not re-record the active shortcut")
	}
	app.Press("id:shortcut-recorder")
	app.Key("shift+f8")
	if m.Prefs.Get().GlobalShortcut != "shift+f8" {
		t.Fatal("shift shortcut not saved")
	}
}
