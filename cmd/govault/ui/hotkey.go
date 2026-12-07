package ui

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func validShortcut(key string) bool {
	parts := strings.Split(key, "+")
	for _, p := range parts[:len(parts)-1] {
		switch p {
		case "alt", "ctrl", "meta", "shift":
		default:
			return false
		}
	}
	switch parts[len(parts)-1] {
	case "", "meta", "ctrl", "shift", "alt":
		return false
	}
	return len(parts) > 1
}

func (m *AppModel) BindGlobalShortcut(cx *core.Scope, toggle func()) {
	key := core.NewMemo(cx, func() string {
		p := m.Prefs.Get()
		if !p.GlobalHotkeyEnabled || m.RecordingShortcut.Get() || !validShortcut(p.GlobalShortcut) {
			return ""
		}
		return p.GlobalShortcut
	})
	cx.Effect(func() {
		k := key.Get()
		if k == "" {
			m.shortcutHandle.Set(nil)
			return
		}
		m.shortcutHandle.Set(desktop.RegisterHotKey(cx, k, toggle))
	})
}

func (m *AppModel) FocusShortcutTarget() {
	switch m.LockState.Get() {
	case state.StatusLocked:
		m.LockPasswordRef.Focus()
	case state.StatusUnlocked:
		m.SearchRef.Focus()
	}
}

func shortcutSettings(cx *core.Scope, m *AppModel) core.Node {
	stop := func() { m.RecordingShortcut.Set(false) }
	cx.Cleanup(stop)
	enabled := func() bool { return m.Prefs.Get().GlobalHotkeyEnabled }
	return core.View{Children: []core.Node{
		settingsRow(locales.GlobalShortcut(cx), "", ui.Switch{
			TestID: "settings-global-shortcut", Label: locales.GlobalShortcut(cx), Checked: enabled,
			OnChange: func(on bool) {
				stop()
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.GlobalHotkeyEnabled = on; return p })
			},
		}),
		core.Show{When: enabled, Then: func(cx *core.Scope) core.Node {
			return core.View{Children: []core.Node{
				core.View{Class: "h-px ml-4 bg-gv-line-soft"},
				shortcutRecorder(cx, m, stop),
			}}
		}},
	}}
}

func shortcutRecorder(cx *core.Scope, m *AppModel, stop func()) core.Node {
	var ref core.Ref
	save := func(key string) {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.GlobalShortcut = key; return p })
		stop()
	}
	label := func() string {
		if m.RecordingShortcut.Get() {
			return locales.PressShortcut(cx)
		}
		k := m.Prefs.Get().GlobalShortcut
		if k == "" {
			return locales.RecordShortcut(cx)
		}
		return cx.KeyLabel(k)
	}
	return core.View{Class: "px-4 py-2.5", Children: []core.Node{
		core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
			core.View{
				TestID:    "shortcut-recorder",
				Role:      core.RoleButton,
				LabelFunc: label,
				ClassFunc: func() string {
					const pill = "shrink justify-center px-3 py-1.5 rounded-full border "
					if m.RecordingShortcut.Get() {
						return pill + "border-gv-accent bg-gv-accent-soft"
					}
					return pill + "border-gv-line bg-gv-canvas focus:border-gv-accent"
				},
				Ref:       &ref,
				Focusable: func() bool { return true },
				OnPress:   func(core.PressEvent) { ref.Focus(); m.RecordingShortcut.Set(true) },
				OnBlur:    stop,
				OnKeyDown: func(e core.KeyEvent) bool {
					if !m.RecordingShortcut.Get() {
						return false
					}
					if e.Key == "escape" {
						stop()
					} else if k := e.Shortcut(); validShortcut(k) {
						save(k)
					}
					return true
				},
				Children: []core.Node{core.Text{Class: "text-[12.5px] font-medium text-gv-fg", ContentFunc: label}},
			},
			core.Show{
				When: func() bool { return m.Prefs.Get().GlobalShortcut != "" && !m.RecordingShortcut.Get() },
				Then: func(cx *core.Scope) core.Node {
					return ui.Button{Icon: lucide.X, Label: locales.Remove(cx), Variant: ui.ButtonGhost, Side: 26, IconSize: 13, OnPress: func() { save("") }}
				},
			},
		}},
		core.Dynamic(func(cx *core.Scope) core.Node {
			h := m.shortcutHandle.Get()
			if h == nil {
				return nil
			}
			const status = "mt-1 text-[12px] "
			switch h.State() {
			case desktop.HotKeyPending:
				return core.Text{Class: status + "text-gv-fg2", Content: locales.ShortcutPending(cx)}
			case desktop.HotKeyTaken:
				return core.Text{Class: status + "text-gv-danger", Content: locales.ShortcutTaken(cx)}
			case desktop.HotKeyUnsupported:
				return core.Text{Class: status + "text-gv-warn", Content: locales.ShortcutUnsupported(cx)}
			}
			return nil
		}),
	}}
}
