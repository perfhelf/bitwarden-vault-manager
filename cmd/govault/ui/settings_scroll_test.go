package ui

import (
	"testing"

	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSettingsTogglesPreserveScroll(t *testing.T) {
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
	app.Post(func() { m.Route.Set(RouteSettings) })
	app.Settle()
	const view = "id:settings-view"
	id := app.Find(view).ID
	for _, tc := range []struct {
		selector string
		enabled  func(UserPrefs) bool
	}{
		{"id:settings-show-favicons", UserPrefs.FaviconsEnabled},
		{"id:settings-launch-at-login", func(p UserPrefs) bool { return p.LaunchAtLogin }},
	} {
		app.ScrollIntoView(tc.selector)
		offset := app.Find(view).Offset
		if offset.Y <= 0 {
			t.Fatalf("%s: expected to scroll down", tc.selector)
		}
		before := tc.enabled(m.Prefs.Get())
		app.Press(tc.selector)
		app.Settle()
		if before == tc.enabled(m.Prefs.Get()) {
			t.Fatalf("%s did not toggle", tc.selector)
		}
		if got := app.Find(view); got.ID != id || got.Offset != offset {
			t.Fatalf("%s: scroll view %d at %v, want %d at %v", tc.selector, got.ID, got.Offset, id, offset)
		}
	}
}
