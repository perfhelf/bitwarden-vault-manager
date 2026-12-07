package ui

import (
	"fmt"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestVaultSearchResetsListScroll(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	for i := range 80 {
		id := fmt.Sprintf("entry-%02d", i)
		svc.ciphers[id] = &state.Cipher{
			ID: id, Type: api.CipherTypeLogin, Name: id, Favorite: i < 40,
		}
		svc.order = append(svc.order, id)
	}

	const list = "id:vault-item-list"
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{})
		m.SetSidebarFilter(state.SearchFilter{Category: state.FilterFavorites})
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 760))

	scrollView := func() *nsgotest.View {
		t.Helper()
		for _, child := range app.Find(list).Children {
			if child.Kind == nsgotest.KindScroll {
				return child
			}
		}
		t.Fatal("vault list has no scroll view")
		return nil
	}
	scrollDown := func(y core.Points) {
		t.Helper()
		app.ScrollTo(fmt.Sprintf("view:%d", scrollView().ID), core.Point{Y: y})
		if got := scrollView().Offset.Y; got != y {
			t.Fatalf("scroll offset = %v, want %v", got, y)
		}
	}
	checkTop := func() {
		t.Helper()
		app.Settle()
		if got := scrollView().Offset.Y; got != 0 {

			t.Fatalf("list offset = %v, want 0", got)
		}
	}

	scrollDown(850)
	before := scrollView().Offset.Y
	app.Type("id:vault-search", "entry")
	checkTop()

	scrollDown(460)
	app.Post(m.RefreshVaultData)
	app.Settle()
	if got := scrollView().Offset.Y; got != 460 {
		t.Fatalf("refresh offset = %v, want 460", got)
	}
	app.Press("id:search-scope-all")
	checkTop()

	scrollDown(290)
	app.Press("id:vault-search-clear")
	app.Settle()
	if got := scrollView().Offset.Y; got != before {
		t.Fatalf("clear offset = %v, want %v", got, before)
	}
	app.Type("id:vault-search", "entry")
	app.Post(func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll}) })
	app.Press("id:vault-search-clear")
	checkTop()

	scrollDown(680)
	app.Type("id:vault-search", "entry")
	app.Post(func() { m.Route.Set(RouteSettings) })
	app.Settle()
	app.Post(m.GoBackFromSystem)
	app.Settle()
	if got := scrollView().Offset.Y; got != 680 {
		t.Fatalf("Back offset = %v, want 680", got)
	}

	app.Post(func() { m.Route.Set(RouteSettings) })
	app.Settle()
	app.Post(m.GoBackFromSystem)
	checkTop()
	app.Type("id:vault-search", "entry")
	app.Press("id:vault-search-clear")
	checkTop()
}
