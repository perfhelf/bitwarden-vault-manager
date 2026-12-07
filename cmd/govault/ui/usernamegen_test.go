package ui

import (
	"regexp"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestUsernameGeneratorFillsTheDraft(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.Email = "jane@example.com"
			p.UsernameGen = UsernameGenPrefs{Type: gen.UsernamePlusEmail}
			return p
		})
		m.StartCreateCipher(root)
	})
	app.WaitFor("id:editor-generate-username", 2*time.Second)
	app.Press("id:editor-generate-username")
	app.WaitFor("id:username-generator-output", 2*time.Second)

	plus := regexp.MustCompile(`^jane\+[a-z0-9]{8}@example\.com$`)
	if got := m.UsernameGenResult.Get(); !plus.MatchString(got) {
		t.Fatalf("plus-addressed username = %q, want one for the account's email", got)
	}

	// Without an email there is nothing to use, and confirming keeps the dialog open.
	app.Post(func() { m.UsernameGenEmail.Set(""); m.RegenerateUsername() })
	app.WaitFor("id:username-generator-hint", 2*time.Second)
	app.Post(m.UseGeneratedUsername)
	app.Settle()
	if !m.UsernameGenOpen.Get() {
		t.Fatal("confirming without a generated username closed the dialog")
	}

	app.Post(func() {
		m.updateUsernameGen(func(p *UsernameGenPrefs) { p.Type = gen.UsernameCatchAll; p.Domain = "mail.test" })
	})
	app.WaitFor("id:username-generator-domain", 2*time.Second)
	want := m.UsernameGenResult.Get()
	if !regexp.MustCompile(`^[a-z0-9]{8}@mail\.test$`).MatchString(want) {
		t.Fatalf("catch-all username = %q", want)
	}
	app.Press("id:username-generator-use")
	app.WaitForGone("id:username-generator-dialog", 2*time.Second)
	if d := m.EditDraft.Get(); d == nil || d.Username != want {
		t.Fatalf("draft username = %+v, want %q", d, want)
	}
	if !m.EditDirty.Get() {
		t.Fatal("using a generated username left the draft clean")
	}
	if m.UsernameGenOpen.Get() || m.UsernameGenResult.Get() != "" || m.UsernameGenEmail.Get() != "" {
		t.Fatal("the generator kept its state after closing")
	}
}

func TestUsernameGeneratorClosesWhenTheVaultLocks(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.StartCreateCipher(root) })
	app.WaitFor("id:editor-generate-username", 2*time.Second)
	app.Press("id:editor-generate-username")
	app.WaitFor("id:username-generator-dialog", 2*time.Second)

	svc.mu.Lock()
	svc.status = state.StatusLoggedOut
	svc.mu.Unlock()
	app.Post(func() { m.ServiceLeftUnlocked(state.StatusLoggedOut) })
	app.WaitForGone("id:username-generator-dialog", 2*time.Second)
	if m.UsernameGenOpen.Get() || m.UsernameGenResult.Get() != "" {
		t.Fatal("the username generator survived the logout")
	}
}

func TestUsernameGeneratorEndsWithTheDraft(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.StartCreateCipher(root)
		m.MutateDraft(func(d *EditDraft) { d.Name = "Saved under the dialog" })
		m.OpenUsernameGenerator()
	})
	app.WaitFor("id:username-generator-dialog", 2*time.Second)
	app.Key("mod+s")
	app.WaitUntil(2*time.Second, func() bool { return !m.EditMode.Get() })
	app.WaitForGone("id:username-generator-dialog", 2*time.Second)
	if m.UsernameGenOpen.Get() {
		t.Fatal("the generator stayed open after the draft was saved")
	}

	app.Post(func() { m.StartCreateCipher(root) })
	app.WaitFor("id:editor-generate-username", 2*time.Second)
	if app.Exists("id:username-generator-dialog") {
		t.Fatal("the generator opened again over the next draft")
	}
}

func TestUsernameGeneratorFallsBackFromAnUnknownType(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.UsernameGen.Type = "forwarded"; return p })
		m.StartCreateCipher(root)
		m.OpenUsernameGenerator()
	})
	app.WaitFor("id:username-generator-output", 2*time.Second)
	if got := m.UsernameGenResult.Get(); !regexp.MustCompile(`^[A-Za-z-]+[0-9]*$`).MatchString(got) {
		t.Fatalf("username for an unknown type = %q, want a random word", got)
	}
}
