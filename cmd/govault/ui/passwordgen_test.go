package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestPasswordGeneratorAppliesItsChoicesToTheDraft(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.StartCreateCipher(root) })
	app.WaitFor("id:editor-generate-pw", 2*time.Second)
	app.Press("id:editor-generate-pw")
	app.WaitFor("id:password-generator-dialog", 2*time.Second)
	if m.EditDraft.Get().Password != "" {
		t.Fatal("opening the generator changed the draft")
	}

	// Choices made in the dialog shape the secret it offers.
	app.Press("id:generator-special")
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.PasswordOpts.Length = 32; return p })
		m.RegenerateSecret()
	})
	app.Settle()
	pw := m.GenResult.Get()
	if len(pw) != 32 || strings.ContainsAny(pw, "!@#$%^&*") {
		t.Fatalf("generated %q, want 32 characters without symbols", pw)
	}

	app.Press("id:password-generator-use")
	app.WaitForGone("id:password-generator-dialog", 2*time.Second)
	if d := m.EditDraft.Get(); d == nil || d.Password != pw || !m.EditDirty.Get() {
		t.Fatalf("draft password = %+v, want %q", d, pw)
	}
}

func TestPasswordGeneratorCancelKeepsTheDraft(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.StartCreateCipher(root)
		m.MutateDraft(func(d *EditDraft) { d.Password = "typed" })
		m.OpenPasswordGenerator()
	})
	app.WaitFor("id:password-generator-dialog", 2*time.Second)
	// Confirming while no secret can be generated keeps the dialog open.
	app.Post(func() {
		m.GenResult.Set("")
		m.UseGeneratedPassword()
	})
	app.Settle()
	if !m.PasswordGenOpen.Get() || m.EditDraft.Get().Password != "typed" {
		t.Fatal("confirming without a generated password closed the dialog or mutated the draft")
	}
	app.Post(func() { m.PasswordGenOpen.Set(false) })
	app.WaitForGone("id:password-generator-dialog", 2*time.Second)
	if m.EditDraft.Get().Password != "typed" {
		t.Fatalf("draft password = %q after cancel", m.EditDraft.Get().Password)
	}

	// A lock closes it for good.
	app.Post(m.OpenPasswordGenerator)
	app.WaitFor("id:password-generator-dialog", 2*time.Second)
	svc.mu.Lock()
	svc.status = state.StatusLoggedOut
	svc.mu.Unlock()
	app.Post(func() { m.ServiceLeftUnlocked(state.StatusLoggedOut) })
	app.WaitForGone("id:password-generator-dialog", 2*time.Second)
	if m.PasswordGenOpen.Get() || m.GenResult.Get() != "" {
		t.Fatal("the password generator survived the logout")
	}
}

func TestPasswordGeneratorEndsWithTheDraft(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.StartCreateCipher(root)
		m.MutateDraft(func(d *EditDraft) { d.Name = "Saved under the dialog" })
		m.OpenPasswordGenerator()
	})
	app.WaitFor("id:password-generator-dialog", 2*time.Second)
	app.Key("mod+s")
	app.WaitUntil(2*time.Second, func() bool { return !m.EditMode.Get() })
	app.WaitForGone("id:password-generator-dialog", 2*time.Second)
	if m.PasswordGenOpen.Get() {
		t.Fatal("the generator stayed open after the draft was saved")
	}

	app.Post(func() { m.StartCreateCipher(root) })
	app.WaitFor("id:editor-generate-pw", 2*time.Second)
	if app.Exists("id:password-generator-dialog") {
		t.Fatal("the generator opened again over the next draft")
	}
}
