package ui

import (
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func startSecurityApp(t *testing.T, svc *mockVaultService, hooks PlatformHooks) (*nsgotest.App, *AppModel, *core.Scope) {
	t.Helper()
	var model *AppModel
	var root *core.Scope
	hooks.VerifyMasterPassword = func(string, []byte) error { return nil }
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		root = cx
		model = NewAppModel(cx, svc, hooks)
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))
	return app, model, root
}

func verifyReprompt(app *nsgotest.App, m *AppModel) {
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	app.Post(func() {
		m.RepromptPW.Set("master-password")
		m.SubmitReprompt()
	})
	app.WaitUntil(2*time.Second, func() bool { return !m.Reprompt.Get().Open })
}

func TestRepromptGatesEditAndTOTP(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-totp-section", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPCode.Get() != "" })
	code := m.TOTPCode.Get()
	if app.Exists("id:detail-totp-section >> text:" + FormatTOTPCode(code)) {
		t.Fatal("live TOTP code shown before reprompt")
	}
	app.Find("id:detail-totp-section >> text:••• •••")

	app.Press("id:detail-reveal-totp")
	verifyReprompt(app, m)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPRevealedID.Get() == "c-github" })

	app.Press("id:detail-edit")
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	if m.EditMode.Get() || m.EditDraft.Get() != nil {
		t.Fatal("edit draft built before reprompt")
	}
	verifyReprompt(app, m)
	app.WaitUntil(2*time.Second, func() bool { return m.EditMode.Get() && m.EditDraft.Get() != nil })
}

func TestLockRevokesPendingSecretActions(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	svc.ciphers["c-github"].Attachments = []state.Attachment{{ID: "att-1", FileName: "codes.txt"}}
	var copies atomic.Int32
	var chooses atomic.Int32
	app, m, root := startSecurityApp(t, svc, PlatformHooks{
		CopySecret:     func(string, time.Duration) (bool, error) { copies.Add(1); return true, nil },
		ChooseSavePath: func(string, func(string, bool, error)) { chooses.Add(1) },
	})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-copy-pw", 2*time.Second)
	app.Press("id:detail-copy-pw")
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	allow := m.Reprompt.Get().OnAllow
	app.Post(m.Lock)
	app.WaitFor("id:lock-screen", 2*time.Second)
	if m.Reprompt.Get().Open {
		t.Fatal("reprompt dialog survived lock")
	}
	app.Post(allow)
	app.Post(func() {})
	if copies.Load() != 0 {
		t.Fatal("secret copied after lock")
	}

	svc.mu.Lock()
	svc.status = state.StatusUnlocked
	svc.ciphers["c-github"].Reprompt = 0
	svc.downloadGate = make(chan struct{})
	svc.downloaded = make(chan []byte, 1)
	svc.mu.Unlock()
	app.Post(func() {
		m.LockState.Set(state.StatusUnlocked)
		m.RefreshVaultData()
		m.SelectCipher(root, "c-github")
	})
	app.WaitFor("id:detail-attachment-download-0", 2*time.Second)
	app.Press("id:detail-attachment-download-0")
	app.WaitUntil(2*time.Second, func() bool { return m.AttachmentBusy.Get() == "att-1" })
	app.Post(m.Lock)
	close(svc.downloadGate)
	// The download's UI step wipes what arrived after the lock; then it
	// is done.
	data := <-svc.downloaded
	app.WaitUntil(2*time.Second, func() bool { return wiped(data) })
	if chooses.Load() != 0 {
		t.Fatalf("save dialog opened after lock: %d", chooses.Load())
	}
}

func TestHiddenPasswordsHideAttachmentAndHiddenFields(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	c := svc.ciphers["c-github"]
	c.HidePassword = true
	c.Attachments = []state.Attachment{{ID: "att-1", FileName: "codes.txt"}}
	c.Fields = []state.CustomField{{Name: "Recovery", Value: "hidden-recovery-value", Type: 1}}
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-view >> text:codes.txt", 2*time.Second)
	if app.Exists("id:detail-attachment-download-0") {
		t.Fatal("download offered for an item with hidden passwords")
	}
	app.Find("id:detail-view >> text:Recovery")
	if app.Exists("id:detail-field-0-reveal") || app.Exists("id:detail-field-0-copy") || !app.Exists("id:detail-field-0") {
		t.Fatal("hidden custom field can be revealed or copied")
	}
}

func TestRevokedAttachmentSaveLeavesDestinationUntouched(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Attachments = []state.Attachment{{ID: "att-1", FileName: "codes.txt"}}
	dir := t.TempDir()
	dest := filepath.Join(dir, "codes.txt")
	if err := os.WriteFile(dest, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc.downloaded = make(chan []byte, 1)
	var pending func(string, bool, error)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{
		ChooseSavePath: func(_ string, done func(string, bool, error)) { pending = done },
	})
	untouched := func(when string) {
		t.Helper()
		data, err := os.ReadFile(dest)
		entries, _ := os.ReadDir(dir)
		if err != nil || string(data) != "original" || len(entries) != 1 {
			t.Fatalf("%s: destination = (%q, %v), %d entries", when, data, err, len(entries))
		}
	}

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-attachment-download-0", 2*time.Second)
	app.Press("id:detail-attachment-download-0")
	app.WaitUntil(2*time.Second, func() bool { return pending != nil })
	data := <-svc.downloaded
	app.Post(m.Lock)
	pending(dest, true, nil)
	// A save confirmed after the lock wipes the bytes instead of writing.
	app.WaitUntil(2*time.Second, func() bool { return wiped(data) })
	untouched("save confirmed after lock")

	explicit := saveTarget{dir: dir, name: "codes.txt", replace: true}
	gen := m.LockGeneration()
	m.RevokePending()
	if _, published, err := m.savePrivateFile(gen, explicit, []byte("plaintext")); published || err != nil {
		t.Fatalf("revoked publish = (%v, %v)", published, err)
	}
	untouched("revoked before rename")

	if _, published, err := m.savePrivateFile(m.LockGeneration(), saveTarget{dir: filepath.Join(dir, "missing"), name: "x.txt", replace: true}, []byte("plaintext")); published || err == nil {
		t.Fatalf("failed write = (%v, %v)", published, err)
	}
	untouched("failed write")

	blocker := filepath.Join(dir, "blocker")
	if err := os.MkdirAll(filepath.Join(blocker, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, published, err := m.savePrivateFile(m.LockGeneration(), saveTarget{dir: dir, name: "blocker", replace: true}, []byte("plaintext")); published || err == nil {
		t.Fatalf("failed rename = (%v, %v)", published, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("failed rename left a temporary file: %d entries", len(entries))
	}
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}

	path, published, err := m.savePrivateFile(m.LockGeneration(), saveTarget{dir: dir, name: "codes.txt"}, []byte("plaintext"))
	if !published || err != nil || path != filepath.Join(dir, "codes (2).txt") {
		t.Fatalf("no-replace publish = (%q, %v, %v)", path, published, err)
	}
	if data, _ := os.ReadFile(path); string(data) != "plaintext" {
		t.Fatalf("no-replace content = %q", data)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	untouched("folder fallback")

	if path, published, err := m.savePrivateFile(m.LockGeneration(), explicit, []byte("plaintext")); !published || err != nil || path != dest {
		t.Fatalf("publish = (%q, %v, %v)", path, published, err)
	}
	if data, _ := os.ReadFile(dest); string(data) != "plaintext" {
		t.Fatalf("published content = %q", data)
	}
	if fi, _ := os.Stat(dest); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("published mode = %v", fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("publish left a temporary file: %d entries", len(entries))
	}
}

func TestTOTPRevealBoundToCipher(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	other := *svc.ciphers["c-github"]
	other.ID, other.Name = "c-gitlab", "GitLab"
	login := *other.Login
	other.Login = &login
	svc.ciphers[other.ID] = &other
	svc.order = append(svc.order, other.ID)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-reveal-totp", 2*time.Second)
	app.Press("id:detail-reveal-totp")
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	app.Post(func() { m.SelectCipher(root, "c-gitlab") })
	app.WaitUntil(2*time.Second, func() bool { c := m.ActiveCipher.Get(); return c != nil && c.ID == "c-gitlab" })
	verifyReprompt(app, m)
	app.Post(func() {})
	if id := m.TOTPRevealedID.Get(); id != "" {
		t.Fatalf("approval for c-github revealed %q", id)
	}
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPCode.Get() != "" })
	app.Find("id:detail-totp-section >> text:••• •••")
}

func wiped(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
