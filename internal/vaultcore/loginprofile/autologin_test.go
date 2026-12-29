package loginprofile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAutoLoginStoreRoundTripAndZeroPlaintext(t *testing.T) {
	dir := t.TempDir()
	st := NewAutoLoginStore(dir)

	if st.Has("acct-1") {
		t.Fatal("expected Has=false before Save")
	}

	want := AutoLoginRecord{
		AccountID:    "acct-1",
		ServerURL:    "",
		Email:        "synthetic@example.com",
		ClientID:     "user.synthetic-client-id",
		ClientSecret: "synthetic-secret-value-xyz",
		Password:     "synthetic-master-password-123",
	}
	if err := st.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !st.Has("acct-1") {
		t.Fatal("expected Has=true after Save")
	}

	// Verify 0600 permissions and no plaintext secrets on disk.
	kPath := st.keyPath()
	kInfo, err := os.Stat(kPath)
	if err != nil {
		t.Fatal(err)
	}
	if kInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 0600", kInfo.Mode().Perm())
	}
	ePath, err := st.envelopePath("acct-1")
	if err != nil {
		t.Fatal(err)
	}
	eInfo, err := os.Stat(ePath)
	if err != nil {
		t.Fatal(err)
	}
	if eInfo.Mode().Perm() != 0o600 {
		t.Fatalf("envelope mode = %o, want 0600", eInfo.Mode().Perm())
	}
	raw, err := os.ReadFile(ePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range [][]byte{
		[]byte(want.ClientSecret),
		[]byte(want.Password),
		[]byte(want.ClientID),
		[]byte(want.Email),
	} {
		if bytes.Contains(raw, needle) {
			t.Fatalf("envelope leaked plaintext %q", needle)
		}
	}

	got, err := st.Load("acct-1", DefaultBitwardenUSServerURL)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.ServerURL != DefaultBitwardenUSServerURL ||
		got.Email != want.Email ||
		got.ClientID != want.ClientID ||
		got.ClientSecret != want.ClientSecret ||
		got.Password != want.Password {
		t.Fatalf("unexpected record: %+v", got)
	}

	// Empty expectedServerURL accepts default US cloud record.
	if _, err := st.Load("acct-1", ""); err != nil {
		t.Fatalf("Load with empty expected server failed: %v", err)
	}

	// Server origin mismatch fails.
	if _, err := st.Load("acct-1", "https://other.example.com"); !errors.Is(err, ErrAutoLoginCorrupt) {
		t.Fatalf("expected ErrAutoLoginCorrupt on origin mismatch, got %v", err)
	}

	// Delete removes envelope cleanly and is idempotent.
	if err := st.Delete("acct-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if st.Has("acct-1") {
		t.Fatal("expected Has=false after Delete")
	}
	if err := st.Delete("acct-1"); err != nil {
		t.Fatalf("idempotent Delete: %v", err)
	}
	if _, err := st.Load("acct-1", ""); !errors.Is(err, ErrAutoLoginNotFound) {
		t.Fatalf("expected ErrAutoLoginNotFound after Delete, got %v", err)
	}
}

func TestAutoLoginStoreRejectsTamperCrossAccountAndSymlink(t *testing.T) {
	dir := t.TempDir()
	st := NewAutoLoginStore(dir)

	err := st.Save(AutoLoginRecord{
		AccountID:    "acct-a",
		ServerURL:    "https://vault.example.com",
		Email:        "a@example.com",
		ClientID:     "user.a",
		ClientSecret: "sec-a",
		Password:     "pw-a",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Copy acct-a envelope into acct-b slot -> AAD mismatch must fail.
	aPath, _ := st.envelopePath("acct-a")
	bPath, _ := st.envelopePath("acct-b")
	aBytes, err := os.ReadFile(aPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bPath, aBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("acct-b", "https://vault.example.com"); !errors.Is(err, ErrAutoLoginCorrupt) {
		t.Fatalf("expected ErrAutoLoginCorrupt for cross-account envelope, got %v", err)
	}

	// Tamper last byte -> GCM auth failure.
	aBytes[len(aBytes)-1] ^= 0xFF
	if err := os.WriteFile(aPath, aBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("acct-a", "https://vault.example.com"); !errors.Is(err, ErrAutoLoginCorrupt) {
		t.Fatalf("expected ErrAutoLoginCorrupt for tampered envelope, got %v", err)
	}

	// Symlink envelope -> Has=false and Load rejects.
	symDir := t.TempDir()
	symStore := NewAutoLoginStore(symDir)
	_ = os.WriteFile(symStore.keyPath(), bytes.Repeat([]byte{0x42}, autoLoginKeyLen), 0o600)
	target := filepath.Join(symDir, "target.enc")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	symPath, _ := symStore.envelopePath("acct-sym")
	if err := os.Symlink(target, symPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if symStore.Has("acct-sym") {
		t.Fatal("Has must reject symlink envelope")
	}
	if _, err := symStore.Load("acct-sym", ""); !errors.Is(err, ErrAutoLoginCorrupt) {
		t.Fatalf("Load must reject symlink envelope, got %v", err)
	}
}
