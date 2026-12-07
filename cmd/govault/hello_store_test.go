package main

import (
	"bytes"
	"errors"
	"fmt"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestHelloPassportName(t *testing.T) {
	if got := passportName("S-1-5-21", "candidate"); got != "S-1-5-21//GoVault//candidate" {
		t.Fatal(got)
	}
}
func TestHelloDiagnostic(t *testing.T) {
	line := helloDiagnosticLine("create-key", helloStep("create-encrypt", fmt.Errorf("S-1-5-21//GoVault//private account@example.com: %w", syscall.Errno(0x80090027))))
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[1] != "step=create-encrypt" || fields[2] != "status=0x80090027" {
		t.Fatalf("unexpected diagnostic: %q", line)
	}
}
func TestHelloRollbackClassification(t *testing.T) {
	primary := errors.New("publication failed")
	s := helloStore{dir: t.TempDir(), server: func(string) string { return "trusted" }, create: func(helloAccount, []byte, []byte, string) error { return nil }, remove: func(helloAccount, []byte) error { return govaultui.ErrHelloUnsupported }}
	err := s.enroll("abc", nil, "", func(func() error) error { return primary })
	if err != primary {
		t.Fatalf("lost primary error: %v", err)
	}
}
func TestHelloEnrollmentWithoutTrustedIdentity(t *testing.T) {
	s := helloStore{dir: t.TempDir(), server: func(string) string { return "" }}
	if err := s.enroll("abc", nil, "", nil); !errors.Is(err, govaultui.ErrHelloUnsupported) {
		t.Fatalf("old account did not fall back: %v", err)
	}
	if err := os.WriteFile(s.receipt("abc"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.enroll("abc", nil, "", nil); err == nil || errors.Is(err, govaultui.ErrHelloUnsupported) {
		t.Fatalf("existing enrollment allowed downgrade: %v", err)
	}
}
func TestHelloReceiptOnlyRevocation(t *testing.T) {
	const server = "https://vault.test"
	const id = "abc"
	candidate := []byte("0123456789abcdef")
	account, _ := helloAccountFor(server, id)
	for _, version := range []byte{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			var removed []byte
			s := helloStore{dir: t.TempDir(), server: func(string) string { return "" }, remove: func(a helloAccount, e []byte) error {
				if a != account || !bytes.Equal(e[37:helloHeaderSize], candidate) {
					t.Fatal("wrong revocation target")
				}
				removed = append(removed, e[4])
				return nil
			}}
			receipt := bytes.Clone(candidate)
			if version == 2 {
				receipt = append(receipt, 0)
			}
			if err := os.WriteFile(s.receipt(id), append(receipt, server...), 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.revoke(id); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(removed, []byte{version}) || s.hasReceipt(id) {
				t.Fatalf("removed versions %v, receipt remains: %t", removed, s.hasReceipt(id))
			}
		})
	}
}

func TestHelloEnrollmentLifecycle(t *testing.T) {
	dir := t.TempDir()
	keys := map[string][]byte{}
	var deleteFails bool
	var opens int
	adapter := func() *helloStore {
		return &helloStore{dir: dir, server: func(string) string { return "https://vault.test" }, create: func(a helloAccount, e, raw []byte, _ string) error {
			name, err := a.keyName(e)
			if err != nil {
				return err
			}
			keys[name] = bytes.Clone(raw)
			return nil
		}, decrypt: func(a helloAccount, e []byte, _ string) ([]byte, error) {
			opens++
			name, err := a.keyName(e)
			return bytes.Clone(keys[name]), err
		}, remove: func(a helloAccount, e []byte) error {
			if e[4] != 3 {
				t.Fatalf("unexpected candidate version %d", e[4])
			}
			if deleteFails {
				return errors.New("provider busy")
			}
			name, err := a.keyName(e)
			delete(keys, name)
			return err
		}}
	}
	s := adapter()
	raw := bytes.Repeat([]byte{7}, 64)
	commit := func(f func() error) error { return f() }
	if err := s.enroll("abc", raw, "", func(func() error) error { return errors.New("publication refused") }); err == nil || len(keys) != 0 {
		t.Fatal("failed publication retained key")
	}
	if err := s.enroll("abc", raw, "", commit); err != nil {
		t.Fatal(err)
	}
	s = adapter()
	got, err := s.unlock("abc", "")
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("restart decrypt", err)
	}
	a, _ := helloAccountFor(s.server("abc"), "abc")
	path := s.envelope(a)
	e, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 4, 5} {
		e[i] ^= 1
		if err = os.WriteFile(path, e, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = s.unlock("abc", ""); err == nil || opens != 1 {
			t.Fatal("opened provider despite invalid header")
		}
		e[i] ^= 1
	}
	if err = os.WriteFile(path, e, 0600); err != nil {
		t.Fatal(err)
	}
	receipt, err := os.ReadFile(s.receipt("abc"))
	if err != nil {
		t.Fatal(err)
	}
	receipt[0] ^= 1
	if err = os.WriteFile(s.receipt("abc"), receipt, 0600); err != nil {
		t.Fatal(err)
	}
	stale, _ := a.keyName(a.header(receipt[:16]))
	keys[stale] = nil
	deleteFails = true
	if err = s.revoke("abc"); err == nil || len(keys) != 2 {
		t.Fatal("lost retry state")
	}
	deleteFails = false
	if err = s.revoke("abc"); err != nil || len(keys) != 0 {
		t.Fatal("retry failed", err)
	}
	if err = s.revoke("abc"); err != nil {
		t.Fatal(err)
	}
	if err = s.enroll("abc", raw, "", func(f func() error) error {
		if err := s.revoke("abc"); err != nil {
			return err
		}
		return f()
	}); err == nil || len(keys) != 0 {
		t.Fatal("published after invalidation")
	}
}

func TestHelloUnlockMalformedLength(t *testing.T) {
	s := helloStore{dir: t.TempDir(), server: func(string) string { return "https://vault.test" }}
	a, _ := helloAccountFor(s.server("abc"), "abc")
	e := append(a.header(make([]byte, 16)), 0)
	for _, n := range []int{0, 4, helloEnvelopeSize - 1, helloEnvelopeSize + 1} {
		if err := os.WriteFile(s.envelope(a), e[:n], 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := s.unlock("abc", ""); got != nil || err != errHelloUnwrap {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}
func TestHelloV3Envelope(t *testing.T) {
	a := helloAccount{1, 2, 3}
	e := a.header([]byte("0123456789abcdef"))
	name, err := a.keyName(e)
	if err != nil || name != "0102030000000000-3031323334353637" || len(e) != 401 {
		t.Fatal(name, len(e), err)
	}
	kek := bytes.Repeat([]byte{3}, 32)
	raw := bytes.Repeat([]byte{7}, 64)
	if err := sealHello(e, kek, raw); err != nil {
		t.Fatal(err)
	}
	got, err := openHello(e, kek)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("round trip", err)
	}
	for i := range e {
		e[i] ^= 1
		if got, err := openHello(e, kek); got != nil || err != errHelloUnwrap {
			t.Fatalf("accepted mutation at %d", i)
		}
		e[i] ^= 1
	}
	if got, err := openHello(e, kek[:16]); got != nil || err != errHelloUnwrap {
		t.Fatal("accepted short KEK")
	}
}
