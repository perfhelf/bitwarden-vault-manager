package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	govaultui "github.com/txchen/govault/cmd/govault/ui"
)

type helloStore struct {
	dir        string
	diagnostic func(string, error)
	server     func(string) string
	create     func(helloAccount, []byte, []byte, string) error
	decrypt    func(helloAccount, []byte, string) ([]byte, error)
	remove     func(helloAccount, []byte) error
	mu         sync.Mutex
	epoch      uint64
}

func (s *helloStore) envelope(a helloAccount) string {
	return filepath.Join(s.dir, hex.EncodeToString(a[:])+".bin")
}

// The revocation receipt contains no ciphertext. Logout can retry deletion even
// after the sign-in record or the envelope itself is gone.
func (s *helloStore) receipt(id string) string {
	hash := sha256.Sum256([]byte(id))
	return filepath.Join(s.dir, hex.EncodeToString(hash[:])+".receipt")
}
func (s *helloStore) hasReceipt(id string) bool {
	_, err := os.Stat(s.receipt(id))
	return !errors.Is(err, os.ErrNotExist)
}

func readHello(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}
func (s *helloStore) unlock(id, reason string) (raw []byte, err error) {
	defer func() {
		if err != nil && s.diagnostic != nil {
			s.diagnostic("unlock", err)
		}
	}()
	a, err := helloAccountFor(s.server(id), id)
	if err != nil {
		return nil, err
	}
	e, err := readHello(s.envelope(a), helloEnvelopeSize)
	if err != nil {
		return nil, err
	}
	if _, err = a.keyName(e); err != nil {
		return nil, errHelloUnwrap
	}
	if e[4] != 3 {
		return nil, errors.New("Windows Hello re-enrollment required")
	}
	return s.decrypt(a, e, reason)
}
func removeIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func (s *helloStore) revoke(id string) (err error) {
	defer func() {
		if err != nil && s.diagnostic != nil {
			s.diagnostic("revoke", err)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	accounts := map[helloAccount]bool{}
	if server := s.server(id); server != "" {
		a, err := helloAccountFor(server, id)
		if err != nil {
			return err
		}
		accounts[a] = true
	}
	candidates := map[string]func() error{}
	add := func(a helloAccount, e []byte) error {
		_, err := a.keyName(e)
		if err != nil {
			return err
		}
		candidates[string(e[:helloHeaderSize])] = func() error { return s.remove(a, e) }
		return nil
	}
	receipt := s.receipt(id)
	data, err := readHello(receipt, 8192)
	if err == nil {
		if len(data) <= 16 || len(data) > 8192 {
			return errors.New("invalid Windows Hello revocation receipt")
		}
		// New receipts separate the candidate ID and server with NUL.
		server := data[16:]
		version := byte(1)
		legacy := server[0] != 0
		if !legacy {
			version = 2
			server = server[1:]
			if len(server) > 0 && server[0] == 0 {
				version = 3
				server = server[1:]
			}
		}
		a, err := helloAccountFor(string(server), id)
		if err != nil {
			return err
		}
		accounts[a] = true
		header := a.header(data[:16])
		if version != 3 {
			header = header[:helloNonceOffset]
			header[4] = version
		}
		if err := add(a, header); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for a := range accounts {
		e, err := readHello(s.envelope(a), helloEnvelopeSize)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := add(a, e); err != nil {
			return err
		}
	}
	for _, remove := range candidates {
		if err := remove(); err != nil {
			return err
		}
	}
	for a := range accounts {
		if err := removeIfPresent(s.envelope(a)); err != nil {
			return err
		}
	}
	return removeIfPresent(receipt)
}
func publishHello(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".candidate-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}
func (s *helloStore) enroll(id string, raw []byte, reason string, commit func(func() error) error) (err error) {
	step := "identity"
	defer func() {
		if err != nil && s.diagnostic != nil {
			s.diagnostic(step, err)
		}
	}()
	server := s.server(id)
	if server == "" && id != "" && !s.hasReceipt(id) {
		return govaultui.ErrHelloUnsupported
	}
	a, err := helloAccountFor(server, id)
	if err != nil {
		return err
	}
	if len(server) > 8192-18 {
		return errors.New("Windows Hello server identity too long")
	}
	s.mu.Lock()
	epoch := s.epoch
	s.mu.Unlock()
	if err = os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	e, err := a.candidate()
	if err != nil {
		return err
	}
	step = "create-key"
	if err = s.create(a, e, raw, reason); err != nil {
		return err
	}
	step = "publish"
	defer func() {
		if err != nil {
			if cleanup := s.remove(a, e); cleanup != nil && s.diagnostic != nil {
				s.diagnostic("cleanup", cleanup)
			}
		}
	}()
	return commit(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.epoch != epoch {
			return errors.New("Windows Hello enrollment revoked")
		}
		receipt := s.receipt(id)
		if err := publishHello(receipt, append(append([]byte(nil), e[37:helloHeaderSize]...), "\x00\x00"+server...)); err != nil {
			return err
		}
		if err := publishHello(s.envelope(a), e); err != nil {
			if cleanup := removeIfPresent(receipt); cleanup != nil && s.diagnostic != nil {
				s.diagnostic("cleanup", cleanup)
			}
			return err
		}
		return nil
	})
}
