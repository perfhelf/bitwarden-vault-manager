package main

import (
	"bytes"
	"errors"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/store"
)

type sessionKeys struct {
	hello       *helloStore
	credentials store.SecretStore
	mu          sync.Mutex
	account     string
	key         []byte
}

func (s *sessionKeys) Has(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account == id && len(s.key) > 0
}

func (s *sessionKeys) Clear() {
	if s.hello != nil {
		s.hello.mu.Lock()
		s.hello.epoch++
		s.hello.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
}

func (s *sessionKeys) clear() {
	clear(s.key)
	s.key = nil
	s.account = ""
}

func (s *sessionKeys) Get(account string) (string, bool, error) {
	if !isBiometricKey(account) {
		return s.credentials.Get(account)
	}
	return "", false, nil
}

func (s *sessionKeys) Set(account, value string) error {
	if !isBiometricKey(account) {
		return s.credentials.Set(account, value)
	}
	return errors.New("session user keys require raw bytes")
}

func (s *sessionKeys) SetUserKey(accountID string, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
	if s.hello != nil && s.hello.hasReceipt(accountID) {
		return
	}
	s.account = accountID
	s.key = bytes.Clone(raw)
}

func (s *sessionKeys) CopyUserKey(accountID string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.account != accountID {
		return nil
	}
	return bytes.Clone(s.key)
}

func (s *sessionKeys) Delete(account string) error {
	if !isBiometricKey(account) {
		return s.credentials.Delete(account)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if account == biometricKeyPrefix+s.account {
		s.clear()
	}
	if s.hello != nil {
		return s.hello.revoke(account[len(biometricKeyPrefix):])
	}
	return nil
}
