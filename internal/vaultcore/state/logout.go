package state

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/store"
)

// A fresh sign-in can authenticate immediately. Its account-scoped
// writes wait until the old logout has finished deleting shared keys.
func (s *Service) waitForLogoutCleanup(ctx context.Context, gen uint64) error {
	s.mu.RLock()
	current, cleanup := s.sessionGen == gen, s.logoutCleanup
	s.mu.RUnlock()
	if !current {
		return ErrLocked
	}
	if cleanup == nil {
		return nil
	}
	select {
	case <-cleanup:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Logout ends the session and clears memory first, so observers can revoke
// derived secrets before the slower snapshot and keychain deletion.
func (s *Service) Logout(ctx context.Context, secrets store.SecretStore) error {
	gen := s.attemptFrom(ctx)
	return s.logout(secrets, gen, false)
}

// logoutIfSession logs out only while gen is still the active session, so a
// delayed event from an earlier session cannot end a later one.
func (s *Service) logoutIfSession(gen uint64, secrets store.SecretStore) error {
	return s.logout(secrets, gen, true)
}

func (s *Service) logout(secrets store.SecretStore, gen uint64, requireSession bool) error {
	s.mu.Lock()
	if s.logoutCleanup != nil {
		s.mu.Unlock()
		return ErrLocked
	}
	if s.sessionGen != gen || (requireSession && s.sessionCtx == nil) {
		s.mu.Unlock()
		return nil
	}
	s.endSessionLocked()
	s.stopRealtimeLocked()
	accountID := s.accountID
	snapshot := s.snapshot
	var cleanup chan struct{}
	if accountID != "" {
		cleanup = make(chan struct{})
		s.logoutCleanup = cleanup
	}
	if s.userKey != nil {
		s.userKey.Zero()
		s.userKey = nil
	}
	s.clearDataLocked()
	s.apiClient = nil
	status := StatusLocked
	if accountID == "" {
		status = StatusLoggedOut
	}
	s.status = status
	gen = s.sessionGen
	s.mu.Unlock()

	s.notifyStatus(status, gen)
	if accountID == "" {
		return nil
	}

	accountErr := s.cleanupLoggedOutAccount(accountID, snapshot, secrets)
	s.mu.Lock()
	if accountErr == nil {
		s.snapshot = nil
		s.accountID = ""
		s.status = StatusLoggedOut
	}
	gen = s.sessionGen
	s.logoutCleanup = nil
	close(cleanup)
	s.mu.Unlock()

	if accountErr == nil {
		s.notifyStatus(StatusLoggedOut, gen)
	}
	return accountErr
}

func (s *Service) cleanupLoggedOutAccount(accountID string, snapshot *store.Snapshot, secrets store.SecretStore) error {
	var errs []error
	s.persistMu.Lock()
	serverURL := s.TrustedServerURL(accountID)
	if serverURL == "" && snapshot != nil {
		serverURL = snapshot.ServerURL
	}
	if serverURL != "" {
		if err := s.retireAccountEnrollment(&store.Snapshot{AccountID: accountID, ServerURL: serverURL}); err != nil {
			s.persistMu.Unlock()
			return err
		}
	}
	defer s.persistMu.Unlock()
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	stores := []store.SecretStore{secrets}
	if s.cfg.Secrets != nil && s.cfg.Secrets != secrets {
		stores = append(stores, s.cfg.Secrets)
	}
	for _, sec := range stores {
		if sec == nil {
			continue
		}
		for _, key := range []string{refreshTokenKeyPrefix + accountID, userKeyPrefix + accountID, signInRecordPrefix + accountID} {
			if err := sec.Delete(key); err != nil {
				errs = append(errs, fmt.Errorf("state: delete %s: %w", strings.TrimSuffix(key, accountID), err))
			}
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	err := s.cfg.Store.DeleteSnapshot(accountID)
	if errors.Is(err, store.ErrSnapshotNotFound) {
		return nil
	}
	return err
}
