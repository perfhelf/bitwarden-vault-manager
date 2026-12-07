package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/store"
)

var (
	ErrLocalUnlockUnavailable = errors.New("state: local unlock unavailable")
	ErrLocalUnlockInvalid     = errors.New("state: invalid local unlock credential")
	ErrLocalUnlockDisabled    = errors.New("state: too many local unlock attempts")
)

// LocalUnlockService is the optional desktop capability for configuring
// and using a device-local credential.
type LocalUnlockService interface {
	LocalUnlockStatus() (LocalUnlockStatus, error)
	SetLocalUnlockPassword(ctx context.Context, masterPassword, password []byte, persistent bool) error
	DisableLocalUnlock(ctx context.Context, masterPassword []byte) error
	UnlockWithLocalCredential(ctx context.Context, credential []byte) error
}

type LocalUnlockStatus struct {
	Enabled    bool
	Persistent bool
}

const (
	localUnlockServiceName = "GoVault Plus Local Unlock"
	localUnlockVersion     = 1
	localUnlockAttempts    = 5
	localUnlockMinChars    = 6
	localUnlockMaxChars    = 128
)

// The envelope never enters the vault snapshot.
type localUnlockRecord struct {
	ID        string `json:"id"`
	Version   int    `json:"version"`
	Salt      []byte `json:"salt"`
	SealedKey []byte `json:"key"`
	Attempts  int    `json:"attempts,omitempty"`
}

func ValidateLocalUnlockPassword(password []byte) error {
	if !utf8.Valid(password) || utf8.RuneCount(password) > localUnlockMaxChars ||
		utf8.RuneCount(bytes.TrimSpace(password)) < localUnlockMinChars {
		return ErrLocalUnlockInvalid
	}
	return nil
}

// Bind the key to the account, server, and encrypted user key from
// enrollment. A vault whose server-side key changed needs fresh enrollment.
func localUnlockBinding(snap *store.Snapshot) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%q %q %q", snap.AccountID, serverOrigin(snap.ServerURL), snap.ProtectedKey))
}

func enrollmentSlot(snap *store.Snapshot) string {
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q %q", snap.AccountID, serverOrigin(snap.ServerURL))))
}

func validLocalUnlock(snap *store.Snapshot) *store.LocalUnlockEnrollment {
	enrollment := snap.LocalUnlock
	if enrollment == nil || enrollment.ID == "" ||
		enrollment.Binding != localUnlockBinding(snap) {
		return nil
	}
	return enrollment
}

func localUnlockAD(enrollment *store.LocalUnlockEnrollment) []byte {
	return fmt.Appendf(nil, "govault/local-unlock/%d/%q/%x", localUnlockVersion, enrollment.ID, enrollment.Binding)
}

func (r *localUnlockRecord) deriveKey(credential []byte) ([32]byte, error) {
	return crypto.DeriveKeyFromPassword(credential, string(r.Salt), crypto.KDFConfig{
		Type: crypto.KDFArgon2id, Iterations: 3, MemoryMB: 64, Parallelism: 4,
	})
}

func snapshotUserKey(snap *store.Snapshot, masterPassword []byte) (*crypto.SymmetricKey, error) {
	masterKey, err := crypto.DeriveKeyFromPassword(masterPassword, snap.EffectiveKDFSalt(), snap.KDF)
	if err != nil {
		return nil, err
	}
	defer clear(masterKey[:])
	return crypto.DecryptUserKey(snap.ProtectedKey, masterKey)
}

func (s *Service) LocalUnlockStatus() (LocalUnlockStatus, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return LocalUnlockStatus{}, err
	}
	e := validLocalUnlock(snap)
	_, r, err := s.readEnrollment(snap, e)
	if errors.Is(err, keyring.ErrNotFound) {
		return LocalUnlockStatus{}, nil
	}
	if err != nil {
		return LocalUnlockStatus{}, err
	}
	if r.Attempts >= localUnlockAttempts {
		return LocalUnlockStatus{}, s.deleteEnrollment(snap, e)
	}
	return LocalUnlockStatus{Enabled: true, Persistent: e.Persistent}, nil
}

// Account IDs are server-local. Check ownership before replacing anything in this storage slot.
func (s *Service) previousSnapshot(snap *store.Snapshot) (*store.Snapshot, error) {
	prev, err := s.cfg.Store.LoadSnapshot(snap.AccountID)
	if err != nil && !errors.Is(err, store.ErrSnapshotNotFound) {
		return nil, err
	}
	if err == nil && prev == nil {
		return nil, store.ErrInvalidSnapshot
	}
	owner, err := s.signInServer(snap.AccountID)
	if err != nil {
		return nil, err
	}
	if prev != nil && (prev.SchemaVersion != store.CurrentSchemaVersion || prev.AccountID != snap.AccountID || (owner == "" && serverOrigin(prev.ServerURL) == "")) {
		return nil, store.ErrInvalidSnapshot
	}
	if owner == "" && prev != nil {
		owner = prev.ServerURL
	}
	if owner != "" && serverOrigin(owner) != serverOrigin(snap.ServerURL) {
		return nil, ErrDifferentAccount
	}
	return prev, nil
}

func (s *Service) retainLocalUnlock(snap, old *store.Snapshot, gen uint64) error {
	s.mu.RLock()
	fresh, current := s.snapshot == nil, s.sessionGen == gen
	s.mu.RUnlock()
	if !current {
		return ErrLocked
	}
	snap.LocalUnlock = nil
	if old == nil {
		if s.cfg.LocalUnlockStore != nil {
			return s.retireAccountEnrollment(snap)
		}
		return nil
	}
	if fresh || localUnlockBinding(old) != localUnlockBinding(snap) {
		return s.retireAccountEnrollment(old)
	}
	snap.LocalUnlock = validLocalUnlock(old)
	return nil
}

func (s *Service) saveLoginSnapshot(snap *store.Snapshot, gen uint64) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	prev, err := s.previousSnapshot(snap)
	if err != nil {
		return err
	}
	if err := s.retainLocalUnlock(snap, prev, gen); err != nil {
		return err
	}
	return s.cfg.Store.SaveSnapshot(snap)
}

func (s *Service) SetLocalUnlockPassword(ctx context.Context, masterPassword, password []byte, persistent bool) error {
	if err := ValidateLocalUnlockPassword(password); err != nil {
		return err
	}
	return s.configureLocalUnlock(ctx, masterPassword, password, persistent)
}

func (s *Service) DisableLocalUnlock(ctx context.Context, masterPassword []byte) error {
	return s.configureLocalUnlock(ctx, masterPassword, nil, false)
}

// The master password authorizes a snapshot change. A non-nil password
// also stages a new envelope in the keyring before publishing its ID.
func (s *Service) configureLocalUnlock(ctx context.Context, masterPassword, password []byte, persistent bool) error {
	gen := s.attemptFrom(ctx)
	s.mu.RLock()
	if s.status != StatusUnlocked || s.sessionGen != gen || s.snapshot == nil || s.userKey == nil {
		s.mu.RUnlock()
		return ErrLocked
	}
	snap := s.snapshot
	active := s.userKey.Bytes()
	s.mu.RUnlock()
	defer clear(active[:])

	verified, err := snapshotUserKey(snap, masterPassword)
	if err != nil {
		return err
	}
	raw := verified.Bytes()
	verified.Zero()
	defer clear(raw[:])
	matches := subtle.ConstantTimeCompare(raw[:], active[:]) == 1
	clear(active[:])
	if !matches {
		return ErrAccountChanged
	}
	var candidate *store.LocalUnlockEnrollment
	var record localUnlockRecord
	if password != nil {
		candidate = &store.LocalUnlockEnrollment{ID: rand.Text(), Persistent: persistent, Binding: localUnlockBinding(snap)}
		record, err = sealLocalUnlock(candidate, raw[:], password)
	}
	clear(raw[:])
	if err != nil {
		return err
	}
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	current := s.sessionGen == gen && s.snapshot == snap
	s.mu.RUnlock()
	if !current {
		return ErrLocked
	}
	if candidate != nil {
		ring, err := s.localUnlockStore(candidate)
		if err != nil {
			return err
		}
		if err = saveLocalUnlock(ring, enrollmentSlot(snap), &record); err != nil {
			return err
		}
	}
	// Never hold the session lock across an OS keyring prompt.
	if s.attemptGen() != gen {
		return errors.Join(ErrLocked, s.deleteEnrollment(snap, candidate))
	}
	if snap.LocalUnlock != nil && (candidate == nil || candidate.Persistent != snap.LocalUnlock.Persistent) {
		if err := s.deleteEnrollment(snap, snap.LocalUnlock); err != nil {
			return errors.Join(err, s.deleteEnrollment(snap, candidate))
		}
	}
	s.mu.Lock()
	if s.sessionGen != gen || s.snapshot != snap || s.status != StatusUnlocked {
		err = ErrLocked
	} else {
		updated := *snap
		updated.LocalUnlock = candidate
		if err = s.cfg.Store.SaveSnapshot(&updated); err == nil {
			s.snapshot = &updated
			s.snapSeq++
		}
	}
	s.mu.Unlock()
	if err != nil {
		return errors.Join(err, s.deleteEnrollment(snap, candidate))
	}
	return nil
}

func sealLocalUnlock(candidate *store.LocalUnlockEnrollment, raw, credential []byte) (localUnlockRecord, error) {
	record := localUnlockRecord{ID: candidate.ID, Version: localUnlockVersion, Salt: make([]byte, 32)}
	if _, err := rand.Read(record.Salt); err != nil {
		return record, err
	}
	key, err := record.deriveKey(credential)
	if err != nil {
		return record, err
	}
	defer clear(key[:])
	record.SealedKey, err = crypto.Seal(key, raw, localUnlockAD(candidate))
	return record, err
}

// Retire both slots: a restored snapshot may predate setup or describe a different mode.
func (s *Service) retireAccountEnrollment(snap *store.Snapshot) error {
	slot := enrollmentSlot(snap)
	s.sessionRing.Delete(localUnlockServiceName, slot)
	if s.cfg.LocalUnlockStore == nil {
		return nil
	}
	return s.deleteEnrollment(snap, &store.LocalUnlockEnrollment{Persistent: true})
}

func (s *Service) deleteEnrollment(snap *store.Snapshot, e *store.LocalUnlockEnrollment) error {
	if e == nil {
		return nil
	}
	ring, err := s.localUnlockStore(e)
	if err != nil {
		return err
	}
	err = ring.Delete(localUnlockServiceName, enrollmentSlot(snap))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Service) UnlockWithLocalCredential(ctx context.Context, credential []byte) error {
	gen := s.attemptFrom(ctx)
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return err
	}
	key, err := s.openLocalUnlock(snap, gen, credential)
	if err != nil {
		return err
	}
	defer key.Zero()
	return s.unlockSnapshot(key, gen, snap)
}

func (s *Service) openLocalUnlock(snap *store.Snapshot, gen uint64, credential []byte) (*crypto.SymmetricKey, error) {
	enrollment := validLocalUnlock(snap)
	// Serialize attempts and deletion. A sleep or lock can still revoke
	// the attempt while the KDF or keyring is busy.
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	current := s.status == StatusLocked && s.sessionGen == gen
	s.mu.RUnlock()
	if !current {
		return nil, ErrLocked
	}
	ring, record, err := s.readEnrollment(snap, enrollment)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrLocalUnlockUnavailable
	}
	if err != nil {
		return nil, err
	}
	if record.Attempts >= localUnlockAttempts {
		return nil, errors.Join(ErrLocalUnlockDisabled, s.deleteEnrollment(snap, enrollment))
	}
	// Reserve a guess before deriving the key: a crash must not refund it.
	record.Attempts++
	if err := saveLocalUnlock(ring, enrollmentSlot(snap), &record); err != nil {
		return nil, err
	}

	key, err := record.deriveKey(credential)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	raw, err := crypto.Open(key, record.SealedKey, localUnlockAD(enrollment))
	if errors.Is(err, crypto.ErrSealOpen) {
		if record.Attempts == localUnlockAttempts {
			return nil, errors.Join(ErrLocalUnlockDisabled, s.deleteEnrollment(snap, enrollment))
		}
		return nil, ErrLocalUnlockInvalid
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	record.Attempts = 0
	if err := saveLocalUnlock(ring, enrollmentSlot(snap), &record); err != nil {
		return nil, err
	}
	return crypto.SymmetricKeyFromBytes(raw)
}

func (s *Service) readEnrollment(snap *store.Snapshot, e *store.LocalUnlockEnrollment) (keyring.Store, localUnlockRecord, error) {
	var r localUnlockRecord
	if e == nil {
		return nil, r, keyring.ErrNotFound
	}
	ring, err := s.localUnlockStore(e)
	if err != nil {
		return nil, r, err
	}
	data, err := ring.Get(localUnlockServiceName, enrollmentSlot(snap))
	if err != nil {
		return nil, r, err
	}
	if json.Unmarshal(data, &r) != nil || r.Version != localUnlockVersion || len(r.Salt) != 32 || len(r.SealedKey) != 64+12+16 || r.Attempts < 0 {
		return nil, r, ErrLocalUnlockUnavailable
	}
	if r.ID != e.ID {
		return nil, r, keyring.ErrNotFound
	}
	return ring, r, nil
}

func saveLocalUnlock(ring keyring.Store, id string, record *localUnlockRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return ring.Set(localUnlockServiceName, id, data)
}

func (s *Service) localUnlockStore(e *store.LocalUnlockEnrollment) (keyring.Store, error) {
	if !e.Persistent {
		return s.sessionRing, nil
	}
	if s.cfg.LocalUnlockStore == nil {
		return nil, ErrLocalUnlockUnavailable
	}
	ring, err := s.cfg.LocalUnlockStore()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLocalUnlockUnavailable, err)
	}
	return ring, nil
}
