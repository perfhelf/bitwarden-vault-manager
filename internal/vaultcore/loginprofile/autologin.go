package loginprofile

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/crypto"
)

const (
	autoLoginKeyFileName   = ".bwcred_autologin.key"
	autoLoginEnvPrefix     = "bwcred_autologin_"
	autoLoginEnvSuffix     = ".enc"
	autoLoginKeyLen        = 32
	autoLoginRecordVersion = 1
	autoLoginADPrefix      = "govault/bwcred-autologin/v1/"
)

var (
	// ErrAutoLoginNotFound reports that no saved .bwcred auto-login envelope
	// exists for the requested account.
	ErrAutoLoginNotFound = errors.New("loginprofile: auto-login record not found")
	// ErrAutoLoginCorrupt reports that the saved key or envelope is invalid,
	// tampered, symlinked, or bound to another account/server.
	ErrAutoLoginCorrupt = errors.New("loginprofile: invalid auto-login record")
)

// AutoLoginRecord stores credentials imported from a .bwcred key file inside
// an app-private AES-256-GCM encrypted envelope (0600, per-install random key).
// Plaintext credentials are never written to disk.
type AutoLoginRecord struct {
	Version      int    `json:"version"`
	AccountID    string `json:"accountId"`
	ServerURL    string `json:"serverUrl"`
	Email        string `json:"email"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Password     string `json:"password"`
}

// Clear wipes secret fields in memory best-effort.
func (r *AutoLoginRecord) Clear() {
	if r == nil {
		return
	}
	r.ClientSecret = ""
	r.Password = ""
}

// NormalizeAndValidate validates required fields on r and maps an empty
// ServerURL to DefaultBitwardenUSServerURL.
func (r *AutoLoginRecord) NormalizeAndValidate() error {
	if r == nil {
		return fmt.Errorf("%w: nil record", ErrAutoLoginCorrupt)
	}
	if r.Version == 0 {
		r.Version = autoLoginRecordVersion
	}
	if r.Version != autoLoginRecordVersion {
		return fmt.Errorf("%w: unsupported version %d", ErrAutoLoginCorrupt, r.Version)
	}
	r.AccountID = strings.TrimSpace(r.AccountID)
	r.Email = strings.TrimSpace(r.Email)
	r.ClientID = strings.TrimSpace(r.ClientID)
	r.ClientSecret = strings.TrimSpace(r.ClientSecret)
	if r.AccountID == "" || r.Email == "" || r.ClientID == "" || r.ClientSecret == "" || r.Password == "" {
		return fmt.Errorf("%w: required fields missing", ErrAutoLoginCorrupt)
	}
	server := strings.TrimRight(strings.TrimSpace(r.ServerURL), "/")
	if server == "" {
		r.ServerURL = DefaultBitwardenUSServerURL
		return nil
	}
	u, err := url.Parse(server)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid serverUrl", ErrAutoLoginCorrupt)
	}
	r.ServerURL = server
	return nil
}

// AutoLoginStore persists per-account .bwcred auto-login envelopes in the
// application data directory using a random 256-bit key file (Scheme B, 0600,
// zero OS keychain popups).
type AutoLoginStore struct {
	dir string
	mu  sync.Mutex
}

// NewAutoLoginStore creates a store backed by dir.
func NewAutoLoginStore(dir string) *AutoLoginStore {
	return &AutoLoginStore{dir: dir}
}

func (s *AutoLoginStore) keyPath() string {
	return filepath.Join(s.dir, autoLoginKeyFileName)
}

func (s *AutoLoginStore) envelopePath(accountID string) (string, error) {
	id := strings.TrimSpace(accountID)
	if id == "" {
		return "", fmt.Errorf("%w: empty account ID", ErrAutoLoginCorrupt)
	}
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(s.dir, autoLoginEnvPrefix+hex.EncodeToString(sum[:16])+autoLoginEnvSuffix), nil
}

func autoLoginAD(accountID string) []byte {
	return []byte(autoLoginADPrefix + strings.TrimSpace(accountID))
}

func sameOrigin(a, b string) bool {
	pa, errA := url.Parse(strings.TrimSpace(a))
	pb, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil || pa.Scheme == "" || pa.Host == "" || pb.Scheme == "" || pb.Host == "" {
		return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
	}
	normHost := func(u *url.URL) string {
		h := strings.ToLower(u.Host)
		if strings.EqualFold(u.Scheme, "https") {
			return strings.TrimSuffix(h, ":443")
		}
		if strings.EqualFold(u.Scheme, "http") {
			return strings.TrimSuffix(h, ":80")
		}
		return h
	}
	return strings.EqualFold(pa.Scheme, pb.Scheme) && normHost(pa) == normHost(pb)
}

func isRegularNoSymlink(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular file", ErrAutoLoginCorrupt)
	}
	return info, nil
}

func writePrivateAtomic(dir, targetPath, pattern string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *AutoLoginStore) loadOrCreateKey(create bool) ([autoLoginKeyLen]byte, error) {
	var key [autoLoginKeyLen]byte
	path := s.keyPath()
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return key, err
		}
		if !create {
			return key, ErrAutoLoginNotFound
		}
		if _, err := rand.Read(key[:]); err != nil {
			return key, err
		}
		if err := writePrivateAtomic(s.dir, path, ".bwcred-key-*.tmp", key[:]); err != nil {
			crypto.ZeroBytes(key[:])
			return key, err
		}
		return key, nil
	}
	if !info.Mode().IsRegular() || info.Size() != autoLoginKeyLen {
		return key, fmt.Errorf("%w: invalid key file", ErrAutoLoginCorrupt)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return key, err
	}
	defer crypto.ZeroBytes(raw)
	if len(raw) != autoLoginKeyLen {
		return key, fmt.Errorf("%w: invalid key length", ErrAutoLoginCorrupt)
	}
	copy(key[:], raw)
	return key, nil
}

// Has reports whether a key file and regular envelope file exist for accountID.
func (s *AutoLoginStore) Has(accountID string) bool {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return false
	}
	envPath, err := s.envelopePath(accountID)
	if err != nil {
		return false
	}
	kInfo, err := isRegularNoSymlink(s.keyPath())
	if err != nil || kInfo.Size() != autoLoginKeyLen {
		return false
	}
	eInfo, err := isRegularNoSymlink(envPath)
	return err == nil && eInfo.Size() > 0 && eInfo.Size() <= MaxFileSize
}

// Save seals rec into an account-scoped 0600 envelope file bound via AAD to rec.AccountID.
func (s *AutoLoginStore) Save(rec AutoLoginRecord) error {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return fmt.Errorf("%w: empty store directory", ErrAutoLoginCorrupt)
	}
	if err := rec.NormalizeAndValidate(); err != nil {
		return err
	}
	envPath, err := s.envelopePath(rec.AccountID)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key, err := s.loadOrCreateKey(true)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(key[:])

	plaintext, err := json.Marshal(&rec)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(plaintext)

	sealed, err := crypto.Seal(key, plaintext, autoLoginAD(rec.AccountID))
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(sealed)

	if len(sealed) > MaxFileSize {
		return ErrProfileTooLarge
	}
	return writePrivateAtomic(s.dir, envPath, ".bwcred-env-*.tmp", sealed)
}

// Load decrypts and validates the saved envelope for accountID. If expectedServerURL
// is non-empty, its scheme+host must match the stored record's server origin.
func (s *AutoLoginStore) Load(accountID, expectedServerURL string) (*AutoLoginRecord, error) {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return nil, ErrAutoLoginNotFound
	}
	envPath, err := s.envelopePath(accountID)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key, err := s.loadOrCreateKey(false)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(key[:])

	info, err := isRegularNoSymlink(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrAutoLoginNotFound
		}
		return nil, err
	}
	if info.Size() == 0 || info.Size() > MaxFileSize {
		return nil, fmt.Errorf("%w: invalid envelope size", ErrAutoLoginCorrupt)
	}
	sealed, err := os.ReadFile(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrAutoLoginNotFound
		}
		return nil, err
	}
	defer crypto.ZeroBytes(sealed)

	plaintext, err := crypto.Open(key, sealed, autoLoginAD(accountID))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrAutoLoginCorrupt)
	}
	defer crypto.ZeroBytes(plaintext)

	var rec AutoLoginRecord
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAutoLoginCorrupt, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data", ErrAutoLoginCorrupt)
	}
	if err := rec.NormalizeAndValidate(); err != nil {
		rec.Clear()
		return nil, err
	}
	if rec.AccountID != strings.TrimSpace(accountID) {
		rec.Clear()
		return nil, fmt.Errorf("%w: account mismatch", ErrAutoLoginCorrupt)
	}
	if exp := strings.TrimSpace(expectedServerURL); exp != "" && !sameOrigin(rec.ServerURL, exp) {
		rec.Clear()
		return nil, fmt.Errorf("%w: server origin mismatch", ErrAutoLoginCorrupt)
	}
	return &rec, nil
}

// Delete removes the saved envelope for accountID. Missing files are ignored.
func (s *AutoLoginStore) Delete(accountID string) error {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return nil
	}
	envPath, err := s.envelopePath(accountID)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(envPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
