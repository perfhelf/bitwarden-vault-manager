package loginprofile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"golang.org/x/crypto/pbkdf2"
)

const (
	// DefaultBitwardenUSServerURL is the official Bitwarden US cloud vault URL
	// used when a .bwcred file leaves serverUrl empty.
	DefaultBitwardenUSServerURL = "https://vault.bitwarden.com"

	bwcredPBKDF2Password   = "BW-VaultManager-CredFile-v1"
	bwcredPBKDF2Salt       = "bw-credfile-salt-2026"
	bwcredPBKDF2Iterations = 100000
	bwcredKeyLen           = 32
	bwcredIVLen            = 12
	bwcredTagLen           = 16
	bwcredMinRawLen        = bwcredIVLen + bwcredTagLen
)

// ErrInvalidBWCred is returned when a .bwcred credential file cannot be
// decoded, decrypted, or validated.
var ErrInvalidBWCred = errors.New("loginprofile: invalid .bwcred credential file")

// FileKind identifies the login credential container format detected from raw bytes.
type FileKind int

const (
	FileKindUnknown FileKind = iota
	FileKindGVProfile
	FileKindBWCred
)

// DetectFileKind inspects raw credential file bytes to distinguish JSON
// .gvprofile containers from Base64/binary .bwcred credential files.
func DetectFileKind(data []byte) FileKind {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return FileKindUnknown
	}
	if trimmed[0] == '{' {
		return FileKindGVProfile
	}
	return FileKindBWCred
}

// BWCred holds API Key login credentials parsed from a .bwcred file compatible
// with archive/web-v1. Callers must clear secrets in UI state after login and
// never persist plaintext credentials to disk.
type BWCred struct {
	ServerURL    string
	Email        string
	ClientID     string
	ClientSecret string
	Password     string
	CreatedAt    string
}

type bwcredPayload struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Email        string `json:"email"`
	Password     string `json:"password"`
	ServerURL    string `json:"serverUrl"`
	CreatedAt    string `json:"createdAt,omitempty"`
}

// NormalizeAndValidate validates required fields on c and maps an empty
// ServerURL to DefaultBitwardenUSServerURL.
func (c *BWCred) NormalizeAndValidate() error {
	if c == nil {
		return fmt.Errorf("%w: nil credentials", ErrInvalidBWCred)
	}
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.ClientSecret = strings.TrimSpace(c.ClientSecret)
	c.Email = strings.TrimSpace(c.Email)
	c.CreatedAt = strings.TrimSpace(c.CreatedAt)
	if c.ClientID == "" || c.ClientSecret == "" || c.Email == "" {
		return fmt.Errorf("%w: clientId, clientSecret, and email are required", ErrInvalidBWCred)
	}
	server := strings.TrimRight(strings.TrimSpace(c.ServerURL), "/")
	if server == "" {
		c.ServerURL = DefaultBitwardenUSServerURL
		return nil
	}
	u, err := url.Parse(server)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid serverUrl", ErrInvalidBWCred)
	}
	c.ServerURL = server
	return nil
}

func deriveBWCredKey() [bwcredKeyLen]byte {
	var key [bwcredKeyLen]byte
	raw := pbkdf2.Key([]byte(bwcredPBKDF2Password), []byte(bwcredPBKDF2Salt), bwcredPBKDF2Iterations, bwcredKeyLen, sha256.New)
	copy(key[:], raw)
	crypto.ZeroBytes(raw)
	return key
}

// DecryptBWCred decodes and decrypts a .bwcred credential file (Base64-encoded
// UTF-8 text or legacy raw IV||ciphertext||tag binary) using PBKDF2-HMAC-SHA256
// and AES-256-GCM.
func DecryptBWCred(data []byte) (*BWCred, error) {
	if len(data) > MaxFileSize {
		return nil, ErrProfileTooLarge
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty file", ErrInvalidBWCred)
	}

	raw, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil {
		// Legacy fallback: raw binary IV(12B) || ciphertext || tag(16B).
		if len(data) < bwcredMinRawLen {
			return nil, fmt.Errorf("%w: invalid encoding", ErrInvalidBWCred)
		}
		raw = bytes.Clone(data)
	}
	defer crypto.ZeroBytes(raw)

	if len(raw) < bwcredMinRawLen {
		return nil, fmt.Errorf("%w: truncated payload", ErrInvalidBWCred)
	}

	key := deriveBWCredKey()
	defer crypto.ZeroBytes(key[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := raw[:bwcredIVLen]
	ciphertext := raw[bwcredIVLen:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrInvalidBWCred)
	}
	defer crypto.ZeroBytes(plaintext)

	var payload bwcredPayload
	dec := json.NewDecoder(bytes.NewReader(plaintext))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBWCred, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data", ErrInvalidBWCred)
	}

	cred := &BWCred{
		ServerURL:    payload.ServerURL,
		Email:        payload.Email,
		ClientID:     payload.ClientID,
		ClientSecret: payload.ClientSecret,
		Password:     payload.Password,
		CreatedAt:    payload.CreatedAt,
	}
	if err := cred.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return cred, nil
}

// EncryptBWCred encrypts cred into the Base64-encoded .bwcred wire format
// compatible with archive/web-v1.
func EncryptBWCred(cred BWCred) ([]byte, error) {
	rawServer := strings.TrimRight(strings.TrimSpace(cred.ServerURL), "/")
	if err := cred.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	payload := bwcredPayload{
		ClientID:     cred.ClientID,
		ClientSecret: cred.ClientSecret,
		Email:        cred.Email,
		Password:     cred.Password,
		ServerURL:    rawServer,
		CreatedAt:    cred.CreatedAt,
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(plaintext)

	var iv [bwcredIVLen]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return nil, err
	}
	key := deriveBWCredKey()
	defer crypto.ZeroBytes(key[:])

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, iv[:], plaintext, nil)
	combined := make([]byte, bwcredIVLen+len(sealed))
	copy(combined[:bwcredIVLen], iv[:])
	copy(combined[bwcredIVLen:], sealed)
	defer crypto.ZeroBytes(combined)
	defer crypto.ZeroBytes(sealed)

	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(combined)))
	base64.StdEncoding.Encode(encoded, combined)
	if len(encoded) > MaxFileSize {
		crypto.ZeroBytes(encoded)
		return nil, ErrProfileTooLarge
	}
	return encoded, nil
}
