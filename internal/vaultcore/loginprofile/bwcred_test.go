package loginprofile

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestDetectFileKind(t *testing.T) {
	if got := DetectFileKind(nil); got != FileKindUnknown {
		t.Fatalf("empty = %v, want FileKindUnknown", got)
	}
	if got := DetectFileKind([]byte("   \n\t  ")); got != FileKindUnknown {
		t.Fatalf("whitespace = %v, want FileKindUnknown", got)
	}
	if got := DetectFileKind([]byte("  {\"format\":\"govault-login-profile\"}")); got != FileKindGVProfile {
		t.Fatalf("json = %v, want FileKindGVProfile", got)
	}
	if got := DetectFileKind([]byte("YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=")); got != FileKindBWCred {
		t.Fatalf("base64 = %v, want FileKindBWCred", got)
	}
}

func TestBWCredEncryptDecryptRoundTrip_EmptyServerDefaultsToUS(t *testing.T) {
	in := BWCred{
		ServerURL:    "",
		Email:        "synthetic@example.com",
		ClientID:     "user.00000000-1111-2222-3333-444444444444",
		ClientSecret: "dummy-api-secret-xyz",
		Password:     "  synthetic master pass with spaces  ",
		CreatedAt:    "2026-12-07T00:00:00Z",
	}
	blob, err := EncryptBWCred(in)
	if err != nil {
		t.Fatalf("EncryptBWCred: %v", err)
	}
	if strings.Contains(string(blob), in.Email) || strings.Contains(string(blob), in.ClientSecret) || strings.Contains(string(blob), "synthetic") {
		t.Fatal("plaintext leaked into encrypted .bwcred blob")
	}
	if got := DetectFileKind(blob); got != FileKindBWCred {
		t.Fatalf("DetectFileKind(blob) = %v, want FileKindBWCred", got)
	}

	// Trailing newline / whitespace must be tolerated.
	withWhitespace := append([]byte("  \n"), append(blob, []byte("\r\n")...)...)
	got, err := DecryptBWCred(withWhitespace)
	if err != nil {
		t.Fatalf("DecryptBWCred: %v", err)
	}
	if got.ServerURL != DefaultBitwardenUSServerURL {
		t.Fatalf("ServerURL = %q, want %q", got.ServerURL, DefaultBitwardenUSServerURL)
	}
	if got.Email != in.Email || got.ClientID != in.ClientID || got.ClientSecret != in.ClientSecret || got.Password != in.Password || got.CreatedAt != in.CreatedAt {
		t.Fatalf("decrypted mismatch: got %+v, want %+v", got, in)
	}
}

func TestBWCredDecrypt_EUAndSelfHostedAndRawBinaryFallback(t *testing.T) {
	cases := []struct {
		name       string
		serverIn   string
		wantServer string
		rawBinary  bool
	}{
		{name: "eu", serverIn: "https://vault.bitwarden.eu/", wantServer: "https://vault.bitwarden.eu"},
		{name: "self-hosted", serverIn: "https://vault.example.internal:8443/", wantServer: "https://vault.example.internal:8443"},
		{name: "legacy-raw-binary", serverIn: "", wantServer: DefaultBitwardenUSServerURL, rawBinary: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b64, err := EncryptBWCred(BWCred{
				ServerURL:    tc.serverIn,
				Email:        "user@example.test",
				ClientID:     "user.synthetic-id",
				ClientSecret: "synthetic-secret",
				Password:     "",
			})
			if err != nil {
				t.Fatalf("EncryptBWCred: %v", err)
			}
			input := b64
			if tc.rawBinary {
				raw, err := base64.StdEncoding.DecodeString(string(b64))
				if err != nil {
					t.Fatal(err)
				}
				input = raw
			}
			got, err := DecryptBWCred(input)
			if err != nil {
				t.Fatalf("DecryptBWCred: %v", err)
			}
			if got.ServerURL != tc.wantServer {
				t.Fatalf("ServerURL = %q, want %q", got.ServerURL, tc.wantServer)
			}
			if got.Password != "" {
				t.Fatalf("expected empty password, got %q", got.Password)
			}
		})
	}
}

func TestBWCredDecrypt_RejectsTamperedOversizeInvalidPayloads(t *testing.T) {
	// Oversize file
	oversize := make([]byte, MaxFileSize+1)
	if _, err := DecryptBWCred(oversize); !errors.Is(err, ErrProfileTooLarge) {
		t.Fatalf("oversize = %v, want ErrProfileTooLarge", err)
	}

	// Empty / short / garbage
	for _, bad := range [][]byte{
		nil,
		[]byte("   "),
		[]byte("not-valid-base64!!!"),
		[]byte(base64.StdEncoding.EncodeToString(make([]byte, 10))),
	} {
		if _, err := DecryptBWCred(bad); !errors.Is(err, ErrInvalidBWCred) {
			t.Fatalf("bad input %q = %v, want ErrInvalidBWCred", string(bad), err)
		}
	}

	// Tampered ciphertext byte
	valid, err := EncryptBWCred(BWCred{
		Email:        "a@example.com",
		ClientID:     "user.1",
		ClientSecret: "sec-1",
		Password:     "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(string(valid))
	raw[len(raw)-1] ^= 0x01
	tampered := []byte(base64.StdEncoding.EncodeToString(raw))
	if _, err := DecryptBWCred(tampered); !errors.Is(err, ErrInvalidBWCred) {
		t.Fatalf("tampered = %v, want ErrInvalidBWCred", err)
	}

	// Valid encryption wrapping invalid JSON payloads (bad serverUrl, missing fields, unknown field)
	key := deriveBWCredKey()
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, bwcredIVLen)

	for _, payload := range []string{
		`{"clientId":"","clientSecret":"sec","email":"a@b.com","password":"pw","serverUrl":""}`,
		`{"clientId":"user.1","clientSecret":"","email":"a@b.com","password":"pw","serverUrl":""}`,
		`{"clientId":"user.1","clientSecret":"sec","email":"","password":"pw","serverUrl":""}`,
		`{"clientId":"user.1","clientSecret":"sec","email":"a@b.com","password":"pw","serverUrl":"javascript:alert(1)"}`,
		`{"clientId":"user.1","clientSecret":"sec","email":"a@b.com","password":"pw","serverUrl":"https://user:pass@vault.example.com"}`,
		`{"clientId":"user.1","clientSecret":"sec","email":"a@b.com","password":"pw","serverUrl":"","extra":true}`,
	} {
		ct := gcm.Seal(nil, iv, []byte(payload), nil)
		buf := append(append([]byte{}, iv...), ct...)
		enc := []byte(base64.StdEncoding.EncodeToString(buf))
		if _, err := DecryptBWCred(enc); !errors.Is(err, ErrInvalidBWCred) {
			t.Fatalf("payload %s decrypted unexpectedly: %v", payload, err)
		}
	}
}
