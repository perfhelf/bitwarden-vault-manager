package gen

import (
	"fmt"
	"strings"
	"unicode"
)

// UsernameType chooses how GenerateUsername makes a username.
type UsernameType string

const (
	// UsernameWord is a random word from the passphrase word list.
	UsernameWord UsernameType = "word"
	// UsernamePlusEmail is an email address with a random tag after a
	// plus sign in its local part, user+tag@example.com, delivered to
	// user@example.com by most providers.
	UsernamePlusEmail UsernameType = "plus"
	// UsernameCatchAll is a random address at a domain whose mail server
	// accepts every local part.
	UsernameCatchAll UsernameType = "catchall"
)

// usernameTagChars and usernameTagLength make the random part of an email
// username, as Bitwarden's generator does.
const (
	usernameTagChars  = "abcdefghijklmnopqrstuvwxyz0123456789"
	usernameTagLength = 8
)

type UsernameOptions struct {
	Type UsernameType
	// Capitalize and IncludeNumber shape a UsernameWord: the word's first
	// letter in upper case, and four random digits after it.
	Capitalize    bool
	IncludeNumber bool
	// Email is the address a UsernamePlusEmail tags.
	Email string
	// Domain is a UsernameCatchAll's domain, with or without a leading @.
	Domain string
}

func GenerateUsername(opts UsernameOptions) (string, error) {
	switch opts.Type {
	case UsernameWord, "":
		return randomWordUsername(opts.Capitalize, opts.IncludeNumber)
	case UsernamePlusEmail:
		local, domain, ok := strings.Cut(strings.TrimSpace(opts.Email), "@")
		if !ok || local == "" || !validDomain(domain) || hasSpace(local) {
			return "", fmt.Errorf("%w: plus-addressed username needs an email address", ErrInvalidOptions)
		}
		tag, err := randomString(usernameTagChars, usernameTagLength)
		if err != nil {
			return "", err
		}
		return local + "+" + tag + "@" + domain, nil
	case UsernameCatchAll:
		domain := strings.TrimPrefix(strings.TrimSpace(opts.Domain), "@")
		if !validDomain(domain) {
			return "", fmt.Errorf("%w: catch-all username needs a domain", ErrInvalidOptions)
		}
		tag, err := randomString(usernameTagChars, usernameTagLength)
		if err != nil {
			return "", err
		}
		return tag + "@" + domain, nil
	}
	return "", fmt.Errorf("%w: unknown username type %q", ErrInvalidOptions, opts.Type)
}

// KnownUsernameType reports whether GenerateUsername makes usernames of t.
func KnownUsernameType(t UsernameType) bool {
	switch t {
	case UsernameWord, UsernamePlusEmail, UsernameCatchAll:
		return true
	}
	return false
}

// validDomain accepts what can follow the @ of an address: no spaces or
// control characters, no second @ and nothing a URL would add.
func validDomain(d string) bool {
	return d != "" && !hasSpace(d) && !strings.ContainsAny(d, "@/\\?#:") && !strings.HasPrefix(d, ".") && !strings.HasSuffix(d, ".") && !strings.Contains(d, "..")
}

func hasSpace(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0
}

func randomWordUsername(capitalize, includeNumber bool) (string, error) {
	idx, err := randomInt(len(passphraseWords))
	if err != nil {
		return "", err
	}
	w := passphraseWords[idx]
	if capitalize {
		w = strings.ToUpper(w[:1]) + w[1:]
	}
	if includeNumber {
		digits, err := randomString(numbersAll, 4)
		if err != nil {
			return "", err
		}
		w += digits
	}
	return w, nil
}

func randomString(charset string, n int) (string, error) {
	out := make([]byte, n)
	for i := range out {
		ch, err := randomChar(charset)
		if err != nil {
			return "", err
		}
		out[i] = ch
	}
	return string(out), nil
}
