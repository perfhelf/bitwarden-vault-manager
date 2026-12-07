package gen

import (
	"errors"
	"regexp"
	"testing"
)

func TestGenerateUsername(t *testing.T) {
	cases := []struct {
		name string
		opts UsernameOptions
		want *regexp.Regexp
	}{
		{"word", UsernameOptions{Type: UsernameWord}, regexp.MustCompile(`^[a-z-]+$`)},
		{"default type is word", UsernameOptions{}, regexp.MustCompile(`^[a-z-]+$`)},
		{"capitalized word with number", UsernameOptions{Type: UsernameWord, Capitalize: true, IncludeNumber: true}, regexp.MustCompile(`^[A-Z][a-z-]*[0-9]{4}$`)},
		{"plus email", UsernameOptions{Type: UsernamePlusEmail, Email: " jane.doe@example.com "}, regexp.MustCompile(`^jane\.doe\+[a-z0-9]{8}@example\.com$`)},
		{"catch-all", UsernameOptions{Type: UsernameCatchAll, Domain: "@example.org"}, regexp.MustCompile(`^[a-z0-9]{8}@example\.org$`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for range 20 {
				got, err := GenerateUsername(tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				if !tc.want.MatchString(got) {
					t.Fatalf("got %q, want match for %s", got, tc.want)
				}
			}
		})
	}
}

func TestGenerateUsernameRejectsMissingAddress(t *testing.T) {
	for _, opts := range []UsernameOptions{
		{Type: UsernamePlusEmail},
		{Type: UsernamePlusEmail, Email: "no-at-sign"},
		{Type: UsernamePlusEmail, Email: "@example.com"},
		{Type: UsernamePlusEmail, Email: "a@b@c"},
		{Type: UsernameCatchAll},
		{Type: UsernameCatchAll, Domain: "@"},
		{Type: UsernameCatchAll, Domain: "a@b"},
		{Type: UsernameCatchAll, Domain: "exa mple.com"},
		{Type: UsernameCatchAll, Domain: "https://example.com"},
		{Type: UsernameCatchAll, Domain: "example.com."},
		{Type: UsernameCatchAll, Domain: "example..com"},
		{Type: UsernamePlusEmail, Email: "ja ne@example.com"},
		{Type: UsernamePlusEmail, Email: "jane@example.com\nBcc: x@y"},
		{Type: "forwarded"},
	} {
		if _, err := GenerateUsername(opts); !errors.Is(err, ErrInvalidOptions) {
			t.Errorf("%+v: err = %v, want ErrInvalidOptions", opts, err)
		}
	}
}
