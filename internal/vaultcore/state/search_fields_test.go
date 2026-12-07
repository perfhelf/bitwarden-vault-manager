package state

import (
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func fieldVault() map[string]*Cipher {
	folder := "f-work"
	return map[string]*Cipher{
		"login": {ID: "login", Type: api.CipherTypeLogin, Name: "Router", FolderID: &folder, Reprompt: 1,
			Login: &Login{Username: "admin", Password: "router-password", TOTP: "JBSWY3DPEHPK3PXP",
				URIs:             []LoginURI{{URI: "http://router.example.com"}},
				Fido2Credentials: []Fido2Credential{{CredentialID: "cred", KeyValue: "passkey-key-material"}}},
			Fields: []CustomField{
				{Name: "region", Value: "eu-west-zone", Type: 0},
				{Name: "api token", Value: "tok-hidden-value", Type: fieldHidden},
			}},
		"weak": {ID: "weak", Type: api.CipherTypeLogin, Name: "Legacy",
			Login: &Login{Username: "legacy", Password: "password"}},
		"empty": {ID: "empty", Type: api.CipherTypeLogin, Name: "NoPass",
			Login: &Login{Username: "nopass", Password: ""}},
		"hidden-weak": {ID: "hidden-weak", Type: api.CipherTypeLogin, Name: "OrgHiddenWeak", HidePassword: true,
			Login: &Login{Username: "org", Password: "password"}},
		"hidden-empty": {ID: "hidden-empty", Type: api.CipherTypeLogin, Name: "OrgHiddenEmpty", HidePassword: true,
			Login: &Login{Username: "org2", Password: ""}},
		"card": {ID: "card", Type: api.CipherTypeCard, Name: "Travel card",
			Card: &Card{Brand: "Amex", Number: "378282246310005", Code: "7391", CardholderName: "Jo Traveller"}},
		"ssh": {ID: "ssh", Type: api.CipherTypeSSHKey, Name: "Deploy",
			SSHKey: &SSHKey{PrivateKey: "privkeymaterial", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI", KeyFingerprint: "SHA256:fpsearchable"}},
		"id": {ID: "id", Type: api.CipherTypeIdentity, Name: "Me",
			Identity: &Identity{FirstName: "Ada", LastName: "Lovelace", Company: "Analytical Engines", City: "Marylebone",
				SSN: "123-45-6789", PassportNumber: "P9876543", LicenseNumber: "L5551234"}},
	}
}

func found(ciphers map[string]*Cipher, query string) []string {
	var ids []string
	for _, s := range searchCiphers(ciphers, query, SearchFilter{}, func(c *Cipher) bool { return c.HidePassword }) {
		ids = append(ids, s.ID)
	}
	return ids
}

// Search matches non-secret fields only: never hidden custom field values,
// passwords, TOTP secrets, full card numbers, CVVs, SSN/passport/license
// numbers, SSH private keys, or passkey material.
func TestSearchMatchesItemFields(t *testing.T) {
	for q, want := range map[string]string{
		"eu-west-zone": "login", "api token": "login",
		"amex": "card", "jo traveller": "card", "0005": "card",
		"fpsearchable": "ssh", "aaaC3NzaC1lZDI1NTE5": "ssh",
		"analytical": "id", "marylebone": "id", "ada lovelace": "id",
	} {
		if got := found(fieldVault(), q); len(got) != 1 || got[0] != want {
			t.Errorf("search %q = %v, want [%s]", q, got, want)
		}
	}
	for _, secret := range []string{
		"router-password", "jbswy3dpehpk3pxp", "privkeymaterial", "passkey-key-material",
		"tok-hidden-value", "378282246310005", "7391",
		"123-45-6789", "p9876543", "l5551234",
	} {
		if got := found(fieldVault(), secret); len(got) != 0 {
			t.Errorf("search %q leaked secret and found %v", secret, got)
		}
	}
}

func TestSearchQuickFiltersAndHiddenPasswordGuard(t *testing.T) {
	v := fieldVault()
	run := func(qfs ...QuickFilter) []string {
		var ids []string
		for _, s := range searchCiphers(v, "", SearchFilter{Quick: qfs}, func(c *Cipher) bool { return c.HidePassword }) {
			ids = append(ids, s.ID)
		}
		return ids
	}

	if got := run(QuickHasPasskey); len(got) != 1 || got[0] != "login" {
		t.Fatalf("QuickHasPasskey = %v, want [login]", got)
	}
	if got := run(QuickHasTOTP); len(got) != 1 || got[0] != "login" {
		t.Fatalf("QuickHasTOTP = %v, want [login]", got)
	}
	if got := run(QuickHTTP); len(got) != 1 || got[0] != "login" {
		t.Fatalf("QuickHTTP = %v, want [login]", got)
	}
	if got := run(QuickWeakPW); len(got) != 1 || got[0] != "weak" {
		t.Fatalf("QuickWeakPW = %v, want [weak] (must exclude hidden-weak)", got)
	}
	if got := run(QuickEmptyPW); len(got) != 1 || got[0] != "empty" {
		t.Fatalf("QuickEmptyPW = %v, want [empty] (must exclude hidden-empty)", got)
	}
	if got := run(QuickHasPasskey, QuickHasTOTP, QuickHTTP); len(got) != 1 || got[0] != "login" {
		t.Fatalf("AND quick filters = %v, want [login]", got)
	}
	if got := run(QuickNoURL, QuickNoFolder, QuickWeakPW); len(got) != 1 || got[0] != "weak" {
		t.Fatalf("NoURL+NoFolder+WeakPW = %v, want [weak]", got)
	}
}
