package state

import (
	"slices"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func summaryIDs(got []CipherSummary) []string {
	ids := make([]string, len(got))
	for i, s := range got {
		ids[i] = s.ID
	}
	return ids
}

func TestSearchCiphers_SortModes(t *testing.T) {
	tOld := time.Date(2025, 1, 10, 9, 0, 0, 0, time.UTC)
	tMid := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 2, 1, 18, 0, 0, 0, time.UTC)

	ciphers := map[string]*Cipher{
		"c-z":   {ID: "c-z", Type: api.CipherTypeLogin, Name: "Zeta", RevisionDate: &tOld, Login: &Login{Username: "dev"}},
		"c-a":   {ID: "c-a", Type: api.CipherTypeLogin, Name: "Alpha", RevisionDate: &tNew, Login: &Login{Username: "dev"}},
		"c-m":   {ID: "c-m", Type: api.CipherTypeLogin, Name: "Mid", RevisionDate: &tMid, Login: &Login{Username: "dev"}},
		"c-nil": {ID: "c-nil", Type: api.CipherTypeLogin, Name: "Beta", Login: &Login{Username: "dev"}},
	}

	if got := summaryIDs(SearchCiphers(ciphers, "", SearchFilter{Sort: SortNameAsc})); !slices.Equal(got, []string{"c-a", "c-nil", "c-m", "c-z"}) {
		t.Fatalf("SortNameAsc = %v", got)
	}
	if got := summaryIDs(SearchCiphers(ciphers, "", SearchFilter{Sort: SortNameDesc})); !slices.Equal(got, []string{"c-z", "c-m", "c-nil", "c-a"}) {
		t.Fatalf("SortNameDesc = %v", got)
	}
	if got := summaryIDs(SearchCiphers(ciphers, "", SearchFilter{Sort: SortModifiedDesc})); !slices.Equal(got, []string{"c-a", "c-m", "c-z", "c-nil"}) {
		t.Fatalf("SortModifiedDesc = %v", got)
	}
	if got := summaryIDs(SearchCiphers(ciphers, "", SearchFilter{Sort: SortModifiedAsc})); !slices.Equal(got, []string{"c-z", "c-m", "c-a", "c-nil"}) {
		t.Fatalf("SortModifiedAsc = %v", got)
	}

	// With non-empty query, SortModifiedDesc respects modified order across hits.
	if got := summaryIDs(SearchCiphers(ciphers, "dev", SearchFilter{Sort: SortModifiedDesc})); !slices.Equal(got, []string{"c-a", "c-m", "c-z", "c-nil"}) {
		t.Fatalf("query with SortModifiedDesc = %v", got)
	}
}

func TestSearchCiphers_QuickFiltersAndANDComposition(t *testing.T) {
	fID := "folder-1"
	ciphers := map[string]*Cipher{
		"c-pk-totp": {
			ID:       "c-pk-totp",
			Type:     api.CipherTypeLogin,
			Name:     "GitHub",
			FolderID: &fID,
			Login: &Login{
				Password:         "X9#vLm2!pQ7@zR4w&Kt6",
				TOTP:             "JBSWY3DPEHPK3PXP",
				URIs:             []LoginURI{{URI: "https://github.com"}},
				Fido2Credentials: []Fido2Credential{{RpID: "github.com"}},
			},
		},
		"c-pk-nofolder": {
			ID:   "c-pk-nofolder",
			Type: api.CipherTypeLogin,
			Name: "Passkey Only",
			Login: &Login{
				Fido2Credentials: []Fido2Credential{{RpID: "example.com"}},
			},
		},
		"c-http-weak": {
			ID:   "c-http-weak",
			Type: api.CipherTypeLogin,
			Name: "Legacy Router",
			Login: &Login{
				Password: "password",
				URIs:     []LoginURI{{URI: "http://router.example.com"}},
			},
		},
		"c-localhost-strong": {
			ID:       "c-localhost-strong",
			Type:     api.CipherTypeLogin,
			Name:     "Local Dev",
			FolderID: &fID,
			Login: &Login{
				Password: "M4$nB8*cV2^xZ9!qW5eR",
				URIs:     []LoginURI{{URI: "http://localhost:8080"}},
			},
		},
		"c-note": {
			ID:         "c-note",
			Type:       api.CipherTypeSecureNote,
			Name:       "Standalone Note",
			SecureNote: &SecureNote{},
		},
	}

	checks := []struct {
		quick []QuickFilter
		want  []string
	}{
		{[]QuickFilter{QuickHasPasskey}, []string{"c-pk-totp", "c-pk-nofolder"}},
		{[]QuickFilter{QuickHasTOTP}, []string{"c-pk-totp"}},
		{[]QuickFilter{QuickNoURL}, []string{"c-pk-nofolder"}},
		{[]QuickFilter{QuickNoFolder}, []string{"c-http-weak", "c-pk-nofolder", "c-note"}},
		{[]QuickFilter{QuickHTTP}, []string{"c-http-weak"}},
		{[]QuickFilter{QuickWeakPW}, []string{"c-http-weak"}},
		{[]QuickFilter{QuickEmptyPW}, []string{"c-pk-nofolder"}},
		{[]QuickFilter{QuickHasPasskey, QuickNoFolder}, []string{"c-pk-nofolder"}},
		{[]QuickFilter{QuickHTTP, QuickWeakPW}, []string{"c-http-weak"}},
		{[]QuickFilter{QuickHasPasskey, QuickHasTOTP, QuickNoFolder}, nil},
	}
	for _, tc := range checks {
		got := summaryIDs(SearchCiphers(ciphers, "", SearchFilter{Quick: tc.quick}))
		if !slices.Equal(got, tc.want) {
			t.Fatalf("Quick %v = %v, want %v", tc.quick, got, tc.want)
		}
	}

	// Verify HasPasskey summary field propagates.
	all := SearchCiphers(ciphers, "", SearchFilter{})
	for _, s := range all {
		wantPK := s.ID == "c-pk-totp" || s.ID == "c-pk-nofolder"
		if s.HasPasskey != wantPK {
			t.Fatalf("summary %s HasPasskey = %v, want %v", s.ID, s.HasPasskey, wantPK)
		}
	}
}

func TestSearchCiphers_HiddenPasswordOracleProtection(t *testing.T) {
	orgID := "org-1"
	ciphers := map[string]*Cipher{
		"hidden-weak": {
			ID:             "hidden-weak",
			Type:           api.CipherTypeLogin,
			Name:           "Hidden Weak",
			OrganizationID: &orgID,
			HidePassword:   true,
			Login:          &Login{Password: "1234"},
		},
		"hidden-empty": {
			ID:             "hidden-empty",
			Type:           api.CipherTypeLogin,
			Name:           "Hidden Empty",
			OrganizationID: &orgID,
			HidePassword:   true,
			Login:          &Login{Username: "svc"},
		},
		"col-hidden-weak": {
			ID:             "col-hidden-weak",
			Type:           api.CipherTypeLogin,
			Name:           "Collection Hidden",
			OrganizationID: &orgID,
			CollectionIDs:  []string{"col-secret"},
			Login:          &Login{Password: "password"},
		},
		"visible-weak": {
			ID:    "visible-weak",
			Type:  api.CipherTypeLogin,
			Name:  "Visible Weak",
			Login: &Login{Password: "1234"},
		},
	}

	svc := &Service{
		status:  StatusUnlocked,
		ciphers: ciphers,
		collections: map[string]Collection{
			"col-secret": {ID: "col-secret", OrganizationID: orgID, HidePasswords: true},
		},
	}

	if got := summaryIDs(svc.Search("", SearchFilter{Quick: []QuickFilter{QuickWeakPW}})); !slices.Equal(got, []string{"visible-weak"}) {
		t.Fatalf("QuickWeakPW leaked hidden items: %v", got)
	}
	if got := summaryIDs(svc.Search("", SearchFilter{Quick: []QuickFilter{QuickEmptyPW}})); len(got) != 0 {
		t.Fatalf("QuickEmptyPW leaked hidden item: %v", got)
	}
}

func TestSearchCiphers_ExpandedFieldsAndSecretExclusion(t *testing.T) {
	ciphers := map[string]*Cipher{
		"c-login": {
			ID:   "c-login",
			Type: api.CipherTypeLogin,
			Name: "Work Portal",
			Login: &Login{
				Username: "alice",
				Password: "top-secret-password-xyz",
				TOTP:     "JBSWY3DPEHPK3PXP",
			},
			Fields: []CustomField{
				{Name: "Environment", Value: "prod-us-east", Type: 0},
				{Name: "RecoveryPIN", Value: "secret-hidden-pin-991", Type: fieldTypeHidden},
			},
		},
		"c-card": {
			ID:   "c-card",
			Type: api.CipherTypeCard,
			Name: "Corporate Card",
			Card: &Card{
				CardholderName: "Alice Morgan",
				Brand:          "Mastercard",
				Number:         "5412 7512 3412 8899",
				Code:           "739",
			},
		},
		"c-ident": {
			ID:   "c-ident",
			Type: api.CipherTypeIdentity,
			Name: "Personal ID",
			Identity: &Identity{
				Company:        "Northwind",
				City:           "Reykjavik",
				Email:          "id@northwind.dev",
				SSN:            "999-00-1234",
				PassportNumber: "PASS-881122",
				LicenseNumber:  "DL-774455",
			},
		},
		"c-ssh": {
			ID:   "c-ssh",
			Type: api.CipherTypeSSHKey,
			Name: "Prod Bastion",
			SSHKey: &SSHKey{
				KeyFingerprint: "SHA256:abcdef12345",
				PublicKey:      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMatchKey",
				PrivateKey:     "PRIVATE-KEY-MATERIAL-DO-NOT-SEARCH",
			},
		},
	}

	mustHit := map[string]string{
		"Environment":  "c-login",
		"prod-us-east": "c-login",
		"RecoveryPIN":  "c-login",
		"8899":         "c-card",
		"Alice Morgan": "c-card",
		"Reykjavik":    "c-ident",
		"Northwind":    "c-ident",
		"AAAAC3NzaC":   "c-ssh",
		"abcdef12345":  "c-ssh",
	}
	for query, wantID := range mustHit {
		got := summaryIDs(SearchCiphers(ciphers, query, SearchFilter{}))
		if !slices.Contains(got, wantID) {
			t.Fatalf("query %q = %v, want %s included", query, got, wantID)
		}
	}

	mustNeverMatch := []string{
		"top-secret-password-xyz",
		"JBSWY3DPEHPK3PXP",
		"secret-hidden-pin-991",
		"54127512",
		"7512",
		"739",
		"999-00-1234",
		"PASS-881122",
		"DL-774455",
		"PRIVATE-KEY-MATERIAL-DO-NOT-SEARCH",
	}
	for _, secret := range mustNeverMatch {
		if got := SearchCiphers(ciphers, secret, SearchFilter{}); len(got) != 0 {
			t.Fatalf("secret query %q matched %v", secret, summaryIDs(got))
		}
	}
}
