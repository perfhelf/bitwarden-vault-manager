package state

import (
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/txchen/govault/internal/vaultcore/api"
)

type scoredSummary struct {
	summary CipherSummary
	score   int
}

// SearchCiphers filters and ranks ciphers without network calls or external
// package cycles. Used directly by offline/demo/test services as well as Service.
func SearchCiphers(ciphers map[string]*Cipher, query string, filter SearchFilter) []CipherSummary {
	return searchCiphers(ciphers, query, filter, func(c *Cipher) bool { return c.HidePassword })
}

// searchCiphers lists the ciphers filter selects that match query. hidden
// reports an item whose passwords the user may not see, which search and
// password quick filters treat strictly so hidden passwords cannot be probed.
func searchCiphers(ciphers map[string]*Cipher, query string, filter SearchFilter, hidden func(*Cipher) bool) []CipherSummary {
	q := strings.ToLower(strings.TrimSpace(query))
	var matches []scoredSummary

	for _, c := range ciphers {
		if c == nil {
			continue
		}
		isHidden := c.HidePassword
		if hidden != nil {
			isHidden = isHidden || hidden(c)
		}
		if !matchesFilter(c, filter, isHidden) {
			continue
		}
		summary := summarizeCipher(c)
		if q == "" {
			matches = append(matches, scoredSummary{summary: summary, score: 0})
			continue
		}
		if score, ok := scoreCipher(c, summary, q); ok {
			matches = append(matches, scoredSummary{summary: summary, score: score})
		}
	}

	slices.SortFunc(matches, func(a, b scoredSummary) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(strings.ToLower(a.summary.Name), strings.ToLower(b.summary.Name))
	})

	out := make([]CipherSummary, len(matches))
	for i, m := range matches {
		out[i] = m.summary
	}
	return out
}

func matchesFilter(c *Cipher, filter SearchFilter, hidden bool) bool {
	if !matchesBaseFilter(c, filter) {
		return false
	}
	for _, qf := range filter.Quick {
		if !matchesQuickFilter(c, qf, hidden) {
			return false
		}
	}
	return true
}

func matchesBaseFilter(c *Cipher, filter SearchFilter) bool {
	isDeleted := c.DeletedDate != nil
	if filter.Category == FilterTrash {
		return isDeleted
	}
	if isDeleted {
		return false
	}
	isArchived := c.ArchivedDate != nil
	if filter.Category == FilterArchive {
		return isArchived
	}
	if isArchived {
		return false
	}

	if filter.Type != nil && c.Type != *filter.Type {
		return false
	}
	if filter.OrganizationID != "" && (c.OrganizationID == nil || *c.OrganizationID != filter.OrganizationID) {
		return false
	}
	if filter.CollectionID != "" && !slices.Contains(c.CollectionIDs, filter.CollectionID) {
		return false
	}
	if filter.FolderID != "" {
		return c.FolderID != nil && *c.FolderID == filter.FolderID
	}

	switch filter.Category {
	case FilterFavorites:
		return c.Favorite
	case FilterNoFolder:
		return c.FolderID == nil || *c.FolderID == ""
	default:
		return true
	}
}

func matchesQuickFilter(c *Cipher, qf QuickFilter, hidden bool) bool {
	switch qf {
	case QuickHasPasskey:
		return c.Type == api.CipherTypeLogin && c.Login != nil && len(c.Login.Fido2Credentials) > 0
	case QuickHasTOTP:
		return c.Type == api.CipherTypeLogin && c.Login != nil && strings.TrimSpace(c.Login.TOTP) != ""
	case QuickNoURL:
		if c.Type != api.CipherTypeLogin || c.Login == nil {
			return c.Type == api.CipherTypeLogin
		}
		for _, u := range c.Login.URIs {
			if strings.TrimSpace(u.URI) != "" {
				return false
			}
		}
		return true
	case QuickNoFolder:
		return c.FolderID == nil || *c.FolderID == ""
	case QuickHTTP:
		return c.Type == api.CipherTypeLogin && c.Login != nil && hasInsecureHTTPURI(c.Login.URIs)
	case QuickWeakPW:
		if hidden || c.Type != api.CipherTypeLogin || c.Login == nil {
			return false
		}
		pw := c.Login.Password
		if strings.TrimSpace(pw) == "" {
			return false
		}
		return isWeakPassword(pw)
	case QuickEmptyPW:
		if hidden || c.Type != api.CipherTypeLogin {
			return false
		}
		return c.Login == nil || strings.TrimSpace(c.Login.Password) == ""
	default:
		return false
	}
}

func hasInsecureHTTPURI(uris []LoginURI) bool {
	for _, u := range uris {
		raw := strings.TrimSpace(u.URI)
		if !strings.HasPrefix(strings.ToLower(raw), "http://") {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || isLocalHost(parsed.Hostname()) {
			continue
		}
		return true
	}
	return false
}

func isLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var searchCommonPasswords = map[string]bool{
	"password": true, "passw0rd": true, "qwerty": true, "qwertyuiop": true, "asdfgh": true, "asdfghjkl": true,
	"zxcvbnm": true, "letmein": true, "welcome": true, "admin": true, "administrator": true, "login": true,
	"iloveyou": true, "monkey": true, "dragon": true, "football": true, "baseball": true, "master": true,
	"sunshine": true, "princess": true, "shadow": true, "superman": true, "trustno": true, "starwars": true,
	"secret": true, "changeme": true, "default": true, "abc": true, "test": true, "guest": true, "root": true,
	"summer": true, "winter": true, "spring": true, "autumn": true, "hello": true, "freedom": true,
}

var searchLeet = strings.NewReplacer("@", "a", "4", "a", "0", "o", "1", "i", "3", "e", "$", "s", "5", "s", "7", "t")

func isWeakPassword(password string) bool {
	p := strings.ToLower(password)
	for _, candidate := range []string{p, searchLeet.Replace(p)} {
		if searchCommonPasswords[candidate] {
			return true
		}
		base := strings.TrimFunc(candidate, func(r rune) bool { return !unicode.IsLetter(r) })
		if base != "" && searchCommonPasswords[base] {
			return true
		}
	}
	runes := []rune(password)
	if len(runes) < 10 {
		return true
	}
	if pwPatternRun(runes)*2 >= len(runes) {
		return true
	}
	classes, bits := pwClassesAndEntropy(runes)
	if classes == 1 && bits < 66 {
		return true
	}
	return bits < 50
}

func pwPatternRun(runes []rune) int {
	if len(runes) == 0 {
		return 0
	}
	best, run, dir := 1, 1, 0
	for i := 1; i < len(runes); i++ {
		d := int(runes[i]) - int(runes[i-1])
		if d >= -1 && d <= 1 && (run == 1 || d == dir) {
			dir = d
			run++
		} else if d >= -1 && d <= 1 {
			dir, run = d, 2
		} else {
			run = 1
		}
		best = max(best, run)
	}
	return best
}

func pwClassesAndEntropy(runes []rune) (int, float64) {
	var lower, upper, digit, other bool
	distinct := map[rune]bool{}
	for _, r := range runes {
		distinct[r] = true
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes, pool := 0, 0
	if lower {
		classes++
		pool += 26
	}
	if upper {
		classes++
		pool += 26
	}
	if digit {
		classes++
		pool += 10
	}
	if other {
		classes++
		pool += 33
	}
	effective := min(float64(len(runes)), float64(len(distinct))*1.5)
	return classes, effective * math.Log2(float64(max(pool, 1)))
}

// fieldHidden is the custom field type whose value is sensitive and never searched.
const fieldHidden = 1

// scoreCipher matches q against non-secret fields only: item name, subtitle,
// websites, notes, non-hidden custom fields, card brand/holder/last-4 digits,
// non-secret identity fields, and SSH key fingerprint/public key.
//
// Security invariant: hidden custom field values, passwords, TOTP secrets,
// full card numbers, CVV/security codes, SSN/passport/license numbers,
// SSH private keys, and passkey key material are NEVER searched.
func scoreCipher(c *Cipher, summary CipherSummary, q string) (int, bool) {
	best := 0
	matched := false

	check := func(field string, weight int) {
		if field == "" {
			return
		}
		s := matchScore(strings.ToLower(field), q)
		if s > 0 {
			total := s * weight
			if !matched || total > best {
				best = total
				matched = true
			}
		}
	}

	check(summary.Name, 10)
	check(summary.Subtitle, 6)
	if c.Login != nil {
		for _, u := range c.Login.URIs {
			check(u.URI, 5)
		}
	}
	check(c.Notes, 2)
	for _, f := range c.Fields {
		check(f.Name, 3)
		if f.Type != fieldHidden {
			check(f.Value, 3)
		}
	}
	if k := c.Card; k != nil {
		check(k.Brand, 4)
		check(k.CardholderName, 4)
		if last4 := cardLastFour(k.Number); last4 != "" {
			check(last4, 4)
		}
	}
	if k := c.SSHKey; k != nil {
		check(k.KeyFingerprint, 4)
		check(k.PublicKey, 2)
	}
	if i := c.Identity; i != nil {
		check(strings.Join(strings.Fields(i.FirstName+" "+i.MiddleName+" "+i.LastName), " "), 5)
		for _, v := range []string{
			i.Title, i.Address1, i.Address2, i.Address3,
			i.City, i.State, i.PostalCode, i.Country,
			i.Company, i.Email, i.Phone, i.Username,
		} {
			check(v, 4)
		}
	}

	return best, matched
}

func cardLastFour(number string) string {
	var b strings.Builder
	for _, r := range number {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	digits := b.String()
	if len(digits) < 4 {
		return ""
	}
	return digits[len(digits)-4:]
}

func matchScore(haystack, needle string) int {
	if haystack == needle {
		return 100
	}
	if strings.HasPrefix(haystack, needle) {
		return 80
	}
	if strings.Contains(haystack, needle) {
		return 60
	}
	if isSubsequence(haystack, needle) {
		return 30
	}
	return 0
}

func isSubsequence(haystack, needle string) bool {
	hi := 0
	for ni := 0; ni < len(needle); ni++ {
		idx := strings.IndexByte(haystack[hi:], needle[ni])
		if idx < 0 {
			return false
		}
		hi += idx + 1
	}
	return true
}
