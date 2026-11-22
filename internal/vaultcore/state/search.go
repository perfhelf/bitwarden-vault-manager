package state

import (
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/txchen/govault/internal/vaultcore/api"
)

const fieldTypeHidden = 1

type scoredSummary struct {
	summary CipherSummary
	score   int
}

// SearchCiphers filters and ranks ciphers without network calls or external
// package cycles. Used directly by offline/demo/test services as well as Service.
func SearchCiphers(ciphers map[string]*Cipher, query string, filter SearchFilter) []CipherSummary {
	return SearchCiphersWith(ciphers, query, filter, nil, nil)
}

func SearchCiphersWith(ciphers map[string]*Cipher, query string, filter SearchFilter, isHidden func(*Cipher) bool, isReadOnly func(*Cipher) bool) []CipherSummary {
	q := strings.ToLower(strings.TrimSpace(query))
	var matches []scoredSummary

	for _, c := range ciphers {
		if c == nil {
			continue
		}
		hidden := c.HidePassword
		if isHidden != nil {
			hidden = hidden || isHidden(c)
		}
		if !matchesFilter(c, filter, hidden) {
			continue
		}
		summary := summarizeCipher(c)
		if isReadOnly != nil {
			summary.ReadOnly = isReadOnly(c)
		}
		if q == "" {
			matches = append(matches, scoredSummary{summary: summary, score: 0})
			continue
		}
		if score, ok := scoreCipher(c, summary, q); ok {
			matches = append(matches, scoredSummary{summary: summary, score: score})
		}
	}

	sortScoredSummaries(matches, q, filter.Sort)

	out := make([]CipherSummary, len(matches))
	for i, m := range matches {
		out[i] = m.summary
	}
	return out
}

func sortScoredSummaries(matches []scoredSummary, q string, sortMode SearchSort) {
	slices.SortFunc(matches, func(a, b scoredSummary) int {
		if q != "" && (sortMode == "" || sortMode == SortNameAsc) {
			if a.score != b.score {
				return b.score - a.score
			}
			return compareSummaryName(a.summary, b.summary)
		}
		switch sortMode {
		case SortNameDesc:
			if c := strings.Compare(strings.ToLower(b.summary.Name), strings.ToLower(a.summary.Name)); c != 0 {
				return c
			}
			return strings.Compare(a.summary.ID, b.summary.ID)
		case SortModifiedDesc:
			if c := compareModified(a.summary.RevisionDate, b.summary.RevisionDate, true); c != 0 {
				return c
			}
			return compareSummaryName(a.summary, b.summary)
		case SortModifiedAsc:
			if c := compareModified(a.summary.RevisionDate, b.summary.RevisionDate, false); c != 0 {
				return c
			}
			return compareSummaryName(a.summary, b.summary)
		default:
			return compareSummaryName(a.summary, b.summary)
		}
	})
}

func compareSummaryName(a, b CipherSummary) int {
	if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

func compareModified(a, b *time.Time, desc bool) int {
	aZero := a == nil || a.IsZero()
	bZero := b == nil || b.IsZero()
	if aZero != bZero {
		if aZero {
			return 1
		}
		return -1
	}
	if aZero {
		return 0
	}
	if a.Equal(*b) {
		return 0
	}
	if desc {
		if a.After(*b) {
			return -1
		}
		return 1
	}
	if a.Before(*b) {
		return -1
	}
	return 1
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
	for _, f := range c.Fields {
		check(f.Name, 4)
		if f.Type != fieldTypeHidden {
			check(f.Value, 3)
		}
	}
	if c.Card != nil {
		check(c.Card.CardholderName, 4)
		check(c.Card.Brand, 4)
		if last4 := cardLastFour(c.Card.Number); last4 != "" {
			check(last4, 4)
		}
	}
	if c.Identity != nil {
		for _, v := range []string{
			c.Identity.FirstName,
			c.Identity.MiddleName,
			c.Identity.LastName,
			c.Identity.Username,
			c.Identity.Company,
			c.Identity.Email,
			c.Identity.Phone,
			c.Identity.City,
			c.Identity.State,
			c.Identity.Country,
		} {
			check(v, 4)
		}
	}
	if c.SSHKey != nil {
		check(c.SSHKey.KeyFingerprint, 4)
		check(c.SSHKey.PublicKey, 2)
	}
	check(c.Notes, 2)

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
