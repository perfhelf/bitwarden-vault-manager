package ui

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// Accounts are the accounts with a vault on this device, nil without an
// account switcher.
func (m *AppModel) Accounts() []AccountSnapshotMeta {
	if m.Hooks.ListAccounts == nil || m.Hooks.SwitchAccount == nil {
		return nil
	}
	return m.savedAccounts.Get()
}

func (m *AppModel) refreshAccounts() {
	if m.Hooks.ListAccounts != nil {
		m.savedAccounts.Set(m.Hooks.ListAccounts())
	}
}

// Show the server for every account when there is more than one to choose from.
func (m *AppModel) accountItems() []desktop.MenuItem {
	accounts := m.Accounts()
	var servers map[string]string
	if len(accounts) > 1 {
		servers = m.serverLabels(accounts)
	}
	current := m.Prefs.Get().AccountID
	var items []desktop.MenuItem
	for _, a := range accounts {
		id := a.AccountID
		label := a.Email
		if server := servers[id]; server != "" {
			label = fmt.Sprintf("%s (%s)", a.Email, server)
		}
		symbol := lucide.Lock()
		if id == current && m.LockState.Get() == state.StatusUnlocked {
			symbol = lucide.LockOpen()
		}
		items = append(items, desktop.MenuItem{Label: label, Icon: core.MenuIcon{SVG: symbol}, Radio: true, Checked: id == current, OnSelect: func() { m.SwitchAccount(id) }})
	}
	return items
}

// Keep HTTPS explicit if another scheme uses the same displayed host and path.
func (m *AppModel) serverLabels(group []AccountSnapshotMeta) map[string]string {
	labels := make(map[string]string, len(group))
	nonHTTPS := make(map[string]bool)
	for _, a := range group {
		trusted := m.Core.TrustedServerURL(a.AccountID)
		if trusted == "" && a.ServerURL == "" {
			// The default US cloud is stored as an empty base URL.
			labels[a.AccountID] = "https://bitwarden.com"
			continue
		}
		for _, raw := range []string{trusted, a.ServerURL} {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || u.Scheme == "" {
				continue
			}
			host := strings.ToLower(u.Host)
			if u.Scheme == "https" {
				host = strings.TrimSuffix(host, ":443")
			} else if u.Scheme == "http" {
				host = strings.TrimSuffix(host, ":80")
			}
			base := host + strings.TrimSuffix(u.EscapedPath(), "/")
			labels[a.AccountID] = u.Scheme + "://" + base
			if u.Scheme != "https" {
				nonHTTPS[base] = true
			}
			break
		}
	}
	for id, label := range labels {
		if base, https := strings.CutPrefix(label, "https://"); https && !nonHTTPS[base] {
			short := base
			switch base {
			case "vault.bitwarden.com", "vault.bitwarden.eu":
				short = strings.TrimPrefix(base, "vault.")
			}
			if !nonHTTPS[short] {
				labels[id] = short
			}
		}
	}
	return labels
}

func (m *AppModel) activeServerLabel() string {
	p := m.Prefs.Get()
	accounts := m.Accounts()
	group := make([]AccountSnapshotMeta, 0, len(accounts))
	for _, a := range accounts {
		if a.AccountID == p.AccountID && p.ServerURL != "" {
			a.ServerURL = p.ServerURL
		}
		group = append(group, a)
	}
	return m.serverLabels(group)[p.AccountID]
}

// AccountMenuItems is the account switcher: every account, then Add
// Account. It is nil without an account switcher.
func (m *AppModel) AccountMenuItems() []desktop.MenuItem {
	items := m.accountItems()
	if items == nil {
		return nil
	}
	return append(items, desktop.MenuItem{Separator: true}, desktop.MenuItem{Label: locales.AddAccount(m.Scope), OnSelect: m.AddAccount})
}

// AddAccount locks the vault and shows the sign-in form for another
// account; Back to Unlock returns to this one.
func (m *AppModel) AddAccount() {
	if m.Hooks.SwitchAccount == nil {
		return
	}
	m.GuardDirty(m.navScope(), func() {
		m.signInViewGen++
		m.addFromAccountID = m.Prefs.Get().AccountID
		m.Lock()
		if m.Hooks.ClearSessionEnrollment != nil {
			m.Hooks.ClearSessionEnrollment()
		}
		if m.Hooks.ClearSessionKey != nil {
			m.helloChange++
			m.Hooks.ClearSessionKey()
		}
		m.resetAccountUI()
		m.clearAuthInputs()
		m.TwoFactor.Set(nil)
		m.NewDevice.Set(nil)
		m.ReSignIn.Set(true)
		m.AddingAccount.Set(true)
		m.ReSignInServer.Set("")
		m.LoginEmail.Set("")
		m.SetServerPreset(PresetUS)
		m.LoginError.Set("")
		m.Route.Set(RouteVault)
	})
}

// SwitchAccount locks the vault and shows the lock screen of accountID,
// another account with a vault on this device.
func (m *AppModel) SwitchAccount(accountID string) {
	if m.Hooks.SwitchAccount == nil {
		return
	}
	if accountID == m.Prefs.Get().AccountID && !m.ReSignIn.Get() {
		return
	}
	m.confirmDirty(m.navScope(), func() { m.switchToAccount(accountID) })
}

func (m *AppModel) resetAccountUI() {
	if p := m.pendingBiometric; p != nil {
		p.cancel()
	}
	m.SidebarFilter.Set(state.SearchFilter{Category: state.FilterAll})
	m.LoginShowPW.Set(false)
	m.LockShowPW.Set(false)
	m.TwoFactorNotice.Set("")
	m.LockError.Set("")
	m.SyncState.Set(SyncIdle)
	m.BiometricHardware.Set(false)
	m.LastSync.Set(time.Time{})
	m.LocalOnly.Set(false)
	m.CredentialsNotSaved.Set(false)
	m.resetFaviconMemory()
	m.finishSSHApproval(false)
	if m.Hooks.SSHAgent != nil {
		m.Hooks.SSHAgent.Clear()
	}
}

func (m *AppModel) switchToAccount(accountID string) {
	meta, err := m.Hooks.SwitchAccount(accountID)
	if err != nil {
		m.ShowToast(ui.ToastError, locales.SwitchAccountFailed(m.Scope), m.errorText(err))
		return
	}
	m.signInViewGen++
	m.RevokePending()
	m.clearUnlockedUI()
	m.clearAuthInputs()
	m.resetAccountUI()
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.LoginError.Set("")
	m.LockError.Set("")

	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.AccountID, p.Email, p.KDF = meta.AccountID, meta.Email, meta.KDF
		p.ServerURL = strings.TrimRight(m.Core.TrustedServerURL(meta.AccountID), "/")
		return p
	})
	m.LastSync.Set(meta.LastSyncAt)
	m.SyncState.Set(SyncIdle)
	m.LocalOnly.Set(false)
	m.CredentialsNotSaved.Set(false)
	m.resetAutoLoginState()
	m.LockState.Set(m.Core.Status())
	m.Route.Set(RouteVault)
}
