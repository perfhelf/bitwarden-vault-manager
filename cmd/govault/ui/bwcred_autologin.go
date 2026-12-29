package ui

import (
	"bytes"
	"context"
	"errors"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// BWCredAutoLoginStore persists sealed credentials imported from a .bwcred key
// file so subsequent launches sign in automatically without exposing the master
// password prompt.
type BWCredAutoLoginStore interface {
	Has(accountID string) bool
	Save(rec loginprofile.AutoLoginRecord) error
	Load(accountID, serverURL string) (*loginprofile.AutoLoginRecord, error)
	Delete(accountID string) error
}

func (m *AppModel) autoLoginReady() bool {
	if m.Hooks.AutoLogin == nil || m.AddingAccount.Get() || m.ReSignIn.Get() {
		return false
	}
	id := m.Prefs.Get().AccountID
	return id != "" && m.Hooks.AutoLogin.Has(id)
}

func (m *AppModel) autoLoginReadyUntracked() bool {
	if m.Hooks.AutoLogin == nil || m.AddingAccount.GetUntracked() || m.ReSignIn.GetUntracked() {
		return false
	}
	id := m.Prefs.GetUntracked().AccountID
	return id != "" && m.Hooks.AutoLogin.Has(id)
}

func (m *AppModel) resetAutoLoginState() {
	m.autoLoginAttempted = false
	m.AutoLoginSuppressed.Set(false)
	m.AutoLoginError.Set("")
}

func autoLoginScreen(cx *core.Scope, m *AppModel) core.Node {
	return authScreen("autologin-screen", []core.Node{
		core.View{
			Class: "items-center gap-1 pb-1",
			Children: []core.Node{
				core.View{
					Class: "relative mb-2.5",
					Children: []core.Node{
						avatar(func() string { return m.Prefs.Get().Email }, 64),
						core.View{
							Class: "absolute -right-1 -bottom-1 w-[26px] h-[26px] rounded-full items-center justify-center bg-gv-accent border-[2.5px] border-gv-card",
							Children: []core.Node{
								icon(lucide.FileKey(), 12, "text-white"),
							},
						},
					},
				},
				core.Text{
					Class: "text-[18px] font-semibold text-gv-fg",
					ContentFunc: func() string {
						if m.AutoLoginSuppressed.Get() || m.AutoLoginError.Get() != "" {
							return locales.LockedTitle(cx)
						}
						return locales.AutoLoginTitle(cx)
					},
				},
				core.Text{
					MaxLines:    1,
					Class:       "text-[13px] text-gv-fg2",
					ContentFunc: func() string { return m.Prefs.Get().Email },
				},
				core.Text{
					MaxLines: 1,
					Class:    "text-[11.5px] text-gv-fg3",
					ContentFunc: func() string {
						if len(m.Accounts()) > 1 {
							return m.activeServerLabel()
						}
						return m.Prefs.Get().ServerURL
					},
				},
			},
		},
		core.Show{
			When: func() bool { return m.AutoLoginError.Get() != "" },
			Then: func(cx *core.Scope) core.Node { return errorBanner("autologin-error", m.AutoLoginError.Get) },
		},
		core.Dynamic(func(cx *core.Scope) core.Node {
			switch {
			case m.AutoLoginError.Get() != "":
				return ui.Button{
					TestID:  "autologin-retry",
					Text:    locales.AutoLoginRetry(cx),
					Icon:    lucide.RefreshCw,
					Variant: ui.ButtonPrimary,
					Size:    ui.SizeLarge,
					Busy:    m.LockBusy.Get,
					Style:   core.Style{Width: core.Pct(100)},
					OnPress: m.ResumeAutoLogin,
				}
			case m.AutoLoginSuppressed.Get():
				return ui.Button{
					TestID:  "autologin-resume",
					Text:    locales.AutoLoginResume(cx),
					Icon:    lucide.LockOpen,
					Variant: ui.ButtonPrimary,
					Size:    ui.SizeLarge,
					Busy:    m.LockBusy.Get,
					Style:   core.Style{Width: core.Pct(100)},
					OnPress: m.ResumeAutoLogin,
				}
			default:
				return core.View{
					TestID: "autologin-progress",
					Class:  "items-center py-1",
					Children: []core.Node{
						ui.Button{
							TestID:   "autologin-busy",
							Text:     locales.AutoLoginTitle(cx),
							Variant:  ui.ButtonPrimary,
							Size:     ui.SizeLarge,
							Busy:     func() bool { return true },
							Disabled: func() bool { return true },
							Style:    core.Style{Width: core.Pct(100)},
						},
					},
				}
			}
		}),
		core.View{
			Class: "items-center",
			Children: []core.Node{
				core.View{
					TestID:  "lock-logout",
					Role:    core.RoleButton,
					Label:   locales.LogOutOrSwitchAccountLabel(cx),
					Class:   "h-[24px] px-2 rounded-[6px] justify-center active:bg-gv-fill",
					OnPress: func(ev core.PressEvent) { logOutOrSwitchAccount(cx, m, ev.PagePosition) },
					Children: []core.Node{
						core.Text{Class: "text-[12px] font-medium text-gv-fg2", Content: locales.LogOutOrSwitchAccount(cx)},
					},
				},
			},
		},
	}, locales.AutoLoginFootnote(cx))
}

func (m *AppModel) ResumeAutoLogin() {
	if !m.autoLoginReady() || m.LockBusy.Get() {
		return
	}
	m.AutoLoginSuppressed.Set(false)
	m.AutoLoginError.Set("")
	m.autoLoginAttempted = true
	m.AutoLoginWithSavedKey(m.Scope)
}

func (m *AppModel) AutoLoginWithSavedKey(_ *core.Scope) {
	if m.LockBusy.Get() || m.Hooks.AutoLogin == nil {
		return
	}
	p := m.Prefs.Get()
	accountID := p.AccountID
	serverURL := p.ServerURL
	if accountID == "" {
		return
	}
	m.ReleaseSecureInput()
	m.LockBusy.Set(true)
	m.AutoLoginError.Set("")
	gen := m.LockGeneration()
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	store := m.Hooks.AutoLogin

	go func() {
		rec, err := store.Load(accountID, serverURL)
		if err != nil {
			m.Scope.Post(func() {
				if gen != m.LockGeneration() {
					return
				}
				m.LockBusy.Set(false)
				m.AutoLoginError.Set(locales.AutoLoginFailed(m.Scope, m.errorText(err)))
			})
			return
		}
		defer rec.Clear()

		pwBytes := []byte(rec.Password)
		defer crypto.ZeroBytes(pwBytes)

		usedAPIKey := false
		unlockPW := bytes.Clone(pwBytes)
		err = m.Core.UnlockWithPassword(ctx, unlockPW)
		crypto.ZeroBytes(unlockPW)
		if err != nil && !errors.Is(err, state.ErrLocked) && gen == m.LockGeneration() {
			acct := m.Core.Account()
			if trusted := m.Core.TrustedServerURL(accountID); trusted != "" {
				acct.ServerURL = trusted
			}
			if acct.ID == "" {
				acct.ID = accountID
			}
			if acct.ServerURL == "" {
				acct.ServerURL = rec.ServerURL
			}
			if acct.Email == "" {
				acct.Email = rec.Email
			}
			apiPW := bytes.Clone(pwBytes)
			apiErr := m.Core.LoginWithAPIKey(ctx, state.LoginAPIKeyRequest{
				ServerURL:      rec.ServerURL,
				ClientID:       rec.ClientID,
				ClientSecret:   rec.ClientSecret,
				Email:          rec.Email,
				MasterPassword: apiPW,
				SameAccount:    &acct,
			})
			crypto.ZeroBytes(apiPW)
			if apiErr == nil {
				usedAPIKey = true
				err = nil
			} else {
				err = apiErr
			}
		}

		resServer, resEmail := rec.ServerURL, rec.Email
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.LockBusy.Set(false)
			if err != nil {
				if errors.Is(err, state.ErrLocked) {
					return
				}
				m.AutoLoginError.Set(locales.AutoLoginFailed(m.Scope, m.errorText(err)))
				return
			}
			m.AutoLoginError.Set("")
			if usedAPIKey {
				m.finishLogin(resServer, resEmail)
				return
			}
			m.finishUnlock()
		})
	}()
}
