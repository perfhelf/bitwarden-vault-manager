package ui

import (
	"context"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func LockView(cx *core.Scope, m *AppModel) core.Node {
	cx.Effect(func() {
		if m.autoLoginReady() {
			if m.MainWinVisible.Get() && !m.autoLoginAttempted && !m.AutoLoginSuppressed.Get() && m.AutoLoginError.Get() == "" && !m.LockBusy.Get() {
				m.autoLoginAttempted = true
				m.AutoLoginWithSavedKey(cx)
			}
			return
		}
		_ = m.sshApproval.Get()
		if m.MainWinVisible.Get() && !m.LockAutoFired && m.biometricUnlockReady() && m.Prefs.Get().AutoPromptBiometric {
			m.LockAutoFired = true
			m.UnlockWithBiometric(cx)
		}
	})
	if m.autoLoginReady() {
		return autoLoginScreen(cx, m)
	}
	return authScreen("lock-screen", []core.Node{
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
								icon(lucide.Lock(), 12, "text-white"),
							},
						},
					},
				},
				core.Text{Class: "text-[18px] font-semibold text-gv-fg", Content: locales.LockedTitle(cx)},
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
			When: func() bool { return m.Hooks.SessionKeyAvailable != nil && m.Prefs.Get().BiometricEnabled },
			Then: func(cx *core.Scope) core.Node {
				detail := locales.WindowsHelloDetail(cx)
				if m.Prefs.Get().PersistentHello {
					detail = locales.WindowsHelloPersistent(cx)
				}
				return core.Text{Class: "text-center text-[12px] text-gv-fg2", Content: detail}
			},
		},
		sshUnlockNotice(m),
		core.Dynamic(func(cx *core.Scope) core.Node { return lockCredentialForm(cx, m) }),
		core.Show{
			When: func() bool { return m.LockError.Get() != "" },
			Then: func(cx *core.Scope) core.Node { return errorBanner("lock-error", m.LockError.Get) },
		},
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
	}, locales.LockFootnote(cx))
}

// logOutOrSwitchAccount offers the account switcher and Log Out at the pointer, or
// logs out right away without an account switcher.
func logOutOrSwitchAccount(cx *core.Scope, m *AppModel, at core.Point) {
	items := m.AccountMenuItems()
	if items == nil {
		m.Logout(cx)
		return
	}
	items = append(items, desktop.MenuItem{Separator: true}, desktop.MenuItem{Label: locales.LogOut(cx), OnSelect: func() { m.Logout(cx) }})
	desktop.PopupMenu(cx, items, at, nil)
}

func lockCredentialForm(cx *core.Scope, m *AppModel) core.Node {
	enabled := m.localUnlockEnabled()
	useLocal := m.usingLocalUnlock()
	biometric := m.biometricUnlockReady()
	label := locales.MasterPassword(cx)
	placeholder := locales.MasterPasswordPlaceholder(cx)
	if useLocal {
		label = locales.LocalUnlock(cx)
		placeholder = label
	}
	submit := m.UnlockWithPassword
	if useLocal {
		submit = m.unlockWithLocalCredential
	}
	passwordInput := func(trailing ...core.Node) core.Node {
		return passwordField(cx, base.Input{
			TestID:        "lock-password",
			Ref:           &m.LockPasswordRef,
			Label:         label,
			Placeholder:   placeholder,
			AutoFocus:     !biometric || enabled,
			NoAutoCorrect: true,
			Value:         m.LockPassword.Get,
			OnChange:      m.LockPassword.Set,
			OnSubmit:      func(string) { submit() },
			Disabled:      m.LockBusy.Get,
		}, authFieldHeight, m.LockShowPW, "lock-toggle-pw", trailing...)
	}

	var fields []core.Node
	if biometric {
		separator := locales.OrUseMasterPassword(cx)
		if useLocal {
			separator = locales.OrUseLocalCredential(cx)
		}
		fields = append(fields,
			ui.Button{
				TestID:  "lock-biometric",
				Text:    locales.UnlockWith(cx, m.BiometricLabel()),
				Icon:    lucide.FingerprintPattern,
				Variant: ui.ButtonPrimary,
				Size:    ui.SizeLarge,
				Busy:    m.LockBusy.Get,
				Style:   core.Style{Width: core.Pct(100)},
				OnPress: func() { m.UnlockWithBiometric(cx) },
			},
			core.View{
				Class: "flex-row items-center gap-2.5",
				Children: []core.Node{
					core.View{Class: "flex-1 h-px bg-gv-line"},
					core.Text{Class: "text-[11px] text-gv-fg3", Content: separator},
					core.View{Class: "flex-1 h-px bg-gv-line"},
				},
			},
			passwordInput(ui.Button{
				TestID:   "lock-submit",
				Icon:     lucide.ArrowRight,
				Label:    locales.Unlock(cx),
				Variant:  ui.ButtonPrimary,
				Side:     authFieldHeight - 10,
				IconSize: 13,
				Busy:     m.LockBusy.Get,
				Style:    core.Style{CornerRadius: (authFieldHeight - 10) / 2},
				OnPress:  submit,
			}),
		)
	} else {
		fields = append(fields,
			formField(label, passwordInput()),
			ui.Button{
				TestID:  "lock-submit",
				Text:    locales.Unlock(cx),
				Variant: ui.ButtonPrimary,
				Size:    ui.SizeLarge,
				Busy:    m.LockBusy.Get,
				Style:   core.Style{Width: core.Pct(100)},
				OnPress: submit,
			},
		)
	}
	if enabled {
		switchTo := locales.UseLocalUnlockPassword(cx)
		if useLocal {
			switchTo = locales.UnlockWith(cx, locales.MasterPassword(cx))
		}
		fields = append(fields, ui.Button{
			TestID:   "lock-switch-method",
			Text:     switchTo,
			Variant:  ui.ButtonGhost,
			Size:     ui.SizeSmall,
			Style:    core.Style{Height: core.Pt(28), MinHeight: core.Pt(28)},
			Disabled: m.LockBusy.Get,
			OnPress:  func() { m.switchLockCredential(useLocal) },
		})
	}
	return core.View{Class: "gap-4", Children: fields}
}

func (m *AppModel) UnlockWithPassword() {
	m.submitVaultUnlock(m.Core.UnlockWithPassword, locales.MasterPasswordRequired(m.Scope), m.errorText)
}

func (m *AppModel) finishLogout(err error) {
	if m.Core.Status() == state.StatusLocked && err != nil {
		m.LockError.Set(m.errorText(err))
		m.ShowToast(ui.ToastWarning, locales.LogOut(m.Scope), m.errorText(err))
		return
	}
	if m.Core.Status() != state.StatusLoggedOut {
		return
	}
	if m.LockState.Get() != state.StatusLoggedOut {
		m.ServiceLeftUnlocked(state.StatusLoggedOut)
	}
	if err != nil {
		m.ShowToast(ui.ToastWarning, locales.LoggedOut(m.Scope), locales.LogOutSecretsLeft(m.Scope, m.errorText(err)))
	}
}

func (m *AppModel) submitVaultUnlock(unlock func(context.Context, []byte) error, required string, errorText func(error) string) {
	if m.LockBusy.Get() {
		return
	}
	password := m.LockPassword.Get()
	if password == "" {
		m.LockError.Set(required)
		return
	}
	m.ReleaseSecureInput()
	m.LockBusy.Set(true)
	m.LockError.Set("")
	pwBytes := []byte(password)
	gen := m.LockGeneration()
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())

	go func() {
		err := unlock(ctx, pwBytes)
		clear(pwBytes)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.LockBusy.Set(false)
			if err != nil {
				m.LockError.Set(errorText(err))
				m.LockPasswordRef.Focus()
				return
			}
			if m.Hooks.SessionKeyAvailable != nil && !m.Prefs.Get().PersistentHello && m.Prefs.Get().BiometricEnabled {
				_ = m.Core.EnableBiometricUnlock(m.Hooks.Secrets)
			}
			m.finishUnlock()
		})
	}()
}
