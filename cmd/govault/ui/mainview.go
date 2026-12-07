package ui

import (
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/i18n"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func MainWindowView(cx *core.Scope, m *AppModel) core.Node {
	cx.SetTheme(GovaultTheme())
	if cx.Env().OS() == core.OSMacOS {
		desktop.SetTitleBar(cx, desktop.TitleBarHidden, titleBarHeight)
	}
	m.windowScope = cx
	window := cx.CurrentWindow()
	cx.Cleanup(func() {
		if m.windowScope == cx {
			m.finishSSHApproval(false)
			m.closeLocalUnlockSetup()
			m.windowScope = nil
		}
		if prompt := m.pendingBiometric; prompt != nil && prompt.window == window {
			prompt.cancel()
		}
	})
	bindMainWindowShortcuts(cx, m)

	// A new language builds the window again in it. What it shows lives in
	// the model, so nothing typed or open is lost.
	return core.Dynamic(func(cx *core.Scope) core.Node {
		i18n.Language(cx)
		return core.Func(func(cx *core.Scope) core.Node { return mainWindowContent(m) })
	})
}

func mainWindowContent(m *AppModel) core.Node {
	return core.View{
		TestID: "main-window-root",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				switch m.LockState.Get() {
				case state.StatusUnlocked:
					return UnlockedShellView(cx, m)
				case state.StatusLocked:
					if m.ReSignIn.Get() {
						return LoginView(cx, m)
					}
					return LockView(cx, m)
				default:
					return LoginView(cx, m)
				}
			}),
			profileImportDialog(m),
			whenUnlocked(m, func(*core.Scope) core.Node { return repromptDialog(m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return sshApprovalDialog(cx, m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return backupDialog(cx, m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return profileExportDialog(cx, m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return unreadableDetailDialog(cx, m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return toolFolderDialog(cx, m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return bulkDialog(cx, m) }),
			whenUnlocked(m, func(*core.Scope) core.Node { return folderDialog(m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return usernameGeneratorDialog(cx, m) }),
			whenUnlocked(m, func(*core.Scope) core.Node { return localUnlockDialog(m) }),
			whenUnlocked(m, func(cx *core.Scope) core.Node { return passwordGeneratorDialog(cx, m) }),
			ui.Toasts{
				Toaster:   m.Toaster,
				Placement: ui.ToastBottomEnd,
			},
		},
	}
}

func bindMainWindowShortcuts(cx *core.Scope, m *AppModel) {
	cx.OnKeyWith("mod+f", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() != state.StatusUnlocked {
			return
		}
		m.ResetIdleTimer()
		m.Route.Set(RouteVault)
		m.SearchRef.Focus()
	})
	cx.OnKeyWith("mod+[", core.KeyOptions{When: core.KeyAlways}, func() { m.GoBack(cx) })
	cx.OnKeyWith("mod+]", core.KeyOptions{When: core.KeyAlways}, func() { m.GoForward(cx) })
	cx.OnKeyWith("mod+n", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked && m.SyncState.Get() != SyncOffline {
			m.StartCreateCipher(cx)
		}
	})
	cx.OnKeyWith("mod+e", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked && m.Route.Get() == RouteVault && !m.EditMode.Get() && m.SyncState.Get() != SyncOffline {
			m.StartEditCipher(cx)
		}
	})
	cx.OnKeyWith("mod+s", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked && m.EditMode.Get() {
			m.SaveDraft(cx)
		}
	})
	cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked && m.EditMode.Get() {
			m.CancelEdit(cx)
		}
	})
	cx.OnKeyWith("mod+c", core.KeyOptions{When: core.KeyNotEditing}, func() {
		if m.LockState.Get() != state.StatusUnlocked || m.Route.Get() != RouteVault || m.EditMode.Get() {
			return
		}
		c := m.ActiveCipher.Get()
		if c == nil || c.Login == nil || c.Login.Password == "" || m.PasswordHidden(c) {
			return
		}
		m.GateReprompt(cx, c, RepromptCopyPassword, func() {
			m.CopySecretValue(locales.PasswordCopied(cx), c.Login.Password)
		})
	})
	cx.OnKeyWith("mod+shift+u", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() != state.StatusUnlocked || m.Route.Get() != RouteVault || m.EditMode.Get() {
			return
		}
		c := m.ActiveCipher.Get()
		if c != nil && c.Login != nil && c.Login.Username != "" {
			m.CopyPlainValue(locales.UsernameCopied(cx), c.Login.Username)
		}
	})
	cx.OnKeyWith("mod+shift+t", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() != state.StatusUnlocked || m.Route.Get() != RouteVault || m.EditMode.Get() {
			return
		}
		c := m.ActiveCipher.Get()
		if c == nil || c.Login == nil || strings.TrimSpace(c.Login.TOTP) == "" {
			return
		}
		m.GateReprompt(cx, c, RepromptCopyTOTP, func() {
			if code := m.TOTPCode.Get(); code != "" {
				m.CopySecretValue(locales.VerificationCodeCopied(cx), code)
			}
		})
	})
	cx.OnKeyWith("mod+l", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked {
			m.Lock()
		}
	})
	cx.OnKeyWith("mod+r", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked {
			m.SyncNow(false)
		}
	})
	cx.OnKeyWith("mod+,", core.KeyOptions{When: core.KeyAlways}, func() {
		if m.LockState.Get() == state.StatusUnlocked {
			m.GuardDirty(cx, func() { m.Route.Set(RouteSettings) })
		}
	})
	// The list moves its selection with the arrows, Shift and Cmd/Ctrl-A
	// itself; Esc and Delete act on what it holds.
	listKeys := func() bool {
		return m.LockState.Get() == state.StatusUnlocked && m.Route.Get() == RouteVault && !m.EditMode.Get()
	}
	cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyNotEditing}, func() {
		if m.LockState.Get() == state.StatusUnlocked && m.Route.Get() == RouteURLCheck && m.URLCheckSelectedCount() > 0 {
			m.ClearURLCheckSelection()
			return
		}
		if listKeys() && m.MultiSelected() {
			m.ClearSelection()
		}
	})
	for _, key := range []string{"backspace", "delete"} {
		cx.OnKeyWith(key, core.KeyOptions{When: core.KeyNotEditing}, func() {
			if listKeys() && m.ListSelection.Len() > 0 && m.listRef.HoldsFocus() {
				m.ConfirmTrashSelection()
			}
		})
	}
}

func repromptDialog(m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "reprompt-dialog",
		Open:   func() bool { return m.Reprompt.Get().Open },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseReprompt()
			}
		},
		OnConfirm: m.SubmitReprompt,
		Title:     locales.RepromptTitle(m.Scope),
		DescriptionFunc: func() string {
			return locales.RepromptPrompt(m.Scope, string(m.Reprompt.Get().Action))
		},
		Children: []core.Node{
			ui.Input{
				TestID:        "reprompt-password",
				OnBlur:        settleSecureInput,
				Placeholder:   locales.MasterPassword(m.Scope),
				Masked:        true,
				AutoFocus:     true,
				NoAutoCorrect: true,
				Value:         m.RepromptPW.Get,
				OnChange:      m.RepromptPW.Set,
				OnSubmit:      func(string) { m.SubmitReprompt() },
			},
			core.Show{
				When: func() bool { return m.RepromptError.Get() != "" },
				Then: func(cx *core.Scope) core.Node {
					return core.Text{
						Class:       "text-[12px] text-gv-danger",
						ContentFunc: m.RepromptError.Get,
					}
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				Text:    locales.Cancel(m.Scope),
				Variant: ui.ButtonSecondary,
				OnPress: m.CloseReprompt,
			},
			ui.Button{
				TestID:  "reprompt-confirm",
				Text:    locales.Verify(m.Scope),
				Variant: ui.ButtonPrimary,
				Busy:    m.RepromptBusy.Get,
				OnPress: m.SubmitReprompt,
			},
		},
	}
}

func backupDialog(cx *core.Scope, m *AppModel) core.Node {
	input := func(testID, placeholder string, value *core.Signal[string], autoFocus bool) core.Node {
		return ui.Input{
			TestID:        testID,
			OnBlur:        settleSecureInput,
			Placeholder:   placeholder,
			Masked:        true,
			AutoFocus:     autoFocus,
			NoAutoCorrect: true,
			Value:         value.Get,
			OnChange:      value.Set,
			OnSubmit:      func(string) { m.ConfirmBackupDialog(cx) },
		}
	}
	return ui.Dialog{
		TestID: "backup-dialog",
		Open:   func() bool { return m.BackupDialog.Get() != BackupNone },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseBackupDialog()
			}
		},
		OnConfirm: func() { m.ConfirmBackupDialog(cx) },
		TitleFunc: func() string {
			if m.BackupDialog.Get() == BackupImport {
				return locales.BackupPasswordTitle(cx)
			}
			return locales.ProtectBackupTitle(cx)
		},
		DescriptionFunc: func() string {
			if m.BackupDialog.Get() == BackupImport {
				return locales.BackupPasswordPrompt(cx)
			}
			return locales.ProtectBackupPrompt(cx)
		},
		Children: []core.Node{
			input("backup-password", locales.BackupPassword(cx), m.BackupPW, true),
			core.Show{
				When: func() bool { return m.BackupDialog.Get() == BackupExport },
				Then: func(cx *core.Scope) core.Node {
					return input("backup-password-confirm", locales.ConfirmPassword(cx), m.BackupPW2, false)
				},
			},
			core.Show{
				When: func() bool { return m.BackupError.Get() != "" },
				Then: func(cx *core.Scope) core.Node {
					return core.Text{TestID: "backup-error", Class: "text-[12px] text-gv-danger", ContentFunc: m.BackupError.Get}
				},
			},
		},
		Footer: []core.Node{
			ui.Button{Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, OnPress: m.CloseBackupDialog},
			core.Dynamic(func(cx *core.Scope) core.Node {
				text := locales.Export(cx)
				if m.BackupDialog.Get() == BackupImport {
					text = locales.Decrypt(cx)
				}
				return ui.Button{
					TestID:  "backup-confirm",
					Text:    text,
					Variant: ui.ButtonPrimary,
					Busy:    m.BackupBusy.Get,
					OnPress: func() { m.ConfirmBackupDialog(cx) },
				}
			}),
		},
	}
}

func folderDialog(m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "folder-dialog",
		Open:   func() bool { return m.FolderDialog.Get().Open },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.FolderError.Set("")
				m.FolderDialog.Set(FolderModal{})
			}
		},
		OnConfirm: m.SaveFolderModal,
		TitleFunc: func() string {
			if m.FolderDialog.Get().FolderID == "" {
				return locales.NewFolderTitle(m.Scope)
			}
			return locales.RenameFolderTitle(m.Scope)
		},
		Children: []core.Node{
			ui.Input{
				TestID:      "folder-name-input",
				Placeholder: locales.FolderName(m.Scope),
				AutoFocus:   true,
				Value:       func() string { return m.FolderDialog.Get().Name },
				OnChange: func(v string) {
					dlg := m.FolderDialog.Get()
					dlg.Name = v
					m.FolderDialog.Set(dlg)
				},
				OnSubmit: func(string) { m.SaveFolderModal() },
			},
			core.Show{
				When: func() bool { return m.FolderError.Get() != "" },
				Then: func(cx *core.Scope) core.Node {
					return core.Text{
						Class:       "text-[12px] text-gv-danger",
						ContentFunc: m.FolderError.Get,
					}
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				Text:    locales.Cancel(m.Scope),
				Variant: ui.ButtonSecondary,
				OnPress: func() {
					m.FolderError.Set("")
					m.FolderDialog.Set(FolderModal{})
				},
			},
			ui.Button{
				TestID:  "folder-save-btn",
				Text:    locales.Save(m.Scope),
				Variant: ui.ButtonPrimary,
				Busy:    m.FolderBusy.Get,
				OnPress: m.SaveFolderModal,
			},
		},
	}
}

// whenUnlocked mounts a vault dialog only while the vault is unlocked, so
// none of its contents outlive the session.
func whenUnlocked(m *AppModel, node func(cx *core.Scope) core.Node) core.Node {
	return core.Show{
		When: func() bool { return m.LockState.Get() == state.StatusUnlocked },
		Then: node,
	}
}
