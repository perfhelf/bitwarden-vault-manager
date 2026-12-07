package ui

import (
	"context"
	"errors"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type localUnlockUI struct {
	status    *core.Signal[state.LocalUnlockStatus]
	useMaster *core.Signal[bool]
	setup     *core.Signal[*localUnlockSetup]
	readID    uint64
	accountID string
}

type localUnlockSetup struct {
	persistent *core.Signal[bool]
	disable    bool
	master     *core.Signal[string]
	credential *core.Signal[string]
	confirm    *core.Signal[string]
	errorText  *core.Signal[string]
	busy       *core.Signal[bool]
}

func (m *AppModel) setupLocalUnlock() {
	if m.Hooks.LocalUnlock == nil {
		return
	}
	cx := m.Scope
	m.localUnlock = &localUnlockUI{
		status:    core.NewSignal(cx, state.LocalUnlockStatus{}),
		useMaster: core.NewSignal(cx, false),
		setup:     core.NewSignal[*localUnlockSetup](cx, nil),
	}
	accountID := core.NewMemo(cx, func() string { return m.Prefs.Get().AccountID })
	cx.Effect(func() {
		id := accountID.Get()
		status := m.LockState.Get()
		m.ReSignIn.Get()
		m.vaultRev.Get()
		cx.Untrack(func() {
			if id != m.localUnlock.accountID || status == state.StatusLoggedOut {
				m.localUnlock.accountID = id
				m.localUnlock.status.Set(state.LocalUnlockStatus{})
			}
			m.refreshLocalUnlock()
		})
	})
}

func (m *AppModel) refreshLocalUnlock() {
	local := m.localUnlock
	local.readID++
	id := local.readID
	if m.LockState.Get() == state.StatusLoggedOut {
		return
	}
	go func() {
		status, err := m.Hooks.LocalUnlock.LocalUnlockStatus()
		m.Scope.Post(func() {
			if id != local.readID || err != nil {
				return
			}
			// Once the user has started typing their master password, keep
			// that method selected even if the enrollment loads late.
			if !local.status.Get().Enabled && status.Enabled &&
				m.LockState.Get() == state.StatusLocked && m.LockPassword.Get() != "" {
				local.useMaster.Set(true)
			}
			local.status.Set(status)
		})
	}()
}

func (m *AppModel) localUnlockEnabled() bool {
	return m.localUnlock != nil && m.localUnlock.status.Get().Enabled
}

func (m *AppModel) usingLocalUnlock() bool {
	return m.localUnlockEnabled() && !m.localUnlock.useMaster.Get()
}

func (m *AppModel) resetLocalUnlockUI() {
	if m.localUnlock == nil {
		return
	}
	m.localUnlock.useMaster.Set(false)
	m.LockPassword.Set("")
	m.LockShowPW.Set(false)
	m.closeLocalUnlockSetup()
}

func (m *AppModel) switchLockCredential(master bool) {
	if m.LockBusy.Get() {
		return
	}
	m.LockPassword.Set("")
	m.LockError.Set("")
	m.LockShowPW.Set(false)
	m.localUnlock.useMaster.Set(master)
}

func (m *AppModel) unlockWithLocalCredential() {
	m.submitVaultUnlock(m.Hooks.LocalUnlock.UnlockWithLocalCredential, locales.LocalCredentialRequired(m.Scope), func(err error) string {
		switch {
		case errors.Is(err, state.ErrLocalUnlockInvalid):
			return locales.IncorrectLocalCredential(m.Scope)
		case errors.Is(err, state.ErrLocalUnlockDisabled):
			m.LockPassword.Set("")
			m.localUnlock.status.Set(state.LocalUnlockStatus{})
			return locales.LocalUnlockRetry(m.Scope)
		default:
			return locales.LocalUnlockFailed(m.Scope)
		}
	})
}

func (m *AppModel) openLocalUnlockSetup(disable bool) {
	cx := m.Scope
	m.localUnlock.setup.Set(&localUnlockSetup{
		persistent: core.NewSignal(cx, false),
		disable:    disable,
		master:     core.NewSignal(cx, ""),
		credential: core.NewSignal(cx, ""),
		confirm:    core.NewSignal(cx, ""),
		errorText:  core.NewSignal(cx, ""),
		busy:       core.NewSignal(cx, false),
	})
}

func (m *AppModel) closeLocalUnlockSetup() {
	if m.localUnlock == nil {
		return
	}
	if setup := m.localUnlock.setup.Get(); setup != nil {
		setup.master.Set("")
		setup.credential.Set("")
		setup.confirm.Set("")
		m.localUnlock.setup.Set(nil)
		m.ReleaseSecureInput()
	}
}

func (m *AppModel) saveLocalUnlockSetup(setup *localUnlockSetup) {
	if m.LockState.Get() != state.StatusUnlocked || setup.busy.Get() || m.localUnlock.setup.Get() != setup {
		return
	}
	cx := m.Scope
	master, credential := setup.master.Get(), setup.credential.Get()
	if master == "" {
		setup.errorText.Set(locales.MasterPasswordRequired(cx))
		return
	}
	if !setup.disable {
		if state.ValidateLocalUnlockPassword([]byte(credential)) != nil {
			setup.errorText.Set(locales.LocalUnlockPasswordRequirements(cx))
			return
		}
		if credential != setup.confirm.Get() {
			setup.errorText.Set(locales.LocalCredentialMismatch(cx))
			return
		}
	}
	setup.busy.Set(true)
	setup.errorText.Set("")
	m.ReleaseSecureInput()
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	persistent := setup.persistent.Get()
	masterBytes, credentialBytes := []byte(master), []byte(credential)
	go func() {
		var err error
		if setup.disable {
			err = m.Hooks.LocalUnlock.DisableLocalUnlock(ctx, masterBytes)
		} else {
			err = m.Hooks.LocalUnlock.SetLocalUnlockPassword(ctx, masterBytes, credentialBytes, persistent)
		}
		clear(masterBytes)
		clear(credentialBytes)
		cx.Post(func() {
			if err == nil {
				m.refreshLocalUnlock()
			}
			if m.localUnlock.setup.Get() != setup {
				return
			}
			if err == nil {
				m.closeLocalUnlockSetup()
				return
			}
			setup.busy.Set(false)
			if errors.Is(err, state.ErrLocalUnlockUnavailable) {
				setup.errorText.Set(locales.LocalUnlockCredentialStoreRequired(cx))
			} else {
				setup.errorText.Set(m.errorText(err))
			}
		})
	}()
}

func localUnlockSettingsRow(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		button := func(id, label string, disable bool) ui.Button {
			return ui.Button{TestID: id, Text: label, Variant: ui.ButtonSecondary, OnPress: func() { m.openLocalUnlockSetup(disable) }}
		}
		title := locales.LocalUnlock(cx)
		status := m.localUnlock.status.Get()
		if !status.Enabled {
			return settingsRow(title, locales.LocalUnlockDetail(cx), button("settings-local-unlock", locales.SetUpLocalUnlock(cx), false))
		}
		detail := locales.LocalSession(cx)
		if status.Persistent {
			detail = locales.LocalPersistent(cx)
		}
		return settingsRow(title, detail, core.View{Class: "flex-row gap-2", Children: []core.Node{
			button("settings-local-unlock-disable", locales.TurnOffLocalUnlock(cx), true),
			button("settings-local-unlock", locales.ChangeLocalUnlock(cx), false),
		}})
	})
}

func localUnlockDialog(m *AppModel) core.Node {
	if m.localUnlock == nil {
		return core.View{}
	}
	return core.Dynamic(func(cx *core.Scope) core.Node {
		setup := m.localUnlock.setup.Get()
		if setup == nil {
			return core.View{}
		}
		return localUnlockSetupDialog(cx, m, setup)
	})
}

func localUnlockSetupDialog(cx *core.Scope, m *AppModel, setup *localUnlockSetup) core.Node {
	confirm := func() { m.saveLocalUnlockSetup(setup) }
	cancel := func() {
		if !setup.busy.Get() {
			m.closeLocalUnlockSetup()
		}
	}
	field := func(testID, label string, value *core.Signal[string], submit func(string)) core.Node {
		return formField(label, ui.Input{
			TestID: testID, Label: label, Masked: true, NoAutoCorrect: true, OnBlur: settleSecureInput,
			Value: value.Get, OnChange: value.Set, Disabled: setup.busy.Get, OnSubmit: submit,
		})
	}
	fields := []core.Node{field("local-unlock-master", locales.MasterPassword(cx), setup.master, nil)}
	action, detail := locales.Save(cx), locales.LocalUnlockSetupDetail(cx)
	if setup.disable {
		action, detail = locales.TurnOffLocalUnlock(cx), locales.LocalUnlockDisableDetail(cx)
	} else {
		fields = append(fields,
			field("local-unlock-credential", locales.LocalUnlock(cx), setup.credential, nil),
			field("local-unlock-confirmation", locales.ConfirmLocalCredential(cx), setup.confirm, func(string) { confirm() }),
			ui.Checkbox{TestID: "local-unlock-persist", Text: locales.LocalPersistChoice(cx), Checked: setup.persistent.Get, OnChange: setup.persistent.Set, Disabled: setup.busy.Get},
			core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.LocalUnlockPasswordRequirements(cx)},
		)
	}
	fields = append(fields, core.Show{
		When: func() bool { return setup.errorText.Get() != "" },
		Then: func(*core.Scope) core.Node { return errorBanner("local-unlock-error", setup.errorText.Get) },
	})
	return ui.Dialog{
		TestID: "local-unlock-dialog",
		Open:   func() bool { return m.localUnlock.setup.Get() == setup },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				cancel()
			}
		},
		OnConfirm:   confirm,
		Title:       locales.LocalUnlock(cx),
		Description: detail,
		Children:    fields,
		Footer: []core.Node{
			ui.Button{Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, Disabled: setup.busy.Get, OnPress: cancel},
			ui.Button{TestID: "local-unlock-save", Text: action, Variant: ui.ButtonPrimary, Busy: setup.busy.Get, OnPress: confirm},
		},
	}
}
