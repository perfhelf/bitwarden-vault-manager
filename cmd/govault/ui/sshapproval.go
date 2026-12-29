package ui

import (
	"context"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type sshApproval struct {
	request sshagent.SignRequest
	result  chan bool
}

// confirmSSHSign runs on an agent connection's worker. Only the UI thread
// touches the pending prompt, and only one request can be shown at a time.
func (m *AppModel) confirmSSHSign(ctx context.Context, request sshagent.SignRequest) bool {
	prompt := &sshApproval{request: request, result: make(chan bool, 1)}
	m.Scope.Post(func() {
		prefs := m.Prefs.Get()
		status := m.Core.Status()
		if ctx.Err() != nil || !prefs.SSHAgentEnabled || m.sshApproval.Get() != nil {
			prompt.result <- false
			return
		}
		if request.Locked {
			if !prefs.SSHAgentFollowVault || status != state.StatusLocked ||
				m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || m.LockPassword.Get() != "" || m.ReSignIn.Get() {
				prompt.result <- false
				return
			}
		} else {
			if status != state.StatusUnlocked || m.LockState.Get() != state.StatusUnlocked {
				prompt.result <- false
				return
			}
			if prefs.SSHAgentFollowVault {
				prompt.result <- true
				return
			}
		}
		if request.Locked {
			m.LockAutoFired = false
		}
		m.sshApproval.Set(prompt)
		if m.Hooks.ShowSSHApproval != nil {
			m.Hooks.ShowSSHApproval()
		}
	})
	select {
	case approved := <-prompt.result:
		return approved && ctx.Err() == nil
	case <-ctx.Done():
		m.Scope.Post(func() {
			if m.sshApproval.Get() == prompt {
				if prompt.request.Locked {
					m.LockAutoFired = true
				}
				m.sshApproval.Set(nil)
			}
		})
		return false
	}
}

func (m *AppModel) finishSSHApproval(approved bool) {
	m.respondSSHApproval(m.sshApproval.Get(), approved)
}

func (m *AppModel) respondSSHApproval(prompt *sshApproval, approved bool) {
	if prompt != nil && prompt == m.sshApproval.Get() {
		if !approved && prompt.request.Locked {
			m.LockAutoFired = true
		}
		m.sshApproval.Set(nil)
		prompt.result <- approved
	}
}

func sshApprovalDialog(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.sshApproval.Get()
		if prompt == nil || prompt.request.Locked {
			return nil
		}
		return approvalDialogFor(cx, m, prompt)
	})
}

func approvalDialogFor(cx *core.Scope, m *AppModel, prompt *sshApproval) ui.Dialog {
	return ui.Dialog{
		TestID:      "ssh-sign-approval",
		Open:        func() bool { return true },
		Title:       locales.SshSignTitle(cx),
		Description: locales.SshSignDescription(cx),
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.respondSSHApproval(prompt, false)
			}
		},
		Children: []core.Node{
			core.Func(func(cx *core.Scope) core.Node {
				cx.OnKey("escape", func() { m.respondSSHApproval(prompt, false) })
				return nil
			}),
			core.Text{
				Class:    "text-[13px] font-medium text-gv-fg",
				MaxLines: 1,
				Content:  prompt.request.Comment,
			},
			core.Text{
				Class:   "text-[12px] text-gv-fg2",
				Content: prompt.request.Fingerprint,
			},
		},
		Footer: []core.Node{
			ui.Button{
				TestID:  "ssh-sign-deny",
				Text:    locales.SshSignDeny(cx),
				Variant: ui.ButtonSecondary,
				OnPress: func() { m.respondSSHApproval(prompt, false) },
			},
			ui.Button{
				TestID:  "ssh-sign-allow",
				Text:    locales.SshSignAllowOnce(cx),
				Variant: ui.ButtonPrimary,
				OnPress: func() { m.respondSSHApproval(prompt, true) },
			},
		},
	}
}

func sshUnlockNotice(m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.sshApproval.Get()
		if prompt == nil || !prompt.request.Locked {
			return nil
		}
		cx.OnKey("escape", func() { m.respondSSHApproval(prompt, false) })
		return core.View{
			TestID: "ssh-unlock-notice",
			Class:  "items-center gap-2",
			Children: []core.Node{
				core.Text{Class: "text-center text-[13px] font-medium text-gv-fg", Content: locales.SshUnlockTitle(cx)},
				core.Text{
					Class:   "text-center text-[12px] text-gv-fg2",
					Content: prompt.request.Fingerprint,
				},
				ui.Button{
					TestID:  "ssh-unlock-deny",
					Text:    locales.SshSignDeny(cx),
					Variant: ui.ButtonSecondary,
					OnPress: func() { m.respondSSHApproval(prompt, false) },
				},
			},
		}
	})
}
