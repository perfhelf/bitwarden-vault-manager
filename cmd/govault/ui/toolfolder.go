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

func (m *AppModel) CloseToolFolderDialog() {
	m.ToolFolderDialog.Set(ToolFolderModal{})
}

func (m *AppModel) ConfirmToolFolderDialog() {
	modal := m.ToolFolderDialog.Get()
	if !modal.Open {
		return
	}
	target := m.ToolFolderTarget.Get()
	var folderID *string
	if target != "" {
		v := target
		folderID = &v
	}
	switch modal.Mode {
	case ToolFolderDedupMove:
		m.ExecuteDedupBatchMoveFolder(folderID)
	case ToolFolderURLCheckMove:
		m.ExecuteURLCheckBatchMoveFolder(folderID)
	default:
		m.CloseToolFolderDialog()
	}
}

func toolFolderDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "batch-folder-dialog",
		Open:   func() bool { return m.ToolFolderDialog.Get().Open },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseToolFolderDialog()
			}
		},
		OnConfirm: m.ConfirmToolFolderDialog,
		Title:     locales.ToolFolderDialogTitle(cx),
		DescriptionFunc: func() string {
			return locales.ToolFolderDialogDesc(m.Scope, m.ToolFolderDialog.Get().Count)
		},
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			opts := []ui.Option[string]{{Value: "", Label: locales.NoFolder(cx)}}
			for _, f := range m.Folders.Get() {
				opts = append(opts, ui.Option[string]{Value: f.ID, Label: f.Name})
			}
			return ui.Select[string]{
				TestID:   "batch-folder-select",
				Label:    locales.Folder(cx),
				Style:    core.Style{Width: core.Pct(100)},
				Options:  opts,
				Value:    m.ToolFolderTarget.Get,
				OnChange: m.ToolFolderTarget.Set,
			}
		})},
		Footer: []core.Node{
			ui.Button{
				TestID:  "batch-folder-cancel",
				Text:    locales.Cancel(cx),
				Variant: ui.ButtonSecondary,
				OnPress: m.CloseToolFolderDialog,
			},
			ui.Button{
				TestID:  "batch-folder-confirm",
				Text:    locales.Move(cx),
				Variant: ui.ButtonPrimary,
				OnPress: m.ConfirmToolFolderDialog,
			},
		},
	}
}

// bulkSoftDeleteCiphers soft-deletes each item to Trash (never hard-deletes).
// LocalCopyError is preserved so the caller can warn without pretending the
// server mutation failed.
func (m *AppModel) bulkSoftDeleteCiphers(ctx context.Context, ids []string) error {
	var localCopyErr error
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := m.Core.SoftDeleteCipher(ctx, id)
		var lc *state.LocalCopyError
		if errors.As(err, &lc) {
			if localCopyErr == nil {
				localCopyErr = err
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return localCopyErr
}
