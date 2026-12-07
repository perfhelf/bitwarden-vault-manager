package ui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/urlcheck"
)

// URLCheckPhase tracks the opt-in website reachability scan lifecycle.
type URLCheckPhase int

const (
	URLCheckIdle URLCheckPhase = iota
	URLCheckScanning
	URLCheckDone
)

// StartURLCheck begins an opt-in website reachability scan for active Login
// items. It is bound to the current unlocked vault session and never starts
// automatically on login, unlock, or sync.
func (m *AppModel) StartURLCheck() {
	if m.LockState.Get() != state.StatusUnlocked || m.URLCheckPhase.Get() == URLCheckScanning {
		return
	}
	m.ResetIdleTimer()

	ctx, sessCancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()

	m.urlCheckMu.Lock()
	if m.urlCheckCancel != nil {
		m.urlCheckCancel()
	}
	m.urlCheckOp++
	op := m.urlCheckOp
	m.urlCheckCancel = sessCancel
	m.urlCheckMu.Unlock()

	ciphers := m.Core.AllCiphers()
	for _, c := range ciphers {
		c.ReadOnly = c.ReadOnly || m.CipherReadOnly(c)
	}

	var opts urlcheck.Options
	if m.urlCheckOpts != nil {
		opts = m.urlCheckOpts()
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = urlcheck.DefaultConcurrency
	}
	if opts.Timeout <= 0 {
		opts.Timeout = urlcheck.DefaultTimeout
	}
	opts.OnProgress = func(p urlcheck.Progress) {
		if m.LockGeneration() != gen {
			return
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.urlCheckMu.Lock()
			active := m.urlCheckOp == op
			m.urlCheckMu.Unlock()
			if !active || m.URLCheckPhase.Get() != URLCheckScanning {
				return
			}
			m.URLCheckProgress.Set(p)
		})
	}

	m.clearURLCheckSelection()
	m.URLCheckReport.Set(urlcheck.Report{})
	m.URLCheckProgress.Set(urlcheck.Progress{})
	m.URLCheckPhase.Set(URLCheckScanning)

	go func() {
		defer sessCancel()
		report := urlcheck.Scan(ctx, ciphers, opts)
		if m.LockGeneration() != gen {
			return
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.urlCheckMu.Lock()
			active := m.urlCheckOp == op
			if active {
				m.urlCheckCancel = nil
			}
			m.urlCheckMu.Unlock()
			if !active || m.URLCheckPhase.Get() != URLCheckScanning {
				return
			}
			if report.Canceled {
				m.URLCheckProgress.Set(urlcheck.Progress{})
				m.URLCheckReport.Set(urlcheck.Report{})
				m.URLCheckPhase.Set(URLCheckIdle)
				return
			}
			m.URLCheckReport.Set(report)
			m.URLCheckPhase.Set(URLCheckDone)
		})
	}()
}

// CancelURLCheck stops any active website scan and returns to the idle screen.
func (m *AppModel) CancelURLCheck() {
	m.ResetIdleTimer()
	m.cancelURLCheck()
	m.clearURLCheckSelection()
	m.URLCheckProgress.Set(urlcheck.Progress{})
	m.URLCheckReport.Set(urlcheck.Report{})
	m.URLCheckPhase.Set(URLCheckIdle)
}

func (m *AppModel) cancelURLCheck() {
	m.urlCheckMu.Lock()
	m.urlCheckOp++
	cancel := m.urlCheckCancel
	m.urlCheckCancel = nil
	m.urlCheckMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// clearURLCheck cancels any in-flight scan and wipes all cached results on
// lock, logout, or system sleep.
func (m *AppModel) clearURLCheck() {
	m.cancelURLCheck()
	m.URLCheckBusyID.Set("")
	m.URLCheckBatchBusy.Set(false)
	m.clearURLCheckSelection()
	m.URLCheckProgress.Set(urlcheck.Progress{})
	m.URLCheckReport.Set(urlcheck.Report{})
	m.URLCheckPhase.Set(URLCheckIdle)
}

func (m *AppModel) IsURLCheckSelected(id string) bool {
	sel := m.URLCheckSelectedIDs.Get()
	return sel != nil && sel[id]
}

func (m *AppModel) URLCheckSelectedCount() int {
	return len(m.URLCheckSelectedIDs.Get())
}

func (m *AppModel) SetURLCheckItemSelected(id string, selected bool) {
	if id == "" || m.LockState.Get() != state.StatusUnlocked || m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" {
		return
	}
	m.ResetIdleTimer()
	if selected {
		var found bool
		for _, it := range m.URLCheckReport.Get().Dead {
			if it.CipherID == id {
				if it.ReadOnly {
					return
				}
				found = true
				break
			}
		}
		if !found {
			return
		}
		if c, err := m.Core.GetCipher(id); err != nil || c.DeletedDate != nil || m.CipherReadOnly(c) {
			return
		}
	}
	cur := m.URLCheckSelectedIDs.Get()
	if (cur != nil && cur[id]) == selected {
		return
	}
	next := maps.Clone(cur)
	if next == nil {
		next = make(map[string]bool)
	}
	if selected {
		next[id] = true
	} else {
		delete(next, id)
	}
	if len(next) == 0 {
		next = nil
	}
	m.URLCheckSelectedIDs.Set(next)
}

func (m *AppModel) SelectAllURLCheck() {
	if m.LockState.Get() != state.StatusUnlocked || m.URLCheckPhase.Get() != URLCheckDone || m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" {
		return
	}
	m.ResetIdleTimer()
	next := make(map[string]bool)
	for _, it := range m.URLCheckReport.Get().Dead {
		if it.ReadOnly {
			continue
		}
		if c, err := m.Core.GetCipher(it.CipherID); err == nil && c.DeletedDate == nil && !m.CipherReadOnly(c) {
			next[it.CipherID] = true
		}
	}
	if len(next) == 0 {
		next = nil
	}
	m.URLCheckSelectedIDs.Set(next)
}

func (m *AppModel) ClearURLCheckSelection() {
	if m.URLCheckBatchBusy.Get() {
		return
	}
	m.ResetIdleTimer()
	m.clearURLCheckSelection()
}

func (m *AppModel) clearURLCheckSelection() {
	if len(m.URLCheckSelectedIDs.Get()) > 0 {
		m.URLCheckSelectedIDs.Set(nil)
	}
}

func (m *AppModel) selectedEditableURLCheckIDs() []string {
	sel := m.URLCheckSelectedIDs.Get()
	if len(sel) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(sel))
	var ids []string
	for _, it := range m.URLCheckReport.Get().Dead {
		if !sel[it.CipherID] || seen[it.CipherID] || it.ReadOnly {
			continue
		}
		seen[it.CipherID] = true
		if c, err := m.Core.GetCipher(it.CipherID); err == nil && c.DeletedDate == nil && !m.CipherReadOnly(c) {
			ids = append(ids, it.CipherID)
		}
	}
	return ids
}

func (m *AppModel) OpenURLCheckBatchMoveDialog() {
	if m.LockState.Get() != state.StatusUnlocked || m.URLCheckPhase.Get() != URLCheckDone ||
		m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" || !m.writesAllowed() {
		return
	}
	ids := m.selectedEditableURLCheckIDs()
	if len(ids) == 0 {
		return
	}
	m.ResetIdleTimer()
	m.ToolFolderTarget.Set("")
	m.ToolFolderDialog.Set(ToolFolderModal{Open: true, Mode: ToolFolderURLCheckMove, Count: len(ids)})
}

func (m *AppModel) ExecuteURLCheckBatchMoveFolder(folderID *string) {
	if m.LockState.Get() != state.StatusUnlocked || m.URLCheckBatchBusy.Get() || !m.writesAllowed() {
		return
	}
	ids := m.selectedEditableURLCheckIDs()
	if len(ids) == 0 {
		m.CloseToolFolderDialog()
		return
	}
	m.CloseToolFolderDialog()
	n := len(ids)
	m.runURLCheckBatchMutation(
		ids,
		false,
		false,
		locales.BulkMovedCount(m.Scope, n),
		locales.BulkMoveStopped(m.Scope),
		func(ctx context.Context) error {
			return m.Core.MoveCiphers(ctx, ids, folderID)
		},
	)
}

func (m *AppModel) ConfirmURLCheckBatchSoftDelete(cx *core.Scope) {
	if m.LockState.Get() != state.StatusUnlocked || m.URLCheckPhase.Get() != URLCheckDone ||
		m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" || !m.writesAllowed() {
		return
	}
	ids := m.selectedEditableURLCheckIDs()
	n := len(ids)
	if n == 0 {
		return
	}
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.BulkTrashTitle(cx, n),
		Message: locales.BulkTrashMessage(cx),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(cx), Role: core.AlertCancel},
			{Label: locales.MoveToTrash(cx), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 || m.LockState.Get() != state.StatusUnlocked {
			return
		}
		m.runURLCheckBatchMutation(
			ids,
			true,
			true,
			locales.BulkTrashedCount(m.Scope, n),
			locales.DeleteFailed(m.Scope),
			func(ctx context.Context) error {
				return m.bulkSoftDeleteCiphers(ctx, ids)
			},
		)
	})
}

func (m *AppModel) runURLCheckBatchMutation(
	ids []string,
	removeFromReport bool,
	clearActiveIfAffected bool,
	successTitle string,
	failTitle string,
	fn func(ctx context.Context) error,
) {
	if len(ids) == 0 || m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" || !m.writesAllowed() {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.ResetIdleTimer()
	m.URLCheckBatchBusy.Set(true)
	gen := m.LockGeneration()

	go func() {
		defer cancel()
		err := fn(ctx)
		if m.LockGeneration() != gen {
			return
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.URLCheckBatchBusy.Set(false)
			var lc *state.LocalCopyError
			localCopyFailed := errors.As(err, &lc)
			if err != nil && !localCopyFailed {
				m.RefreshVaultData()
				m.ShowToast(ui.ToastError, failTitle, m.errorText(err))
				return
			}
			if removeFromReport {
				m.removeURLCheckItems(ids)
			}
			if clearActiveIfAffected && slices.Contains(ids, m.SelectedID.Get()) {
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
			}
			m.clearURLCheckSelection()
			m.RefreshVaultData()
			if localCopyFailed {
				m.ShowLocalCopyWarning(successTitle)
				return
			}
			m.ShowToast(ui.ToastSuccess, successTitle, "")
		})
	}()
}

// OpenURLCheckItem jumps from a dead URL result row to the item in the Vault.
func (m *AppModel) OpenURLCheckItem(cx *core.Scope, id string) {
	m.GuardDirty(cx, func() {
		filter := state.SearchFilter{Category: state.FilterAll}
		if c, err := m.Core.GetCipher(id); err == nil && c.ArchivedDate != nil {
			filter = state.SearchFilter{Category: state.FilterArchive}
		}
		cx.Batch(func() {
			m.SearchQuery.Set("")
			m.SetSidebarFilter(filter)
			m.SelectCipher(cx, id)
		})
	})
}

// TrashURLCheckItem moves a dead Login item to Trash when online and writable.
func (m *AppModel) TrashURLCheckItem(id string) {
	if m.LockState.Get() != state.StatusUnlocked || !m.writesAllowed() ||
		m.URLCheckBusyID.Get() != "" || m.URLCheckBatchBusy.Get() {
		return
	}
	c, err := m.Core.GetCipher(id)
	if err != nil || c.DeletedDate != nil || m.CipherReadOnly(c) {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.ResetIdleTimer()
	gen := m.LockGeneration()
	m.URLCheckBusyID.Set(id)

	go func() {
		defer cancel()
		err := m.Core.SoftDeleteCipher(ctx, id)
		if m.LockGeneration() != gen {
			return
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.URLCheckBusyID.Set("")
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				m.ShowToast(ui.ToastError, locales.DeleteFailed(m.Scope), m.errorText(err))
				return
			}
			m.removeURLCheckItems([]string{id})
			if m.SelectedID.Get() == id {
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
			}
			m.RefreshVaultData()
			if lc != nil {
				m.ShowLocalCopyWarning(locales.MovedToTrash(m.Scope))
				return
			}
			m.ShowToast(ui.ToastInfo, locales.MovedToTrash(m.Scope), "")
		})
	}()
}

func (m *AppModel) removeURLCheckItems(ids []string) {
	if len(ids) == 0 {
		return
	}
	remove := make(map[string]bool, len(ids))
	for _, id := range ids {
		remove[id] = true
	}
	if cur := m.URLCheckSelectedIDs.Get(); len(cur) > 0 {
		next := maps.Clone(cur)
		for id := range remove {
			delete(next, id)
		}
		if len(next) == 0 {
			next = nil
		}
		m.URLCheckSelectedIDs.Set(next)
	}
	r := m.URLCheckReport.Get()
	if len(r.Dead) == 0 {
		return
	}
	filtered := make([]urlcheck.DeadItem, 0, len(r.Dead))
	for _, it := range r.Dead {
		if !remove[it.CipherID] {
			filtered = append(filtered, it)
		}
	}
	r.Dead = filtered
	m.URLCheckReport.Set(r)
}

func urlCheckReasonText(cx *core.Scope, it urlcheck.DeadItem) string {
	switch it.Reason {
	case urlcheck.ReasonDNSNotFound:
		return locales.UrlCheckReasonDns(cx)
	case urlcheck.ReasonRefused:
		return locales.UrlCheckReasonRefused(cx)
	case urlcheck.ReasonTimeout:
		return locales.UrlCheckReasonTimeout(cx)
	case urlcheck.ReasonTLSError:
		return locales.UrlCheckReasonTls(cx)
	case urlcheck.ReasonInvalidURL:
		return locales.UrlCheckReasonInvalid(cx)
	case urlcheck.ReasonNotFound, urlcheck.ReasonServerError:
		if it.StatusCode > 0 {
			return locales.UrlCheckReasonHttp(cx, it.StatusCode)
		}
		return locales.UrlCheckReasonUnreachable(cx)
	default:
		return locales.UrlCheckReasonUnreachable(cx)
	}
}

func URLCheckView(cx *core.Scope, m *AppModel) core.Node {
	return core.Scroll{
		TestID: "urlcheck-view",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				phase := m.URLCheckPhase.Get()
				var blocks []core.Node

				blocks = append(blocks, card(core.View{
					TestID: "urlcheck-privacy-banner",
					Class:  "flex-row items-start gap-3 px-4 py-3.5",
					Children: []core.Node{
						icon(lucide.Shield(), 18, "text-gv-accent"),
						core.View{
							Class: "flex-1 gap-1",
							Children: []core.Node{
								core.Text{Class: "text-[14px] font-semibold text-gv-fg", Content: locales.UrlCheckTitle(cx)},
								core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.UrlCheckPrivacyNotice(cx)},
							},
						},
					},
				}))

				switch phase {
				case URLCheckIdle:
					blocks = append(blocks, core.View{
						Class: "items-start",
						Children: []core.Node{
							ui.Button{
								TestID:  "urlcheck-start",
								Text:    locales.UrlCheckStartScan(cx),
								Icon:    lucide.Globe,
								Variant: ui.ButtonPrimary,
								OnPress: m.StartURLCheck,
							},
						},
					})

				case URLCheckScanning:
					p := m.URLCheckProgress.Get()
					pct := float32(0)
					if p.Total > 0 {
						pct = float32(p.Checked) * 100 / float32(p.Total)
					}
					blocks = append(blocks, card(core.View{
						TestID: "urlcheck-progress",
						Class:  "gap-3 px-4 py-4",
						Children: []core.Node{
							core.View{
								Class: "flex-row items-center justify-between gap-2",
								Children: []core.Node{
									core.Text{Class: "text-[13px] font-medium text-gv-fg tabular-nums", Content: locales.UrlCheckScanningProgress(cx, p.Checked, p.Total)},
									ui.Button{
										TestID:  "urlcheck-cancel",
										Text:    locales.Cancel(cx),
										Variant: ui.ButtonSecondary,
										Size:    ui.SizeSmall,
										OnPress: m.CancelURLCheck,
									},
								},
							},
							core.View{
								Class: "h-[6px] rounded-full bg-gv-fill overflow-hidden",
								Children: []core.Node{
									core.View{
										Class: "h-full rounded-full bg-gv-accent",
										Style: core.Style{Width: core.Pct(pct)},
									},
								},
							},
						},
					}))

				case URLCheckDone:
					r := m.URLCheckReport.Get()
					statTile := func(testID, label string, count int, tint string) core.Node {
						return core.View{
							TestID: testID,
							Class:  "flex-1 gap-1 px-3 py-2.5 rounded-[10px] bg-gv-card border border-gv-line",
							Style:  core.Style{BorderCurve: core.BorderCurveContinuous},
							Children: []core.Node{
								core.Text{Class: "text-[20px] font-semibold tabular-nums " + tint, Content: fmt.Sprintf("%d", count)},
								core.Text{Class: "text-[11.5px] text-gv-fg2", Content: label},
							},
						}
					}
					reachable := r.CheckedTargets - (len(r.Dead) - r.InvalidCount)
					if reachable < 0 {
						reachable = 0
					}
					blocks = append(blocks,
						core.View{
							Class: "flex-row gap-2.5",
							Children: []core.Node{
								statTile("urlcheck-stat-checked", locales.UrlCheckStatScanned(cx), r.CheckedTargets, "text-gv-fg"),
								statTile("urlcheck-stat-ok", locales.UrlCheckStatOk(cx), reachable, "text-gv-success"),
								statTile("urlcheck-stat-dead", locales.UrlCheckStatDead(cx), len(r.Dead), "text-gv-danger"),
								statTile("urlcheck-stat-skipped", locales.UrlCheckStatSkipped(cx), r.SkippedWhitelisted+r.SkippedPrivate, "text-gv-fg3"),
							},
						},
						core.View{
							Class: "flex-row items-center justify-between gap-2",
							Children: []core.Node{
								ui.Button{
									TestID:   "urlcheck-rescan",
									Text:     locales.UrlCheckRescan(cx),
									Icon:     lucide.RefreshCw,
									Variant:  ui.ButtonSecondary,
									Size:     ui.SizeSmall,
									Disabled: func() bool { return m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" },
									OnPress:  m.StartURLCheck,
								},
								core.Show{
									When: func() bool { return len(r.Dead) > 0 },
									Then: func(cx *core.Scope) core.Node {
										selCount := m.URLCheckSelectedCount()
										busy := func() bool { return m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" }
										mutDisabled := func() bool { return busy() || !m.writesAllowed() || selCount == 0 }
										return core.View{
											TestID: "urlcheck-batch-bar",
											Class:  "flex-row items-center gap-1.5",
											Children: []core.Node{
												ui.Button{
													TestID:   "urlcheck-select-all",
													Text:     locales.UrlCheckSelectAll(cx),
													Variant:  ui.ButtonGhost,
													Size:     ui.SizeSmall,
													Disabled: busy,
													OnPress:  m.SelectAllURLCheck,
												},
												core.Show{
													When: func() bool { return selCount > 0 },
													Then: func(cx *core.Scope) core.Node {
														return ui.Button{
															TestID:   "urlcheck-clear-selection",
															Text:     locales.QuickFiltersClear(cx),
															Variant:  ui.ButtonGhost,
															Size:     ui.SizeSmall,
															Disabled: busy,
															OnPress:  m.ClearURLCheckSelection,
														}
													},
												},
												ui.Button{
													TestID:   "urlcheck-batch-move",
													Text:     locales.MoveToFolderMenu(cx),
													Icon:     lucide.FolderInput,
													Variant:  ui.ButtonSecondary,
													Size:     ui.SizeSmall,
													Disabled: mutDisabled,
													OnPress:  m.OpenURLCheckBatchMoveDialog,
												},
												ui.Button{
													TestID:   "urlcheck-batch-trash",
													Text:     locales.MoveToTrash(cx),
													Icon:     lucide.Trash,
													Variant:  ui.ButtonSecondary,
													Size:     ui.SizeSmall,
													Disabled: mutDisabled,
													OnPress:  func() { m.ConfirmURLCheckBatchSoftDelete(cx) },
												},
											},
										}
									},
								},
							},
						},
					)

					if len(r.Dead) == 0 {
						blocks = append(blocks, card(core.View{
							TestID: "urlcheck-all-ok",
							Class:  "flex-row items-center gap-3 px-4 py-4",
							Children: []core.Node{
								icon(lucide.CircleCheck(), 22, "text-gv-success"),
								core.View{
									Class: "flex-1 gap-[2px]",
									Children: []core.Node{
										core.Text{Class: "text-[14px] font-semibold text-gv-fg", Content: locales.UrlCheckAllReachableTitle(cx)},
										core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.UrlCheckAllReachableDesc(cx)},
									},
								},
							},
						}))
					} else {
						rows := make([]core.Node, 0, len(r.Dead))
						for _, dead := range r.Dead {
							it := dead
							title := strings.TrimSpace(it.Name)
							if title == "" {
								title = locales.HealthMissingName(cx)
							}
							sub := it.TargetURL
							if sub == "" {
								sub = it.Domain
							}
							if it.Username != "" {
								sub = it.Username + " · " + sub
							}
							reason := urlCheckReasonText(cx, it)
							rowDisabled := func() bool {
								return it.ReadOnly || !m.writesAllowed() || m.URLCheckBatchBusy.Get() || (m.URLCheckBusyID.Get() != "" && m.URLCheckBusyID.Get() != it.CipherID)
							}
							rows = append(rows, core.View{
								TestID: "urlcheck-dead-item-" + it.CipherID,
								Class:  "flex-row items-center gap-3 ps-3.5 pe-3 py-2.5 min-h-[54px]",
								Children: []core.Node{
									ui.Checkbox{
										TestID:   "urlcheck-check-" + it.CipherID,
										Label:    title,
										Checked:  func() bool { return m.IsURLCheckSelected(it.CipherID) },
										Disabled: func() bool { return it.ReadOnly || m.URLCheckBatchBusy.Get() || m.URLCheckBusyID.Get() != "" },
										OnChange: func(on bool) { m.SetURLCheckItemSelected(it.CipherID, on) },
									},
									itemEmblem(title, api.CipherTypeLogin, "", 28),
									core.View{
										Class: "flex-1 gap-[2px] overflow-hidden",
										Children: []core.Node{
											core.View{
												Class: "flex-row items-center gap-1.5",
												Children: []core.Node{
													core.Text{MaxLines: 1, Class: "text-[13.5px] font-medium text-gv-fg", Content: title},
													core.Show{
														When: func() bool { return it.ReadOnly },
														Then: func(cx *core.Scope) core.Node {
															return ui.Badge{Text: locales.UrlCheckReadOnlyBadge(cx), Variant: ui.BadgeNeutral}
														},
													},
												},
											},
											core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-fg3", Content: sub},
											core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-danger", Content: reason},
										},
									},
									core.View{
										Class: "flex-row items-center gap-1.5 shrink-0",
										Children: []core.Node{
											ui.Button{
												TestID:  "urlcheck-open-" + it.CipherID,
												Text:    locales.HealthUnreadableOpenBtn(cx),
												Variant: ui.ButtonGhost,
												Size:    ui.SizeSmall,
												OnPress: func() { m.OpenURLCheckItem(cx, it.CipherID) },
											},
											ui.Button{
												TestID:   "urlcheck-trash-" + it.CipherID,
												Text:     locales.MoveToTrash(cx),
												Variant:  ui.ButtonSecondary,
												Size:     ui.SizeSmall,
												Busy:     func() bool { return m.URLCheckBusyID.Get() == it.CipherID },
												Disabled: rowDisabled,
												OnPress:  func() { m.TrashURLCheckItem(it.CipherID) },
											},
										},
									},
								},
							})
						}
						blocks = append(blocks, card(rows...))
					}
				}

				return core.View{
					Class:    "w-full max-w-[780px] self-center px-7 pt-6 pb-10 gap-5",
					Children: blocks,
				}
			}),
		},
	}
}
