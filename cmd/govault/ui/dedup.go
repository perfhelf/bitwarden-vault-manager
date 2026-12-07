package ui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/dedup"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func (m *AppModel) cancelDedupMerge() {
	m.dedupMu.Lock()
	cancel := m.dedupCancel
	m.dedupCancel = nil
	m.dedupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *AppModel) clearDedupState() {
	m.cancelDedupMerge()
	m.DedupReport.Set(dedup.Report{})
	m.DedupFilter.Set(DedupAll)
	m.DedupSearchQuery.Set("")
	m.DedupSelected.Set(nil)
	m.DedupItemSelected.Set(nil)
	m.DedupKeepIDs.Set(nil)
	m.DedupTitles.Set(nil)
	m.DedupSimplifyURLs.Set(false)
	m.DedupBusy.Set(false)
	m.DedupBatchBusy.Set(false)
	if m.ToolFolderDialog.GetUntracked().Mode == ToolFolderDedupMove {
		m.ToolFolderDialog.Set(ToolFolderModal{})
	}
	m.DedupProgress.Set(dedup.Progress{})
	m.DedupResult.Set(nil)
}

func (m *AppModel) recomputeDedup() {
	ciphers := m.Core.AllCiphers()
	for _, c := range ciphers {
		c.ReadOnly = c.ReadOnly || m.CipherReadOnly(c)
		c.HidePassword = c.HidePassword || m.PasswordHidden(c)
	}
	report := dedup.Analyze(ciphers)
	m.DedupReport.Set(report)
	m.reconcileDedupSelections(report)
}

func (m *AppModel) reconcileDedupSelections(report dedup.Report) {
	prevSel := m.DedupSelected.GetUntracked()
	prevItemSel := m.DedupItemSelected.GetUntracked()
	prevKeep := m.DedupKeepIDs.GetUntracked()
	prevTitles := m.DedupTitles.GetUntracked()

	nextSel := make(map[string]bool, len(report.Groups))
	nextItemSel := make(map[string]map[string]bool)
	nextKeep := make(map[string]string, len(report.Groups))
	nextTitles := make(map[string]string)

	for _, g := range report.Groups {
		if len(g.Items) == 0 {
			continue
		}

		var checkedSubset []*state.Cipher
		if g.BlockedReason == "" && g.Type == dedup.GroupSameSite {
			if prevItems := prevItemSel[g.ID]; len(prevItems) > 0 {
				itemMap := make(map[string]bool)
				for _, it := range g.Items {
					if prevItems[it.ID] {
						itemMap[it.ID] = true
						checkedSubset = append(checkedSubset, it)
					}
				}
				if len(itemMap) > 0 {
					nextItemSel[g.ID] = itemMap
				}
			}
		}

		if g.BlockedReason != "" {
			nextSel[g.ID] = false
		} else if g.Type == dedup.GroupSameSite {
			nextSel[g.ID] = len(checkedSubset) >= 2
		} else if v, ok := prevSel[g.ID]; ok {
			nextSel[g.ID] = v
		} else {
			nextSel[g.ID] = true
		}

		keepPool := g.Items
		if g.Type == dedup.GroupSameSite && len(checkedSubset) >= 2 {
			keepPool = checkedSubset
		}
		keepID := keepPool[0].ID
		if prevID, ok := prevKeep[g.ID]; ok && slices.ContainsFunc(keepPool, func(c *state.Cipher) bool { return c.ID == prevID }) {
			keepID = prevID
		}
		nextKeep[g.ID] = keepID

		if t, ok := prevTitles[g.ID]; ok && t != "" {
			nextTitles[g.ID] = t
		}
	}

	m.DedupSelected.Set(nextSel)
	m.DedupItemSelected.Set(nextItemSel)
	m.DedupKeepIDs.Set(nextKeep)
	m.DedupTitles.Set(nextTitles)
}

func (m *AppModel) SetDedupFilter(tab DedupFilterTab) {
	m.ResetIdleTimer()
	m.DedupFilter.Set(tab)
}

func (m *AppModel) SetDedupSearchQuery(q string) {
	m.ResetIdleTimer()
	m.DedupSearchQuery.Set(q)
}

func (m *AppModel) SetDedupGroupSelected(groupID string, checked bool) {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	next := maps.Clone(m.DedupSelected.GetUntracked())
	if next == nil {
		next = map[string]bool{}
	}
	next[groupID] = checked
	if g, ok := m.DedupReport.GetUntracked().GroupByID(groupID); ok && g.Type == dedup.GroupSameSite {
		nextItems := cloneDedupItemSel(m.DedupItemSelected.GetUntracked())
		if !checked {
			delete(nextItems, groupID)
		} else if countCheckedItems(g.Items, nextItems[groupID]) < 2 {
			mMap := make(map[string]bool, len(g.Items))
			for _, it := range g.Items {
				mMap[it.ID] = true
			}
			nextItems[groupID] = mMap
		}
		m.DedupItemSelected.Set(nextItems)
	}
	m.DedupSelected.Set(next)
}

func (m *AppModel) SetDedupItemSelected(groupID, cipherID string, checked bool) {
	if m.DedupMergeDisabled() {
		return
	}
	g, ok := m.DedupReport.GetUntracked().GroupByID(groupID)
	if !ok || g.BlockedReason != "" {
		return
	}
	m.ResetIdleTimer()

	nextItems := cloneDedupItemSel(m.DedupItemSelected.GetUntracked())
	groupItems := maps.Clone(nextItems[groupID])
	if groupItems == nil {
		groupItems = map[string]bool{}
	}
	if checked {
		groupItems[cipherID] = true
	} else {
		delete(groupItems, cipherID)
	}
	if len(groupItems) == 0 {
		delete(nextItems, groupID)
	} else {
		nextItems[groupID] = groupItems
	}
	m.DedupItemSelected.Set(nextItems)

	var checkedSubset []*state.Cipher
	for _, it := range g.Items {
		if groupItems[it.ID] {
			checkedSubset = append(checkedSubset, it)
		}
	}

	nextSel := maps.Clone(m.DedupSelected.GetUntracked())
	if nextSel == nil {
		nextSel = map[string]bool{}
	}
	nextSel[groupID] = len(checkedSubset) >= 2
	m.DedupSelected.Set(nextSel)

	if len(checkedSubset) >= 2 {
		curKeep := m.DedupKeepIDs.GetUntracked()[groupID]
		if !slices.ContainsFunc(checkedSubset, func(c *state.Cipher) bool { return c.ID == curKeep }) {
			nextKeep := maps.Clone(m.DedupKeepIDs.GetUntracked())
			if nextKeep == nil {
				nextKeep = map[string]string{}
			}
			nextKeep[groupID] = checkedSubset[0].ID
			m.DedupKeepIDs.Set(nextKeep)
		}
	}
}

func (m *AppModel) SetDedupKeepItem(groupID, cipherID string) {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	next := maps.Clone(m.DedupKeepIDs.GetUntracked())
	if next == nil {
		next = map[string]string{}
	}
	next[groupID] = cipherID
	m.DedupKeepIDs.Set(next)
}

func (m *AppModel) SetDedupTitle(groupID, title string) {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	next := maps.Clone(m.DedupTitles.GetUntracked())
	if next == nil {
		next = map[string]string{}
	}
	if title == "" {
		delete(next, groupID)
	} else {
		next[groupID] = title
	}
	m.DedupTitles.Set(next)
}

func (m *AppModel) SelectAllExactDedup() {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	next := maps.Clone(m.DedupSelected.GetUntracked())
	if next == nil {
		next = map[string]bool{}
	}
	for _, g := range m.DedupReport.GetUntracked().Groups {
		if g.Type == dedup.GroupExact && g.BlockedReason == "" {
			next[g.ID] = true
		}
	}
	m.DedupSelected.Set(next)
}

func (m *AppModel) InvertDedupSelection() {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	rep := m.DedupReport.GetUntracked()
	filter := m.DedupFilter.GetUntracked()
	query := m.DedupSearchQuery.GetUntracked()
	next := maps.Clone(m.DedupSelected.GetUntracked())
	if next == nil {
		next = map[string]bool{}
	}
	for _, g := range visibleDedupGroups(rep.Groups, filter, query) {
		if g.Type == dedup.GroupExact && g.BlockedReason == "" {
			next[g.ID] = !next[g.ID]
		}
	}
	m.DedupSelected.Set(next)
}

func (m *AppModel) ClearDedupSelection() {
	if m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()
	next := make(map[string]bool, len(m.DedupReport.GetUntracked().Groups))
	for _, g := range m.DedupReport.GetUntracked().Groups {
		next[g.ID] = false
	}
	m.DedupSelected.Set(next)
	m.DedupItemSelected.Set(nil)
}

func cloneDedupItemSel(src map[string]map[string]bool) map[string]map[string]bool {
	if len(src) == 0 {
		return map[string]map[string]bool{}
	}
	out := make(map[string]map[string]bool, len(src))
	for k, v := range src {
		out[k] = maps.Clone(v)
	}
	return out
}

func countCheckedItems(items []*state.Cipher, checked map[string]bool) int {
	n := 0
	for _, it := range items {
		if checked[it.ID] {
			n++
		}
	}
	return n
}

func visibleDedupGroups(groups []dedup.Group, filter DedupFilterTab, query string) []dedup.Group {
	var visible []dedup.Group
	for _, g := range groups {
		if filter != DedupAll && !(filter == DedupExact && g.Type == dedup.GroupExact) && !(filter == DedupSameSite && g.Type == dedup.GroupSameSite) {
			continue
		}
		if !dedup.MatchesQuery(g, query) {
			continue
		}
		visible = append(visible, g)
	}
	return visible
}

func (m *AppModel) DismissDedupResult() {
	m.DedupResult.Set(nil)
}

func (m *AppModel) DedupMergeDisabled() bool {
	return m.DedupBusy.Get() || m.DedupBatchBusy.Get() || !m.writesAllowed()
}

func (m *AppModel) DedupSelectedCipherIDs() []string {
	rep := m.DedupReport.Get()
	selMap := m.DedupSelected.Get()
	itemSelMap := m.DedupItemSelected.Get()

	seen := map[string]bool{}
	var ids []string
	addItem := func(c *state.Cipher) {
		if c == nil || c.ID == "" || seen[c.ID] || m.CipherReadOnly(c) {
			return
		}
		seen[c.ID] = true
		ids = append(ids, c.ID)
	}
	for _, g := range rep.Groups {
		if g.BlockedReason != "" {
			continue
		}
		checkedMap := itemSelMap[g.ID]
		hasCheckedItems := g.Type == dedup.GroupSameSite && countCheckedItems(g.Items, checkedMap) > 0
		if !selMap[g.ID] && !hasCheckedItems {
			continue
		}
		if hasCheckedItems {
			for _, it := range g.Items {
				if checkedMap[it.ID] {
					addItem(it)
				}
			}
			continue
		}
		for _, it := range g.Items {
			addItem(it)
		}
	}
	return ids
}

func (m *AppModel) OpenDedupBatchMoveFolder() {
	if m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
		return
	}
	ids := m.DedupSelectedCipherIDs()
	if len(ids) == 0 {
		return
	}
	m.ResetIdleTimer()
	m.ToolFolderTarget.Set("")
	m.ToolFolderDialog.Set(ToolFolderModal{Open: true, Mode: ToolFolderDedupMove, Count: len(ids)})
}

func (m *AppModel) ExecuteDedupBatchMoveFolder(folderID *string) {
	if m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
		return
	}
	ids := m.DedupSelectedCipherIDs()
	if len(ids) == 0 {
		m.CloseToolFolderDialog()
		return
	}
	m.CloseToolFolderDialog()
	n := len(ids)
	m.runDedupBatchMutation(
		ids,
		false,
		locales.BulkMovedCount(m.Scope, n),
		locales.BulkMoveStopped(m.Scope),
		func(ctx context.Context) error {
			return m.Core.MoveCiphers(ctx, ids, folderID)
		},
	)
}

func (m *AppModel) StartDedupBatchTrash(cx *core.Scope) {
	if m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
		return
	}
	ids := m.DedupSelectedCipherIDs()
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
		if idx != 1 || m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
			return
		}
		m.runDedupBatchMutation(
			ids,
			true,
			locales.BulkTrashedCount(m.Scope, n),
			locales.DeleteFailed(m.Scope),
			func(ctx context.Context) error {
				return m.bulkSoftDeleteCiphers(ctx, ids)
			},
		)
	})
}

func (m *AppModel) runDedupBatchMutation(
	ids []string,
	clearActiveIfAffected bool,
	successTitle string,
	failTitle string,
	fn func(ctx context.Context) error,
) {
	if len(ids) == 0 || m.DedupMergeDisabled() {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.ResetIdleTimer()
	m.DedupBatchBusy.Set(true)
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
			m.DedupBatchBusy.Set(false)
			var lc *state.LocalCopyError
			localCopyFailed := errors.As(err, &lc)
			if err != nil && !localCopyFailed {
				m.RefreshVaultData()
				m.ShowToast(ui.ToastError, failTitle, m.errorText(err))
				return
			}
			if clearActiveIfAffected {
				if cur := m.SelectedID.Get(); cur != "" && slices.Contains(ids, cur) {
					m.SelectedID.Set("")
					m.ActiveCipher.Set(nil)
				}
			}
			m.RefreshVaultData()
			if localCopyFailed {
				m.ShowLocalCopyWarning(successTitle)
			} else {
				m.ShowToast(ui.ToastInfo, successTitle, "")
			}
		})
	}()
}

func (m *AppModel) groupSelectionFor(g dedup.Group, requireItemSelectionForSameSite bool) (dedup.GroupSelection, []*state.Cipher, bool) {
	if g.BlockedReason != "" || len(g.Items) < 2 {
		return dedup.GroupSelection{}, nil, false
	}
	keepMap := m.DedupKeepIDs.Get()
	titleMap := m.DedupTitles.GetUntracked()
	itemSelMap := m.DedupItemSelected.Get()[g.ID]

	activeItems := g.Items
	var itemIDs []string
	if g.Type == dedup.GroupSameSite {
		var checked []*state.Cipher
		for _, it := range g.Items {
			if itemSelMap[it.ID] {
				checked = append(checked, it)
				itemIDs = append(itemIDs, it.ID)
			}
		}
		if len(checked) >= 2 {
			activeItems = checked
		} else if requireItemSelectionForSameSite {
			return dedup.GroupSelection{}, nil, false
		}
	}

	keepID := keepMap[g.ID]
	if !slices.ContainsFunc(activeItems, func(c *state.Cipher) bool { return c.ID == keepID }) {
		keepID = activeItems[0].ID
	}
	return dedup.GroupSelection{
		Group:         g,
		KeepCipherID:  keepID,
		ItemIDs:       itemIDs,
		TitleOverride: titleMap[g.ID],
	}, activeItems, true
}

func (m *AppModel) selectedDedupSelections() []dedup.GroupSelection {
	rep := m.DedupReport.Get()
	selMap := m.DedupSelected.Get()
	var out []dedup.GroupSelection
	for _, g := range rep.Groups {
		if g.BlockedReason != "" || !selMap[g.ID] {
			continue
		}
		if sel, _, ok := m.groupSelectionFor(g, g.Type == dedup.GroupSameSite); ok {
			out = append(out, sel)
		}
	}
	return out
}

func (m *AppModel) confirmAndExecuteDedup(cx *core.Scope, selections []dedup.GroupSelection) {
	if len(selections) == 0 || m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
		return
	}
	m.ResetIdleTimer()

	plan := dedup.BuildPlan(selections, dedup.PlanOptions{
		SimplifyURLs: m.DedupSimplifyURLs.Get(),
	})
	trashedItems := 0
	for _, pg := range plan.Groups {
		if pg.Mode == dedup.OpPureDelete || pg.Mode == dedup.OpInPlace {
			trashedItems += len(pg.DeleteIDs)
		} else if len(pg.DeleteIDs) > 0 {
			trashedItems += len(pg.DeleteIDs) - 1
		}
	}
	anyReprompt := false
	for _, sel := range selections {
		want := map[string]bool{}
		for _, id := range sel.ItemIDs {
			want[id] = true
		}
		for _, it := range sel.Group.Items {
			if (len(want) == 0 || want[it.ID]) && it.Reprompt != 0 {
				anyReprompt = true
			}
		}
	}

	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DedupConfirmTitle(cx, len(selections)),
		Message: locales.DedupConfirmMessage(cx, trashedItems),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(cx), Role: core.AlertCancel},
			{Label: locales.DedupConfirmAction(cx), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 || m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
			return
		}
		run := func() { m.executeDedupMerge(selections) }
		if anyReprompt {
			m.GateReprompt(cx, &state.Cipher{Reprompt: 1}, RepromptEditItem, run)
			return
		}
		run()
	})
}

func (m *AppModel) StartMergeSelected(cx *core.Scope) {
	if sels := m.selectedDedupSelections(); len(sels) > 0 {
		m.confirmAndExecuteDedup(cx, sels)
	}
}

func (m *AppModel) StartMergeSingleGroup(cx *core.Scope, groupID string) {
	g, ok := m.DedupReport.Get().GroupByID(groupID)
	if !ok {
		return
	}
	if sel, _, valid := m.groupSelectionFor(g, g.Type == dedup.GroupSameSite); valid {
		m.confirmAndExecuteDedup(cx, []dedup.GroupSelection{sel})
	}
}

func (m *AppModel) executeDedupMerge(selections []dedup.GroupSelection) {
	if m.LockState.Get() != state.StatusUnlocked || m.DedupMergeDisabled() {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}

	m.dedupMu.Lock()
	if m.dedupCancel != nil {
		m.dedupCancel()
	}
	m.dedupCancel = cancel
	m.dedupMu.Unlock()

	plan := dedup.BuildPlan(selections, dedup.PlanOptions{
		SimplifyURLs: m.DedupSimplifyURLs.Get(),
	})

	gen := m.LockGeneration()
	m.DedupBusy.Set(true)
	m.DedupResult.Set(nil)
	m.DedupProgress.Set(dedup.Progress{TotalGroups: len(plan.Groups), Phase: "starting"})

	go func() {
		defer func() {
			cancel()
			m.dedupMu.Lock()
			m.dedupCancel = nil
			m.dedupMu.Unlock()
		}()

		execRes := dedup.ExecutePlan(ctx, m.Core, plan, func(p dedup.Progress) {
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					return
				}
				m.DedupProgress.Set(p)
			})
		})

		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.DedupBusy.Set(false)
			summary := &DedupResultSummary{
				Merged:    execRes.SucceededGroups,
				Trashed:   execRes.DeletedCount,
				Failed:    execRes.FailedGroups,
				Cancelled: execRes.Cancelled,
			}
			if execRes.Err != nil {
				summary.FirstErr = m.errorText(execRes.Err)
			}
			m.DedupResult.Set(summary)
			m.RefreshVaultData()

			toastMsg := locales.DedupResultSummary(m.Scope, summary.Merged, summary.Trashed)
			switch {
			case execRes.LocalCopyErr != nil:
				m.ShowLocalCopyWarning(toastMsg)
			case summary.Failed > 0:
				m.ShowToast(ui.ToastWarning, toastMsg, locales.DedupResultWithErrors(m.Scope, summary.Failed, summary.FirstErr))
			default:
				m.ShowToast(ui.ToastSuccess, toastMsg, "")
			}
		})
	}()
}

func DedupView(cx *core.Scope, m *AppModel) core.Node {
	return core.Scroll{
		TestID: "dedup-view",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				rep := m.DedupReport.Get()
				filter := m.DedupFilter.Get()
				query := m.DedupSearchQuery.Get()
				selMap := m.DedupSelected.Get()
				itemSelMap := m.DedupItemSelected.Get()
				keepMap := m.DedupKeepIDs.Get()
				titleMap := m.DedupTitles.Get()
				busy := m.DedupBusy.Get()
				disabled := m.DedupMergeDisabled()
				selectedSels := m.selectedDedupSelections()
				batchIDs := m.DedupSelectedCipherIDs()

				var blocks []core.Node

				statTile := func(testID, label string, count int, tint string, clickTab *DedupFilterTab) core.Node {
					v := core.View{
						TestID: testID,
						Class:  "flex-1 gap-1 px-3 py-2.5 rounded-[10px] bg-gv-card border border-gv-line",
						Style:  core.Style{BorderCurve: core.BorderCurveContinuous},
						Children: []core.Node{
							core.Text{Class: "text-[20px] font-semibold tabular-nums " + tint, Content: fmt.Sprintf("%d", count)},
							core.Text{Class: "text-[11.5px] text-gv-fg2", Content: label},
						},
					}
					if clickTab != nil {
						tab := *clickTab
						v.Role = core.RoleButton
						v.Label = label
						v.OnPress = func(core.PressEvent) { m.SetDedupFilter(tab) }
					}
					return v
				}
				exactTab, sameSiteTab := DedupExact, DedupSameSite
				blocks = append(blocks,
					core.Text{Class: "px-1 text-[12px] text-gv-fg2", Content: locales.DedupSubtitle(cx)},
					core.View{
						Class: "flex-row gap-2.5",
						Children: []core.Node{
							statTile("dedup-stat-exact", locales.DedupTabExact(cx), rep.Stats.ExactGroups, "text-gv-accent", &exactTab),
							statTile("dedup-stat-samesite", locales.DedupTabSameSite(cx), rep.Stats.SameSiteGroups, "text-gv-warn", &sameSiteTab),
							statTile("dedup-stat-redundant", locales.DedupStatRedundant(cx), rep.Stats.RedundantItems, "text-gv-danger", nil),
							statTile("dedup-stat-selected", locales.DedupStatSelected(cx), len(selectedSels), "text-gv-fg", nil),
						},
					},
				)

				if res := m.DedupResult.Get(); res != nil {
					blocks = append(blocks, card(core.View{
						TestID: "dedup-result-banner",
						Class:  "flex-row items-center gap-3 px-4 py-3",
						Children: []core.Node{
							icon(lucide.CircleCheck(), 18, "text-gv-success"),
							core.View{
								Class: "flex-1 gap-0.5",
								Children: []core.Node{
									core.Text{Class: "text-[13px] font-medium text-gv-fg", Content: locales.DedupResultSummary(cx, res.Merged, res.Trashed)},
									core.Show{
										When: func() bool { return res.Failed > 0 },
										Then: func(cx *core.Scope) core.Node {
											return core.Text{Class: "text-[11.5px] text-gv-danger", Content: locales.DedupResultWithErrors(cx, res.Failed, res.FirstErr)}
										},
									},
								},
							},
							ui.Button{
								TestID:  "dedup-result-dismiss",
								Text:    locales.Cancel(cx),
								Variant: ui.ButtonGhost,
								Size:    ui.SizeSmall,
								OnPress: m.DismissDedupResult,
							},
						},
					}))
				}

				if busy {
					p := m.DedupProgress.Get()
					pct := float32(0)
					if p.TotalGroups > 0 {
						pct = float32(p.CompletedGroups) * 100 / float32(p.TotalGroups)
					}
					blocks = append(blocks, card(core.View{
						TestID: "dedup-progress",
						Class:  "gap-3 px-4 py-3.5",
						Children: []core.Node{
							core.View{
								Class: "flex-row items-center justify-between gap-2",
								Children: []core.Node{
									core.Text{Class: "text-[13px] font-medium text-gv-fg tabular-nums", Content: locales.DedupMergingProgress(cx, p.CompletedGroups, p.TotalGroups)},
									ui.Button{
										TestID:  "dedup-cancel",
										Text:    locales.Cancel(cx),
										Variant: ui.ButtonSecondary,
										Size:    ui.SizeSmall,
										OnPress: m.cancelDedupMerge,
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
				}

				if len(rep.Groups) == 0 {
					blocks = append(blocks, card(core.View{
						TestID: "dedup-empty",
						Class:  "flex-row items-center gap-3 px-4 py-4",
						Children: []core.Node{
							icon(lucide.CircleCheck(), 22, "text-gv-success"),
							core.View{
								Class: "flex-1 gap-[2px]",
								Children: []core.Node{
									core.Text{Class: "text-[14px] font-semibold text-gv-fg", Content: locales.DedupEmptyTitle(cx)},
									core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.DedupEmptyDesc(cx)},
								},
							},
						},
					}))
				} else {
					blocks = append(blocks,
						core.View{
							Class: "gap-2.5",
							Children: []core.Node{
								core.View{
									Class: "flex-row items-center gap-2.5 flex-wrap",
									Children: []core.Node{
										ui.Tabs[DedupFilterTab]{
											TestID: "dedup-filter-tabs",
											Label:  locales.DedupTitle(cx),
											Options: []ui.Option[DedupFilterTab]{
												{Value: DedupAll, Label: locales.DedupTabAll(cx), TestID: "dedup-tab-all"},
												{Value: DedupExact, Label: locales.DedupTabExact(cx), TestID: "dedup-tab-exact"},
												{Value: DedupSameSite, Label: locales.DedupTabSameSite(cx), TestID: "dedup-tab-samesite"},
											},
											Value:    func() DedupFilterTab { return filter },
											OnChange: m.SetDedupFilter,
										},
										core.View{
											Style: core.Style{FlexGrow: 1, MinWidth: core.Pt(200)},
											Children: []core.Node{
												searchField(cx, base.Input{
													TestID:        "dedup-search",
													Placeholder:   locales.DedupSearchPlaceholder(cx),
													NoAutoCorrect: true,
													Role:          core.RoleSearchField,
													Value:         m.DedupSearchQuery.Get,
													OnChange:      m.SetDedupSearchQuery,
												}, "", func() { m.SetDedupSearchQuery("") }),
											},
										},
									},
								},
								core.View{
									Class: "flex-row items-center justify-between gap-2 flex-wrap",
									Children: []core.Node{
										core.View{
											Class: "flex-row items-center gap-1.5 flex-wrap",
											Children: []core.Node{
												ui.Button{
													TestID:   "dedup-select-all-exact",
													Text:     locales.DedupSelectAllExact(cx),
													Variant:  ui.ButtonGhost,
													Size:     ui.SizeSmall,
													Disabled: func() bool { return disabled },
													OnPress:  m.SelectAllExactDedup,
												},
												ui.Button{
													TestID:   "dedup-invert",
													Text:     locales.DedupInvertSelection(cx),
													Variant:  ui.ButtonGhost,
													Size:     ui.SizeSmall,
													Disabled: func() bool { return disabled },
													OnPress:  m.InvertDedupSelection,
												},
												ui.Button{
													TestID:   "dedup-clear",
													Text:     locales.QuickFiltersClear(cx),
													Variant:  ui.ButtonGhost,
													Size:     ui.SizeSmall,
													Disabled: func() bool { return disabled },
													OnPress:  m.ClearDedupSelection,
												},
												ui.Checkbox{
													TestID:   "dedup-simplify-urls",
													Label:    locales.DedupSimplifyUrls(cx),
													Checked:  m.DedupSimplifyURLs.Get,
													Disabled: func() bool { return disabled },
													OnChange: m.DedupSimplifyURLs.Set,
												},
											},
										},
										core.View{
											Class: "flex-row items-center gap-1.5 flex-wrap",
											Children: []core.Node{
												ui.Button{
													TestID:   "dedup-batch-move",
													Text:     locales.MoveToFolderMenu(cx),
													Icon:     lucide.FolderInput,
													Variant:  ui.ButtonSecondary,
													Size:     ui.SizeSmall,
													Disabled: func() bool { return disabled || len(batchIDs) == 0 },
													OnPress:  m.OpenDedupBatchMoveFolder,
												},
												ui.Button{
													TestID:   "dedup-batch-trash",
													Text:     locales.MoveToTrash(cx),
													Icon:     lucide.Trash,
													Variant:  ui.ButtonSecondary,
													Size:     ui.SizeSmall,
													Disabled: func() bool { return disabled || len(batchIDs) == 0 },
													OnPress:  func() { m.StartDedupBatchTrash(cx) },
												},
												ui.Button{
													TestID:   "dedup-merge-selected",
													Text:     locales.DedupMergeSelected(cx, len(selectedSels)),
													Icon:     lucide.CopyCheck,
													Variant:  ui.ButtonPrimary,
													Size:     ui.SizeSmall,
													Busy:     func() bool { return busy },
													Disabled: func() bool { return disabled || len(selectedSels) == 0 },
													OnPress:  func() { m.StartMergeSelected(cx) },
												},
											},
										},
									},
								},
							},
						},
					)

					visible := visibleDedupGroups(rep.Groups, filter, query)
					if len(visible) == 0 {
						blocks = append(blocks, core.Text{
							TestID:  "dedup-filter-empty",
							Class:   "px-1 text-[12.5px] text-gv-fg2",
							Content: locales.DedupFilterEmpty(cx),
						})
					} else {
						for _, grp := range visible {
							g := grp
							blocks = append(blocks, dedupGroupCard(cx, m, g, selMap[g.ID], itemSelMap[g.ID], keepMap[g.ID], titleMap[g.ID], disabled))
						}
					}
				}

				return core.View{
					Class:    "w-full max-w-[820px] self-center px-7 pt-6 pb-10 gap-4",
					Children: blocks,
				}
			}),
		},
	}
}

func dedupGroupCard(
	cx *core.Scope,
	m *AppModel,
	g dedup.Group,
	selected bool,
	itemSel map[string]bool,
	keepID string,
	customTitle string,
	disabled bool,
) core.Node {
	blocked := g.BlockedReason != ""
	typeLabel := locales.DedupTabExact(cx)
	typeVariant := ui.BadgeAccent
	if g.Type == dedup.GroupSameSite {
		typeLabel = locales.DedupTabSameSite(cx)
		typeVariant = ui.BadgeWarn
	}

	var pathBadge core.Node
	if blocked {
		pathBadge = ui.Badge{Text: locales.DedupBlockedBadge(cx), Variant: ui.BadgeDanger}
	} else if sel, _, ok := m.groupSelectionFor(g, g.Type == dedup.GroupSameSite); ok {
		plan := dedup.BuildPlan([]dedup.GroupSelection{sel}, dedup.PlanOptions{SimplifyURLs: m.DedupSimplifyURLs.Get()})
		if len(plan.Groups) > 0 && plan.Groups[0].Mode == dedup.OpPureDelete {
			pathBadge = ui.Badge{Text: locales.DedupPathPureDelete(cx), Variant: ui.BadgeSuccess}
		} else {
			pathBadge = ui.Badge{Text: locales.DedupPathMerge(cx), Variant: ui.BadgeNeutral}
		}
	}

	canMergeSingle := !disabled && !blocked && (g.Type == dedup.GroupExact || countCheckedItems(g.Items, itemSel) >= 2)

	headerRow := core.View{
		Class: "flex-row items-center gap-2.5 px-4 py-3",
		Children: []core.Node{
			ui.Checkbox{
				TestID:   "dedup-group-check-" + g.ID,
				Label:    g.Label,
				Checked:  func() bool { return selected },
				Disabled: func() bool { return disabled || blocked },
				OnChange: func(on bool) { m.SetDedupGroupSelected(g.ID, on) },
			},
			core.View{
				Class: "flex-1 gap-0.5 overflow-hidden",
				Children: []core.Node{
					core.View{
						Class: "flex-row items-center gap-1.5 flex-wrap",
						Children: func() []core.Node {
							ch := []core.Node{
								core.Text{MaxLines: 1, Class: "text-[13.5px] font-semibold text-gv-fg", Content: g.Label},
								ui.Badge{Text: typeLabel, Variant: typeVariant},
							}
							if pathBadge != nil {
								ch = append(ch, pathBadge)
							}
							return ch
						}(),
					},
				},
			},
			ui.Button{
				TestID:   "dedup-merge-group-" + g.ID,
				Text:     locales.DedupMergeGroup(cx),
				Variant:  ui.ButtonSecondary,
				Size:     ui.SizeSmall,
				Disabled: func() bool { return !canMergeSingle },
				OnPress:  func() { m.StartMergeSingleGroup(cx, g.ID) },
			},
		},
	}

	rows := []core.Node{headerRow}

	if !blocked {
		rows = append(rows, core.View{
			Class: "px-4 py-2",
			Children: []core.Node{
				sizedInput(base.Input{
					TestID:        "dedup-title-" + g.ID,
					Placeholder:   locales.DedupCustomTitlePlaceholder(cx),
					NoAutoCorrect: true,
					Value:         func() string { return customTitle },
					OnChange:      func(v string) { m.SetDedupTitle(g.ID, v) },
					Disabled:      func() bool { return disabled },
				}, 28),
			},
		})
	}

	renderItemRow := func(c *state.Cipher) core.Node {
		item := c
		title := strings.TrimSpace(item.Name)
		if title == "" {
			title = locales.HealthMissingName(cx)
		}
		user := ""
		if item.Login != nil {
			user = item.Login.Username
		}
		included := g.Type == dedup.GroupExact || itemSel[item.ID]
		isKeep := item.ID == keepID && included

		var statusBadge core.Node
		switch {
		case blocked:
			statusBadge = nil
		case g.Type == dedup.GroupSameSite && !included:
			statusBadge = ui.Badge{Text: locales.DedupBadgeUntouched(cx), Variant: ui.BadgeNeutral}
		case isKeep:
			statusBadge = ui.Badge{Text: locales.DedupBadgeKeep(cx), Variant: ui.BadgeSuccess}
		default:
			statusBadge = ui.Badge{Text: locales.DedupBadgeTrash(cx), Variant: ui.BadgeWarn}
		}

		children := []core.Node{}
		if g.Type == dedup.GroupSameSite && !blocked {
			children = append(children, ui.Checkbox{
				TestID:   "dedup-item-check-" + g.ID + "-" + item.ID,
				Label:    title,
				Checked:  func() bool { return itemSel[item.ID] },
				Disabled: func() bool { return disabled },
				OnChange: func(on bool) { m.SetDedupItemSelected(g.ID, item.ID, on) },
			})
		}
		children = append(children,
			itemEmblem(title, api.CipherTypeLogin, "", 24),
			core.View{
				Class: "flex-1 gap-[1px] overflow-hidden",
				Children: []core.Node{
					core.Text{MaxLines: 1, Class: "text-[13px] text-gv-fg", Content: title},
					core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-fg3", Content: user},
				},
			},
		)
		if statusBadge != nil {
			children = append(children, statusBadge)
		}
		if !blocked && included && !isKeep {
			children = append(children, ui.Button{
				TestID:   "dedup-keep-" + g.ID + "-" + item.ID,
				Text:     locales.DedupBadgeKeep(cx),
				Variant:  ui.ButtonGhost,
				Size:     ui.SizeSmall,
				Disabled: func() bool { return disabled },
				OnPress:  func() { m.SetDedupKeepItem(g.ID, item.ID) },
			})
		}
		return core.View{
			TestID:   "dedup-item-" + item.ID,
			Class:    "flex-row items-center gap-2.5 ps-4 pe-3 py-2",
			Children: children,
		}
	}

	if g.Type == dedup.GroupSameSite {
		subgroups := dedup.GroupItemsByUsername(g.Items)
		for _, sg := range subgroups {
			label := sg.Username
			if strings.TrimSpace(label) == "" {
				label = locales.DedupNoUsername(cx)
			}
			rows = append(rows, core.View{
				Class: "px-4 py-1 bg-gv-fill/50",
				Children: []core.Node{
					core.Text{Class: "text-[11px] font-semibold text-gv-fg3", Content: label},
				},
			})
			for _, it := range sg.Items {
				rows = append(rows, renderItemRow(it))
			}
		}
	} else {
		for _, it := range g.Items {
			rows = append(rows, renderItemRow(it))
		}
	}

	return core.View{
		TestID:   "dedup-group-" + g.ID,
		Children: []core.Node{card(rows...)},
	}
}
