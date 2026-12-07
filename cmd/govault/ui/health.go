package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func HealthView(cx *core.Scope, m *AppModel) core.Node {
	return core.Scroll{
		TestID: "health-view",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				r := m.Health.Get()
				filter := m.HealthFilter.Get()
				show := func(c HealthCategory) bool { return filter == HealthAll || filter == c }
				tile := func(c HealthCategory, glyph func() *core.SVG, tint uint32, count int, label string) core.Node {
					return healthTile(m, c, glyph, tint, count, label, filter == c)
				}
				blocks := []core.Node{
					healthScoreCard(cx, r),
					core.View{
						TestID: "health-tiles",
						Class:  "gap-2.5",
						Children: []core.Node{
							core.View{
								Class: "flex-row gap-2.5",
								Children: []core.Node{
									tile(HealthReused, lucide.Repeat, 0xf08a0a, r.ReusedItems(), locales.HealthReused(cx)),
									tile(HealthWeak, lucide.ShieldAlert, 0xe5484d, len(r.Weak), locales.HealthWeak(cx)),
									tile(HealthEmpty, lucide.KeyRound, 0xe04f5f, len(r.Empty), locales.HealthEmpty(cx)),
									tile(HealthStale, lucide.Clock, 0xd97706, len(r.Stale), locales.HealthStale(cx)),
									tile(HealthCards, lucide.CalendarClock, 0xa25ddc, len(r.Cards), locales.HealthExpiringCards(cx)),
								},
							},
							core.View{
								Class: "flex-row gap-2.5",
								Children: []core.Node{
									tile(HealthUnsecured, lucide.LockOpen, 0x0a84ff, len(r.Unsecured), locales.HealthUnsecured(cx)),
									tile(HealthDuplicates, lucide.Files, 0x12a594, len(r.Duplicates), locales.HealthDuplicates(cx)),
									tile(HealthMissingURI, lucide.Link2Off, 0x14a3b8, len(r.MissingURI), locales.HealthMissingUri(cx)),
									tile(HealthMissingName, lucide.Tag, 0x6b7a90, len(r.MissingName), locales.HealthMissingName(cx)),
									tile(HealthUnreadable, lucide.TriangleAlert, 0xd93025, len(r.Unreadable), locales.HealthUnreadable(cx)),
								},
							},
						},
					},
				}
				if filter != HealthAll && healthCount(r, filter) == 0 && r.TotalIssues() > 0 {
					blocks = append(blocks, core.Text{
						TestID:  "health-filter-empty",
						Class:   "px-1 text-[12.5px] text-gv-fg2",
						Content: locales.HealthFilterEmpty(cx),
					})
				}
				if r.TotalIssues() == 0 {
					blocks = append(blocks, card(core.View{
						TestID: "health-all-clear",
						Class:  "flex-row items-center gap-3 px-4 py-4",
						Children: []core.Node{
							icon(lucide.CircleCheck(), 22, "text-gv-success"),
							core.View{
								Class: "flex-1 gap-[2px]",
								Children: []core.Node{
									core.Text{Class: "text-[14px] font-semibold text-gv-fg", Content: locales.HealthAllClear(cx)},
									core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.HealthAllClearDetail(cx)},
								},
							},
						},
					}))
				}
				for i, g := range r.Reused {
					if !show(HealthReused) {
						break
					}
					title := ""
					if i == 0 {
						title = locales.ReusedPasswords(cx)
					}
					blocks = append(blocks, section(title, healthList(cx, m, g.Items, func(_ int, it health.Issue) string { return locales.UsedInItems(cx, it.ReusedCount) })))
				}
				if len(r.Weak) > 0 && show(HealthWeak) {
					blocks = append(blocks, section(locales.WeakPasswords(cx), healthList(cx, m, r.Weak, weaknessText(cx))))
				}
				if len(r.Empty) > 0 && show(HealthEmpty) {
					blocks = append(blocks, section(locales.HealthSectionEmpty(cx), healthList(cx, m, r.Empty, func(int, health.Issue) string { return locales.HealthDetailNoPassword(cx) })))
				}
				if len(r.Stale) > 0 && show(HealthStale) {
					blocks = append(blocks, section(locales.HealthSectionStale(cx), healthList(cx, m, r.Stale, func(_ int, it health.Issue) string {
						if it.StaleDays >= 730 {
							return locales.HealthDetailStaleYears(cx, it.StaleDays/365)
						}
						return locales.HealthDetailStaleDays(cx, it.StaleDays)
					})))
				}
				if len(r.Cards) > 0 && show(HealthCards) {
					items := make([]health.Issue, len(r.Cards))
					for i, c := range r.Cards {
						items[i] = c.Issue
					}
					blocks = append(blocks, section(locales.HealthExpiringCards(cx), healthList(cx, m, items, func(i int, it health.Issue) string {
						return cardExpiryText(cx, it, r.Cards[i].Expired)
					})))
				}
				if len(r.Unsecured) > 0 && show(HealthUnsecured) {
					blocks = append(blocks, section(locales.UnsecuredWebsites(cx), healthList(cx, m, r.Unsecured, func(_ int, it health.Issue) string { return it.URI })))
				}
				for i, g := range r.Duplicates {
					if !show(HealthDuplicates) {
						break
					}
					title := ""
					if i == 0 {
						title = locales.DuplicateLogins(cx)
						blocks = append(blocks, core.View{
							Class: "flex-row justify-end",
							Children: []core.Node{
								ui.Button{
									TestID:  "health-open-dedup",
									Text:    locales.HealthOpenSmartDedup(cx),
									Icon:    lucide.CopyCheck,
									Variant: ui.ButtonSecondary,
									Size:    ui.SizeSmall,
									OnPress: func() {
										m.ResetIdleTimer()
										m.Route.Set(RouteDedup)
									},
								},
							},
						})
					}
					header := locales.DuplicateGroup(cx, g.Site, g.Username, len(g.Items))
					if g.Username == "" {
						header = locales.DuplicateGroupNoUsername(cx, g.Site, len(g.Items))
					}
					blocks = append(blocks, section(title, core.View{
						TestID: "health-duplicate-group",
						Class:  "gap-1.5",
						Children: []core.Node{
							core.Text{MaxLines: 1, Class: "px-1 text-[12px] text-gv-fg2", Content: header},
							healthList(cx, m, g.Items, func(int, health.Issue) string { return "" }),
						},
					}))
				}
				if len(r.MissingURI) > 0 && show(HealthMissingURI) {
					blocks = append(blocks, section(locales.HealthSectionMissingUri(cx), healthList(cx, m, r.MissingURI, func(int, health.Issue) string { return locales.HealthDetailNoUri(cx) })))
				}
				if len(r.MissingName) > 0 && show(HealthMissingName) {
					blocks = append(blocks, section(locales.HealthSectionMissingName(cx), healthList(cx, m, r.MissingName, func(int, health.Issue) string { return locales.HealthDetailMissingTitle(cx) })))
				}
				if len(r.Unreadable) > 0 && show(HealthUnreadable) {
					blocks = append(blocks, unreadableSection(cx, m, r.Unreadable))
				}
				blocks = append(blocks, core.Text{
					Class:   "px-1 text-[11.5px] text-gv-fg3",
					Content: locales.HealthLocalOnly(cx),
				})
				return core.View{
					Class:    "w-full max-w-[780px] self-center px-7 pt-6 pb-10 gap-5",
					Children: blocks,
				}
			}),
		},
	}
}

func healthScoreTier(cx *core.Scope, score int) (tier, textClass, pillBgClass, barBgClass string) {
	switch {
	case score >= 90:
		return locales.HealthScoreTierStrong(cx), "text-gv-success", "bg-gv-success/15", "bg-gv-success"
	case score >= 70:
		return locales.HealthScoreTierFair(cx), "text-gv-accent", "bg-gv-accent-soft", "bg-gv-accent"
	case score >= 40:
		return locales.HealthScoreTierNeedsAttention(cx), "text-gv-warn", "bg-gv-warn-soft", "bg-gv-warn"
	default:
		return locales.HealthScoreTierAtRisk(cx), "text-gv-danger", "bg-gv-danger/15", "bg-gv-danger"
	}
}

func healthScoreCard(cx *core.Scope, r health.Report) core.Node {
	tier, textClass, pillBgClass, barBgClass := healthScoreTier(cx, r.Score)
	summary := locales.HealthScoreNoActive(cx)
	if r.ActiveItems > 0 {
		summary = locales.HealthScoreSummary(cx, r.TotalIssues(), r.ActiveItems)
	}
	breakdownDot := func(testID, dotClass, text string) core.Node {
		return core.View{
			TestID: testID,
			Class:  "flex-row items-center gap-1.5",
			Children: []core.Node{
				core.View{Class: "w-[7px] h-[7px] rounded-full " + dotClass},
				core.Text{Class: "text-[11.5px] text-gv-fg2 tabular-nums", Content: text},
			},
		}
	}
	return core.View{
		TestID: "health-score-card",
		Children: []core.Node{
			card(
				core.View{
					Class: "flex-row items-center gap-4 px-4 py-4",
					Children: []core.Node{
						core.View{
							Class: "w-[64px] h-[64px] rounded-[14px] items-center justify-center " + pillBgClass,
							Style: core.Style{BorderCurve: core.BorderCurveContinuous},
							Children: []core.Node{
								core.Text{
									TestID:  "health-score-value",
									Class:   "text-[23px] font-bold tabular-nums leading-[1.05] " + textClass,
									Content: fmt.Sprintf("%d", r.Score),
								},
								core.Text{
									Class:   "text-[10px] font-medium text-gv-fg3 tabular-nums",
									Content: "/ 100",
								},
							},
						},
						core.View{
							Class: "flex-1 gap-1.5",
							Children: []core.Node{
								core.View{
									Class: "flex-row items-center justify-between gap-2",
									Children: []core.Node{
										core.Text{Class: "text-[14.5px] font-semibold text-gv-fg", Content: locales.HealthScoreTitle(cx)},
										core.View{
											Class: "px-2.5 py-[2px] rounded-full " + pillBgClass,
											Children: []core.Node{
												core.Text{
													TestID:  "health-score-tier",
													Class:   "text-[11.5px] font-semibold " + textClass,
													Content: tier,
												},
											},
										},
									},
								},
								core.Text{
									TestID:  "health-score-summary",
									Class:   "text-[12px] text-gv-fg2",
									Content: summary,
								},
								core.View{
									Class: "h-[6px] rounded-full bg-gv-fill overflow-hidden",
									Children: []core.Node{
										core.View{
											Class: "h-full rounded-full " + barBgClass,
											Style: core.Style{Width: core.Pct(float32(r.Score))},
										},
									},
								},
							},
						},
					},
				},
				core.View{
					Class: "flex-row flex-wrap items-center gap-4 px-4 py-2.5",
					Children: []core.Node{
						breakdownDot("health-breakdown-high", "bg-gv-danger", locales.HealthBreakdownHigh(cx, r.HighRisk())),
						breakdownDot("health-breakdown-medium", "bg-gv-warn", locales.HealthBreakdownMedium(cx, r.MediumRisk())),
						breakdownDot("health-breakdown-low", "bg-gv-fg3", locales.HealthBreakdownLow(cx, r.LowRisk())),
						core.View{Class: "flex-1"},
						core.Text{
							TestID:  "health-breakdown-checked",
							Class:   "text-[11.5px] text-gv-fg3 tabular-nums",
							Content: locales.HealthBreakdownChecked(cx, r.ActiveItems),
						},
					},
				},
			),
		},
	}
}

func healthCount(r health.Report, c HealthCategory) int {
	switch c {
	case HealthReused:
		return r.ReusedItems()
	case HealthWeak:
		return len(r.Weak)
	case HealthEmpty:
		return len(r.Empty)
	case HealthStale:
		return len(r.Stale)
	case HealthCards:
		return len(r.Cards)
	case HealthUnsecured:
		return len(r.Unsecured)
	case HealthDuplicates:
		return len(r.Duplicates)
	case HealthMissingURI:
		return len(r.MissingURI)
	case HealthMissingName:
		return len(r.MissingName)
	case HealthUnreadable:
		return len(r.Unreadable)
	}
	return r.TotalIssues()
}

// SetHealthFilter shows only category c, or every category when c is the
// active one.
func (m *AppModel) SetHealthFilter(c HealthCategory) {
	m.ResetIdleTimer()
	if m.HealthFilter.Get() == c {
		c = HealthAll
	}
	m.HealthFilter.Set(c)
}

func (m *AppModel) InspectUnreadableItem(it health.Issue) {
	m.ResetIdleTimer()
	cp := it
	m.UnreadableDetail.Set(&cp)
}

func (m *AppModel) CloseUnreadableDetail() {
	m.UnreadableDetail.Set(nil)
}

func (m *AppModel) RefetchUnreadableItem(cx *core.Scope, id string) {
	if id == "" || m.LockState.Get() != state.StatusUnlocked || m.SyncState.Get() == SyncOffline || m.LocalOnly.Get() || m.UnreadableBusyID.Get() != "" {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.ResetIdleTimer()
	gen := m.LockGeneration()
	m.UnreadableBusyID.Set(id)

	go func() {
		defer cancel()
		_, err := m.Core.RefetchCipher(ctx, id)
		if m.LockGeneration() != gen {
			return
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.UnreadableBusyID.Set("")
			if errors.Is(err, state.ErrCipherNotFound) {
				if cur := m.UnreadableDetail.Get(); cur != nil && cur.CipherID == id {
					m.UnreadableDetail.Set(nil)
				}
				m.RefreshVaultData()
				m.ShowToast(ui.ToastInfo, locales.HealthRefetchRemoved(cx), "")
				return
			}
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				m.RefreshVaultData()
				m.ShowToast(ui.ToastError, locales.HealthRefetchFailed(cx), m.errorText(err))
				return
			}
			if cur := m.UnreadableDetail.Get(); cur != nil && cur.CipherID == id {
				m.UnreadableDetail.Set(nil)
			}
			m.RefreshVaultData()
			if lc != nil {
				m.ShowLocalCopyWarning(locales.HealthRefetchSuccess(cx))
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.HealthRefetchSuccess(cx), "")
		})
	}()
}

func (m *AppModel) TrashUnreadableItem(cx *core.Scope, it health.Issue) {
	if it.CipherID == "" || it.Type != 0 || m.LockState.Get() != state.StatusUnlocked || m.SyncState.Get() == SyncOffline || m.LocalOnly.Get() || m.UnreadableBusyID.Get() != "" {
		return
	}
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.BulkTrashTitle(cx, 1),
		Message: locales.BulkTrashMessage(cx),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(cx), Role: core.AlertCancel},
			{Label: locales.MoveToTrash(cx), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 || m.LockState.Get() != state.StatusUnlocked || m.SyncState.Get() == SyncOffline || m.LocalOnly.Get() {
			return
		}
		ctx, cancel, err := m.Core.SessionContext(context.Background())
		if err != nil {
			return
		}
		m.ResetIdleTimer()
		gen := m.LockGeneration()
		m.UnreadableBusyID.Set(it.CipherID)

		go func() {
			defer cancel()
			err := m.Core.SoftDeleteCipher(ctx, it.CipherID)
			if m.LockGeneration() != gen {
				return
			}
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					return
				}
				m.UnreadableBusyID.Set("")
				var lc *state.LocalCopyError
				if err != nil && !errors.As(err, &lc) {
					m.ShowToast(ui.ToastError, locales.DeleteFailed(cx), m.errorText(err))
					return
				}
				if cur := m.UnreadableDetail.Get(); cur != nil && cur.CipherID == it.CipherID {
					m.UnreadableDetail.Set(nil)
				}
				m.RefreshVaultData()
				if lc != nil {
					m.ShowLocalCopyWarning(locales.MovedToTrash(cx))
					return
				}
				m.ShowToast(ui.ToastInfo, locales.MovedToTrash(cx), "")
			})
		}()
	})
}

func unreadableDetailText(cx *core.Scope, it health.Issue) string {
	if len(it.UnreadableFields) > 0 {
		return locales.HealthDetailUnreadablePasskey(cx, strings.Join(it.UnreadableFields, ", "))
	}
	if strings.TrimSpace(it.Detail) != "" && it.Detail != "Could not decrypt" {
		return it.Detail
	}
	return locales.HealthDetailCouldNotDecrypt(cx)
}

func unreadableSection(cx *core.Scope, m *AppModel, items []health.Issue) core.Node {
	rows := make([]core.Node, 0, len(items)+1)
	rows = append(rows, core.View{
		TestID: "health-unreadable-banner",
		Class:  "flex-row items-center gap-3 px-4 py-3",
		Children: []core.Node{
			icon(lucide.TriangleAlert(), 16, "text-gv-danger"),
			core.View{
				Class: "flex-1 gap-[2px]",
				Children: []core.Node{
					core.Text{Class: "text-[13px] font-medium text-gv-fg", Content: locales.HealthUnreadableBannerTitle(cx)},
					core.Text{
						TestID:  "health-unreadable-subtitle",
						Class:   "text-[11.5px] text-gv-fg2",
						Content: locales.HealthUnreadableBannerSubtitle(cx),
					},
				},
			},
			ui.Button{
				TestID:  "health-unreadable-sync",
				Text:    locales.SyncNowLabel(cx),
				Icon:    lucide.RefreshCw,
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				Busy:    func() bool { return m.SyncState.Get() == SyncInProgress },
				OnPress: func() { m.SyncNow(false) },
			},
		},
	})
	for _, item := range items {
		it := item
		name := it.Name
		if name == "Unreadable item" {
			name = locales.HealthUnreadableItemName(cx)
		}
		sub := it.Subtitle
		if it.Type == 0 {
			sub = locales.HealthItemIdLabel(cx, it.CipherID)
		}
		detail := unreadableDetailText(cx, it)
		lead := core.Node(core.View{
			Class: "w-[28px] h-[28px] rounded-[7px] items-center justify-center bg-gv-danger/10",
			Style: core.Style{BorderCurve: core.BorderCurveContinuous},
			Children: []core.Node{
				icon(lucide.FileQuestionMark(), 14, "text-gv-danger"),
			},
		})
		if it.Type != 0 {
			title := strings.TrimSpace(name)
			if title == "" {
				title = locales.HealthMissingName(cx)
			}
			lead = itemEmblem(title, it.Type, "", 28)
		}
		mutatedDisabled := func() bool {
			return m.SyncState.Get() == SyncOffline || m.LocalOnly.Get() || (m.UnreadableBusyID.Get() != "" && m.UnreadableBusyID.Get() != it.CipherID)
		}
		isBusy := func() bool { return m.UnreadableBusyID.Get() == it.CipherID }
		actions := []core.Node{
			ui.Button{
				TestID:  "health-unreadable-inspect-" + it.CipherID,
				Text:    locales.HealthUnreadableDetailsBtn(cx),
				Variant: ui.ButtonGhost,
				Size:    ui.SizeSmall,
				OnPress: func() { m.InspectUnreadableItem(it) },
			},
			ui.Button{
				TestID:   "health-unreadable-refetch-" + it.CipherID,
				Text:     locales.HealthUnreadableRefetchBtn(cx),
				Variant:  ui.ButtonSecondary,
				Size:     ui.SizeSmall,
				Busy:     isBusy,
				Disabled: mutatedDisabled,
				OnPress:  func() { m.RefetchUnreadableItem(cx, it.CipherID) },
			},
		}
		if it.Type == 0 {
			actions = append(actions, ui.Button{
				TestID:   "health-unreadable-trash-" + it.CipherID,
				Text:     locales.MoveToTrash(cx),
				Variant:  ui.ButtonSecondary,
				Size:     ui.SizeSmall,
				Busy:     isBusy,
				Disabled: mutatedDisabled,
				OnPress:  func() { m.TrashUnreadableItem(cx, it) },
			})
		} else {
			actions = append(actions, ui.Button{
				TestID:  "health-unreadable-open-" + it.CipherID,
				Text:    locales.HealthUnreadableOpenBtn(cx),
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				OnPress: func() { m.OpenHealthItem(cx, it.CipherID) },
			})
		}
		rows = append(rows, core.View{
			TestID: "health-unreadable-item",
			Class:  "flex-row items-center gap-3 ps-3.5 pe-3 py-2 min-h-[54px]",
			Children: []core.Node{
				lead,
				core.View{
					Class: "flex-1 gap-[2px] overflow-hidden",
					Children: []core.Node{
						core.Text{MaxLines: 1, Class: "text-[13.5px] text-gv-fg", Content: name},
						core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-fg3", Content: sub},
						core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-danger", Content: detail},
					},
				},
				core.View{
					Class:    "flex-row items-center gap-1.5 shrink-0",
					Children: actions,
				},
			},
		})
	}
	return section(locales.HealthSectionUnreadable(cx), card(rows...))
}

func unreadableDetailDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "health-unreadable-dialog",
		Open:   func() bool { return m.UnreadableDetail.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseUnreadableDetail()
			}
		},
		Title:       locales.HealthUnreadableDialogTitle(cx),
		Description: locales.HealthUnreadableDialogDesc(cx),
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			it := m.UnreadableDetail.Get()
			if it == nil {
				return nil
			}
			return core.View{
				Class: "gap-2.5",
				Children: []core.Node{
					core.Text{Class: "text-[12.5px] font-medium text-gv-fg", Content: locales.HealthItemIdLabel(cx, it.CipherID)},
					core.View{
						Class: "gap-1 px-3 py-2.5 rounded-[8px] bg-gv-fill",
						Children: []core.Node{
							core.Text{Class: "text-[11px] font-semibold text-gv-fg3", Content: locales.HealthUnreadableDialogReason(cx)},
							core.Text{TestID: "health-unreadable-dialog-reason", Class: "text-[12.5px] text-gv-danger", Content: unreadableDetailText(cx, *it)},
						},
					},
				},
			}
		})},
		Footer: []core.Node{
			ui.Button{
				TestID:  "health-unreadable-dialog-close",
				Text:    locales.Cancel(cx),
				Variant: ui.ButtonSecondary,
				OnPress: m.CloseUnreadableDetail,
			},
			core.Dynamic(func(cx *core.Scope) core.Node {
				it := m.UnreadableDetail.Get()
				if it == nil {
					return nil
				}
				return ui.Button{
					TestID:  "health-unreadable-dialog-refetch",
					Text:    locales.HealthUnreadableRefetchBtn(cx),
					Variant: ui.ButtonPrimary,
					Disabled: func() bool {
						return m.SyncState.Get() == SyncOffline || m.LocalOnly.Get() || m.UnreadableBusyID.Get() != ""
					},
					OnPress: func() { m.RefetchUnreadableItem(cx, it.CipherID) },
				}
			}),
		},
	}
}

func healthTile(m *AppModel, c HealthCategory, glyph func() *core.SVG, tint uint32, count int, label string, selected bool) core.Node {
	countClass := "text-[22px] font-semibold text-gv-fg tabular-nums"
	if count == 0 {
		countClass = "text-[22px] font-semibold text-gv-fg3 tabular-nums"
	}
	frame := "flex-1 gap-1.5 px-3 py-3 rounded-[10px] bg-gv-card border border-gv-line"
	if selected {
		frame = "flex-1 gap-1.5 px-3 py-3 rounded-[10px] bg-gv-accent-soft border border-gv-accent"
	}
	return core.View{
		TestID:   "health-count-" + string(c),
		Role:     core.RoleButton,
		Label:    label,
		Selected: func() bool { return selected },
		Class:    "flex-1",
		OnPress:  func(core.PressEvent) { m.SetHealthFilter(c) },
		Children: []core.Node{core.View{
			Class: frame,
			Style: core.Style{BorderCurve: core.BorderCurveContinuous},
			Children: []core.Node{
				core.View{
					Class: "w-[24px] h-[24px] rounded-[6px] items-center justify-center",
					Style: core.Style{Background: core.RGB(tint)},
					Children: []core.Node{
						core.Icon{SVG: glyph(), Style: core.Style{Width: core.Pt(13), Height: core.Pt(13), Color: core.RGB(0xffffff)}},
					},
				},
				core.Text{Class: countClass, Content: fmt.Sprintf("%d", count)},
				core.Text{MaxLines: 2, Class: "text-[12px] text-gv-fg2", Content: label},
			},
		}},
	}
}

// weaknessText says why a weak password is weak.
func weaknessText(cx *core.Scope) func(int, health.Issue) string {
	return func(_ int, it health.Issue) string {
		switch it.Weakness {
		case health.WeakCommon:
			return locales.WeakCommon(cx)
		case health.WeakShort:
			return locales.WeakShort(cx, health.MinPasswordLength)
		case health.WeakPattern:
			return locales.WeakPattern(cx)
		case health.WeakOneClass:
			return locales.WeakOneClass(cx)
		case health.WeakGuessable:
			return locales.WeakGuessable(cx)
		}
		return ""
	}
}

// cardExpiryText says when a card expired or expires, as MM/YYYY.
func cardExpiryText(cx *core.Scope, it health.Issue, expired bool) string {
	expiry := fmt.Sprintf("%02d/%d", it.ExpMonth, it.ExpYear)
	if expired {
		return locales.CardExpired(cx, expiry)
	}
	return locales.CardExpires(cx, expiry)
}

// healthList lists flagged items, each with what detail says of it.
func healthList(cx *core.Scope, m *AppModel, items []health.Issue, detail func(int, health.Issue) string) core.Node {
	rows := make([]core.Node, 0, len(items))
	for i, it := range items {
		issue := it
		title := strings.TrimSpace(issue.Name)
		if title == "" {
			title = locales.HealthMissingName(cx)
		}
		rows = append(rows, core.View{
			TestID:  "health-item",
			Role:    core.RoleButton,
			Label:   locales.OpenItem(cx, title),
			Class:   "flex-row items-center gap-3 ps-3.5 pe-3 py-2 min-h-[48px] active:bg-gv-fill",
			OnPress: func(core.PressEvent) { m.OpenHealthItem(cx, issue.CipherID) },
			Children: []core.Node{
				itemEmblem(title, issue.Type, "", 28),
				core.View{
					Class: "flex-1 gap-[2px] overflow-hidden",
					Children: []core.Node{
						core.Text{MaxLines: 1, Class: "text-[13.5px] text-gv-fg", Content: title},
						core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-fg3", Content: issue.Subtitle},
					},
				},
				core.Text{MaxLines: 1, Class: "text-[12px] text-gv-fg2 text-end", Content: detail(i, issue)},
				icon(lucide.ChevronRight(), 12, "text-gv-fg3"),
			},
		})
	}
	return card(rows...)
}
