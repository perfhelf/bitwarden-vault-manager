package ui

import (
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/gen"
)

// UsernameGenPrefs are the username generator's remembered choices. The
// email a plus-addressed username tags is not among them: it starts as the
// signed-in account's each time the generator opens.
type UsernameGenPrefs struct {
	Type          gen.UsernameType `json:"type"`
	Capitalize    bool             `json:"capitalize"`
	IncludeNumber bool             `json:"includeNumber"`
	Domain        string           `json:"domain,omitempty"`
}

// OpenUsernameGenerator opens the editor's username generator with a
// username already made.
func (m *AppModel) OpenUsernameGenerator() {
	if m.EditDraft.Get() == nil || m.EditBusy.Get() {
		return
	}
	m.PasswordGenOpen.Set(false)
	m.UsernameGenEmail.Set(m.Prefs.Get().Email)
	m.RegenerateUsername()
	m.UsernameGenOpen.Set(true)
}

func (m *AppModel) CloseUsernameGenerator() {
	m.UsernameGenOpen.Set(false)
	m.UsernameGenResult.Set("")
	m.UsernameGenEmail.Set("")
}

// RegenerateUsername makes a username from the generator's choices, or
// none while they lack the email or domain the type needs.
func (m *AppModel) RegenerateUsername() {
	p := m.Prefs.Get().UsernameGen
	if !gen.KnownUsernameType(p.Type) {
		p.Type = gen.UsernameWord
	}
	out, err := gen.GenerateUsername(gen.UsernameOptions{
		Type:          p.Type,
		Capitalize:    p.Capitalize,
		IncludeNumber: p.IncludeNumber,
		Email:         m.UsernameGenEmail.Get(),
		Domain:        p.Domain,
	})
	if err != nil {
		out = ""
	}
	m.UsernameGenResult.Set(out)
}

// UseGeneratedUsername puts the generated username in the draft.
func (m *AppModel) UseGeneratedUsername() {
	name := m.UsernameGenResult.Get()
	if name == "" {
		return
	}
	m.MutateDraft(func(d *EditDraft) { d.Username = name })
	m.CloseUsernameGenerator()
}

func (m *AppModel) updateUsernameGen(fn func(p *UsernameGenPrefs)) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs { fn(&p.UsernameGen); return p })
	m.RegenerateUsername()
}

func usernameGeneratorDialog(cx *core.Scope, m *AppModel) core.Node {
	// The type is a memo so typing a domain, which updates the prefs, does
	// not rebuild the field it is typed in.
	usernameType := core.NewMemo(cx, func() gen.UsernameType {
		if t := m.Prefs.Get().UsernameGen.Type; gen.KnownUsernameType(t) {
			return t
		}
		return gen.UsernameWord
	}).Get
	// The dialog belongs to the draft it was opened for: a save with
	// Command-S or anything else that ends the editing closes it, so it
	// cannot open again over the next draft.
	cx.Effect(func() {
		if m.EditDraft.Get() == nil {
			cx.Untrack(func() {
				if m.UsernameGenOpen.Get() {
					m.CloseUsernameGenerator()
				}
			})
		}
	})
	toggle := func(testID, title, desc string, get func(p UsernameGenPrefs) bool, set func(p *UsernameGenPrefs, v bool)) core.Node {
		return optionRow(title, desc, ui.Switch{
			TestID:   testID,
			Label:    title,
			Checked:  func() bool { return get(m.Prefs.Get().UsernameGen) },
			OnChange: func(v bool) { m.updateUsernameGen(func(p *UsernameGenPrefs) { set(p, v) }) },
		})
	}
	field := func(testID, title, desc, placeholder string, value func() string, onChange func(string)) core.Node {
		return core.View{
			Class: "gap-2 px-4 py-3",
			Children: []core.Node{
				core.View{
					Class: "gap-[2px]",
					Children: []core.Node{
						core.Text{Class: "text-[13px] text-gv-fg", Content: title},
						core.Text{Class: "text-[11.5px] text-gv-fg3", Content: desc},
					},
				},
				sizedInput(base.Input{
					TestID:        testID,
					Placeholder:   placeholder,
					NoAutoCorrect: true,
					Value:         value,
					OnChange:      onChange,
				}, editorFieldHeight),
			},
		}
	}
	return ui.Dialog{
		TestID: "username-generator-dialog",
		Open:   func() bool { return m.UsernameGenOpen.Get() && m.EditDraft.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseUsernameGenerator()
			}
		},
		OnConfirm: m.UseGeneratedUsername,
		Title:     locales.GenerateUsername(cx),
		Children: []core.Node{
			card(core.View{
				Class: "flex-row items-center gap-2 pl-4 pr-2 py-3 min-h-[56px]",
				Children: []core.Node{
					core.Dynamic(func(cx *core.Scope) core.Node {
						if name := m.UsernameGenResult.Get(); name != "" {
							return core.Text{
								TestID:     "username-generator-output",
								Class:      "flex-1 text-[16px] font-mono font-medium text-gv-fg",
								Selectable: core.SelectableOn,
								Content:    name,
							}
						}
						hint := locales.UsernameNeedsDomain(cx)
						if usernameType() == gen.UsernamePlusEmail {
							hint = locales.UsernameNeedsEmail(cx)
						}
						return core.Text{TestID: "username-generator-hint", Class: "flex-1 text-[13px] text-gv-fg3", Content: hint}
					}),
					ui.Button{
						TestID:   "username-generator-regenerate",
						Icon:     lucide.RefreshCw,
						Label:    locales.Regenerate(cx),
						Variant:  ui.ButtonGhost,
						IconSize: 14,
						Disabled: func() bool { return m.UsernameGenResult.Get() == "" },
						OnPress:  m.RegenerateUsername,
					},
				},
			}),
			card(
				optionRow(locales.Type(cx), "", ui.Select[gen.UsernameType]{
					TestID: "username-generator-type",
					Options: []ui.Option[gen.UsernameType]{
						{Value: gen.UsernameWord, Label: locales.UsernameRandomWord(cx)},
						{Value: gen.UsernamePlusEmail, Label: locales.UsernamePlusEmail(cx)},
						{Value: gen.UsernameCatchAll, Label: locales.UsernameCatchAll(cx)},
					},
					Value:    usernameType,
					OnChange: func(t gen.UsernameType) { m.updateUsernameGen(func(p *UsernameGenPrefs) { p.Type = t }) },
				}),
				core.Dynamic(func(cx *core.Scope) core.Node {
					switch usernameType() {
					case gen.UsernamePlusEmail:
						return field("username-generator-email", locales.Email(cx), locales.PlusEmailDetail(cx), locales.EmailPlaceholder(cx),
							m.UsernameGenEmail.Get,
							func(v string) { m.UsernameGenEmail.Set(v); m.RegenerateUsername() })
					case gen.UsernameCatchAll:
						return field("username-generator-domain", locales.CatchAllDomain(cx), locales.CatchAllDomainDetail(cx), "example.com",
							func() string { return m.Prefs.Get().UsernameGen.Domain },
							func(v string) { m.updateUsernameGen(func(p *UsernameGenPrefs) { p.Domain = v }) })
					}
					return core.View{
						Children: []core.Node{
							toggle("username-generator-capitalize", locales.UsernameCapitalize(cx), "", func(p UsernameGenPrefs) bool { return p.Capitalize }, func(p *UsernameGenPrefs, v bool) { p.Capitalize = v }),
							core.View{Class: "h-px ml-4 bg-gv-line-soft"},
							toggle("username-generator-number", locales.IncludeNumber(cx), locales.UsernameIncludeNumberDetail(cx), func(p UsernameGenPrefs) bool { return p.IncludeNumber }, func(p *UsernameGenPrefs, v bool) { p.IncludeNumber = v }),
						},
					}
				}),
			),
		},
		Footer: []core.Node{
			ui.Button{Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, OnPress: m.CloseUsernameGenerator},
			ui.Button{
				TestID:   "username-generator-use",
				Text:     locales.UseUsername(cx),
				Variant:  ui.ButtonPrimary,
				Disabled: func() bool { return m.UsernameGenResult.Get() == "" },
				OnPress:  m.UseGeneratedUsername,
			},
		},
	}
}
