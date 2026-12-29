package ui

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func (m *AppModel) showingSignInScreen() bool {
	return (m.LockState.Get() == state.StatusLoggedOut || m.CanReturnToUnlock()) &&
		m.TwoFactor.Get() == nil && m.NewDevice.Get() == nil && !m.SSOWaiting.Get()
}

func (m *AppModel) FileDragEnter() {
	if !m.showingSignInScreen() || m.LoginBusy.Get() || m.ProfileImportBusy.Get() {
		return
	}
	m.loginDropDepth++
	m.LoginDropActive.Set(true)
}

func (m *AppModel) FileDragLeave() {
	if m.loginDropDepth > 0 {
		m.loginDropDepth--
	}
	if m.loginDropDepth == 0 {
		m.LoginDropActive.Set(false)
	}
}

func (m *AppModel) resetFileDrag() {
	m.loginDropDepth = 0
	m.LoginDropActive.Set(false)
}

func (m *AppModel) clearProfileImportState() {
	m.profileImportOp++
	m.resetFileDrag()
	if m.profileImportPending != nil {
		crypto.ZeroBytes(m.profileImportPending)
		m.profileImportPending = nil
	}
	m.ProfileImportOpen.Set(false)
	m.ProfileImportName.Set("")
	m.ProfileImportPW.Set("")
	m.ProfileImportError.Set("")
	m.ProfileImportBusy.Set(false)
}

func (m *AppModel) clearProfileExportState() {
	m.profileExportOp++
	m.ProfileExportOpen.Set(false)
	m.ProfileExportServer.Set("")
	m.ProfileExportEmail.Set("")
	m.ProfileExportMode.Set(AuthModePassword)
	m.ProfileExportClientID.Set("")
	m.ProfileExportClientSecret.Set("")
	m.ProfileExportPW.Set("")
	m.ProfileExportPW2.Set("")
	m.ProfileExportError.Set("")
	m.ProfileExportBusy.Set(false)
}

func (m *AppModel) CloseProfileImportDialog() {
	m.clearProfileImportState()
	m.ReleaseSecureInput()
}

func (m *AppModel) CloseProfileExportDialog() {
	m.clearProfileExportState()
	m.ReleaseSecureInput()
}

func (m *AppModel) DropLoginProfile(uris []string) {
	m.resetFileDrag()
	if !m.showingSignInScreen() || m.LoginBusy.Get() || m.ProfileImportBusy.Get() || len(uris) == 0 {
		return
	}
	if len(uris) > 1 {
		m.LoginError.Set(locales.ProfileDropSingle(m.Scope))
		return
	}
	f, err := core.FileFromURL(uris[0])
	if err != nil {
		m.LoginError.Set(locales.ProfileReadFailed(m.Scope, err.Error()))
		return
	}
	m.loadLoginProfileFile(f)
}

func (m *AppModel) PickLoginProfile(cx *core.Scope) {
	if !m.showingSignInScreen() || m.LoginBusy.Get() || m.ProfileImportBusy.Get() {
		return
	}
	gen := m.LockGeneration()
	op := m.profileImportOp
	cx.PickFiles(core.PickFilesOptions{
		Title:     locales.ProfilePickerTitle(cx),
		Button:    locales.ImportButton(cx),
		Types:     []string{".bwcred", ".gvprofile", ".json"},
		TypesName: locales.ProfilePickerTypes(cx),
	}, func(files []core.File, err error) {
		if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
			return
		}
		if err != nil {
			m.LoginError.Set(locales.ProfileReadFailed(m.Scope, err.Error()))
			return
		}
		if len(files) == 0 {
			return
		}
		m.loadLoginProfileFile(files[0])
	})
}

func (m *AppModel) loadLoginProfileFile(f core.File) {
	if f.Size > loginprofile.MaxFileSize {
		m.LoginError.Set(m.profileLoadError(loginprofile.ErrProfileTooLarge))
		return
	}
	gen := m.LockGeneration()
	m.profileImportOp++
	op := m.profileImportOp
	m.ProfileImportBusy.Set(true)

	go func() {
		data, err := readBoundedProfileFile(f)
		if err != nil {
			crypto.ZeroBytes(data)
			m.Scope.Post(func() {
				if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
					return
				}
				m.ProfileImportBusy.Set(false)
				m.LoginError.Set(m.profileLoadError(err))
			})
			return
		}

		switch loginprofile.DetectFileKind(data) {
		case loginprofile.FileKindGVProfile:
			m.Scope.Post(func() {
				if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
					crypto.ZeroBytes(data)
					return
				}
				m.ProfileImportBusy.Set(false)
				if err := loginprofile.ValidateContainer(data); err != nil {
					crypto.ZeroBytes(data)
					m.LoginError.Set(m.profileLoadError(err))
					return
				}
				if m.profileImportPending != nil {
					crypto.ZeroBytes(m.profileImportPending)
				}
				m.profileImportPending = data
				m.LoginError.Set("")
				m.ProfileImportName.Set(f.Name)
				m.ProfileImportPW.Set("")
				m.ProfileImportError.Set("")
				m.ProfileImportOpen.Set(true)
			})
		case loginprofile.FileKindBWCred:
			cred, decErr := loginprofile.DecryptBWCred(data)
			crypto.ZeroBytes(data)
			m.Scope.Post(func() {
				if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
					return
				}
				m.ProfileImportBusy.Set(false)
				if decErr != nil {
					m.LoginError.Set(m.profileLoadError(decErr))
					return
				}
				m.applyBWCred(cred)
			})
		default:
			crypto.ZeroBytes(data)
			m.Scope.Post(func() {
				if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
					return
				}
				m.ProfileImportBusy.Set(false)
				m.LoginError.Set(m.profileLoadError(loginprofile.ErrInvalidProfile))
			})
		}
	}()
}

func (m *AppModel) applyBWCred(cred *loginprofile.BWCred) {
	if cred == nil {
		return
	}
	if m.signInPinned() {
		acct := m.Core.Account()
		if crypto.NormalizeEmail(cred.Email) != crypto.NormalizeEmail(acct.Email) {
			m.LoginError.Set(locales.ProfileDifferentEmail(m.Scope))
			return
		}
		if trusted := m.ReSignInServer.Get(); trusted != "" && !sameServerOrigin(trusted, cred.ServerURL) {
			m.LoginError.Set(locales.ProfileDifferentServer(m.Scope))
			return
		}
	}

	m.CloseProfileImportDialog()
	m.LoginError.Set("")
	m.LoginShowPW.Set(false)
	m.LoginShowClientSecret.Set(false)
	if !m.signInPinned() || m.ReSignInServer.Get() == "" {
		m.LoginServer.Set(cred.ServerURL)
		m.LoginPreset.Set(ServerPresetOf(cred.ServerURL))
	}
	if !m.signInPinned() {
		m.LoginEmail.Set(cred.Email)
	}
	m.LoginAuthMode.Set(AuthModeAPIKey)
	m.LoginClientID.Set(cred.ClientID)
	m.LoginClientSecret.Set(cred.ClientSecret)
	m.LoginPassword.Set(cred.Password)

	if cred.Password != "" {
		m.loginFromBWCred = true
		m.Login()
		return
	}
	m.loginFromBWCred = false
	m.LoginPasswordRef.Focus()
	m.Scope.Post(func() {
		if m.showingSignInScreen() && !m.ProfileImportOpen.Get() {
			m.LoginPasswordRef.Focus()
		}
	})
}

func readBoundedProfileFile(f core.File) ([]byte, error) {
	if f.Temporary && f.Path != "" {
		defer os.Remove(f.Path)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, loginprofile.MaxFileSize+1))
	if err != nil {
		crypto.ZeroBytes(data)
		return nil, err
	}
	if len(data) > loginprofile.MaxFileSize {
		crypto.ZeroBytes(data)
		return nil, loginprofile.ErrProfileTooLarge
	}
	return data, nil
}

func (m *AppModel) ConfirmProfileImport() {
	if m.ProfileImportBusy.Get() || len(m.profileImportPending) == 0 || !m.showingSignInScreen() {
		return
	}
	pw := m.ProfileImportPW.Get()
	if pw == "" {
		m.ProfileImportError.Set(locales.ProfileEnterPassphrase(m.Scope))
		return
	}
	m.ReleaseSecureInput()
	m.ProfileImportBusy.Set(true)
	m.ProfileImportError.Set("")
	gen := m.LockGeneration()
	m.profileImportOp++
	op := m.profileImportOp
	pwBytes := []byte(pw)
	data := bytes.Clone(m.profileImportPending)

	go func() {
		defer crypto.ZeroBytes(pwBytes)
		defer crypto.ZeroBytes(data)
		prof, err := loginprofile.Decrypt(data, pwBytes)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() || op != m.profileImportOp || !m.showingSignInScreen() {
				return
			}
			m.ProfileImportBusy.Set(false)
			if errors.Is(err, loginprofile.ErrWrongPassphrase) {
				m.ProfileImportError.Set(locales.ProfileWrongPassphrase(m.Scope))
				return
			}
			if err != nil {
				m.CloseProfileImportDialog()
				m.LoginError.Set(m.profileLoadError(err))
				return
			}
			if m.signInPinned() {
				acct := m.Core.Account()
				if crypto.NormalizeEmail(prof.Email) != crypto.NormalizeEmail(acct.Email) {
					m.CloseProfileImportDialog()
					m.LoginError.Set(locales.ProfileDifferentEmail(m.Scope))
					return
				}
				if trusted := m.ReSignInServer.Get(); trusted != "" && !sameServerOrigin(trusted, prof.ServerURL) {
					m.CloseProfileImportDialog()
					m.LoginError.Set(locales.ProfileDifferentServer(m.Scope))
					return
				}
			}

			m.CloseProfileImportDialog()
			m.LoginError.Set("")
			m.LoginPassword.Set("")
			m.LoginShowPW.Set(false)
			m.LoginShowClientSecret.Set(false)
			if !m.signInPinned() || m.ReSignInServer.Get() == "" {
				m.LoginServer.Set(prof.ServerURL)
				m.LoginPreset.Set(ServerPresetOf(prof.ServerURL))
			}
			if !m.signInPinned() {
				m.LoginEmail.Set(prof.Email)
			}
			if prof.AuthMode == loginprofile.AuthModeAPIKey {
				m.LoginAuthMode.Set(AuthModeAPIKey)
				m.LoginClientID.Set(prof.ClientID)
				m.LoginClientSecret.Set(prof.ClientSecret)
			} else {
				m.LoginAuthMode.Set(AuthModePassword)
				m.LoginClientID.Set("")
				m.LoginClientSecret.Set("")
			}
			m.LoginPasswordRef.Focus()
			m.Scope.Post(func() {
				if m.showingSignInScreen() && !m.ProfileImportOpen.Get() {
					m.LoginPasswordRef.Focus()
				}
			})
		})
	}()
}

func (m *AppModel) StartExportLoginProfile() {
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.ResetIdleTimer()
	acct := m.Core.Account()
	server := m.Core.TrustedServerURL(acct.ID)
	if server == "" {
		server = strings.TrimSpace(m.Prefs.Get().ServerURL)
	}
	email := acct.Email
	if email == "" {
		email = strings.TrimSpace(m.Prefs.Get().Email)
	}
	m.clearProfileExportState()
	m.ProfileExportServer.Set(server)
	m.ProfileExportEmail.Set(email)
	m.ProfileExportOpen.Set(true)
}

func (m *AppModel) ConfirmProfileExport(cx *core.Scope) {
	if m.ProfileExportBusy.Get() || m.LockState.Get() != state.StatusUnlocked {
		return
	}
	server := strings.TrimSpace(m.ProfileExportServer.Get())
	email := strings.TrimSpace(m.ProfileExportEmail.Get())
	mode := m.ProfileExportMode.Get()
	clientID := strings.TrimSpace(m.ProfileExportClientID.Get())
	clientSecret := strings.TrimSpace(m.ProfileExportClientSecret.Get())
	pw := m.ProfileExportPW.Get()
	pw2 := m.ProfileExportPW2.Get()

	if server == "" || email == "" {
		m.ProfileExportError.Set(locales.ProfileExportFieldsRequired(m.Scope))
		return
	}
	prof := loginprofile.Profile{
		ServerURL: server,
		Email:     email,
		AuthMode:  string(mode),
	}
	if mode == AuthModeAPIKey {
		if clientID == "" || clientSecret == "" {
			m.ProfileExportError.Set(locales.ProfileExportApiKeyRequired(m.Scope))
			return
		}
		prof.ClientID = clientID
		prof.ClientSecret = clientSecret
	}
	if err := prof.Validate(); err != nil {
		m.ProfileExportError.Set(m.profileLoadError(err))
		return
	}
	if utf8.RuneCountInString(pw) < loginprofile.MinPassphraseRunes {
		m.ProfileExportError.Set(locales.ProfileExportMinLength(m.Scope, loginprofile.MinPassphraseRunes))
		return
	}
	if pw != pw2 {
		m.ProfileExportError.Set(locales.ProfileExportMismatch(m.Scope))
		return
	}

	m.ReleaseSecureInput()
	m.ProfileExportBusy.Set(true)
	m.ProfileExportError.Set("")
	gen := m.LockGeneration()
	m.profileExportOp++
	op := m.profileExportOp
	pwBytes := []byte(pw)

	go func() {
		defer crypto.ZeroBytes(pwBytes)
		data, err := loginprofile.Encrypt(prof, pwBytes, loginprofile.DefaultKDF)
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) || op != m.profileExportOp {
				crypto.ZeroBytes(data)
				return
			}
			m.ProfileExportBusy.Set(false)
			if err != nil {
				crypto.ZeroBytes(data)
				m.ProfileExportError.Set(err.Error())
				return
			}
			m.CloseProfileExportDialog()
			name := "govault-login-profile-" + time.Now().Format("20060102") + ".gvprofile"
			m.chooseSavePath(cx, name, func(target saveTarget, err error) {
				if err != nil || target.dir == "" || !m.StillUnlocked(gen) {
					crypto.ZeroBytes(data)
					if err != nil {
						m.ShowToast(ui.ToastError, locales.ProfileExportFailed(cx), err.Error())
					}
					return
				}
				go func() {
					path, published, err := m.savePrivateFile(gen, target, data)
					m.Scope.Post(func() {
						switch {
						case err != nil:
							m.ShowToast(ui.ToastError, locales.ProfileExportFailed(cx), err.Error())
						case published:
							m.ShowToast(ui.ToastSuccess, locales.ProfileExportSaved(cx), filepath.Base(path))
						}
					})
				}()
			})
		})
	}()
}

func profileImportDialog(m *AppModel) core.Node {
	cx := m.Scope
	return ui.Dialog{
		TestID: "profile-import-dialog",
		Open:   m.ProfileImportOpen.Get,
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseProfileImportDialog()
			}
		},
		OnConfirm: m.ConfirmProfileImport,
		Title:     locales.ProfileImportTitle(cx),
		DescriptionFunc: func() string {
			if name := m.ProfileImportName.Get(); name != "" {
				return locales.ProfileImportDescNamed(m.Scope, name)
			}
			return locales.ProfileImportDescDefault(m.Scope)
		},
		Children: []core.Node{
			ui.Input{
				TestID:        "profile-import-passphrase",
				OnBlur:        settleSecureInput,
				Placeholder:   locales.ProfilePassphrase(cx),
				Masked:        true,
				AutoFocus:     true,
				NoAutoCorrect: true,
				Value:         m.ProfileImportPW.Get,
				OnChange:      m.ProfileImportPW.Set,
				OnSubmit:      func(string) { m.ConfirmProfileImport() },
				Disabled:      m.ProfileImportBusy.Get,
			},
			core.Show{
				When: func() bool { return m.ProfileImportError.Get() != "" },
				Then: func(cx *core.Scope) core.Node {
					return core.Text{TestID: "profile-import-error", Class: "text-[12px] text-gv-danger", ContentFunc: m.ProfileImportError.Get}
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				TestID:   "profile-import-cancel",
				Text:     locales.Cancel(cx),
				Variant:  ui.ButtonSecondary,
				Disabled: m.ProfileImportBusy.Get,
				OnPress:  m.CloseProfileImportDialog,
			},
			ui.Button{
				TestID:  "profile-import-confirm",
				Text:    locales.Decrypt(cx),
				Variant: ui.ButtonPrimary,
				Busy:    m.ProfileImportBusy.Get,
				OnPress: m.ConfirmProfileImport,
			},
		},
	}
}

func profileExportDialog(cx *core.Scope, m *AppModel) core.Node {
	apiMode := func() bool { return m.ProfileExportMode.Get() == AuthModeAPIKey }
	busy := m.ProfileExportBusy.Get
	return ui.Dialog{
		TestID: "profile-export-dialog",
		Open:   m.ProfileExportOpen.Get,
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.CloseProfileExportDialog()
			}
		},
		OnConfirm:   func() { m.ConfirmProfileExport(cx) },
		Title:       locales.ProfileExportTitle(cx),
		Description: locales.ProfileExportDesc(cx),
		Children: []core.Node{
			ui.Tabs[LoginAuthMode]{
				TestID: "profile-export-mode",
				Equal:  true,
				Label:  locales.LoginModeLabel(cx),
				Options: []ui.Option[LoginAuthMode]{
					{Value: AuthModePassword, Label: locales.LoginModePassword(cx), TestID: "profile-export-mode-password", Disabled: busy},
					{Value: AuthModeAPIKey, Label: locales.LoginModeApiKey(cx), TestID: "profile-export-mode-apikey", Disabled: busy},
				},
				Value: m.ProfileExportMode.Get,
				OnChange: func(mode LoginAuthMode) {
					m.ProfileExportMode.Set(mode)
					m.ProfileExportError.Set("")
				},
			},
			formField(locales.ServerURL(cx), authInput(base.Input{
				TestID:        "profile-export-server",
				Placeholder:   "https://vault.example.com",
				NoAutoCorrect: true,
				Value:         m.ProfileExportServer.Get,
				OnChange:      m.ProfileExportServer.Set,
				Disabled:      busy,
			})),
			formField(locales.Email(cx), authInput(base.Input{
				TestID:        "profile-export-email",
				Placeholder:   locales.EmailPlaceholder(cx),
				NoAutoCorrect: true,
				Value:         m.ProfileExportEmail.Get,
				OnChange:      m.ProfileExportEmail.Set,
				Disabled:      busy,
			})),
			core.Show{
				When: apiMode,
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						Class: "gap-3",
						Children: []core.Node{
							formField(locales.ClientId(cx), authInput(base.Input{
								TestID:        "profile-export-client-id",
								Placeholder:   "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
								NoAutoCorrect: true,
								Value:         m.ProfileExportClientID.Get,
								OnChange:      m.ProfileExportClientID.Set,
								Disabled:      busy,
							})),
							formField(locales.ClientSecret(cx), authInput(base.Input{
								TestID:        "profile-export-client-secret",
								OnBlur:        settleSecureInput,
								Placeholder:   locales.ClientSecretPlaceholder(cx),
								Masked:        true,
								NoAutoCorrect: true,
								Value:         m.ProfileExportClientSecret.Get,
								OnChange:      m.ProfileExportClientSecret.Set,
								Disabled:      busy,
							})),
						},
					}
				},
			},
			formField(locales.ProfilePassphrase(cx), authInput(base.Input{
				TestID:        "profile-export-passphrase",
				OnBlur:        settleSecureInput,
				Placeholder:   locales.ProfilePassphraseMinPlaceholder(cx),
				Masked:        true,
				AutoFocus:     true,
				NoAutoCorrect: true,
				Value:         m.ProfileExportPW.Get,
				OnChange:      m.ProfileExportPW.Set,
				Disabled:      busy,
			})),
			formField(locales.ProfileConfirmPassphrase(cx), authInput(base.Input{
				TestID:        "profile-export-passphrase-confirm",
				OnBlur:        settleSecureInput,
				Placeholder:   locales.ProfileConfirmPassphrase(cx),
				Masked:        true,
				NoAutoCorrect: true,
				Value:         m.ProfileExportPW2.Get,
				OnChange:      m.ProfileExportPW2.Set,
				OnSubmit:      func(string) { m.ConfirmProfileExport(cx) },
				Disabled:      busy,
			})),
			core.Show{
				When: func() bool { return m.ProfileExportError.Get() != "" },
				Then: func(cx *core.Scope) core.Node {
					return core.Text{TestID: "profile-export-error", Class: "text-[12px] text-gv-danger", ContentFunc: m.ProfileExportError.Get}
				},
			},
		},
		Footer: []core.Node{
			ui.Button{
				TestID:   "profile-export-cancel",
				Text:     locales.Cancel(cx),
				Variant:  ui.ButtonSecondary,
				Disabled: busy,
				OnPress:  m.CloseProfileExportDialog,
			},
			ui.Button{
				TestID:  "profile-export-confirm",
				Text:    locales.Export(cx),
				Variant: ui.ButtonPrimary,
				Busy:    busy,
				OnPress: func() { m.ConfirmProfileExport(cx) },
			},
		},
	}
}

func (m *AppModel) profileLoadError(err error) string {
	switch {
	case errors.Is(err, loginprofile.ErrProfileTooLarge):
		return locales.ProfileTooLarge(m.Scope)
	case errors.Is(err, loginprofile.ErrInvalidProfile), errors.Is(err, loginprofile.ErrInvalidBWCred):
		return locales.ProfileInvalidFormat(m.Scope)
	case errors.Is(err, loginprofile.ErrWrongPassphrase):
		return locales.ProfileWrongPassphrase(m.Scope)
	default:
		return locales.ProfileReadFailed(m.Scope, err.Error())
	}
}

func sameServerOrigin(a, b string) bool {
	pa, errA := url.Parse(strings.TrimSpace(a))
	pb, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
	}
	return strings.EqualFold(pa.Scheme, pb.Scheme) && strings.EqualFold(pa.Host, pb.Host)
}
