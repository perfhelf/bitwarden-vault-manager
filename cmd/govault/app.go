package main

import (
	"context"
	_ "embed"
	"path/filepath"
	"runtime"
	"time"

	"github.com/txchen/govault/cmd/govault/clitool"
	"github.com/txchen/govault/cmd/govault/demo"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"

	"github.com/txchen/govault/cmd/govault/locales"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

// trayTemplatePNG is the app icon shield and keyhole as a 32x36 template
// image, drawn 18 points tall in the menu bar colors.
//
//go:embed assets/TrayTemplate.png
var trayTemplatePNG []byte

// trayColorPNG is the app icon at 64x64 for the Windows notification area
// and Linux trays, which draw icons as they are, so a black template glyph
// would vanish on a dark taskbar.
//
//go:embed assets/TrayIcon.png
var trayColorPNG []byte

type DesktopShell struct {
	scope     *core.Scope
	dataDir   string
	clipboard *ClipboardAdapter
	favicons  *govaultui.FaviconStore
	sshAgent  *sshAgentHost
	service   *state.Service
	model     *govaultui.AppModel

	mainWin     *desktop.Window
	demoWin     *desktop.Window
	windowScope *core.Scope
	winTrack    *govaultui.WindowTracker
	trayScope   *core.Scope
	tray        trayIcon
	// newTray adds the tray icon; tests record it instead.
	newTray func(cx *core.Scope, opts desktop.TrayOptions) trayIcon
}

func NewDesktopShell(app *core.Scope, demoMode bool) *DesktopShell {
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
	if demoMode {
		return newDemoShell(app)
	}

	dataDir := ensureDataDir(app)
	keychain := NewBiometricSecretStore(NewSecretStoreAdapter(app.Secrets()), newHardwareKeychain())
	var secrets store.SecretStore = keychain
	var session *sessionKeys
	if runtime.GOOS == "windows" {
		session = &sessionKeys{credentials: keychain.fallback}
		secrets = session
		app.Cleanup(session.Clear)
	}
	clip := NewClipboardAdapter(app)
	app.Effect(func() { keychain.SetPrompt(locales.For(app).KeychainPromptReason()) })

	shell := &DesktopShell{
		scope:     app,
		dataDir:   dataDir,
		clipboard: clip,
		sshAgent:  newSSHAgentHost(runtime.GOOS, dataDir),
	}
	if cacheDir := app.CacheDir(); cacheDir != "" {
		shell.favicons = govaultui.NewFaviconStore(govaultui.FaviconStoreConfig{CacheDir: filepath.Join(cacheDir, "icons")})
	}

	tempPrefs := core.NewPersisted(app, govaultui.DefaultPrefsKey, govaultui.DefaultUserPrefs(), core.PersistOptions{Version: 1})
	initialPrefs := govaultui.EnsureDeviceID(tempPrefs)

	meta := DiscoverAccountSnapshot(dataDir, initialPrefs.AccountID)
	accountID := initialPrefs.AccountID
	if meta != nil {
		accountID = meta.AccountID
	}

	svc, err := state.NewService(state.ServiceConfig{
		LocalUnlockStore: keyring.System,
		Store:            store.NewFileStore(dataDir),
		Secrets:          secrets,
		AccountID:        accountID,
		DeviceID:         initialPrefs.DeviceID,
		DeviceName:       "GoVault Plus Desktop",
		DeviceType:       deviceTypeForOS(),
		OnStatusChange: func(st state.LockStatus, attempt uint64) {
			if shell.service.AuthAttempt() != attempt {
				return
			}
			if st != state.StatusUnlocked {
				if m := shell.model; m != nil {
					m.RevokePending()
				}
				if st == state.StatusLocked {
					shell.sshAgent.Lock()
				} else {
					shell.sshAgent.Clear()
				}
			}
			app.Post(func() {
				if shell.model == nil || shell.service.Status() != st || shell.service.AuthAttempt() != attempt {
					return
				}
				if st != state.StatusUnlocked {
					if shell.model.LockState.Get() != st {
						shell.model.ServiceLeftUnlocked(st)
					}
					return
				}
				if !shell.model.AddingAccount.Get() {
					shell.model.LockState.Set(st)
				}
				_ = shell.service.StartRealtime(context.Background())
			})
		},
		OnVaultUpdated: func() {
			attempt := shell.service.AuthAttempt()
			app.Post(func() {
				if shell.model != nil && shell.service.AuthAttempt() == attempt && shell.model.LockState.Get() == state.StatusUnlocked {
					shell.model.RefreshVaultData()
				}
			})
		},
	})
	if err != nil {
		panic(err)
	}
	shell.service = svc

	hooks := shell.platformHooks(secrets)
	hooks.LocalUnlock = svc
	hooks.AutoLogin = loginprofile.NewAutoLoginStore(dataDir)
	hooks.BiometricHardwareBound = keychain.HardwareBound
	if session != nil {
		session.hello = platformHelloStore(svc.TrustedServerURL)
		if h := session.hello; h != nil {
			hooks.EnrollHello = func(id string, attempt uint64, reason string) error {
				return svc.EnrollUserKey(id, attempt, func(raw []byte, commit func(func() error) error) error { return h.enroll(id, raw, reason, commit) })
			}
			hooks.UnlockHello = h.unlock
			hooks.HasPersistentHello = h.hasReceipt
		}
		hooks.SessionKeyAvailable = session.Has
		hooks.ClearSessionKey = session.Clear
	}
	hooks.ListAccounts = func() []govaultui.AccountSnapshotMeta { return ListAccountSnapshots(dataDir) }
	hooks.SwitchAccount = svc.SwitchAccount
	hooks.ClearSessionEnrollment = svc.ClearSessionEnrollment
	hooks.SetAccountBiometric = svc.SetAccountBiometric
	hooks.VerifyMasterPassword = func(accountID string, password []byte) error {
		return VerifyMasterPasswordOffline(dataDir, accountID, password)
	}

	shell.model = govaultui.NewAppModel(app, svc, hooks)
	if meta != nil {
		shell.model.ApplySnapshotMeta(meta)
	}
	if session != nil && session.hello != nil && accountID != "" && session.hello.hasReceipt(accountID) {
		shell.model.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs {
			if p.AccountID == accountID {
				p.PersistentHello = true
				p.BiometricEnabled = true
			}
			return p
		})
	}
	shell.finishSetup()
	return shell
}

func (s *DesktopShell) platformHooks(secrets store.SecretStore) govaultui.PlatformHooks {
	app := s.scope
	hooks := govaultui.PlatformHooks{
		Secrets:              secrets,
		CopySecret:           s.clipboard.CopySecret,
		CopyPlain:            s.clipboard.CopyPlain,
		IsClipboardConcealed: s.clipboard.IsConcealed,
		SetLaunchAtLogin: func(on bool) {
			desktop.SetLaunchAtLogin(app, on)
		},
		SetDockVisible: func(on bool) {
			if runtime.GOOS == "darwin" {
				desktop.SetDockVisible(app, on)
			}
		},
		SetTrayVisible:     s.SetTrayVisible,
		ReleaseSecureInput: ReleaseSecureInput,
		SleepLockSupported: sleepLockSupported,
		Favicons:           s.favicons,
		ChooseSavePath:     chooseSavePath,
		OpenDemo:           s.OpenDemoWindow,
	}
	if s.sshAgent != nil {
		hooks.SSHAgent = s.sshAgent
		hooks.ShowSSHApproval = s.OpenMainWindow
	}
	if runtime.GOOS == "darwin" {
		if tool, err := clitool.New(); err == nil {
			hooks.CommandLineTool = tool
		}
	}
	return hooks
}

func (s *DesktopShell) finishSetup() {
	app := s.scope
	shell := s
	clip := s.clipboard

	installApplicationMenu(app, runtime.GOOS, shell.accountMenu)

	p := shell.model.Prefs.Get()
	shell.restoreHiddenDock()
	shell.SetTrayVisible(p.ShowTrayIcon)
	shell.model.BindGlobalShortcut(app, shell.toggleMainWindow)

	desktop.OnReopen(app, shell.OpenMainWindow)

	app.Effect(func() {
		if app.Env().Lifecycle() != core.LifecycleActive {
			ReleaseSecureInput(true)
		}
	})

	if stop, err := startSleepLockListener(func() {
		app.Post(func() { shell.model.LockOnSystemEvent() })
	}); err == nil {
		app.Cleanup(stop)
	}

	if stop, err := startMouseNavigation(
		func() { app.Post(shell.model.GoBackFromSystem) },
		func() { app.Post(shell.model.GoForwardFromSystem) },
	); err == nil {
		app.Cleanup(stop)
	}

	app.Cleanup(func() {
		if shell.winTrack != nil {
			shell.winTrack.Flush()
		}
		clip.ClearOnQuit()
		shell.removeTray()
	})

	if !desktop.LaunchedAtLogin(app) || !p.ShowTrayIcon {
		shell.OpenMainWindow()
	}
}

func (s *DesktopShell) trayMenu() []desktop.MenuItem {
	unlocked := s.model.LockState.Get() == state.StatusUnlocked
	offline := s.model.SyncState.Get() == govaultui.SyncOffline
	msgs := locales.For(s.scope)
	items := []desktop.MenuItem{
		{Label: msgs.OpenGoVault(), OnSelect: s.OpenMainWindow},
		{Separator: true},
		{
			Label:    msgs.SyncNowMenu(),
			Disabled: !unlocked || offline,
			OnSelect: func() { s.model.SyncNow(false) },
		},
	}
	if unlocked {
		items = append(items, desktop.MenuItem{
			Label:    msgs.LockNow(),
			OnSelect: s.model.Lock,
		})
	}
	if accounts := s.accountMenu(); accounts != nil {
		items = append(items, desktop.MenuItem{Label: msgs.Account(), Items: accounts})
	}
	items = append(items,
		desktop.MenuItem{Separator: true},
		desktop.MenuItem{Label: msgs.QuitGoVault(), OnSelect: s.scope.Quit},
	)
	return items
}

func (s *DesktopShell) accountMenu() []desktop.MenuItem {
	items := s.model.AccountMenuItems()
	for i := range items {
		if selected := items[i].OnSelect; selected != nil {
			items[i].OnSelect = func() {
				s.OpenMainWindow()
				selected()
			}
		}
	}
	return items
}

func (s *DesktopShell) toggleMainWindow() {
	cx := s.windowScope
	if cx != nil && s.mainWin.Visible() && !desktop.Minimized(cx) && cx.Env().Lifecycle() == core.LifecycleActive {
		if cx.Env().OS() != core.OSMacOS && !s.model.Prefs.Get().ShowTrayIcon {
			desktop.MinimizeWindow(cx)
		} else {
			s.mainWin.Hide()
			s.restoreHiddenDock()
		}
		return
	}
	s.OpenMainWindow()
	s.scope.Post(s.model.FocusShortcutTarget)
}

// LaunchServices can promote a running accessory app when reopening its bundle.
func (s *DesktopShell) restoreHiddenDock() {
	p := s.model.Prefs.Get()
	if p.HideDockIcon && p.ShowTrayIcon && s.model.Hooks.SetDockVisible != nil {
		s.model.Hooks.SetDockVisible(false)
	}
}

func (s *DesktopShell) OpenMainWindow() {
	s.restoreHiddenDock()
	if s.mainWin != nil && !s.mainWin.Closed() {
		s.mainWin.Focus()
		return
	}

	frame, width, height, maximize := govaultui.MainWindowPlacement(s.model.Prefs.Get().MainWindow)
	track := govaultui.NewWindowTracker(s.model.SaveMainWindow, s.scope.Post)
	s.winTrack = track
	s.mainWin = desktop.OpenWindow(s.scope, desktop.WindowOptions{
		Title:  "GoVault Plus",
		Key:    "main",
		Width:  width,
		Height: height,
		Frame:  frame,
		Constraints: desktop.WindowConstraints{
			MinWidth:  govaultui.MainWindowMinWidth,
			MinHeight: govaultui.MainWindowMinHeight,
		},
	}, func(cx *core.Scope) core.Node {
		s.windowScope = cx
		cx.Cleanup(func() { s.windowScope = nil })
		win := desktop.CurrentWindow(cx)
		if runtime.GOOS != "darwin" {
			desktop.SetMenuBar(cx, desktop.MenuBarAutoHide)
		}
		cx.Effect(func() {
			track.Observe(desktop.Frame(cx), desktop.Maximized(cx), desktop.FullScreen(cx))
		})
		if maximize {
			cx.Post(func() {
				if !desktop.Maximized(cx) {
					desktop.ToggleMaximize(cx)
				}
			})
		}
		cx.Effect(func() {
			vis := win.Visible() && !desktop.Minimized(cx)
			s.model.SetMainWindowVisible(vis)
		})
		cx.Effect(func() {
			if cx.Env().Lifecycle() != core.LifecycleActive {
				ReleaseSecureInput(true)
			}
		})
		win.OnClosing(cx, func(ev *desktop.WindowClosing) {
			if s.model.EditMode.Get() && s.model.EditDirty.Get() {
				ev.Cancel()
				s.model.GuardDirty(cx, func() {
					win.Close()
				})
			}
		})
		cx.Cleanup(func() {
			track.Flush()
			s.model.SetMainWindowVisible(false)
			s.restoreHiddenDock()
		})
		return govaultui.MainWindowView(cx, s.model)
	})
	desktop.SetMainWindow(s.scope, s.mainWin)
}

func (s *DesktopShell) OpenDemoWindow() {
	if s.demoWin != nil && !s.demoWin.Closed() {
		s.demoWin.Focus()
		return
	}
	_, width, height, _ := govaultui.MainWindowPlacement(nil)
	s.demoWin = desktop.OpenWindow(s.scope, desktop.WindowOptions{
		Title:  "GoVault Plus (Demo)",
		Key:    "demo",
		Width:  width,
		Height: height,
		Constraints: desktop.WindowConstraints{
			MinWidth:  govaultui.MainWindowMinWidth,
			MinHeight: govaultui.MainWindowMinHeight,
		},
	}, func(cx *core.Scope) core.Node {
		demoClip := NewClipboardAdapter(cx)
		hooks := govaultui.PlatformHooks{
			Secrets:    demo.NewSecretStore(),
			CopySecret: demoClip.CopySecret,
			CopyPlain:  demoClip.CopyPlain,
			VerifyMasterPassword: func(_ string, password []byte) error {
				if len(password) == 0 {
					return state.ErrLocked
				}
				return nil
			},
			PrefsKey: "govault.demo.prefs",
		}
		m := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), hooks)
		m.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs {
			p.AccountID = demo.AccountID
			p.Email = demo.Email
			p.ServerURL = demo.ServerURL
			p.BiometricEnabled = true
			p.AutoPromptBiometric = false
			return p
		})
		m.LastSync.Set(time.Now().Add(-2 * time.Minute))
		m.LoginServer.Set(demo.ServerURL)
		m.LoginEmail.Set(demo.Email)
		m.RefreshVaultData()
		m.SelectCipher(cx, "c-github")
		cx.Cleanup(func() {
			s.demoWin = nil
		})
		return govaultui.MainWindowView(cx, m)
	})
}

func (s *DesktopShell) SetTrayVisible(on bool) {
	mode := desktop.ShutdownOnExplicit
	if !on && runtime.GOOS != "darwin" {
		mode = desktop.ShutdownOnLastWindowClose
	}
	desktop.SetShutdownMode(s.scope, mode)
	if on == (s.trayScope != nil) {
		return
	}
	if !on {
		s.removeTray()
		return
	}
	// NSGo gives a new scope, and a tray icon, to the owner running as they
	// are made, not to the scope they are made from. The Settings switch
	// runs under its own row, which a re-render of Settings disposes, so
	// the scope is made under the app scope and the icon under that scope.
	s.scope.Run(func() { s.trayScope = s.scope.Child() })
	icon, template := trayColorPNG, false
	if runtime.GOOS == "darwin" {
		icon, template = trayTemplatePNG, true
	}
	opts := desktop.TrayOptions{
		Icon:     icon,
		Template: template,
		Tooltip:  "GoVault Plus",
		OnClick:  s.OpenMainWindow,
		Menu:     s.trayMenu,
	}
	newTray := s.newTray
	if newTray == nil {
		newTray = addTray
	}
	scope := s.trayScope
	scope.Run(func() { s.tray = newTray(scope, opts) })
}

// trayIcon is the part of a tray icon the shell uses.
type trayIcon interface{ Remove() }

func addTray(cx *core.Scope, opts desktop.TrayOptions) trayIcon {
	if tr := desktop.NewTray(cx, opts); tr != nil {
		return tr
	}
	return nil
}

// removeTray takes the tray icon off the menu bar or notification area now.
func (s *DesktopShell) removeTray() {
	if s.tray != nil {
		s.tray.Remove()
		s.tray = nil
	}
	if s.trayScope != nil {
		s.trayScope.Dispose()
		s.trayScope = nil
	}
}
