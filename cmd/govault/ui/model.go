package ui

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/clitool"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/dedup"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/loginprofile"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
	"github.com/txchen/govault/internal/vaultcore/totp"
	"github.com/txchen/govault/internal/vaultcore/urlcheck"
)

type SyncStatus int

const (
	SyncIdle SyncStatus = iota
	SyncInProgress
	SyncOffline
	SyncAuthExpired
	// SyncPending: a sync fetched nothing it could apply, because changes
	// were committed meanwhile. One automatic retry follows.
	SyncPending
)

// scheduleSyncRetry runs the one retry of a deferred sync, shortly after.
var scheduleSyncRetry = func(retry func()) { time.AfterFunc(2*time.Second, retry) }

type MainRoute int

const (
	RouteVault MainRoute = iota
	RouteGenerator
	RouteSettings
	RouteHealth
	RouteImport
	RouteDedup
	RouteURLCheck
)

type LoginAuthMode string

const (
	AuthModePassword LoginAuthMode = "password"
	AuthModeAPIKey   LoginAuthMode = "apikey"
)

type DedupFilterTab string

const (
	DedupAll      DedupFilterTab = "all"
	DedupExact    DedupFilterTab = "exact"
	DedupSameSite DedupFilterTab = "same-site"
)

type DedupResultSummary struct {
	Merged    int
	Trashed   int
	Failed    int
	Cancelled bool
	FirstErr  string
}

type ToolFolderMode int

const (
	ToolFolderNone ToolFolderMode = iota
	ToolFolderDedupMove
	ToolFolderURLCheckMove
)

type ToolFolderModal struct {
	Open  bool
	Mode  ToolFolderMode
	Count int
}

type UserPrefs struct {
	DeviceID  string            `json:"deviceId"`
	AccountID string            `json:"accountId"`
	ServerURL string            `json:"serverUrl"`
	Email     string            `json:"email"`
	KDF       *crypto.KDFConfig `json:"kdf,omitempty"`
	// Language is the language chosen in Settings, "" the system's.
	Language string `json:"language,omitempty"`
	// Appearance is "light" or "dark" as chosen in Settings, "" the
	// system's.
	Appearance string `json:"appearance,omitempty"`
	AccountPrefs
	LockOnSleep           bool                  `json:"lockOnSleep"`
	ShowFavicons          *bool                 `json:"showFavicons,omitempty"`
	ClipboardClearSeconds int                   `json:"clipboardClearSeconds"`
	LaunchAtLogin         bool                  `json:"launchAtLogin"`
	HideDockIcon          bool                  `json:"hideDockIcon"`
	GlobalHotkeyEnabled   bool                  `json:"globalHotkeyEnabled"`
	GlobalShortcut        string                `json:"globalShortcut"`
	ShowTrayIcon          bool                  `json:"showTrayIcon"`
	SidebarWidth          float32               `json:"sidebarWidth"`
	ListWidth             float32               `json:"listWidth"`
	FoldersCollapsed      bool                  `json:"foldersCollapsed"`
	CollectionsCollapsed  bool                  `json:"collectionsCollapsed"`
	GeneratorMode         string                `json:"generatorMode"`
	PasswordOpts          gen.PasswordOptions   `json:"passwordOpts"`
	PassphraseOpts        gen.PassphraseOptions `json:"passphraseOpts"`
	UsernameGen           UsernameGenPrefs      `json:"usernameGen"`
	MainWindow            *WindowState          `json:"mainWindow,omitempty"`
	// ListSort orders the vault list; "" keeps the default order.
	ListSort      ListSort                `json:"listSort,omitempty"`
	OtherAccounts map[string]AccountPrefs `json:"otherAccounts,omitempty"`
}

type AccountPrefs struct {
	BiometricEnabled    bool `json:"biometricEnabled"`
	PersistentHello     bool `json:"persistentHello,omitempty"`
	AutoPromptBiometric bool `json:"autoPromptBiometric"`
	AutoLockMinutes     int  `json:"autoLockMinutes"`
	SSHAgentEnabled     bool `json:"sshAgentEnabled"`
	SSHAgentFollowVault bool `json:"sshAgentFollowVault,omitempty"`
}

func DefaultUserPrefs() UserPrefs {
	return UserPrefs{
		AccountPrefs:          AccountPrefs{AutoLockMinutes: 15},
		LockOnSleep:           true,
		ClipboardClearSeconds: 30,
		ShowTrayIcon:          true,
		SidebarWidth:          DefaultSidebarWidth,
		ListWidth:             DefaultListWidth,
		GeneratorMode:         "password",
		PasswordOpts: gen.PasswordOptions{
			Length:         20,
			Uppercase:      true,
			Lowercase:      true,
			Numbers:        true,
			Special:        true,
			MinNumbers:     1,
			MinSpecial:     1,
			AvoidAmbiguous: false,
		},
		PassphraseOpts: gen.PassphraseOptions{
			NumWords:   4,
			Separator:  "-",
			Capitalize: true,
			IncludeNum: true,
		},
		UsernameGen: UsernameGenPrefs{Type: gen.UsernameWord, IncludeNumber: true},
	}
}

func (p UserPrefs) FaviconsEnabled() bool { return p.ShowFavicons == nil || *p.ShowFavicons }

func (p *UserPrefs) UnmarshalJSON(data []byte) error {
	type plain UserPrefs
	v := plain(DefaultUserPrefs())
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = UserPrefs(v)
	return nil
}

const (
	DefaultSidebarWidth float32 = 224
	DefaultListWidth    float32 = 300
	MinSidebarWidth     float32 = 180
	MaxSidebarWidth     float32 = 340
	MinListWidth        float32 = 220
	MaxListWidth        float32 = 460
	MinDetailWidth      float32 = 380
)

type AccountSnapshotMeta = state.SnapshotMeta

type PlatformHooks struct {
	Secrets              store.SecretStore
	LocalUnlock          state.LocalUnlockService
	CopySecret           func(secret string, clearAfter time.Duration) (concealed bool, err error)
	CopyPlain            func(text string)
	IsClipboardConcealed func() bool
	SetLaunchAtLogin     func(on bool)
	SetDockVisible       func(on bool)
	SetTrayVisible       func(on bool)
	ReleaseSecureInput   func(force bool)
	SleepLockSupported   bool
	Favicons             *FaviconStore
	DiscoverSnapshot     func(preferredAccountID string) *AccountSnapshotMeta
	// ListAccounts and SwitchAccount offer the accounts with a vault on
	// this device; nil hides the account switcher.
	ListAccounts           func() []AccountSnapshotMeta
	SwitchAccount          func(accountID string) (*AccountSnapshotMeta, error)
	ClearSessionEnrollment func()
	SetAccountBiometric    func(string, uint64, bool) error
	// VerifyMasterPassword checks password against accountID's vault. It
	// runs on a worker, so it takes the account as an argument rather than
	// reading app state.
	VerifyMasterPassword func(accountID string, password []byte) error
	PrefsKey             string
	SSHAgent             SSHAgentHost
	ShowSSHApproval      func()
	// BiometricHardwareBound reports whether the biometric key of an account is
	// in a keychain that macOS releases only after its own Touch ID check.
	BiometricHardwareBound func(accountID string) bool
	EnrollHello            func(string, uint64, string) error
	UnlockHello            func(string, string) ([]byte, error)
	HasPersistentHello     func(accountID string) bool
	SessionKeyAvailable    func(string) bool
	ClearSessionKey        func()
	// ChooseSavePath asks where to save a file without creating or changing
	// it. done may run on any goroutine.
	ChooseSavePath func(name string, done func(path string, ok bool, err error))
	// CommandLineTool installs the bundled gv command; nil where the app
	// does not manage it (only macOS does).
	CommandLineTool CommandLineTool
	// OpenURL opens a URL in the system browser; when nil, views use
	// cx.OpenURL. Tests set it to intercept browser flows such as SSO.
	OpenURL func(url string)
	// SSOCallbackPorts overrides the localhost callback port range for SSO
	// tests; zero uses api.SSOCallbackPortMin..api.SSOCallbackPortMax.
	SSOCallbackPorts [2]int
	// OpenDemo opens an isolated Demo Vault window; nil hides the launcher.
	OpenDemo func()
	// AutoLogin persists credentials from a dragged .bwcred key file (Scheme B
	// 0600 encrypted envelope) so subsequent launches sign in automatically.
	AutoLogin BWCredAutoLoginStore
}

var ErrHelloUnsupported = errors.New("persistent Windows Hello unsupported")
var ErrBiometricCancelled = errors.New("biometric authentication cancelled")

// SSHAgentHost runs the local ssh-agent socket that serves vault SSH keys.
type SSHAgentHost interface {
	SocketPath() string
	Start(confirm sshagent.ConfirmSign) error
	Stop()
	SetKeys(keys []sshagent.Key, followVault bool)
	Lock()
	Clear()
}

const DefaultPrefsKey = "govault.prefs"

// EditURIDraft is one website in the editor. orig is the URI it was opened
// with, whose match setting, checksum and unknown fields a save keeps.
type EditURIDraft struct {
	URI  string
	orig *state.LoginURI
}

// EditFieldDraft is one custom field in the editor. orig keeps the linked
// field and unknown fields of the field it was opened with.
type EditFieldDraft struct {
	Name  string
	Value string
	Type  int
	orig  *state.CustomField
}

type EditDraft struct {
	ID         string
	IsNew      bool
	Type       api.CipherType
	Name       string
	FolderID   string
	Favorite   bool
	Reprompt   bool
	Notes      string
	Username   string
	Password   string
	TOTP       string
	URIs       []EditURIDraft
	Cardholder string
	Brand      string
	CardNumber string
	ExpMonth   string
	ExpYear    string
	CardCode   string
	IdentTitle string
	FirstName  string
	MiddleName string
	LastName   string
	Company    string
	Email      string
	Phone      string
	Address1   string
	City       string
	State      string
	PostalCode string
	Country    string
	IdentUser  string
	SSN        string
	Passport   string
	License    string
	SSHPrivate string
	SSHPublic  string
	SSHFinger  string
	Fields     []EditFieldDraft
	Revision   *time.Time
	Source     *state.Cipher
	// session identifies one opening of the editor; edits keep it, so a
	// save that finishes late knows whether its draft is still open.
	session uint64
	// RemovedPasskeys are indexes into Source.Login.Fido2Credentials of the
	// passkeys the user removed. They go only when the draft is saved.
	RemovedPasskeys []int
}

// DraftPasskeys are the passkeys of the item being edited, removed or not.
func (d *EditDraft) DraftPasskeys() []state.Fido2Credential {
	if d == nil || d.Source == nil || d.Source.Login == nil || d.Type != api.CipherTypeLogin {
		return nil
	}
	return d.Source.Login.Fido2Credentials
}

func (d *EditDraft) PasskeyRemoved(i int) bool {
	return d != nil && slices.Contains(d.RemovedPasskeys, i)
}

type RepromptModal struct {
	Open    bool
	Action  RepromptAction
	OnAllow func()
}

type FolderModal struct {
	Open     bool
	FolderID string
	Name     string
}

type TOTPController struct {
	mu      sync.Mutex
	active  bool
	stopCh  chan struct{}
	cfg     *totp.TOTPConfig
	rawSeed string
}

func (tc *TOTPController) Active() bool {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.active
}

func (tc *TOTPController) Update(raw string, onTick func(code string, remaining, period int)) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		tc.Stop()
		return
	}

	cfg, err := totp.ParseTOTP(trimmed)
	if err != nil {
		tc.Stop()
		return
	}

	tc.mu.Lock()
	if tc.active && tc.rawSeed == trimmed {
		tc.mu.Unlock()
		return
	}
	if tc.stopCh != nil {
		close(tc.stopCh)
	}
	stopCh := make(chan struct{})
	tc.stopCh = stopCh
	tc.cfg = cfg
	tc.rawSeed = trimmed
	tc.active = true
	tc.mu.Unlock()

	if code, rem, period, err := totp.Generate(cfg, time.Now()); err == nil {
		onTick(code, rem, period)
	}

	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				if code, rem, period, err := totp.Generate(cfg, now); err == nil {
					onTick(code, rem, period)
				}
			}
		}
	}()
}

func (tc *TOTPController) Stop() {
	tc.mu.Lock()
	if tc.stopCh != nil {
		close(tc.stopCh)
		tc.stopCh = nil
	}
	tc.active = false
	tc.cfg = nil
	tc.rawSeed = ""
	tc.mu.Unlock()
}

type IdleTimer struct {
	mu    sync.Mutex
	timer *time.Timer
}

func (it *IdleTimer) Reset(d time.Duration, fn func()) {
	it.mu.Lock()
	defer it.mu.Unlock()
	if it.timer != nil {
		it.timer.Stop()
		it.timer = nil
	}
	if d <= 0 {
		return
	}
	it.timer = time.AfterFunc(d, fn)
}

func (it *IdleTimer) Stop() {
	it.mu.Lock()
	defer it.mu.Unlock()
	if it.timer != nil {
		it.timer.Stop()
		it.timer = nil
	}
}

type AppModel struct {
	Scope *core.Scope
	Core  state.VaultService
	Hooks PlatformHooks
	Prefs *core.Persisted[UserPrefs]

	RecordingShortcut *core.Signal[bool]
	shortcutHandle    *core.Signal[*desktop.HotKey]
	LockState         *core.Signal[state.LockStatus]
	SyncState         *core.Signal[SyncStatus]
	// LocalOnly: the vault is open but its saved sign-in could not be
	// validated, so it does not sync until the user signs in again.
	LocalOnly *core.Signal[bool]
	// CredentialsNotSaved: a new sign-in this session could not be saved.
	CredentialsNotSaved *core.Signal[bool]
	// ReSignIn shows the sign-in form over a locked vault.
	ReSignIn *core.Signal[bool]
	// AddingAccount makes that form sign in to any account, not only the
	// locked one.
	AddingAccount    *core.Signal[bool]
	addFromAccountID string
	savedAccounts    *core.Signal[[]AccountSnapshotMeta]
	// ReSignInServer is the trusted server Sign In Again signs in to, or ""
	// when the user must enter it.
	ReSignInServer *core.Signal[string]
	LastSync       *core.Signal[time.Time]
	Route          *core.Signal[MainRoute]

	BiometricKind     *core.Signal[core.BiometricKind]
	BiometricHardware *core.Signal[bool]

	CommandLineTool     *core.Signal[clitool.Report]
	CommandLineToolBusy *core.Signal[bool]

	LoginServer           *core.Signal[string]
	LoginEmail            *core.Signal[string]
	LoginPassword         *core.Signal[string]
	LoginPasswordRef      core.Ref
	LoginAuthMode         *core.Signal[LoginAuthMode]
	LoginClientID         *core.Signal[string]
	LoginClientSecret     *core.Signal[string]
	LoginShowClientSecret *core.Signal[bool]
	LoginBusy             *core.Signal[bool]
	LoginError            *core.Signal[string]
	LoginShowPW           *core.Signal[bool]
	LoginDropActive       *core.Signal[bool]
	loginDropDepth        int

	// Encrypted .gvprofile login profile import/export state
	ProfileImportOpen         *core.Signal[bool]
	ProfileImportName         *core.Signal[string]
	ProfileImportPW           *core.Signal[string]
	ProfileImportError        *core.Signal[string]
	ProfileImportBusy         *core.Signal[bool]
	profileImportPending      []byte
	profileImportOp           uint64
	ProfileExportOpen         *core.Signal[bool]
	ProfileExportServer       *core.Signal[string]
	ProfileExportEmail        *core.Signal[string]
	ProfileExportMode         *core.Signal[LoginAuthMode]
	ProfileExportClientID     *core.Signal[string]
	ProfileExportClientSecret *core.Signal[string]
	ProfileExportPW           *core.Signal[string]
	ProfileExportPW2          *core.Signal[string]
	ProfileExportError        *core.Signal[string]
	ProfileExportBusy         *core.Signal[bool]
	profileExportOp           uint64
	SSOWaiting                *core.Signal[bool]
	ssoMu                     sync.Mutex
	ssoAttemptID              uint64
	signInViewGen             uint64 // advances when the user opens Sign In Again
	ssoCancel                 context.CancelFunc
	ssoURL                    string
	pendingSSO                *pendingSSOLogin

	TwoFactor         *core.Signal[*TwoFactorPrompt]
	TwoFactorProvider *core.Signal[api.TwoFactorProvider]
	TwoFactorCode     *core.Signal[string]
	TwoFactorRemember *core.Signal[bool]
	TwoFactorSending  *core.Signal[bool]
	TwoFactorNotice   *core.Signal[string]

	// NewDevice is the new device verification step, while it shows. It
	// shares the code, sending and notice signals with two-step login;
	// only one of the two shows at a time.
	NewDevice *core.Signal[*NewDevicePrompt]

	LockPassword        *core.Signal[string]
	LockBusy            *core.Signal[bool]
	LockError           *core.Signal[string]
	LockShowPW          *core.Signal[bool]
	LockAutoFired       bool
	AutoLoginError      *core.Signal[string]
	AutoLoginSuppressed *core.Signal[bool]
	autoLoginAttempted  bool
	loginFromBWCred     bool
	enrollingHello      bool
	helloChange         uint64
	pendingBiometric    *biometricPrompt
	LockPasswordRef     core.Ref
	localUnlock         *localUnlockUI

	SidebarFilter *core.Signal[state.SearchFilter]
	SearchQuery   *core.Signal[string]
	SearchRef     core.Ref
	Folders       *core.Signal[[]state.Folder]
	Organizations *core.Signal[[]state.Organization]
	Collections   *core.Signal[[]state.Collection]
	AllCounts     *core.Signal[VaultCounts]
	Health        *core.Signal[health.Report]
	FilteredItems *core.Collection[string, state.CipherSummary]
	SelectedID    *core.Signal[string]
	// ListSelection is the items chosen in the list (selection.go).
	// LoginPreset is the server choice on the sign-in screen (login.go).
	LoginPreset   *core.Signal[ServerPreset]
	ListSelection *base.Selection
	// listRef is the list pane, whose keyboard focus Delete needs.
	listRef                         core.Ref
	itemListRef                     core.Ref
	itemListOffset, preSearchOffset core.Point
	pendingListOffset               core.Point
	shownIDs                        []string
	BulkBusy                        *core.Signal[bool]
	BulkDialog                      *core.Signal[*BulkDialog]
	BulkFolder                      *core.Signal[string]
	ActiveCipher                    *core.Signal[*state.Cipher]
	RevealPW                        *core.Signal[bool]
	RevealCard                      *core.Signal[bool]
	// TOTPRevealedID is the item whose protected TOTP code was revealed.
	TOTPRevealedID *core.Signal[string]

	EditMode  *core.Signal[bool]
	EditDraft *core.Signal[*EditDraft]
	EditDirty *core.Signal[bool]
	EditBusy  *core.Signal[bool]
	EditError *core.Signal[string]
	// UsernameGen is the editor's username generator dialog; its email is
	// the address a plus-addressed username tags, the account's on open.
	UsernameGenOpen   *core.Signal[bool]
	UsernameGenResult *core.Signal[string]
	UsernameGenEmail  *core.Signal[string]

	TOTPCode      *core.Signal[string]
	TOTPRemaining *core.Signal[int]
	TOTPPeriod    *core.Signal[int]

	MainWinVisible *core.Signal[bool]
	// SearchAll widens a search typed in a section to the whole vault.
	SearchAll *core.Signal[bool]

	HealthFilter     *core.Signal[HealthCategory]
	UnreadableDetail *core.Signal[*health.Issue]
	UnreadableBusyID *core.Signal[string]

	// Quick filter pills (AND-combined in vault list)
	QuickFilters         *core.Signal[[]state.QuickFilter]
	QuickFiltersExpanded *core.Signal[bool]

	// Smart Dedup & Safe Merge
	DedupReport       *core.Signal[dedup.Report]
	DedupFilter       *core.Signal[DedupFilterTab]
	DedupSearchQuery  *core.Signal[string]
	DedupSelected     *core.Signal[map[string]bool]
	DedupItemSelected *core.Signal[map[string]map[string]bool]
	DedupKeepIDs      *core.Signal[map[string]string]
	DedupTitles       *core.Signal[map[string]string]
	DedupSimplifyURLs *core.Signal[bool]
	DedupBusy         *core.Signal[bool]
	DedupBatchBusy    *core.Signal[bool]
	DedupProgress     *core.Signal[dedup.Progress]
	DedupResult       *core.Signal[*DedupResultSummary]
	dedupMu           sync.Mutex
	dedupCancel       context.CancelFunc

	// Opt-in local Website Check / Dead URLs scanner
	URLCheckPhase       *core.Signal[URLCheckPhase]
	URLCheckProgress    *core.Signal[urlcheck.Progress]
	URLCheckReport      *core.Signal[urlcheck.Report]
	URLCheckBusyID      *core.Signal[string]
	URLCheckBatchBusy   *core.Signal[bool]
	URLCheckSelectedIDs *core.Signal[map[string]bool]
	urlCheckMu          sync.Mutex
	urlCheckOp          uint64
	urlCheckCancel      context.CancelFunc
	urlCheckOpts        func() urlcheck.Options

	// Shared folder picker dialog for Dedup & URLCheck bulk moves
	ToolFolderDialog *core.Signal[ToolFolderModal]
	ToolFolderTarget *core.Signal[string]

	CanGoBack    *core.Signal[bool]
	CanGoForward *core.Signal[bool]

	SidebarW *core.Signal[float32]
	ListW    *core.Signal[float32]

	GenResult *core.Signal[string]
	// PasswordGenOpen shows the editor's password generator, which shares
	// the Generator's choices and GenResult.
	PasswordGenOpen *core.Signal[bool]

	Reprompt      *core.Signal[RepromptModal]
	RepromptPW    *core.Signal[string]
	RepromptError *core.Signal[string]
	RepromptBusy  *core.Signal[bool]

	FolderDialog *core.Signal[FolderModal]
	FolderError  *core.Signal[string]
	FolderBusy   *core.Signal[bool]

	AttachmentBusy *core.Signal[string]
	TrashBusy      *core.Signal[bool]

	BackupDialog        *core.Signal[BackupMode]
	BackupPW            *core.Signal[string]
	BackupPW2           *core.Signal[string]
	BackupError         *core.Signal[string]
	BackupBusy          *core.Signal[bool]
	ImportSession       *core.Signal[*ImportSession]
	ImportRev           *core.Signal[int]
	ImportShowIdentical *core.Signal[bool]
	ImportBusy          *core.Signal[bool]
	importPending       *importPending
	// backupOp counts backup dialog operations, so a worker finishing after
	// Cancel, lock or a newer attempt is ignored.
	backupOp uint64
	draftSeq uint64

	SSHAgentError *core.Signal[string]
	sshApproval   *core.Signal[*sshApproval]
	vaultRev      *core.Signal[int]

	Toaster *ui.Toaster

	faviconsOn  *core.Memo[bool]
	iconServer  *core.Memo[string]
	iconAccount *core.Memo[string]
	iconEpoch   *core.Signal[int]
	iconSigs    map[string]*core.Signal[int]

	totpCtrl  TOTPController
	idleTimer IdleTimer

	// lockGen advances on every transition to locked or logged out. Pending
	// secret actions that started under an older generation are dropped.
	// publishMu orders that advance with publishing a saved attachment.
	lockGen   atomic.Uint64
	publishMu sync.Mutex

	nav         navHistory
	windowScope *core.Scope
}

func (m *AppModel) LockGeneration() uint64 { return m.lockGen.Load() }

// StillUnlocked reports whether the vault stayed unlocked since gen.
func (m *AppModel) StillUnlocked(gen uint64) bool {
	return m.lockGen.Load() == gen && m.LockState.Get() == state.StatusUnlocked
}

// RevokePending invalidates every pending secret action. It is safe to call
// from any goroutine, and the platform calls it as soon as the vault service
// leaves the unlocked state.
func (m *AppModel) RevokePending() {
	m.publishMu.Lock()
	m.lockGen.Add(1)
	m.publishMu.Unlock()
	m.cancelSSOContext()
}

// publishIfUnlocked runs publish only while gen is still current, holding
// publishMu so a lock cannot interleave.
func (m *AppModel) publishIfUnlocked(gen uint64, publish func() error) (bool, error) {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	if m.lockGen.Load() != gen {
		return false, nil
	}
	if err := publish(); err != nil {
		return false, err
	}
	return true, nil
}

type VaultCounts struct {
	All        int
	Favorites  int
	Trash      int
	Archive    int
	NoFolder   int
	Login      int
	Card       int
	Identity   int
	SecureNote int
	SSHKey     int
	ByFolder   map[string]int

	ByCollection map[string]int
}

func NewAppModel(app *core.Scope, coreSvc state.VaultService, hooks PlatformHooks) *AppModel {
	settleSecureInput = func() {
		if hooks.ReleaseSecureInput != nil {
			hooks.ReleaseSecureInput(false)
		}
	}
	prefsKey := hooks.PrefsKey
	if prefsKey == "" {
		prefsKey = DefaultPrefsKey
	}
	prefs := core.NewPersisted(app, prefsKey, DefaultUserPrefs(), core.PersistOptions{Version: 1})
	p := EnsureDeviceID(prefs)
	if p.Language != "" {
		app.SetLocale(p.Language)
	}
	if p.Appearance != "" {
		app.SetAppearance(appearanceOf(p.Appearance))
	}

	m := &AppModel{
		Scope:                     app,
		Core:                      coreSvc,
		savedAccounts:             core.NewSignalFunc(app, []AccountSnapshotMeta(nil), nil),
		Hooks:                     hooks,
		Prefs:                     prefs,
		RecordingShortcut:         core.NewSignal(app, false),
		shortcutHandle:            core.NewSignal[*desktop.HotKey](app, nil),
		LockState:                 core.NewSignal(app, coreSvc.Status()),
		SyncState:                 core.NewSignal(app, SyncIdle),
		LocalOnly:                 core.NewSignal(app, false),
		CredentialsNotSaved:       core.NewSignal(app, false),
		ReSignIn:                  core.NewSignal(app, false),
		AddingAccount:             core.NewSignal(app, false),
		ReSignInServer:            core.NewSignal(app, ""),
		LastSync:                  core.NewSignal(app, time.Time{}),
		Route:                     core.NewSignal(app, RouteVault),
		BiometricKind:             core.NewSignal(app, core.BiometricNone),
		BiometricHardware:         core.NewSignal(app, false),
		CommandLineTool:           core.NewSignal(app, clitool.Report{}),
		CommandLineToolBusy:       core.NewSignal(app, false),
		LoginServer:               core.NewSignal(app, p.ServerURL),
		LoginEmail:                core.NewSignal(app, p.Email),
		LoginPassword:             core.NewSignal(app, ""),
		LoginAuthMode:             core.NewSignal(app, AuthModePassword),
		LoginClientID:             core.NewSignal(app, ""),
		LoginClientSecret:         core.NewSignal(app, ""),
		LoginShowClientSecret:     core.NewSignal(app, false),
		LoginBusy:                 core.NewSignal(app, false),
		LoginError:                core.NewSignal(app, ""),
		LoginShowPW:               core.NewSignal(app, false),
		LoginDropActive:           core.NewSignal(app, false),
		ProfileImportOpen:         core.NewSignal(app, false),
		ProfileImportName:         core.NewSignal(app, ""),
		ProfileImportPW:           core.NewSignal(app, ""),
		ProfileImportError:        core.NewSignal(app, ""),
		ProfileImportBusy:         core.NewSignal(app, false),
		ProfileExportOpen:         core.NewSignal(app, false),
		ProfileExportServer:       core.NewSignal(app, ""),
		ProfileExportEmail:        core.NewSignal(app, ""),
		ProfileExportMode:         core.NewSignal(app, AuthModePassword),
		ProfileExportClientID:     core.NewSignal(app, ""),
		ProfileExportClientSecret: core.NewSignal(app, ""),
		ProfileExportPW:           core.NewSignal(app, ""),
		ProfileExportPW2:          core.NewSignal(app, ""),
		ProfileExportError:        core.NewSignal(app, ""),
		ProfileExportBusy:         core.NewSignal(app, false),
		SSOWaiting:                core.NewSignal(app, false),
		TwoFactor:                 core.NewSignal[*TwoFactorPrompt](app, nil),
		TwoFactorProvider:         core.NewSignal(app, api.TwoFactorAuthenticator),
		TwoFactorCode:             core.NewSignal(app, ""),
		TwoFactorRemember:         core.NewSignal(app, false),
		TwoFactorSending:          core.NewSignal(app, false),
		TwoFactorNotice:           core.NewSignal(app, ""),
		NewDevice:                 core.NewSignal[*NewDevicePrompt](app, nil),
		LockPassword:              core.NewSignal(app, ""),
		LockBusy:                  core.NewSignal(app, false),
		LockError:                 core.NewSignal(app, ""),
		LockShowPW:                core.NewSignal(app, false),
		AutoLoginError:            core.NewSignal(app, ""),
		AutoLoginSuppressed:       core.NewSignal(app, false),
		SidebarFilter:             core.NewSignalFunc(app, state.SearchFilter{Category: state.FilterAll}, filterEqual),
		SearchQuery:               core.NewSignal(app, ""),
		Folders:                   core.NewSignalFunc(app, []state.Folder(nil), nil),
		Organizations:             core.NewSignalFunc(app, []state.Organization(nil), nil),
		Collections:               core.NewSignalFunc(app, []state.Collection(nil), nil),
		AllCounts:                 core.NewSignalFunc(app, VaultCounts{ByFolder: map[string]int{}}, nil),
		Health:                    core.NewSignalFunc(app, health.Report{}, nil),
		FilteredItems:             core.NewCollectionFunc(app, func(c state.CipherSummary) string { return c.ID }, cipherSummaryEqual, nil),
		SelectedID:                core.NewSignal(app, ""),
		ActiveCipher:              core.NewSignal[*state.Cipher](app, nil),
		RevealPW:                  core.NewSignal(app, false),
		RevealCard:                core.NewSignal(app, false),
		TOTPRevealedID:            core.NewSignal(app, ""),
		EditMode:                  core.NewSignal(app, false),
		EditDraft:                 core.NewSignal[*EditDraft](app, nil),
		EditDirty:                 core.NewSignal(app, false),
		EditBusy:                  core.NewSignal(app, false),
		EditError:                 core.NewSignal(app, ""),
		UsernameGenOpen:           core.NewSignal(app, false),
		UsernameGenResult:         core.NewSignal(app, ""),
		UsernameGenEmail:          core.NewSignal(app, ""),
		TOTPCode:                  core.NewSignal(app, ""),
		TOTPRemaining:             core.NewSignal(app, 0),
		TOTPPeriod:                core.NewSignal(app, 30),
		MainWinVisible:            core.NewSignal(app, false),
		SearchAll:                 core.NewSignal(app, false),
		HealthFilter:              core.NewSignal(app, HealthAll),
		UnreadableDetail:          core.NewSignal[*health.Issue](app, nil),
		UnreadableBusyID:          core.NewSignal(app, ""),
		QuickFilters:              core.NewSignalFunc(app, []state.QuickFilter(nil), nil),
		QuickFiltersExpanded:      core.NewSignal(app, false),
		DedupReport:               core.NewSignalFunc(app, dedup.Report{}, nil),
		DedupFilter:               core.NewSignal(app, DedupAll),
		DedupSearchQuery:          core.NewSignal(app, ""),
		DedupSelected:             core.NewSignalFunc(app, map[string]bool(nil), nil),
		DedupItemSelected:         core.NewSignalFunc(app, map[string]map[string]bool(nil), nil),
		DedupKeepIDs:              core.NewSignalFunc(app, map[string]string(nil), nil),
		DedupTitles:               core.NewSignalFunc(app, map[string]string(nil), nil),
		DedupSimplifyURLs:         core.NewSignal(app, false),
		DedupBusy:                 core.NewSignal(app, false),
		DedupBatchBusy:            core.NewSignal(app, false),
		DedupProgress:             core.NewSignal(app, dedup.Progress{}),
		DedupResult:               core.NewSignal[*DedupResultSummary](app, nil),
		URLCheckPhase:             core.NewSignal(app, URLCheckIdle),
		URLCheckProgress:          core.NewSignal(app, urlcheck.Progress{}),
		URLCheckReport:            core.NewSignalFunc(app, urlcheck.Report{}, nil),
		URLCheckBusyID:            core.NewSignal(app, ""),
		URLCheckBatchBusy:         core.NewSignal(app, false),
		URLCheckSelectedIDs:       core.NewSignalFunc(app, map[string]bool(nil), nil),
		ToolFolderDialog:          core.NewSignal(app, ToolFolderModal{}),
		ToolFolderTarget:          core.NewSignal(app, ""),
		CanGoBack:                 core.NewSignal(app, false),
		CanGoForward:              core.NewSignal(app, false),
		SidebarW:                  core.NewSignal(app, clampWidth(p.SidebarWidth, MinSidebarWidth, MaxSidebarWidth, DefaultSidebarWidth)),
		ListW:                     core.NewSignal(app, clampWidth(p.ListWidth, MinListWidth, MaxListWidth, DefaultListWidth)),
		GenResult:                 core.NewSignal(app, ""),
		PasswordGenOpen:           core.NewSignal(app, false),
		Reprompt:                  core.NewSignalFunc(app, RepromptModal{}, nil),
		RepromptPW:                core.NewSignal(app, ""),
		RepromptError:             core.NewSignal(app, ""),
		RepromptBusy:              core.NewSignal(app, false),
		FolderDialog:              core.NewSignal(app, FolderModal{}),
		FolderError:               core.NewSignal(app, ""),
		FolderBusy:                core.NewSignal(app, false),
		AttachmentBusy:            core.NewSignal(app, ""),
		TrashBusy:                 core.NewSignal(app, false),
		BackupDialog:              core.NewSignal(app, BackupNone),
		BackupPW:                  core.NewSignal(app, ""),
		BackupPW2:                 core.NewSignal(app, ""),
		BackupError:               core.NewSignal(app, ""),
		BackupBusy:                core.NewSignal(app, false),
		ImportSession:             core.NewSignalFunc[*ImportSession](app, nil, nil),
		ImportRev:                 core.NewSignal(app, 0),
		ImportShowIdentical:       core.NewSignal(app, false),
		ImportBusy:                core.NewSignal(app, false),
		SSHAgentError:             core.NewSignal(app, ""),
		sshApproval:               core.NewSignal[*sshApproval](app, nil),
		vaultRev:                  core.NewSignal(app, 0),
		Toaster:                   ui.NewToaster(app),
	}
	m.LoginPreset = core.NewSignal(app, PresetSelfHosted)
	m.ListSelection = base.NewSelection(app, true)
	m.BulkBusy = core.NewSignal(app, false)
	m.BulkDialog = core.NewSignal[*BulkDialog](app, nil)
	m.BulkFolder = core.NewSignal(app, "")
	// The list shows the item SelectedID opens, however it was opened; a
	// selection of several leaves SelectedID empty and stays.
	app.Effect(func() {
		id := m.SelectedID.Get()
		app.Untrack(func() {
			switch {
			case id != "" && !(m.ListSelection.Len() == 1 && m.ListSelection.Has(id)):
				m.shownIDs = []string{id}
				m.ListSelection.Set(id)
			case id == "" && m.ListSelection.Len() == 1:
				m.shownIDs = nil
				m.ListSelection.Clear()
			}
		})
	})
	// Leaving the vault drops a selection of several.
	app.Effect(func() {
		if m.Route.Get() != RouteVault {
			app.Untrack(m.clearMultiSelection)
		}
	})
	m.clearHistory()
	m.setupNavigation()
	m.setupFavicons()
	m.setupLocalUnlock()

	m.RegenerateSecret()

	m.RefreshBiometricAvailability()

	app.Effect(func() {
		m.reconcileTOTPTicker()
	})

	app.Effect(func() {
		if m.LockState.Get() != state.StatusUnlocked {
			m.RevokePending()
			m.TOTPRevealedID.Set("")
		}
	})

	app.Effect(func() {
		lock := m.LockState.Get()
		mins := m.Prefs.Get().AutoLockMinutes
		if lock == state.StatusUnlocked && mins > 0 {
			m.ResetIdleTimer()
		} else {
			m.idleTimer.Stop()
		}
	})

	agentOn := core.NewMemo(app, func() [2]bool {
		p := m.Prefs.Get()
		return [2]bool{p.SSHAgentEnabled, p.SSHAgentFollowVault}
	})
	app.Effect(func() {
		agentOn.Get()
		m.LockState.Get()
		m.vaultRev.Get()
		app.Untrack(m.syncSSHAgent)
	})

	app.Cleanup(func() {
		m.totpCtrl.Stop()
		m.idleTimer.Stop()
		if m.Hooks.SSHAgent != nil {
			m.Hooks.SSHAgent.Stop()
		}
	})

	if m.LockState.Get() == state.StatusUnlocked {
		m.RefreshVaultData()
	}

	m.refreshAccounts()
	return m
}

func cipherSummaryEqual(a, b state.CipherSummary) bool {
	if a.ID != b.ID || a.Type != b.Type || a.Favorite != b.Favorite || a.Deleted != b.Deleted ||
		a.Name != b.Name || a.Subtitle != b.Subtitle || a.HasTOTP != b.HasTOTP || a.Reprompt != b.Reprompt ||
		!slices.Equal(a.URIs, b.URIs) {
		return false
	}
	if a.FolderID == nil && b.FolderID == nil {
		return true
	}
	if a.FolderID == nil || b.FolderID == nil {
		return false
	}
	return *a.FolderID == *b.FolderID
}

func (m *AppModel) TOTPTickerActive() bool {
	return m.totpCtrl.Active()
}

func (m *AppModel) reconcileTOTPTicker() {
	lock := m.LockState.Get()
	mainVis := m.MainWinVisible.Get()
	route := m.Route.Get()
	edit := m.EditMode.Get()
	active := m.ActiveCipher.Get()

	if lock != state.StatusUnlocked {
		m.stopTOTP()
		return
	}

	var totpSeed string
	if mainVis && route == RouteVault && !edit && active != nil && active.Login != nil && strings.TrimSpace(active.Login.TOTP) != "" {
		totpSeed = active.Login.TOTP
	}

	if totpSeed == "" {
		m.stopTOTP()
		return
	}

	m.totpCtrl.Update(totpSeed, func(code string, remaining, period int) {
		m.Scope.Post(func() {
			if m.LockState.Get() != state.StatusUnlocked {
				return
			}
			m.TOTPCode.Set(code)
			m.TOTPRemaining.Set(remaining)
			m.TOTPPeriod.Set(period)
		})
	})
}

func (m *AppModel) stopTOTP() {
	m.totpCtrl.Stop()
	m.TOTPCode.Set("")
	m.TOTPRemaining.Set(0)
}

func (m *AppModel) ResetIdleTimer() {
	if m.LockState.Get() != state.StatusUnlocked {
		m.idleTimer.Stop()
		return
	}
	mins := m.Prefs.Get().AutoLockMinutes
	if mins <= 0 {
		m.idleTimer.Stop()
		return
	}
	m.idleTimer.Reset(time.Duration(mins)*time.Minute, func() {
		m.Scope.Post(func() {
			if m.LockState.Get() == state.StatusUnlocked {
				m.Lock()
				m.ShowToast(ui.ToastInfo, locales.VaultLocked(m.Scope), locales.VaultLockedInactivity(m.Scope))
			}
		})
	})
}

func (m *AppModel) ShowToast(kind ui.ToastType, title, desc string) {
	if m.Toaster == nil {
		return
	}
	m.Toaster.Show(ui.ToastContent{
		Type:        kind,
		Title:       title,
		Description: desc,
		Duration:    3 * time.Second,
	})
}

func (m *AppModel) CanUseBiometric() bool {
	k := m.BiometricKind.Get()
	return k == core.BiometricFingerprint || k == core.BiometricFace || k == core.BiometricWindowsHello
}

func (m *AppModel) BiometricLabel() string {
	if runtime.GOOS == "windows" || m.BiometricKind.Get() == core.BiometricWindowsHello {
		return "Windows Hello"
	}
	switch m.BiometricKind.Get() {
	case core.BiometricFace:
		return "Face ID"
	case core.BiometricFingerprint:
		return "Touch ID"
	default:
		return locales.BiometricGeneric(m.Scope)
	}
}

func (m *AppModel) UpdatePrefs(fn func(p UserPrefs) UserPrefs) {
	_ = m.Prefs.Update(func(old UserPrefs) UserPrefs {
		next := fn(old)
		if next.AccountID != old.AccountID || next.ListSort != old.ListSort {
			m.preSearchOffset = core.Point{}
		}
		if next.AccountID != old.AccountID {
			next.OtherAccounts = maps.Clone(old.OtherAccounts)
			p, ok := next.OtherAccounts[next.AccountID]
			if !ok {
				p = DefaultUserPrefs().AccountPrefs
			}
			delete(next.OtherAccounts, next.AccountID)
			if old.AccountID != "" && next.AccountID != "" {
				if next.OtherAccounts == nil {
					next.OtherAccounts = make(map[string]AccountPrefs)
				}
				next.OtherAccounts[old.AccountID] = old.AccountPrefs
			}
			next.AccountPrefs = p
		}
		if m.Hooks.ClearSessionKey != nil && next.AccountID != old.AccountID {
			m.helloChange++
			if old.PersistentHello && m.LockBusy.Get() {
				m.RevokePending()
				if m.Core.Status() == state.StatusLocked {
					m.Core.RevokeAuthAttempts()
				}
				m.LockBusy.Set(false)
			}
			m.Hooks.ClearSessionKey()
			hasHello := next.AccountID != "" && m.Hooks.HasPersistentHello != nil && m.Hooks.HasPersistentHello(next.AccountID)
			next.BiometricEnabled = hasHello || (!next.PersistentHello && next.BiometricEnabled)
			next.PersistentHello = hasHello
		}
		return next
	})
}

func (m *AppModel) RefreshBiometricAvailability() {
	m.Scope.BiometricAvailability(func(kind core.BiometricKind) {
		m.BiometricKind.Set(kind)
	})
}

// RefreshBiometricProtection updates whether macOS itself enforces Touch ID
// for the saved biometric key.
func (m *AppModel) RefreshBiometricProtection() {
	check := m.Hooks.BiometricHardwareBound
	accountID := m.Prefs.Get().AccountID
	if check == nil || accountID == "" || !m.Prefs.Get().BiometricEnabled {
		m.BiometricHardware.Set(false)
		return
	}
	attempt := m.Core.AuthAttempt()
	go func() {
		bound := check(accountID)
		m.Scope.Post(func() {
			if m.Core.AuthAttempt() == attempt && accountID == m.Prefs.Get().AccountID && m.Prefs.Get().BiometricEnabled {
				m.BiometricHardware.Set(bound)
			}
		})
	}()
}

func (m *AppModel) SetShowTrayIcon(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ShowTrayIcon = on
		if !on {
			p.HideDockIcon = false
		}
		return p
	})
	if !on && m.Hooks.SetDockVisible != nil {
		m.Hooks.SetDockVisible(true)
	}
	if m.Hooks.SetTrayVisible != nil {
		m.Hooks.SetTrayVisible(on)
	}
}

func clampWidth(v, lo, hi, def float32) float32 {
	if v <= 0 {
		return def
	}
	return min(max(v, lo), hi)
}

// ClampPaneWidths keeps both panes inside their bounds and leaves the detail pane at least MinDetailWidth of total.
func ClampPaneWidths(sidebar, list, total float32) (float32, float32) {
	sidebar = min(max(sidebar, MinSidebarWidth), MaxSidebarWidth)
	list = min(max(list, MinListWidth), MaxListWidth)
	if total <= 0 {
		return sidebar, list
	}
	if over := sidebar + list + MinDetailWidth - total; over > 0 {
		cut := min(over, list-MinListWidth)
		list -= cut
		over -= cut
		sidebar = max(sidebar-over, MinSidebarWidth)
	}
	return sidebar, list
}

func (m *AppModel) PersistPaneWidths() {
	sw, lw := m.SidebarW.Get(), m.ListW.Get()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SidebarWidth, p.ListWidth = sw, lw
		return p
	})
}

func (m *AppModel) ReleaseSecureInput() {
	if m.Hooks.ReleaseSecureInput != nil {
		m.Hooks.ReleaseSecureInput(true)
	}
}

var settleSecureInput = func() {}

// PreferredSnapshot selects the saved account, falling back to the newest valid file.
func PreferredSnapshot(accounts []AccountSnapshotMeta, id string) *AccountSnapshotMeta {
	for i := range accounts {
		if accounts[i].AccountID == id {
			return &accounts[i]
		}
	}
	if len(accounts) == 0 {
		return nil
	}
	return &accounts[0]
}

func (m *AppModel) SyncAccountMetaFromSnapshot() {
	id := m.Prefs.Get().AccountID
	var meta *AccountSnapshotMeta
	if m.Hooks.ListAccounts != nil {
		m.refreshAccounts()
		meta = PreferredSnapshot(m.Accounts(), id)
		if id != "" && meta != nil && meta.AccountID != id {
			return
		}
	} else if m.Hooks.DiscoverSnapshot != nil {
		meta = m.Hooks.DiscoverSnapshot(id)
	}
	m.ApplySnapshotMeta(meta)
}

func (m *AppModel) ApplySnapshotMeta(meta *AccountSnapshotMeta) {
	if meta == nil {
		return
	}
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		// Another account's vault, as after a logout: its server comes from
		// its trusted sign-in record, never from the editable snapshot.
		if trusted := m.Core.TrustedServerURL(meta.AccountID); meta.AccountID != p.AccountID && (trusted != "" || p.AccountID != "") {
			p.ServerURL = strings.TrimRight(trusted, "/")
		}
		p.AccountID = meta.AccountID
		if meta.Email != "" {
			p.Email = meta.Email
		}
		if meta.KDF != nil {
			p.KDF = meta.KDF
		}
		return p
	})
	if !meta.LastSyncAt.IsZero() {
		m.LastSync.Set(meta.LastSyncAt)
	}
}

type TwoFactorPrompt struct {
	Providers               []api.TwoFactorProvider
	EmailHint               string
	Email                   string
	SSOEmail2FASessionToken string
}

type pendingSSOLogin struct {
	attemptID    uint64
	serverURL    string
	email        string
	code         string
	codeVerifier string
	redirectURI  string
	sameAccount  *state.Account
}

func (p *TwoFactorPrompt) Has(provider api.TwoFactorProvider) bool {
	return p != nil && slices.Contains(p.Providers, provider)
}

func (m *AppModel) ssoLoginTarget() (serverURL, email string, sameAccount *state.Account, ok bool) {
	serverURL = strings.TrimSpace(m.LoginServer.Get())
	email = strings.TrimSpace(m.LoginEmail.Get())
	if m.signInPinned() {
		acct := m.Core.Account()
		if trusted := m.ReSignInServer.Get(); trusted != "" {
			serverURL = trusted
		}
		acct.ServerURL = serverURL
		email, sameAccount = acct.Email, &acct
	}
	return serverURL, email, sameAccount, serverURL != ""
}

// cancelSSOContext advances the SSO attempt ID and stops any active browser
// callback listener. Safe to call from any goroutine.
func (m *AppModel) cancelSSOContext() uint64 {
	m.ssoMu.Lock()
	m.ssoAttemptID++
	id := m.ssoAttemptID
	cancel := m.ssoCancel
	m.ssoCancel = nil
	m.ssoURL = ""
	m.ssoMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return id
}

func (m *AppModel) isSSOAttempt(id uint64) bool {
	m.ssoMu.Lock()
	defer m.ssoMu.Unlock()
	return m.ssoAttemptID == id
}

// clearSSOWaiterIfCurrent stops and clears the listener only if attemptID
// is still the active SSO attempt, so an old waiter exiting after Cancel +
// Restart never interferes with the new attempt.
func (m *AppModel) clearSSOWaiterIfCurrent(attemptID uint64) {
	m.ssoMu.Lock()
	var cancel context.CancelFunc
	if m.ssoAttemptID == attemptID {
		cancel = m.ssoCancel
		m.ssoCancel = nil
		m.ssoURL = ""
	}
	m.ssoMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// abortSSOUI ends any in-progress SSO browser wait or SSO two-factor step.
func (m *AppModel) abortSSOUI() {
	m.cancelSSOContext()
	wasSSO := m.pendingSSO != nil
	m.pendingSSO = nil
	m.SSOWaiting.Set(false)
	m.TwoFactorSending.Set(false)
	if wasSSO {
		m.TwoFactor.Set(nil)
		m.TwoFactorCode.Set("")
		m.TwoFactorNotice.Set("")
	}
}

func (m *AppModel) openBrowser(cx *core.Scope, rawURL string, attemptID uint64) {
	if m.Hooks.OpenURL != nil {
		m.Hooks.OpenURL(rawURL)
		return
	}
	if cx != nil {
		cx.OpenURL(rawURL, func(opened bool) {
			if !opened {
				m.Scope.Post(func() {
					if m.isSSOAttempt(attemptID) && m.SSOWaiting.Get() {
						m.abortSSOUI()
						m.LoginError.Set(locales.SsoBrowserFailed(m.Scope))
					}
				})
			}
		})
	}
}

// LoginWithSSO starts an OAuth2 + PKCE single sign-on flow in the user's
// browser and waits on a localhost callback port (8065..8070).
func (m *AppModel) LoginWithSSO(cx *core.Scope) {
	if m.LoginBusy.Get() || m.SSOWaiting.Get() {
		return
	}
	serverURL, email, sameAccount, ok := m.ssoLoginTarget()
	if !ok {
		m.LoginError.Set(locales.SsoServerRequired(m.Scope))
		return
	}
	formatted := api.FormatServerURL(serverURL)
	if _, err := api.ResolveEndpoints(formatted); err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	if formatted != "" {
		serverURL = formatted
	} else {
		serverURL = "https://vault.bitwarden.com"
	}
	if sameAccount != nil {
		sameAccount.ServerURL = serverURL
	}
	webVaultURL := api.WebVaultURL(formatted)
	pkce, err := api.NewSSOPKCE()
	if err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	portMin, portMax := api.SSOCallbackPortMin, api.SSOCallbackPortMax
	if m.Hooks.SSOCallbackPorts != [2]int{} {
		portMin, portMax = m.Hooks.SSOCallbackPorts[0], m.Hooks.SSOCallbackPorts[1]
	}
	cb, err := api.StartSSOCallback(pkce.State, portMin, portMax)
	if err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	ssoURL, err := api.BuildSSOURL(webVaultURL, "desktop", cb.RedirectURI(), pkce, email, "")
	if err != nil {
		cb.Close()
		m.LoginError.Set(m.errorText(err))
		return
	}

	m.ReleaseSecureInput()
	m.LoginError.Set("")
	m.pendingSSO = nil
	m.SSOWaiting.Set(true)

	waitCtx, cancel := context.WithTimeout(context.Background(), api.DefaultSSOWaitTimeout)
	attemptID := m.cancelSSOContext()
	m.ssoMu.Lock()
	m.ssoCancel = cancel
	m.ssoURL = ssoURL
	m.ssoMu.Unlock()

	gen := m.LockGeneration()
	m.openBrowser(cx, ssoURL, attemptID)

	go func() {
		res, err := cb.Wait(waitCtx)
		m.Scope.Post(func() {
			m.clearSSOWaiterIfCurrent(attemptID)
			if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
				return
			}
			m.SSOWaiting.Set(false)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return
				}
				m.LoginError.Set(m.errorText(err))
				return
			}
			m.pendingSSO = &pendingSSOLogin{
				attemptID:    attemptID,
				serverURL:    serverURL,
				email:        email,
				code:         res.Code,
				codeVerifier: pkce.CodeVerifier,
				redirectURI:  cb.RedirectURI(),
				sameAccount:  sameAccount,
			}
			m.submitSSOLogin(attemptID, state.SSOLoginRequest{
				ServerURL:    serverURL,
				Code:         res.Code,
				CodeVerifier: pkce.CodeVerifier,
				RedirectURI:  cb.RedirectURI(),
				Email:        email,
				SameAccount:  sameAccount,
			})
		})
	}()
}

// ReopenSSOBrowser opens the active SSO URL in the browser again.
func (m *AppModel) ReopenSSOBrowser(cx *core.Scope) {
	m.ssoMu.Lock()
	u, attemptID := m.ssoURL, m.ssoAttemptID
	m.ssoMu.Unlock()
	if u != "" {
		m.openBrowser(cx, u, attemptID)
	}
}

// CancelSSO aborts an in-progress browser SSO wait and stops the callback listener.
func (m *AppModel) CancelSSO() {
	m.abortSSOUI()
	m.LoginError.Set("")
}

func (m *AppModel) submitSSOLogin(attemptID uint64, req state.SSOLoginRequest) {
	if !m.isSSOAttempt(attemptID) {
		return
	}
	m.loginFromBWCred = false
	m.ReleaseSecureInput()
	m.LoginBusy.Set(true)
	m.LoginError.Set("")
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()
	viewGen := m.signInViewGen

	go func() {
		err := m.Core.LoginSSO(ctx, req)
		m.Scope.Post(func() { m.completeSSOLogin(attemptID, gen, viewGen, req, err) })
	}()
}

func (m *AppModel) completeSSOLogin(attemptID, gen, viewGen uint64, req state.SSOLoginRequest, err error) {
	if viewGen != m.signInViewGen {
		return
	}
	if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
		// A login committed just before sleep may still need to put the
		// current sign-in view on the lock screen.
		if err == nil && m.Core.Status() == state.StatusLocked && (m.LockState.Get() == state.StatusLoggedOut || m.ReSignIn.Get()) {
			m.reconcileCommittedLockedSSO(req.ServerURL)
		}
		return
	}
	m.LoginBusy.Set(false)
	if err != nil {
		m.loginFailed(err, req.TwoFactorCode != "", req.TwoFactorProvider)
		if m.TwoFactor.Get() == nil {
			m.pendingSSO = nil
		}
		return
	}
	m.finishSSOLogin(req.ServerURL)
}

// reconcileCommittedLockedSSO aligns the UI with an account that LoginSSO
// already persisted before a concurrent sleep/revocation cancelled the
// completion callback.
func (m *AppModel) reconcileCommittedLockedSSO(serverURL string) {
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		if serverURL != "" {
			p.ServerURL = strings.TrimRight(serverURL, "/")
		} else if trusted := m.Core.TrustedServerURL(acct.ID); trusted != "" {
			p.ServerURL = strings.TrimRight(trusted, "/")
		}
		if acct.Email != "" {
			p.Email = acct.Email
		}
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LockState.Set(state.StatusLocked)
}

func (m *AppModel) finishSSOLogin(serverURL string) {
	m.cancelSSOContext()
	m.pendingSSO = nil
	m.SSOWaiting.Set(false)
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LoginPassword.Set("")
	m.LoginClientID.Set("")
	m.LoginClientSecret.Set("")
	m.LoginShowClientSecret.Set(false)
	m.clearProfileImportState()
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LockPassword.Set("")
	m.LockError.Set("")
	m.LockBusy.Set(false)
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ServerURL = strings.TrimRight(serverURL, "/")
		if acct.Email != "" {
			p.Email = acct.Email
		}
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.LastSync.Set(time.Now())
	m.SyncState.Set(SyncIdle)
	m.LocalOnly.Set(false)
	m.CredentialsNotSaved.Set(false)
	m.LockState.Set(state.StatusLocked)
	m.ReleaseSecureInput()
}

func (m *AppModel) loginRequest() (state.LoginRequest, bool) {
	req := state.LoginRequest{
		ServerURL: strings.TrimSpace(m.LoginServer.Get()),
		Email:     strings.TrimSpace(m.LoginEmail.Get()),
	}
	if m.signInPinned() {
		// Sign In Again renews the vault on this device: its account only,
		// at its trusted server when one is recorded.
		acct := m.Core.Account()
		if trusted := m.ReSignInServer.Get(); trusted != "" {
			req.ServerURL = trusted
		}
		acct.ServerURL = req.ServerURL
		req.Email, req.SameAccount = acct.Email, &acct
	}
	password := m.LoginPassword.Get()
	if req.ServerURL == "" || req.Email == "" || password == "" {
		return req, false
	}
	req.MasterPassword = []byte(password)
	return req, true
}

func (m *AppModel) Login() {
	if m.LoginBusy.Get() {
		return
	}
	if m.LoginAuthMode.Get() == AuthModeAPIKey {
		m.submitAPIKeyLogin()
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.LoginError.Set(locales.SignInFieldsRequired(m.Scope))
		return
	}
	m.submitLogin(req)
}

func (m *AppModel) submitAPIKeyLogin() {
	serverURL := strings.TrimSpace(m.LoginServer.Get())
	email := strings.TrimSpace(m.LoginEmail.Get())
	clientID := strings.TrimSpace(m.LoginClientID.Get())
	clientSecret := strings.TrimSpace(m.LoginClientSecret.Get())
	password := m.LoginPassword.Get()
	var sameAccount *state.Account
	if m.signInPinned() {
		acct := m.Core.Account()
		if trusted := m.ReSignInServer.Get(); trusted != "" {
			serverURL = trusted
		}
		acct.ServerURL = serverURL
		email, sameAccount = acct.Email, &acct
	}
	if serverURL == "" || email == "" || clientID == "" || clientSecret == "" || password == "" {
		m.LoginError.Set(locales.ApiKeyFieldsRequired(m.Scope))
		return
	}
	req := state.LoginAPIKeyRequest{
		ServerURL:      serverURL,
		ClientID:       clientID,
		ClientSecret:   clientSecret,
		Email:          email,
		MasterPassword: []byte(password),
		SameAccount:    sameAccount,
	}
	saveBWCred := m.loginFromBWCred
	m.loginFromBWCred = false
	m.ReleaseSecureInput()
	m.LoginBusy.Set(true)
	m.LoginError.Set("")
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.LoginWithAPIKey(ctx, req)
		var saveErr error
		if err == nil && saveBWCred && m.Hooks.AutoLogin != nil {
			acct := m.Core.Account()
			if acct.ID != "" {
				saveErr = m.Hooks.AutoLogin.Save(loginprofile.AutoLoginRecord{
					AccountID:    acct.ID,
					ServerURL:    req.ServerURL,
					Email:        req.Email,
					ClientID:     req.ClientID,
					ClientSecret: req.ClientSecret,
					Password:     string(req.MasterPassword),
				})
			}
		}
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.LoginBusy.Set(false)
			if err != nil {
				m.loginFailed(err, false, 0)
				return
			}
			if saveErr != nil {
				m.ShowToast(ui.ToastWarning, locales.AutoLoginRetry(m.Scope), locales.AutoLoginFailed(m.Scope, m.errorText(saveErr)))
			}
			m.finishLogin(req.ServerURL, req.Email)
		})
	}()
}

func (m *AppModel) VerifyTwoFactor() {
	if m.LoginBusy.Get() || m.TwoFactor.Get() == nil {
		return
	}
	provider := m.TwoFactorProvider.Get()
	code := strings.Join(strings.Fields(m.TwoFactorCode.Get()), "")
	if provider == api.TwoFactorYubiKey {
		// The key types its OTP and Enter; a malformed one never reaches
		// the server, and the field is emptied for the next touch.
		otp, valid := api.NormalizeYubiKeyOTP(code)
		switch {
		case otp == "":
			m.LoginError.Set(locales.TwoFactorYubiKeyRequired(m.Scope))
			return
		case !valid:
			m.TwoFactorCode.Set("")
			m.LoginError.Set(locales.TwoFactorYubiKeyMalformed(m.Scope))
			return
		}
		code = otp
	}
	if code == "" {
		m.LoginError.Set(locales.TwoFactorCodeRequired(m.Scope))
		return
	}
	if sso := m.pendingSSO; sso != nil {
		m.submitSSOLogin(sso.attemptID, state.SSOLoginRequest{
			ServerURL:         sso.serverURL,
			Code:              sso.code,
			CodeVerifier:      sso.codeVerifier,
			RedirectURI:       sso.redirectURI,
			Email:             sso.email,
			TwoFactorProvider: provider,
			TwoFactorCode:     code,
			RememberDevice:    m.TwoFactorRemember.Get(),
			SameAccount:       sso.sameAccount,
		})
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelTwoFactor()
		return
	}
	req.TwoFactorProvider = provider
	req.TwoFactorCode = code
	req.RememberDevice = m.TwoFactorRemember.Get()
	m.submitLogin(req)
}

// twoFactorSupported lists the two-step login methods GoVault can sign
// in with, from the most preferred: the order Bitwarden's clients pick a
// default in (TwoFactorProviders priority, libs/common two-factor.service.ts).
var twoFactorSupported = []api.TwoFactorProvider{api.TwoFactorYubiKey, api.TwoFactorAuthenticator, api.TwoFactorEmail}

func (m *AppModel) submitLogin(req state.LoginRequest) {
	m.loginFromBWCred = false
	m.ReleaseSecureInput()
	m.LoginBusy.Set(true)
	m.LoginError.Set("")
	verifying := req.TwoFactorCode != ""
	provider := req.TwoFactorProvider
	verifyingDevice := req.NewDeviceOTP != ""
	email := req.Email
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.Login(ctx, req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.LoginBusy.Set(false)
			if err != nil && (verifyingDevice || errors.Is(err, api.ErrNewDeviceVerificationRequired)) {
				m.newDeviceFailed(err, email)
				return
			}
			if err != nil {
				m.loginFailed(err, verifying, provider)
				return
			}
			m.finishLogin(req.ServerURL, req.Email)
		})
	}()
}

func (m *AppModel) loginFailed(err error, verifying bool, provider api.TwoFactorProvider) {
	m.loginFromBWCred = false
	var tfErr *api.TwoFactorRequiredError
	var apiErr *api.APIError
	switch {
	case verifying && (errors.As(err, &tfErr) || errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest):
		m.TwoFactorCode.Set("")
		m.LoginError.Set(m.twoFactorRejected(provider, apiErr))
	case errors.As(err, &tfErr):
		m.enterTwoFactor(tfErr.Challenge)
	default:
		m.LoginError.Set(m.errorText(err))
	}
}

// twoFactorRejected says why the server refused a two-step code.
// Vaultwarden answers a YubiKey OTP that is not one of the account's keys
// with "Given Yubikey is not registered", and one YubiCloud refuses, as a
// replayed OTP, with "Failed to verify Yubikey against OTP server"
// (src/api/core/two_factor/yubikey.rs, validate_yubikey_login).
func (m *AppModel) twoFactorRejected(provider api.TwoFactorProvider, apiErr *api.APIError) string {
	if provider != api.TwoFactorYubiKey {
		return locales.TwoFactorCodeInvalid(m.Scope)
	}
	if apiErr != nil && strings.Contains(strings.ToLower(apiErr.Message), "not registered") {
		return locales.TwoFactorYubiKeyNotRegistered(m.Scope)
	}
	return locales.TwoFactorYubiKeyInvalid(m.Scope)
}

func (m *AppModel) enterTwoFactor(ch api.TwoFactorChallenge) {
	prompt := &TwoFactorPrompt{
		EmailHint:               ch.EmailHint(),
		Email:                   ch.Email,
		SSOEmail2FASessionToken: ch.SSOEmail2FASessionToken,
	}
	for _, p := range ch.Providers {
		if slices.Contains(twoFactorSupported, p) {
			prompt.Providers = append(prompt.Providers, p)
		}
	}
	if len(prompt.Providers) == 0 {
		names := make([]string, len(ch.Providers))
		for i, p := range ch.Providers {
			names[i] = twoFactorProviderName(m.Scope, p)
		}
		m.LoginError.Set(locales.TwoFactorUnsupported(m.Scope, joinList(names)))
		return
	}
	for _, p := range twoFactorSupported {
		if prompt.Has(p) {
			m.TwoFactorProvider.Set(p)
			break
		}
	}
	m.TwoFactorCode.Set("")
	m.TwoFactorRemember.Set(false)
	m.TwoFactorNotice.Set("")
	// During password login, servers auto-send the email code when email is
	// the only provider. During SSO login, Vaultwarden builds the redacted
	// hint without sending an email, so wait for an explicit send.
	if m.pendingSSO == nil && len(ch.Providers) == 1 && ch.Providers[0] == api.TwoFactorEmail {
		m.TwoFactorNotice.Set(m.emailSentNotice(prompt.EmailHint))
	}
	m.LoginError.Set("")
	m.TwoFactor.Set(prompt)
}

func (m *AppModel) SelectTwoFactorProvider(p api.TwoFactorProvider) {
	if !m.TwoFactor.Get().Has(p) || m.TwoFactorProvider.Get() == p {
		return
	}
	m.TwoFactorProvider.Set(p)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
}

func (m *AppModel) SendTwoFactorEmail() {
	prompt := m.TwoFactor.Get()
	if m.TwoFactorSending.Get() || !prompt.Has(api.TwoFactorEmail) {
		return
	}
	hint := prompt.EmailHint
	if sso := m.pendingSSO; sso != nil {
		m.TwoFactorSending.Set(true)
		m.LoginError.Set("")
		m.TwoFactorNotice.Set("")
		gen := m.LockGeneration()
		attemptID := sso.attemptID
		email := prompt.Email
		if email == "" {
			email = sso.email
		}
		serverURL, ssoToken := sso.serverURL, prompt.SSOEmail2FASessionToken
		go func() {
			err := m.Core.SendEmailTwoFactorCodeSSO(context.Background(), serverURL, email, ssoToken)
			m.Scope.Post(func() {
				if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
					return
				}
				m.TwoFactorSending.Set(false)
				if err != nil {
					m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
					return
				}
				m.TwoFactorNotice.Set(m.emailSentNotice(hint))
			})
		}()
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelTwoFactor()
		return
	}
	m.TwoFactorSending.Set(true)
	m.LoginError.Set("")
	m.TwoFactorNotice.Set("")
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.SendEmailTwoFactorCode(context.Background(), req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.TwoFactorSending.Set(false)
			if err != nil {
				m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
				return
			}
			m.TwoFactorNotice.Set(m.emailSentNotice(hint))
		})
	}()
}

// NewDevicePrompt is the new device verification step: Bitwarden emailed
// a code because it does not recognize this device.
type NewDevicePrompt struct {
	Email string
}

// newDeviceFailed handles a login that met, or answered, new device
// verification.
func (m *AppModel) newDeviceFailed(err error, email string) {
	var tfErr *api.TwoFactorRequiredError
	switch {
	case errors.Is(err, api.ErrNewDeviceVerificationRequired):
		m.enterNewDevice(email)
	case errors.Is(err, api.ErrInvalidNewDeviceOTP):
		m.TwoFactorCode.Set("")
		m.LoginError.Set(locales.NewDeviceCodeInvalid(m.Scope))
	case errors.As(err, &tfErr):
		m.NewDevice.Set(nil)
		m.enterTwoFactor(tfErr.Challenge)
	default:
		m.LoginError.Set(m.errorText(err))
	}
}

func (m *AppModel) enterNewDevice(email string) {
	m.TwoFactor.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.NewDevice.Set(&NewDevicePrompt{Email: email})
}

// VerifyNewDevice signs in again with the emailed code.
func (m *AppModel) VerifyNewDevice() {
	if m.LoginBusy.Get() || m.NewDevice.Get() == nil {
		return
	}
	code := strings.Join(strings.Fields(m.TwoFactorCode.Get()), "")
	if code == "" {
		m.LoginError.Set(locales.TwoFactorCodeRequired(m.Scope))
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelNewDevice()
		return
	}
	req.NewDeviceOTP = code
	m.submitLogin(req)
}

// ResendNewDeviceCode asks the server to email the code again.
func (m *AppModel) ResendNewDeviceCode() {
	prompt := m.NewDevice.Get()
	if m.TwoFactorSending.Get() || prompt == nil {
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelNewDevice()
		return
	}
	m.TwoFactorSending.Set(true)
	m.LoginError.Set("")
	m.TwoFactorNotice.Set("")
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.ResendNewDeviceOTP(context.Background(), req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.TwoFactorSending.Set(false)
			if m.NewDevice.Get() != prompt {
				return
			}
			if err != nil {
				m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
				return
			}
			m.TwoFactorNotice.Set(m.emailSentNotice(prompt.Email))
		})
	}()
}

// CancelNewDevice goes back to the sign-in form.
func (m *AppModel) CancelNewDevice() {
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) CancelTwoFactor() {
	m.abortSSOUI()
	m.TwoFactorSending.Set(false)
	m.TwoFactor.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) emailSentNotice(hint string) string {
	if hint == "" {
		return locales.TwoFactorEmailSent(m.Scope)
	}
	return locales.TwoFactorEmailSentTo(m.Scope, hint)
}

// SignInAgain shows the sign-in form over a locked vault without removing
// the local copy; signing in replaces the saved sign-in.
func (m *AppModel) SignInAgain() {
	m.signInViewGen++
	acct := m.Core.Account()
	trusted := m.Core.TrustedServerURL(acct.ID)
	m.ReSignIn.Set(true)
	m.AddingAccount.Set(false)
	m.Lock()
	// Only the trusted sign-in record says where to sign in. Without one
	// the user enters the server; the editable snapshot never fills it.
	m.ReSignInServer.Set(trusted)
	m.LoginServer.Set(trusted)
	m.LoginEmail.Set(acct.Email)
	m.LoginError.Set("")
}

// CanReturnToUnlock reports a sign-in form shown over a locked local vault,
// not a first sign-in.
func (m *AppModel) CanReturnToUnlock() bool {
	return m.ReSignIn.Get() && (m.AddingAccount.Get() || m.LockState.Get() == state.StatusLocked)
}

// BackToUnlock leaves the sign-in form for the lock screen, ending a
// sign-in still running; the local vault is untouched.
func (m *AppModel) BackToUnlock() {
	if !m.CanReturnToUnlock() {
		return
	}
	m.signInViewGen++
	m.Core.RevokeAuthAttempts()
	m.RevokePending()
	m.abortSSOUI()
	if m.AddingAccount.Get() && m.addFromAccountID != "" {
		m.refreshAccounts()
		m.switchToAccount(m.addFromAccountID)
		return
	}
	m.LoginBusy.Set(false)
	m.loginFromBWCred = false
	m.LoginPassword.Set("")
	m.LoginError.Set("")
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.ReleaseSecureInput()
}

// signInPinned reports Sign In Again, which renews the locked account only.
func (m *AppModel) signInPinned() bool {
	return m.CanReturnToUnlock() && !m.AddingAccount.Get()
}

func (m *AppModel) finishLogin(serverURL, email string) {
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LoginPassword.Set("")
	m.LoginClientID.Set("")
	m.LoginClientSecret.Set("")
	m.LoginShowClientSecret.Set(false)
	m.clearProfileImportState()
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	// Who just signed in comes from the service, never from settings left
	// by an earlier account.
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ServerURL = strings.TrimRight(serverURL, "/")
		p.Email = email
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.LastSync.Set(time.Now())
	m.SyncState.Set(SyncIdle)
	m.resetAutoLoginState()
	m.LockState.Set(state.StatusUnlocked)
	m.Route.Set(RouteVault)
	m.RefreshVaultData()
	m.ResetIdleTimer()
	m.ReleaseSecureInput()
}

func (m *AppModel) finishUnlock() {
	m.LockPassword.Set("")
	m.LockAutoFired = false
	m.resetAutoLoginState()
	m.LockState.Set(state.StatusUnlocked)
	m.RefreshVaultData()
	if prompt := m.sshApproval.Get(); prompt != nil && prompt.request.Locked {
		m.syncSSHAgent()
		prefs := m.Prefs.Get()
		m.finishSSHApproval(prefs.SSHAgentEnabled && prefs.SSHAgentFollowVault && m.Core.Status() == state.StatusUnlocked)
	}
	m.ResetIdleTimer()
	m.ReleaseSecureInput()
	m.SyncNow(true)
}

func (m *AppModel) unlockFailed(msg string) {
	m.LockBusy.Set(false)
	if msg != "" && m.localUnlock != nil {
		m.switchLockCredential(true)
	}
	m.LockError.Set(msg)
	m.LockPasswordRef.Focus()
}

func (m *AppModel) biometricUnlockReady() bool {
	p := m.Prefs.Get()
	return m.CanUseBiometric() && p.BiometricEnabled && (p.PersistentHello && m.Hooks.UnlockHello != nil || m.Hooks.SessionKeyAvailable == nil || m.Hooks.SessionKeyAvailable(p.AccountID))
}

type biometricPrompt struct {
	window *core.Window
	cancel func()
}

func (m *AppModel) authenticate(cx *core.Scope, reason string, done func(core.BiometricResult)) {
	if m.pendingBiometric != nil || cx.Disposed() {
		return
	}
	prompt := &biometricPrompt{window: cx.CurrentWindow()}
	gen, id, attempt := m.LockGeneration(), m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	finish := func(result core.BiometricResult) {
		if m.pendingBiometric != prompt {
			return
		}
		m.pendingBiometric = nil
		if gen != m.LockGeneration() {
			return
		}
		if cx.Disposed() || id != m.Prefs.Get().AccountID || attempt != m.Core.AuthAttempt() {
			result = core.BiometricCancelled
		}
		done(result)
	}
	prompt.cancel = func() { finish(core.BiometricCancelled) }
	m.pendingBiometric = prompt
	cx.AuthenticateBiometric(reason, finish)
}

func (m *AppModel) UnlockWithBiometric(cx *core.Scope) {
	if m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || cx.Disposed() || m.pendingBiometric != nil || !m.biometricUnlockReady() || m.Hooks.Secrets == nil {
		return
	}
	accountID := m.Prefs.Get().AccountID
	if accountID == "" {
		return
	}
	m.ReleaseSecureInput()
	m.LockBusy.Set(true)
	m.LockError.Set("")

	secrets := m.Hooks.Secrets
	gen := m.LockGeneration()
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	var native *biometricPrompt
	postCurrent := func(fn func()) {
		m.Scope.Post(func() {
			if native != nil {
				if m.pendingBiometric != native {
					return
				}
				m.pendingBiometric = nil
			}
			if fn != nil && gen == m.LockGeneration() && accountID == m.Prefs.Get().AccountID {
				fn()
			}
		})
	}
	persistent := m.Prefs.Get().PersistentHello && m.Hooks.UnlockHello != nil
	reason := locales.BiometricUnlockReason(m.Scope)
	readKey := func() {
		go func() {
			var raw []byte
			if persistent {
				var err error
				raw, err = m.Hooks.UnlockHello(accountID, reason)
				if err != nil {
					postCurrent(func() {
						msg := locales.WindowsHelloRecovery(m.Scope)
						if errors.Is(err, ErrBiometricCancelled) {
							msg = ""
						}
						m.unlockFailed(msg)
					})
					return
				}
			} else if session, ok := secrets.(store.SessionUserKeys); ok {
				raw = session.CopyUserKey(accountID)
				if raw == nil {
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyUnavailable(m.Scope)) })
					return
				}
			} else {
				encoded, ok, err := secrets.Get("userkey:" + accountID)
				if errors.Is(err, ErrBiometricCancelled) {
					postCurrent(func() { m.unlockFailed("") })
					return
				}
				if err != nil || !ok || encoded == "" {
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyUnavailable(m.Scope)) })
					return
				}
				raw, err = base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					crypto.ZeroBytes(raw)
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyCorrupt(m.Scope)) })
					return
				}
			}
			key, err := crypto.SymmetricKeyFromBytes(raw)
			crypto.ZeroBytes(raw)
			if err != nil {
				postCurrent(func() { m.unlockFailed(locales.BiometricKeyInvalid(m.Scope)) })
				return
			}
			defer key.Zero()
			if persistent && gen != m.LockGeneration() {
				postCurrent(nil)
				return
			}
			err = m.Core.UnlockWithUserKey(ctx, key)
			postCurrent(func() {
				if err != nil {
					m.unlockFailed(m.errorText(err))
					return
				}
				m.LockBusy.Set(false)
				m.finishUnlock()
			})
		}()
	}

	if persistent {
		native = &biometricPrompt{window: cx.CurrentWindow()}
		native.cancel = func() {
			if m.pendingBiometric != native {
				return
			}
			m.pendingBiometric = nil
			if gen == m.LockGeneration() && accountID == m.Prefs.Get().AccountID {
				m.RevokePending()
				m.Core.RevokeAuthAttempts()
				m.LockBusy.Set(false)
			}
		}
		m.pendingBiometric = native
		readKey()
		return
	}
	if m.Hooks.BiometricHardwareBound != nil && m.Hooks.BiometricHardwareBound(accountID) {
		readKey()
		return
	}
	m.authenticate(cx, locales.BiometricUnlockReason(m.Scope), func(res core.BiometricResult) {
		if res != core.BiometricSuccess {
			msg := ""
			if res != core.BiometricCancelled {
				msg = locales.BiometricFailed(m.Scope)
			}
			m.unlockFailed(msg)
			return
		}
		readKey()
	})
}

func (m *AppModel) ToggleBiometric(cx *core.Scope, enable bool) {
	id, attempt := m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	current := func() bool { return id == m.Prefs.Get().AccountID && attempt == m.Core.AuthAttempt() }
	set := func(enabled bool) error {
		if m.Hooks.SetAccountBiometric != nil {
			return m.Hooks.SetAccountBiometric(id, attempt, enabled)
		}
		if enabled {
			return m.Core.EnableBiometricUnlock(m.Hooks.Secrets)
		}
		return m.Core.DisableBiometricUnlock(m.Hooks.Secrets)
	}
	if m.Hooks.Secrets == nil {
		m.ShowToast(ui.ToastError, locales.KeychainUnavailable(m.Scope), locales.KeychainUnavailableDetail(m.Scope))
		return
	}
	if m.Hooks.SessionKeyAvailable != nil {
		if !enable {
			m.helloChange++
			if m.Hooks.EnrollHello != nil {
				if err := set(false); err != nil {
					m.ShowToast(ui.ToastError, locales.BiometricDisableFailed(m.Scope), m.errorText(err))
					return
				}
			} else {
				m.Hooks.ClearSessionKey()
			}
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.PersistentHello = false; p.BiometricEnabled = false; return p })
		} else if m.CanUseBiometric() {
			fallback := func() {
				m.authenticate(cx, locales.BiometricEnableReason(m.Scope, m.BiometricLabel()), func(res core.BiometricResult) {
					if !current() {
						return
					}
					if res != core.BiometricSuccess {
						if res != core.BiometricCancelled {
							m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), "")
						}
						return
					}
					if err := set(true); err != nil {
						m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), m.errorText(err))
						return
					}
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
				})
			}
			if m.Hooks.EnrollHello == nil {
				fallback()
				return
			}
			if m.enrollingHello {
				return
			}
			m.enrollingHello = true
			change := m.helloChange
			p := m.Prefs.Get()
			attempt := m.Core.AuthAttempt()
			reason := locales.BiometricEnableReason(m.Scope, m.BiometricLabel())
			go func() {
				err := m.Hooks.EnrollHello(p.AccountID, attempt, reason)
				m.Scope.Post(func() {
					m.enrollingHello = false
					if m.helloChange != change || m.Core.AuthAttempt() != attempt || m.Prefs.Get().AccountID != p.AccountID {
						return
					}
					if errors.Is(err, ErrHelloUnsupported) && !p.PersistentHello {
						if cx.Disposed() {
							return
						}
						fallback()
						return
					}
					if err != nil {
						if !errors.Is(err, ErrBiometricCancelled) {
							m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), m.errorText(err))
						}
						return
					}
					m.Hooks.ClearSessionKey()
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.PersistentHello = true; p.BiometricEnabled = true; return p })
				})
			}()
		} else {
			m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), "")
		}
		return
	}
	apply := func() {
		go func() {
			err := set(enable)
			m.Scope.Post(func() {
				if err == nil {
					m.UpdatePrefs(func(p UserPrefs) UserPrefs {
						if p.AccountID == id {
							p.BiometricEnabled = enable
						} else if account, ok := p.OtherAccounts[id]; ok {
							p.OtherAccounts = maps.Clone(p.OtherAccounts)
							account.BiometricEnabled = enable
							p.OtherAccounts[id] = account
						}
						return p
					})
				}
				if !current() {
					return
				}
				if err != nil {
					title := locales.BiometricDisableFailed(m.Scope)
					if enable {
						title = locales.BiometricEnableFailed(m.Scope)
					}
					m.ShowToast(ui.ToastError, title, m.errorText(err))
				} else if enable {
					m.RefreshBiometricProtection()
					m.ShowToast(ui.ToastSuccess, locales.BiometricEnabled(m.Scope, m.BiometricLabel()), locales.BiometricEnabledDetail(m.Scope, m.BiometricLabel()))
				} else {
					m.ShowToast(ui.ToastInfo, locales.BiometricDisabled(m.Scope, m.BiometricLabel()), "")
				}
			})
		}()
	}
	if !enable {
		apply()
		return
	}
	m.authenticate(cx, locales.BiometricEnableReason(m.Scope, m.BiometricLabel()), func(res core.BiometricResult) {
		if res == core.BiometricSuccess {
			apply()
		}
	})
}

func (m *AppModel) Lock() {
	m.RevokePending()
	m.Core.Lock()
	m.clearUnlockedUI()
	m.LockState.Set(m.Core.Status())
}

// ServiceLeftUnlocked runs when the vault service leaves the unlocked state
// on its own, such as a logout the server sent: the same cleanup as a
// local lock, and for a logout the account-scoped settings too.
func (m *AppModel) ServiceLeftUnlocked(st state.LockStatus) {
	if st == state.StatusUnlocked || (st == state.StatusLoggedOut && m.LockState.Get() == st && m.Prefs.Get().AccountID == "") {
		return
	}
	m.RevokePending()
	m.clearUnlockedUI()
	m.LockState.Set(st)
	if st == state.StatusLoggedOut {
		m.forgetAccount()
		m.refreshAccounts()
		if len(m.Accounts()) > 0 {
			m.switchToAccount(m.Accounts()[0].AccountID)
		}
	}
}

func (m *AppModel) forgetAccount() {
	m.resetAccountUI()
	m.clearAuthInputs()
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.NewDevice.Set(nil)
	m.TwoFactor.Set(nil)
	prevID := m.Prefs.Get().AccountID
	if m.Hooks.AutoLogin != nil && prevID != "" {
		_ = m.Hooks.AutoLogin.Delete(prevID)
	}
	m.resetAutoLoginState()
	if f := m.Hooks.Favicons; f != nil {
		_ = f.ClearAccount(prevID)
	}
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.AccountID = ""
		p.KDF = nil
		p.BiometricEnabled = false
		return p
	})
	m.Route.Set(RouteVault)
}

// clearUnlockedUI removes everything the unlocked vault put on screen or in
// memory: drafts, dialogs, revealed secrets, backups and lists.
func (m *AppModel) clearUnlockedUI() {
	if m.SyncState.Get() == SyncInProgress {
		m.SyncState.Set(SyncIdle)
	}
	m.resetLocalUnlockUI()
	m.LockBusy.Set(false)
	m.FolderDialog.Set(FolderModal{})
	m.FolderError.Set("")
	m.FolderBusy.Set(false)
	m.CloseUsernameGenerator()
	m.itemListOffset, m.preSearchOffset, m.pendingListOffset = core.Point{}, core.Point{}, core.Point{}
	m.GenResult.Set("")
	m.PasswordGenOpen.Set(false)
	m.EditBusy.Set(false)
	m.RepromptBusy.Set(false)
	m.finishSSHApproval(false)
	if m.Hooks.SSHAgent != nil {
		if m.Core.Status() == state.StatusLocked {
			m.Hooks.SSHAgent.Lock()
		} else {
			m.Hooks.SSHAgent.Clear()
		}
	}
	m.Reprompt.Set(RepromptModal{})
	m.RepromptPW.Set("")
	m.RepromptError.Set("")
	m.AttachmentBusy.Set("")
	m.TrashBusy.Set(false)
	m.clearBackupState()
	m.clearProfileImportState()
	m.clearProfileExportState()
	m.clearDedupState()
	m.clearURLCheck()
	m.UnreadableDetail.Set(nil)
	m.UnreadableBusyID.Set("")
	m.ToolFolderDialog.Set(ToolFolderModal{})
	m.ToolFolderTarget.Set("")
	m.QuickFilters.Set(nil)
	m.QuickFiltersExpanded.Set(false)
	if r := m.Route.Get(); r == RouteImport || r == RouteDedup || r == RouteURLCheck {
		m.Route.Set(RouteVault)
	}
	m.TOTPRevealedID.Set("")
	m.stopTOTP()
	m.idleTimer.Stop()
	// Locking stays quiet: Touch ID is offered again only once the window is
	// reopened or the app starts.
	m.LockAutoFired = true
	m.AutoLoginSuppressed.Set(true)
	m.autoLoginAttempted = true
	m.AutoLoginError.Set("")
	m.ClearSelection()
	m.BulkDialog.Set(nil)
	m.ActiveCipher.Set(nil)
	m.SelectedID.Set("")
	m.EditMode.Set(false)
	m.EditDraft.Set(nil)
	m.EditDirty.Set(false)
	m.RevealPW.Set(false)
	m.RevealCard.Set(false)
	m.SearchQuery.Set("")
	m.SearchAll.Set(false)
	m.HealthFilter.Set(HealthAll)
	m.clearHistory()
	m.Folders.Set(nil)
	m.Organizations.Set(nil)
	m.Collections.Set(nil)
	m.FilteredItems.Replace(nil)
	m.AllCounts.Set(VaultCounts{ByFolder: map[string]int{}})
	m.Health.Set(health.Report{})
	m.ReleaseSecureInput()
}

func (m *AppModel) LockOnSystemEvent() bool {
	if !m.Prefs.Get().LockOnSleep {
		return false
	}
	if m.LockState.Get() != state.StatusUnlocked {
		// A sign-in or unlock still running must not finish after the
		// sleep, including a biometric prompt answered later.
		m.Core.RevokeAuthAttempts()
		m.RevokePending()
		m.clearAuthInputs()
		if m.Core.Status() == state.StatusLocked && (m.LockState.Get() == state.StatusLoggedOut || m.ReSignIn.Get()) {
			m.reconcileCommittedLockedSSO("")
		}
		return false
	}
	// The UI may show the vault while the unlock that opened it has not
	// reported back yet; nothing it typed or started survives either.
	m.Lock()
	m.clearAuthInputs()
	return true
}

// clearAuthInputs empties every password field and ends every sign-in or
// unlock the UI shows as running.
func (m *AppModel) clearAuthInputs() {
	m.finishSSHApproval(false)
	m.abortSSOUI()
	m.LockBusy.Set(false)
	m.LoginBusy.Set(false)
	m.RepromptBusy.Set(false)
	m.TwoFactorSending.Set(false)
	m.LockPassword.Set("")
	m.LoginPassword.Set("")
	m.LoginClientSecret.Set("")
	m.loginFromBWCred = false
	m.clearProfileImportState()
	m.RepromptPW.Set("")
	m.TwoFactorCode.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) Logout(cx *core.Scope) {
	id, attempt := m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.LogOutTitle(m.Scope),
		Message: locales.LogOutMessage(m.Scope),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.LogOut(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 || id != m.Prefs.Get().AccountID || attempt != m.Core.AuthAttempt() {
			return
		}
		m.RevokePending()
		if m.Hooks.SSHAgent != nil {
			m.Hooks.SSHAgent.Clear()
		}
		secrets := m.Hooks.Secrets
		ctx := state.WithAuthAttempt(context.Background(), attempt)
		go func() {
			err := m.Core.Logout(ctx, secrets)
			m.Scope.Post(func() {
				if m.Prefs.Get().AccountID == id {
					m.finishLogout(err)
				}
			})
		}()
	})
}

func (m *AppModel) SyncNow(silent bool) {
	m.syncNow(silent, true)
}

func (m *AppModel) syncNow(silent, retryDeferred bool) {
	if m.LockState.Get() != state.StatusUnlocked || m.SyncState.Get() == SyncInProgress {
		return
	}
	attempt := m.Core.AuthAttempt()
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.SyncState.Set(SyncInProgress)
	go func() {
		defer cancel()
		err := m.Core.SyncNow(ctx)
		m.Scope.Post(func() {
			if attempt != m.Core.AuthAttempt() {
				return
			}
			if m.LockState.Get() != state.StatusUnlocked {
				m.SyncState.Set(SyncIdle)
				return
			}
			if err != nil {
				switch {
				case errors.Is(err, state.ErrSyncDeferred):
					m.SyncState.Set(SyncPending)
					m.RefreshVaultData()
					if retryDeferred {
						gen := m.LockGeneration()
						scheduleSyncRetry(func() {
							m.Scope.Post(func() {
								if m.StillUnlocked(gen) && m.SyncState.Get() == SyncPending {
									m.syncNow(true, false)
								}
							})
						})
					}
				case errors.Is(err, state.ErrSignInRequired):
					m.SyncState.Set(SyncAuthExpired)
					m.LocalOnly.Set(true)
				case errors.Is(err, api.ErrUnauthorized):
					m.SyncState.Set(SyncAuthExpired)
					if !silent {
						m.ShowToast(ui.ToastWarning, locales.SessionExpiredToast(m.Scope), locales.SessionExpiredToastDetail(m.Scope))
					}
				case errors.Is(err, api.ErrNetworkOffline):
					m.SyncState.Set(SyncOffline)
					if !silent {
						m.ShowToast(ui.ToastWarning, locales.Offline(m.Scope), locales.OfflineToastDetail(m.Scope))
					}
				default:
					m.SyncState.Set(SyncOffline)
					if !silent {
						m.ShowToast(ui.ToastError, locales.SyncFailed(m.Scope), m.errorText(err))
					}
				}
				return
			}
			m.SyncState.Set(SyncIdle)
			m.LastSync.Set(time.Now())
			m.RefreshVaultData()
			if !silent {
				m.ShowToast(ui.ToastSuccess, locales.VaultSynced(m.Scope), "")
			}
		})
	}()
}

func (m *AppModel) RefreshVaultData() {
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.LocalOnly.Set(m.Core.LocalOnly())
	if f := m.Hooks.Favicons; f != nil {
		f.SetOffline(m.LocalOnly.GetUntracked())
	}
	m.CredentialsNotSaved.Set(m.Core.CredentialsNotSaved())
	folders := m.Core.Folders()
	m.Folders.Set(folders)
	m.Organizations.Set(m.Core.Organizations())
	m.Collections.Set(m.Core.Collections())
	m.recomputeCounts()
	m.recomputeHealth()
	m.recomputeDedup()
	m.RefreshFilteredList()
	m.vaultRev.Set(m.vaultRev.GetUntracked() + 1)

	selID := m.SelectedID.Get()
	if selID != "" {
		if c, err := m.Core.GetCipher(selID); err == nil {
			m.ActiveCipher.Set(c)
		} else {
			m.SelectedID.Set("")
			m.ActiveCipher.Set(nil)
		}
	}
}

func (m *AppModel) recomputeCounts() {
	all := m.Core.Search("", state.SearchFilter{Category: state.FilterAll})
	trash := m.Core.Search("", state.SearchFilter{Category: state.FilterTrash})
	archived := m.Core.Search("", state.SearchFilter{Category: state.FilterArchive})
	counts := VaultCounts{
		All:      len(all),
		Trash:    len(trash),
		Archive:  len(archived),
		ByFolder: make(map[string]int),

		ByCollection: make(map[string]int),
	}
	for _, item := range all {
		for _, id := range item.CollectionIDs {
			counts.ByCollection[id]++
		}
		if item.Favorite {
			counts.Favorites++
		}
		if item.FolderID == nil || *item.FolderID == "" {
			counts.NoFolder++
		} else {
			counts.ByFolder[*item.FolderID]++
		}
		switch item.Type {
		case api.CipherTypeLogin:
			counts.Login++
		case api.CipherTypeCard:
			counts.Card++
		case api.CipherTypeIdentity:
			counts.Identity++
		case api.CipherTypeSecureNote:
			counts.SecureNote++
		case api.CipherTypeSSHKey:
			counts.SSHKey++
		}
	}
	m.AllCounts.Set(counts)
}

func (m *AppModel) recomputeHealth() {
	ciphers := m.Core.AllCiphers()
	for _, c := range ciphers {
		c.HidePassword = c.HidePassword || m.PasswordHidden(c)
	}
	m.Health.Set(health.AnalyzeReportWithDetails(ciphers, m.Core.UnreadableDetails(), time.Now()))
}

// OpenHealthItem shows the flagged item in the vault so it can be reviewed.
func (m *AppModel) OpenHealthItem(cx *core.Scope, id string) {
	m.GuardDirty(cx, func() {
		cx.Batch(func() {
			m.SearchQuery.Set("")
			m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll})
			m.SelectCipher(cx, id)
		})
	})
}

func (m *AppModel) RefreshFilteredList() {
	if m.LockState.Get() != state.StatusUnlocked {
		m.FilteredItems.Replace(nil)
		return
	}
	m.FilteredItems.Replace(SortItems(m.Core.Search(m.SearchQuery.Get(), m.EffectiveSearchFilter()), m.Prefs.Get().ListSort))
	m.pruneSelection()
}

// SearchIsGlobal reports whether a non-empty query searches the whole vault rather than the selected sidebar section.
func (m *AppModel) SearchIsGlobal() bool {
	return m.SearchScoped() && m.SearchAll.Get()
}

// SearchScoped reports whether a query is typed while a section other than
// All Items is selected, so it can search that section or the whole vault.
func (m *AppModel) SearchScoped() bool {
	f := m.SidebarFilter.Get()
	return strings.TrimSpace(m.SearchQuery.Get()) != "" && f.Category != state.FilterTrash && f.Category != state.FilterArchive && !IsAllItemsFilter(f)
}

func IsAllItemsFilter(f state.SearchFilter) bool {
	return f.Category == state.FilterAll && f.FolderID == "" && f.Type == nil && f.CollectionID == "" && f.OrganizationID == ""
}

func (m *AppModel) cipherCollections(c *state.Cipher) []state.Collection {
	if c == nil || len(c.CollectionIDs) == 0 {
		return nil
	}
	var out []state.Collection
	for _, col := range m.Collections.Get() {
		if slices.Contains(c.CollectionIDs, col.ID) {
			out = append(out, col)
		}
	}
	return out
}

func (m *AppModel) OrganizationName(id *string) string {
	if id == nil {
		return ""
	}
	for _, o := range m.Organizations.Get() {
		if o.ID == *id {
			return o.Name
		}
	}
	return ""
}

// CipherReadOnly reports whether the organization only lets the user view c.
func (m *AppModel) CipherReadOnly(c *state.Cipher) bool {
	if c == nil {
		return false
	}
	cols := m.cipherCollections(c)
	return c.ReadOnly || len(cols) > 0 && !slices.ContainsFunc(cols, func(col state.Collection) bool { return !col.ReadOnly })
}

// PasswordHidden reports whether the organization hides the password of c from the user.
func (m *AppModel) PasswordHidden(c *state.Cipher) bool {
	if c == nil {
		return false
	}
	cols := m.cipherCollections(c)
	return c.HidePassword || len(cols) > 0 && !slices.ContainsFunc(cols, func(col state.Collection) bool { return !col.HidePasswords })
}

func (m *AppModel) SSHAgentSocketPath() string {
	if m.Hooks.SSHAgent == nil {
		return ""
	}
	return m.Hooks.SSHAgent.SocketPath()
}

func (m *AppModel) SetSSHAgentEnabled(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SSHAgentEnabled = on
		return p
	})
}

func (m *AppModel) SetSSHAgentFollowVault(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SSHAgentFollowVault = on
		return p
	})
}

func (m *AppModel) CopySSHAuthSock() {
	if path := m.SSHAgentSocketPath(); path != "" {
		m.CopyPlainValue(locales.Copied(m.Scope, "SSH_AUTH_SOCK"), fmt.Sprintf("export SSH_AUTH_SOCK=%q", path))
	}
}

func (m *AppModel) syncSSHAgent() {
	host := m.Hooks.SSHAgent
	if host == nil {
		return
	}
	if !m.Prefs.Get().SSHAgentEnabled {
		host.Stop()
		m.SSHAgentError.Set("")
		return
	}
	if err := host.Start(m.confirmSSHSign); err != nil {
		m.SSHAgentError.Set(m.errorText(err))
		return
	}
	m.SSHAgentError.Set("")
	prefs := m.Prefs.Get()
	gen := m.LockGeneration()
	switch m.Core.Status() {
	case state.StatusUnlocked:
		if m.LockState.Get() != state.StatusUnlocked {
			return
		}
		keys := m.agentKeys()
		_, _ = m.publishIfUnlocked(gen, func() error {
			if m.Core.Status() == state.StatusUnlocked {
				host.SetKeys(keys, prefs.SSHAgentFollowVault)
			}
			return nil
		})
	case state.StatusLocked:
		if prefs.SSHAgentFollowVault {
			host.Lock()
		} else {
			host.Clear()
		}
	default:
		host.Clear()
	}
}

// agentKeys lists the SSH keys the agent may serve: active, viewable and not behind a master password reprompt.
func (m *AppModel) agentKeys() []sshagent.Key {
	t := api.CipherTypeSSHKey
	var keys []sshagent.Key
	for _, item := range m.Core.Search("", state.SearchFilter{Category: state.FilterAll, Type: &t}) {
		c, err := m.Core.GetCipher(item.ID)
		if err != nil || c.SSHKey == nil || c.SSHKey.PrivateKey == "" || c.DeletedDate != nil || c.Reprompt == 1 || m.PasswordHidden(c) {
			continue
		}
		keys = append(keys, sshagent.Key{PrivateKey: c.SSHKey.PrivateKey, Comment: c.Name})
	}
	return keys
}

func (m *AppModel) EffectiveSearchFilter() state.SearchFilter {
	var f state.SearchFilter
	if m.SearchIsGlobal() {
		f = state.SearchFilter{Category: state.FilterAll}
	} else {
		f = m.SidebarFilter.Get()
	}
	if qf := m.QuickFilters.Get(); len(qf) > 0 {
		f.Quick = slices.Clone(qf)
	}
	return f
}

func (m *AppModel) HasQuickFilter(qf state.QuickFilter) bool {
	return slices.Contains(m.QuickFilters.Get(), qf)
}

func (m *AppModel) ToggleQuickFilter(qf state.QuickFilter) {
	m.ResetIdleTimer()
	cur := slices.Clone(m.QuickFilters.Get())
	if idx := slices.Index(cur, qf); idx >= 0 {
		cur = slices.Delete(cur, idx, idx+1)
	} else {
		cur = append(cur, qf)
	}
	m.Scope.Batch(func() {
		m.clearMultiSelection()
		m.QuickFilters.Set(cur)
		m.RefreshFilteredList()
		m.itemListRef.ScrollTo(core.Point{}, false)
	})
}

func (m *AppModel) ClearQuickFilters() {
	if len(m.QuickFilters.Get()) == 0 {
		return
	}
	m.ResetIdleTimer()
	m.Scope.Batch(func() {
		m.clearMultiSelection()
		m.QuickFilters.Set(nil)
		m.RefreshFilteredList()
		m.itemListRef.ScrollTo(core.Point{}, false)
	})
}

func (m *AppModel) SetSearchAll(on bool) {
	changed := on != m.SearchAll.Get()
	m.Scope.Batch(func() {
		m.clearMultiSelection()
		m.SearchAll.Set(on)
		m.RefreshFilteredList()
		if changed {
			m.itemListRef.ScrollTo(core.Point{}, false)
		}
	})
}

func (m *AppModel) SetSearchQuery(q string) {
	m.ResetIdleTimer()
	previous := m.SearchQuery.Get()
	changed := q != previous
	var offset core.Point
	if strings.TrimSpace(previous) == "" && strings.TrimSpace(q) != "" {
		m.preSearchOffset = core.Point{}
		if _, mounted := m.itemListRef.Frame(); mounted {
			m.preSearchOffset = m.itemListOffset
		}
	}
	if strings.TrimSpace(q) == "" && strings.TrimSpace(previous) != "" {
		offset = m.preSearchOffset
		m.preSearchOffset = core.Point{}
	}
	m.Scope.Batch(func() {
		if strings.TrimSpace(q) != "" && m.Route.Get() != RouteVault {
			m.Route.Set(RouteVault)
		}
		if strings.TrimSpace(q) == "" {
			m.SearchAll.Set(false)
		}
		if changed {
			m.clearMultiSelection()
		}
		m.SearchQuery.Set(q)
		m.RefreshFilteredList()
		if changed {
			if _, mounted := m.itemListRef.Frame(); mounted {
				m.itemListRef.ScrollTo(offset, false)
			} else if m.Route.Get() == RouteVault {
				m.pendingListOffset = offset
			}
		}
	})
}

func (m *AppModel) SetSidebarFilter(f state.SearchFilter) {
	m.ResetIdleTimer()
	m.Route.Set(RouteVault)
	m.applySidebarFilter(f)
}

func (m *AppModel) applySidebarFilter(f state.SearchFilter) {
	m.clearMultiSelection()
	changed := !filterEqual(f, m.SidebarFilter.Get())
	if changed {
		m.preSearchOffset = core.Point{}
	}
	if (changed || m.SearchAll.Get()) && strings.TrimSpace(m.SearchQuery.Get()) != "" {
		m.itemListRef.ScrollTo(core.Point{}, false)
	}
	m.SidebarFilter.Set(f)
	m.SearchAll.Set(false)
	m.RefreshFilteredList()
}

func (m *AppModel) GuardDirty(cx *core.Scope, proceed func()) {
	if !m.EditMode.Get() || !m.EditDirty.Get() {
		proceed()
		return
	}
	m.confirmDirty(cx, func() {
		m.EditMode.Set(false)
		m.EditDraft.Set(nil)
		m.EditDirty.Set(false)
		m.EditError.Set("")
		proceed()
	})
}

func (m *AppModel) confirmDirty(cx *core.Scope, proceed func()) {
	if !m.EditMode.Get() || !m.EditDirty.Get() {
		proceed()
		return
	}
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DiscardChangesTitle(m.Scope),
		Message: locales.DiscardChangesMessage(m.Scope),
		Actions: []core.AlertAction{
			{Label: locales.KeepEditing(m.Scope), Role: core.AlertCancel},
			{Label: locales.Discard(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx == 1 {
			proceed()
		}
	})
}

func (m *AppModel) SelectCipher(cx *core.Scope, id string) {
	m.ResetIdleTimer()
	if id == m.SelectedID.Get() && !m.EditMode.Get() {
		return
	}
	m.GuardDirty(cx, func() {
		m.SelectedID.Set(id)
		m.RevealPW.Set(false)
		m.RevealCard.Set(false)
		m.TOTPRevealedID.Set("")
		if id == "" {
			m.ActiveCipher.Set(nil)
			return
		}
		c, err := m.Core.GetCipher(id)
		if err != nil {
			m.ActiveCipher.Set(nil)
			return
		}
		m.ActiveCipher.Set(c)
	})
}

func (m *AppModel) StartCreateCipher(cx *core.Scope) {
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.ResetIdleTimer()
	m.GuardDirty(cx, func() {
		m.Route.Set(RouteVault)
		f := m.SidebarFilter.Get()
		ct := api.CipherTypeLogin
		if f.Type != nil {
			ct = *f.Type
		}
		draft := &EditDraft{
			IsNew:    true,
			Type:     ct,
			FolderID: f.FolderID,
			URIs:     []EditURIDraft{{URI: ""}},
		}
		m.openDraft(draft)
		m.EditDirty.Set(false)
		m.EditError.Set("")
		m.EditMode.Set(true)
	})
}

func (m *AppModel) StartEditCipher(cx *core.Scope) {
	c := m.ActiveCipher.Get()
	if c == nil || c.DeletedDate != nil || m.CipherReadOnly(c) || m.PasswordHidden(c) || m.EditMode.Get() {
		return
	}
	m.ResetIdleTimer()
	m.GateReprompt(cx, c, RepromptEditItem, func() {
		if cur := m.ActiveCipher.Get(); cur == nil || cur.ID != c.ID {
			return
		}
		m.openDraft(draftFromCipher(c))
		m.EditDirty.Set(false)
		m.EditError.Set("")
		m.EditMode.Set(true)
	})
}

// openDraft opens d in the editor as a new editing session.
func (m *AppModel) openDraft(d *EditDraft) {
	m.draftSeq++
	d.session = m.draftSeq
	m.EditDraft.Set(d)
}

func (m *AppModel) CancelEdit(cx *core.Scope) {
	m.GuardDirty(cx, func() {
		m.ReleaseSecureInput()
		m.EditMode.Set(false)
		m.EditDraft.Set(nil)
		m.EditDirty.Set(false)
		m.EditError.Set("")
	})
}

func (m *AppModel) MutateDraft(fn func(d *EditDraft)) {
	cur := m.EditDraft.Get()
	// While the draft saves, edits would be lost when the save closes the
	// editor, so none are taken; the editor shows its fields disabled.
	if cur == nil || m.EditBusy.Get() {
		return
	}
	cp := cloneDraft(cur)
	fn(cp)
	m.EditDraft.Set(cp)
	m.EditDirty.Set(true)
	m.ResetIdleTimer()
}

func (m *AppModel) SaveDraft(cx *core.Scope) {
	draft := m.EditDraft.Get()
	if draft == nil || m.EditBusy.Get() {
		return
	}
	if strings.TrimSpace(draft.Name) == "" {
		m.EditError.Set(locales.NameRequired(m.Scope))
		return
	}
	if m.SyncState.Get() == SyncOffline {
		m.EditError.Set(locales.CannotSaveOffline(m.Scope))
		return
	}

	cipher := cipherFromDraft(draft)
	m.ReleaseSecureInput()
	gen := m.LockGeneration()
	session := draft.session
	m.EditBusy.Set(true)
	m.EditError.Set("")

	go func() {
		saved, err := m.Core.SaveCipher(context.Background(), cipher)
		// The server has the item even when its local copy failed: finish
		// the edit with the server item, so Save cannot create it twice.
		var lc *state.LocalCopyError
		localCopyFailed := errors.As(err, &lc)
		if localCopyFailed && saved == nil {
			saved = lc.Cipher
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.EditBusy.Set(false)
			if cur := m.EditDraft.Get(); cur == nil || cur.session != session {
				// The user left this draft; another one may be open now.
				if err == nil || localCopyFailed {
					m.RefreshVaultData()
					m.ShowToast(ui.ToastSuccess, locales.ItemSaved(m.Scope), "")
				} else {
					m.ShowToast(ui.ToastError, locales.SaveFailed(m.Scope), m.errorText(err))
				}
				return
			}
			if err != nil && !localCopyFailed {
				if errors.Is(err, api.ErrRevisionConflict) {
					cx.ShowAlert(core.AlertConfig{
						Title:   locales.ItemChangedTitle(m.Scope),
						Message: locales.ItemChangedMessage(m.Scope),
						Actions: []core.AlertAction{
							{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
							{Label: locales.ReloadLatest(m.Scope), Role: core.AlertDefault},
						},
						Cancelable: true,
					}, func(idx int) {
						if idx == 1 {
							m.EditMode.Set(false)
							m.EditDraft.Set(nil)
							m.EditDirty.Set(false)
							m.SyncNow(false)
						}
					})
					return
				}
				m.EditError.Set(m.errorText(err))
				return
			}
			m.EditMode.Set(false)
			m.EditDraft.Set(nil)
			m.EditDirty.Set(false)
			m.EditError.Set("")
			m.RefreshVaultData()
			if saved != nil {
				m.SelectedID.Set(saved.ID)
				m.ActiveCipher.Set(saved)
			}
			m.ReleaseSecureInput()
			if localCopyFailed {
				m.ShowLocalCopyWarning(locales.ItemSaved(m.Scope))
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.ItemSaved(m.Scope), "")
		})
	}()
}

// ShowLocalCopyWarning reports a change the server accepted but GoVault
// could not write to its encrypted local copy. It offers a sync, which
// refreshes the copy, and never repeats the change.
func (m *AppModel) ShowLocalCopyWarning(title string) {
	if m.Toaster == nil {
		return
	}
	m.Toaster.Show(ui.ToastContent{
		Type:        ui.ToastWarning,
		Title:       title,
		Description: locales.LocalCopyNotUpdated(m.Scope),
		Action:      locales.SyncNowAction(m.Scope),
		OnAction:    func() { m.SyncNow(false) },
		Duration:    10 * time.Second,
	})
}

func (m *AppModel) ToggleFavorite() {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || c.DeletedDate != nil || m.SyncState.Get() == SyncOffline {
		return
	}
	cp := *c
	cp.Favorite = !cp.Favorite
	gen := m.LockGeneration()
	go func() {
		saved, err := m.Core.SaveCipher(context.Background(), &cp)
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				m.ShowToast(ui.ToastError, locales.UpdateFailed(m.Scope), m.errorText(err))
				return
			}
			m.applyCipherUpdate(saved)
			if lc != nil {
				m.ShowLocalCopyWarning(locales.FavoriteUpdated(m.Scope))
			}
		})
	}()
}

func (m *AppModel) SoftDeleteActive() {
	c := m.ActiveCipher.Get()
	if c == nil || m.SyncState.Get() == SyncOffline || m.CipherReadOnly(c) {
		return
	}
	id := c.ID
	go func() {
		err := m.Core.SoftDeleteCipher(context.Background(), id)
		m.Scope.Post(func() {
			if err != nil {
				m.ShowToast(ui.ToastError, locales.MoveToTrashFailed(m.Scope), m.errorText(err))
				return
			}
			m.SelectedID.Set("")
			m.ActiveCipher.Set(nil)
			m.RefreshVaultData()
			m.ShowToast(ui.ToastInfo, locales.MovedToTrash(m.Scope), "")
		})
	}()
}

// CanFavorite reports whether c may change its favorite: Bitwarden hides
// it on archived items once the account can no longer archive.
func (m *AppModel) CanFavorite(c *state.Cipher) bool {
	return c == nil || c.ArchivedDate == nil || m.Core.CanArchive()
}

// CanArchiveItem reports whether c can go to the Archive now: an item not in
// Trash or the Archive, for an account with Archive (premium).
func (m *AppModel) CanArchiveItem(c *state.Cipher) bool {
	return c != nil && c.DeletedDate == nil && c.ArchivedDate == nil && m.Core.CanArchive() && m.SyncState.Get() != SyncOffline
}

// CanUnarchiveItem reports whether c can leave the Archive. Unlike
// archiving it needs no premium, so items archived before premium ended
// can come back.
func (m *AppModel) CanUnarchiveItem(c *state.Cipher) bool {
	return c != nil && c.DeletedDate == nil && c.ArchivedDate != nil && m.SyncState.Get() != SyncOffline
}

// ArchiveActive moves the selected item to the Archive, or back with
// archive false.
//
// A protected item asks for the master password first, as Bitwarden does
// for both, and the change applies only to the item it was asked for, in
// the session it was asked in.
func (m *AppModel) ArchiveActive(cx *core.Scope, archive bool) {
	c := m.ActiveCipher.Get()
	if (archive && !m.CanArchiveItem(c)) || (!archive && !m.CanUnarchiveItem(c)) {
		return
	}
	id := c.ID
	action := RepromptArchiveItem
	if !archive {
		action = RepromptUnarchiveItem
	}
	m.GateReprompt(cx, c, action, func() {
		if cur := m.ActiveCipher.Get(); cur == nil || cur.ID != id {
			return
		}
		m.setArchived(id, archive)
	})
}

func (m *AppModel) setArchived(id string, archive bool) {
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	go func() {
		defer cancel()
		var err error
		if archive {
			err = m.Core.ArchiveCipher(ctx, id)
		} else {
			err = m.Core.UnarchiveCipher(ctx, id)
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				title := locales.ArchiveFailed(m.Scope)
				if !archive {
					title = locales.UnarchiveFailed(m.Scope)
				}
				m.ShowToast(ui.ToastError, title, m.errorText(err))
				return
			}
			m.RefreshVaultData()
			title := locales.ItemArchived(m.Scope)
			if !archive {
				title = locales.ItemUnarchived(m.Scope)
			}
			if lc != nil {
				m.ShowLocalCopyWarning(title)
				return
			}
			m.ShowToast(ui.ToastSuccess, title, "")
		})
	}()
}

func (m *AppModel) RestoreActive() {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || m.SyncState.Get() == SyncOffline {
		return
	}
	id := c.ID
	go func() {
		err := m.Core.RestoreCipher(context.Background(), id)
		m.Scope.Post(func() {
			if err != nil {
				m.ShowToast(ui.ToastError, locales.RestoreFailed(m.Scope), m.errorText(err))
				return
			}
			m.SelectedID.Set("")
			m.ActiveCipher.Set(nil)
			m.RefreshVaultData()
			m.ShowToast(ui.ToastSuccess, locales.ItemRestored(m.Scope), "")
		})
	}()
}

func (m *AppModel) HardDeleteActive(cx *core.Scope) {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || m.SyncState.Get() == SyncOffline {
		return
	}
	id := c.ID
	name := c.Name
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DeletePermanentlyTitle(m.Scope),
		Message: locales.DeletePermanentlyMessage(m.Scope, name),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.DeletePermanently(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 {
			return
		}
		go func() {
			err := m.Core.HardDeleteCipher(context.Background(), id)
			m.Scope.Post(func() {
				if err != nil {
					m.ShowToast(ui.ToastError, locales.DeleteFailed(m.Scope), m.errorText(err))
					return
				}
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
				m.RefreshVaultData()
				m.ShowToast(ui.ToastInfo, locales.PermanentlyDeleted(m.Scope), "")
			})
		}()
	})
}

func (m *AppModel) OpenNewFolderModal() {
	m.FolderError.Set("")
	m.FolderDialog.Set(FolderModal{Open: true})
}

func (m *AppModel) OpenRenameFolderModal(f state.Folder) {
	m.FolderError.Set("")
	m.FolderDialog.Set(FolderModal{Open: true, FolderID: f.ID, Name: f.Name})
}

func (m *AppModel) SaveFolderModal() {
	dlg := m.FolderDialog.Get()
	name := strings.TrimSpace(dlg.Name)
	if name == "" {
		m.FolderError.Set(locales.FolderNameRequired(m.Scope))
		return
	}
	if m.FolderBusy.Get() {
		return
	}
	m.FolderBusy.Set(true)
	m.FolderError.Set("")
	f := &state.Folder{ID: dlg.FolderID, Name: name}
	go func() {
		_, err := m.Core.SaveFolder(context.Background(), f)
		m.Scope.Post(func() {
			m.FolderBusy.Set(false)
			if err != nil {
				m.FolderError.Set(m.errorText(err))
				return
			}
			m.FolderDialog.Set(FolderModal{})
			m.RefreshVaultData()
			m.ShowToast(ui.ToastSuccess, locales.FolderSaved(m.Scope), "")
		})
	}()
}

func (m *AppModel) DeleteFolder(cx *core.Scope, f state.Folder) {
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DeleteFolderTitle(m.Scope),
		Message: locales.DeleteFolderMessage(m.Scope, f.Name),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.DeleteFolder(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 {
			return
		}
		go func() {
			err := m.Core.DeleteFolder(context.Background(), f.ID)
			m.Scope.Post(func() {
				if err != nil {
					m.ShowToast(ui.ToastError, locales.DeleteFolderFailed(m.Scope), m.errorText(err))
					return
				}
				cur := m.SidebarFilter.Get()
				if cur.FolderID == f.ID {
					m.applySidebarFilter(state.SearchFilter{Category: state.FilterAll})
				}
				m.RefreshVaultData()
				m.ShowToast(ui.ToastInfo, locales.FolderDeleted(m.Scope), "")
			})
		}()
	})
}

func (m *AppModel) GateReprompt(cx *core.Scope, cipher *state.Cipher, action RepromptAction, allow func()) {
	if cipher == nil || cipher.Reprompt != 1 {
		allow()
		return
	}
	gen, id := m.LockGeneration(), m.Prefs.Get().AccountID
	onAllow := sync.OnceFunc(func() {
		if m.StillUnlocked(gen) && id == m.Prefs.Get().AccountID {
			allow()
		}
	})
	if m.CanUseBiometric() && m.Prefs.Get().BiometricEnabled {
		m.authenticate(cx, locales.RepromptBiometricReason(m.Scope, string(action)), func(res core.BiometricResult) {
			if res == core.BiometricSuccess {
				onAllow()
			} else if res != core.BiometricCancelled {
				m.openRepromptDialog(action, onAllow)
			}
		})
		return
	}
	m.openRepromptDialog(action, onAllow)
}

func (m *AppModel) openRepromptDialog(action RepromptAction, onAllow func()) {
	m.RepromptPW.Set("")
	m.RepromptError.Set("")
	m.Reprompt.Set(RepromptModal{
		Open:    true,
		Action:  action,
		OnAllow: onAllow,
	})
}

func (m *AppModel) CloseReprompt() {
	m.RepromptPW.Set("")
	m.RepromptError.Set("")
	m.Reprompt.Set(RepromptModal{})
	m.ReleaseSecureInput()
}

func (m *AppModel) SubmitReprompt() {
	if m.RepromptBusy.Get() {
		return
	}
	pw := m.RepromptPW.Get()
	if pw == "" {
		m.RepromptError.Set(locales.MasterPasswordRequired(m.Scope))
		return
	}
	if m.Hooks.VerifyMasterPassword == nil {
		m.RepromptError.Set(locales.RepromptUnavailable(m.Scope))
		return
	}
	m.ReleaseSecureInput()
	m.RepromptBusy.Set(true)
	m.RepromptError.Set("")
	pwBytes := []byte(pw)
	cb := m.Reprompt.Get().OnAllow
	accountID := m.Core.Account().ID

	go func() {
		defer crypto.ZeroBytes(pwBytes)
		err := m.Hooks.VerifyMasterPassword(accountID, pwBytes)
		m.Scope.Post(func() {
			m.RepromptBusy.Set(false)
			if err != nil {
				m.RepromptError.Set(locales.IncorrectMasterPassword(m.Scope))
				return
			}
			m.RepromptPW.Set("")
			m.Reprompt.Set(RepromptModal{})
			m.ReleaseSecureInput()
			if cb != nil {
				cb()
			}
		})
	}()
}

// CopySecretValue copies secret, concealed where the platform can, and
// shows copiedTitle, such as “Password copied”.
func (m *AppModel) CopySecretValue(copiedTitle, secret string) {
	if secret == "" {
		return
	}
	m.ResetIdleTimer()
	secs := m.Prefs.Get().ClipboardClearSeconds
	clearAfter := time.Duration(secs) * time.Second
	var concealed bool
	if m.Hooks.CopySecret != nil {
		var err error
		concealed, err = m.Hooks.CopySecret(secret, clearAfter)
		if err != nil {
			m.ShowToast(ui.ToastError, locales.CopyFailed(m.Scope), m.errorText(err))
			return
		}
	} else {
		m.Scope.SetClipboard(secret)
	}
	desc := ""
	if secs > 0 {
		if concealed {
			desc = locales.ClearsInConcealed(m.Scope, secs)
		} else {
			desc = locales.ClearsIn(m.Scope, secs)
		}
	} else if concealed {
		desc = locales.ConcealedFromHistory(m.Scope)
	}
	m.ShowToast(ui.ToastSuccess, copiedTitle, desc)
}

// CopyPlainValue copies text and shows copiedTitle, such as “Username
// copied”.
func (m *AppModel) CopyPlainValue(copiedTitle, text string) {
	if text == "" {
		return
	}
	m.ResetIdleTimer()
	if m.Hooks.CopyPlain != nil {
		m.Hooks.CopyPlain(text)
	} else {
		m.Scope.SetClipboard(text)
	}
	m.ShowToast(ui.ToastInfo, copiedTitle, "")
}

func (m *AppModel) RegenerateSecret() {
	p := m.Prefs.Get()
	var out string
	var err error
	if p.GeneratorMode == "passphrase" {
		out, err = gen.GeneratePassphrase(p.PassphraseOpts)
	} else {
		out, err = gen.GeneratePassword(p.PasswordOpts)
	}
	if err != nil {
		m.GenResult.Set("")
		return
	}
	m.GenResult.Set(out)
}

// OpenPasswordGenerator opens the editor's password generator with a
// secret already made from the Generator's choices.
func (m *AppModel) OpenPasswordGenerator() {
	if m.EditDraft.Get() == nil || m.EditBusy.Get() {
		return
	}
	m.CloseUsernameGenerator()
	m.RegenerateSecret()
	m.PasswordGenOpen.Set(true)
}

// UseGeneratedPassword puts the generated secret in the draft.
func (m *AppModel) UseGeneratedPassword() {
	pw := m.GenResult.Get()
	if pw == "" {
		return
	}
	m.MutateDraft(func(d *EditDraft) { d.Password = pw })
	m.PasswordGenOpen.Set(false)
}

func draftFromCipher(c *state.Cipher) *EditDraft {
	d := &EditDraft{
		ID:       c.ID,
		IsNew:    false,
		Type:     c.Type,
		Name:     c.Name,
		Favorite: c.Favorite,
		Reprompt: c.Reprompt == 1,
		Notes:    c.Notes,
		Revision: c.RevisionDate,
		Source:   c,
	}
	if c.FolderID != nil {
		d.FolderID = *c.FolderID
	}
	if c.Login != nil {
		d.Username = c.Login.Username
		d.Password = c.Login.Password
		d.TOTP = c.Login.TOTP
		for _, u := range c.Login.URIs {
			orig := u
			d.URIs = append(d.URIs, EditURIDraft{URI: u.URI, orig: &orig})
		}
	}
	if c.Card != nil {
		d.Cardholder = c.Card.CardholderName
		d.Brand = c.Card.Brand
		d.CardNumber = c.Card.Number
		d.ExpMonth = c.Card.ExpMonth
		d.ExpYear = c.Card.ExpYear
		d.CardCode = c.Card.Code
	}
	if c.Identity != nil {
		d.IdentTitle = c.Identity.Title
		d.FirstName = c.Identity.FirstName
		d.MiddleName = c.Identity.MiddleName
		d.LastName = c.Identity.LastName
		d.Company = c.Identity.Company
		d.Email = c.Identity.Email
		d.Phone = c.Identity.Phone
		d.Address1 = c.Identity.Address1
		d.City = c.Identity.City
		d.State = c.Identity.State
		d.PostalCode = c.Identity.PostalCode
		d.Country = c.Identity.Country
		d.IdentUser = c.Identity.Username
		d.SSN = c.Identity.SSN
		d.Passport = c.Identity.PassportNumber
		d.License = c.Identity.LicenseNumber
	}
	if c.SSHKey != nil {
		d.SSHPrivate = c.SSHKey.PrivateKey
		d.SSHPublic = c.SSHKey.PublicKey
		d.SSHFinger = c.SSHKey.KeyFingerprint
	}
	for _, f := range c.Fields {
		orig := f
		d.Fields = append(d.Fields, EditFieldDraft{Name: f.Name, Value: f.Value, Type: f.Type, orig: &orig})
	}
	return d
}

func cloneDraft(d *EditDraft) *EditDraft {
	cp := *d
	cp.URIs = append([]EditURIDraft(nil), d.URIs...)
	cp.Fields = append([]EditFieldDraft(nil), d.Fields...)
	cp.RemovedPasskeys = slices.Clone(d.RemovedPasskeys)
	return &cp
}

// cipherFromDraft turns the editor draft into the cipher to save. It starts
// from the item the editor opened and changes only what the editor shows,
// so everything else the item holds is saved unchanged: passkeys (unless
// the user removed them), URI match settings and checksums, linked fields,
// identity fields the editor does not show, and fields GoVault does not
// model at all.
func cipherFromDraft(d *EditDraft) *state.Cipher {
	var base state.Cipher
	var src *state.Cipher
	if d.Source != nil {
		base = *d.Source
		if d.Source.Type == d.Type {
			src = d.Source
		}
	}
	base.ID = d.ID
	base.Type = d.Type
	base.Name = strings.TrimSpace(d.Name)
	base.Favorite = d.Favorite
	base.Notes = d.Notes
	if d.Reprompt {
		base.Reprompt = 1
	} else {
		base.Reprompt = 0
	}
	if d.FolderID != "" {
		fid := d.FolderID
		base.FolderID = &fid
	} else {
		base.FolderID = nil
	}

	base.Login = nil
	base.SecureNote = nil
	base.Card = nil
	base.Identity = nil
	base.SSHKey = nil

	switch d.Type {
	case api.CipherTypeLogin:
		login := &state.Login{}
		if src != nil && src.Login != nil {
			cp := *src.Login
			login = &cp
		}
		login.Username = d.Username
		login.Password = d.Password
		login.TOTP = strings.TrimSpace(d.TOTP)
		login.URIs = nil
		for _, u := range d.URIs {
			text := strings.TrimSpace(u.URI)
			if u.orig != nil && text == strings.TrimSpace(u.orig.URI) {
				// Unchanged, even when blank: it may carry a match setting
				// or fields GoVault does not show.
				login.URIs = append(login.URIs, *u.orig)
				continue
			}
			if text == "" {
				continue
			}
			nu := state.LoginURI{URI: text}
			if u.orig != nil {
				nu = *u.orig
				nu.URI = text
			}
			login.URIs = append(login.URIs, nu)
		}
		if len(d.RemovedPasskeys) > 0 {
			var kept []state.Fido2Credential
			for i, f := range login.Fido2Credentials {
				if !d.PasskeyRemoved(i) {
					kept = append(kept, f)
				}
			}
			login.Fido2Credentials = kept
		}
		base.Login = login
	case api.CipherTypeSecureNote:
		base.SecureNote = &state.SecureNote{}
		if src != nil && src.SecureNote != nil {
			cp := *src.SecureNote
			base.SecureNote = &cp
		}
	case api.CipherTypeCard:
		card := &state.Card{}
		if src != nil && src.Card != nil {
			cp := *src.Card
			card = &cp
		}
		card.CardholderName = d.Cardholder
		card.Brand = d.Brand
		card.Number = d.CardNumber
		card.ExpMonth = d.ExpMonth
		card.ExpYear = d.ExpYear
		card.Code = d.CardCode
		base.Card = card
	case api.CipherTypeIdentity:
		id := &state.Identity{}
		if src != nil && src.Identity != nil {
			cp := *src.Identity
			id = &cp
		}
		id.Title = d.IdentTitle
		id.FirstName = d.FirstName
		id.MiddleName = d.MiddleName
		id.LastName = d.LastName
		id.Company = d.Company
		id.Email = d.Email
		id.Phone = d.Phone
		id.Address1 = d.Address1
		id.City = d.City
		id.State = d.State
		id.PostalCode = d.PostalCode
		id.Country = d.Country
		id.Username = d.IdentUser
		id.SSN = d.SSN
		id.PassportNumber = d.Passport
		id.LicenseNumber = d.License
		base.Identity = id
	case api.CipherTypeSSHKey:
		priv := strings.TrimSpace(d.SSHPrivate)
		if priv != "" {
			priv += "\n"
		}
		key := &state.SSHKey{}
		if src != nil && src.SSHKey != nil {
			cp := *src.SSHKey
			key = &cp
		}
		key.PrivateKey = priv
		key.PublicKey = strings.TrimSpace(d.SSHPublic)
		key.KeyFingerprint = strings.TrimSpace(d.SSHFinger)
		base.SSHKey = key
	}

	base.Fields = nil
	for _, f := range d.Fields {
		unchanged := f.orig != nil && f.Name == f.orig.Name && f.Value == f.orig.Value && f.Type == f.orig.Type
		if !unchanged && strings.TrimSpace(f.Name) == "" && strings.TrimSpace(f.Value) == "" {
			continue
		}
		nf := state.CustomField{}
		if f.orig != nil {
			nf = *f.orig
			if f.Type != f.orig.Type {
				nf.Shape = nf.Shape.Without("type")
			}
		}
		nf.Name, nf.Value, nf.Type = f.Name, f.Value, f.Type
		base.Fields = append(base.Fields, nf)
	}
	return &base
}

func (m *AppModel) errorText(err error) string { return errorText(m.Scope, err) }

// EnsureDeviceID gives the app its device identifier on first launch and
// saves it, so the first sign-in already sends the identifier every later
// launch uses.
func EnsureDeviceID(prefs *core.Persisted[UserPrefs]) UserPrefs {
	p := prefs.Get()
	if p.DeviceID == "" {
		p.DeviceID = newDeviceUUID()
		_ = prefs.Set(p)
	}
	return p
}

func newDeviceUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func FormatTOTPCode(code string) string {
	if len(code) == 6 {
		return code[:3] + " " + code[3:]
	}
	if len(code) == 8 {
		return code[:4] + " " + code[4:]
	}
	return code
}
