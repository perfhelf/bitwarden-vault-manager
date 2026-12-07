package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"golang.org/x/sys/windows"
)

func platformHelloStore(server func(string) string) *helloStore {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || !filepath.IsAbs(dir) {
		if fallback := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(fallback) {
			writeHelloDiagnostic(filepath.Join(fallback, "dev.perfhelf.govault", "Logs"), "hook", err)
		}
		return nil
	}
	return &helloStore{dir: filepath.Join(dir, "GoVault Plus", "hello"), server: server, diagnostic: windowsHelloDiagnostic, create: helloCreate, decrypt: helloDecrypt, remove: helloRemove}
}

var helloDLL = windows.NewLazySystemDLL("ncrypt.dll")
var (
	openProvider = helloDLL.NewProc("NCryptOpenStorageProvider")
	createKey    = helloDLL.NewProc("NCryptCreatePersistedKey")
	openKey      = helloDLL.NewProc("NCryptOpenKey")
	setProperty  = helloDLL.NewProc("NCryptSetProperty")
	getProperty  = helloDLL.NewProc("NCryptGetProperty")
	finalizeKey  = helloDLL.NewProc("NCryptFinalizeKey")
	encryptKey   = helloDLL.NewProc("NCryptEncrypt")
	decryptKey   = helloDLL.NewProc("NCryptDecrypt")
	deleteKey    = helloDLL.NewProc("NCryptDeleteKey")
	freeObject   = helloDLL.NewProc("NCryptFreeObject")
)

//go:uintptrescapes
func helloCall(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return errors.Join(govaultui.ErrHelloUnsupported, err)
	}
	status, _, _ := p.Call(args...)
	if status != 0 {
		switch uint32(status) {
		case uint32(windows.NTE_USER_CANCELLED), uint32(windows.SCARD_W_CANCELLED_BY_USER), uint32(windows.ERROR_CANCELLED):
			return govaultui.ErrBiometricCancelled
		case uint32(windows.NTE_NOT_SUPPORTED), uint32(windows.NTE_BAD_ALGID), uint32(windows.NTE_BAD_PROVIDER), uint32(windows.NTE_PROV_TYPE_NOT_DEF), uint32(windows.NTE_BAD_FLAGS), uint32(windows.NTE_INVALID_PARAMETER), uint32(windows.NTE_DEVICE_NOT_READY):
			return errors.Join(govaultui.ErrHelloUnsupported, syscall.Errno(uint32(status)))
		}
		return fmt.Errorf("%s: %w", p.Name, syscall.Errno(uint32(status)))
	}
	return nil
}
func wide(s string) *uint16 { return windows.StringToUTF16Ptr(s) }
func windowsHelloDiagnostic(step string, err error) {
	dir, e := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if e == nil && filepath.IsAbs(dir) {
		writeHelloDiagnostic(filepath.Join(dir, "dev.perfhelf.govault", "Logs"), step, err)
	}
}
func nativeHelloName(a helloAccount, e []byte) (string, error) {
	suffix, err := a.keyName(e)
	if err != nil || e[4] == 1 {
		return suffix, err
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer token.Close()
	u, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := u.User.Sid.String()
	if sid == "" {
		return "", errors.New("missing Windows SID")
	}
	return passportName(sid, suffix), nil
}
func passport() (uintptr, error) {
	var p uintptr
	err := helloCall(openProvider, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(wide("Microsoft Passport Key Storage Provider"))), 0)
	return p, err
}
func helloSet(k uintptr, name string, data unsafe.Pointer, size uintptr) error {
	return helloCall(setProperty, k, uintptr(unsafe.Pointer(wide(name))), uintptr(data), size, 0)
}
func helloDWORD(k uintptr, name string, v uint32) error {
	return helloSet(k, name, unsafe.Pointer(&v), 4)
}
func helloPolicy(k uintptr, verify bool) error {
	var err error
	for _, name := range []string{"NgcCacheType", "NgcCacheTypeProperty"} {
		if verify {
			var v, n uint32
			err = helloCall(getProperty, k, uintptr(unsafe.Pointer(wide(name))), uintptr(unsafe.Pointer(&v)), 4, uintptr(unsafe.Pointer(&n)), 0)
			if err == nil && (n != 4 || v != 1) {
				return fmt.Errorf("mandatory Windows Hello authentication not enforced: %w", govaultui.ErrHelloUnsupported)
			}
		} else {
			err = helloDWORD(k, name, 1)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.Errno(windows.NTE_NOT_SUPPORTED)) && !errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) && !errors.Is(err, syscall.Errno(windows.NTE_INVALID_PARAMETER)) {
			return err
		}
	}
	return errors.Join(govaultui.ErrHelloUnsupported, err)
}
func ownedHelloWindow(w windows.HWND) bool {
	var pid uint32
	_, err := windows.GetWindowThreadProcessId(w, &pid)
	return err == nil && pid == windows.GetCurrentProcessId()
}

var helloEnumCallback = windows.NewCallback(func(w windows.HWND, result *windows.HWND) uintptr {
	if windows.IsWindowVisible(w) && ownedHelloWindow(w) {
		*result = w
		return 0
	}
	return 1
})

func helloWindow() windows.HWND {
	if w := windows.GetForegroundWindow(); w != 0 && ownedHelloWindow(w) {
		return w
	}
	var w windows.HWND
	_ = windows.EnumWindows(helloEnumCallback, unsafe.Pointer(&w))
	return w
}
func helloContext(k uintptr, reason string) error {
	w := helloWindow()
	if w != 0 {
		if err := helloSet(k, "HWND Handle", unsafe.Pointer(&w), unsafe.Sizeof(w)); err != nil && !errors.Is(err, syscall.Errno(windows.NTE_BAD_DATA)) {
			return err
		}
	}
	msg, err := windows.UTF16FromString(reason)
	if err != nil {
		return err
	}
	return helloSet(k, "Use Context", unsafe.Pointer(&msg[0]), uintptr(len(msg)*2))
}
func helloRSA(proc *windows.LazyProc, k uintptr, input, out []byte) (uint32, error) {
	var n uint32
	err := helloCall(proc, k, uintptr(unsafe.Pointer(&input[0])), uintptr(len(input)), 0, uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), 2)
	return n, err
}

const ncryptSilentFlag = 0x40

func helloOpen(p uintptr, name string, flags uintptr) (uintptr, error) {
	var k uintptr
	err := helloCall(openKey, p, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(wide(name))), 0, flags)
	return k, err
}
func helloDecrypt(a helloAccount, e []byte, reason string) ([]byte, error) {
	return helloUnwrap(a, e, reason, "unlock")
}
func helloUnwrap(a helloAccount, e []byte, reason, phase string) ([]byte, error) {
	if len(e) != helloEnvelopeSize || e[4] != 3 {
		return nil, errHelloUnwrap
	}
	name, err := nativeHelloName(a, e)
	if err != nil {
		return nil, err
	}
	p, err := passport()
	if err != nil {
		return nil, helloStep(phase+"-open-provider", err)
	}
	defer helloCall(freeObject, p)
	k, err := helloOpen(p, name, 0)
	if err != nil {
		return nil, helloStep(phase+"-open", err)
	}
	defer helloCall(freeObject, k)
	var v, size uint32
	if err = helloCall(getProperty, k, uintptr(unsafe.Pointer(wide("Export Policy"))), uintptr(unsafe.Pointer(&v)), 4, uintptr(unsafe.Pointer(&size)), 0); err != nil {
		if errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) || errors.Is(err, syscall.Errno(windows.NTE_BUFFER_TOO_SMALL)) {
			err = errors.Join(govaultui.ErrHelloUnsupported, err)
		}
		return nil, helloStep(phase+"-export-policy", err)
	}
	if size != 4 || v != 0 {
		return nil, helloStep(phase+"-export-policy", govaultui.ErrHelloUnsupported)
	}
	if err = helloCall(getProperty, k, uintptr(unsafe.Pointer(wide("Key Usage"))), uintptr(unsafe.Pointer(&v)), 4, uintptr(unsafe.Pointer(&size)), 0); err != nil {
		if errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) || errors.Is(err, syscall.Errno(windows.NTE_BUFFER_TOO_SMALL)) {
			err = errors.Join(govaultui.ErrHelloUnsupported, err)
		}
		return nil, helloStep(phase+"-key-usage", err)
	}
	if size != 4 || v&8 != 0 {
		return nil, helloStep(phase+"-key-usage", govaultui.ErrHelloUnsupported)
	}
	if err = helloPolicy(k, true); err != nil {
		return nil, helloStep(phase+"-policy", err)
	}
	if err = helloContext(k, reason); err != nil {
		return nil, helloStep(phase+"-context", err)
	}
	if err = helloDWORD(k, "PinCacheIsGestureRequired", 1); err != nil {
		return nil, helloStep(phase+"-gesture", err)
	}
	var buf [256]byte
	defer clear(buf[:])
	n, err := helloRSA(decryptKey, k, e[helloHeaderSize:helloNonceOffset], buf[:])
	if err != nil {
		return nil, helloStep(phase+"-decrypt", err)
	}
	if n != 32 {
		return nil, helloStep(phase+"-decrypt", errHelloUnwrap)
	}
	raw, err := openHello(e, buf[:32])
	if err != nil {
		return nil, helloStep(phase+"-decrypt", err)
	}
	return raw, nil
}
func helloRemove(a helloAccount, e []byte) error {
	name, err := nativeHelloName(a, e)
	if err != nil {
		return err
	}
	p, err := passport()
	if err != nil {
		return helloStep("remove-open-provider", err)
	}
	defer helloCall(freeObject, p)
	k, err := helloOpen(p, name, ncryptSilentFlag)
	if errors.Is(err, syscall.Errno(windows.NTE_BAD_KEYSET)) || errors.Is(err, syscall.Errno(windows.NTE_NO_KEY)) || errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) {
		return nil
	}
	if err != nil {
		return helloStep("remove-open", err)
	}
	if err = helloCall(deleteKey, k, ncryptSilentFlag); err != nil {
		helloCall(freeObject, k)
		return helloStep("remove-delete", err)
	}
	return nil
}
func helloCreate(a helloAccount, e, raw []byte, reason string) (err error) {
	name, err := nativeHelloName(a, e)
	if err != nil {
		return err
	}
	if len(raw) != 64 {
		return errors.New("invalid Windows Hello user key length")
	}
	p, err := passport()
	if err != nil {
		return helloStep("create-open-provider", err)
	}
	defer helloCall(freeObject, p)
	var k uintptr
	if err = helloCall(createKey, p, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(wide("RSA"))), uintptr(unsafe.Pointer(wide(name))), 0, 0); err != nil {
		return helloStep("create-persisted-key", err)
	}
	defer func() {
		if k != 0 {
			if err != nil {
				if del := helloCall(deleteKey, k, ncryptSilentFlag); del == nil {
					return
				} else {
					windowsHelloDiagnostic("remove-delete", del)
				}
			}
			helloCall(freeObject, k)
		} else if err != nil {
			if del := helloRemove(a, e); del != nil {
				windowsHelloDiagnostic("cleanup", del)
			}
		}
	}()
	if err = helloDWORD(k, "Length", 2048); err != nil {
		return helloStep("create-length", err)
	}
	// Reopened-key readback is authoritative even if this write is unsupported.
	if err = helloDWORD(k, "Export Policy", 0); err != nil && !errors.Is(err, govaultui.ErrHelloUnsupported) && !errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) && !errors.Is(err, syscall.Errno(windows.NTE_PERM)) && !errors.Is(err, syscall.Errno(windows.NTE_BAD_DATA)) {
		return helloStep("create-export-policy", err)
	}
	if err = helloDWORD(k, "Key Usage", 3); err != nil {
		if errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) {
			err = errors.Join(govaultui.ErrHelloUnsupported, err)
		}
		return helloStep("create-key-usage", err)
	}
	if err = helloPolicy(k, false); err != nil {
		return helloStep("create-policy", err)
	}
	if err = helloContext(k, reason); err != nil {
		return helloStep("create-context", err)
	}
	if err = helloCall(finalizeKey, k, 0); err != nil {
		return helloStep("create-finalize", err)
	}
	var kek [32]byte
	defer clear(kek[:])
	if _, err = rand.Read(kek[:]); err != nil {
		return err
	}
	n, err := helloRSA(encryptKey, k, kek[:], e[helloHeaderSize:helloNonceOffset])
	if err != nil {
		return helloStep("create-encrypt", err)
	}
	if n != 256 {
		return helloStep("create-encrypt", errors.New("invalid Windows Hello ciphertext length"))
	}
	if err = sealHello(e, kek[:], raw); err != nil {
		return err
	}
	if err = helloCall(freeObject, k); err != nil {
		return helloStep("create-close", err)
	}
	k = 0
	verified, err := helloUnwrap(a, e, reason, "verify")
	if err != nil {
		return err
	}
	defer clear(verified)
	if subtle.ConstantTimeCompare(verified, raw) != 1 {
		return errors.New("Windows Hello enrollment verification failed")
	}
	return nil
}
