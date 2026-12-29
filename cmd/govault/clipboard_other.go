//go:build !darwin || ios

package main

import (
	"errors"
	"time"
)

type ConcealedClipboard struct{}

func NewConcealedClipboard() *ConcealedClipboard {
	return &ConcealedClipboard{}
}

func (c *ConcealedClipboard) Copy(string, time.Duration) (int, error) {
	return 0, errors.New("clipboard: concealed pasteboard helper is only supported on macOS")
}

func (c *ConcealedClipboard) ClearIfUnchanged(int) bool {
	return false
}

// @zombie-exempt(non-darwin/iOS stub: concealed pasteboard timer exists only in clipboard_darwin.go; Copy always errors here)
func (c *ConcealedClipboard) Cancel() {}

// @zombie-exempt(non-darwin/iOS stub: concealed pasteboard pending state exists only in clipboard_darwin.go; Copy always errors here)
func (c *ConcealedClipboard) ClearPending() {}
