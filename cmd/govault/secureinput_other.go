//go:build !darwin || ios

package main

// @zombie-exempt(non-darwin/iOS stub: Carbon DisableSecureEventInput exists only in secureinput_darwin.go)
func ReleaseSecureInput(force bool) {}
