//go:build !windows

package main

func platformHelloStore(server func(string) string) *helloStore { return nil }
