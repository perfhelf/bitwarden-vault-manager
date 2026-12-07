package main

import (
	"bytes"
	"testing"
)

func TestSessionKeyNeverReachesCredentialStore(t *testing.T) {
	credentials := &memSecrets{m: map[string]string{}}
	s := &sessionKeys{credentials: credentials}
	_ = s.Set("refresh:a", "token")
	if err := s.Set("userkey:a", "forbidden"); err == nil {
		t.Fatal("accepted immutable key")
	}
	input := []byte("first")
	s.SetUserKey("a", input)
	clear(input)
	first := s.key
	got := s.CopyUserKey("a")
	if !bytes.Equal(got, []byte("first")) {
		t.Fatal("missing session key")
	}
	clear(got)
	if bytes.Equal(got, first) {
		t.Fatal("read exposed stored buffer")
	}
	s.SetUserKey("b", []byte("second"))
	second := s.key
	if s.Has("a") || !bytes.Equal(first, make([]byte, len(first))) {
		t.Fatal("retained previous account key")
	}
	restart := &sessionKeys{credentials: credentials}
	if restart.CopyUserKey("b") != nil || len(credentials.m) != 1 || credentials.m["refresh:a"] != "token" {
		t.Fatal("incorrect persistent secrets", credentials.m)
	}
	_ = s.Delete("userkey:b")
	if s.Has("b") || !bytes.Equal(second, make([]byte, len(second))) {
		t.Fatal("retained deleted key")
	}
}
