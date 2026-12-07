package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const helloHeaderSize = 53
const helloNonceOffset = helloHeaderSize + 256
const helloPayloadOffset = helloNonceOffset + 12
const helloEnvelopeSize = helloPayloadOffset + 64 + 16

type helloAccount [sha256.Size]byte

func helloAccountFor(server, accountID string) (helloAccount, error) {
	if server == "" || accountID == "" {
		return helloAccount{}, errors.New("missing Windows Hello account identity")
	}
	h := sha256.New()
	for _, field := range []string{server, accountID} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		h.Write([]byte(field))
	}
	var account helloAccount
	copy(account[:], h.Sum(nil))
	return account, nil
}

func (a helloAccount) header(id []byte) []byte {
	e := make([]byte, helloEnvelopeSize)
	copy(e, "GVWH\x03")
	copy(e[5:37], a[:])
	copy(e[37:helloHeaderSize], id)
	return e
}
func (a helloAccount) candidate() ([]byte, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	return a.header(id[:]), err
}

func passportName(sid, suffix string) string { return sid + "//GoVault//" + suffix }

func (a helloAccount) keyName(e []byte) (string, error) {
	if len(e) < helloHeaderSize || string(e[:4]) != "GVWH" || !bytes.Equal(e[5:37], a[:]) {
		return "", errors.New("invalid Windows Hello enrollment")
	}
	if e[4] == 3 && len(e) == helloEnvelopeSize {
		return hex.EncodeToString(a[:8]) + "-" + hex.EncodeToString(e[37:45]), nil
	}
	if (e[4] != 1 && e[4] != 2) || len(e) != helloNonceOffset {
		return "", errors.New("invalid Windows Hello enrollment")
	}
	return "GoVault.Hello.v1." + hex.EncodeToString(a[:]) + "." + hex.EncodeToString(e[37:helloHeaderSize]), nil
}

var errHelloUnwrap = errors.New("Windows Hello unwrap failed")

func sealHello(e, kek, raw []byte) error {
	if len(e) != helloEnvelopeSize || len(kek) != 32 || len(raw) != 64 {
		return errors.New("invalid Windows Hello seal input")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := e[helloNonceOffset:helloPayloadOffset]
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	g.Seal(e[helloPayloadOffset:helloPayloadOffset], nonce, raw, e[:helloNonceOffset])
	return nil
}
func openHello(e, kek []byte) ([]byte, error) {
	if len(e) != helloEnvelopeSize || len(kek) != 32 {
		return nil, errHelloUnwrap
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, errHelloUnwrap
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errHelloUnwrap
	}
	raw, err := g.Open(nil, e[helloNonceOffset:helloPayloadOffset], e[helloPayloadOffset:], e[:helloNonceOffset])
	if err != nil {
		return nil, errHelloUnwrap
	}
	return raw, nil
}
