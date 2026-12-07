package main

import (
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
)

func writeHelloDiagnostic(dir, step string, err error) {
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	path := filepath.Join(dir, "windows-hello.log")
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return
	}
	// Deny other writers during the size check and write; never wait for the log.
	h, e := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	line := helloDiagnosticLine(step, err)
	size, e := f.Seek(0, io.SeekEnd)
	if e != nil {
		return
	}
	if size > 16384-int64(len(line)) {
		if f.Truncate(0) != nil {
			return
		}
		if _, e = f.Seek(0, io.SeekStart); e != nil {
			return
		}
	}
	_, _ = f.WriteString(line)
}
