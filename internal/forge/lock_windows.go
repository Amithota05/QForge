package forge

import (
	"os"
	"path/filepath"
	"syscall"
)

func lock(dir string) (*os.File, error) {
	name := filepath.Join(dir, "writer.lock")
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

// Go cannot portably fsync a Windows directory handle.
func syncDir(string) error { return nil }
