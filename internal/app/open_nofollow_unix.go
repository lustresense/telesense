//go:build !windows

package app

import (
	"os"
	"syscall"
)

func openNoFollowRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
