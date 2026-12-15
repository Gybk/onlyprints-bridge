//go:build unix

package identity

import (
	"errors"
	"os"
	"syscall"
)

func openReadNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, ErrInsecureKeyPermissions
		}
		return nil, err
	}
	return f, nil
}
