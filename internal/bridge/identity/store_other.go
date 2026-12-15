//go:build !unix

package identity

import "os"

func openReadNoFollow(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInsecureKeyPermissions
	}
	return os.Open(path)
}
