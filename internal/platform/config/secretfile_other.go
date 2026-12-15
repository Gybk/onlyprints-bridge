//go:build !unix && !windows

package config

import (
	"errors"
	"os"
)

func openSecret(path string, strict bool) (*os.File, error) {
	if strict {
		return nil, errors.New("strict secret file checks require a unix platform")
	}
	return os.Open(path)
}
