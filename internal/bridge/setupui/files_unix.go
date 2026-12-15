//go:build !windows

package setupui

import (
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/identity"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/config"
)

func LoadIdentity(dir string) (*identity.Identity, error) { return identity.LoadOrCreate(dir) }
func readConfig(path string) ([]byte, error)              { return config.ReadSecretPath(path, true) }
func PrepareDir(string) error                             { return nil }
