package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/updater"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
)

// Release builds inject a JSON map of offline public keys with -X main.releaseRoots=...
var releaseRoots string

func localRelease(ctx context.Context, args []string, stateDir, dest, current, pins string, out io.Writer) error {
	if len(args) != 3 || (args[0] != "check-release" && args[0] != "apply-release") {
		return errors.New("usage: bridge <check-release|apply-release> signed.json artifact")
	}
	var roots map[string]ed25519.PublicKey
	if json.Unmarshal([]byte(pins), &roots) != nil {
		// PLATFORM_ROOTS is an array, keyed by the standard Ed25519 KID.
		var keys []ed25519.PublicKey
		if json.Unmarshal([]byte(pins), &keys) != nil {
			return errors.New("invalid embedded release roots")
		}
		roots = make(map[string]ed25519.PublicKey, len(keys))
		for _, pk := range keys {
			roots[crypto.KeyID(pk)] = pk
		}
	}
	for _, pk := range roots {
		if crypto.ValidatePublicKey(pk) != nil {
			return errors.New("invalid embedded release key")
		}
	}
	if len(roots) == 0 {
		return errors.New("no embedded release roots")
	}
	u, err := updater.New(updater.Config{CurrentVersion: current, StateDir: stateDir, Roots: roots, Installer: func(ctx context.Context, path string) error {
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		tmp, err := os.CreateTemp(filepath.Dir(dest), ".bridge-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if _, err = io.Copy(tmp, src); err == nil {
			err = tmp.Chmod(0755)
		}
		if err == nil {
			err = tmp.Sync()
		}
		if err = errors.Join(err, tmp.Close(), ctx.Err()); err != nil {
			return err
		}
		return os.Rename(tmp.Name(), dest)
	}})
	if err != nil {
		return err
	}
	f, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 2*crypto.MaxEnvelopePayloadSize+1))
	var env crypto.SignedEnvelope
	if err != nil || len(raw) > 2*crypto.MaxEnvelopePayloadSize || json.Unmarshal(raw, &env) != nil {
		return errors.New("invalid signed envelope")
	}
	artifact, err := os.Open(args[2])
	if err != nil {
		return err
	}
	defer artifact.Close()
	if args[0] == "apply-release" {
		return u.ApplyConfirmed(ctx, &env, artifact)
	}
	notice, err := u.Check(ctx, &env, artifact)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(notice)
}
