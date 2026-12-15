// Package ffmpeg finds or downloads a SHA-256-pinned static ffmpeg binary
// into the Bridge state directory so MJPEG webcams work out of the box.
package ffmpeg

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

const (
	releaseBase = "https://github.com/eugeneware/ffmpeg-static/releases/download/b6.1.1/"
	maxGZBytes  = 50 << 20
	maxBinBytes = 120 << 20
	dlTimeout   = 150 * time.Second
)

type assetSpec struct {
	URL       string
	GZSHA256  string
	BinSHA256 string
	BinName   string
}

var platformAssets = map[string]assetSpec{
	"windows/amd64": {
		URL:       releaseBase + "ffmpeg-win32-x64.gz",
		GZSHA256:  "8883a3dffbd0a16cf4ef95206ea05283f78908dbfb118f73c83f4951dcc06d77",
		BinSHA256: "04e1307997530f9cf2fe35cba2ca7e8875ca91da02f89d6c7243df819c94ad00",
		BinName:   "ffmpeg.exe",
	},
	"darwin/arm64": {
		URL:       releaseBase + "ffmpeg-darwin-arm64.gz",
		GZSHA256:  "8923876afa8db5585022d7860ec7e589af192f441c56793971276d450ed3bbfa",
		BinSHA256: "a90e3db6a3fd35f6074b013f948b1aa45b31c6375489d39e572bea3f18336584",
		BinName:   "ffmpeg",
	},
	"darwin/amd64": {
		URL:       releaseBase + "ffmpeg-darwin-x64.gz",
		GZSHA256:  "929b375c1182d956c51f7ac25e0b2b0411fb01f6f407aa15c9758efeb4242106",
		BinSHA256: "ebdddc936f61e14049a2d4b549a412b8a40deeff6540e58a9f2a2da9e6b18894",
		BinName:   "ffmpeg",
	},
	"linux/amd64": {
		URL:       releaseBase + "ffmpeg-linux-x64.gz",
		GZSHA256:  "bfe8a8fc511530457b528c48d77b5737527b504a3797a9bc4866aeca69c2dffa",
		BinSHA256: "e7e7fb30477f717e6f55f9180a70386c62677ef8a4d4d1a5d948f4098aa3eb99",
		BinName:   "ffmpeg",
	},
	"linux/arm64": {
		URL:       releaseBase + "ffmpeg-linux-arm64.gz",
		GZSHA256:  "754a678672298bc68156adff58aa7385a592c2b30b1d0ae8750c45c915c4bac0",
		BinSHA256: "6bb182d0d75d23028db82e9e4f723ca69b853d055698486e6984ddb2c06fb8ce",
		BinName:   "ffmpeg",
	},
}

var ensureMu sync.Mutex

// Ensure returns a runnable ffmpeg binary path, checking OP_BRIDGE_FFMPEG_PATH,
// the cached binary in <stateDir>/bin, system PATH, or downloading and verifying
// the SHA-256-pinned release asset.
func Ensure(ctx context.Context, stateDir string) (string, error) {
	spec, ok := platformAssets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		if p, err := exec.LookPath("ffmpeg"); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("ffmpeg: unsupported platform %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	client := &http.Client{Timeout: dlTimeout}
	return ensure(ctx, stateDir, os.Getenv, exec.LookPath, spec, client)
}

func ensure(ctx context.Context, stateDir string, getenv func(string) string, lookPath func(string) (string, error), spec assetSpec, client *http.Client) (string, error) {
	ensureMu.Lock()
	defer ensureMu.Unlock()

	if custom := getenv("OP_BRIDGE_FFMPEG_PATH"); custom != "" {
		if !filepath.IsAbs(custom) {
			return "", errors.New("ffmpeg: OP_BRIDGE_FFMPEG_PATH must be absolute")
		}
		info, err := os.Stat(custom)
		if err != nil || info.IsDir() {
			return "", errors.New("ffmpeg: OP_BRIDGE_FFMPEG_PATH not found")
		}
		return custom, nil
	}

	if stateDir != "" {
		cached := filepath.Join(stateDir, "bin", spec.BinName)
		if fileSHA256(cached) == spec.BinSHA256 {
			return cached, nil
		}
	}

	if lookPath != nil {
		if p, err := lookPath("ffmpeg"); err == nil && p != "" {
			return p, nil
		}
	}

	if stateDir == "" {
		return "", errors.New("ffmpeg: state dir required to cache binary")
	}
	binDir := filepath.Join(stateDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", fmt.Errorf("ffmpeg: create bin dir: %w", err)
	}
	return downloadAndVerify(ctx, binDir, spec, client)
}

func downloadAndVerify(ctx context.Context, binDir string, spec assetSpec, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ffmpeg: download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ffmpeg: download HTTP %d", resp.StatusCode)
	}

	tmpGZ, err := os.CreateTemp(binDir, ".ffmpeg-*.gz.tmp")
	if err != nil {
		return "", err
	}
	gzPath := tmpGZ.Name()
	defer os.Remove(gzPath)

	gzHash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpGZ, gzHash), io.LimitReader(resp.Body, maxGZBytes+1))
	closeErr := tmpGZ.Close()
	if err != nil {
		return "", fmt.Errorf("ffmpeg: read archive: %w", err)
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n > maxGZBytes {
		return "", errors.New("ffmpeg: archive exceeds size limit")
	}
	if got := hex.EncodeToString(gzHash.Sum(nil)); got != spec.GZSHA256 {
		return "", fmt.Errorf("ffmpeg: archive sha256 mismatch")
	}

	f, err := os.Open(gzPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("ffmpeg: open gzip: %w", err)
	}
	defer zr.Close()

	tmpBin, err := os.CreateTemp(binDir, ".ffmpeg-*.bin.tmp")
	if err != nil {
		return "", err
	}
	tmpBinPath := tmpBin.Name()
	cleanupBin := true
	defer func() {
		if cleanupBin {
			_ = os.Remove(tmpBinPath)
		}
	}()

	binHash := sha256.New()
	bn, err := io.Copy(io.MultiWriter(tmpBin, binHash), io.LimitReader(zr, maxBinBytes+1))
	if cerr := tmpBin.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("ffmpeg: decompress: %w", err)
	}
	if bn > maxBinBytes {
		return "", errors.New("ffmpeg: binary exceeds size limit")
	}
	if got := hex.EncodeToString(binHash.Sum(nil)); got != spec.BinSHA256 {
		return "", fmt.Errorf("ffmpeg: binary sha256 mismatch")
	}
	if err := os.Chmod(tmpBinPath, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(binDir, spec.BinName)
	if err := os.Rename(tmpBinPath, dst); err != nil {
		return "", err
	}
	cleanupBin = false
	return dst, nil
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBinBytes+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
