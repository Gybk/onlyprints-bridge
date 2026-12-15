package updater

import (
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type Artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type ReleaseManifest struct {
	V           int                 `json:"v"`
	Version     string              `json:"version"`
	Channel     string              `json:"channel"`
	PublishedAt int64               `json:"published_at"`
	ExpiresAt   int64               `json:"expires_at"`
	Artifacts   map[string]Artifact `json:"artifacts"`
}

var versionRE = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var targetRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
var errInvalid = errors.New("updater: invalid release")

func newer(a, b string) bool {
	x, y := versionRE.FindStringSubmatch(a), versionRE.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		if len(x[i]) != len(y[i]) {
			return len(x[i]) > len(y[i])
		}
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

func (m ReleaseManifest) Validate(now time.Time) error {
	if m.V != 1 || !versionRE.MatchString(m.Version) || (m.Channel != "stable" && m.Channel != "beta") ||
		m.PublishedAt <= 0 || m.ExpiresAt <= m.PublishedAt || m.ExpiresAt-m.PublishedAt > 14*86400 ||
		now.Unix() > m.ExpiresAt || m.PublishedAt > now.Add(5*time.Minute).Unix() || len(m.Artifacts) == 0 {
		return errInvalid
	}
	for target, a := range m.Artifacts {
		u, err := url.Parse(a.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || !targetRE.MatchString(target) || a.Size <= 0 || a.Size > 1<<30 {
			return errInvalid
		}
		if _, err := hex.DecodeString(a.SHA256); err != nil || len(a.SHA256) != 64 || strings.ContainsAny(a.URL, "\r\n") {
			return errInvalid
		}
	}
	return nil
}
