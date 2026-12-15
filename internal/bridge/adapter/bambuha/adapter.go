package bambuha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type Config struct {
	LocalRef, HAURL, Token, Prefix, StateDir, AccessCode, FTPSHost string
	ActionsEnabled, ShowTaskName                                   bool
	Camera                                                         adapter.PrinterAdapter
	Pins                                                           lan.PinStore
}

type Adapter struct {
	cfg      Config
	redact   *strings.Replacer
	client   *http.Client
	mu       sync.Mutex
	disabled atomic.Bool

	modelMu       sync.Mutex
	lastStatus    string
	lastGCodeFile string
	lastTaskName  string
	lastTrayColor string
	ftpsPort      string
}

var prefixPattern = regexp.MustCompile(`^[a-z0-9_]{1,96}$`)
var errHA = errors.New("home assistant unavailable")

func New(c Config) (*Adapter, error) {
	u, err := url.Parse(c.HAURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(c.Token) == "" ||
		!prefixPattern.MatchString(c.Prefix) || !bridgev1.ValidRef(c.LocalRef) || !filepath.IsAbs(c.StateDir) {
		return nil, errors.New("invalid local HA configuration")
	}
	c.HAURL = strings.TrimRight(c.HAURL, "/")
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	secrets := []string{c.Token, "", c.HAURL, ""}
	if c.AccessCode != "" {
		secrets = append(secrets, c.AccessCode, "")
	}
	redact := strings.NewReplacer(secrets...)
	if redact.Replace(c.LocalRef) != c.LocalRef {
		return nil, errors.New("sensitive printer reference")
	}
	return &Adapter{cfg: c, client: client, redact: redact}, nil
}

func (a *Adapter) LocalRef() string { return a.cfg.LocalRef }
func (a *Adapter) Vendor() string   { return "bambu" }
func (a *Adapter) Model() string {
	if a.cfg.Camera != nil {
		return a.cfg.Camera.Model()
	}
	return "H2S"
}

func (a *Adapter) Capabilities() []string { return []string{"telemetry", "chamber_light"} }

func (a *Adapter) VideoSource(ctx context.Context) (adapter.VideoSource, error) {
	if a.cfg.Camera == nil {
		return adapter.VideoSource{}, adapter.ErrUnsupported
	}
	return a.cfg.Camera.VideoSource(ctx)
}

func (a *Adapter) call(ctx context.Context, path string, body []byte, out any) error {
	method := "GET"
	if body != nil {
		method = "POST"
	}
	r, err := http.NewRequestWithContext(ctx, method, a.cfg.HAURL+"/api/"+path, bytes.NewReader(body))
	if err != nil {
		return errHA
	}
	r.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(r)
	if err != nil {
		return errHA
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errHA
	}
	if out != nil {
		const limit = 8 << 20
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || len(b) > limit || json.Unmarshal(b, out) != nil {
			return errHA
		}
	}
	return nil
}

type entity struct {
	ID         string         `json:"entity_id"`
	State      string         `json:"state"`
	Attributes map[string]any `json:"attributes"`
	Reported   string         `json:"last_reported"`
	Updated    string         `json:"last_updated"`
}

func (e entity) timestamp() time.Time {
	ts := e.Reported
	if ts == "" {
		ts = e.Updated
	}
	at, _ := time.Parse(time.RFC3339Nano, ts)
	return at
}

func (a *Adapter) Telemetry(ctx context.Context) (*bridgev1.TelemetryV1, error) {
	var states []entity
	if err := a.call(ctx, "states", nil, &states); err != nil {
		return nil, err
	}
	values := map[string]string{}
	var trayColor string
	prefix := "sensor." + a.cfg.Prefix + "_"
	for _, s := range states {
		if s.State == "unknown" || s.State == "unavailable" {
			continue
		}
		if suffix, ok := strings.CutPrefix(s.ID, prefix); ok {
			if suffix == "print_status" {
				at := s.timestamp()
				age := time.Since(at)
				if at.IsZero() || age < -10*time.Second {
					return nil, errHA
				}
			}
			if suffix == "active_tray" && s.Attributes != nil {
				for _, k := range []string{"color", "tray_color"} {
					if v, ok := s.Attributes[k].(string); ok && strings.TrimSpace(v) != "" {
						trayColor = strings.TrimSpace(v)
						break
					}
				}
			}
			values[suffix] = a.redact.Replace(s.State)
		}
		if s.ID == "binary_sensor."+a.cfg.Prefix+"_online" {
			values["binary_online"] = s.State
		}
	}
	num := func(key string, factor float64) *int {
		v, err := strconv.ParseFloat(values[key], 64)
		if err != nil || math.IsNaN(v) || math.Abs(v) > 1e6 || factor == 60 && v < 0 {
			return nil
		}
		if factor == 60 {
			v = math.RoundToEven(v*100) / 100
		}
		i := int(math.RoundToEven(v * factor))
		return &i
	}
	temp := func(key string) *float64 {
		if v := num(key, 1); v != nil {
			n := float64(*v)
			return &n
		}
		return nil
	}
	t := &bridgev1.TelemetryV1{
		SchemaVersion: 1, LocalRef: a.cfg.LocalRef, Online: values["binary_online"] == "on", Status: values["print_status"], Stage: values["current_stage"],
		Progress:      num("print_progress", 1),
		Layer:         num("current_layer", 1),
		TotalLayers:   num("total_layer_count", 1),
		RemainingMin:  num("remaining_time", 60),
		ElapsedMin:    num("print_elapsed_time", 60),
		NozzleTemp:    temp("nozzle_temperature"),
		NozzleTarget:  temp("nozzle_target_temperature"),
		BedTemp:       temp("bed_temperature"),
		BedTarget:     temp("bed_target_temperature"),
		ChamberTemp:   temp("chamber_temperature"),
		ChamberTarget: temp("chamber_target_temperature"),
		WeightG:       num("print_weight", 1),
		PrinterName:   values["printer_name"], TaskName: values["task_name"], Filament: values["active_tray"],
	}
	taskHint := values["task_name"]
	if taskHint == "" {
		taskHint = values["subtask_name"]
	}
	a.modelMu.Lock()
	a.lastStatus = t.Status
	a.lastGCodeFile = values["gcode_file"]
	a.lastTaskName = taskHint
	a.lastTrayColor = trayColor
	a.modelMu.Unlock()

	t.Sanitize(a.cfg.ShowTaskName)
	return t, nil
}
