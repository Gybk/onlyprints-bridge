package setupui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bluenviron/gortsplib/v5"
	"github.com/bluenviron/gortsplib/v5/pkg/base"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/bambudirect"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/hybrid"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/mjpeg"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/moonraker"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/rtspgeneric"
	bridgeffmpeg "github.com/onlyprints/onlyprints-bridge/internal/bridge/ffmpeg"
)

type printerInput struct {
	Type       string `json:"type"`
	LocalRef   string `json:"local_ref"`
	Host       string `json:"host"`
	Model      string `json:"model"`
	Serial     string `json:"serial"`
	AccessCode string `json:"access_code"`
	APIKey     string `json:"api_key"`
	RTSPURL    string `json:"rtsp_url"`
	Pin        string `json:"pin"`
}

type printerSummary struct {
	Type          string `json:"type"`
	LocalRef      string `json:"local_ref"`
	Model         string `json:"model"`
	Host          string `json:"host"`
	HasAccessCode bool   `json:"has_access_code"`
	HasAPIKey     bool   `json:"has_api_key"`
}

func (s *Server) config() (*LocalConfig, error) {
	lc, err := LoadLocalConfig(s.opts.AdaptersPath)
	if errors.Is(err, os.ErrNotExist) {
		return &LocalConfig{RemoteStart: "while_printing"}, nil
	}
	if err != nil {
		return nil, errors.New("Не удалось прочитать adapters.json. Проверьте формат и права доступа.")
	}
	return lc, nil
}

func (s *Server) state() (any, error) {
	lc, err := s.config()
	if err != nil {
		return nil, err
	}
	items := []printerSummary{}
	for _, p := range lc.Printers {
		host := ""
		switch p.Type {
		case "bambu_direct":
			if _, _, err := lan.ParseHost(p.Host, "8883"); err == nil {
				host = p.Host
			}
		case "moonraker", "prusalink", "octoprint":
			if u, err := url.Parse(p.BaseURL); err == nil && lan.ValidHost(u.Hostname()) {
				host = u.Scheme + "://" + u.Host
			}
		case "rtspgeneric", "rtsp_generic":
			if u, err := url.Parse(p.RTSPURL); err == nil && lan.ValidHost(u.Hostname()) {
				host = u.Host
			}
		case "mjpeg":
			rawCam := p.VideoMJPEGURL
			if rawCam == "" {
				rawCam = p.RTSPURL
			}
			if u, err := url.Parse(rawCam); err == nil && lan.ValidHost(u.Hostname()) {
				host = u.Host
			}
		}
		items = append(items, printerSummary{p.Type, p.LocalRef, p.Model, host, p.AccessCode != "", p.APIKey != ""})
	}
	return map[string]any{"printers": items, "paired": s.paired(), "control_url": s.opts.ControlURL + "/admin"}, nil
}

var errPrinter = errors.New("Проверьте адрес, модель и параметры доступа. Возможно, принтер уже добавлен.")
var errAddress = errors.New("Адрес изменился. Введите ключ доступа заново.")

func (in printerInput) update(p *PrinterSpec) error {
	if p.Type != "" && p.Type != in.Type {
		return errPrinter
	}
	p.Type, p.LocalRef = in.Type, in.LocalRef
	if in.Model != "" {
		p.Model = strings.TrimSpace(in.Model)
	}
	switch p.Type {
	case "bambu_direct":
		if p.Host != "" && p.Host != in.Host && (in.AccessCode == "" || in.Serial == "") {
			return errors.New("Адрес изменился. Введите серийный номер и LAN Access Code заново.")
		}
		p.Host = in.Host
		if in.Serial != "" {
			p.Serial = in.Serial
		}
		if in.AccessCode != "" {
			p.AccessCode = in.AccessCode
		}
		if len(p.AccessCode) != 8 || p.Serial == "" {
			return errors.New("Укажите серийный номер и LAN Access Code из 8 символов.")
		}
	case "moonraker", "prusalink", "octoprint":
		if in.Host != "" {
			if !strings.Contains(in.Host, "://") {
				in.Host = "http://" + in.Host
			}
			base, err := lan.ParseBaseURL(in.Host)
			if err != nil {
				return errPrinter
			}
			if p.BaseURL != "" {
				old, err := url.Parse(p.BaseURL)
				if err != nil {
					return errPrinter
				}
				if in.Host == old.Scheme+"://"+old.Host {
					base = p.BaseURL
				}
				if p.BaseURL != base && p.APIKey != "" && in.APIKey == "" {
					return errAddress
				}
			}
			p.BaseURL = base
		}
		if in.APIKey != "" {
			p.APIKey = in.APIKey
		}
	case "rtspgeneric", "rtsp_generic":
		if p.Vendor == "" {
			p.Vendor = "camera"
		}
		if in.RTSPURL != "" {
			p.RTSPURL = in.RTSPURL
		}
		return nil
	case "mjpeg":
		if p.Vendor == "" {
			p.Vendor = "camera"
		}
		if in.RTSPURL != "" {
			p.VideoMJPEGURL = in.RTSPURL
			p.RTSPURL = ""
		}
		return nil
	default:
		return errPrinter
	}
	if in.RTSPURL != "" {
		low := strings.ToLower(strings.TrimSpace(in.RTSPURL))
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			p.VideoMJPEGURL = in.RTSPURL
			p.VideoRTSPURL = ""
		} else {
			p.VideoRTSPURL = in.RTSPURL
			p.VideoMJPEGURL = ""
		}
		if p.Type != "bambu_direct" {
			p.RTSPURL = ""
		}
	}
	return nil
}

func (s *Server) printer(ctx context.Context, in printerInput, save bool) (any, error) {
	s.pending = pinChange{}
	lc, err := s.config()
	if err != nil {
		return nil, err
	}
	index := len(lc.Printers)
	for i, p := range lc.Printers {
		if p.LocalRef == in.LocalRef {
			index = i
			break
		}
	}
	if index == len(lc.Printers) {
		lc.Printers = append(lc.Printers, PrinterSpec{})
	}
	if err := in.update(&lc.Printers[index]); err != nil {
		return nil, err
	}
	if s.opts.Build == nil {
		return nil, errPrinter
	}
	ads, err := s.opts.Build(lc.Printers, s.opts.StateDir)
	if err != nil || index >= len(ads) {
		return nil, errPrinter
	}
	for _, a := range ads {
		if c, ok := a.(io.Closer); ok {
			defer c.Close()
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := s.probe(probeCtx, ads[index])
	if err != nil {
		authCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()
		if s.needsKey(authCtx, lc.Printers[index]) {
			return nil, errAuthRequired
		}
		return nil, err
	}
	spec := &lc.Printers[index]
	if spec.Type == "moonraker" && spec.VideoRTSPURL == "" && spec.VideoMJPEGURL == "" && spec.RTSPURL == "" && spec.Go2RTCURL == "" {
		discCtx, discCancel := context.WithTimeout(ctx, 4*time.Second)
		kind, camURL := moonraker.DiscoverWebcam(discCtx, spec.BaseURL, spec.APIKey)
		discCancel()
		if kind == "mjpeg" {
			spec.VideoMJPEGURL = camURL
		} else if kind == "rtsp" {
			spec.VideoRTSPURL = camURL
		}
		if kind != "" {
			newAds, buildErr := s.opts.Build(lc.Printers, s.opts.StateDir)
			if buildErr != nil || index >= len(newAds) {
				spec.VideoMJPEGURL, spec.VideoRTSPURL = "", ""
			} else {
				for _, a := range newAds {
					if c, ok := a.(io.Closer); ok {
						defer c.Close()
					}
				}
				ads = newAds
				if kind == "rtsp" {
					rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
					if _, rErr := s.probe(rCtx, ads[index]); rErr != nil {
						spec.VideoRTSPURL = ""
					}
					rCancel()
				}
			}
		}
	}
	if !save || res["pin"] != "" {
		// A changed device key is saved only after the owner confirms it and connects again.
		return res, nil
	}
	if hasMJPEGVideo(ads[index]) {
		if _, err := bridgeffmpeg.Ensure(ctx, s.opts.StateDir); err != nil {
			return nil, errors.New("Принтер отвечает, но не удалось подготовить ffmpeg для MJPEG-камеры.")
		}
		if !strings.Contains(res["message"], "MJPEG") {
			res["message"] += " Камера MJPEG подключена."
		}
	}
	if err := SaveLocalConfig(s.opts.AdaptersPath, lc); err != nil {
		return nil, errors.New("Не удалось записать adapters.json. Проверьте права доступа и место на диске.")
	}
	return map[string]any{"message": res["message"] + " Принтер сохранён.", "saved": true}, nil
}

var errAuthRequired = codedError{"auth_required", "Принтер просит API-ключ. Введите его и подключите снова."}

// authPaths are endpoints that answer 401/403 when the REST API needs a key.
var authPaths = map[string]string{"moonraker": "/printer/info", "prusalink": "/api/version", "octoprint": "/api/version"}

// needsKey reports whether a REST printer rejected the (possibly empty) key.
func (s *Server) needsKey(ctx context.Context, p PrinterSpec) bool {
	path, ok := authPaths[p.Type]
	if !ok || p.BaseURL == "" {
		return false
	}
	base, err := lan.ParseBaseURL(p.BaseURL)
	if err != nil {
		return false
	}
	var ignored json.RawMessage
	status, _ := lan.GetJSON(ctx, lan.HTTPClient(), base+path, p.APIKey, &ignored)
	return status == 401 || status == 403
}

type pinDevice interface {
	PendingSPKI() string
	ConfirmSPKI(string) error
}

type pinChange struct {
	ref     string
	device  pinDevice
	expires time.Time
}

func (s *Server) changed(ref string, d pinDevice) (map[string]string, error) {
	s.pending = pinChange{ref, d, time.Now().Add(2 * time.Minute)}
	return map[string]string{"pin": d.PendingSPKI(), "message": "Ключ устройства изменился. Сверьте SHA-256 с владельцем перед подтверждением."}, nil
}

func hasMJPEGVideo(a adapter.PrinterAdapter) bool {
	if _, ok := a.(*mjpeg.Adapter); ok {
		return true
	}
	if h, ok := a.(*hybrid.Adapter); ok {
		_, video := h.Unwrap()
		_, ok := video.(*mjpeg.Adapter)
		return ok
	}
	return false
}

func (s *Server) probe(ctx context.Context, a adapter.PrinterAdapter) (map[string]string, error) {
	tel := a
	var video adapter.PrinterAdapter
	if h, ok := a.(*hybrid.Adapter); ok {
		tel, video = h.Unwrap()
	}
	bambu, _ := tel.(*bambudirect.Adapter)
	cam, _ := a.(*rtspgeneric.Adapter)
	mjpegCam, _ := a.(*mjpeg.Adapter)
	cameraOnly := cam != nil || mjpegCam != nil
	if video != nil {
		cam, _ = video.(*rtspgeneric.Adapter)
		mjpegCam, _ = video.(*mjpeg.Adapter)
	} else if bambu != nil {
		cam = bambu.Camera()
	}
	t, err := a.Telemetry(ctx)
	if bambu != nil {
		// Telemetry starts MQTT lazily and returns a snapshot, not a blocking read.
		for err != nil && !errors.Is(err, adapter.ErrConfirmationRequired) && ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
				t, err = a.Telemetry(ctx)
			}
		}
		if errors.Is(err, bambudirect.ErrSPKIMismatch) {
			return s.changed(a.LocalRef(), bambu)
		}
	}
	msg := "Связь есть: камера отвечает."
	if !cameraOnly {
		if err != nil || t == nil || !t.Online {
			return nil, errors.New("Нет ответа от принтера. Проверьте Wi-Fi, адрес и ключ доступа.")
		}
		msg = "Связь есть: ожидание"
		switch t.Status {
		case "running", "printing":
			msg = "Связь есть: печатает"
			if t.Progress != nil {
				msg += fmt.Sprintf(" %d%%", *t.Progress)
			}
		case "pause", "paused":
			msg = "Связь есть: пауза"
		case "prepare":
			msg = "Связь есть: подготовка"
		case "failed":
			msg = "Связь есть: ошибка печати"
		}
	}
	if cam != nil {
		src, err := cam.VideoSource(ctx)
		if err == nil {
			err = describe(ctx, src)
		}
		if errors.Is(err, rtspgeneric.ErrSPKIMismatch) {
			return s.changed(a.LocalRef(), cam)
		}
		if err != nil {
			return nil, errors.New("Камера не отвечает. Проверьте RTSP-адрес, пароль и настройку Liveview.")
		}
	}
	if mjpegCam != nil {
		src, err := mjpegCam.VideoSource(ctx)
		if err == nil {
			err = mjpeg.Probe(ctx, src.URL)
		}
		if err != nil {
			return nil, errors.New("MJPEG-камера не отвечает. Проверьте HTTP-адрес камеры.")
		}
	}
	return map[string]string{"message": msg}, nil
}

func describe(ctx context.Context, src adapter.VideoSource) error {
	u, err := base.ParseURL(src.URL)
	if err != nil {
		return err
	}
	var used atomic.Bool
	client := gortsplib.Client{Scheme: u.Scheme, Host: u.Host, TLSConfig: src.TLSConfig, ReadTimeout: lan.Timeout, WriteTimeout: lan.Timeout,
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			// DESCRIBE redirects must never carry credentials to a second peer.
			if used.Swap(true) {
				return nil, lan.ErrUnavailable
			}
			conn, err := lan.Dialer().DialContext(ctx, network, addr)
			if err == nil {
				context.AfterFunc(ctx, func() { conn.Close() })
			}
			return conn, err
		}}
	if err := client.Start(); err != nil {
		return err
	}
	defer client.Close()
	_, _, err = client.Describe(u)
	return err
}
