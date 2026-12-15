// Package discovery finds local printers without contacting advertised URLs.
package discovery

import (
	"bufio"
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

type DiscoveredPrinter struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Model  string `json:"model"`
	Host   string `json:"host"`
	Port   uint16 `json:"port"`
	Hint   string `json:"hint"`
	Serial string `json:"-"` // Sensitive, only for the local setup form.
}

func (p DiscoveredPrinter) LogValue() slog.Value { return slog.StringValue(p.Kind) }
func (p DiscoveredPrinter) String() string       { return p.Kind }

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9]{8,32}$`)

func discoveryIP(ip net.IP) bool { return !ip.IsLoopback() && lan.LocalIP(ip) }

func parseSSDP(data []byte, src net.IP) (DiscoveredPrinter, bool) {
	var p DiscoveredPrinter
	if !discoveryIP(src) || len(data) > 8192 {
		return p, false
	}
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))
	line, err := r.ReadLine()
	if err != nil || (line != "NOTIFY * HTTP/1.1" && line != "M-SEARCH * HTTP/1.1" && !strings.HasPrefix(line, "HTTP/1.1 200 ")) {
		return p, false
	}
	h, err := r.ReadMIMEHeader()
	if err != nil {
		return p, false
	}
	name, model := h.Get("DevName.bambu.com"), h.Get("DevModel.bambu.com")
	if name == "" && model == "" && !strings.Contains(strings.ToLower(h.Get("NT")+h.Get("ST")), "bambulab") {
		return p, false
	}
	serial, _, _ := strings.Cut(strings.TrimPrefix(h.Get("USN"), "uuid:"), "::")
	if !serialPattern.MatchString(serial) {
		return p, false
	}
	// Bambu advertises a bare IP or a URL in Location. Never follow a different host.
	if raw := h.Get("Location"); raw != "" {
		host := raw
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			host = u.Hostname()
		} else if h, _, err := net.SplitHostPort(raw); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); !discoveryIP(ip) || !ip.Equal(src) {
			return p, false
		}
	}
	p = DiscoveredPrinter{Kind: "bambu_direct", Host: src.String(), Port: 8883, Name: lan.Redact(name, serial), Model: lan.Redact(model, serial), Hint: "Bambu Lab", Serial: serial}
	return p, true
}

type catalog struct {
	printers  []DiscoveredPrinter
	services  map[string]service
	addresses map[string][]string
}

func (c *catalog) results() []DiscoveredPrinter {
	all := append([]DiscoveredPrinter(nil), c.printers...)
	for _, s := range c.services {
		if s.Port == 0 {
			continue
		}
		for _, host := range c.addresses[s.target] {
			p := s.DiscoveredPrinter
			p.Host = host
			all = append(all, p)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Name < b.Name
	})
	out := make([]DiscoveredPrinter, 0)
	for _, p := range all {
		if len(out) > 0 {
			last := out[len(out)-1]
			if last.Kind == p.Kind && last.Host == p.Host && last.Port == p.Port {
				continue
			}
		}
		out = append(out, p)
		if len(out) == 64 {
			break
		}
	}
	return out
}

const search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:2021\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:bambulab-com:device:3dprinter:1\r\n\r\n"

// Scan listens for multicast announcements and unicast replies on the query sockets.
func Scan(ctx context.Context) []DiscoveredPrinter {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	var c catalog
	var mu sync.Mutex
	var wg sync.WaitGroup
	listen := func(conn *net.UDPConn, dns bool) {
		if conn == nil {
			return
		}
		wg.Go(func() {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			deadline, _ := ctx.Deadline()
			conn.SetReadDeadline(deadline)
			buf := make([]byte, 9001)
			for n := 0; n < 256 && ctx.Err() == nil; n++ {
				size, src, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if size >= len(buf) || !discoveryIP(src.IP) {
					continue
				}
				mu.Lock()
				if dns {
					c.mdns(buf[:size], src.IP)
				} else if p, ok := parseSSDP(buf[:size], src.IP); ok {
					c.printers = append(c.printers, p)
				}
				mu.Unlock()
			}
		})
	}
	for _, dst := range []*net.UDPAddr{{IP: net.IPv4(239, 255, 255, 250), Port: 2021}, {IP: net.IPv4(224, 0, 0, 251), Port: 5353}} {
		dns := dst.Port == 5353
		mc, _ := net.ListenMulticastUDP("udp4", nil, dst)
		listen(mc, dns)
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			continue
		}
		if dns {
			for service := range kinds {
				conn.WriteToUDP(query(service), dst)
			}
		} else {
			conn.WriteToUDP([]byte(search), dst)
			conn.WriteToUDP([]byte(search), &net.UDPAddr{IP: net.IPv4bcast, Port: 2021})
		}
		listen(conn, dns)
	}
	wg.Wait()
	return c.results()
}
