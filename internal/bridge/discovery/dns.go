package discovery

import (
	"encoding/binary"
	"net"
	"slices"
	"strings"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter/lan"
)

var kinds = map[string]string{
	"_moonraker._tcp.local": "moonraker",
	"_prusalink._tcp.local": "prusalink",
	"_octoprint._tcp.local": "octoprint",
	"_rtsp._tcp.local":      "rtspgeneric",
}

func query(service string) []byte {
	b := make([]byte, 12)
	b[5] = 1
	for _, label := range strings.Split(service, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, 0, 12, 128, 1)
}

// Compression pointers must refer backwards, and cannot revisit a label.
func dnsName(b []byte, pos int) (string, int, bool) {
	var name strings.Builder
	next, limit := 0, pos
	for steps := 0; steps < 128 && pos < len(b); steps++ {
		n := int(b[pos])
		pos++
		if n == 0 {
			if next == 0 {
				next = pos
			}
			return name.String(), next, true
		}
		if n&192 == 192 && pos < len(b) {
			if next == 0 {
				next = pos + 1
			}
			pos = (n&63)<<8 | int(b[pos])
			if pos >= limit {
				break
			}
			limit = pos
			continue
		}
		if n > 63 || pos+n > len(b) || name.Len()+n+1 > 254 {
			break
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(b[pos : pos+n])
		pos += n
	}
	return "", 0, false
}

type service struct {
	DiscoveredPrinter
	target string
}

func instance(name string) (service, bool) {
	for suffix, kind := range kinds {
		if strings.HasSuffix(strings.ToLower(name), "."+suffix) && len(name) > len(suffix)+1 {
			return service{DiscoveredPrinter: DiscoveredPrinter{Kind: kind, Name: lan.Redact(name[:len(name)-len(suffix)-1]), Hint: kind}}, true
		}
	}
	return service{}, false
}

func (c *catalog) mdns(b []byte, src net.IP) {
	if !discoveryIP(src) || len(b) < 12 || len(b) > 9000 || b[2]&0x82 != 0x80 || b[3]&15 != 0 {
		return
	}
	word := func(i int) int { return int(binary.BigEndian.Uint16(b[i:])) }
	q, total := word(4), word(6)+word(8)+word(10)
	if q+total > 256 {
		return
	}
	if c.services == nil {
		c.services = make(map[string]service)
		c.addresses = make(map[string][]string)
	}
	pos := 12
	for i := -q; i < total; i++ {
		name, n, ok := dnsName(b, pos)
		if !ok || n+4 > len(b) {
			return
		}
		if i < 0 {
			pos = n + 4
			continue
		}
		if n+10 > len(b) {
			return
		}
		typ, start := word(n), n+10
		pos = start + word(n+8)
		if pos > len(b) {
			return
		}
		if word(n+2)&0x7fff != 1 || binary.BigEndian.Uint32(b[n+4:]) == 0 {
			continue
		}
		data := b[start:pos]
		key := strings.ToLower(name)
		switch typ {
		case 1, 28:
			if (typ == 1 && len(data) != 4) || (typ == 28 && len(data) != 16) || !discoveryIP(data) {
				continue
			}
			addr := net.IP(data).String()
			if len(c.addresses) < 512 && len(c.addresses[key]) < 8 && !slices.Contains(c.addresses[key], addr) {
				c.addresses[key] = append(c.addresses[key], addr)
			}
		case 12, 33, 16:
			if typ == 12 {
				if _, ok := kinds[key]; !ok {
					continue
				}
				ptr, end, ok := dnsName(b, start)
				if !ok || end != pos || !strings.HasSuffix(strings.ToLower(ptr), "."+key) {
					continue
				}
				name, key = ptr, strings.ToLower(ptr)
			}
			s, found := c.services[key]
			if !found {
				if len(c.services) >= 256 {
					continue
				}
				s, ok = instance(name)
				if !ok {
					continue
				}
			}
			if typ == 33 {
				if len(data) < 7 {
					continue
				}
				target, end, ok := dnsName(b, start+6)
				if !ok || end != pos || target == "" {
					continue
				}
				s.target = strings.ToLower(target)
				s.Port = uint16(word(start + 4))
			}
			if typ == 16 {
				for len(data) > 0 {
					size := int(data[0])
					data = data[1:]
					if size > len(data) {
						return
					}
					k, v, _ := strings.Cut(string(data[:size]), "=")
					if strings.EqualFold(k, "model") && len(v) <= 64 {
						s.Model = lan.Redact(v)
					}
					data = data[size:]
				}
			}
			c.services[key] = s
		}
	}
}
