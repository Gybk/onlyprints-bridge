package discovery

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"testing"
)

func TestSSDP(t *testing.T) {
	ip := net.IPv4(10, 0, 0, 42)
	const serial = "DEMO12345678"
	for _, first := range []string{"NOTIFY * HTTP/1.1", "HTTP/1.1 200 OK", "M-SEARCH * HTTP/1.1"} {
		data := []byte(first + "\r\nUsN: uuid:" + serial + "::urn:bambulab-com:device:3dprinter:1\r\nDevName.bambu.com: Desk " + serial + "\r\nDevModel.bambu.com: P1S\r\nLocation: http://" + ip.String() + ":2021/\r\n\r\n")
		p, ok := parseSSDP(data, ip)
		if !ok || p.Kind != "bambu_direct" || p.Host != ip.String() || p.Model != "P1S" || p.Serial != serial || !strings.Contains(p.Name, "Desk") {
			t.Fatal("wrong SSDP result")
		}
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("discovery", "printer", p, "all", []DiscoveredPrinter{p})
		b, _ := json.Marshal(p)
		if strings.Contains(log.String()+string(b), serial) {
			t.Fatal("serial exposed")
		}
		for _, bad := range []string{"169.254.169.254", "8.8.8.8", "fd00:ec2::254", "127.0.0.2", "::1", "::ffff:127.0.0.1"} {
			if _, ok := parseSSDP(data, net.ParseIP(bad)); ok {
				t.Fatal("accepted invalid source")
			}
		}
		for _, loop := range []string{"127.0.0.2", "::1"} {
			local := bytes.ReplaceAll(data, []byte("http://"+ip.String()+":2021/"), []byte(loop))
			if _, ok := parseSSDP(local, net.ParseIP(loop)); ok {
				t.Fatal("loopback SSDP source")
			}
		}
		if q, ok := parseSSDP(bytes.ReplaceAll(data, []byte(ip.String()), []byte("169.254.169.254")), ip); ok && q.Host != ip.String() {
			t.Fatal("trusted location")
		}
	}
	if _, ok := parseSSDP([]byte("NOTIFY * HTTP/1.1\r\nUSN: other-device\r\n"), ip); ok {
		t.Fatal("not a printer")
	}
}

func answer(service string, ip net.IP) []byte {
	b := []byte{0, 0, 132, 0, 0, 0, 0, 1, 0, 0, 0, 3}
	rr := func(name []byte, typ byte, data []byte) {
		b = append(b, name...)
		b = append(b, 0, typ, 0x80, 1, 0, 0, 0, 120)
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
	}
	name := append([]byte{byte(len(service))}, []byte(service+"\x04_tcp\x05local\x00")...)
	instance := []byte{192, byte(12 + len(name) + 10)}
	rr(name, 12, []byte("\x04Desk\xc0\x0c"))
	host := []byte{192, byte(len(b) + 18)}
	rr(instance, 33, []byte{0, 0, 0, 0, 0x1b, 0x59, 3, 'b', 'o', 'x', 192, byte(12 + len(service) + 6)})
	rr(instance, 16, []byte("\x09model=MK4\x0bsecret=test"))
	if v4 := ip.To4(); v4 != nil {
		rr(host, 1, v4)
	} else {
		rr(host, 28, ip)
	}
	return b
}

func TestDNS(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	for service, kind := range map[string]string{"_moonraker": "moonraker", "_prusalink": "prusalink", "_octoprint": "octoprint", "_rtsp": "rtspgeneric"} {
		for _, host := range []string{src.String(), "fd01::1"} {
			b := answer(service, net.ParseIP(host))
			var c catalog
			c.mdns(b, src)
			c.mdns(b, src)
			got := c.results()
			if len(got) != 1 || got[0].Kind != kind || got[0].Host != host || got[0].Name != "Desk" || got[0].Port != 7001 || got[0].Model != "MK4" {
				t.Fatalf("DNS result %+v", got)
			}
			for i := range b {
				var partial catalog
				partial.mdns(b[:i], src)
				if len(partial.results()) != 0 {
					t.Fatal("truncated packet")
				}
			}
		}
	}
	for _, bad := range []string{"8.8.8.8", "169.254.169.254", "100.100.100.200", "fd00:ec2::254", "127.0.0.2", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"} {
		var c catalog
		c.mdns(answer("_rtsp", net.ParseIP(bad)), src)
		c.mdns(answer("_rtsp", src), net.ParseIP(bad))
		if len(c.results()) != 0 {
			t.Fatal("accepted unsafe DNS")
		}
	}
	for _, loop := range [][]byte{{192, 0}, {192, 2, 192, 0}, {1, 'a', 192, 0}, {255, 255}} {
		if _, _, ok := dnsName(loop, 0); ok {
			t.Fatal("accepted bad pointer")
		}
	}
}

func TestQuestions(t *testing.T) {
	for service := range kinds {
		b := query(service)
		name, n, ok := dnsName(b, 12)
		if !ok || name != service || binary.BigEndian.Uint16(b[4:]) != 1 || !bytes.Equal(b[n:], []byte{0, 12, 128, 1}) {
			t.Errorf("bad PTR question %s", service)
		}
	}
}

func TestLocationCannotOverrideSource(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	for _, location := range []string{"8.8.8.8", "http://169.254.169.254/", "http://[fd00:ec2::254]", "http://localhost:9000/"} {
		data := []byte("NOTIFY * HTTP/1.1\r\nUSN: DEMO12345678\r\nDevModel.bambu.com: H2S\r\nLocation: " + location + "\r\n\r\n")
		if _, ok := parseSSDP(data, src); ok {
			t.Fatal("unsafe location")
		}
	}
}
