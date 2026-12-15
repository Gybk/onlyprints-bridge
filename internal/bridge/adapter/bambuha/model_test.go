package bambuha

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func buildTest3MF(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("3D/3dmodel.model")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">
  <resources><object id="1" type="model"><mesh>
    <vertices>
      <vertex x="0" y="0" z="0"/><vertex x="20" y="0" z="0"/>
      <vertex x="10" y="20" z="0"/><vertex x="10" y="10" z="20"/>
    </vertices>
    <triangles>
      <triangle v1="0" v2="2" v3="1"/><triangle v1="0" v2="1" v3="3"/>
      <triangle v1="1" v2="2" v3="3"/><triangle v1="2" v2="0" v3="3"/>
    </triangles>
  </mesh></object></resources>
  <build><item objectid="1"/></build>
</model>`)
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func startSingleFileFTPS(t *testing.T, wantPath string, payload []byte) (string, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(ctrl net.Conn) {
				defer ctrl.Close()
				_, _ = io.WriteString(ctrl, "220 ready\r\n")
				sc := bufio.NewScanner(ctrl)
				var dataLn net.Listener
				defer func() {
					if dataLn != nil {
						_ = dataLn.Close()
					}
				}()
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					upper := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(upper, "USER "):
						_, _ = io.WriteString(ctrl, "331 pass\r\n")
					case strings.HasPrefix(upper, "PASS "):
						_, _ = io.WriteString(ctrl, "230 ok\r\n")
					case upper == "PBSZ 0" || upper == "PROT P" || upper == "TYPE I":
						_, _ = io.WriteString(ctrl, "200 ok\r\n")
					case upper == "PASV":
						if dataLn != nil {
							_ = dataLn.Close()
						}
						dataLn, _ = net.Listen("tcp", "127.0.0.1:0")
						p := dataLn.Addr().(*net.TCPAddr).Port
						_, _ = fmt.Fprintf(ctrl, "227 PASV (127,0,0,1,%d,%d)\r\n", p/256, p%256)
					case strings.HasPrefix(upper, "RETR "):
						target := strings.TrimSpace(line[5:])
						if target != wantPath || dataLn == nil {
							if dataLn != nil {
								_ = dataLn.Close()
								dataLn = nil
							}
							_, _ = io.WriteString(ctrl, "550 missing\r\n")
							continue
						}
						raw, _ := dataLn.Accept()
						_ = dataLn.Close()
						dataLn = nil
						_, _ = io.WriteString(ctrl, "150 open\r\n")
						tc := tls.Server(raw, srvCfg)
						_ = tc.Handshake()
						_, _ = tc.Write(payload)
						_ = tc.Close()
						_, _ = io.WriteString(ctrl, "226 done\r\n")
					case upper == "QUIT":
						_, _ = io.WriteString(ctrl, "221 bye\r\n")
						return
					default:
						_, _ = io.WriteString(ctrl, "502 no\r\n")
					}
				}
			}(c)
		}
	}()
	return port, func() { _ = ln.Close() }
}

func TestBambuHAModelProviderWithActiveTrayColor(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	haSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/states" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprintf(w, `[
			{"entity_id":"binary_sensor.h2s_online","state":"on","last_reported":%q},
			{"entity_id":"sensor.h2s_print_status","state":"running","last_reported":%q},
			{"entity_id":"sensor.h2s_task_name","state":"DragonHead","last_reported":%q},
			{"entity_id":"sensor.h2s_gcode_file","state":"/data/Metadata/plate_1.gcode","last_reported":%q},
			{"entity_id":"sensor.h2s_active_tray","state":"PETG","attributes":{"color":"#11AAEEFF"},"last_reported":%q}
		]`, now, now, now, now, now)
	}))
	defer haSrv.Close()

	threeMF := buildTest3MF(t)
	ftpsPort, stopFTPS := startSingleFileFTPS(t, "/cache/DragonHead.gcode.3mf", threeMF)
	defer stopFTPS()

	a, err := New(Config{
		LocalRef:     "h2s",
		HAURL:        haSrv.URL,
		Token:        "ha-tok",
		Prefix:       "h2s",
		StateDir:     t.TempDir(),
		AccessCode:   "12345678",
		FTPSHost:     "127.0.0.1",
		ShowTaskName: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.ftpsPort = ftpsPort
	tel, err := a.Telemetry(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tel.TaskName != "" {
		t.Fatalf("TaskName leaked: %q", tel.TaskName)
	}
	key, err := a.ActiveJobKey(context.Background())
	if err != nil || key != "/data/Metadata/plate_1.gcode\x00DragonHead" {
		t.Fatalf("ActiveJobKey = (%q, %v)", key, err)
	}
	pm, err := a.FetchPrintModel(context.Background(), key)
	if err != nil {
		t.Fatalf("FetchPrintModel: %v", err)
	}
	if len(pm.OP3DBytes) == 0 || pm.FilamentRGB != "#11aaee" || pm.SourceKind != "mesh" {
		t.Fatalf("unexpected PrintModel: len=%d color=%q kind=%q", len(pm.OP3DBytes), pm.FilamentRGB, pm.SourceKind)
	}
}
