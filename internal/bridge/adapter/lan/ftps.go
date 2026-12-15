package lan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultFTPSPort is the implicit FTPS control port used by Bambu printers.
	DefaultFTPSPort = "990"
	// MaxModelDownloadBytes caps downloaded print files (.3mf / .gcode) in memory.
	MaxModelDownloadBytes int64 = 64 << 20
	ftpsDirListMaxBytes   int64 = 256 << 10
	ftpsDefaultTimeout          = 30 * time.Second
)

var (
	errFTPSNotFound = errors.New("ftps: not found")
	errFTPSPin      = &FTPSStageError{Stage: "tls_pin"}
)

var pasvRe = regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`)

// FTPSStageError classifies an FTPS failure stage and numeric FTP status code
// without exposing LAN hosts, credentials, or file paths.
type FTPSStageError struct {
	Stage string
	Code  int
}

func (e *FTPSStageError) Error() string { return ErrUnavailable.Error() }
func (e *FTPSStageError) Unwrap() error { return ErrUnavailable }

// PinStore persists TOFU SPKI pins keyed by a local identifier.
type PinStore interface {
	GetOrPut(key, pinHex string) (stored string, created bool, err error)
}

// FTPSConfig describes a local implicit FTPS endpoint (e.g. Bambu printer SD cache).
// Host, credentials and file paths never appear in returned errors.
type FTPSConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	PinKey   string
	Pins     PinStore
	Timeout  time.Duration
}

// FTPSPinKey derives a PinStore-safe key ([a-zA-Z0-9_-]{1,64}) for a printer's FTPS endpoint.
func FTPSPinKey(localRef string) string {
	k := localRef + "_ftps"
	if len(k) <= 64 {
		return k
	}
	sum := sha256.Sum256([]byte(k))
	return "ftps_" + hex.EncodeToString(sum[:])[:59]
}

// FTPSDownloadFirst connects to an implicit FTPS server on the LAN, authenticates,
// enforces TLS session resumption and optional TOFU SPKI pinning, tries candidate
// paths via RETR, and falls back to CWD/NLST/LIST discovery.
func FTPSDownloadFirst(ctx context.Context, cfg FTPSConfig, candidates, fallbackHints []string, maxBytes int64) (string, []byte, error) {
	if !ValidHost(cfg.Host) || cfg.User == "" || cfg.Password == "" || maxBytes <= 0 {
		return "", nil, &FTPSStageError{Stage: "config"}
	}
	if hasCTL(cfg.User) || hasCTL(cfg.Password) {
		return "", nil, &FTPSStageError{Stage: "config"}
	}
	port := cfg.Port
	if port == "" {
		port = DefaultFTPSPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", nil, &FTPSStageError{Stage: "config"}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = ftpsDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Bambu vsftpd (require_ssl_reuse=YES) reliably resumes TLS 1.2 sessions, whereas
	// TLS 1.3 PSK resumption is frequently rejected on the data socket.
	name, data, err := ftpsDownloadAttempt(ctx, cfg, port, candidates, fallbackHints, maxBytes, tls.VersionTLS12)
	if err == nil {
		return name, data, nil
	}
	var fe *FTPSStageError
	if errors.As(err, &fe) && fe.Stage == "dial" {
		return ftpsDownloadAttempt(ctx, cfg, port, candidates, fallbackHints, maxBytes, 0)
	}
	return "", nil, err
}

func ftpsDownloadAttempt(ctx context.Context, cfg FTPSConfig, port string, candidates, fallbackHints []string, maxBytes int64, maxTLS uint16) (string, []byte, error) {
	var pinMu sync.Mutex
	var sessionPin string
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- LAN self-signed cert verified by TOFU SPKI pin check below
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         maxTLS,
		ServerName:         cfg.Host,
		ClientSessionCache: tls.NewLRUClientSessionCache(8),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errFTPSPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			pin := hex.EncodeToString(sum[:])
			pinMu.Lock()
			defer pinMu.Unlock()
			if sessionPin == "" {
				if cfg.Pins != nil && cfg.PinKey != "" {
					stored, _, err := cfg.Pins.GetOrPut(cfg.PinKey, pin)
					if err != nil || subtle.ConstantTimeCompare([]byte(stored), []byte(pin)) != 1 {
						return errFTPSPin
					}
				}
				sessionPin = pin
				return nil
			}
			if subtle.ConstantTimeCompare([]byte(sessionPin), []byte(pin)) != 1 {
				return errFTPSPin
			}
			return nil
		},
	}

	netDialer := Dialer()
	tlsDialer := &tls.Dialer{NetDialer: netDialer, Config: tlsCfg}
	ctrlConn, err := tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, port))
	if err != nil {
		var fe *FTPSStageError
		if errors.As(err, &fe) {
			return "", nil, fe
		}
		return "", nil, &FTPSStageError{Stage: "dial"}
	}
	defer ctrlConn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = ctrlConn.SetDeadline(dl)
	}

	rw := &ftpsCtrl{
		conn: ctrlConn,
		tp:   textproto.NewReader(bufio.NewReaderSize(ctrlConn, 8192)),
	}
	if err := rw.login(cfg.User, cfg.Password); err != nil {
		return "", nil, err
	}
	defer func() {
		_, _, _ = rw.cmd("QUIT")
	}()

	seen := make(map[string]struct{}, len(candidates))
	for _, cand := range candidates {
		cand = strings.TrimSpace(cand)
		if cand == "" || hasCTL(cand) {
			continue
		}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		data, err := rw.transfer(ctx, netDialer, tlsCfg, cfg.Host, "RETR "+cand, maxBytes)
		if err == nil && len(data) > 0 {
			return path.Base(cand), data, nil
		}
		if !errors.Is(err, errFTPSNotFound) {
			return "", nil, err
		}
	}

	var lastErr error = &FTPSStageError{Stage: "not_found"}
	for _, dir := range []string{"/cache", "/", "/model", "/models"} {
		entries, listErr := rw.list3MF(ctx, netDialer, tlsCfg, cfg.Host, dir)
		if listErr != nil {
			lastErr = listErr
			continue
		}
		matches := rank3MFCandidates(entries, fallbackHints, dir == "/cache")
		for i, m := range matches {
			if i >= 4 {
				break
			}
			if _, dup := seen[m]; dup {
				continue
			}
			seen[m] = struct{}{}
			data, err := rw.transfer(ctx, netDialer, tlsCfg, cfg.Host, "RETR "+m, maxBytes)
			if err == nil && len(data) > 0 {
				return path.Base(m), data, nil
			}
			if !errors.Is(err, errFTPSNotFound) {
				return "", nil, err
			}
		}
	}
	return "", nil, lastErr
}

type ftpsCtrl struct {
	conn net.Conn
	tp   *textproto.Reader
}

func (c *ftpsCtrl) login(user, password string) error {
	if code, _, err := c.tp.ReadResponse(220); err != nil {
		return &FTPSStageError{Stage: "login", Code: code}
	}
	code, _, err := c.cmd("USER " + user)
	if err != nil {
		return &FTPSStageError{Stage: "login", Code: code}
	}
	if code == 331 {
		if code, _, err := c.cmd("PASS " + password); err != nil {
			return &FTPSStageError{Stage: "login", Code: code}
		}
	} else if code != 230 {
		return &FTPSStageError{Stage: "login", Code: code}
	}
	for _, line := range []string{"PBSZ 0", "PROT P", "TYPE I"} {
		if code, _, err := c.cmd(line); err != nil {
			return &FTPSStageError{Stage: "login", Code: code}
		}
	}
	return nil
}

func (c *ftpsCtrl) cmd(line string) (int, string, error) {
	if _, err := io.WriteString(c.conn, line+"\r\n"); err != nil {
		return 0, "", err
	}
	code, msg, err := c.tp.ReadResponse(0)
	if err != nil {
		return code, msg, err
	}
	if code >= 400 {
		if code == 550 || code == 553 || code == 450 {
			return code, msg, errFTPSNotFound
		}
		return code, msg, fmt.Errorf("ftps status %d", code)
	}
	return code, msg, nil
}

func (c *ftpsCtrl) list3MF(ctx context.Context, dialer *net.Dialer, tlsCfg *tls.Config, host, dir string) ([]string, error) {
	// Embedded vsftpd setups frequently reject "NLST /dir" unless preceded by "CWD /dir".
	if _, _, err := c.cmd("CWD " + dir); err == nil {
		for _, listCmd := range []string{"NLST", "LIST"} {
			raw, err := c.transfer(ctx, dialer, tlsCfg, host, listCmd, ftpsDirListMaxBytes)
			if err == nil {
				if entries := parseDirEntries(dir, raw, listCmd == "LIST"); len(entries) > 0 {
					return entries, nil
				}
			} else if !errors.Is(err, errFTPSNotFound) {
				return nil, err
			}
		}
	}
	raw, err := c.transfer(ctx, dialer, tlsCfg, host, "NLST "+dir, ftpsDirListMaxBytes)
	if err != nil {
		if errors.Is(err, errFTPSNotFound) {
			return nil, &FTPSStageError{Stage: "not_found"}
		}
		return nil, err
	}
	return parseDirEntries(dir, raw, false), nil
}

func (c *ftpsCtrl) passivePort() (int, error) {
	code, msg, err := c.cmd("PASV")
	if err == nil && code == 227 {
		if p, ok := parsePASVPort(msg); ok {
			return p, nil
		}
	}
	code2, msg2, err2 := c.cmd("EPSV")
	if err2 == nil && code2 == 229 {
		if p, ok := parseEPSVPort(msg2); ok {
			return p, nil
		}
	}
	if code != 0 {
		return 0, &FTPSStageError{Stage: "pasv", Code: code}
	}
	return 0, &FTPSStageError{Stage: "pasv", Code: code2}
}

func (c *ftpsCtrl) transfer(ctx context.Context, dialer *net.Dialer, tlsCfg *tls.Config, host, command string, maxBytes int64) ([]byte, error) {
	dataPort, err := c.passivePort()
	if err != nil {
		return nil, err
	}
	// Anti-SSRF: ignore server-supplied PASV IP and always dial the validated LAN host.
	tcpConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(dataPort)))
	if err != nil {
		return nil, &FTPSStageError{Stage: "data_dial"}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = tcpConn.SetDeadline(dl)
	}
	if _, err := io.WriteString(c.conn, command+"\r\n"); err != nil {
		_ = tcpConn.Close()
		return nil, &FTPSStageError{Stage: "retr_write"}
	}
	code, _, err := c.tp.ReadResponse(0)
	if err != nil {
		_ = tcpConn.Close()
		return nil, &FTPSStageError{Stage: "retr_status", Code: code}
	}
	if code == 550 || code == 553 || code == 450 {
		_ = tcpConn.Close()
		return nil, errFTPSNotFound
	}
	if code != 150 && code != 125 {
		_ = tcpConn.Close()
		return nil, &FTPSStageError{Stage: "retr_status", Code: code}
	}

	dataTLS := tls.Client(tcpConn, tlsCfg)
	if err := dataTLS.HandshakeContext(ctx); err != nil {
		_ = dataTLS.Close()
		var fe *FTPSStageError
		if errors.As(err, &fe) {
			return nil, fe
		}
		return nil, &FTPSStageError{Stage: "data_tls"}
	}
	data, readErr := io.ReadAll(io.LimitReader(dataTLS, maxBytes+1))
	_ = dataTLS.Close()

	// Drain closing transfer status (226/250) so control channel stays aligned for next file.
	doneCode, _, doneErr := c.tp.ReadResponse(0)
	if int64(len(data)) > maxBytes {
		return nil, &FTPSStageError{Stage: "size_limit"}
	}
	// Many embedded FTP servers (including Bambu vsftpd) close the data socket without
	// TLS close_notify right before sending "226 Transfer complete".
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, &FTPSStageError{Stage: "read"}
	}
	if doneErr != nil || (doneCode != 226 && doneCode != 250) {
		return nil, &FTPSStageError{Stage: "done_status", Code: doneCode}
	}
	return data, nil
}

func parsePASVPort(msg string) (int, bool) {
	m := pasvRe.FindStringSubmatch(msg)
	if len(m) != 7 {
		return 0, false
	}
	p1, err1 := strconv.Atoi(m[5])
	p2, err2 := strconv.Atoi(m[6])
	if err1 != nil || err2 != nil {
		return 0, false
	}
	port := p1*256 + p2
	return port, port >= 1 && port <= 65535
}

func parseEPSVPort(msg string) (int, bool) {
	start := strings.IndexByte(msg, '(')
	end := strings.LastIndexByte(msg, ')')
	if start < 0 || end <= start+1 {
		return 0, false
	}
	inner := msg[start+1 : end]
	if len(inner) < 4 {
		return 0, false
	}
	sep := inner[0]
	parts := strings.Split(inner, string(sep))
	if len(parts) < 4 {
		return 0, false
	}
	p, err := strconv.Atoi(parts[len(parts)-2])
	if err != nil {
		return 0, false
	}
	return p, p >= 1 && p <= 65535
}

func parseDirEntries(dir string, raw []byte, isLong bool) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || hasCTL(line) {
			continue
		}
		if isLong {
			if strings.HasPrefix(line, "d") || strings.HasPrefix(strings.ToLower(line), "total ") {
				continue
			}
			line = extractLISTFilename(line)
			if line == "" {
				continue
			}
		}
		if line == "." || line == ".." {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			if dir == "/" {
				line = "/" + line
			} else {
				line = strings.TrimRight(dir, "/") + "/" + line
			}
		}
		low := strings.ToLower(line)
		if strings.HasSuffix(low, ".gcode.3mf") || strings.HasSuffix(low, ".3mf") {
			out = append(out, line)
		}
	}
	return out
}

// extractLISTFilename extracts the trailing file name from a Unix "ls -l" FTP LIST line
// while preserving spaces inside file names.
func extractLISTFilename(line string) string {
	fields := 0
	inSpace := true
	for i := 0; i < len(line); i++ {
		ws := line[i] == ' ' || line[i] == '\t'
		if !ws && inSpace {
			fields++
			if fields == 9 {
				return strings.TrimSpace(line[i:])
			}
		}
		inSpace = ws
	}
	return line
}

func rank3MFCandidates(entries, hints []string, allowSingleFallback bool) []string {
	if len(entries) == 0 {
		return nil
	}
	var cleanHints []string
	for _, h := range hints {
		h = strings.ToLower(strings.TrimSpace(BaseName(h)))
		for _, ext := range []string{".gcode.3mf", ".3mf", ".gcode"} {
			h = strings.TrimSuffix(h, ext)
		}
		if h != "" {
			cleanHints = append(cleanHints, h)
		}
	}
	var exact, fuzzy []string
	for _, e := range entries {
		base := strings.ToLower(path.Base(e))
		stem := strings.TrimSuffix(strings.TrimSuffix(base, ".gcode.3mf"), ".3mf")
		matched := false
		for _, h := range cleanHints {
			if stem == h {
				exact = append(exact, e)
				matched = true
				break
			}
			if strings.Contains(stem, h) || strings.Contains(h, stem) || tokenOverlap(stem, h) {
				fuzzy = append(fuzzy, e)
				matched = true
				break
			}
		}
		if !matched && allowSingleFallback && len(entries) == 1 {
			fuzzy = append(fuzzy, e)
		}
	}
	return append(exact, fuzzy...)
}

func tokenOverlap(a, b string) bool {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
		})
	}
	at := split(a)
	bt := split(b)
	if len(at) == 0 || len(bt) == 0 {
		return false
	}
	matches := 0
	for _, x := range at {
		if len(x) < 3 {
			continue
		}
		for _, y := range bt {
			if x == y {
				matches++
				break
			}
		}
	}
	return matches >= 2
}

func hasCTL(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}
