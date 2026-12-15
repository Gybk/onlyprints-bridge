package bambudirect

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Minimal MQTT 3.1.1 client subset spoken by Bambu Lab printers in LAN mode:
// CONNECT/CONNACK, SUBSCRIBE/SUBACK, QoS 0/1 PUBLISH in, QoS 0 PUBLISH out,
// PINGREQ/PINGRESP and DISCONNECT.
const (
	pktConnect    = 1
	pktConnack    = 2
	pktPublish    = 3
	pktPuback     = 4
	pktSubscribe  = 8
	pktSuback     = 9
	pktPingreq    = 12
	pktPingresp   = 13
	pktDisconnect = 14

	maxPacket = 1 << 20
)

var errMalformed = errors.New("bambudirect: malformed MQTT packet")

type packet struct {
	typ, flags byte
	body       []byte
}

func appendRemaining(b []byte, n int) []byte {
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		b = append(b, d)
		if n == 0 {
			return b
		}
	}
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

func frame(head byte, body []byte) []byte {
	return append(appendRemaining([]byte{head}, len(body)), body...)
}

func connectPacket(clientID, user, pass string, keepalive uint16) []byte {
	b := appendString(nil, "MQTT")
	b = append(b, 4, 0xC2) // protocol level 3.1.1; username + password + clean session
	b = binary.BigEndian.AppendUint16(b, keepalive)
	b = appendString(b, clientID)
	b = appendString(b, user)
	return frame(pktConnect<<4, appendString(b, pass))
}

// subscribePacket requests QoS 1 so reports are acknowledged per packet id.
func subscribePacket(id uint16, topic string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	return frame(pktSubscribe<<4|0x02, append(appendString(b, topic), 1))
}

// validSuback checks the packet id and a granted QoS of 0 or 1 (0x80 is failure).
func validSuback(p packet, id uint16) bool {
	return len(p.body) == 3 && binary.BigEndian.Uint16(p.body) == id && p.body[2] <= 1
}

func publishPacket(topic string, payload []byte) []byte {
	return frame(pktPublish<<4, append(appendString(nil, topic), payload...))
}

func readPacket(r *bufio.Reader) (packet, error) {
	h, err := r.ReadByte()
	if err != nil {
		return packet{}, err
	}
	n, mult := 0, 1
	for i := 0; ; i++ {
		if i == 4 {
			return packet{}, errMalformed
		}
		d, err := r.ReadByte()
		if err != nil {
			return packet{}, err
		}
		n += int(d&0x7f) * mult
		if d&0x80 == 0 {
			break
		}
		mult *= 128
	}
	if n > maxPacket {
		return packet{}, errMalformed
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return packet{}, err
	}
	return packet{typ: h >> 4, flags: h & 0x0f, body: body}, nil
}

// parsePublish returns topic, payload, QoS and packet id (QoS > 0 only).
func parsePublish(p packet) (string, []byte, byte, uint16, error) {
	qos := (p.flags >> 1) & 3
	if len(p.body) < 2 || qos == 3 {
		return "", nil, 0, 0, errMalformed
	}
	tl := int(binary.BigEndian.Uint16(p.body))
	rest := p.body[2:]
	if tl > len(rest) {
		return "", nil, 0, 0, errMalformed
	}
	topic, rest := string(rest[:tl]), rest[tl:]
	var id uint16
	if qos > 0 {
		if len(rest) < 2 {
			return "", nil, 0, 0, errMalformed
		}
		id, rest = binary.BigEndian.Uint16(rest), rest[2:]
	}
	return topic, rest, qos, id, nil
}

// conn is one authenticated MQTT session; writes are serialized by a 1-slot
// channel so that waiting for the lock honours a context deadline.
type conn struct {
	c   net.Conn
	r   *bufio.Reader
	wmu chan struct{}
}

func newConn(nc net.Conn) *conn {
	return &conn{c: nc, r: bufio.NewReaderSize(nc, 64<<10), wmu: make(chan struct{}, 1)}
}

func (c *conn) write(b []byte) error {
	_, err := c.writeCtx(context.Background(), nil, b)
	return err
}

// writeCtx takes the write lock within ctx, runs check under the lock (atomic
// with the socket write) and bounds the write by ctx's deadline and writeTimeout.
// attempted reports whether the bytes were handed to the socket.
func (c *conn) writeCtx(ctx context.Context, check func() error, b []byte) (attempted bool, err error) {
	select {
	case c.wmu <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-c.wmu }()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if check != nil {
		if err := check(); err != nil {
			return false, err
		}
	}
	deadline := time.Now().Add(writeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.c.SetWriteDeadline(deadline)
	_, err = c.c.Write(b)
	return true, err
}

// expect reads packets until one of type want arrives (bounded by the read deadline).
func (c *conn) expect(want byte) (packet, error) {
	for range 8 {
		p, err := readPacket(c.r)
		if err != nil {
			return packet{}, err
		}
		if p.typ == want {
			return p, nil
		}
	}
	return packet{}, errMalformed
}
