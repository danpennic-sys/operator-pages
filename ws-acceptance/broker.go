// Local-first WebSocket broker: shared-token auth, room isolation, JSON events.
// Stdlib only. Loopback dev unless WS_TOKEN set.
package wsacceptance

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxText = 64 * 1024

type Event struct {
	Room    string          `json:"room"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}
type hello struct {
	Token string `json:"token"`
	Room  string `json:"room"`
}

func resolveToken(addr string) (string, error) {
	if t, ok := os.LookupEnv("WS_TOKEN"); ok {
		if t == "" {
			return "", errors.New("WS_TOKEN set but empty")
		}
		return t, nil
	}
	host, _, _ := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return "operator-dev-token", nil
	}
	return "", fmt.Errorf("refusing non-loopback bind %s with dev-default token; set WS_TOKEN", addr)
}

type broker struct {
	token  string
	mu     sync.Mutex
	rooms  map[string]map[*conn]bool
	nextID atomic.Uint64
}
type conn struct {
	nc   net.Conn
	br   *bufio.Reader
	mu   sync.Mutex
	id   uint64
	room string
}

func Serve(addr string) error {
	token, err := resolveToken(addr)
	if err != nil {
		return err
	}
	b := &broker{token: token, rooms: map[string]map[*conn]bool{}}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Printf("websocket broker listening on ws://%s\n", addr)
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		go b.handle(nc)
	}
}

func (b *broker) handle(nc net.Conn) {
	defer nc.Close()
	c := &conn{nc: nc, br: bufio.NewReader(nc), id: b.nextID.Add(1)}
	if err := c.handshake(); err != nil {
		return
	}
	// First frame must be hello text, 5s timeout, before subscribe/welcome.
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	op, payload, err := c.readFrame()
	if err != nil || op != 1 || len(payload) > maxText {
		return
	}
	var h hello
	if json.Unmarshal(payload, &h) != nil || h.Token != b.token || h.Room == "" || len(h.Room) > 64 {
		return
	}
	c.room = h.Room
	nc.SetReadDeadline(time.Time{})
	b.mu.Lock()
	if b.rooms[c.room] == nil {
		b.rooms[c.room] = map[*conn]bool{}
	}
	b.rooms[c.room][c] = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.rooms[c.room], c)
		b.mu.Unlock()
	}()
	c.writeText(fmt.Sprintf("welcome:%d:%s", c.id, c.room))
	for {
		op, payload, err := c.readFrame()
		if err != nil {
			return
		}
		switch op {
		case 1:
			if len(payload) > maxText {
				return
			}
			var ev Event
			if json.Unmarshal(payload, &ev) != nil || ev.Room != c.room || ev.Kind == "" {
				continue
			}
			out, _ := json.Marshal(map[string]any{"from": c.id, "room": ev.Room, "kind": ev.Kind, "payload": ev.Payload})
			b.broadcast(c.room, out)
		case 9:
			c.writeFrame(10, payload)
		case 8:
			return
		}
	}
}

func (b *broker) broadcast(room string, msg []byte) {
	b.mu.Lock()
	targets := make([]*conn, 0, len(b.rooms[room]))
	for c := range b.rooms[room] {
		targets = append(targets, c)
	}
	b.mu.Unlock()
	for _, c := range targets {
		c.writeText(string(msg))
	}
}

func (c *conn) handshake() error {
	req, err := http.ReadRequest(c.br)
	if err != nil {
		return err
	}
	key := req.Header.Get("Sec-Websocket-Key")
	if key == "" || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return errors.New("bad upgrade")
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, err = fmt.Fprintf(c.nc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	return err
}

func (c *conn) readFrame() (byte, []byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(c.br, h); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := uint64(h[1] & 0x7f)
	switch length {
	case 126:
		b := make([]byte, 2)
		io.ReadFull(c.br, b)
		length = uint64(binary.BigEndian.Uint16(b))
	case 127:
		b := make([]byte, 8)
		io.ReadFull(c.br, b)
		length = binary.BigEndian.Uint64(b)
	}
	if length > 1<<20 {
		return 0, nil, errors.New("frame too large")
	}
	var mask [4]byte
	if masked {
		io.ReadFull(c.br, mask[:])
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

func (c *conn) writeText(s string) { c.writeFrame(1, []byte(s)) }
func (c *conn) writeFrame(op byte, payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var h []byte
	switch {
	case len(payload) < 126:
		h = []byte{0x80 | op, byte(len(payload))}
	case len(payload) < 65536:
		h = []byte{0x80 | op, 126, byte(len(payload) >> 8), byte(len(payload))}
	default:
		h = make([]byte, 10)
		h[0], h[1] = 0x80|op, 127
		binary.BigEndian.PutUint64(h[2:], uint64(len(payload)))
	}
	c.nc.Write(append(h, payload...))
}
