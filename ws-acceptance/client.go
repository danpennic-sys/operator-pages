package wsacceptance

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type Client struct {
	nc net.Conn
	br *bufio.Reader
}

func Dial(addr string) (*Client, error) {
	var nc net.Conn
	var err error
	for i := 0; i < 50; i++ {
		nc, err = net.Dial("tcp", addr)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	rand.Read(key)
	fmt.Fprintf(nc, "GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		addr, base64.StdEncoding.EncodeToString(key))
	br := bufio.NewReader(nc)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		return nil, fmt.Errorf("handshake: %s %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	return &Client{nc: nc, br: br}, nil
}

func (c *Client) Send(op byte, payload []byte) error {
	var mask [4]byte
	rand.Read(mask[:])
	var h []byte
	switch {
	case len(payload) < 126:
		h = []byte{0x80 | op, 0x80 | byte(len(payload))}
	case len(payload) < 65536:
		h = []byte{0x80 | op, 0x80 | 126, byte(len(payload) >> 8), byte(len(payload))}
	default:
		h = make([]byte, 10)
		h[0], h[1] = 0x80|op, 0x80|127
		binary.BigEndian.PutUint64(h[2:], uint64(len(payload)))
	}
	h = append(h, mask[:]...)
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	_, err := c.nc.Write(append(h, masked...))
	return err
}
func (c *Client) SendText(s string) error { return c.Send(1, []byte(s)) }
func (c *Client) Close()                  { c.Send(8, nil); c.nc.Close() }

func (c *Client) Recv() (byte, []byte, error) {
	c.nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(c.br, h); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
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
	payload := make([]byte, length)
	_, err := io.ReadFull(c.br, payload)
	return op, payload, err
}

func (c *Client) RecvUntil(needle string) bool {
	for i := 0; i < 16; i++ {
		op, p, err := c.Recv()
		if err != nil {
			return false
		}
		if op == 1 && strings.Contains(string(p), needle) {
			return true
		}
	}
	return false
}

func token() string {
	if t, err := resolveToken("127.0.0.1:0"); err == nil {
		return t
	}
	return "operator-dev-token"
}

func RunAcceptance(addr string) error {
	hello := fmt.Sprintf(`{"token":%q,"room":"dash"}`, token())
	c1, err := Dial(addr)
	if err != nil {
		return err
	}
	c2, err := Dial(addr)
	if err != nil {
		return err
	}
	c1.SendText(hello)
	c2.SendText(hello)
	c1.SendText(`{"room":"dash","kind":"acceptance:hello","payload":{}}`)
	if !c2.RecvUntil("acceptance:hello") {
		return errors.New("broadcast failed")
	}
	fmt.Println("PASS broadcast: client1 -> client2")
	c1.Send(9, []byte{0xaa})
	for i := 0; ; i++ {
		op, _, err := c1.Recv()
		if err != nil || i > 16 {
			return errors.New("pong failed")
		}
		if op == 10 {
			break
		}
	}
	fmt.Println("PASS ping/pong: protocol heartbeat")
	c1.Close()
	c3, err := Dial(addr)
	if err != nil {
		return err
	}
	c3.SendText(hello)
	c3.SendText(`{"room":"dash","kind":"acceptance:after-reconnect","payload":{}}`)
	if !c2.RecvUntil("acceptance:after-reconnect") {
		return errors.New("reconnect failed")
	}
	fmt.Println("PASS reconnect: broker accepted a new client after disconnect")
	c2.Close()
	c3.Close()
	return nil
}
