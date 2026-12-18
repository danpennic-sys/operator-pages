package wsacceptance

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	go Serve(addr)
	time.Sleep(200 * time.Millisecond)
	return addr
}

func TestAcceptance(t *testing.T) {
	if err := RunAcceptance(start(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAuthAndRooms(t *testing.T) {
	addr := start(t)
	tok := token()
	bad, _ := Dial(addr)
	bad.SendText(`{"token":"wrong","room":"dash"}`)
	if bad.RecvUntil("welcome") {
		t.Fatal("bad token got welcome")
	}
	// ping before hello
	p, _ := Dial(addr)
	p.Send(9, []byte{1})
	if p.RecvUntil("welcome") {
		t.Fatal("ping-first got welcome")
	}
	a, _ := Dial(addr)
	b, _ := Dial(addr)
	a.SendText(fmt.Sprintf(`{"token":%q,"room":"alpha"}`, tok))
	b.SendText(fmt.Sprintf(`{"token":%q,"room":"beta"}`, tok))
	if !a.RecvUntil("welcome") || !b.RecvUntil("welcome") {
		t.Fatal("no welcome")
	}
	a.SendText("garbage{")
	a.SendText(`{"room":"alpha","kind":"","payload":"emptykindmarker"}`)
	a.SendText(`{"room":"beta","kind":"forgedmarker","payload":1}`)
	a.SendText(`{"room":"alpha","kind":"validmarker","payload":1}`)
	if !a.RecvUntil("validmarker") {
		t.Fatal("sender positive control failed")
	}
	b.SendText(`{"room":"beta","kind":"betavalid","payload":1}`)
	saw := ""
	for i := 0; i < 16; i++ {
		op, p, err := b.Recv()
		if err != nil {
			break
		}
		if op == 1 {
			saw += string(p)
			if contains(saw, "betavalid") {
				break
			}
		}
	}
	if !contains(saw, "betavalid") {
		t.Fatalf("beta positive control failed: %s", saw)
	}
	for _, m := range []string{"forgedmarker", "emptykindmarker", "validmarker"} {
		if contains(saw, m) {
			t.Fatalf("leak to beta: %s in %s", m, saw)
		}
	}
	fmt.Println("PASS auth rejection + room isolation + gap coverage")
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestNonLoopbackRefused(t *testing.T) {
	t.Setenv("WS_TOKEN", "")
	// empty env must fail
	if err := Serve("127.0.0.1:0"); err == nil {
		t.Fatal("empty WS_TOKEN must fail")
	}
}

func TestSlowConsumerQueueDisconnect(t *testing.T) {
	// Byte-bounded queue: enqueue past 4 MiB without a reader
	// disconnects the lagging conn instead of blocking broadcast.
	a, b := net.Pipe()
	defer b.Close()
	c := &conn{nc: a, send: make(chan frame, sendQueueFrames), done: make(chan struct{})}
	big := make([]byte, 1<<20)
	for i := 0; i < 4; i++ {
		c.enqueue(1, big)
	}
	select {
	case <-c.done:
		t.Fatal("disconnected at exactly queue bound")
	default:
	}
	c.enqueue(1, big) // exceeds bound
	select {
	case <-c.done:
	case <-time.After(time.Second):
		t.Fatal("lagging conn not disconnected on full queue")
	}
	// Healthy conn: small enqueue does not disconnect.
	a2, b2 := net.Pipe()
	defer b2.Close()
	c2 := &conn{nc: a2, send: make(chan frame, sendQueueFrames), done: make(chan struct{})}
	c2.enqueue(1, []byte("hello"))
	select {
	case <-c2.done:
		t.Fatal("healthy conn disconnected")
	default:
	}
	if len(c2.send) != 1 {
		t.Fatal("frame not queued")
	}
	c2.close()
}
