package relay

// The tests start the real relay on a random port and drive it with real WebSocket clients
// (gorilla/websocket, a different implementation from the relay's).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/frontierengineer/link/relay/internal/link"
)

type harness struct {
	t      testing.TB
	s      *Server
	addr   string
	origin string
}

func start(t testing.TB, tune func(*Config)) *harness {
	t.Helper()
	cfg := Defaults()
	cfg.CloseGrace = 3 * time.Second
	parkFromEnv(&cfg)
	if tune != nil {
		tune(&cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg)
	go s.Serve(ln)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	return &harness{t: t, s: s, addr: ln.Addr().String(), origin: ln.Addr().String()}
}

func keys(t testing.TB, i byte) *link.Keys {
	k, err := link.DeriveKeys(bytes.Repeat([]byte{i}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func b64(b []byte) string { return link.B64u.EncodeToString(b) }

func b64dec(s string) ([]byte, error) { return link.B64u.DecodeString(s) }

// netKeys is the network key of the network whose first primary is k, in these tests: derived
// from a network seed of its own, apart from k's seed (section 2).
func netKeys(t testing.TB, k *link.Keys) *link.NetworkKeys {
	nk, err := link.DeriveNetworkKeys(k.Ed25519Seed)
	if err != nil {
		t.Fatal(err)
	}
	return nk
}

// netID is the id of the network whose first primary is k.
func netID(k *link.Keys) string {
	nk, _ := link.DeriveNetworkKeys(k.Ed25519Seed)
	return nk.ID.String()
}

// roster makes a roster of the network primary created, signed by its network key, listing
// primary, named primary, and the others.
func roster(t testing.TB, version int, primary *link.Keys, others ...*link.Keys) []byte {
	t.Helper()
	return rosterOf(t, version, netKeys(t, primary), primary, others...)
}

// rosterOf makes a roster of network nk, signed by its network key, listing primary, named
// primary, and the others: primary need not be the node that created it.
func rosterOf(t testing.TB, version int, nk *link.NetworkKeys, primary *link.Keys, others ...*link.Keys) []byte {
	t.Helper()
	member := func(k *link.Keys) map[string]any {
		return map[string]any{"id": k.ID.String(), "ed25519": b64(k.Ed25519Public), "x25519": b64(k.X25519Public)}
	}
	ms := []map[string]any{member(primary)}
	for _, o := range others {
		ms = append(ms, member(o))
	}
	slices.SortFunc(ms, func(a, b map[string]any) int { return compareStr(a["id"].(string), b["id"].(string)) })
	members := make([]any, len(ms))
	for i, m := range ms {
		members[i] = m
	}
	r := map[string]any{
		"network": nk.ID.String(), "version": version, "issuedAt": time.Now().UnixMilli(),
		"relay": "wss://relay.test/v1", "networkKey": b64(nk.Ed25519Public),
		"primary": primary.ID.String(), "members": members,
	}
	if err := link.SignRoster(r, nk.Ed25519); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	return raw
}

func compareStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

type client struct {
	t         testing.TB
	ws        *websocket.Conn
	challenge []byte
	shaping   map[string]any // the shaping notice that followed registered
}

type dialOpt func(*net.Dialer)

// smallBuffers shrinks the client's socket buffers, so a client that stops reading fills
// its share of the path quickly.
func smallBuffers(d *net.Dialer) {
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) {
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 32<<10)
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 32<<10)
		})
	}
}

func (h *harness) dial(opts ...dialOpt) *client {
	h.t.Helper()
	nd := &net.Dialer{}
	for _, o := range opts {
		o(nd)
	}
	// Messages up to 128 KiB go as one frame, so tests can count wire bytes; 1 MiB is still
	// fragmented.
	d := websocket.Dialer{NetDialContext: nd.DialContext, HandshakeTimeout: 5 * time.Second, WriteBufferSize: 128 << 10}
	ws, _, err := d.Dial("ws://"+h.addr+"/v1", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { ws.Close() })
	c := &client{t: h.t, ws: ws}
	hello := c.json()
	if hello["type"] != "hello" || hello["version"] != float64(1) {
		h.t.Fatalf("hello: %v", hello)
	}
	c.challenge, _ = link.B64u.DecodeString(hello["challenge"].(string))
	if len(c.challenge) != 32 {
		h.t.Fatalf("challenge is %d bytes", len(c.challenge))
	}
	return c
}

// registerMsg builds a correct register message; tests break one thing at a time.
func (h *harness) registerMsg(c *client, k *link.Keys, network string, rosterJSON []byte) map[string]any {
	ts := time.Now().UnixMilli()
	sig := ed25519.Sign(k.Ed25519, link.RegisterMessage(network, k.ID.String(), c.challenge, uint64(ts), h.origin))
	return map[string]any{
		"type": "register", "network": network, "node": k.ID.String(), "ed25519": b64(k.Ed25519Public),
		"ts": ts, "sig": b64(sig), "roster": json.RawMessage(rosterJSON),
	}
}

// register connects k as a member of the network in rosterJSON, the one first created by
// network (netID), and waits for registered.
func (h *harness) register(k *link.Keys, network *link.Keys, rosterJSON []byte, opts ...dialOpt) *client {
	h.t.Helper()
	c := h.dial(opts...)
	c.send(h.registerMsg(c, k, netID(network), rosterJSON))
	m := c.json()
	if m["type"] != "registered" || m["node"] != k.ID.String() {
		h.t.Fatalf("expected registered, got %v", m)
	}
	c.shapingNotice()
	return c
}

// shapingNotice reads the shaping notice that follows registered (section 9), keeps it, and
// returns it.
func (c *client) shapingNotice() map[string]any {
	c.t.Helper()
	c.shaping = c.json()
	if c.shaping["type"] != "shaping" {
		c.t.Fatalf("expected shaping after registered, got %v", c.shaping)
	}
	return c.shaping
}

func (c *client) send(v any) {
	c.t.Helper()
	if err := c.ws.WriteJSON(v); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) sendBinary(b []byte) {
	c.t.Helper()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) next(timeout time.Duration) (int, []byte, error) {
	c.ws.SetReadDeadline(time.Now().Add(timeout))
	return c.ws.ReadMessage()
}

func (c *client) json() map[string]any {
	c.t.Helper()
	typ, b, err := c.next(5 * time.Second)
	if err != nil {
		c.t.Fatalf("expected a message: %v", err)
	}
	if typ != websocket.TextMessage {
		c.t.Fatalf("expected text, got a %d-byte binary frame", len(b))
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		c.t.Fatal(err)
	}
	return m
}

func (c *client) frame() []byte {
	c.t.Helper()
	typ, b, err := c.next(5 * time.Second)
	if err != nil {
		c.t.Fatalf("expected a frame: %v", err)
	}
	if typ != websocket.BinaryMessage {
		c.t.Fatalf("expected binary, got %s", b)
	}
	return b
}

// closeCode reads until the connection ends and returns the close code: 1006 when it
// ended without a close frame (gorilla's report of that), -1 on any other error.
func (c *client) closeCode(timeout time.Duration) int {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		c.ws.SetReadDeadline(deadline)
		_, _, err := c.ws.ReadMessage()
		if err == nil {
			continue
		}
		return closeCodeOf(c.t, err)
	}
}

// closeCodeOf is the close code a read ended with, as closeCode has it.
func closeCodeOf(t testing.TB, err error) int {
	t.Helper()
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		return ce.Code
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection still open")
	}
	return -1
}

func (c *client) expectClose(code int) {
	c.t.Helper()
	if got := c.closeCode(5 * time.Second); got != code {
		c.t.Fatalf("closed %d, want %d", got, code)
	}
}

// quiet asserts nothing arrives for d.
func (c *client) quiet(d time.Duration) {
	c.t.Helper()
	typ, b, err := c.next(d)
	if err == nil {
		c.t.Fatalf("unexpected message (type %d): %q", typ, b[:min(len(b), 80)])
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		c.t.Fatalf("connection ended: %v", err)
	}
}

// wire is the size on the wire of a client frame (masked) with an n-byte payload: what the
// relay charges for it.
func wire(n int) int {
	h := 2 + 4
	switch {
	case n > 0xffff:
		h += 8
	case n >= 126:
		h += 2
	}
	return h + n
}

// rawFrame is one masked client frame, for what gorilla will not send: a chosen
// fragmentation, or a header that promises more than follows.
func rawFrame(fin bool, op byte, payload []byte, declared int) []byte {
	b := []byte{op}
	if fin {
		b[0] |= 0x80
	}
	switch {
	case declared > 0xffff:
		b = append(b, 0x80|127)
		b = binary.BigEndian.AppendUint64(b, uint64(declared))
	case declared >= 126:
		b = append(b, 0x80|126)
		b = binary.BigEndian.AppendUint16(b, uint16(declared))
	default:
		b = append(b, 0x80|byte(declared))
	}
	mask := [4]byte{1, 2, 3, 4}
	b = append(b, mask[:]...)
	for i, v := range payload {
		b = append(b, v^mask[i%4])
	}
	return b
}

// writeRaw writes bytes to the socket under the client's WebSocket.
func (c *client) writeRaw(b []byte) {
	c.t.Helper()
	if _, err := c.ws.NetConn().Write(b); err != nil {
		c.t.Fatal(err)
	}
}

func frame(typ byte, peer link.ID, body []byte) []byte {
	f := append([]byte{1, typ}, peer[:]...)
	return append(f, body...)
}

func peerOf(f []byte) link.ID {
	var id link.ID
	copy(id[:], f[2:18])
	return id
}

// refillUsage gives every network its usage ask again, so a test may ask more than once in
// 10 seconds.
func (s *Server) refillUsage() {
	for i := range s.nets {
		sh := &s.nets[i]
		sh.mu.Lock()
		for _, n := range sh.m {
			n.mu.Lock()
			n.usageTAT = 0
			n.mu.Unlock()
		}
		sh.mu.Unlock()
	}
}

// queuedFor reads, from the relay's own state, the bytes queued for a connected node.
func (s *Server) queuedFor(network, node link.ID) int64 {
	n := s.networkOf(network)
	if n == nil {
		return 0
	}
	n.mu.Lock()
	c := n.members[node]
	n.mu.Unlock()
	if c == nil {
		return 0
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.queued
}
