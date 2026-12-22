package relay

// Section 13.8 at the relay. The cases of spec/vectors/relay.json run against a real relay; what
// they cannot say (records, bytes, costs, races) follows.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/frontierengineer/link/relay/internal/link"
	"github.com/frontierengineer/link/relay/internal/vectors"
)

// quantumVectors are the relay's vectors, and what is needed to play them.
type quantumVectors struct {
	*vectors.Quantum
	nodes   []*link.Keys
	pq      []*mldsa.PrivateKey
	rosters map[string]json.RawMessage
	network link.ID
}

func loadQuantum(t testing.TB) *quantumVectors {
	t.Helper()
	raw, err := os.ReadFile("../../../spec/vectors/relay.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Quantum *vectors.Quantum }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	q := &quantumVectors{Quantum: f.Quantum, rosters: map[string]json.RawMessage{}}
	for _, kv := range q.Keys {
		seed, _ := b64dec(kv.Seed)
		k, err := link.DeriveKeys(seed)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := link.DeriveMLDSA(seed)
		if err != nil {
			t.Fatal(err)
		}
		q.nodes, q.pq = append(q.nodes, k), append(q.pq, pq)
	}
	for _, r := range q.Rosters {
		q.rosters[r.Name] = r.Roster
	}
	q.network, _ = link.ParseID(q.Networks[0].NetworkID)
	return q
}

// signPQ is a hedged ML-DSA signature, as a client makes it.
func signPQ(t testing.TB, k *mldsa.PrivateKey, msg []byte, context string) []byte {
	t.Helper()
	sig, err := k.Sign(rand.Reader, msg, &mldsa.Options{Context: context})
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// registerAs is a register of k, with key and sigPq as proof says, and no roster when it is nil.
func (h *harness) registerAs(c *client, k *link.Keys, pq, other *mldsa.PrivateKey, network link.ID, roster []byte, proof string) map[string]any {
	h.t.Helper()
	m := h.registerMsg(c, k, network.String(), roster)
	if roster == nil {
		delete(m, "roster")
	}
	challenge, signer, context := c.challenge, pq, link.ContextRegisterPQ
	switch proof {
	case vectors.ProofNone, "":
		return m
	case vectors.ProofOtherKey:
		signer = other
	case vectors.ProofStale:
		challenge = bytes.Repeat([]byte{9}, 32)
	case vectors.ProofOtherContext:
		context = link.ContextRosterPQ
	}
	msg := link.RegisterMessage(network.String(), k.ID.String(), challenge, uint64(m["ts"].(int64)), h.origin)
	key, sig := signer.PublicKey().Bytes(), signPQ(h.t, signer, msg, context)
	switch proof {
	case vectors.ProofAltered:
		sig[100] ^= 1
	case vectors.ProofShortKey:
		key = key[1:]
	case vectors.ProofShortSig:
		sig = sig[1:]
	}
	m["key"], m["sigPq"] = b64(key), b64(sig)
	switch proof {
	case vectors.ProofKeyAlone:
		delete(m, "sigPq")
	case vectors.ProofSigAlone:
		delete(m, "key")
	case vectors.ProofNullKey:
		m["key"] = nil
	}
	return m
}

func (q *quantumVectors) register(h *harness, c *client, node int, roster, proof string) map[string]any {
	return h.registerAs(c, q.nodes[node], q.pq[node], q.pq[(node+1)%len(q.pq)], q.network, q.rosters[roster], proof)
}

// connect registers a node, which must succeed.
func (q *quantumVectors) connect(h *harness, node int, roster, proof string) *client {
	h.t.Helper()
	c := h.dial()
	c.send(q.register(h, c, node, roster, proof))
	if m := c.json(); m["type"] != "registered" {
		h.t.Fatalf("node %d with %q: %v", node, roster, m)
	}
	c.shapingNotice()
	return c
}

// ending reads all that comes before the close, and the close code.
func (c *client) ending() (messages []map[string]any, code int) {
	c.t.Helper()
	for {
		typ, b, err := c.next(5 * time.Second)
		if err != nil {
			return messages, closeCodeOf(c.t, err)
		}
		var m map[string]any
		if typ != 1 || json.Unmarshal(b, &m) != nil {
			c.t.Fatalf("a %d-byte message of type %d before the close", len(b), typ)
		}
		messages = append(messages, m)
	}
}

func sameJSON(t testing.TB, got any, want json.RawMessage) bool {
	t.Helper()
	raw, _ := json.Marshal(got)
	a, err := link.ParseJSON(raw)
	if err != nil {
		return false
	}
	b, err := link.ParseJSON(want)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := link.Canonicalize(a)
	y, _ := link.Canonicalize(b)
	return bytes.Equal(x, y)
}

// expectEnd checks a connection is closed with code, sent first the roster told and nothing
// else, or a replaced message carrying by's own challenge, ts and both signatures.
func (q *quantumVectors) expectEnd(t testing.TB, c *client, code int, told string, by map[string]any) {
	t.Helper()
	got, gotCode := c.ending()
	if gotCode != code {
		t.Errorf("closed %d, want %d", gotCode, code)
	}
	switch {
	case told != "":
		if len(got) != 1 || got[0]["type"] != "roster" || !sameJSON(t, got[0]["roster"], q.rosters[told]) || len(got[0]) != 2 {
			t.Errorf("told %.200v, want the roster %q", got, told)
		}
	case by != nil:
		if len(got) != 1 || got[0]["type"] != "replaced" || got[0]["sigPq"] != by["sigPq"] || got[0]["challenge"] != by["challenge"] ||
			got[0]["sig"] != by["sig"] || got[0]["ts"] != float64(by["ts"].(int64)) || len(got[0]) != 5 {
			t.Errorf("told %.200v, want the replacing register's proof", got)
		}
	case len(got) != 0:
		t.Errorf("told %.200v before the close, want nothing", got)
	}
}

func (s *Server) heldVersion(id link.ID) int64 {
	n := s.networkOf(id)
	if n == nil {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.roster.Version
}

func TestQuantumRelayVectors(t *testing.T) {
	q := loadQuantum(t)
	if len(q.Relay) < 60 {
		t.Fatalf("%d cases", len(q.Relay))
	}
	for _, rc := range q.Relay {
		t.Run(rc.Name, func(t *testing.T) {
			t.Parallel()
			h := (*harness)(nil)
			connected := map[int]*client{}
			if rc.Compact {
				h = q.compactAt(t, rc.Held)
			} else if h = start(t, nil); rc.Held != "" {
				q.connect(h, 0, rc.Held, vectors.ProofOwn).ws.Close()
				waitUntil(t, func() bool { return h.s.connectedTo(q.network) == 0 })
			}
			for node, kind := range rc.Connected {
				i, _ := strconv.Atoi(node)
				proof := vectors.ProofOwn
				if kind == "old" {
					proof = vectors.ProofNone
				}
				connected[i] = q.connect(h, i, rc.Held, proof)
			}

			var c *client
			var sent map[string]any
			if rc.Push {
				c = connected[rc.Node]
				c.send(map[string]any{"type": "roster", "roster": q.rosters[rc.Roster]})
			} else {
				c = h.dial()
				sent = q.register(h, c, rc.Node, rc.Roster, rc.Proof)
				c.send(sent)
			}
			if rc.Error != "" {
				if m := c.json(); m["type"] != "error" || m["code"] != rc.Error {
					t.Errorf("answered %.200v, want error %s", m, rc.Error)
				}
			}
			if want := rc.Registered; want != nil {
				m := c.json()
				roster, has := m["roster"]
				if m["type"] != "registered" || m["rosterVersion"] != float64(want.RosterVersion) || has != (want.Roster != "") ||
					has && !sameJSON(t, roster, q.rosters[want.Roster]) {
					t.Fatalf("answered %.300v, want registered %+v", m, *want)
				}
				c.shapingNotice()
			}
			if rc.Close != 0 {
				q.expectEnd(t, c, rc.Close, rc.Told, nil)
			}
			for _, x := range rc.Closed {
				var by map[string]any
				if x.Replaced {
					by = map[string]any{"sig": sent["sig"], "sigPq": sent["sigPq"], "ts": sent["ts"], "challenge": b64(c.challenge)}
				}
				q.expectEnd(t, connected[x.Node], x.Code, x.Told, by)
				delete(connected, x.Node)
			}
			for _, other := range connected {
				other.quiet(50 * time.Millisecond)
			}
			waitUntil(t, func() bool { return h.s.heldVersion(q.network) == rc.After })
			if got := h.s.held(q.network); rc.Compact && (got == "full") != rc.Restored {
				t.Errorf("then holds %s", got)
			}
		})
	}
}

func waitUntil(t testing.TB, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not within 5 seconds")
		}
	}
}

func (s *Server) connectedTo(id link.ID) int {
	n := s.networkOf(id)
	if n == nil {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.members)
}

// compactAt starts a relay whose budget for idle rosters holds only the compact record of a roster,
// and leaves it holding that.
func (q *quantumVectors) compactAt(t *testing.T, roster string) *harness {
	t.Helper()
	parsed, err := link.ParseRoster(q.rosters[roster])
	if err != nil {
		t.Fatal(err)
	}
	h := start(t, func(c *Config) { c.IdleRostersBytes = rosterCost(compactRoster(parsed)) })
	q.connect(h, 0, roster, vectors.ProofOwn).ws.Close()
	waitUntil(t, func() bool { return h.s.held(q.network) == "compact" })
	return h
}

// The compact record of a moved roster holds what 13.8 asks of it: a recorded member still
// proves itself, a newer roster must still have the network's key, and only the roster it was
// cut from, with the same digests, brings the full one back.
func TestQuantumCompactRecord(t *testing.T) {
	q := loadQuantum(t)
	refused := func(name string, node int, roster, proof string, code int) {
		t.Run(name, func(t *testing.T) {
			h := q.compactAt(t, "moved 5")
			c := h.dial()
			c.send(q.register(h, c, node, roster, proof))
			q.expectEnd(t, c, code, "", nil)
			if got := h.s.held(q.network); got != "compact" || h.s.heldVersion(q.network) != 5 {
				t.Errorf("then holds %s, version %d", got, h.s.heldVersion(q.network))
			}
		})
	}
	refused("a recorded member without its proof", 1, "unmoved 4", vectors.ProofNone, 4007)
	refused("a recorded member, sigPq altered", 1, "unmoved 4", vectors.ProofAltered, 4007)
	refused("without a roster", 1, "", vectors.ProofOwn, 4007)
	refused("the node an unmoved roster adds", 3, "unmoved 6, node 3 added", vectors.ProofOwn, 4007)
	refused("the node a roster of another networkKeyPq adds", 3, "moved 6, another networkKeyPq, node 3 added", vectors.ProofOwn, 4007)
	refused("a node only an older roster lists: there is no roster to send it", 3, "moved 4, listing node 3", vectors.ProofOwn, 4008)

	t.Run("the roster it was cut from brings the full one back", func(t *testing.T) {
		h := q.compactAt(t, "moved 5")
		c := h.dial()
		c.send(q.register(h, c, 2, "moved 5", vectors.ProofNone))
		if m := c.json(); m["type"] != "registered" || h.s.held(q.network) != "full" {
			t.Errorf("%.200v, then holds %s", m, h.s.held(q.network))
		}
	})

	// Others of the same version and the same members, valid by section 3, signed by whoever has
	// the classical network key: none may take the full roster's place.
	nk, err := link.DeriveNetworkKeys(mustB64(t, q.Networks[0].Seed))
	if err != nil {
		t.Fatal(err)
	}
	otherPQ, _ := link.DeriveNetworkMLDSA(mustB64(t, q.Networks[1].Seed))
	forge := func(edit func(map[string]any), pq *mldsa.PrivateKey) json.RawMessage {
		tree, err := link.ParseJSON(q.rosters["moved 5"])
		if err != nil {
			t.Fatal(err)
		}
		r := tree.(map[string]any)
		if edit != nil {
			edit(r)
		}
		if pq != nil {
			err = link.SignMovedRoster(r, nk, pq)
		} else {
			err = link.SignRoster(r, nk.Ed25519)
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := link.Canonicalize(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	entry := func(r map[string]any, node int) map[string]any {
		for _, m := range r["members"].([]any) {
			if m := m.(map[string]any); m["id"] == q.nodes[node].ID.String() {
				return m
			}
		}
		panic("no such member")
	}
	for name, raw := range map[string]json.RawMessage{
		"unmoved":                forge(func(r map[string]any) { delete(r, "networkKeyPq"); delete(r, "signaturePq") }, nil),
		"another networkKeyPq":   forge(nil, otherPQ),
		"a member's pq changed":  forge(func(r map[string]any) { entry(r, 1)["pq"] = q.Keys[3].PQ }, nil),
		"a member's pq left out": forge(func(r map[string]any) { delete(entry(r, 1), "pq") }, nil),
		"a pq added":             forge(func(r map[string]any) { entry(r, 2)["pq"] = q.Keys[3].PQ }, nil),
		"a pq malformed":         forge(func(r map[string]any) { entry(r, 1)["pq"] = "AAAA" }, nil),
		"networkKeyPq alone":     forge(func(r map[string]any) { delete(r, "signaturePq") }, nil),
	} {
		t.Run("not restored by the same version: "+name, func(t *testing.T) {
			h := q.compactAt(t, "moved 5")
			c := h.dial()
			c.send(h.registerAs(c, q.nodes[2], q.pq[2], q.pq[3], q.network, raw, vectors.ProofNone))
			if m := c.json(); m["type"] != "registered" || m["rosterVersion"] != float64(5) || m["roster"] != nil {
				t.Errorf("%.200v", m)
			}
			if got := h.s.held(q.network); got != "compact" {
				t.Errorf("then holds %s", got)
			}
		})
	}
	t.Run("a record of an unmoved roster is not restored by one with a pq field", func(t *testing.T) {
		h := q.compactAt(t, "unmoved 4")
		tree, _ := link.ParseJSON(q.rosters["unmoved 4"])
		r := tree.(map[string]any)
		r["networkKeyPq"] = "AAAA"
		if err := link.SignRoster(r, nk.Ed25519); err != nil {
			t.Fatal(err)
		}
		raw, _ := link.Canonicalize(r)
		c := h.dial()
		c.send(h.registerAs(c, q.nodes[1], q.pq[1], q.pq[2], q.network, raw, vectors.ProofNone))
		if m := c.json(); m["type"] != "registered" || h.s.held(q.network) != "compact" {
			t.Errorf("%.200v, then holds %s", m, h.s.held(q.network))
		}
	})
}

func mustB64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := b64dec(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A network whose first roster is adopted though its presenter is refused has nobody connected:
// it counts among the idle ones, against the address that brought it, and stays within their
// budget however many are brought.
func TestQuantumRefusedPresenterLeavesAnIdleNetwork(t *testing.T) {
	const networks = 12
	var raws []json.RawMessage
	var cost int64
	k := keys(t, 50)
	pq, _ := link.DeriveMLDSA(bytes.Repeat([]byte{50}, 32))
	d := link.PQDigestOf(pq.PublicKey().Bytes())
	var ids []link.ID
	for i := range networks {
		seed := bytes.Repeat([]byte{byte(60 + i)}, 32)
		nk, _ := link.DeriveNetworkKeys(seed)
		npq, _ := link.DeriveNetworkMLDSA(seed)
		r := map[string]any{
			"network": nk.ID.String(), "version": 1, "issuedAt": 1, "relay": "", "networkKey": b64(nk.Ed25519Public), "primary": k.ID.String(),
			"members": []any{map[string]any{"id": k.ID.String(), "ed25519": b64(k.Ed25519Public), "x25519": b64(k.X25519Public), "pq": b64(d[:])}},
		}
		if err := link.SignMovedRoster(r, nk, npq); err != nil {
			t.Fatal(err)
		}
		raw, _ := link.Canonicalize(r)
		parsed, err := link.ParseRoster(raw)
		if err != nil {
			t.Fatal(err)
		}
		cost = rosterCost(parsed)
		raws, ids = append(raws, raw), append(ids, nk.ID)
	}
	h := start(t, func(c *Config) { c.IdleRostersBytes = 3 * cost })
	for i, raw := range raws {
		c := h.dial()
		c.send(h.registerAs(c, k, pq, pq, ids[i], raw, vectors.ProofNone))
		c.expectClose(4007)
	}
	h.s.idle.mu.Lock()
	bytes := h.s.idle.bytes
	h.s.idle.mu.Unlock()
	kept := 0
	for _, id := range ids {
		if n := h.s.networkOf(id); n != nil {
			kept++
			n.mu.Lock()
			if len(n.members) != 0 || n.emptySince == 0 || n.idleAt == nil {
				t.Errorf("network %s: %d members, empty since %d, idle %v", id, len(n.members), n.emptySince, n.idleAt != nil)
			}
			n.mu.Unlock()
		}
	}
	if kept == 0 || bytes == 0 || bytes > 3*cost {
		t.Errorf("%d networks kept, %d bytes, budget %d", kept, bytes, 3*cost)
	}
}

// The register of section 13 at its largest (72309 bytes) passes, and one past 128 KiB is refused
// unread as before.
func TestQuantumRegisterSizes(t *testing.T) {
	q := loadQuantum(t)
	h := start(t, nil)
	p := q.nodes[0]
	nk, _ := link.DeriveNetworkKeys(p.Ed25519Seed)
	npq, _ := link.DeriveNetworkMLDSA(p.Ed25519Seed)
	build := func(relay string) (json.RawMessage, int) {
		r := map[string]any{
			"network": nk.ID.String(), "version": 1, "issuedAt": 1, "relay": relay, "networkKey": b64(nk.Ed25519Public), "primary": p.ID.String(),
			"members": []any{map[string]any{"id": p.ID.String(), "ed25519": b64(p.Ed25519Public), "x25519": b64(p.X25519Public), "pq": q.Keys[0].PQ}},
		}
		if err := link.SignMovedRoster(r, nk, npq); err != nil {
			t.Fatal(err)
		}
		raw, _ := link.Canonicalize(r)
		return raw, len(raw)
	}
	_, base := build("")
	raw, n := build(strings.Repeat("x", link.MaxRosterBytes-base))
	if n != link.MaxRosterBytes {
		t.Fatalf("%d bytes", n)
	}
	c := h.dial()
	m := h.registerAs(c, p, q.pq[0], nil, nk.ID, raw, vectors.ProofOwn)
	whole, _ := json.Marshal(m)
	t.Logf("a register of %d bytes", len(whole))
	c.send(m)
	if m := c.json(); m["type"] != "registered" {
		t.Fatalf("%.200v", m)
	}
	c = h.dial()
	m = h.registerAs(c, p, q.pq[0], nil, nk.ID, raw, vectors.ProofOwn)
	m["key"] = strings.Repeat("A", 128<<10)
	c.send(m)
	c.expectClose(4000)
}

// What an unauthenticated peer can make the relay compute: no ML-DSA verification before sig, the
// time and the roster hold, and none at all for a node nobody records.
func TestQuantumCostOfUnauthenticatedRegistration(t *testing.T) {
	q := loadQuantum(t)
	h := start(t, nil)
	q.connect(h, 1, "moved 5", vectors.ProofOwn)
	base := h.s.mldsaVerifications.Load()
	try := func(name string, want int64, code int, node int, roster, proof string, edit func(map[string]any)) {
		t.Helper()
		before := h.s.mldsaVerifications.Load()
		c := h.dial()
		m := q.register(h, c, node, roster, proof)
		if edit != nil {
			edit(m)
		}
		c.send(m)
		if code != 0 {
			c.expectClose(code)
		} else if m := c.json(); m["type"] != "registered" {
			t.Fatalf("%s: %.200v", name, m)
		}
		if got := h.s.mldsaVerifications.Load() - before; got != want {
			t.Errorf("%s: %d ML-DSA verifications, want %d", name, got, want)
		}
	}
	own := vectors.ProofOwn
	badSig := func(m map[string]any) { m["sig"] = b64(make([]byte, 64)) }
	try("sig does not verify", 0, 4007, 1, "moved 5", own, badSig)
	try("sig does not verify, with a newer roster", 0, 4007, 1, "moved 6, node 2 removed", own, badSig)
	try("a stale time", 0, 4007, 1, "moved 5", own, func(m map[string]any) {
		ts := time.Now().Add(-time.Hour).UnixMilli()
		m["ts"] = ts
	})
	try("a roster that fails section 3", 0, 4008, 3, "moved 6, signature altered", own, nil)
	try("a node the roster does not list", 0, 4008, 3, "moved 5", own, nil)
	try("a node that is not recorded", 0, 0, 2, "moved 5", own, nil)
	try("another node's key", 0, 4007, 1, "moved 5", vectors.ProofOtherKey, nil)
	try("an unmoved roster set aside", 0, 4007, 3, "unmoved 6, node 3 added", own, nil)
	try("another networkKeyPq", 0, 4007, 3, "moved 6, another networkKeyPq, node 3 added", own, nil)
	try("the network's key, signaturePq altered", 1, 4007, 3, "moved 6, signaturePq altered, node 3 added", own, nil)
	try("a recorded member", 1, 0, 1, "moved 5", own, nil)
	// Bringing the compact record's roster back costs one, and then no more.
	compact := q.compactAt(t, "moved 5")
	h = compact
	try("a compact record restored by its roster", 1, 0, 2, "moved 5", own, nil)
	try("the same roster again", 0, 0, 2, "moved 5", own, nil)
	if base != 2 {
		t.Errorf("a first registration of a recorded member took %d verifications, want 2", base)
	}
}

// Registrations, pushes and removals at once: whatever the order, the newest valid moved roster is
// held, nobody it removes stays, and no roster set aside is ever adopted.
func TestQuantumRacingRosters(t *testing.T) {
	q := loadQuantum(t)
	nk, _ := link.DeriveNetworkKeys(mustB64(t, q.Networks[0].Seed))
	npq, _ := link.DeriveNetworkMLDSA(mustB64(t, q.Networks[0].Seed))
	const last = 40
	at := func(version int) json.RawMessage {
		tree, _ := link.ParseJSON(q.rosters["moved 5"])
		r := tree.(map[string]any)
		r["version"] = version
		if version == last {
			r["members"] = slices.DeleteFunc(r["members"].([]any), func(m any) bool { return m.(map[string]any)["id"] == q.nodes[2].ID.String() })
		}
		if err := link.SignMovedRoster(r, nk, npq); err != nil {
			t.Fatal(err)
		}
		raw, _ := link.Canonicalize(r)
		return raw
	}
	var rosters []json.RawMessage
	for v := 6; v <= last; v++ {
		rosters = append(rosters, at(v))
	}
	h := start(t, nil)
	pusher := q.connect(h, 0, "moved 5", vectors.ProofOwn)
	go func() {
		for {
			if _, _, err := pusher.next(time.Minute); err != nil {
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for node := 1; node <= 2; node++ {
		wg.Go(func() {
			for i := range 25 {
				c := h.dial()
				name := []string{"moved 5", "unmoved 6, node 3 added", "moved 6, signaturePq altered, node 3 added", ""}[i%4]
				c.send(q.register(h, c, node, name, vectors.ProofOwn))
				if _, b, err := c.next(5 * time.Second); err == nil && !bytes.Contains(b, []byte(`"registered"`)) && !bytes.Contains(b, []byte(`"roster"`)) {
					t.Errorf("node %d: %.200s", node, b)
				}
			}
		})
	}
	for _, r := range rosters {
		pusher.send(map[string]any{"type": "roster", "roster": r})
		pusher.send(map[string]any{"type": "roster", "roster": q.rosters["unmoved 6, node 1 removed"]})
	}
	wg.Wait()
	waitUntil(t, func() bool { return h.s.heldVersion(q.network) == last })
	n := h.s.networkOf(q.network)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.members[q.nodes[2].ID] != nil {
		t.Error("a removed member is still connected")
	}
}

// discard is a socket that takes everything.
type discard struct{ net.Conn }

func (discard) Write(b []byte) (int, error)      { return len(b), nil }
func (discard) Close() error                     { return nil }
func (discard) SetReadDeadline(time.Time) error  { return nil }
func (discard) SetWriteDeadline(time.Time) error { return nil }

// What a registration costs the relay, one after another: run it on this relay and on the one
// before for the difference.
func BenchmarkRegistration(b *testing.B) {
	q := loadQuantum(b)
	nk, _ := link.DeriveNetworkKeys(mustB64(b, q.Networks[0].Seed))
	npq, _ := link.DeriveNetworkMLDSA(mustB64(b, q.Networks[0].Seed))
	big := func(moved bool) json.RawMessage {
		var ms []any
		for i := range 290 {
			seed := []byte(fmt.Sprintf("%032d", i))
			k, _ := link.DeriveKeys(seed)
			if i == 0 {
				k = q.nodes[0]
			}
			e := map[string]any{"id": k.ID.String(), "ed25519": b64(k.Ed25519Public), "x25519": b64(k.X25519Public)}
			if moved {
				e["pq"] = q.Keys[0].PQ
			}
			ms = append(ms, e)
		}
		slices.SortFunc(ms, func(a, b any) int {
			return strings.Compare(a.(map[string]any)["id"].(string), b.(map[string]any)["id"].(string))
		})
		r := map[string]any{"network": nk.ID.String(), "version": 1, "issuedAt": 1, "relay": "", "networkKey": b64(nk.Ed25519Public), "primary": q.nodes[0].ID.String(), "members": ms}
		var err error
		if moved {
			err = link.SignMovedRoster(r, nk, npq)
		} else {
			err = link.SignRoster(r, nk.Ed25519)
		}
		if err != nil {
			b.Fatal(err)
		}
		raw, _ := link.Canonicalize(r)
		return raw
	}
	small, unmoved, moved := q.rosters["unmoved 4"], big(false), big(true)
	for _, bc := range []struct {
		name   string
		roster json.RawMessage
		proof  string
		forged bool
		first  bool // each is the first of a network the relay does not know
	}{
		{"unauthenticated/3 members, unmoved, no proof", small, vectors.ProofNone, true, false},
		{"unauthenticated/290 members, moved, with a proof", moved, vectors.ProofOwn, true, false},
		{"member/3 members, unmoved, no proof", small, vectors.ProofNone, false, false},
		{"member/3 members, moved, recorded", q.rosters["moved 5"], vectors.ProofOwn, false, false},
		{"member/290 members, unmoved, no proof", unmoved, vectors.ProofNone, false, false},
		{"member/290 members, moved, recorded", moved, vectors.ProofOwn, false, false},
		{"a stranger's own network/3 members, unmoved, no proof", small, vectors.ProofNone, false, true},
		{"a stranger's own network/290 members, unmoved, no proof", unmoved, vectors.ProofNone, false, true},
		{"a stranger's own network/3 members, moved, recorded", q.rosters["moved 5"], vectors.ProofOwn, false, true},
		{"a stranger's own network/290 members, moved, recorded", moved, vectors.ProofOwn, false, true},
	} {
		b.Run(bc.name, func(b *testing.B) {
			// Straight into the relay's own check, without a socket's cost.
			s := New(Defaults())
			k, pq := q.nodes[0], q.pq[0]
			first := true
			for range b.N {
				b.StopTimer()
				c := &conn{s: s, origin: "relay.test", ip: "192.0.2.1", nc: discard{}, done: make(chan struct{}), ipc: &ipCount{}}
				ts := time.Now().UnixMilli()
				msg := link.RegisterMessage(q.network.String(), k.ID.String(), c.challenge[:], uint64(ts), c.origin)
				m := map[string]any{
					"type": "register", "network": q.network.String(), "node": k.ID.String(), "ed25519": b64(k.Ed25519Public),
					"ts": ts, "sig": b64(ed25519.Sign(k.Ed25519, msg)), "roster": bc.roster,
				}
				if bc.proof == vectors.ProofOwn {
					m["key"], m["sigPq"] = b64(pq.PublicKey().Bytes()), b64(signPQ(b, pq, msg, link.ContextRegisterPQ))
				}
				if bc.forged {
					m["sig"] = b64(make([]byte, 64))
				}
				data, _ := json.Marshal(m)
				b.SetBytes(int64(len(data)))
				b.StartTimer()
				ok := c.handleText(data, len(data))
				if ok == bc.forged {
					b.Fatal("registered:", ok)
				}
				if bc.first {
					b.StopTimer()
					sh := s.netShard(q.network)
					sh.mu.Lock()
					delete(sh.m, q.network)
					sh.mu.Unlock()
					b.StartTimer()
				} else if first && !bc.forged {
					// The first adopts the roster; the rest are of a member coming back.
					first = false
					b.ResetTimer()
				}
			}
		})
	}
}
