package relay

import (
	"bytes"
	"container/list"
	"crypto/ed25519"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strconv"
	"sync"
	"time"

	"github.com/gobwas/ws"

	"github.com/frontierengineer/link/relay/internal/link"
)

// Routed frame layout (section 6).
const (
	frameHeader     = 18
	frameVersion    = 1
	typeInit        = 0x01
	typeResp        = 0x02
	typeData        = 0x03
	typeUnreachable = 0x04
	typeRefused     = 0x05
	typePair        = 0x06
	typeReset       = 0x07
	typeControl     = 0x08 // as data; delivered as data
)

const maxClockSkewMs = 300000

// Budgets (sections 4.3 and 9).
const (
	// Control read ahead of shaping, per member (kept by node id, across its connections): one
	// member using up its budget delays no other member's handshakes or control.
	ctlRate  = 4096      // bytes per second
	ctlBurst = 128 << 10 // and its burst
	// And per network, a ceiling as a backstop: 64 members' worth, but never more than half the
	// rate in force (the trickle rate once the quota is spent), so that control frames are no
	// way around the network's rate or quota. Its burst is four members' bursts (so no one
	// member's burst empties it), or a second of the ceiling if more, up to 64 members' bursts.
	netCtlRate  = 64 * ctlRate
	netCtlBurst = 64 * ctlBurst
	usageEvery  = 10 * time.Second
	usageBurst  = 1
	// When the quota is spent, the rate before stays in force this long after the trickle is
	// announced: what members sent before the notice reached them is read rather than left in
	// front of their control at the trickle rate.
	shapingGrace = time.Second
)

// network is what the relay holds for one network: its newest valid roster, its connected
// members, and three small counters of its own (section 9).
type network struct {
	id     link.ID
	origin *origin // the origin its first member registered through, if named; fixed

	mu         sync.Mutex
	roster     *link.Roster
	members    map[link.ID]*conn
	emptySince int64         // s.mono()
	idleAt     *list.Element // in Server.idle while nobody is connected
	idleOwner  *idleOwner
	idleSize   int64
	hour       hourWindow        // bytes charged over the last hour
	rateTAT    int64             // the rate bucket, as a theoretical arrival time
	ctlTAT     int64             // the ceiling on control read ahead of shaping, all members together
	memberCtl  map[link.ID]int64 // each member's control budget, by node id, across its connections
	usageTAT   int64             // the usage-ask budget
	// The shaping its members were last told (section 9): the rate in force and whether it is
	// the trickle's, and when the trickle began.
	rateNow  int64
	slowed   bool
	slowedAt int64
}

// allowControl spends size bytes of member id's control budget and of the network's ceiling,
// if both have them (section 9).
func (s *Server) allowControl(n *network, id link.ID, now int64, size int) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	own := n.memberCtl[id]
	t := max(own, now) + int64(size)*int64(time.Second)/ctlRate
	if t-now > ctlBurst*int64(time.Second)/ctlRate {
		return false
	}
	rate, burst := s.controlCeilingLocked(n, now)
	if !allow(&n.ctlTAT, now, int64(size)*int64(time.Second)/rate, burst*int64(time.Second)/rate) {
		return false
	}
	if n.memberCtl == nil {
		n.memberCtl = map[link.ID]int64{}
	}
	n.memberCtl[id] = t
	return true
}

// controlCeilingLocked is the network's ceiling on control read ahead of shaping: 64 members'
// budgets, but at most half the rate in force; its burst at least four members'.
func (s *Server) controlCeilingLocked(n *network, now int64) (rate, burst int64) {
	s.reshapeLocked(n, now)
	inForce := s.shapeRateLocked(n, now)
	rate, burst = int64(netCtlRate), int64(netCtlBurst)
	if inForce > 0 {
		rate = max(1, min(rate, inForce/2))
		burst = min(burst, max(4*ctlBurst, rate))
	}
	return rate, burst
}

type registeredMsg struct {
	Type          string          `json:"type"`
	Node          string          `json:"node"`
	RosterVersion int64           `json:"rosterVersion"`
	Roster        json.RawMessage `json:"roster,omitempty"` // the relay's, when newer than the node's
}

// decodeControl reads a control message into v, matching member names exactly: encoding/json
// would also take `"TYPE"` or `"Node"` for `type` or `node`, and the protocol's names are
// case-sensitive (section 1). Duplicate names are refused here too.
func decodeControl(data []byte, v any) error {
	return jsonv2.Unmarshal(data, v)
}

// handleText handles a control message of wire bytes.
func (c *conn) handleText(data []byte, wire int) bool {
	c.charge(wire)
	var env struct {
		Type string `json:"type"`
		ID   any    `json:"id"`
	}
	// Every JSON document of the protocol is I-JSON (section 1): a repeated name or an escaped
	// lone surrogate, which encoding/json would resolve quietly, makes the message malformed.
	if _, err := link.ParseJSON(data); err != nil || decodeControl(data, &env) != nil || env.Type == "" {
		c.closeWith(closeBadRequest, "malformed message", false)
		return false
	}
	switch c.state {
	case stateHello:
		switch env.Type {
		case "register":
			return c.register(data)
		case "pair":
			return c.pair(data)
		}
		c.closeWith(closeBadRequest, "register or pair first", false)
		return false
	case statePairing:
		if env.Type == "pairEnd" {
			if ch, ok := c.channelOf(data); ok && ch == c.channel {
				c.s.endChannel(ch, true, false)
				return false
			}
		}
		c.closeWith(closeBadRequest, "only pair frames and pairEnd while pairing", false)
		return false
	}
	id, _ := env.ID.(string)
	switch env.Type {
	case "roster":
		c.pushRoster(data)
	case "usage":
		c.usageRequest(data)
	case "pairEnd":
		if ch, ok := c.channelOf(data); ok {
			c.s.chmu.Lock()
			mine := c.s.channels[ch.id] == ch && ch.primary == c
			c.s.chmu.Unlock()
			if mine {
				c.s.endChannel(ch, false, true)
			}
		}
	default:
		c.sendError("bad_request", "unknown message type "+strconv.Quote(env.Type), id)
	}
	return true
}

// register runs the checks of section 4.1, as section 13.8 adds to them, in order, closing on the
// first failure.
func (c *conn) register(data []byte) bool {
	s, now := c.s, time.Now()
	if !s.ipRegister.allow(c.ip, now) {
		c.sendError("rate_limited", "too many registrations from this address", "")
		c.closeWith(closeRateLimited, "rate limited", true)
		return false
	}
	fail := func(code int, reason string) bool {
		c.closeWith(code, reason, false)
		return false
	}

	// 1. Shape. The two fields of section 13.8, which older clients do not send, come together, and
	// only with them may the roster be left out.
	var m struct {
		Network *string         `json:"network"`
		Node    *string         `json:"node"`
		Ed25519 *string         `json:"ed25519"`
		Ts      json.RawMessage `json:"ts"`
		Sig     *string         `json:"sig"`
		Roster  json.RawMessage `json:"roster"`
		Key     json.RawMessage `json:"key"`
		SigPq   json.RawMessage `json:"sigPq"`
	}
	if decodeControl(data, &m) != nil || m.Network == nil || m.Node == nil || m.Ed25519 == nil || m.Sig == nil {
		return fail(closeBadRequest, "malformed register")
	}
	reg := &registration{challenge: c.challenge}
	var ok1, ok2, ok3, ok4 bool
	var err error
	reg.network, ok1 = link.ParseID(*m.Network)
	reg.node, ok2 = link.ParseID(*m.Node)
	pub, ok3 := link.DecodeKey(*m.Ed25519, ed25519.PublicKeySize)
	reg.pub = pub
	reg.sig, ok4 = link.DecodeKey(*m.Sig, ed25519.SignatureSize)
	reg.ts, err = strconv.ParseUint(string(m.Ts), 10, 63)
	if !ok1 || !ok2 || !ok3 || !ok4 || err != nil || !reg.readPQ(m.Key, m.SigPq) {
		return fail(closeBadRequest, "malformed register")
	}
	if withoutRoster := len(m.Roster) == 0; withoutRoster && reg.key == nil || !withoutRoster && m.Roster[0] != '{' {
		return fail(closeBadRequest, "malformed register")
	}
	// 2. The node id is derived from the key.
	if link.IDFromKey(reg.pub) != reg.node {
		return fail(closeAuth, "node id is not derived from the key")
	}
	// 3. The signature, over our origin and our challenge. sigPq waits until something depends on
	// it, so a client that is nobody's member causes no ML-DSA verification.
	reg.message = link.RegisterMessage(*m.Network, *m.Node, c.challenge[:], reg.ts, c.origin)
	if !link.VerifyEd25519(reg.pub, reg.message, reg.sig) {
		return fail(closeAuth, "bad signature")
	}
	// 4. The time.
	if d := now.UnixMilli() - int64(reg.ts); d > maxClockSkewMs || d < -maxClockSkewMs {
		return fail(closeAuth, "stale timestamp")
	}
	// 5. The roster, by section 3's rules; admit goes on with section 13's.
	if len(m.Roster) > 0 {
		r, err := link.ParsePresented(m.Roster)
		if err != nil {
			return fail(closeNotMember, "invalid roster")
		}
		if r.Network != reg.network {
			return fail(closeNotMember, "roster is for another network")
		}
		reg.roster = &presented{Presented: r}
	}
	c.hasKey = reg.key != nil
	return c.admit(reg, now)
}

// registration is a register message whose shape, signature and time hold.
type registration struct {
	network   link.ID
	node      link.ID
	pub       ed25519.PublicKey
	challenge [32]byte
	ts        uint64
	sig       []byte
	message   []byte     // what sig and sigPq are over
	key       []byte     // the node's ML-DSA key; nil, with sigPq, from an older client
	sigPq     []byte     // not verified until proof is asked for
	roster    *presented // nil when it registers without one (section 13.8)
	proof     verdict
}

// verdict is the outcome of an ML-DSA verification, made at most once.
type verdict uint8

const (
	unverified verdict = iota
	holds
	fails
)

func verdictOf(ok bool) verdict {
	if ok {
		return holds
	}
	return fails
}

// readPQ reads key and sigPq: both, or neither.
func (reg *registration) readPQ(key, sigPq json.RawMessage) bool {
	if key == nil && sigPq == nil {
		return true
	}
	var k, s *string
	if json.Unmarshal(key, &k) != nil || json.Unmarshal(sigPq, &s) != nil || k == nil || s == nil {
		return false
	}
	var ok1, ok2 bool
	reg.key, ok1 = link.DecodeKey(*k, link.MLDSAPublicBytes)
	reg.sigPq, ok2 = link.DecodeKey(*s, link.MLDSASignatureBytes)
	return ok1 && ok2
}

// listedBy reports whether r lists the node.
func (reg *registration) listedBy(r *link.Roster) bool {
	m := r.Member(reg.node)
	// A compact record (idle.go) holds ids only; an id is derived from its key, checked in step 2.
	return m != nil && (r.Raw == nil || bytes.Equal(m.Ed25519, reg.pub))
}

// proven is section 13.8's check after step 7: a node that r records must have sent the key r
// records, and signed with it. unverified means it turns on sigPq, which is not verified yet.
func (reg *registration) proven(r *link.Roster) verdict {
	d, recorded := r.RecordedPQ(reg.node)
	switch {
	case !recorded:
		return holds
	case reg.key == nil || link.PQDigestOf(reg.key) != d:
		return fails
	}
	return reg.proof
}

// presented is a roster handed to the relay, by a register or a push, and what its ML-DSA
// signature came to.
type presented struct {
	*link.Presented
	pq verdict
}

// setAside reports whether the pq rules refuse the roster, which is newer than held (nil: the
// relay has none): it is then never adopted. unverified means it turns on signaturePq, which is
// not verified yet.
func (p *presented) setAside(held *link.Roster) (aside bool, v verdict) {
	if p.Malformed() || held != nil && held.Moved != nil && (p.Moved == nil || p.Moved.NetworkKey != held.Moved.NetworkKey) {
		return true, holds
	}
	if p.Moved == nil {
		return false, holds
	}
	return p.pq == fails, p.pq
}

func (s *Server) verifyRoster(p *presented) {
	s.mldsaVerifications.Add(1)
	p.pq = verdictOf(p.CheckPQ() == nil)
}

func (s *Server) verifyProof(reg *registration) {
	s.mldsaVerifications.Add(1)
	reg.proof = verdictOf(link.VerifyMLDSA(reg.key, reg.message, reg.sigPq, link.ContextRegisterPQ))
}

// judgement is what the relay makes of a register against the roster it holds.
type judgement struct {
	effective *link.Roster // nil: the relay has none to go by
	adopt     bool         // effective is the presented roster, newer than the relay's
	aside     bool         // the presented roster is set aside
	restore   bool         // effective is the presented roster, which the relay's compact record was cut from
	member    bool         // effective lists the node
	proven    bool
	// An ML-DSA verification the judgement turns on, to be made before it is asked for again.
	verify func()
}

// judge goes through steps 5 to 7 of section 4.1 as section 13.8 has them, against held, the
// relay's roster (nil for none). It changes nothing and verifies no ML-DSA signature itself, so it
// may be called under the network's lock.
func (s *Server) judge(reg *registration, held *link.Roster) (j judgement) {
	switch p := reg.roster; {
	case p == nil:
		// Without a roster the relay's own is the effective one, if it holds it in full.
		if held == nil || held.Raw == nil {
			return j
		}
		j.effective = held
	case held == nil || p.Version > held.Version:
		aside, v := p.setAside(held)
		if v == unverified {
			j.verify = func() { s.verifyRoster(p) }
			return j
		}
		if j.aside = aside; aside {
			j.effective = held
		} else {
			j.effective, j.adopt = p.Roster, true
		}
	case p.Version == held.Version && held.Raw == nil && p.matches(held):
		if held.Moved != nil && p.pq == unverified {
			j.verify = func() { s.verifyRoster(p) }
			return j
		}
		if j.effective = held; held.Moved == nil || p.pq == holds {
			j.effective, j.restore = p.Roster, true
		}
	default:
		j.effective = held
	}
	if j.effective == nil {
		return j
	}
	if j.member = reg.listedBy(j.effective); !j.member {
		return j
	}
	v := reg.proven(j.effective)
	if v == unverified {
		j.verify = func() { s.verifyProof(reg) }
	}
	j.proven = v == holds
	return j
}

// admit settles the effective roster (the newer of the presented one and the relay's, but for one
// set aside; a newer presented roster replaces the relay's), checks membership against it, and
// the proof of a node it records, and admits. ML-DSA signatures are verified holding no lock:
// when the judgement turns on one it is made, and the whole judged again, since the relay's roster
// may have changed meanwhile. That is at most twice, for each is verified once.
func (c *conn) admit(reg *registration, now time.Time) bool {
	s := c.s
	id := reg.node
	refuse := func(j judgement) bool {
		switch {
		case j.effective == nil && j.aside:
			c.closeWith(closeAuth, "roster set aside", false)
		case j.effective == nil:
			c.closeWith(closeAuth, "no roster of the network here", false)
		case j.member:
			c.closeWith(closeAuth, "not proven to be the member recorded", false)
		case j.aside && reg.listedBy(reg.roster.Roster):
			c.closeWith(closeAuth, "listed only by a roster set aside", false)
		default:
			var f farewell
			if c.hasKey && reg.roster != nil && !j.adopt && !j.aside && reg.listedBy(reg.roster.Roster) {
				f = removedFarewell(j.effective)
			}
			c.closeTelling(closeNotMember, "not a member", f)
		}
		return false
	}

	sh := s.netShard(reg.network)
	var n *network
	var j judgement
	created := false
	for {
		sh.mu.Lock()
		if n = sh.m[reg.network]; n != nil {
			n.mu.Lock()
			sh.mu.Unlock()
			if j = s.judge(reg, n.roster); j.verify == nil {
				break
			}
			n.mu.Unlock()
			j.verify()
			continue
		}
		if j = s.judge(reg, nil); j.verify != nil {
			sh.mu.Unlock()
			j.verify()
			continue
		}
		if !j.member {
			sh.mu.Unlock()
			return refuse(j)
		}
		if !s.ipNetworks.allow(c.ip, now) {
			sh.mu.Unlock()
			c.sendError("rate_limited", "too many new networks from this address", "")
			c.closeWith(closeRateLimited, "rate limited", true)
			return false
		}
		n = &network{id: reg.network, origin: c.originRef, roster: j.effective, members: map[link.ID]*conn{}, emptySince: s.mono()}
		sh.m[reg.network] = n
		created = true
		n.mu.Lock()
		sh.mu.Unlock()
		break
	}
	var evict []*conn
	var demoted *conn
	var sent json.RawMessage
	switch p := reg.roster; {
	case created:
	case j.adopt:
		evict, demoted = n.adoptLocked(j.effective, s.mono())
	case p == nil || p.Version < n.roster.Version:
		sent = n.roster.Raw // none from a compact record: the member learns it from its peers
	case j.restore:
		n.roster = j.effective
	}
	admitted := j.member && j.proven
	var old *conn
	if admitted {
		old = n.members[id]
		n.members[id] = c
		c.network, c.id, c.state = n, id, stateRegistered
		// Queued before the connection is visible to senders, so it is the first thing sent,
		// and the network's shaping right after it (section 9).
		c.sendJSON(registeredMsg{Type: "registered", Node: id.String(), RosterVersion: n.roster.Version, Roster: sent})
		if !s.reshapeLocked(n, s.mono()) {
			c.sendJSON(shapingMsg{Type: "shaping", RateBps: n.rateNow, Slowed: n.slowed})
		}
		if n.slowed {
			s.watchSlowed(n)
		}
		if c.ipPending {
			s.ipConns.registered(c.ipc)
			c.ipPending = false
		}
	}
	s.syncIdleLocked(n, c.ip)
	n.mu.Unlock()
	closeEvicted(evict, j.effective)
	if demoted != nil {
		demoted.demote()
	}
	if !admitted {
		if created {
			s.trimIdle() // a network with nobody connected, like any other
		}
		return refuse(j)
	}

	c.nc.SetReadDeadline(time.Time{})
	c.origin = ""
	if old != nil && old != c {
		old.closeTelling(closeReplaced, "replaced by a newer connection", replacedFarewell(reg))
	}
	return true
}

// closeEvicted closes the connections of nodes that r, the effective roster now, no longer lists.
func closeEvicted(evict []*conn, r *link.Roster) {
	if len(evict) == 0 {
		return
	}
	f := removedFarewell(r)
	for _, e := range evict {
		e.closeTelling(closeNotMember, "not a member", f)
	}
}

// matches reports whether p, of the same version, says all that the compact record rec does: the
// same primary, member ids and ML-DSA digests. It takes the place of a moved one only if its
// signaturePq verifies too: the rest of it, its relay above all, is in no record.
func (p *presented) matches(rec *link.Roster) bool {
	return !p.Malformed() && p.Primary == rec.Primary && sameMembers(p.Roster, rec) && p.Moved.Same(rec.Moved)
}

// sameMembers reports whether a and b list the same member ids (both are sorted by id).
func sameMembers(a, b *link.Roster) bool {
	if len(a.Members) != len(b.Members) {
		return false
	}
	for i := range a.Members {
		if a.Members[i].ID != b.Members[i].ID {
			return false
		}
	}
	return true
}

// adoptLocked installs a newer roster and returns the connections of nodes it dropped, and
// the former primary's connection when the roster names another member primary: that one
// stays, demoted in place (section 4.2).
func (n *network) adoptLocked(r *link.Roster, now int64) (evict []*conn, demoted *conn) {
	if r.Primary != n.roster.Primary && r.Member(n.roster.Primary) != nil {
		demoted = n.members[n.roster.Primary]
	}
	n.roster = r
	for id, mc := range n.members {
		if r.Member(id) == nil {
			delete(n.members, id)
			evict = append(evict, mc)
		}
	}
	if len(n.members) == 0 {
		n.emptySince = now
	}
	return evict, demoted
}

// demote makes the former primary's connection an ordinary member connection when a newer roster names another primary
// (section 4.2): it is not closed, and stays registered; the pairing channels it held end as
// when a primary leaves, with pairEnd to both sides.
func (c *conn) demote() {
	s := c.s
	s.chmu.Lock()
	var owned []*channel
	for _, ch := range c.pairs {
		owned = append(owned, ch)
	}
	s.chmu.Unlock()
	for _, ch := range owned {
		s.endChannel(ch, true, true)
	}
}

// pushRoster is section 4.2: from any member, valid and newer. The roster is signed with the
// network key, so whoever delivers it, a holder of the network seed signed it.
func (c *conn) pushRoster(data []byte) {
	var m struct {
		Roster json.RawMessage `json:"roster"`
	}
	if decodeControl(data, &m) != nil || len(m.Roster) == 0 {
		c.sendError("bad_request", "roster missing", "")
		return
	}
	r, err := link.ParsePresented(m.Roster)
	if err != nil {
		c.sendError("bad_request", err.Error(), "")
		return
	}
	s, n := c.s, c.network
	if r.Network != n.id {
		c.sendError("bad_request", "roster is for another network", "")
		return
	}
	p := &presented{Presented: r}
	for {
		n.mu.Lock()
		if p.Version <= n.roster.Version {
			older := p.Version < n.roster.Version
			n.mu.Unlock()
			if older {
				c.sendError("bad_request", "roster is older than the relay's", "")
			}
			return
		}
		aside, v := p.setAside(n.roster)
		if v == unverified {
			// Verified holding no lock, and judged again: the relay's roster may have changed.
			n.mu.Unlock()
			s.verifyRoster(p)
			continue
		}
		if aside {
			n.mu.Unlock()
			c.sendError("bad_request", "roster set aside: it is not signed as this network's are", "")
			return
		}
		break
	}
	evict, demoted := n.adoptLocked(p.Roster, s.mono())
	s.syncIdleLocked(n, c.ip)
	n.mu.Unlock()
	closeEvicted(evict, p.Roster)
	if demoted != nil {
		demoted.demote()
	}
}

// handleBinary handles a routed frame of wire bytes; p has headroom in front of it.
func (c *conn) handleBinary(p []byte, wire int) bool {
	f := p[headroom:]
	if len(f) < frameHeader || f[0] != frameVersion {
		c.closeWith(closeBadRequest, "malformed frame", false)
		return false
	}
	var peer link.ID
	copy(peer[:], f[2:frameHeader])
	switch c.state {
	case statePairing:
		if f[1] != typePair || peer != c.channel.id {
			c.closeWith(closeBadRequest, "only pair frames on the channel while pairing", false)
			return false
		}
		if dst := c.channel.primary; dst.sendPair(p) {
			c.waitQueue(dst)
		}
		return true
	case stateRegistered:
		switch f[1] {
		case typeInit, typeResp, typeData, typeRefused, typeReset, typeControl:
			c.route(p, peer, wire)
			return true
		case typePair:
			// The primary's side of pairing is its network's traffic like any other.
			c.charge(wire)
			c.s.chmu.Lock()
			ch := c.s.channels[peer]
			c.s.chmu.Unlock()
			if ch == nil || ch.primary != c || !ch.newcomer.sendPair(p) {
				c.reply(ws.OpBinary, unreachable(peer))
				return true
			}
			c.waitQueue(ch.newcomer)
			return true
		}
	}
	c.closeWith(closeBadRequest, "unexpected frame", false)
	return false
}

// unreachable is the relay's answer for a peer that is not connected, headroom in front.
func unreachable(peer link.ID) []byte {
	p := make([]byte, headroom+frameHeader)
	f := p[headroom:]
	f[0], f[1] = frameVersion, typeUnreachable
	copy(f[2:], peer[:])
	return p
}

// route charges a frame to the sender's network, whether or not it can be delivered, and
// forwards it to a connected member of that network with the peer field rewritten to the
// sender (and control delivered as data), then holds the sender back for back-pressure.
func (c *conn) route(p []byte, peer link.ID, wire int) {
	f := p[headroom:]
	n, now := c.network, c.s.mono()
	n.mu.Lock()
	dst := n.members[peer]
	wait := c.s.chargeLocked(n, wire, now)
	n.mu.Unlock()
	c.holdFor(now, wait)
	copy(f[2:frameHeader], c.id[:])
	if f[1] == typeControl {
		f[1] = typeData
	}
	if dst == nil || !dst.sendBinary(p) {
		c.reply(ws.OpBinary, unreachable(peer))
		return
	}
	c.waitQueue(dst)
}

// chargeLocked counts size bytes against the network and returns how long its senders must
// wait for its bucket: its rate, or its trickle rate once the hourly quota is spent (the
// environment's, or its origin's from LINK_LIMITS_FILE). The charge that spends the quota
// tells the network's members.
func (s *Server) chargeLocked(n *network, size int, now int64) time.Duration {
	n.hour.add(uint64(size), now)
	s.reshapeLocked(n, now)
	return spend(&n.rateTAT, now, size, s.shapeRateLocked(n, now))
}

type shapingMsg struct {
	Type    string `json:"type"`
	RateBps int64  `json:"rateBps"`
	Slowed  bool   `json:"slowed"`
}

// shapingLocked is the network's shaping now: the rate in force (0: none), and whether it is
// the trickle rate, the quota spent.
func (s *Server) shapingLocked(n *network, now int64) (rate int64, slowed bool) {
	lim := s.limitsOf(n)
	if _, slowed = s.quotaLocked(n, now); slowed {
		return lim.TrickleBps, true
	}
	return lim.RateBps, false
}

// reshapeLocked compares the network's shaping with what its members were last told and,
// when it changed, tells every connected member (section 9); it reports whether it did. The
// notice is not charged, so sending it never changes what it says. It is queued under the
// network's lock, so members hear the changes in the order they happened.
func (s *Server) reshapeLocked(n *network, now int64) bool {
	rate, slowed := s.shapingLocked(n, now)
	if rate == n.rateNow && slowed == n.slowed {
		return false
	}
	if slowed && !n.slowed {
		n.slowedAt = now
	}
	n.rateNow, n.slowed = rate, slowed
	for _, mc := range n.members {
		mc.sendJSON(shapingMsg{Type: "shaping", RateBps: rate, Slowed: slowed})
	}
	if slowed {
		s.watchSlowed(n)
	}
	return true
}

// shapeRateLocked is the rate the relay holds the network's senders to: the rate in force,
// except the rate before for shapingGrace once the trickle begins.
func (s *Server) shapeRateLocked(n *network, now int64) int64 {
	if n.slowed && now-n.slowedAt < int64(shapingGrace) {
		return s.limitsOf(n).RateBps
	}
	return n.rateNow
}

// watchSlowed has the shaping loop look at a slowed network every second, so its members
// learn when the trickle lifts (its hour's charges age below the quota) without any traffic.
func (s *Server) watchSlowed(n *network) {
	s.slowMu.Lock()
	s.slowNets[n] = struct{}{}
	s.slowMu.Unlock()
}

// shapingLoop looks at every slowed network with a member connected once a second, and tells
// its members when the trickle has lifted. A network nobody is connected to is forgotten here;
// its next registration looks again.
func (s *Server) shapingLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var nets []*network
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		nets = nets[:0]
		s.slowMu.Lock()
		for n := range s.slowNets {
			nets = append(nets, n)
		}
		s.slowMu.Unlock()
		for _, n := range nets {
			n.mu.Lock()
			if len(n.members) > 0 {
				s.reshapeLocked(n, s.mono())
			}
			if !n.slowed || len(n.members) == 0 {
				// Under the network's lock (taken before slowMu, as watchSlowed does), so a
				// registration that slows it again cannot slip between.
				s.slowMu.Lock()
				delete(s.slowNets, n)
				s.slowMu.Unlock()
			}
			n.mu.Unlock()
		}
	}
}

// reshapeAll looks at every network's shaping, after the limits changed.
func (s *Server) reshapeAll() {
	now := s.mono()
	for i := range s.nets {
		sh := &s.nets[i]
		sh.mu.Lock()
		for _, n := range sh.m {
			n.mu.Lock()
			s.reshapeLocked(n, now)
			n.mu.Unlock()
		}
		sh.mu.Unlock()
	}
}

func (s *Server) quotaLocked(n *network, now int64) (used float64, slowed bool) {
	lim := s.limitsOf(n)
	q := lim.QuotaBytesHour
	if q <= 0 {
		return 0, false
	}
	used = float64(n.hour.total(now)) / float64(q)
	return used, used >= 1 && lim.TrickleBps > 0
}

type usageLimits struct {
	RateBps        int64 `json:"rateBps"`
	QuotaBytesHour int64 `json:"quotaBytesHour"`
	TrickleBps     int64 `json:"trickleBps"`
}

type usageNetwork struct {
	BytesHour   uint64      `json:"bytesHour"`
	Connections int         `json:"connections"`
	Limits      usageLimits `json:"limits"`
	QuotaUsed   float64     `json:"quotaUsed"`
	Slowed      bool        `json:"slowed"`
}

type usageMsg struct {
	Type    string       `json:"type"`
	ID      string       `json:"id"`
	Network usageNetwork `json:"network"`
}

// usageRequest is section 4.3: the primary's, within the network's ask budget, answered with
// the network's totals.
func (c *conn) usageRequest(data []byte) {
	var m struct {
		ID *string `json:"id"`
	}
	if decodeControl(data, &m) != nil || m.ID == nil {
		c.sendError("bad_request", "usage needs a string id", "")
		return
	}
	s, n, now := c.s, c.network, c.s.mono()
	n.mu.Lock()
	if n.roster.Primary != c.id {
		n.mu.Unlock()
		c.sendError("forbidden", "only the primary may ask for usage", *m.ID)
		return
	}
	if !allow(&n.usageTAT, now, int64(usageEvery), usageBurst*int64(usageEvery)) {
		n.mu.Unlock()
		c.sendError("rate_limited", "usage asked too often", *m.ID)
		return
	}
	used, slowed := s.quotaLocked(n, now)
	lim := s.limitsOf(n)
	resp := usageMsg{Type: "usage", ID: *m.ID, Network: usageNetwork{
		BytesHour: n.hour.total(now), Connections: len(n.members),
		Limits:    usageLimits{RateBps: lim.RateBps, QuotaBytesHour: lim.QuotaBytesHour, TrickleBps: lim.TrickleBps},
		QuotaUsed: used, Slowed: slowed,
	}}
	n.mu.Unlock()
	c.reply(ws.OpText, marshal(resp))
}
