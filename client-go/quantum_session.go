package link

import (
	"crypto/mlkem"
	"encoding/binary"
	"io"
	"slices"

	"github.com/flynn/noise"
)

// The session handshake of section 13.4: Noise IK with an ephemeral ML-KEM exchange as its
// pre-shared key, and an ML-DSA signature on each message. No connection uses it yet, and nothing
// here is exported.
//
// Both sides are given what they judge by (the roster, the stamps, a budget) and say what came of
// a frame. Sending, budgets, timers and the stored stamps are the caller's.

const (
	kemPublicBytes     = mlkem.EncapsulationKeySize768
	kemCiphertextBytes = mlkem.CiphertextSize768

	noise1Bytes = 112
	noise2Bytes = 56

	quantumInitBytes = 5 + kemPublicBytes + noise1Bytes + mldsaPublicBytes + mldsaSignatureBytes
	quantumRespBytes = 9 + kemCiphertextBytes + noise2Bytes + mldsaPublicBytes + mldsaSignatureBytes
	// oldInitBytes is the body of section 7.1's handshake-init.
	oldInitBytes = 116

	// refusedUpdate is what a refused says to an old build on the roster: it must update (13.6).
	refusedUpdate = 2

	movedBit = 1 << 63
)

// versionField is the 64 bits that carry a roster's version in a handshake: the top one is set
// when it is moved.
func versionField(r *Roster) uint64 {
	v := uint64(r.Version)
	if r.moved() {
		v |= movedBit
	}
	return v
}

// readVersionField reads those 64 bits. No roster has a version past 2^53 - 1, so one that is
// claimed counts as that.
func readVersionField(v uint64) (version int64, moved bool) {
	return int64(min(v&^movedBit, maxVersion)), v&movedBit != 0
}

func quantumSessionPrologue(network, initiator, responder string, index uint32, ek []byte) ([]byte, error) {
	i, err := nodeIDToBytes(initiator)
	if err != nil {
		return nil, err
	}
	r, err := nodeIDToBytes(responder)
	if err != nil {
		return nil, err
	}
	b := appendLenStr(nil, "frontier-link/2/session")
	b = append(appendLenStr(b, network), quantumSuite)
	return slices.Concat(b, i[:], r[:], u32be(index), ek), nil
}

func sessionPsk(secret, ek, ct []byte) ([]byte, error) {
	return hybridPsk("frontier-link/2/session-psk", secret, ek, ct, "")
}

// opened is what an accepted message 1 or 2 says of the peer, and the session it makes.
type opened struct {
	peerIndex  uint32 // the index the peer gave the session
	send, recv *noise.CipherState
	hash       []byte // the handshake hash
	peerKey    []byte // the peer's ML-DSA public key, which its signature verified under
	version    int64
	moved      bool
}

// The initiator's failures, by the step of 13.4 that found them.
const (
	respMalformed    = 1 // the length, the suite, an index of 0
	respOther        = 2 // for another handshake, by its sender or by this side's index
	respWrongKey     = 3 // the key against the entry's pq
	respBadSignature = 4 // sig2
	respNotOpened    = 5 // the secret and noise2
	respOffRoster    = 6 // the roster
)

// quantumInitiator is one handshake this node began.
type quantumInitiator struct {
	body   []byte // the handshake-init frame's body
	peer   string
	index  uint32
	static string // the peer's X25519 key it used, b64u
	hs     *noise.HandshakeState
	m1     []byte
	kem    *ephemeralKEM
}

// beginQuantum starts a handshake with peer. index is this side's: random, and not 0. rng is the
// X25519 ephemeral's, nil but for vectors.
func beginQuantum(id *quantumIdentity, roster *Roster, peer string, index uint32, stamp uint64, source quantumSource, rng io.Reader) (*quantumInitiator, error) {
	member := roster.member(peer)
	if member == nil {
		return nil, invalidError(peer + " is not on the roster")
	}
	rs, err := member.x25519Of()
	if err != nil {
		return nil, invalidError(err.Error())
	}
	kem, err := source.kemKeyPair()
	if err != nil {
		return nil, err
	}
	prologue, err := quantumSessionPrologue(roster.Network, id.ID(), peer, index, kem.ek)
	if err != nil {
		return nil, invalidError(err.Error())
	}
	c := pskHandshake(noise.HandshakeIK)
	c.Initiator, c.Prologue, c.StaticKeypair, c.PeerStatic, c.Random = true, prologue, id.noiseKey(), rs, rng
	hs, err := noise.NewHandshakeState(c)
	if err != nil {
		return nil, err
	}
	noise1, _, _, err := hs.WriteMessage(nil, append(u64be(versionField(roster)), u64be(stamp)...))
	if err != nil {
		return nil, err
	}
	m1 := append(prologue, noise1...)
	sig1, err := source.sign(id.mldsa, m1, contextSessionInit)
	if err != nil {
		return nil, err
	}
	body := slices.Concat(u32be(index), []byte{quantumSuite}, kem.ek, noise1, id.mldsa.PublicKey().Bytes(), sig1)
	return &quantumInitiator{body: body, peer: peer, index: index, static: member.X25519, hs: hs, m1: m1, kem: kem}, nil
}

// onResp takes a handshake-resp that the relay says is from that id, judged by the roster held now:
// the session, or the step that stopped it. One that is malformed or for another handshake
// (respMalformed, respOther) is ignored: it does not show that it is about this one, which goes on
// and keeps its timeout. Any later failure ends the handshake.
func (h *quantumInitiator) onResp(from string, body []byte, roster *Roster) (*opened, int) {
	if h.kem == nil || from != h.peer {
		return nil, respOther
	}
	fail := func(step int) (*opened, int) {
		h.end()
		return nil, step
	}
	if len(body) != quantumRespBytes || body[8] != quantumSuite || binary.BigEndian.Uint32(body) == 0 {
		return nil, respMalformed
	}
	if binary.BigEndian.Uint32(body[4:]) != h.index {
		return nil, respOther
	}
	rest := slices.Clone(body[9:])
	ct, rest := rest[:kemCiphertextBytes], rest[kemCiphertextBytes:]
	noise2, rest := rest[:noise2Bytes], rest[noise2Bytes:]
	key, sig2 := rest[:mldsaPublicBytes:mldsaPublicBytes], rest[mldsaPublicBytes:]
	if pq := roster.recordedPq(h.peer); pq != "" && !hasDigest(key, pq) {
		return fail(respWrongKey)
	}
	if !verifyMLDSA(key, slices.Concat(h.m1, body[:4], ct, noise2), sig2, contextSessionResp) {
		return fail(respBadSignature)
	}
	ek := h.kem.ek
	secret, err := h.kem.decapsulate(ct)
	if err != nil {
		return fail(respNotOpened)
	}
	psk, err := sessionPsk(secret, ek, ct)
	clear(secret)
	if err != nil {
		return fail(respNotOpened)
	}
	err = h.hs.SetPresharedKey(psk)
	clear(psk)
	if err != nil {
		return fail(respNotOpened)
	}
	payload, send, recv, err := h.hs.ReadMessage(nil, noise2)
	if err != nil || len(payload) != 8 {
		return fail(respNotOpened)
	}
	if m := roster.member(h.peer); m == nil || m.X25519 != h.static {
		return fail(respOffRoster)
	}
	o := &opened{peerIndex: binary.BigEndian.Uint32(body), send: send, recv: recv, hash: h.hs.ChannelBinding(), peerKey: key}
	o.version, o.moved = readVersionField(binary.BigEndian.Uint64(payload))
	h.end()
	return o, 0
}

// end ends the handshake: its keys are dropped, and no resp is taken for it.
func (h *quantumInitiator) end() {
	if h.kem != nil {
		h.kem.erase()
	}
	h.kem, h.hs = nil, nil
}

// hasDigest reports whether pq is the pq digest of an ML-DSA public key.
func hasDigest(key []byte, pq string) bool {
	d := pqDigest(key)
	return b64u(d[:]) == pq
}

// responding is what the responder judges an init by.
type responding struct {
	identity *quantumIdentity
	roster   *Roster
	from     string // the id the relay named as the frame's sender
	// admit is step 2: it takes from the budgets of section 7.4, the failure budget looked at too,
	// and is false when one is spent.
	admit func() bool
	// The init must be stamped after stampFloor, the last stamp accepted or section 7.1's F if
	// later, and no later than stampCeiling, 10 minutes ahead of this side's wall clock.
	stampFloor, stampCeiling uint64
	// newIndex gives this side's index for the session: random, not 0 and not in use. Asked for
	// once the init is accepted.
	newIndex func() uint32
	source   quantumSource
	rng      io.Reader // the X25519 ephemeral's, nil but for vectors
}

// initOutcome is what came of an init. With session nil it was not accepted.
type initOutcome struct {
	session *opened
	body    []byte // the handshake-resp frame's body
	index   uint32
	stamp   uint64 // to store as the last accepted from this member

	step    int  // the step of 13.4 that stopped it
	refused byte // the reason of the refused that answers it; 0: it is dropped unanswered
	failed  bool // it is charged to the sender's failure budget
	hint    bool // it hints that a newer roster lists the sender (section 7.4)
}

// answerInit judges a handshake-init and, when it is accepted, answers it. An error is this side's
// own (its randomness or its keys), and says nothing about the init.
func answerInit(body []byte, r responding) (initOutcome, error) {
	member := r.roster.member(r.from)
	stop := func(step int, refused byte, hint bool) (initOutcome, error) {
		return initOutcome{step: step, refused: refused, failed: step >= 3 && member != nil, hint: hint}, nil
	}
	// 1. An old init is not read. Its sender is told what it can do about it.
	old := len(body) == oldInitBytes
	if !old && (len(body) != quantumInitBytes || body[4] != quantumSuite || binary.BigEndian.Uint32(body) == 0) {
		return stop(1, 0, false)
	}
	// 2.
	if !r.admit() {
		return stop(2, 0, member == nil)
	}
	if old && member != nil {
		return stop(1, refusedUpdate, false)
	}
	if old {
		return stop(1, refusedNotOnRoster, true)
	}
	peerIndex := binary.BigEndian.Uint32(body)
	rest := slices.Clone(body[5:])
	ek, rest := rest[:kemPublicBytes], rest[kemPublicBytes:]
	noise1, rest := rest[:noise1Bytes], rest[noise1Bytes:]
	key, sig1 := rest[:mldsaPublicBytes:mldsaPublicBytes], rest[mldsaPublicBytes:]
	// 3.
	prologue, err := quantumSessionPrologue(r.roster.Network, r.from, r.identity.ID(), peerIndex, ek)
	if err != nil {
		return initOutcome{}, err
	}
	c := pskHandshake(noise.HandshakeIK)
	c.Prologue, c.StaticKeypair, c.Random = prologue, r.identity.noiseKey(), r.rng
	hs, err := noise.NewHandshakeState(c)
	if err != nil {
		return initOutcome{}, err
	}
	payload, _, _, err := hs.ReadMessage(nil, noise1)
	if err != nil {
		return stop(3, 0, false)
	}
	var version int64
	var moved bool
	if len(payload) == 16 {
		version, moved = readVersionField(binary.BigEndian.Uint64(payload))
	}
	if member == nil {
		return stop(3, refusedNotOnRoster, version > r.roster.Version)
	}
	if !sameKey(member.X25519, hs.PeerStatic()) {
		return stop(3, refusedNotOnRoster, false)
	}
	// 4.
	if len(payload) != 16 {
		return stop(4, 0, false)
	}
	stamp := binary.BigEndian.Uint64(payload[8:])
	if stamp <= r.stampFloor || stamp > r.stampCeiling {
		return stop(4, 0, false)
	}
	// 5.
	if pq := r.roster.recordedPq(r.from); pq != "" && !hasDigest(key, pq) {
		return stop(5, 0, false)
	}
	// 6.
	m1 := append(prologue, noise1...)
	if !verifyMLDSA(key, m1, sig1, contextSessionInit) {
		return stop(6, 0, false)
	}
	// 7. The library checks the key as it encapsulates to it.
	ct, secret, err := r.source.encapsulate(ek)
	if err != nil {
		return stop(7, 0, false)
	}
	// 8.
	psk, err := sessionPsk(secret, ek, ct)
	clear(secret)
	if err != nil {
		return initOutcome{}, err
	}
	err = hs.SetPresharedKey(psk)
	clear(psk)
	if err != nil {
		return initOutcome{}, err
	}
	noise2, recv, send, err := hs.WriteMessage(nil, u64be(versionField(r.roster)))
	if err != nil {
		return initOutcome{}, err
	}
	index := r.newIndex()
	sig2, err := r.source.sign(r.identity.mldsa, slices.Concat(m1, u32be(index), ct, noise2), contextSessionResp)
	if err != nil {
		return initOutcome{}, err
	}
	return initOutcome{
		session: &opened{peerIndex: peerIndex, send: send, recv: recv, hash: hs.ChannelBinding(), peerKey: key, version: version, moved: moved},
		body:    slices.Concat(u32be(index), u32be(peerIndex), []byte{quantumSuite}, ct, noise2, r.identity.mldsa.PublicKey().Bytes(), sig2),
		index:   index,
		stamp:   stamp,
	}, nil
}
