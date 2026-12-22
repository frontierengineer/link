package link

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/flynn/noise"
)

// Pairing by a code of 25 characters (section 13.7): the code, its parameters in a link, an https
// address and a QR code, the pieces a message travels in, and the exchange as two state machines.
// No connection uses them yet, and nothing here is exported.
//
// No error here repeats a code, or what was read where one belongs.

const longCodeLength = 25

// generateLongCode returns a fresh code, canonical: 25 characters, 125 bits.
func generateLongCode() string {
	b := make([]byte, longCodeLength)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	// 256 is a multiple of 32, so b & 31 is uniform.
	for i := range b {
		b[i] = crockford[b[i]&31]
	}
	return string(b)
}

// normalizeLongCode is the canonical form of a code as typed; invalid when it is not one.
func normalizeLongCode(input string) (string, error) {
	code, err := canonicalCode(input, longCodeLength)
	if err != nil {
		return "", invalidError(err.Error())
	}
	return code, nil
}

// formatLongCode is the display form, XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.
func formatLongCode(code string) (string, error) {
	c, err := normalizeLongCode(code)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{c[:5], c[5:10], c[10:15], c[15:20], c[20:]}, "-"), nil
}

// Parameters, link, address, QR code.

const linkPrefix = "frontier://pair?"

var (
	paramsV2 = paramsForm{version: "2", codeLength: longCodeLength, quiet: true}
	// webHost is a web address that is a host alone, with its port if it has one: checked as text,
	// by no URL parser.
	webHost  = regexp.MustCompile(`^(?i)https://(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?`)
	webStart = regexp.MustCompile(`^(?i:https:)`)
)

func buildQuantumParams(p PairingLink) (string, error) {
	if !IsRelayURL(p.Relay) {
		return "", invalidError("pairing parameters: relay must be a ws:// or wss:// URL")
	}
	s, err := pairingParams(p, paramsV2)
	if err != nil {
		return "", invalidError("pairing parameters: " + err.Error())
	}
	return s, nil
}

func parseQuantumParams(params string) (PairingLink, error) {
	p, err := readPairingParams(params, "pairing parameters", "", paramsV2)
	if err != nil {
		return PairingLink{}, invalidError(err.Error())
	}
	if !IsRelayURL(p.Relay) {
		return PairingLink{}, invalidError("pairing parameters: relay must be a ws:// or wss:// URL")
	}
	return p, nil
}

// buildQuantumLink is the pairing link. It is also, character for character, what a QR code holds.
func buildQuantumLink(p PairingLink) (string, error) {
	s, err := buildQuantumParams(p)
	if err != nil {
		return "", err
	}
	return linkPrefix + s, nil
}

// buildQuantumAddress is the https form, for the address (https://<host>) the application itself
// is served from, and no other.
func buildQuantumAddress(address string, p PairingLink) (string, error) {
	host := webHost.FindString(address)
	if host == "" || address != host && address != host+"/" {
		return "", invalidError("pairing address: must be https://<host>")
	}
	s, err := buildQuantumParams(p)
	if err != nil {
		return "", err
	}
	return host + "/#" + s, nil
}

// readScanned reads what a person scanned, opened or pasted: the pairing link, the https form, or
// the parameters alone. An address is never opened.
func readScanned(text string) (PairingLink, error) {
	if params, ok := strings.CutPrefix(text, linkPrefix); ok {
		return parseQuantumParams(params)
	}
	if webStart.MatchString(text) {
		host := webHost.FindString(text)
		params, ok := strings.CutPrefix(text[len(host):], "/#")
		if host == "" || !ok {
			// In the path or the query the server would have seen the code.
			return PairingLink{}, invalidError("pairing address: the parameters must stand in the fragment, https://<host>/#...")
		}
		return parseQuantumParams(params)
	}
	return parseQuantumParams(text)
}

// Pieces.

const (
	// pieceBytes is the most a newcomer puts in one piece: a relay's 1024, less the frame's
	// header and the flags.
	pieceBytes = 1005
	pieceMore  = 0x01
)

// cutPieces is the bodies of the pair frames that carry message. The primary's go whole.
func cutPieces(message []byte, size int) [][]byte {
	var out [][]byte
	for part := range slices.Chunk(message, size) {
		out = append(out, append([]byte{pieceMore}, part...))
	}
	if len(out) > 0 {
		out[len(out)-1][0] = 0
	}
	return out
}

// pieceReader puts messages together again, within what a side takes.
type pieceReader struct {
	maxBytes, maxPieces int
	message             []byte
	pieces              int
}

func primaryPieces() *pieceReader  { return &pieceReader{maxBytes: 4096, maxPieces: 8} }
func newcomerPieces() *pieceReader { return &pieceReader{maxBytes: 66000, maxPieces: math.MaxInt} }

// take takes a pair frame's body: the whole message with its last piece, else nil. It fails when
// the body is malformed.
func (p *pieceReader) take(body []byte) ([]byte, error) {
	if len(body) < 2 || body[0] > pieceMore {
		return nil, pairingError("a malformed pairing piece")
	}
	more := int(body[0])
	p.message = append(p.message, body[1:]...)
	p.pieces++
	// Another piece is to come, of at least a byte.
	if len(p.message)+more > p.maxBytes || p.pieces > p.maxPieces-more {
		return nil, pairingError("a pairing message over the limit")
	}
	if more == 1 {
		return nil, nil
	}
	message := p.message
	p.message, p.pieces = nil, 0
	return message, nil
}

// The exchange.

const (
	pairP1Bytes = 1 + kemPublicBytes + 48
	pairP2Bytes = 1 + kemCiphertextBytes + 48
)

// pairingCodeOf is the code an exchange is under. rng is the X25519 ephemeral's, nil but for
// vectors.
type pairingCodeOf struct {
	network, code string
	codeID        []byte
	source        quantumSource
	rng           io.Reader
}

func quantumPairPrologue(network string, codeID, ek []byte) ([]byte, error) {
	if len(codeID) != codeIDLength {
		return nil, invalidError(fmt.Sprintf("a code id is %d bytes", codeIDLength))
	}
	b := appendLenStr(nil, "frontier-link/2/pair")
	b = append(appendLenStr(b, network), quantumSuite)
	return slices.Concat(b, codeID, ek), nil
}

func quantumPairPsk(secret []byte, code string, ek, ct []byte) ([]byte, error) {
	return hybridPsk("frontier-link/2/pair-psk", secret, ek, ct, code)
}

func (o *pairingCodeOf) noise(initiator bool, ek []byte) (*noise.HandshakeState, error) {
	prologue, err := quantumPairPrologue(o.network, o.codeID, ek)
	if err != nil {
		return nil, err
	}
	c := pskHandshake(noise.HandshakeNN)
	c.Initiator, c.Prologue, c.Random = initiator, prologue, o.rng
	return noise.NewHandshakeState(c)
}

// setPsk gives hs the pre-shared key, and erases secret.
func (o *pairingCodeOf) setPsk(hs *noise.HandshakeState, secret, ek, ct []byte) error {
	psk, err := quantumPairPsk(secret, o.code, ek, ct)
	clear(secret)
	if err != nil {
		return err
	}
	defer clear(psk)
	return hs.SetPresharedKey(psk)
}

// pairTransport is a side's two transport keys, once it has them.
type pairTransport struct{ send, recv *noise.CipherState }

func (t *pairTransport) openJSON(message []byte, what string) (map[string]any, error) {
	plain, err := t.recv.Decrypt(nil, nil, message)
	if err != nil {
		return nil, pairingError(what + " does not open")
	}
	m, err := jsonOf(plain)
	if err != nil {
		return nil, pairingError(what + " is not a JSON object")
	}
	return m, nil
}

// p3Body is what a newcomer sends of itself in P3.
type p3Body struct {
	Ed25519 string `json:"ed25519"`
	X25519  string `json:"x25519"`
	Pq      string `json:"pq"`
}

// quantumNewcomer is the newcomer: P1 and P3 out, P2 and P4 in. Whatever fails has ended it.
type quantumNewcomer struct {
	pairingCodeOf
	self  *quantumIdentity
	p1    []byte
	kem   *ephemeralKEM
	hs    *noise.HandshakeState
	trans *pairTransport
}

func newQuantumNewcomer(o pairingCodeOf, self *quantumIdentity) (*quantumNewcomer, error) {
	code, err := normalizeLongCode(o.code)
	if err != nil {
		return nil, err
	}
	o.code = code
	kem, err := o.source.kemKeyPair()
	if err != nil {
		return nil, err
	}
	hs, err := o.noise(true, kem.ek)
	if err != nil {
		return nil, err
	}
	noise1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	return &quantumNewcomer{pairingCodeOf: o, self: self, p1: slices.Concat([]byte{quantumSuite}, kem.ek, noise1), kem: kem, hs: hs}, nil
}

// onP2 takes P2 and returns P3. P2 opens only if the primary holds the code.
func (n *quantumNewcomer) onP2(p2 []byte) ([]byte, error) {
	kem := n.kem
	n.kem = nil
	if kem == nil {
		return nil, pairingError("P2 out of turn")
	}
	defer kem.erase()
	if len(p2) != pairP2Bytes || p2[0] != quantumSuite {
		return nil, pairingError("P2 is malformed")
	}
	ct := p2[1 : 1+kemCiphertextBytes]
	secret, err := kem.decapsulate(ct)
	if err != nil {
		return nil, pairingError("P2 is malformed")
	}
	if err := n.setPsk(n.hs, secret, kem.ek, ct); err != nil {
		return nil, pairingError(err.Error())
	}
	_, send, recv, err := n.hs.ReadMessage(nil, p2[1+kemCiphertextBytes:])
	if err != nil {
		return nil, pairingError("the primary did not prove the code")
	}
	n.trans = &pairTransport{send: send, recv: recv}
	member := MemberFromIdentity(n.self.Identity)
	body, err := json.Marshal(p3Body{Ed25519: member.Ed25519, X25519: member.X25519, Pq: n.self.pq})
	if err != nil {
		return nil, err
	}
	return send.Encrypt(nil, nil, body)
}

// onP4 takes P4: the roster, which is this node's anchor now. It fails roster-full when the
// network has no room.
func (n *quantumNewcomer) onP4(p4 []byte) (*Roster, error) {
	t := n.trans
	n.trans = nil
	if t == nil {
		return nil, pairingError("P4 out of turn")
	}
	m, err := t.openJSON(p4, "P4")
	if err != nil {
		return nil, err
	}
	if refused, ok := m["refused"]; ok {
		word, ok := refused.(string)
		switch {
		case !ok:
			return nil, pairingError("P4 is malformed")
		case word == string(CodeRosterFull):
			return nil, &Error{Code: CodeRosterFull, Message: "the network has no room for another member"}
		}
		return nil, pairingError("the primary refused: " + word)
	}
	r, err := rosterFromTree(m["roster"])
	if err == nil {
		err = r.quantumProblem()
	}
	if err != nil {
		return nil, pairingError("the primary sent an invalid roster: " + err.Error())
	}
	if r.Network != n.network {
		return nil, pairingError("the roster is for a different network")
	}
	if !r.moved() {
		return nil, pairingError("the roster is not moved")
	}
	want := MemberFromIdentity(n.self.Identity)
	if me := r.member(n.self.ID()); me == nil || me.Ed25519 != want.Ed25519 || me.X25519 != want.X25519 || me.pq() != n.self.pq {
		return nil, pairingError("the roster does not list this node with its keys")
	}
	return r, nil
}

// end drops what is left, for an exchange that ends early.
func (n *quantumNewcomer) end() {
	if n.kem != nil {
		n.kem.erase()
	}
	n.kem, n.trans, n.hs = nil, nil, nil
}

// quantumPrimary is the primary: P2 and P4 out, P1 and P3 in. Whatever fails in onP1 or onP3 with
// the code pairing is a failed attempt.
type quantumPrimary struct {
	pairingCodeOf
	started bool
	trans   *pairTransport
	paired  bool
}

func newQuantumPrimary(o pairingCodeOf) (*quantumPrimary, error) {
	code, err := normalizeLongCode(o.code)
	if err != nil {
		return nil, err
	}
	o.code = code
	return &quantumPrimary{pairingCodeOf: o}, nil
}

// onP1 takes P1 and returns P2.
func (p *quantumPrimary) onP1(p1 []byte) ([]byte, error) {
	if p.started {
		return nil, pairingError("P1 out of turn")
	}
	p.started = true
	malformed := pairingError("P1 is malformed")
	if len(p1) != pairP1Bytes || p1[0] != quantumSuite {
		return nil, malformed
	}
	ek := p1[1 : 1+kemPublicBytes]
	hs, err := p.noise(false, ek)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, p1[1+kemPublicBytes:]); err != nil {
		return nil, malformed
	}
	ct, secret, err := p.source.encapsulate(ek)
	if err != nil {
		return nil, malformed
	}
	if err := p.setPsk(hs, secret, ek, ct); err != nil {
		return nil, err
	}
	noise2, recv, send, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, malformed // its X25519 key is of low order
	}
	p.trans = &pairTransport{send: send, recv: recv}
	return slices.Concat([]byte{quantumSuite}, ct, noise2), nil
}

// onP3 takes P3: the newcomer's entry. It opens only if the newcomer holds the code.
func (p *quantumPrimary) onP3(p3 []byte) (RosterMember, error) {
	t := p.trans
	if t == nil || p.paired {
		return RosterMember{}, pairingError("P3 out of turn")
	}
	p.trans = nil
	m, err := t.openJSON(p3, "P3")
	if err != nil {
		return RosterMember{}, err
	}
	ed, err1 := b64uField(m["ed25519"], 32, "ed25519")
	x, err2 := b64uField(m["x25519"], 32, "x25519")
	pq, err3 := b64uField(m["pq"], 32, "pq")
	if err := errors.Join(err1, err2, err3); err != nil {
		return RosterMember{}, pairingError("P3 is malformed: " + err.Error())
	}
	p.trans, p.paired = t, true
	return RosterMember{ID: NodeIDFromEd25519(ed), Ed25519: b64u(ed), X25519: b64u(x)}.withPq(b64u(pq)), nil
}

// p4 is P4 with the roster that lists the newcomer.
func (p *quantumPrimary) p4(r *Roster) ([]byte, error) {
	return p.last(map[string]any{"roster": r.tree(true)})
}

// p4Full is P4 when the room went between the code's opening and P3: nobody is added, and the
// attempt is refunded.
func (p *quantumPrimary) p4Full() ([]byte, error) {
	return p.last(map[string]any{"refused": string(CodeRosterFull)})
}

func (p *quantumPrimary) last(message map[string]any) ([]byte, error) {
	t := p.trans
	if t == nil || !p.paired {
		return nil, pairingError("P4 before P3")
	}
	p.trans = nil
	b, err := canonicalize(message)
	if err != nil {
		return nil, err
	}
	return t.send.Encrypt(nil, nil, b)
}
