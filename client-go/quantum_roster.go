package link

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Moved rosters (section 13.3), as pure functions: what makes one valid, what a member accepts
// and starts on, and the next roster a primary signs. No connection uses them yet, and nothing
// here is exported.
//
// A roster is moved once it carries the network's ML-DSA key and signature beside the classical
// ones; a member is recorded in it once its entry lists the pq digest of its own ML-DSA key. The
// three fields are unknown to section 3, so a Roster keeps them where it keeps any such field.

const (
	fieldNetworkKeyPq = "networkKeyPq"
	fieldSignaturePq  = "signaturePq"
	fieldPq           = "pq"

	mldsaPublicBytes    = 1952
	mldsaSignatureBytes = 3309

	maxVersion = 1<<53 - 1
	// versionReach is how far above the anchor a stored version is still taken for an old build's.
	versionReach = 1 << 32
	// relayRoom is the room every roster keeps for a relay URL.
	relayRoom = 213
	// entryFullBytes is what one entry with no field but the protocol's adds to the full size.
	entryFullBytes = 198
	// filledInteger has 16 digits, and is exact as a double.
	filledInteger = 1_000_000_000_000_000
)

// codeWrongKey is section 13.5's error: an entry lists a key that is not the node's own.
const codeWrongKey ErrorCode = "wrong-key"

func wrongKeyError(msg string) *Error { return &Error{Code: codeWrongKey, Message: msg} }

// with is m with key set to v, or without it when v is nil; m itself is not changed.
func with(m map[string]any, key string, v any) map[string]any {
	c := maps.Clone(m)
	if v == nil {
		delete(c, key)
		return c
	}
	if c == nil {
		c = map[string]any{}
	}
	c[key] = v
	return c
}

func (m RosterMember) withPq(pq string) RosterMember {
	m.extra = with(m.extra, fieldPq, pq)
	return m
}

// pq is the digest the entry lists, "" for none. In an unmoved roster it means nothing.
func (m RosterMember) pq() string {
	s, _ := m.extra[fieldPq].(string)
	return s
}

func plainEntry(m RosterMember) RosterMember {
	return RosterMember{ID: m.ID, Ed25519: m.Ed25519, X25519: m.X25519}
}

func (r *Roster) moved() bool { _, ok := r.extra[fieldNetworkKeyPq]; return ok }

func (r *Roster) networkKeyPq() string {
	s, _ := r.extra[fieldNetworkKeyPq].(string)
	return s
}

// recordedPq is the pq digest a moved roster records for id, "" when it records none.
func (r *Roster) recordedPq(id string) string {
	if !r.moved() {
		return ""
	}
	if m := r.member(id); m != nil {
		return m.pq()
	}
	return ""
}

func (r *Roster) unrecorded() []string {
	var ids []string
	for _, m := range r.Members {
		if r.recordedPq(m.ID) == "" {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

// quantumSigningBytes are the bytes signaturePq signs: JCS of the roster without signature and
// signaturePq.
func (r *Roster) quantumSigningBytes() ([]byte, error) {
	t := r.tree(false)
	delete(t, fieldSignaturePq)
	return canonicalize(t)
}

// quantumProblem says why the roster is not valid to an implementation of section 13, or returns
// nil: section 3's rules, then for a roster with either pq field the pq rules. signature is
// verified first, so nobody without a roster the network key signed causes the second
// verification.
func (r *Roster) quantumProblem() error {
	if err := r.Problem(); err != nil {
		return err
	}
	keyField, hasKey := r.extra[fieldNetworkKeyPq]
	sigField, hasSig := r.extra[fieldSignaturePq]
	if !hasKey && !hasSig {
		return nil
	}
	key, err := b64uField(keyField, mldsaPublicBytes, fieldNetworkKeyPq)
	if err != nil {
		return err
	}
	sig, err := b64uField(sigField, mldsaSignatureBytes, fieldSignaturePq)
	if err != nil {
		return err
	}
	primaryRecorded := false
	for _, m := range r.Members {
		pq, ok := m.extra[fieldPq]
		if !ok {
			continue
		}
		if _, err := b64uField(pq, 32, "member pq"); err != nil {
			return err
		}
		primaryRecorded = primaryRecorded || m.ID == r.Primary
	}
	if !primaryRecorded {
		return errors.New("the primary has no pq")
	}
	signed, err := r.quantumSigningBytes()
	if err != nil {
		return err
	}
	if !verifyMLDSA(key, signed, sig, contextRoster) {
		return errors.New("signaturePq does not verify")
	}
	return nil
}

func b64uField(v any, n int, what string) ([]byte, error) {
	s, ok := v.(string)
	if !ok {
		return nil, errors.New(what + ": not a string")
	}
	return fromB64uLen(s, n, what)
}

func (r *Roster) validMoved() bool { return r != nil && r.moved() && r.quantumProblem() == nil }

// fullSize is the roster's full size (13.3): its JCS length counted with both pq fields,
// signature, and a pq in every entry, there or not; version and issuedAt at 16 digits; and relay
// at its own length or 213 bytes, whichever is more.
func (r *Roster) fullSize() (int, error) {
	f := r.Clone()
	f.Version, f.IssuedAt = filledInteger, filledInteger
	relay, err := appendJCSString(nil, r.Relay)
	if err != nil {
		return 0, err
	}
	if len(relay)-2 < relayRoom {
		f.Relay = strings.Repeat("A", relayRoom)
	}
	f.Signature = strings.Repeat("A", b64uEnc.EncodedLen(64))
	f.extra = with(f.extra, fieldNetworkKeyPq, strings.Repeat("A", b64uEnc.EncodedLen(mldsaPublicBytes)))
	f.extra = with(f.extra, fieldSignaturePq, strings.Repeat("A", b64uEnc.EncodedLen(mldsaSignatureBytes)))
	for i, m := range f.Members {
		f.Members[i] = m.withPq(strings.Repeat("A", b64uEnc.EncodedLen(32)))
	}
	return f.Size()
}

// fits is roster-full when the roster's full size is over the limit.
func (r *Roster) fits() error {
	size, err := r.fullSize()
	if err != nil {
		return invalidError(err.Error())
	}
	if size > MaxRosterBytes {
		return rosterFullError(size)
	}
	return nil
}

// overLimit is how many members must go before the network can move: 0 when it fits already.
// Counted for the roster the primary would sign, so of an unmoved one without the fields that are
// left out.
func (r *Roster) overLimit() (int, error) {
	size, err := r.carriedOver().fullSize()
	if err != nil || size <= MaxRosterBytes {
		return 0, err
	}
	return (size - MaxRosterBytes + entryFullBytes - 1) / entryFullBytes, nil
}

// ── Signing ──

// quantumSigner is what the primary signs with.
type quantumSigner struct {
	identity *quantumIdentity
	network  *quantumNetworkKey
	source   quantumSource // nil: hedged signatures
}

// hasRoom reports whether the network has room for one more member: without it a primary opens no
// pairing code (13.7).
func (r *Roster) hasRoom() (bool, error) {
	size, err := r.carriedOver().fullSize()
	return err == nil && size+entryFullBytes <= MaxRosterBytes, err
}

// carriedOver is what of r goes into the roster after it (13.3): of a moved one everything, its
// fields this document does not define included; of an unmoved one those section 3 defines and no
// more, for a classical key alone vouches for the rest.
func (r *Roster) carriedOver() *Roster {
	c := r.Clone()
	if r.moved() {
		return c
	}
	c.extra = nil
	for i, m := range c.Members {
		c.Members[i] = plainEntry(m)
	}
	return c
}

// signBody signs r with one key when it is unmoved, and with both when it has networkKeyPq:
// signaturePq first, and signature over it. What signatures r carries are replaced.
func signBody(r *Roster, network *quantumNetworkKey, source quantumSource) (*Roster, error) {
	if source == nil {
		source = randomSource{}
	}
	s := r.Clone()
	s.extra = with(s.extra, fieldSignaturePq, nil)
	if s.moved() {
		signed, err := s.quantumSigningBytes()
		if err != nil {
			return nil, invalidError(err.Error())
		}
		sig, err := source.sign(network.mldsa, signed, contextRoster)
		if err != nil {
			return nil, err
		}
		s.extra = with(s.extra, fieldSignaturePq, b64u(sig))
	}
	signed, err := s.SigningBytes()
	if err != nil {
		return nil, invalidError(err.Error())
	}
	s.Signature = b64u(network.Sign(signed))
	if size, err := s.Size(); err != nil {
		return nil, invalidError(err.Error())
	} else if size > MaxRosterBytes {
		return nil, rosterFullError(size)
	}
	if err := s.quantumProblem(); err != nil {
		return nil, invalidError("roster: " + err.Error())
	}
	return s, nil
}

func sortMembers(ms []RosterMember) {
	slices.SortFunc(ms, func(a, b RosterMember) int { return cmp.Compare(a.ID, b.ID) })
}

// countsAsForged reports whether a stored version counts as forged beside the anchor's: more than
// 2^32 above it, or 2^53 - 1 (13.6).
func countsAsForged(version, anchor int64) bool {
	return version >= maxVersion || version-anchor > versionReach
}

// versionToPass is the version the stored roster gives, for the next one to pass (13.6): 0 when it
// gives none, or one that counts as forged.
func versionToPass(stored *Roster, anchor int64) int64 {
	if stored == nil || stored.Version < 1 || countsAsForged(stored.Version, anchor) {
		return 0
	}
	return stored.Version
}

func versionAfter(a, b int64) (int64, error) {
	v := max(a, b)
	if v >= maxVersion {
		return 0, invalidError("no version can follow this roster")
	}
	return v + 1, nil
}

// signAs signs next, whose members and relay are set, as the roster after prev, by the rules
// every roster a new primary signs keeps (13.3). What prev may not hand on when it is unmoved, a pq
// in an entry above all, does not count in next either, but for the pq of a member joining now.
func signAs(s *quantumSigner, prev, next *Roster, joining string, above, now int64) (*Roster, error) {
	self := s.identity.ID()
	version, err := versionAfter(prev.Version, above)
	if err != nil {
		return nil, err
	}
	n := next.Clone()
	n.Version, n.IssuedAt, n.Primary = version, max(now, prev.IssuedAt), self
	n.extra = with(n.extra, fieldNetworkKeyPq, s.network.networkKeyPq)
	n.extra = with(n.extra, fieldSignaturePq, nil)
	if !prev.moved() {
		n.extra = map[string]any{fieldNetworkKeyPq: s.network.networkKeyPq}
		for i, m := range n.Members {
			if m.ID != joining {
				n.Members[i] = plainEntry(m)
			}
		}
	}
	sortMembers(n.Members)
	own := n.member(self)
	switch {
	case own == nil:
		return nil, invalidError("the primary is not a member of the roster")
	case own.pq() == "":
		*own = own.withPq(s.identity.pq)
	case own.pq() != s.identity.pq:
		return nil, wrongKeyError("this node's entry lists another ML-DSA key")
	}
	if !prev.moved() {
		// Too big to move until members are removed: signed as section 3 has it.
		if err := n.fits(); errors.Is(err, ErrRosterFull) {
			n.extra = nil
			for i, m := range n.Members {
				n.Members[i] = plainEntry(m)
			}
		} else if err != nil {
			return nil, err
		}
	}
	return signBody(n, s.network, s.source)
}

func (s *quantumSigner) check(prev *Roster) error {
	if err := prev.quantumProblem(); err != nil {
		return invalidError("the roster is not valid: " + err.Error())
	}
	if prev.NetworkKey != b64u(s.network.edPub) {
		return invalidError("the network seed does not derive the roster's networkKey")
	}
	if prev.moved() && prev.networkKeyPq() != s.network.networkKeyPq {
		return invalidError("the network seed does not derive the roster's networkKeyPq")
	}
	return nil
}

type changeKind int

const (
	changeAdd    changeKind = iota // a member paired or admitted, with its pq digest
	changeRemove                   // members revoked, resigned or expired, several at once if they go together (13.5.1)
	changeRecord                   // members that enrolled (13.5), several at once if they came together
	changeClaim                    // this node becomes the primary (section 3.1)
	changeMove                     // nothing but moving the network: what a primary does when it starts
)

type rosterChange struct {
	kind   changeKind
	member RosterMember      // changeAdd
	ids    []string          // changeRemove; changeClaim: revoked or resigned while it waited (13.6)
	record map[string]string // changeRecord: pq digest by id
}

// newEntry is the entry of a member that is added: its id, its two keys and its pq digest, and no
// more. Without the digest it is refused.
func newEntry(m RosterMember) (RosterMember, error) {
	if err := memberProblem(m); err != nil {
		return m, invalidError(err.Error())
	}
	if _, err := b64uField(m.extra[fieldPq], 32, "member pq"); err != nil {
		return m, invalidError(err.Error())
	}
	return plainEntry(m).withPq(m.pq()), nil
}

// leaveOut takes members out of a roster that self is to sign.
func (r *Roster) leaveOut(ids []string, self string) error {
	for _, id := range ids {
		if id == self {
			return invalidError("the primary does not remove itself")
		}
		if r.member(id) == nil {
			return invalidError(id + " is not a member")
		}
	}
	r.Members = slices.DeleteFunc(r.Members, func(m RosterMember) bool { return slices.Contains(ids, m.ID) })
	return nil
}

// quantumNext is the roster a primary signs after prev, or nil when the change leaves nothing to
// sign. above is a version the next one must also pass (13.6), or 0. It fails roster-full when an
// added member takes the full size past 65000 bytes, invalid for a change that cannot be made, and
// wrong-key when a member is recorded with another key.
func quantumNext(prev *Roster, c rosterChange, s *quantumSigner, now, above int64) (*Roster, error) {
	if err := s.check(prev); err != nil {
		return nil, err
	}
	self := s.identity.ID()
	if c.kind != changeClaim && prev.Primary != self {
		return nil, invalidError("this node is not the primary")
	}
	next := prev.Clone()
	joining := ""
	switch c.kind {
	case changeAdd:
		entry, err := newEntry(c.member)
		if err != nil {
			return nil, err
		}
		if prev.member(entry.ID) != nil {
			return nil, invalidError(entry.ID + " is a member already")
		}
		next = prev.carriedOver()
		next.Members = append(next.Members, entry)
		joining = entry.ID
		if err := next.fits(); err != nil {
			return nil, err
		}
	case changeRemove:
		if len(c.ids) == 0 {
			return nil, nil
		}
		if err := next.leaveOut(c.ids, self); err != nil {
			return nil, err
		}
	case changeRecord:
		if !prev.moved() {
			return nil, invalidError("nobody is recorded in a network that has not moved")
		}
		fresh := false
		for id, pq := range c.record {
			m := next.member(id)
			if m == nil {
				return nil, invalidError(id + " is not a member")
			}
			if _, err := fromB64uLen(pq, 32, "member pq"); err != nil {
				return nil, invalidError(err.Error())
			}
			switch m.pq() {
			case pq:
			case "":
				*m = m.withPq(pq)
				fresh = true
			default:
				return nil, wrongKeyError(id + " is recorded with another key")
			}
		}
		if !fresh {
			return nil, nil
		}
	case changeClaim, changeMove:
		if prev.member(self) == nil {
			return nil, invalidError("this node is not a member")
		}
		if prev.Primary != self {
			if err := next.leaveOut(c.ids, self); err != nil {
				return nil, err
			}
			break
		}
		if len(c.ids) > 0 {
			return nil, invalidError("this node is the primary already")
		}
		// Already the primary: all that can be left is moving the network.
		if prev.moved() {
			if prev.recordedPq(self) != s.identity.pq {
				return nil, wrongKeyError("this node's entry lists another ML-DSA key")
			}
			return nil, nil
		}
		if over, err := prev.overLimit(); err != nil || over > 0 {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("link: change %d", c.kind)
	}
	return signAs(s, prev, next, joining, above, now)
}

// createMoved is a network a new client creates: version 1, moved, every member recorded.
func createMoved(s *quantumSigner, relay string, now int64, members []RosterMember) (*Roster, error) {
	r := &Roster{UnsignedRoster: UnsignedRoster{
		Network:    s.network.ID(),
		Version:    1,
		IssuedAt:   now,
		Relay:      relay,
		NetworkKey: b64u(s.network.edPub),
		Primary:    s.identity.ID(),
		Members:    []RosterMember{MemberFromIdentity(s.identity.Identity).withPq(s.identity.pq)},
	}}
	r.extra = with(nil, fieldNetworkKeyPq, s.network.networkKeyPq)
	for _, m := range members {
		entry, err := newEntry(m)
		if err != nil {
			return nil, err
		}
		if r.member(entry.ID) != nil {
			return nil, invalidError("member " + entry.ID + " is listed twice")
		}
		r.Members = append(r.Members, entry)
	}
	sortMembers(r.Members)
	if err := r.fits(); err != nil {
		return nil, err
	}
	return signBody(r, s.network, s.source)
}

// placeQuantum places a network (sections 3.2 and 13.3): relay alone changes. A moved roster is
// signed with both keys, an unmoved one with one. A relay URL that takes the full size past 65000
// bytes is refused, roster-full, unless the network was above it before.
func placeQuantum(prev *Roster, networkSeed []byte, relay string, now int64, source quantumSource) (*Roster, error) {
	if err := prev.quantumProblem(); err != nil {
		return nil, invalidError("placeNetwork: the roster is not valid: " + err.Error())
	}
	if prev.IsPlaced() {
		return nil, invalidError("placeNetwork: the network is placed already")
	}
	if !IsRelayURL(relay) {
		return nil, invalidError("placeNetwork: relay must be a ws:// or wss:// URL")
	}
	next := prev.Clone()
	next.Relay = relay
	if err := next.fits(); err != nil && prev.fits() == nil {
		return nil, err
	}
	if !prev.moved() {
		return PlaceNetwork(prev, networkSeed, relay, now)
	}
	network, err := quantumNetworkKeyFromSeed(networkSeed)
	if err != nil {
		return nil, invalidError("placeNetwork: " + err.Error())
	}
	if b64u(network.edPub) != prev.NetworkKey || network.networkKeyPq != prev.networkKeyPq() {
		return nil, invalidError("placeNetwork: the network seed does not derive the roster's network keys")
	}
	if next.Version, err = versionAfter(prev.Version, 0); err != nil {
		return nil, err
	}
	next.IssuedAt = max(now, prev.IssuedAt)
	return signBody(next, network, source)
}

// ── Accepting and starting (13.3) ──

// pins is what a member judges a roster against.
type pins struct {
	networkKey string // the network key pinned at pairing
	version    int64  // the version held
	// anchor is the last moved roster accepted or signed, if any: its networkKeyPq is the second
	// pinned key.
	anchor *Roster
	// networkKeyPq is what the network seed derives, on a node that holds it; "" elsewhere.
	networkKeyPq string
}

// quantumAcceptance says why a member does not accept candidate, or returns nil. A moved roster
// that is accepted is the new anchor.
func quantumAcceptance(candidate *Roster, p pins) error {
	if err := candidate.quantumProblem(); err != nil {
		return err
	}
	if candidate.NetworkKey != p.networkKey {
		return errors.New("roster is signed by another network key")
	}
	if candidate.Version <= p.version {
		return errors.New("roster is not newer than the one held")
	}
	if p.anchor != nil && !candidate.moved() {
		return errors.New("roster is not moved, and this network is")
	}
	pinned := p.networkKeyPq
	if pinned == "" && p.anchor != nil {
		pinned = p.anchor.networkKeyPq()
	}
	if candidate.moved() && pinned != "" && candidate.networkKeyPq() != pinned {
		return errors.New("roster is signed by another ML-DSA network key")
	}
	return nil
}

// quantumStart is what a client starts on.
type quantumStart struct {
	roster      *Roster // nil when it has nothing it may believe (13.8)
	anchor      *Roster // its anchor from now on
	disbelieved bool    // the stored roster was passed over for the anchor
}

// startOn is what a client starts on, given its anchor and the roster stored beside it, either
// of them nil. networkKeyPq is what the network seed derives, on a node that holds it, and goes
// before the anchor's.
func startOn(stored, anchor *Roster, networkKeyPq string) (quantumStart, error) {
	if anchor != nil {
		if !anchor.validMoved() {
			return quantumStart{}, invalidError("the anchor is not a valid moved roster")
		}
		if stored != nil && anchor.Network != stored.Network || networkKeyPq != "" && anchor.networkKeyPq() != networkKeyPq {
			anchor = nil
		}
	}
	valid := stored != nil && stored.quantumProblem() == nil
	moved := valid && stored.moved()
	pinned := networkKeyPq
	if pinned == "" && anchor != nil {
		pinned = anchor.networkKeyPq()
	}
	foreign := moved && pinned != "" && stored.networkKeyPq() != pinned
	switch {
	case anchor == nil && (!valid || foreign):
		return quantumStart{}, nil
	case anchor == nil && moved:
		return quantumStart{roster: stored, anchor: stored}, nil
	case anchor == nil:
		return quantumStart{roster: stored}, nil
	case !moved || foreign:
		return quantumStart{roster: anchor, anchor: anchor, disbelieved: true}, nil
	case stored.Version > anchor.Version:
		return quantumStart{roster: stored, anchor: stored}, nil
	}
	return quantumStart{roster: anchor, anchor: anchor}, nil
}

// resignHolds reports whether a primary takes a resign that came inside from's own session, which
// must not be bare (sections 13.6, 13.8): the member signed it. Its ts is not judged, for two
// registered nodes may be 10 minutes apart.
func (r *Roster) resignHolds(from string, body []byte) bool {
	res, ok := parseResignation(body)
	if !ok || res.Node != from || from == r.Primary {
		return false
	}
	member := r.member(from)
	if member == nil {
		return false
	}
	pub, err := fromB64uLen(member.Ed25519, 32, "ed25519")
	return err == nil && verifyResignation(res, r.Network, pub)
}
