package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"

	"github.com/frontierengineer/link/relay/internal/link"
)

// Quantum is the file's block for section 13 (quantum safety), as far as a relay has a part in
// it: group 11 of 13.11, and the keys and rosters it stands on.
type Quantum struct {
	About         []string              `json:"about"`
	Keys          []QuantumKey          `json:"keys"`
	Networks      []QuantumNetwork      `json:"networks"`
	Rosters       []QuantumRoster       `json:"rosters"`
	Registrations []QuantumRegistration `json:"registrations"`
	Relay         []RelayCase           `json:"relay"`
}

// QuantumKey is the ML-DSA key a node seed yields.
type QuantumKey struct {
	Seed   string `json:"seed"`
	NodeID string `json:"nodeId"`
	MLDSA  string `json:"mlDsa65"`
	PQ     string `json:"pq"`
}

// QuantumNetwork is the ML-DSA key a network seed yields.
type QuantumNetwork struct {
	Seed         string `json:"seed"`
	NetworkID    string `json:"networkId"`
	NetworkKeyPq string `json:"networkKeyPq"`
	PQDigest     string `json:"pqDigest"`
}

// QuantumRoster is a roster of network 0, or of network 1 where its name says so. Valid is section 3's verdict alone, ValidPq section
// 13.3's.
type QuantumRoster struct {
	Name           string          `json:"name"`
	Roster         json.RawMessage `json:"roster"`
	SigningInput   string          `json:"signingInput"`
	SigningInputPq string          `json:"signingInputPq,omitempty"`
	Valid          bool            `json:"valid"`
	ValidPq        bool            `json:"validPq"`
}

// QuantumRegistration is a register's signed bytes with both signatures over them.
type QuantumRegistration struct {
	Description string `json:"description"`
	Network     string `json:"network"`
	Node        string `json:"node"`
	Ed25519     string `json:"ed25519"`
	Key         string `json:"key"`
	Challenge   string `json:"challenge"`
	Ts          uint64 `json:"ts"`
	Origin      string `json:"origin"`
	Message     string `json:"message"`
	Sig         string `json:"sig"`
	SigPq       string `json:"sigPq"`
	ValidPq     bool   `json:"validPq"`
}

// RelayCase is one thing done to a relay that holds a roster, and all that comes of it.
type RelayCase struct {
	Name string `json:"name"`
	// Held is the roster the relay holds in full, "" for none, and Connected the members then
	// connected: as clients of section 13 ("new") or not ("old").
	Held      string            `json:"held,omitempty"`
	Connected map[string]string `json:"connected,omitempty"`
	// Compact: it holds the roster's compact record instead (section 9). Restored: afterwards it
	// holds the roster in full again.
	Compact  bool `json:"compact,omitempty"`
	Restored bool `json:"restored,omitempty"`
	// Push is a roster message from a connected member; without it the node registers.
	Push   bool   `json:"push,omitempty"`
	Node   int    `json:"node"`
	Roster string `json:"roster,omitempty"` // "" for a register without one
	// Proof is what the register has in key and sigPq.
	Proof string `json:"proof,omitempty"`

	Registered *RegisteredOutcome `json:"registered,omitempty"`
	Close      int                `json:"close,omitempty"`
	Told       string             `json:"told,omitempty"` // the roster sent before the close
	Error      string             `json:"error,omitempty"`
	// Closed are the connected members closed by it; every other one stays.
	Closed []ClosedOutcome `json:"closed,omitempty"`
	// After is the version of the roster the relay holds afterwards, 0 for none.
	After int64 `json:"after"`
}

// RegisteredOutcome is a registered message.
type RegisteredOutcome struct {
	RosterVersion int64  `json:"rosterVersion"`
	Roster        string `json:"roster,omitempty"`
}

// ClosedOutcome is a connection closed: its code, and what it was sent first.
type ClosedOutcome struct {
	Node     int    `json:"node"`
	Code     int    `json:"code"`
	Told     string `json:"told,omitempty"`
	Replaced bool   `json:"replaced,omitempty"` // a replaced message, with the new register's challenge, ts, sig and sigPq
}

// What a RelayCase's register has in key and sigPq.
const (
	ProofNone         = "none"
	ProofOwn          = "own"
	ProofOtherKey     = "another node's key and signature"
	ProofAltered      = "sigPq altered"
	ProofStale        = "sigPq over another challenge"
	ProofOtherContext = "sigPq under the roster context"
	ProofKeyAlone     = "key without sigPq"
	ProofSigAlone     = "sigPq without key"
	ProofShortKey     = "key a byte short"
	ProofShortSig     = "sigPq a byte short"
	ProofNullKey      = "key null"
)

// signPQ signs msg deterministically.
func signPQ(k *mldsa.PrivateKey, msg []byte, context string) []byte {
	sig, err := k.SignDeterministic(msg, &mldsa.Options{Context: context})
	if err != nil {
		panic(err)
	}
	return sig
}

func quantum(ks []*link.Keys, ns []*link.NetworkKeys) (*Quantum, error) {
	q := &Quantum{About: []string{
		"Section 13 of the protocol (quantum safety). ML-DSA-65 signatures here are deterministic; an implementation's own may be hedged.",
		"keys and networks: the ML-DSA key of each seed above, by index, and its pq digest.",
		"rosters: of network 0, or of network 1 where the name says so, in JCS form; signingInput is what signature covers and signingInputPq what signaturePq covers. valid is section 3's verdict alone (an old client's or relay's), validPq that of section 13.3.",
		"registrations: sig (Ed25519) and sigPq (ML-DSA, context frontier-link/2/register) over the same message.",
		"relay: a relay holds a roster in full (held), with members connected as clients of section 13 (new: their register had key and sigPq) or older ones (old). Then node, by index, registers with a roster (none where it is absent) and with key and sigPq as proof says, or pushes one. registered is the answer, with the roster the relay sends in it; close is the close code, told the roster sent in a roster message before it; error is the code of an error message. closed are the connected members closed by it, replaced marking a replaced message sent first, with the challenge, ts, sig and sigPq of the register that replaces it; every other member stays connected. after is the version of the roster the relay then holds, 0 for none. Where compact is true the relay holds the compact record of held (section 9) instead, and restored says whether it then holds the roster in full.",
	}}
	var pqs []*mldsa.PrivateKey
	for i, s := range seeds() {
		k, err := link.DeriveMLDSA(s)
		if err != nil {
			return nil, err
		}
		pqs = append(pqs, k)
		d := link.PQDigestOf(k.PublicKey().Bytes())
		q.Keys = append(q.Keys, QuantumKey{Seed: b64(s), NodeID: ks[i].ID.String(), MLDSA: b64(k.PublicKey().Bytes()), PQ: b64(d[:])})
	}
	var npqs []*mldsa.PrivateKey
	for i, s := range networkSeeds() {
		k, err := link.DeriveNetworkMLDSA(s)
		if err != nil {
			return nil, err
		}
		npqs = append(npqs, k)
		d := link.PQDigestOf(k.PublicKey().Bytes())
		q.Networks = append(q.Networks, QuantumNetwork{Seed: b64(s), NetworkID: ns[i].ID.String(), NetworkKeyPq: b64(k.PublicKey().Bytes()), PQDigest: b64(d[:])})
	}

	n0 := ns[0]
	const a, b, c, d = 0, 1, 2, 3
	pick := func(is ...int) (out []*link.Keys) {
		for _, i := range is {
			out = append(out, ks[i])
		}
		return out
	}
	object := func(version int64, members []int, recorded ...int) map[string]any {
		r := rosterObject(n0, version, ks[a], pick(members...)...)
		for _, mv := range r["members"].([]any) {
			m := mv.(map[string]any)
			for _, i := range recorded {
				if m["id"] == ks[i].ID.String() {
					m["pq"] = q.Keys[i].PQ
				}
			}
		}
		return r
	}
	add := func(name string, r map[string]any) error {
		input, err := link.SigningInput(r)
		if err != nil {
			return err
		}
		v := QuantumRoster{Name: name, SigningInput: b64(input), Roster: canonical(r)}
		p, err := link.ParsePresented(v.Roster)
		v.Valid = err == nil
		v.ValidPq = v.Valid && p.CheckPQ() == nil
		if _, ok := r["networkKeyPq"]; ok {
			pq, err := link.SigningInputPQ(r)
			if err != nil {
				return err
			}
			v.SigningInputPq = b64(pq)
		}
		q.Rosters = append(q.Rosters, v)
		return nil
	}
	moved := func(name string, r map[string]any, key *mldsa.PrivateKey, edit func(map[string]any)) error {
		if err := link.SignMovedRoster(r, n0, key); err != nil {
			return err
		}
		if edit != nil {
			edit(r)
			if err := link.SignRoster(r, n0.Ed25519); err != nil {
				return err
			}
		}
		return add(name, r)
	}
	unmoved := func(name string, r map[string]any) error {
		if err := link.SignRoster(r, n0.Ed25519); err != nil {
			return err
		}
		return add(name, r)
	}
	alter := func(field string) func(map[string]any) {
		return func(r map[string]any) {
			raw, _ := link.B64u.DecodeString(r[field].(string))
			raw[7] ^= 1
			r[field] = b64(raw)
		}
	}
	badSignature := object(6, []int{a, b, c}, a, b)
	if err := link.SignMovedRoster(badSignature, n0, npqs[0]); err != nil {
		return nil, err
	}
	alter("signature")(badSignature)
	abc, abcd := []int{a, b, c}, []int{a, b, c, d}
	badOlder := object(4, abcd, a, b)
	if err := link.SignMovedRoster(badOlder, n0, npqs[0]); err != nil {
		return nil, err
	}
	alter("signature")(badOlder)
	anotherPrimary := object(5, abc, a, b)
	anotherPrimary["primary"] = ks[b].ID.String()
	otherRelay := object(5, abc, a, b)
	otherRelay["relay"] = "wss://elsewhere.example/v1"
	foreign := object(4, abcd, a, b)
	foreign["network"], foreign["networkKey"] = ns[1].ID.String(), b64(ns[1].Ed25519Public)
	if err := link.SignMovedRoster(foreign, ns[1], npqs[1]); err != nil {
		return nil, err
	}
	for _, err := range []error{
		moved("moved 5", object(5, abc, a, b), npqs[0], nil),
		moved("moved 4, listing node 3", object(4, abcd, a, b), npqs[0], nil),
		moved("moved 6, node 2 removed", object(6, []int{a, b}, a, b), npqs[0], nil),
		moved("moved 6, node 1 removed", object(6, []int{a, c}, a), npqs[0], nil),
		moved("moved 6, node 2 recorded", object(6, abc, a, b, c), npqs[0], nil),
		unmoved("unmoved 4", object(4, abc)),
		unmoved("unmoved 6, node 3 added", object(6, abcd)),
		unmoved("unmoved 6, node 1 removed", object(6, []int{a, c})),
		moved("moved 6, another networkKeyPq, node 3 added", object(6, abcd, a, b, d), npqs[1], nil),
		moved("moved 6, signaturePq altered, node 3 added", object(6, abcd, a, b, d), npqs[0], alter("signaturePq")),
		moved("moved 6, networkKeyPq alone", object(6, abc, a, b), npqs[0], func(r map[string]any) { delete(r, "signaturePq") }),
		moved("moved 6, signaturePq alone", object(6, abc, a, b), npqs[0], func(r map[string]any) { delete(r, "networkKeyPq") }),
		moved("moved 6, the primary without a pq", object(6, abc, b), npqs[0], nil),
		add("moved 6, signature altered", badSignature),
		moved("moved 5, signaturePq altered", object(5, abc, a, b), npqs[0], alter("signaturePq")),
		moved("moved 5, another primary", anotherPrimary, npqs[0], nil),
		moved("moved 5, another relay, signaturePq by another key under the network's", otherRelay, npqs[1], func(r map[string]any) { r["networkKeyPq"] = q.Networks[0].NetworkKeyPq }),
		add("moved 4, listing node 3, signature altered", badOlder),
		add("moved 4, of network 1, listing node 3", foreign),
	} {
		if err != nil {
			return nil, err
		}
	}

	challenge := bytes.Repeat([]byte{0x3c}, 32)
	reg := func(desc string, node, signer int, context string, valid bool) {
		k, ts, origin := ks[node], uint64(1790000000000), "eu.frontierengineer.link"
		msg := link.RegisterMessage(n0.ID.String(), k.ID.String(), challenge, ts, origin)
		q.Registrations = append(q.Registrations, QuantumRegistration{
			Description: desc, Network: n0.ID.String(), Node: k.ID.String(), Ed25519: b64(k.Ed25519Public), Key: q.Keys[node].MLDSA,
			Challenge: b64(challenge), Ts: ts, Origin: origin, Message: b64(msg), Sig: b64(ed25519.Sign(k.Ed25519, msg)),
			SigPq: b64(signPQ(pqs[signer], msg, context)), ValidPq: valid,
		})
	}
	reg("a recorded member's", b, b, link.ContextRegisterPQ, true)
	reg("signed under the roster context", b, b, link.ContextRosterPQ, false)
	reg("signed by another node's ML-DSA key", b, c, link.ContextRegisterPQ, false)

	q.Relay = relayCases()
	return q, nil
}

func relayCases() []RelayCase {
	const (
		held    = "moved 5"
		older   = "moved 4, listing node 3"
		without = "moved 6, node 2 removed"
		revoked = "moved 6, node 1 removed"
	)
	at := func(v int64, roster string) *RegisteredOutcome {
		return &RegisteredOutcome{RosterVersion: v, Roster: roster}
	}
	both := map[string]string{"1": "new", "2": "new"}
	cases := []RelayCase{
		// Nothing held.
		{Name: "a first roster, moved, from a recorded member", Node: 0, Roster: held, Proof: ProofOwn, Registered: at(5, "")},
		{Name: "a first roster, moved, from a recorded member of an old build", Node: 0, Roster: held, Proof: ProofNone, Close: 4007},
		{Name: "a first roster, moved, from an unrecorded member of an old build", Node: 2, Roster: held, Proof: ProofNone, Registered: at(5, "")},
		{Name: "an unrecorded member's sigPq is not checked", Node: 2, Roster: held, Proof: ProofAltered, Registered: at(5, "")},
		{Name: "a first roster, unmoved, from an old build", Node: 1, Roster: "unmoved 4", Proof: ProofNone, Registered: at(4, "")},
		{Name: "a first roster, unmoved, from a new one", Node: 1, Roster: "unmoved 4", Proof: ProofOwn, Registered: at(4, "")},
		{Name: "a first roster that fails the pq rules, signaturePq altered", Node: 0, Roster: "moved 6, signaturePq altered, node 3 added", Proof: ProofOwn, Close: 4007},
		{Name: "a first roster that fails the pq rules, networkKeyPq alone", Node: 0, Roster: "moved 6, networkKeyPq alone", Proof: ProofOwn, Close: 4007},
		{Name: "a first roster that fails the pq rules, signaturePq alone", Node: 0, Roster: "moved 6, signaturePq alone", Proof: ProofOwn, Close: 4007},
		{Name: "a first roster that fails the pq rules, the primary without a pq", Node: 1, Roster: "moved 6, the primary without a pq", Proof: ProofOwn, Close: 4007},
		{Name: "a first roster that fails section 3", Node: 0, Roster: "moved 6, signature altered", Proof: ProofOwn, Close: 4008},
		{Name: "a first roster that does not list the node", Node: 3, Roster: held, Proof: ProofOwn, Close: 4008},
		{Name: "without a roster, where the relay has none", Node: 1, Proof: ProofOwn, Close: 4007},

		// Shape.
		{Name: "without a roster and without key and sigPq", Held: held, Node: 1, Proof: ProofNone, Close: 4000},
		{Name: "key without sigPq", Held: held, Node: 1, Roster: held, Proof: ProofKeyAlone, Close: 4000},
		{Name: "sigPq without key", Held: held, Node: 1, Roster: held, Proof: ProofSigAlone, Close: 4000},
		{Name: "key a byte short", Held: held, Node: 1, Roster: held, Proof: ProofShortKey, Close: 4000},
		{Name: "sigPq a byte short", Held: held, Node: 1, Roster: held, Proof: ProofShortSig, Close: 4000},
		{Name: "key null", Held: held, Node: 1, Roster: held, Proof: ProofNullKey, Close: 4000},
		{Name: "key without sigPq, and no roster", Held: held, Node: 1, Proof: ProofKeyAlone, Close: 4000},

		// The proof of a recorded member.
		{Name: "a recorded member, with its proof", Held: held, Node: 1, Roster: held, Proof: ProofOwn, Registered: at(5, "")},
		{Name: "a recorded member, without key and sigPq, is not let in, and replaces nobody", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofNone, Close: 4007},
		{Name: "a recorded member, with another node's key", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofOtherKey, Close: 4007},
		{Name: "a recorded member, sigPq altered", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofAltered, Close: 4007},
		{Name: "a recorded member, sigPq replayed from another connection", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofStale, Close: 4007},
		{Name: "a recorded member, sigPq under another context", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofOtherContext, Close: 4007},
		{Name: "a recorded member of an old build, holding the roster before the move", Held: held, Node: 1, Roster: "unmoved 4", Proof: ProofNone, Close: 4007},
		{Name: "a recorded member, holding the roster before the move", Held: held, Node: 1, Roster: "unmoved 4", Proof: ProofOwn, Registered: at(5, held)},
		{Name: "an unrecorded member of an old build, holding the roster before the move", Held: held, Node: 2, Roster: "unmoved 4", Proof: ProofNone, Registered: at(5, held)},
		{Name: "a newer roster that records the node, which cannot prove it", Held: held, Node: 2, Roster: "moved 6, node 2 recorded", Proof: ProofNone, Close: 4007},
		{Name: "a newer roster that records the node, with its proof", Held: held, Node: 2, Roster: "moved 6, node 2 recorded", Proof: ProofOwn, Registered: at(6, "")},

		// Rosters set aside: they admit nobody, and close nobody.
		{Name: "a newer roster, unmoved, from the primary: set aside", Held: held, Connected: both, Node: 0, Roster: "unmoved 6, node 1 removed", Proof: ProofOwn, Registered: at(5, "")},
		{Name: "a newer roster, unmoved, from an old build of the primary", Held: held, Connected: both, Node: 0, Roster: "unmoved 6, node 1 removed", Proof: ProofNone, Close: 4007},
		{Name: "a newer roster, unmoved, from the node it adds", Held: held, Connected: both, Node: 3, Roster: "unmoved 6, node 3 added", Proof: ProofOwn, Close: 4007},
		{Name: "the same from an old build", Held: held, Connected: both, Node: 3, Roster: "unmoved 6, node 3 added", Proof: ProofNone, Close: 4007},
		{Name: "a newer roster with another networkKeyPq, from the node it adds", Held: held, Connected: both, Node: 3, Roster: "moved 6, another networkKeyPq, node 3 added", Proof: ProofOwn, Close: 4007},
		{Name: "a newer roster with another networkKeyPq, from a member", Held: held, Connected: both, Node: 0, Roster: "moved 6, another networkKeyPq, node 3 added", Proof: ProofOwn, Registered: at(5, "")},
		{Name: "a newer roster whose signaturePq does not verify, from the node it adds", Held: held, Connected: both, Node: 3, Roster: "moved 6, signaturePq altered, node 3 added", Proof: ProofOwn, Close: 4007},
		{Name: "a newer roster whose signaturePq does not verify, from a member", Held: held, Connected: both, Node: 0, Roster: "moved 6, signaturePq altered, node 3 added", Proof: ProofOwn, Registered: at(5, "")},
		{Name: "a newer roster, set aside, from a node that neither lists", Held: held, Connected: both, Node: 3, Roster: "unmoved 6, node 1 removed", Proof: ProofOwn, Close: 4008},
		{Name: "a newer roster set aside in an unmoved network", Held: "unmoved 4", Connected: both, Node: 0, Roster: "moved 6, signaturePq altered, node 3 added", Proof: ProofOwn, Registered: at(4, "")},
		{Name: "a newer moved roster moves the network", Held: "unmoved 4", Node: 0, Roster: held, Proof: ProofOwn, Registered: at(5, "")},

		// Members told why they are closed.
		{Name: "a removed member, presenting an older roster, is sent the relay's", Held: without, Node: 2, Roster: held, Proof: ProofOwn, Close: 4008, Told: without},
		{Name: "a removed member of an old build is closed as before", Held: without, Node: 2, Roster: held, Proof: ProofNone, Close: 4008},
		{Name: "a node only an older roster lists", Held: held, Node: 3, Roster: older, Proof: ProofOwn, Close: 4008, Told: held},
		{Name: "a newer roster removes a connected member", Held: held, Connected: both, Node: 0, Roster: without, Proof: ProofOwn, Registered: at(6, ""), Closed: []ClosedOutcome{{Node: 2, Code: 4008, Told: without}}},
		{Name: "a newer roster removes a connected member of an old build", Held: held, Connected: map[string]string{"1": "new", "2": "old"}, Node: 0, Roster: without, Proof: ProofOwn, Registered: at(6, ""), Closed: []ClosedOutcome{{Node: 2, Code: 4008}}},
		{Name: "a new connection replaces the former one, which is sent the proof", Held: held, Connected: both, Node: 1, Roster: held, Proof: ProofOwn, Registered: at(5, ""), Closed: []ClosedOutcome{{Node: 1, Code: 4005, Replaced: true}}},
		{Name: "a new connection of an old build replaces the former one, of a new one", Held: held, Connected: both, Node: 2, Roster: held, Proof: ProofNone, Registered: at(5, ""), Closed: []ClosedOutcome{{Node: 2, Code: 4005}}},
		{Name: "a new connection replaces the former one, of an old build", Held: held, Connected: map[string]string{"2": "old"}, Node: 2, Roster: held, Proof: ProofOwn, Registered: at(5, ""), Closed: []ClosedOutcome{{Node: 2, Code: 4005}}},

		// Without a roster.
		{Name: "without a roster: the relay's is the answer", Held: held, Node: 1, Proof: ProofOwn, Registered: at(5, held)},
		{Name: "without a roster, an unrecorded member", Held: held, Node: 2, Proof: ProofOwn, Registered: at(5, held)},
		{Name: "without a roster, in an unmoved network", Held: "unmoved 4", Node: 1, Proof: ProofOwn, Registered: at(4, "unmoved 4")},
		{Name: "without a roster, sigPq altered", Held: held, Node: 1, Proof: ProofAltered, Close: 4007},
		{Name: "without a roster, a node the relay's does not list is sent none", Held: held, Node: 3, Proof: ProofOwn, Close: 4008},

		// Whoever shows a roster that proves nothing is told nothing.
		{Name: "a member the relay's roster has removed, presenting an invalid one, is sent none", Held: held, Node: 3, Roster: "moved 4, listing node 3, signature altered", Proof: ProofOwn, Close: 4008},
		{Name: "a member the relay's roster has removed, presenting another network's, is sent none", Held: held, Node: 3, Roster: "moved 4, of network 1, listing node 3", Proof: ProofOwn, Close: 4008},

		// A compact record, restored by the roster it was cut from and by no other of its version.
		{Name: "a compact record, restored by its own roster", Held: held, Compact: true, Node: 2, Roster: held, Proof: ProofNone, Registered: at(5, ""), Restored: true},
		{Name: "a compact record of an unmoved roster, restored by its own", Held: "unmoved 4", Compact: true, Node: 2, Roster: "unmoved 4", Proof: ProofNone, Registered: at(4, ""), Restored: true},
		{Name: "a compact record, not restored where signaturePq does not verify", Held: held, Compact: true, Node: 2, Roster: "moved 5, signaturePq altered", Proof: ProofNone, Registered: at(5, "")},
		{Name: "a compact record, not restored by one with another relay that the network's ML-DSA key did not sign", Held: held, Compact: true, Node: 2, Roster: "moved 5, another relay, signaturePq by another key under the network's", Proof: ProofNone, Registered: at(5, "")},
		{Name: "a compact record, not restored by one with another primary", Held: held, Compact: true, Node: 2, Roster: "moved 5, another primary", Proof: ProofNone, Registered: at(5, "")},

		// Pushed.
		// To a relay these are one thing, a member the roster no longer lists: a recorded one, which
		// was revoked or resigned, or one never recorded, which may also have expired.
		{Name: "pushed: a recorded member revoked", Held: held, Connected: both, Push: true, Node: 2, Roster: revoked, Closed: []ClosedOutcome{{Node: 1, Code: 4008, Told: revoked}}},
		{Name: "pushed: a member that resigned", Held: held, Connected: both, Push: true, Node: 2, Roster: revoked, Closed: []ClosedOutcome{{Node: 1, Code: 4008, Told: revoked}}},
		{Name: "pushed: an unrecorded member expired", Held: held, Connected: both, Push: true, Node: 1, Roster: without, Closed: []ClosedOutcome{{Node: 2, Code: 4008, Told: without}}},
		{Name: "pushed: an unrecorded member expired, of an old build", Held: held, Connected: map[string]string{"1": "new", "2": "old"}, Push: true, Node: 1, Roster: without, Closed: []ClosedOutcome{{Node: 2, Code: 4008}}},
		{Name: "pushed: moved, over an unmoved one", Held: "unmoved 4", Connected: both, Push: true, Node: 1, Roster: held},
		{Name: "pushed: older", Held: held, Connected: both, Push: true, Node: 1, Roster: older, Error: "bad_request"},
	}
	for _, r := range []string{
		"unmoved 6, node 3 added", "moved 6, another networkKeyPq, node 3 added", "moved 6, signaturePq altered, node 3 added",
		"moved 6, networkKeyPq alone", "moved 6, signaturePq alone", "moved 6, the primary without a pq", "moved 6, signature altered",
	} {
		cases = append(cases, RelayCase{Name: "pushed, refused, closing nobody: " + r, Held: held, Connected: both, Push: true, Node: 1, Roster: r, Error: "bad_request"})
	}
	cases = append(cases, RelayCase{Name: "pushed, refused, though it removes a member: unmoved 6, node 1 removed", Held: held, Connected: both, Push: true, Node: 2, Roster: "unmoved 6, node 1 removed", Error: "bad_request"})

	versions := map[string]int64{"": 0, held: 5, older: 4, without: 6, revoked: 6, "unmoved 4": 4}
	for i := range cases {
		c := &cases[i]
		switch {
		case c.Registered != nil:
			c.After = c.Registered.RosterVersion
		case c.Push && c.Error == "":
			c.After = versions[c.Roster]
		default:
			c.After = versions[c.Held]
		}
		// A newer roster is the relay's from step 6 on, whatever then becomes of who brought it.
		switch c.Name {
		case "a first roster, moved, from a recorded member of an old build":
			c.After = 5
		case "a newer roster that records the node, which cannot prove it":
			c.After = 6
		}
	}
	return cases
}
