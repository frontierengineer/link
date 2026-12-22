package link

// Section 13's session handshake, enrolment and expiry, and pairing: groups 7, 9 and 10 of 13.11
// from spec/vectors/client.json, and what fresh randomness and a hostile peer add.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

// vectorEdit is how a case's bytes differ from the genuine ones.
type vectorEdit struct {
	Flip, At, Length *int
	Byte             byte
	Body             *string
}

func (e vectorEdit) apply(t *testing.T, genuine string) []byte {
	t.Helper()
	b := hx(t, genuine)
	switch {
	case e.Body != nil:
		return hx(t, *e.Body)
	case e.Flip != nil:
		b[*e.Flip] ^= 1
	case e.At != nil:
		b[*e.At] = e.Byte
	case e.Length != nil:
		n := make([]byte, *e.Length)
		copy(n, b)
		return n
	}
	return b
}

type exchangeVectors struct {
	Quantum struct {
		Sessions struct {
			Seeds      map[string]string
			Inputs     struct{ KemSeed, M, InitiatorEphemeral, ResponderEphemeral string }
			Handshakes []handshakeVector
			Inits      []struct {
				Name, Responder, Roster, From string
				Edit                          vectorEdit
				StampFloor, StampCeiling      uint64
				Stamp                         uint64
				Budget, Accepted              bool
				Step                          int
				Refused                       byte
				Failed, Hint                  bool
			}
			Resps []struct {
				Name, Roster, From string
				Handshake, Step    int
				Edit               vectorEdit
			}
			Versions []struct {
				Bits    string
				Version int64
				Moved   bool
			}
		}
		Enrolment struct {
			Seeds                         map[string]string
			Network, SignedBytes, Message string
			Cases                         []struct {
				Name, Roster, From, Outcome, Reason, ID, Pq string
				Text, Hex, Session                          *string
				Awaiting                                    bool
			}
			Told []struct {
				At         int64
				ID, Reason string
				Times      int
			}
			Own     []struct{ Roster, Seed, Record string }
			Retries []int64
		}
		Expiry struct {
			Cases []struct {
				Name, Roster string
				Stored       map[string]storedCount
				Steps        []struct {
					Every, Times                           int64
					Pause                                  bool
					Seen, Roster, Restart, Refused, Reason string
					Enrolled                               []string
					Counted, Shown                         map[string]int64
					Warnings                               []struct {
						ID, Refused string
						Left        int64
						Days        int
					}
					Expired []string
					Stores  int
				}
			}
		}
		Pairing struct {
			Display string
			Typed   []struct {
				Input string
				Code  *string
			}
			Exchange  pairingVector
			WrongCode string
			Refused   []struct {
				Message, Name string
				Edit          vectorEdit
			}
			P3Texts []struct {
				Name, Text, Error string
			}
			P4Texts []struct {
				Name, Text, Roster, Error string
			}
			P4Full  string
			Cuts    [][]int
			Reading []struct {
				Side, Name string
				Pieces     [][2]int
				Bytes      *int
			}
			Built []struct{ Network, Code, CodeID, Relay, Params, Link, Address, Web, Qr string }
			Reads []struct {
				Name, Text string
				Ok         bool
			}
			BadAddresses []string
			Room         []struct {
				Roster string
				Room   bool
			}
		}
	}
}

type handshakeVector struct {
	Name, Initiator, Responder, InitiatorRoster, ResponderRoster string
	Index, ResponderIndex                                        uint32
	Stamp                                                        uint64
	Ek, Dk, Ct, Secret, Prologue, Psk, M1, M2, Init, Resp        string
	HandshakeHash                                                string
	Keys                                                         struct{ ToResponder, ToInitiator string }
	First                                                        struct {
		ToResponder, ToInitiator struct{ Text, Ciphertext string }
	}
	InitiatorShows, ResponderShows struct {
		Version int64
		Moved   bool
	}
}

type pairingVector struct {
	Network, Code, CodeID, NewcomerSeed, KemSeed, M, NewcomerEphemeral, PrimaryEphemeral string
	Roster, Ek, Ct, Secret, Prologue, Psk, P1, P2, P3, P3Text, P4, HandshakeHash         string
	P1Pieces                                                                             []string
	Keys                                                                                 struct{ ToPrimary, ToNewcomer string }
}

func loadExchanges(t *testing.T) (*exchangeVectors, map[string]*Roster) {
	t.Helper()
	var v exchangeVectors
	loadJSON(t, "spec/vectors/client.json", &v)
	return &v, quantumRosters(t, loadQuantum(t))
}

func eqCipher(t *testing.T, what string, c *noise.CipherState, key string) {
	t.Helper()
	k := c.UnsafeKey()
	eqHex(t, what, k[:], key)
}

func (v *exchangeVectors) begin(t *testing.T, rosters map[string]*Roster, hs handshakeVector) *quantumInitiator {
	t.Helper()
	s := v.Quantum.Sessions
	i, err := beginQuantum(mustQuantum(t, s.Seeds[hs.Initiator]), rosters[hs.InitiatorRoster], mustQuantum(t, s.Seeds[hs.Responder]).ID(),
		hs.Index, hs.Stamp, fixedSource{hx(t, s.Inputs.KemSeed), hx(t, s.Inputs.M)}, &fixedReader{hx(t, s.Inputs.InitiatorEphemeral)})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// responding is a primary's, on the vectors' randomness, that takes the first handshake.
func (v *exchangeVectors) responding(t *testing.T, rosters map[string]*Roster) responding {
	t.Helper()
	s := v.Quantum.Sessions
	return responding{
		identity: mustQuantum(t, s.Seeds["primary"]), roster: rosters["moved, all recorded"], from: mustQuantum(t, s.Seeds["second"]).ID(),
		admit: func() bool { return true }, stampCeiling: math.MaxInt64, newIndex: func() uint32 { return s.Handshakes[0].ResponderIndex },
		source: fixedSource{hx(t, s.Inputs.KemSeed), hx(t, s.Inputs.M)}, rng: &fixedReader{hx(t, s.Inputs.ResponderEphemeral)},
	}
}

func TestQuantumHandshakes(t *testing.T) {
	v, rosters := loadExchanges(t)
	s := v.Quantum.Sessions
	if len(s.Handshakes) < 2 {
		t.Fatal("cases missing")
	}
	for _, hs := range s.Handshakes {
		t.Run(hs.Name, func(t *testing.T) {
			i := v.begin(t, rosters, hs)
			eqHex(t, "init", i.body, hs.Init)
			eqHex(t, "M1", i.m1, hs.M1)
			if len(i.body) != 6562 {
				t.Errorf("an init of %d bytes", len(i.body))
			}
			ini, res := mustQuantum(t, s.Seeds[hs.Initiator]), mustQuantum(t, s.Seeds[hs.Responder])
			ek, ct := hx(t, hs.Ek), hx(t, hs.Ct)
			prologue, err := quantumSessionPrologue(rosters[hs.ResponderRoster].Network, ini.ID(), res.ID(), hs.Index, ek)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "prologue", prologue, hs.Prologue)
			psk, err := sessionPsk(hx(t, hs.Secret), ek, ct)
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, "psk", psk, hs.Psk)

			r := v.responding(t, rosters)
			r.roster, r.from = rosters[hs.ResponderRoster], ini.ID()
			got, err := answerInit(i.body, r)
			if err != nil || got.session == nil {
				t.Fatalf("%+v, %v", got, err)
			}
			eqHex(t, "resp", got.body, hs.Resp)
			if len(got.body) != 6414 {
				t.Errorf("a resp of %d bytes", len(got.body))
			}
			o, step := i.onResp(res.ID(), got.body, rosters[hs.InitiatorRoster])
			if o == nil {
				t.Fatalf("the initiator refuses at %d", step)
			}
			a := got.session
			if got.index != hs.ResponderIndex || got.stamp != hs.Stamp || a.peerIndex != hs.Index || o.peerIndex != hs.ResponderIndex {
				t.Errorf("indices or stamp: %+v, %+v", got, o)
			}
			if a.version != hs.InitiatorShows.Version || a.moved != hs.InitiatorShows.Moved || o.version != hs.ResponderShows.Version || o.moved != hs.ResponderShows.Moved {
				t.Errorf("shown: %d %v, %d %v", a.version, a.moved, o.version, o.moved)
			}
			if !bytes.Equal(a.peerKey, ini.mldsa.PublicKey().Bytes()) || !bytes.Equal(o.peerKey, res.mldsa.PublicKey().Bytes()) {
				t.Error("another peer's ML-DSA key")
			}
			eqHex(t, "the responder's hash", a.hash, hs.HandshakeHash)
			eqHex(t, "the initiator's hash", o.hash, hs.HandshakeHash)
			for _, k := range []struct {
				send, recv *noise.CipherState
				key, text  string
				sealed     string
			}{
				{o.send, a.recv, hs.Keys.ToResponder, hs.First.ToResponder.Text, hs.First.ToResponder.Ciphertext},
				{a.send, o.recv, hs.Keys.ToInitiator, hs.First.ToInitiator.Text, hs.First.ToInitiator.Ciphertext},
			} {
				eqCipher(t, "sending key", k.send, k.key)
				eqCipher(t, "receiving key", k.recv, k.key)
				c, err := k.send.Encrypt(nil, nil, []byte(k.text))
				if err != nil {
					t.Fatal(err)
				}
				eqHex(t, "the first message", c, k.sealed)
				if p, err := k.recv.Decrypt(nil, nil, c); err != nil || string(p) != k.text {
					t.Errorf("opened: %q, %v", p, err)
				}
			}
		})
	}
	for _, c := range s.Versions {
		bits, err := strconv.ParseUint(c.Bits, 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		if version, moved := readVersionField(bits); version != c.Version || moved != c.Moved {
			t.Errorf("%s: %d %v", c.Bits, version, moved)
		}
	}
	if len(s.Versions) < 5 || versionField(rosters["unmoved"]) != 12 || versionField(rosters["moved, all recorded"]) != 1<<63|13 {
		t.Error("version fields")
	}
}

func TestQuantumInitOutcomes(t *testing.T) {
	v, rosters := loadExchanges(t)
	s := v.Quantum.Sessions
	if len(s.Inits) < 36 {
		t.Fatal("cases missing")
	}
	for _, c := range s.Inits {
		r := v.responding(t, rosters)
		indices := 0
		r.identity, r.roster, r.from = mustQuantum(t, s.Seeds[c.Responder]), rosters[c.Roster], c.From
		r.stampFloor, r.stampCeiling = c.StampFloor, c.StampCeiling
		r.admit = func() bool { return c.Budget }
		r.newIndex = func() uint32 { indices++; return 7 }
		got, err := answerInit(c.Edit.apply(t, s.Handshakes[0].Init), r)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if (got.session != nil) != c.Accepted || got.step != c.Step || got.refused != c.Refused || got.failed != c.Failed || got.hint != c.Hint || got.stamp != c.Stamp {
			t.Errorf("%s: %+v", c.Name, got)
		}
		if (indices == 1) != c.Accepted || (got.body != nil) != c.Accepted {
			t.Errorf("%s: %d indices, a body of %d bytes", c.Name, indices, len(got.body))
		}
	}
}

func TestQuantumRespOutcomes(t *testing.T) {
	v, rosters := loadExchanges(t)
	s := v.Quantum.Sessions
	if len(s.Resps) < 22 {
		t.Fatal("cases missing")
	}
	for _, c := range s.Resps {
		hs := s.Handshakes[c.Handshake]
		i := v.begin(t, rosters, hs)
		if o, step := i.onResp(c.From, c.Edit.apply(t, hs.Resp), rosters[c.Roster]); step != c.Step || (o != nil) != (c.Step == 0) {
			t.Errorf("%s: step %d", c.Name, step)
		}
		if o, _ := i.onResp(i.peer, hx(t, hs.Resp), rosters[c.Roster]); (o != nil) != (c.Step == respMalformed || c.Step == respOther) {
			t.Errorf("%s: then the genuine one: %v", c.Name, o != nil)
		}
	}
	ended := v.begin(t, rosters, s.Handshakes[0])
	ended.end()
	if o, _ := ended.onResp(ended.peer, hx(t, s.Handshakes[0].Resp), rosters["moved, all recorded"]); o != nil {
		t.Error("a resp taken after the end")
	}
}

func TestQuantumHandshakeFresh(t *testing.T) {
	v, rosters := loadExchanges(t)
	seeds := v.Quantum.Sessions.Seeds
	a, b := mustQuantum(t, seeds["second"]), mustQuantum(t, seeds["primary"])
	roster := rosters["moved, all recorded"]
	begin := func() *quantumInitiator {
		i, err := beginQuantum(a, roster, b.ID(), 5, 1, randomSource{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	i, again := begin(), begin()
	if bytes.Equal(i.body[5:1189], again.body[5:1189]) {
		t.Error("one ek for two handshakes")
	}
	r := v.responding(t, rosters)
	r.source, r.rng = randomSource{}, nil
	got, err := answerInit(i.body, r)
	if err != nil || got.session == nil {
		t.Fatalf("%+v, %v", got, err)
	}
	if o, _ := again.onResp(b.ID(), got.body, roster); o != nil {
		t.Error("a resp made for another init taken")
	}
	o, step := i.onResp(b.ID(), got.body, roster)
	if o == nil {
		t.Fatalf("refused at %d", step)
	}
	for _, way := range [][2]*noise.CipherState{{o.send, got.session.recv}, {got.session.send, o.recv}} {
		for _, text := range []string{"one", "two"} {
			c, err := way[0].Encrypt(nil, nil, []byte(text))
			if err != nil {
				t.Fatal(err)
			}
			if p, err := way[1].Decrypt(nil, nil, c); err != nil || string(p) != text {
				t.Errorf("%q, %v", p, err)
			}
		}
	}
	if _, err := beginQuantum(a, roster, mustQuantum(t, seeds["fourth"]).ID(), 5, 1, randomSource{}, nil); CodeOf(err) != CodeInvalid {
		t.Errorf("to a peer off the roster: %v", err)
	}
}

// noWork is a source that nothing may ask.
type noWork struct{ t *testing.T }

func (n noWork) kemKeyPair() (*ephemeralKEM, error) { n.t.Error("a key pair made"); return nil, io.EOF }
func (n noWork) encapsulate([]byte) (ct, secret []byte, err error) {
	n.t.Error("an encapsulation")
	return nil, nil, io.EOF
}
func (n noWork) sign(*mldsa.PrivateKey, []byte, string) ([]byte, error) {
	n.t.Error("a signature")
	return nil, io.EOF
}

func TestQuantumRefusedInitsCostLittle(t *testing.T) {
	v, rosters := loadExchanges(t)
	init := hx(t, v.Quantum.Sessions.Handshakes[0].Init)
	r := v.responding(t, rosters)
	r.source = noWork{t}
	r.admit = func() bool { t.Error("a malformed body spends a budget"); return true }
	if got, err := answerInit(init[1:], r); err != nil || got.step != 1 {
		t.Errorf("%+v, %v", got, err)
	}
	for _, edit := range []func(*responding){
		func(r *responding) { r.admit = func() bool { return false } },
		func(r *responding) { r.from = mustQuantum(t, v.Quantum.Sessions.Seeds["fourth"]).ID() },
		func(r *responding) { r.stampFloor = 1 << 62 },
	} {
		r := v.responding(t, rosters)
		r.source = noWork{t}
		edit(&r)
		if got, err := answerInit(init, r); err != nil || got.session != nil {
			t.Errorf("%+v, %v", got, err)
		}
	}
}

func TestQuantumEnrolment(t *testing.T) {
	v, rosters := loadExchanges(t)
	e := v.Quantum.Enrolment
	third := mustQuantum(t, e.Seeds["third"])
	eqHex(t, "signed bytes", enrolSigningBytes(e.Network, third.ID(), third.mldsa.PublicKey().Bytes()), e.SignedBytes)
	message, err := enrolMessage(third, e.Network, fixedSource{})
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "message", message, e.Message)
	if len(e.Cases) < 27 {
		t.Fatal("cases missing")
	}
	for _, c := range e.Cases {
		body := message[1:]
		if c.Text != nil {
			body = []byte(*c.Text)
		} else if c.Hex != nil {
			body = hx(t, *c.Hex)
		}
		var key []byte
		if c.Session != nil {
			key = mustQuantum(t, e.Seeds[*c.Session]).mldsa.PublicKey().Bytes()
		}
		got := rosters[c.Roster].judgeEnrolment(mustQuantum(t, e.Seeds[c.From]).ID(), body, key, c.Awaiting)
		if string(got.outcome) != c.Outcome || string(got.reason) != c.Reason || got.pq != c.Pq {
			t.Errorf("%s: %+v", c.Name, got)
		}
	}
	// Hedged, as a client makes it, and recorded in the next roster.
	message, err = enrolMessage(third, e.Network, randomSource{})
	if err != nil {
		t.Fatal(err)
	}
	roster := rosters["moved, one unrecorded"]
	got := roster.judgeEnrolment(third.ID(), message[1:], third.mldsa.PublicKey().Bytes(), false)
	if got.outcome != enrolTaken {
		t.Fatalf("%+v", got)
	}
	s := &quantumSigner{identity: mustQuantum(t, e.Seeds["primary"]), network: mustQuantumNetwork(t, loadQuantum(t).Quantum.NetworkKeys[0].NetworkSeed), source: randomSource{}}
	next, err := quantumNext(roster, rosterChange{kind: changeRecord, record: map[string]string{third.ID(): got.pq}}, s, 1790000000000, 0)
	if err != nil || next.ownRecord(third) != recordOwn {
		t.Errorf("recorded: %v, %v", next, err)
	}

	var log enrolRefusals
	for _, c := range e.Told {
		if times := log.add(c.ID, enrolRefusal(c.Reason), time.Duration(c.At)*time.Millisecond); times != c.Times {
			t.Errorf("a refusal at %d: told of %d, want %d", c.At, times, c.Times)
		}
	}
	first, last := e.Told[0], e.Told[len(e.Told)-1]
	if log.last(first.ID) != enrolNotNow {
		t.Errorf("the last refusal: %q", log.last(first.ID))
	}
	log.forget(first.ID)
	if log.last(first.ID) != "" || log.add(first.ID, enrolNotNow, time.Duration(last.At)*time.Millisecond) != 1 {
		t.Error("a member forgotten is remembered")
	}
	for _, c := range e.Own {
		if got := rosters[c.Roster].ownRecord(mustQuantum(t, c.Seed)); string(got) != c.Record {
			t.Errorf("%s: %s, want %s", c.Roster, got, c.Record)
		}
	}
	for i, ms := range e.Retries {
		if got := enrolRetry(i + 1); got.Milliseconds() != ms {
			t.Errorf("retry %d after %v", i+1, got)
		}
	}
	if len(e.Retries) < 12 || enrolRetry(100_000) != 10*time.Minute {
		t.Error("retries")
	}
}

func TestQuantumExpiry(t *testing.T) {
	v, rosters := loadExchanges(t)
	if len(v.Quantum.Expiry.Cases) < 12 {
		t.Fatal("cases missing")
	}
	for _, c := range v.Quantum.Expiry.Cases {
		t.Run(c.Name, func(t *testing.T) {
			clock := 1000 * time.Hour
			stored, held := c.Stored, rosters[c.Roster]
			refusals, enrolled := &enrolRefusals{}, []string(nil)
			e := beginExpiry(held, stored)
			var warnings []expiryWarning
			var expired []string
			stores := 0
			review := func() {
				due := e.review(refusals, enrolled)
				warnings = append(warnings, due.warnings...)
				expired = due.expired
				if due.store != nil {
					// Through JSON, as an application stores them.
					raw, err := json.Marshal(due.store)
					if err != nil {
						t.Fatal(err)
					}
					stored = nil
					if err := json.Unmarshal(raw, &stored); err != nil {
						t.Fatal(err)
					}
					stores++
				}
			}
			for i, step := range c.Steps {
				warnings, expired, stores = nil, nil, 0
				switch {
				case step.Pause:
					e.paused()
				case step.Seen != "":
					e.shown(step.Seen)
				case step.Roster != "":
					held = rosters[step.Roster]
					e.roster(held)
				case step.Refused != "":
					refusals.add(step.Refused, enrolRefusal(step.Reason), clock)
				case step.Enrolled != nil:
					enrolled = step.Enrolled
				case step.Restart != "":
					refusals, enrolled = &enrolRefusals{}, nil
					if step.Restart != "with the counts" {
						stored = nil
					}
					e = beginExpiry(held, stored)
				}
				for range step.Times {
					clock += time.Duration(step.Every) * time.Millisecond
					e.heard(clock)
					review()
				}
				if step.Times == 0 {
					review()
				}
				counted, shown := map[string]int64{}, map[string]int64{}
				for id, k := range e.counts {
					counted[id] = k.counted.Milliseconds()
					if k.shown != nil {
						shown[id] = k.shown.Milliseconds()
					}
				}
				if !maps.Equal(counted, step.Counted) || !maps.Equal(shown, step.Shown) {
					t.Errorf("step %d: counted %v, shown %v", i, counted, shown)
				}
				if !slices.Equal(expired, step.Expired) || stores != step.Stores || len(warnings) != len(step.Warnings) {
					t.Fatalf("step %d: expired %v, stored %d times, %d warnings", i, expired, stores, len(warnings))
				}
				for j, w := range warnings {
					if want := step.Warnings[j]; w.id != want.ID || w.left.Milliseconds() != want.Left || w.days != want.Days || string(w.refused) != want.Refused {
						t.Errorf("step %d, warning %d: %+v, want %+v", i, j, w, want)
					}
				}
			}
		})
	}
}

func (x *pairingVector) of(t *testing.T, code, ephemeral string) pairingCodeOf {
	t.Helper()
	id, err := fromB64u(x.CodeID)
	if err != nil {
		t.Fatal(err)
	}
	return pairingCodeOf{network: x.Network, code: code, codeID: id, source: fixedSource{hx(t, x.KemSeed), hx(t, x.M)}, rng: &fixedReader{hx(t, ephemeral)}}
}

func (x *pairingVector) newcomer(t *testing.T, code string) *quantumNewcomer {
	t.Helper()
	n, err := newQuantumNewcomer(x.of(t, code, x.NewcomerEphemeral), mustQuantum(t, x.NewcomerSeed))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (x *pairingVector) primary(t *testing.T, code string) *quantumPrimary {
	t.Helper()
	p, err := newQuantumPrimary(x.of(t, code, x.PrimaryEphemeral))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// sealFirst seals text as the first transport message under key.
func sealFirst(t *testing.T, key string, text []byte) []byte {
	t.Helper()
	a, err := chacha20poly1305.New(hx(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return a.Seal(nil, make([]byte, 12), text, nil)
}

func TestQuantumPairing(t *testing.T) {
	v, rosters := loadExchanges(t)
	x := &v.Quantum.Pairing.Exchange
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// The code as a person may type it.
	display, err := formatLongCode(x.Code)
	if err != nil || display != v.Quantum.Pairing.Display {
		t.Errorf("%s, %v", display, err)
	}
	typed := strings.NewReplacer("0", "o", "1", "l").Replace(strings.ToLower(display))
	a, b := x.newcomer(t, typed), x.primary(t, x.Code)
	eqHex(t, "P1", a.p1, x.P1)
	pieces := cutPieces(a.p1, pieceBytes)
	if len(pieces) != len(x.P1Pieces) {
		t.Fatalf("%d pieces", len(pieces))
	}
	for i, p := range pieces {
		eqHex(t, "a piece of P1", p, x.P1Pieces[i])
	}
	ek, ct := hx(t, x.Ek), hx(t, x.Ct)
	eqHex(t, "prologue", must(quantumPairPrologue(x.Network, a.codeID, ek)), x.Prologue)
	eqHex(t, "psk", must(quantumPairPsk(hx(t, x.Secret), a.code, ek, ct)), x.Psk)
	p2 := must(b.onP1(a.p1))
	eqHex(t, "P2", p2, x.P2)
	eqCipher(t, "the key to the primary", b.trans.recv, x.Keys.ToPrimary)
	eqCipher(t, "the key to the newcomer", b.trans.send, x.Keys.ToNewcomer)
	p3 := must(a.onP2(p2))
	eqHex(t, "handshake hash", a.hs.ChannelBinding(), x.HandshakeHash)
	eqHex(t, "P3", p3, x.P3)
	eqHex(t, "P3 sealed by hand", sealFirst(t, x.Keys.ToPrimary, []byte(x.P3Text)), x.P3)
	fourth := mustQuantum(t, x.NewcomerSeed)
	m, err := b.onP3(p3)
	if want := MemberFromIdentity(fourth.Identity); err != nil || m.ID != want.ID || m.Ed25519 != want.Ed25519 || m.X25519 != want.X25519 || m.pq() != fourth.pq {
		t.Errorf("the newcomer: %+v, %v", m, err)
	}
	p4 := must(b.p4(rosters[x.Roster]))
	eqHex(t, "P4", p4, x.P4)
	r, err := a.onP4(p4)
	if err != nil || !bytes.Equal(jcsOf(t, r), jcsOf(t, rosters[x.Roster])) {
		t.Errorf("the roster: %v", err)
	}
}

func TestQuantumPairingRefused(t *testing.T) {
	v, rosters := loadExchanges(t)
	p := v.Quantum.Pairing
	x := &p.Exchange
	genuine := map[string]string{"P1": x.P1, "P2": x.P2, "P3": x.P3, "P4": x.P4}
	for _, c := range p.Refused {
		a, b := x.newcomer(t, x.Code), x.primary(t, x.Code)
		take := func(bytes []byte) (err error) {
			switch c.Message {
			case "P1":
				_, err = b.onP1(bytes)
			case "P2":
				_, err = a.onP2(bytes)
			case "P3":
				_, err = b.onP3(bytes)
			case "P4":
				_, err = a.onP4(bytes)
			}
			return err
		}
		var err error
		switch c.Message {
		case "P3":
			_, err = b.onP1(hx(t, x.P1))
		case "P4":
			_, err = a.onP2(hx(t, x.P2))
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := take(c.Edit.apply(t, genuine[c.Message])); CodeOf(err) != CodePairing {
			t.Errorf("%s %s: %v", c.Message, c.Name, err)
		}
		// It has ended: the genuine message is not taken after it.
		if err := take(hx(t, genuine[c.Message])); CodeOf(err) != CodePairing {
			t.Errorf("%s %s: then the genuine one: %v", c.Message, c.Name, err)
		}
	}
	if _, err := x.newcomer(t, p.WrongCode).onP2(hx(t, x.P2)); CodeOf(err) != CodePairing {
		t.Errorf("a wrong code: %v", err)
	}
	for _, c := range p.P3Texts {
		b := x.primary(t, x.Code)
		if _, err := b.onP1(hx(t, x.P1)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.onP3(sealFirst(t, x.Keys.ToPrimary, []byte(c.Text))); string(CodeOf(err)) != c.Error {
			t.Errorf("P3 %s: %v", c.Name, err)
		}
	}
	for _, c := range p.P4Texts {
		a := x.newcomer(t, x.Code)
		if _, err := a.onP2(hx(t, x.P2)); err != nil {
			t.Fatal(err)
		}
		text := []byte(c.Text)
		if c.Roster != "" {
			text = slices.Concat([]byte(`{"roster":`), jcsOf(t, rosters[c.Roster]), []byte("}"))
		}
		if _, err := a.onP4(sealFirst(t, x.Keys.ToNewcomer, text)); string(CodeOf(err)) != c.Error {
			t.Errorf("P4 %s: %v", c.Name, err)
		}
	}
	a, full := x.newcomer(t, x.Code), x.primary(t, x.Code)
	if _, err := full.p4Full(); CodeOf(err) != CodePairing {
		t.Errorf("P4 before P1: %v", err)
	}
	if _, err := full.onP1(hx(t, x.P1)); err != nil {
		t.Fatal(err)
	}
	if _, err := full.p4(rosters[x.Roster]); CodeOf(err) != CodePairing {
		t.Errorf("P4 before P3: %v", err)
	}
	p3, err := a.onP2(hx(t, x.P2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := full.onP3(p3); err != nil {
		t.Fatal(err)
	}
	p4, err := full.p4Full()
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "P4, refusing", p4, p.P4Full)
	if _, err := a.onP4(p4); CodeOf(err) != CodeRosterFull {
		t.Errorf("no room: %v", err)
	}
}

func TestQuantumPieces(t *testing.T) {
	v, _ := loadExchanges(t)
	p := v.Quantum.Pairing
	p1 := hx(t, p.Exchange.P1)
	for _, cut := range p.Cuts {
		reader, rest := primaryPieces(), p1
		for i, n := range cut {
			flags := byte(pieceMore)
			if i == len(cut)-1 {
				flags = 0
			}
			got, err := reader.take(append([]byte{flags}, rest[:n]...))
			if rest = rest[n:]; err != nil || (got != nil) != (flags == 0) || got != nil && !bytes.Equal(got, p1) {
				t.Errorf("cut %v, piece %d: %d bytes, %v", cut, i, len(got), err)
			}
		}
	}
	if len(p.Reading) < 15 || len(p.Cuts) < 3 {
		t.Fatal("cases missing")
	}
	for _, c := range p.Reading {
		reader := primaryPieces()
		if c.Side == "newcomer" {
			reader = newcomerPieces()
		}
		var got []byte
		var err error
		for _, piece := range c.Pieces {
			var body []byte
			if piece[0] >= 0 {
				body = append([]byte{byte(piece[0])}, make([]byte, piece[1])...)
			}
			if got, err = reader.take(body); err != nil {
				break
			}
		}
		if c.Bytes == nil && CodeOf(err) != CodePairing || c.Bytes != nil && (err != nil || len(got) != *c.Bytes) {
			t.Errorf("%s: %s: %d bytes, %v", c.Side, c.Name, len(got), err)
		}
	}
	// The largest roster there may be goes to a newcomer whole.
	largest := make([]byte, MaxRosterBytes+len(`{"roster":}`)+16)
	if got, err := newcomerPieces().take(cutPieces(largest, maxFrame)[0]); err != nil || len(got) != len(largest) {
		t.Errorf("the largest roster: %d bytes, %v", len(got), err)
	}
}

func TestQuantumPairingLinks(t *testing.T) {
	v, rosters := loadExchanges(t)
	p := v.Quantum.Pairing
	x := p.Exchange
	for _, c := range p.Typed {
		got, err := normalizeLongCode(c.Input)
		if c.Code == nil && CodeOf(err) != CodeInvalid || c.Code != nil && (err != nil || got != *c.Code) {
			t.Errorf("%q: %q, %v", c.Input, got, err)
		}
	}
	for _, b := range p.Built {
		parts := PairingLink{Network: b.Network, Code: b.Code, CodeID: b.CodeID, Relay: b.Relay}
		params, err1 := buildQuantumParams(parts)
		link, err2 := buildQuantumLink(parts)
		web, err3 := buildQuantumAddress(b.Address, parts)
		slash, err4 := buildQuantumAddress(b.Address+"/", parts)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || params != b.Params || link != b.Link || link != b.Qr || web != b.Web || slash != b.Web {
			t.Errorf("%s %s %s: %v %v %v %v", params, link, web, err1, err2, err3, err4)
		}
		want := parts
		if want.CodeID == "" {
			want.CodeID = DefaultCodeID
		}
		for _, text := range []string{params, link, web} {
			if got, err := readScanned(text); err != nil || got != want {
				t.Errorf("%s: %+v, %v", text, got, err)
			}
		}
		for _, bad := range p.BadAddresses {
			if _, err := buildQuantumAddress(bad, parts); CodeOf(err) != CodeInvalid {
				t.Errorf("address %q: %v", bad, err)
			}
		}
		// An old reader refuses it, before it dials.
		if _, err := ParsePairingParams(params); CodeOf(err) != CodeInvalid {
			t.Errorf("an old reader: %v", err)
		}
		if _, err := ParsePairingLink(link); err == nil {
			t.Error("an old reader takes the link")
		}
	}
	if len(p.Reads) < 22 || len(p.Room) < 2 {
		t.Fatal("cases missing")
	}
	want := PairingLink{Network: x.Network, Code: x.Code, CodeID: x.CodeID, Relay: p.Built[1].Relay}
	for _, c := range p.Reads {
		got, err := readScanned(c.Text)
		if c.Ok && (err != nil || got != want) || !c.Ok && CodeOf(err) != CodeInvalid {
			t.Errorf("%s: %+v, %v", c.Name, got, err)
		}
		if err != nil && (strings.Contains(err.Error(), x.Code) || strings.Contains(err.Error(), "ABCD0123")) {
			t.Errorf("%s: the error repeats the code: %v", c.Name, err)
		}
	}
	seen := map[string]bool{}
	letters := map[rune]bool{}
	for range 200 {
		c := generateLongCode()
		if got, err := normalizeLongCode(c); err != nil || got != c || seen[c] {
			t.Fatalf("%q: %v", c, err)
		}
		seen[c] = true
		for _, r := range c {
			letters[r] = true
		}
	}
	// 5000 draws miss one of 32 with a chance below 10^-66.
	if len(letters) != 32 {
		t.Errorf("%d characters come up", len(letters))
	}
	for _, c := range p.Room {
		if room, err := rosters[c.Roster].hasRoom(); err != nil || room != c.Room {
			t.Errorf("%s: room %v, %v", c.Roster, room, err)
		}
	}
}

func TestQuantumPairingFresh(t *testing.T) {
	seed := func() string { return hex.EncodeToString(mustRandom(t, 32)) }
	s := &quantumSigner{identity: mustQuantum(t, seed()), network: mustQuantumNetwork(t, seed()), source: randomSource{}}
	first, err := createMoved(s, "wss://r.example/v1", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	joining := mustQuantum(t, seed())
	of := pairingCodeOf{network: first.Network, code: generateLongCode(), codeID: mustRandom(t, 8), source: randomSource{}}
	a, err := newQuantumNewcomer(of, joining)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newQuantumPrimary(of)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := b.onP1(a.p1)
	if err != nil {
		t.Fatal(err)
	}
	p3, err := a.onP2(p2)
	if err != nil {
		t.Fatal(err)
	}
	m, err := b.onP3(p3)
	if err != nil {
		t.Fatal(err)
	}
	next, err := quantumNext(first, rosterChange{kind: changeAdd, member: m}, s, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	p4, err := b.p4(next)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := a.onP4(p4); err != nil || r.ownRecord(joining) != recordOwn {
		t.Errorf("the anchor: %v", err)
	}
}

func mustRandom(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	rand.Read(b)
	return b
}
