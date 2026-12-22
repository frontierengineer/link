package link

// Section 13's primitives, keys and rosters: the published vectors (NIST ACVP, Wycheproof,
// cacophony), and groups 1 to 5 of 13.11 from spec/vectors/client.json.

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/flynn/noise"
)

// fixedSource is the vectors' source: d || z and m given, and deterministic signatures.
type fixedSource struct{ kemSeed, m []byte }

func (f fixedSource) kemKeyPair() (*ephemeralKEM, error) {
	dk, err := mlkem.NewDecapsulationKey768(f.kemSeed)
	if err != nil {
		return nil, err
	}
	return newEphemeralKEM(dk), nil
}

func (f fixedSource) encapsulate(ek []byte) (ct, secret []byte, err error) {
	key, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, nil, err
	}
	secret, ct, err = mlkemtest.Encapsulate768(key, f.m)
	return ct, secret, err
}

func (fixedSource) sign(key *mldsa.PrivateKey, message []byte, context string) ([]byte, error) {
	return key.SignDeterministic(message, &mldsa.Options{Context: context})
}

func TestACVPMLKEM768(t *testing.T) {
	var v struct {
		KeyGen                []struct{ D, Z, Ek, Dk string }
		Encapsulation         []struct{ Ek, M, C, K string }
		EncapsulationKeyCheck []struct {
			Reason, Ek string
			TestPassed bool
		}
	}
	loadJSON(t, "client-typescript/test/vectors/acvp-ml-kem-768.json", &v)
	if len(v.KeyGen) == 0 || len(v.Encapsulation) == 0 || len(v.EncapsulationKeyCheck) == 0 {
		t.Fatal("cases missing")
	}
	for _, c := range v.KeyGen {
		k, err := fixedSource{kemSeed: append(hx(t, c.D), hx(t, c.Z)...)}.kemKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "ek", k.ek, c.Ek)
	}
	for _, c := range v.Encapsulation {
		ct, secret, err := fixedSource{m: hx(t, c.M)}.encapsulate(hx(t, c.Ek))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "c", ct, c.C)
		eqHex(t, "k", secret, c.K)
	}
	// ACVP gives the decapsulation cases an expanded key alone, which Go's library does not load:
	// decapsulation is checked by our own vectors, which give the seed too.
	for _, c := range v.EncapsulationKeyCheck {
		if _, _, err := (randomSource{}).encapsulate(hx(t, c.Ek)); (err == nil) != c.TestPassed {
			t.Errorf("%s: %v", c.Reason, err)
		}
	}
}

func TestACVPAndWycheproofMLDSA65(t *testing.T) {
	type sigCase struct {
		Pk, Message, Context, Signature, Reason string
		TestPassed                              *bool
	}
	var v struct {
		KeyGen                                    []struct{ Seed, Pk string }
		SigGenDeterministic, SigGenHedged, SigVer []sigCase
	}
	loadJSON(t, "client-typescript/test/vectors/acvp-ml-dsa-65.json", &v)
	for _, c := range v.KeyGen {
		k, err := mldsaKeyFromSeed(hx(t, c.Seed))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "pk", k.PublicKey().Bytes(), c.Pk)
	}
	// Go signs from a seed, which ACVP's signing cases do not give: their signatures are verified.
	invalid := 0
	for _, c := range slices.Concat(v.SigGenDeterministic, v.SigGenHedged, v.SigVer) {
		want := c.TestPassed == nil || *c.TestPassed
		if got := verifyMLDSA(hx(t, c.Pk), hx(t, c.Message), hx(t, c.Signature), string(hx(t, c.Context))); got != want {
			t.Errorf("ACVP %s: verify %v", c.Reason, got)
		}
		if !want {
			invalid++
		}
	}
	if len(v.KeyGen) == 0 || invalid < 5 {
		t.Fatalf("%d invalid cases", invalid)
	}
	var w struct {
		Verify []struct {
			Comment, Pk, Msg, Ctx, Sig string
			Valid                      bool
		}
	}
	loadJSON(t, "client-typescript/test/vectors/wycheproof-ml-dsa-65.json", &w)
	if len(w.Verify) != 20 {
		t.Fatalf("%d Wycheproof cases", len(w.Verify))
	}
	for _, c := range w.Verify {
		if got := verifyMLDSA(hx(t, c.Pk), hx(t, c.Msg), hx(t, c.Sig), string(hx(t, c.Ctx))); got != c.Valid {
			t.Errorf("Wycheproof %s: verify %v", c.Comment, got)
		}
	}
}

func TestNoisePskVectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			ProtocolName     string   `json:"protocol_name"`
			InitPrologue     string   `json:"init_prologue"`
			InitPsks         []string `json:"init_psks"`
			InitEphemeral    string   `json:"init_ephemeral"`
			InitStatic       string   `json:"init_static"`
			InitRemoteStatic string   `json:"init_remote_static"`
			RespPrologue     string   `json:"resp_prologue"`
			RespPsks         []string `json:"resp_psks"`
			RespEphemeral    string   `json:"resp_ephemeral"`
			RespStatic       string   `json:"resp_static"`
			HandshakeHash    string   `json:"handshake_hash"`
			Messages         []struct{ Payload, Ciphertext string }
		}
	}
	loadJSON(t, "client-typescript/test/vectors/noise-psk-cacophony.json", &file)
	patterns := map[string]noise.HandshakePattern{"IKpsk2": noise.HandshakeIK, "NNpsk2": noise.HandshakeNN}
	seen := map[string]bool{}
	for _, v := range file.Vectors {
		name := strings.Split(v.ProtocolName, "_")[1]
		seen[name] = true
		mk := func(initiator bool, prologue, ephemeral, static, remote string) *noise.HandshakeState {
			c := pskHandshake(patterns[name])
			c.Initiator, c.Prologue, c.Random = initiator, hx(t, prologue), &fixedReader{hx(t, ephemeral)}
			if static != "" {
				k, err := noiseSuite.GenerateKeypair(&fixedReader{hx(t, static)})
				if err != nil {
					t.Fatal(err)
				}
				c.StaticKeypair = k
			}
			if remote != "" {
				c.PeerStatic = hx(t, remote)
			}
			hs, err := noise.NewHandshakeState(c)
			if err != nil {
				t.Fatal(err)
			}
			return hs
		}
		init := mk(true, v.InitPrologue, v.InitEphemeral, v.InitStatic, v.InitRemoteStatic)
		resp := mk(false, v.RespPrologue, v.RespEphemeral, v.RespStatic, "")
		// The psk is given only after message 1, as section 13.4 has it.
		m1, _, _, err := init.WriteMessage(nil, hx(t, v.Messages[0].Payload))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, name+" message 1", m1, v.Messages[0].Ciphertext)
		if _, _, _, err := resp.ReadMessage(nil, m1); err != nil {
			t.Fatal(err)
		}
		if err := resp.SetPresharedKey(hx(t, v.RespPsks[0])); err != nil {
			t.Fatal(err)
		}
		if err := init.SetPresharedKey(hx(t, v.InitPsks[0])); err != nil {
			t.Fatal(err)
		}
		m2, rRecv, rSend, err := resp.WriteMessage(nil, hx(t, v.Messages[1].Payload))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, name+" message 2", m2, v.Messages[1].Ciphertext)
		payload, iSend, iRecv, err := init.ReadMessage(nil, m2)
		if err != nil || hex.EncodeToString(payload) != v.Messages[1].Payload {
			t.Fatalf("%s: read message 2: %v", name, err)
		}
		for i, m := range v.Messages[2:] {
			s, r := iSend, rRecv
			if i%2 == 1 {
				s, r = rSend, iRecv
			}
			ct, err := s.Encrypt(nil, nil, hx(t, m.Payload))
			if err != nil {
				t.Fatal(err)
			}
			eqHex(t, name+" transport", ct, m.Ciphertext)
			if pt, err := r.Decrypt(nil, nil, ct); err != nil || hex.EncodeToString(pt) != m.Payload {
				t.Errorf("%s: transport does not decrypt", name)
			}
		}
		eqHex(t, name+" hash", init.ChannelBinding(), v.HandshakeHash)
	}
	if len(seen) != 2 {
		t.Errorf("patterns covered: %v", seen)
	}
}

type answersVector struct {
	Version int64
	Added   map[string]bool
	Removed map[string]bool
	Relay   *bool
	Gone    []string
}

type quantumVectors struct {
	Quantum struct {
		Primitives struct {
			MlKem768 struct {
				D, Z, Ek, Dk, M, Ct, Secret string
				Altered                     struct{ Ct, Secret string }
				RefusedKeys                 []struct{ Name, Ek string }
				RefusedCiphertextBytes      []int
			}
			MlDsa65 struct {
				Seed, PublicKey, Message, Context, Signature string
				Verify                                       []struct {
					Name, PublicKey, Message, Context, Signature string
					Valid                                        bool
				}
			}
		}
		Keys        []struct{ Seed, NodeID, MldsaSeed, MldsaPublic, Pq string }
		NetworkKeys []struct{ NetworkSeed, NetworkID, MldsaSeed, MldsaPublic, NetworkKeyPq, PqDigestB64u string }
		Rosters     struct {
			CrowdPrimarySeed, CrowdNetworkSeed string
			Named                              map[string]json.RawMessage
			Crowds                             []struct {
				Name                                 string
				Members, RelayBytes, Bytes, FullSize int
				Version                              int64
				Moved                                bool
				Sha256                               string
				Skip                                 []int
				Extra                                []json.RawMessage
				Fields                               bool
			}
			Valid []struct {
				Name                       string
				Moved                      bool
				Bytes                      int
				SignedBytes, SignedBytesPq string
			}
			Invalid []struct {
				Name      string
				Classical bool
				Roster    json.RawMessage
			}
		}
		FullSize struct {
			Sizes []struct {
				Name, Roster string
				FullSize     int
			}
			MustGo []struct {
				Roster  string
				Members int
			}
		}
		Next []struct {
			Name, Prev, IdentitySeed, NetworkSeed string
			Change                                struct {
				Kind, Relay string
				Ids         []string
				Member      json.RawMessage
				Members     []struct{ ID, Pq string }
			}
			Now, Above    int64
			Roster        *string
			Sha256, Error string
			Moved         bool
		}
		Created []struct {
			Name, IdentitySeed, NetworkSeed, Relay, Roster, Error string
			Now                                                   int64
			Members                                               []json.RawMessage
		}
		Acceptance []struct {
			Name, Roster, Invalid, NetworkKey, NetworkKeyPq string
			Version                                         int64
			Anchor                                          *string
			Accept                                          bool
		}
		Starting []struct {
			Name                                string
			Stored, Anchor, Starts, AnchorAfter *string
			NetworkKeyPq, AnchorInvalid, Error  string
			Disbelieved                         bool
		}
		Resigning struct {
			Roster string
			Cases  []struct {
				Name, From, Message string
				Taken               bool
			}
		}
		Returning []struct {
			Name, Anchor, Stored, IdentitySeed, NetworkSeed string
			Now, Above                                      int64
			Given                                           *answersVector
			Lapsed, Waits                                   bool
			Sessions                                        map[string]bool
			Start                                           returnState
			Steps                                           []struct {
				Answer, Leave, Error string
				Resign, Message      string
				Yes, Restart         bool
				Arrives, Outcome     string
				Remove, Gone         []string
				returnState
			}
		}
	}
}

type returnState struct {
	Open    []string
	Answers answersVector
	Roster  *string
	Sha256  string
}

func loadQuantum(t *testing.T) *quantumVectors {
	t.Helper()
	var v quantumVectors
	loadJSON(t, "spec/vectors/client.json", &v)
	return &v
}

func TestQuantumPrimitives(t *testing.T) {
	v := loadQuantum(t)
	k := v.Quantum.Primitives.MlKem768
	src := fixedSource{append(hx(t, k.D), hx(t, k.Z)...), hx(t, k.M)}
	pair, err := src.kemKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "ek", pair.ek, k.Ek)
	ct, secret, err := src.encapsulate(pair.ek)
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "ct", ct, k.Ct)
	eqHex(t, "K", secret, k.Secret)
	got, err := pair.decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "decapsulated", got, k.Secret)
	if _, err := pair.decapsulate(ct); err == nil {
		t.Error("an ephemeral key was used twice")
	}
	again, _ := src.kemKeyPair()
	if got, err = again.decapsulate(hx(t, k.Altered.Ct)); err != nil {
		t.Fatal(err)
	}
	eqHex(t, "implicit rejection", got, k.Altered.Secret)
	if len(k.RefusedKeys) != 3 || len(k.RefusedCiphertextBytes) != 3 {
		t.Fatal("refusals missing")
	}
	for _, c := range k.RefusedKeys {
		if _, _, err := (randomSource{}).encapsulate(hx(t, c.Ek)); err == nil {
			t.Errorf("%s: taken", c.Name)
		}
	}
	for _, n := range k.RefusedCiphertextBytes {
		p, _ := src.kemKeyPair()
		if _, err := p.decapsulate(make([]byte, n)); err == nil {
			t.Errorf("a ciphertext of %d bytes is taken", n)
		}
	}
	own, err := randomSource{}.kemKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ct, secret, err = randomSource{}.encapsulate(own.ek)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := own.decapsulate(ct); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("own encapsulation: %v", err)
	}

	s := v.Quantum.Primitives.MlDsa65
	key, err := mldsaKeyFromSeed(hx(t, s.Seed))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "ml-dsa public key", key.PublicKey().Bytes(), s.PublicKey)
	sig, err := src.sign(key, hx(t, s.Message), s.Context)
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, "ml-dsa signature", sig, s.Signature)
	valid := 0
	for _, c := range s.Verify {
		if c.PublicKey == "" {
			c.PublicKey = s.PublicKey
		}
		if got := verifyMLDSA(hx(t, c.PublicKey), hx(t, c.Message), hx(t, c.Signature), c.Context); got != c.Valid {
			t.Errorf("ml-dsa %s: verify %v", c.Name, got)
		}
		if c.Valid {
			valid++
		}
	}
	if len(s.Verify) != 14 || valid != 2 {
		t.Errorf("%d cases, %d valid", len(s.Verify), valid)
	}
	// Our own are hedged: two over the same bytes differ, and both verify.
	a, _ := randomSource{}.sign(key, hx(t, s.Message), contextRegister)
	b, _ := randomSource{}.sign(key, hx(t, s.Message), contextRegister)
	if bytes.Equal(a, b) || !verifyMLDSA(key.PublicKey().Bytes(), hx(t, s.Message), a, contextRegister) || !verifyMLDSA(key.PublicKey().Bytes(), hx(t, s.Message), b, contextRegister) {
		t.Error("hedged signatures")
	}
}

func TestQuantumKeys(t *testing.T) {
	v := loadQuantum(t).Quantum
	if len(v.Keys) != 5 || len(v.NetworkKeys) != 2 {
		t.Fatal("keys missing")
	}
	for _, k := range v.Keys {
		q := mustQuantum(t, k.Seed)
		xi, _ := nodeMLDSASeed(hx(t, k.Seed))
		eqHex(t, "node ml-dsa seed", xi, k.MldsaSeed)
		eqHex(t, "node ml-dsa key", q.mldsa.PublicKey().Bytes(), k.MldsaPublic)
		if q.ID() != k.NodeID || q.pq != k.Pq {
			t.Errorf("node %s: id or pq differs", k.NodeID)
		}
	}
	for _, k := range v.NetworkKeys {
		q := mustQuantumNetwork(t, k.NetworkSeed)
		xi, _ := networkMLDSASeed(hx(t, k.NetworkSeed))
		eqHex(t, "network ml-dsa seed", xi, k.MldsaSeed)
		eqHex(t, "network ml-dsa key", q.mldsa.PublicKey().Bytes(), k.MldsaPublic)
		d := pqDigest(q.mldsa.PublicKey().Bytes())
		if q.ID() != k.NetworkID || q.networkKeyPq != k.NetworkKeyPq || b64u(d[:]) != k.PqDigestB64u {
			t.Errorf("network %s: id, key or digest differs", k.NetworkID)
		}
	}
}

func mustQuantum(t *testing.T, seed string) *quantumIdentity {
	t.Helper()
	q, err := quantumIdentityFromSeed(hx(t, seed))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func mustQuantumNetwork(t *testing.T, seed string) *quantumNetworkKey {
	t.Helper()
	q, err := quantumNetworkKeyFromSeed(hx(t, seed))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// quantumRosters are the vectors' rosters by name, the crowds made by their recipe.
func quantumRosters(t *testing.T, v *quantumVectors) map[string]*Roster {
	t.Helper()
	out := map[string]*Roster{}
	for name, raw := range v.Quantum.Rosters.Named {
		r, err := DecodeRoster(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = r
	}
	rs := v.Quantum.Rosters
	net := mustQuantumNetwork(t, rs.CrowdNetworkSeed)
	crowd := []*quantumIdentity{mustQuantum(t, rs.CrowdPrimarySeed)}
	for _, c := range rs.Crowds {
		for len(crowd) < c.Members {
			seed := sha256.Sum256(fmt.Appendf(nil, "frontier-link/vectors/member/%d", len(crowd)))
			q, err := quantumIdentityFromSeed(seed[:])
			if err != nil {
				t.Fatal(err)
			}
			crowd = append(crowd, q)
		}
		u := UnsignedRoster{Network: net.ID(), Version: c.Version, IssuedAt: 1790000000000, NetworkKey: b64u(net.edPub), Primary: crowd[0].ID()}
		if c.RelayBytes > 0 {
			u.Relay = "wss://r.example/" + strings.Repeat("a", c.RelayBytes-16)
		}
		r := &Roster{UnsignedRoster: u}
		for i, q := range crowd[:c.Members] {
			if slices.Contains(c.Skip, i) {
				continue
			}
			m := MemberFromIdentity(q.Identity)
			if c.Moved || c.Fields {
				m = m.withPq(q.pq)
			}
			if c.Fields {
				m.extra = with(m.extra, "k", 1)
			}
			r.Members = append(r.Members, m)
		}
		for _, raw := range c.Extra {
			r.Members = append(r.Members, memberFromJSON(t, raw))
		}
		if c.Fields {
			r.extra = map[string]any{"note": "n"}
		}
		sortMembers(r.Members)
		if c.Moved {
			r.extra = map[string]any{fieldNetworkKeyPq: net.networkKeyPq}
		}
		signed, err := signBody(r, net, fixedSource{})
		if err != nil {
			t.Fatal(err)
		}
		out[c.Name] = signed
	}
	return out
}

func rosterDigest(t *testing.T, r *Roster) string {
	t.Helper()
	return fmt.Sprintf("%x", sha256.Sum256(jcsOf(t, r)))
}

func jcsOf(t *testing.T, r *Roster) []byte {
	t.Helper()
	b, err := r.JCS()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestQuantumRosterVectors(t *testing.T) {
	v := loadQuantum(t)
	rosters := quantumRosters(t, v)
	q := v.Quantum
	for name, r := range rosters {
		if err := r.quantumProblem(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// An old client takes it too.
		if err := r.Problem(); err != nil {
			t.Errorf("%s, by section 3: %v", name, err)
		}
	}
	for _, c := range q.Rosters.Valid {
		r := rosters[c.Name]
		if size, _ := r.Size(); size != c.Bytes || r.moved() != c.Moved {
			t.Errorf("%s: %d bytes, moved %v", c.Name, size, r.moved())
		}
		if c.SignedBytes != "" {
			b, _ := r.SigningBytes()
			eqHex(t, c.Name+": signed bytes", b, c.SignedBytes)
		}
		if c.SignedBytesPq != "" {
			b, _ := r.quantumSigningBytes()
			eqHex(t, c.Name+": signed bytes, ml-dsa", b, c.SignedBytesPq)
		}
	}
	if len(q.Rosters.Invalid) < 15 {
		t.Fatalf("%d invalid rosters", len(q.Rosters.Invalid))
	}
	for _, c := range q.Rosters.Invalid {
		r, err := DecodeRoster(c.Roster)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if r.quantumProblem() == nil {
			t.Errorf("%s: valid", c.Name)
		}
		if err := r.Problem(); (err == nil) != c.Classical {
			t.Errorf("%s, by section 3: %v", c.Name, err)
		}
	}
	for _, c := range q.Rosters.Crowds {
		r := rosters[c.Name]
		size, _ := r.Size()
		full, _ := r.fullSize()
		if size != c.Bytes || full != c.FullSize || rosterDigest(t, r) != c.Sha256 {
			t.Errorf("%s: %d bytes, full size %d, digest %s", c.Name, size, full, rosterDigest(t, r))
		}
	}
	for _, c := range q.FullSize.Sizes {
		if full, err := rosters[c.Roster].fullSize(); full != c.FullSize {
			t.Errorf("%s: full size %d, want %d (%v)", c.Name, full, c.FullSize, err)
		}
	}
	for _, c := range q.FullSize.MustGo {
		if n, err := rosters[c.Roster].overLimit(); n != c.Members {
			t.Errorf("%s: %d must go, want %d (%v)", c.Roster, n, c.Members, err)
		}
	}
}

func memberFromJSON(t *testing.T, raw json.RawMessage) RosterMember {
	t.Helper()
	tree, err := parseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := tree.(map[string]any)
	return RosterMember{ID: m["id"].(string), Ed25519: m["ed25519"].(string), X25519: m["x25519"].(string), extra: without(m, "id", "ed25519", "x25519")}
}

func TestQuantumChanges(t *testing.T) {
	v := loadQuantum(t)
	rosters := quantumRosters(t, v)
	signer := func(identity, network string) *quantumSigner {
		return &quantumSigner{identity: mustQuantum(t, identity), network: mustQuantumNetwork(t, network), source: fixedSource{}}
	}
	kinds := map[string]changeKind{"add": changeAdd, "remove": changeRemove, "record": changeRecord, "claim": changeClaim, "move": changeMove}
	if len(v.Quantum.Next) < 35 || len(v.Quantum.Created) != 3 {
		t.Fatal("cases missing")
	}
	for _, c := range v.Quantum.Next {
		prev := rosters[c.Prev]
		if prev == nil {
			t.Fatalf("no roster %s", c.Prev)
		}
		before := jcsOf(t, prev)
		var got *Roster
		var err error
		if c.Change.Kind == "place" {
			got, err = placeQuantum(prev, hx(t, c.NetworkSeed), c.Change.Relay, c.Now, fixedSource{})
		} else {
			change := rosterChange{kind: kinds[c.Change.Kind], ids: c.Change.Ids, record: map[string]string{}}
			if c.Change.Member != nil {
				change.member = memberFromJSON(t, c.Change.Member)
			}
			for _, m := range c.Change.Members {
				change.record[m.ID] = m.Pq
			}
			got, err = quantumNext(prev, change, signer(c.IdentitySeed, c.NetworkSeed), c.Now, c.Above)
		}
		if string(CodeOf(err)) != c.Error {
			t.Errorf("%s: %v, want %q", c.Name, err, c.Error)
			continue
		}
		switch {
		case c.Error != "":
		case c.Sha256 != "":
			if d := rosterDigest(t, got); d != c.Sha256 || got.moved() != c.Moved {
				t.Errorf("%s: digest %s, moved %v", c.Name, d, got.moved())
			}
			rosters["after: "+c.Name] = got
		case c.Roster == nil:
			if got != nil {
				t.Errorf("%s: signed something", c.Name)
			}
		case got == nil || !bytes.Equal(jcsOf(t, got), jcsOf(t, rosters[*c.Roster])):
			t.Errorf("%s: another roster than recorded", c.Name)
		}
		if !bytes.Equal(before, jcsOf(t, prev)) {
			t.Errorf("%s: the roster before was changed in place", c.Name)
		}
	}
	for _, c := range v.Quantum.Created {
		var members []RosterMember
		for _, m := range c.Members {
			members = append(members, memberFromJSON(t, m))
		}
		got, err := createMoved(signer(c.IdentitySeed, c.NetworkSeed), c.Relay, c.Now, members)
		if string(CodeOf(err)) != c.Error {
			t.Errorf("created, %s: %v", c.Name, err)
		} else if err == nil && !bytes.Equal(jcsOf(t, got), jcsOf(t, rosters[c.Roster])) {
			t.Errorf("created, %s: another roster than recorded", c.Name)
		}
	}
}

func TestQuantumAcceptanceAndStarting(t *testing.T) {
	v := loadQuantum(t)
	rosters := quantumRosters(t, v)
	at := func(name *string) *Roster {
		if name == nil {
			return nil
		}
		return rosters[*name]
	}
	for _, c := range v.Quantum.Acceptance {
		r := rosters[c.Roster]
		for _, bad := range v.Quantum.Rosters.Invalid {
			if c.Invalid != "" && bad.Name == c.Invalid {
				r, _ = DecodeRoster(bad.Roster)
			}
		}
		err := quantumAcceptance(r, pins{networkKey: c.NetworkKey, version: c.Version, anchor: at(c.Anchor), networkKeyPq: c.NetworkKeyPq})
		if (err == nil) != c.Accept {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range v.Quantum.Starting {
		if c.Error != "" {
			anchor := at(c.Anchor)
			for _, bad := range v.Quantum.Rosters.Invalid {
				if c.AnchorInvalid != "" && bad.Name == c.AnchorInvalid {
					anchor, _ = DecodeRoster(bad.Roster)
				}
			}
			if _, err := startOn(at(c.Stored), anchor, ""); string(CodeOf(err)) != c.Error {
				t.Errorf("%s: %v", c.Name, err)
			}
			if _, err := beginReturn(anchor, at(c.Stored), strings.Repeat("a", 26), nil); string(CodeOf(err)) != c.Error {
				t.Errorf("%s, a return: %v", c.Name, err)
			}
			continue
		}
		s, err := startOn(at(c.Stored), at(c.Anchor), c.NetworkKeyPq)
		if err != nil || s.roster != at(c.Starts) || s.anchor != at(c.AnchorAfter) || s.disbelieved != c.Disbelieved {
			t.Errorf("%s: %+v, %v", c.Name, s, err)
		}
	}
	if len(v.Quantum.Acceptance) != 9 || len(v.Quantum.Starting) != 16 {
		t.Fatal("cases missing")
	}
}

func questionName(q returnQuestion) string {
	if q.kind == questionRelay {
		return "relay"
	}
	return string(q.kind) + " " + q.member.ID
}

func TestQuantumReturn(t *testing.T) {
	v := loadQuantum(t)
	rosters := quantumRosters(t, v)
	if len(v.Quantum.Returning) < 45 {
		t.Fatal("cases missing")
	}
	sameAs := func(t *testing.T, got *Roster, want returnState, what string) {
		t.Helper()
		switch {
		case got == nil:
			if want.Roster != nil || want.Sha256 != "" {
				t.Errorf("%s: nothing signed", what)
			}
		case want.Sha256 != "":
			if d := rosterDigest(t, got); d != want.Sha256 {
				t.Errorf("%s: digest %s", what, d)
			}
		case want.Roster == nil:
			t.Errorf("%s: something signed", what)
		case !bytes.Equal(jcsOf(t, got), jcsOf(t, rosters[*want.Roster])):
			t.Errorf("%s: another roster than recorded", what)
		}
	}
	names := func(qs []returnQuestion) []string {
		out := []string{}
		for _, q := range qs {
			out = append(out, questionName(q))
		}
		return out
	}
	for _, c := range v.Quantum.Returning {
		t.Run(c.Name, func(t *testing.T) {
			s := &quantumSigner{identity: mustQuantum(t, c.IdentitySeed), network: mustQuantumNetwork(t, c.NetworkSeed), source: fixedSource{}}
			anchor, stored := rosters[c.Anchor], rosters[c.Stored]
			var given *returnAnswers
			if c.Given != nil {
				a := returnAnswers(*c.Given)
				given = &a
			}
			start, err := beginReturn(anchor, stored, s.identity.ID(), given)
			if err != nil || (start.waiting != nil) != c.Waits || start.above != c.Above || (start.lapsed != nil) != c.Lapsed {
				t.Fatalf("%+v, %v", start, err)
			}
			if start.waiting == nil {
				return
			}
			w := start.waiting
			check := func(want returnState, what string) {
				t.Helper()
				if open := names(w.open()); !slices.Equal(open, want.Open) {
					t.Errorf("%s: open %v, want %v", what, open, want.Open)
				}
				a, b := w.answers, want.Answers
				if a.Version != b.Version || !maps.Equal(a.Added, b.Added) || !maps.Equal(a.Removed, b.Removed) || !slices.Equal(a.Gone, b.Gone) ||
					(a.Relay == nil) != (b.Relay == nil) || a.Relay != nil && *a.Relay != *b.Relay {
					t.Errorf("%s: answers %+v, want %+v", what, a, b)
				}
				signed, err := w.settle(s, c.Now)
				if err != nil {
					t.Fatalf("%s: settle: %v", what, err)
				}
				sameAs(t, signed, want, what)
			}
			check(c.Start, "at the start")
			for id, yes := range c.Sessions {
				if w.sessionWith(id) != yes {
					t.Errorf("session with %s", id)
				}
			}
			for i, step := range c.Steps {
				what := fmt.Sprintf("step %d", i+1)
				switch {
				case step.Arrives != "":
					a, err := w.arrives(rosters[step.Arrives])
					if err != nil || string(a.outcome) != step.Outcome || !slices.Equal(a.remove, step.Remove) {
						t.Fatalf("%s: %+v, %v", what, a, err)
					}
					switch a.outcome {
					case arrivalPrimaryNoMore:
						if !slices.Equal(names(a.open), step.Open) || !slices.Equal(a.gone, step.Gone) {
							t.Errorf("%s: handed back %v, %v", what, names(a.open), a.gone)
						}
						continue
					case arrivalSettles:
						kind := changeRemove
						if rosters[step.Arrives].Primary != s.identity.ID() {
							kind = changeClaim
						}
						next, err := quantumNext(rosters[step.Arrives], rosterChange{kind: kind, ids: a.remove}, s, c.Now, 0)
						if err != nil {
							t.Fatal(err)
						}
						sameAs(t, next, step.returnState, what)
						continue
					case arrivalNewAnchor:
						w = a.waiting
					}
				case step.Restart:
					// Through JSON, as an application stores them.
					raw, _ := json.Marshal(w.answers)
					var back returnAnswers
					if err := json.Unmarshal(raw, &back); err != nil {
						t.Fatal(err)
					}
					again, err := beginReturn(w.anchor, stored, s.identity.ID(), &back)
					if err != nil || again.waiting == nil || again.lapsed != nil {
						t.Fatalf("%s: restart: %+v, %v", what, again, err)
					}
					w = again.waiting
				case step.Resign != "":
					if w.resign(w.self, []byte(step.Message)) != nil {
						t.Errorf("%s: taken from another's session", what)
					}
					if w = w.resign(step.Resign, []byte(step.Message)); w == nil {
						t.Fatalf("%s: the resign was not taken", what)
					}
					if w.resign(step.Resign, []byte(step.Message)) != nil {
						t.Errorf("%s: taken with no session left", what)
					}
				case step.Leave != "":
					if w, err = w.leave(step.Leave); err != nil {
						t.Fatalf("%s: %v", what, err)
					}
					if again, err := w.leave(step.Leave); err != nil || again != w || w.sessionWith(step.Leave) {
						t.Errorf("%s: said twice: %v", what, err)
					}
				default:
					kind, id, _ := strings.Cut(step.Answer, " ")
					next, err := w.answer(returnQuestion{kind: questionKind(kind), member: RosterMember{ID: id}}, step.Yes)
					if string(CodeOf(err)) != step.Error {
						t.Fatalf("%s: %v, want %q", what, err, step.Error)
					}
					if err == nil {
						w = next
					}
				}
				check(step.returnState, what)
			}
		})
	}
	// A resign is judged by who signed it, and not by its time.
	if len(v.Quantum.Resigning.Cases) < 11 {
		t.Error("resigns missing")
	}
	for _, x := range v.Quantum.Resigning.Cases {
		if rosters[v.Quantum.Resigning.Roster].resignHolds(x.From, []byte(x.Message)) != x.Taken {
			t.Errorf("a resign, %s: taken is not %v", x.Name, x.Taken)
		}
	}
	// What is refused: the primary itself, a stranger, a second word on one that has left.
	c := v.Quantum.Returning[0]
	for _, x := range v.Quantum.Returning {
		if x.Name == "everything confirmed" {
			c = x
		}
	}
	start, err := beginReturn(rosters[c.Anchor], rosters[c.Stored], rosters[c.Anchor].Primary, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := start.waiting
	if _, err := w.leave(w.self); CodeOf(err) != CodeInvalid {
		t.Errorf("the primary leaves: %v", err)
	}
	if _, err := w.leave(strings.Repeat("a", 26)); CodeOf(err) != CodeInvalid {
		t.Errorf("a stranger leaves: %v", err)
	}
	first := w.open()[0]
	left, err := w.leave(first.member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.answer(first, true); CodeOf(err) != CodeInvalid {
		t.Errorf("an answer about a member that left: %v", err)
	}
}

func TestQuantumWrongKey(t *testing.T) {
	v := loadQuantum(t)
	rosters := quantumRosters(t, v)
	r := rosters["moved, all recorded"]
	net := mustQuantumNetwork(t, v.Quantum.Rosters.CrowdNetworkSeed)
	s := &quantumSigner{identity: mustQuantum(t, v.Quantum.Rosters.CrowdPrimarySeed), network: net}
	stolen := r.Clone()
	*stolen.member(r.Primary) = r.member(r.Primary).withPq(b64u(make([]byte, 32)))
	stolen, err := signBody(stolen, net, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := r.Members[slices.IndexFunc(r.Members, func(m RosterMember) bool { return m.ID != r.Primary })].ID
	for _, c := range []rosterChange{{kind: changeMove}, {kind: changeRemove, ids: []string{other}}} {
		if _, err := quantumNext(stolen, c, s, 1, 0); CodeOf(err) != codeWrongKey {
			t.Errorf("change %d: %v", c.kind, err)
		}
	}
	s.network = mustQuantumNetwork(t, strings.Repeat("00", 32))
	if _, err := quantumNext(r, rosterChange{kind: changeMove}, s, 1, 0); CodeOf(err) != CodeInvalid {
		t.Errorf("another network's seed: %v", err)
	}
}

// The relay's file: its keys, rosters and registrations of section 13, by this client's rules.
func TestQuantumRelayVectors(t *testing.T) {
	var v struct {
		Quantum struct {
			Keys    []struct{ Seed, NodeID, MlDsa65, Pq string }
			Rosters []struct {
				Name, SigningInput, SigningInputPq string
				Roster                             json.RawMessage
				Valid, ValidPq                     bool
			}
			Registrations []struct {
				Description, Network, Node, Ed25519, Key, Challenge, Origin, Message, Sig, SigPq string
				Ts                                                                               int64
				ValidPq                                                                          bool
			}
		}
	}
	loadJSON(t, "spec/vectors/relay.json", &v)
	q := v.Quantum
	if len(q.Keys) != 4 || len(q.Rosters) < 12 || len(q.Registrations) != 3 {
		t.Fatal("cases missing")
	}
	for _, k := range q.Keys {
		id := mustQuantum(t, hex.EncodeToString(ub(t, k.Seed)))
		if id.ID() != k.NodeID || id.pq != k.Pq || b64u(id.mldsa.PublicKey().Bytes()) != k.MlDsa65 {
			t.Errorf("node %s: another key", k.NodeID)
		}
	}
	for _, c := range q.Rosters {
		r, err := DecodeRoster(c.Roster)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if (r.Problem() == nil) != c.Valid || (r.quantumProblem() == nil) != c.ValidPq {
			t.Errorf("%s: by section 3 %v, by section 13 %v", c.Name, r.Problem(), r.quantumProblem())
		}
		if in, _ := r.SigningBytes(); b64u(in) != c.SigningInput {
			t.Errorf("%s: signed bytes differ", c.Name)
		}
		if in, _ := r.quantumSigningBytes(); c.SigningInputPq != "" && b64u(in) != c.SigningInputPq {
			t.Errorf("%s: signed bytes of signaturePq differ", c.Name)
		}
	}
	for _, g := range q.Registrations {
		m := registerSigningBytes(g.Network, g.Node, ub(t, g.Challenge), g.Ts, g.Origin)
		if b64u(m) != g.Message || !verifyEd25519(ub(t, g.Ed25519), m, ub(t, g.Sig)) {
			t.Errorf("%s: message or sig", g.Description)
		}
		if verifyMLDSA(ub(t, g.Key), m, ub(t, g.SigPq), contextRegister) != g.ValidPq {
			t.Errorf("%s: sigPq", g.Description)
		}
	}
}
