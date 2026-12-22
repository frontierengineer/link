package relay

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/frontierengineer/link/relay/internal/link"
)

// The rosters of section 13 in the TypeScript client's file, by the relay's own verification: every
// valid one is valid to it by section 3 alone, as to an old relay, and by the pq rules; and each
// invalid one fails where the file says.
func TestQuantumClientVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/vectors/client.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Quantum struct {
			Keys        []struct{ Seed, NodeID, MldsaPublic, Pq string }
			NetworkKeys []struct{ NetworkSeed, MldsaPublic, PqDigestB64u string }
			Rosters     struct {
				Named   map[string]json.RawMessage
				Invalid []struct {
					Name      string
					Classical bool
					Roster    json.RawMessage
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	q := f.Quantum
	if len(q.Keys) < 5 || len(q.Rosters.Named) < 40 || len(q.Rosters.Invalid) < 15 {
		t.Fatalf("%d keys, %d rosters, %d invalid ones", len(q.Keys), len(q.Rosters.Named), len(q.Rosters.Invalid))
	}
	for _, k := range q.Keys {
		key, err := link.DeriveMLDSA(unhex(t, k.Seed))
		if err != nil {
			t.Fatal(err)
		}
		d := link.PQDigestOf(key.PublicKey().Bytes())
		if b64(d[:]) != k.Pq || b64(key.PublicKey().Bytes()) != b64(unhex(t, k.MldsaPublic)) {
			t.Errorf("node %s: another ML-DSA key", k.NodeID)
		}
	}
	for _, k := range q.NetworkKeys {
		key, err := link.DeriveNetworkMLDSA(unhex(t, k.NetworkSeed))
		if err != nil {
			t.Fatal(err)
		}
		if d := link.PQDigestOf(key.PublicKey().Bytes()); b64(d[:]) != k.PqDigestB64u {
			t.Error("another network ML-DSA key")
		}
	}
	for name, raw := range q.Rosters.Named {
		if p, err := link.ParsePresented(raw); err != nil {
			t.Errorf("%s: by section 3: %v", name, err)
		} else if err := p.CheckPQ(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range q.Rosters.Invalid {
		p, err := link.ParsePresented(c.Roster)
		if (err == nil) != c.Classical {
			t.Errorf("%s: by section 3: %v", c.Name, err)
		}
		if err == nil && p.CheckPQ() == nil {
			t.Errorf("%s: valid", c.Name)
		}
	}
}
