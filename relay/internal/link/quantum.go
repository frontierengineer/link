package link

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
)

// Section 13 as far as a relay has a part in it: ML-DSA-65 verification, pq digests, and the pq
// rules of a moved roster. The relay takes no part in ML-KEM: handshakes pass through it unread.

// The context string of each ML-DSA signature a relay verifies.
const (
	ContextRosterPQ   = "frontier-link/2/roster"
	ContextRegisterPQ = "frontier-link/2/register"
)

const pqDigestLabel = "frontier-link/2/pq-key"

// Lengths of an ML-DSA-65 public key and signature (FIPS 204).
const (
	MLDSAPublicBytes    = mldsa.MLDSA65PublicKeySize
	MLDSASignatureBytes = mldsa.MLDSA65SignatureSize
)

// PQDigest is the pq digest of an ML-DSA public key (section 13.2): what a roster entry lists.
type PQDigest [sha256.Size]byte

// PQDigestOf hashes an ML-DSA public key to its pq digest.
func PQDigestOf(pub []byte) PQDigest {
	return sha256.Sum256(append([]byte(pqDigestLabel), pub...))
}

// VerifyMLDSA verifies an ML-DSA-65 signature. A key or a signature of another length is refused.
func VerifyMLDSA(pub, msg, sig []byte, context string) bool {
	if len(pub) != MLDSAPublicBytes || len(sig) != MLDSASignatureBytes {
		return false
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	return err == nil && mldsa.Verify(key, msg, sig, &mldsa.Options{Context: context}) == nil
}

// DeriveMLDSA is a node's ML-DSA key, from the node's seed. For tests and vectors.
func DeriveMLDSA(seed []byte) (*mldsa.PrivateKey, error) {
	return deriveMLDSA(seed, "frontier-link/2/ml-dsa-65")
}

// DeriveNetworkMLDSA is a network's ML-DSA key, from its network seed. For tests and vectors.
func DeriveNetworkMLDSA(networkSeed []byte) (*mldsa.PrivateKey, error) {
	return deriveMLDSA(networkSeed, "frontier-link/2/network-ml-dsa-65")
}

func deriveMLDSA(seed []byte, info string) (*mldsa.PrivateKey, error) {
	xi, err := hkdf.Key(sha256.New, seed, nil, info, 32)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), xi)
}

// SigningInputPQ is what signaturePq signs: JCS(roster without "signature" and "signaturePq").
func SigningInputPQ(roster map[string]any) ([]byte, error) {
	unsigned := make(map[string]any, len(roster))
	for k, v := range roster {
		if k != "signature" && k != "signaturePq" {
			unsigned[k] = v
		}
	}
	return Canonicalize(unsigned)
}

// Moved is what the relay keeps of a moved roster besides section 3's part: digests alone, so
// that they outlast the roster itself in a compact record.
type Moved struct {
	NetworkKey PQDigest   // the pq digest of networkKeyPq
	Members    []Recorded // in the order of Roster.Members
}

// Recorded is a member's pq digest, if the roster records it.
type Recorded struct {
	PQ PQDigest
	OK bool
}

// Same reports whether m and o hold the same digests; nil is an unmoved roster's.
func (m *Moved) Same(o *Moved) bool {
	if m == nil || o == nil {
		return m == o
	}
	if m.NetworkKey != o.NetworkKey || len(m.Members) != len(o.Members) {
		return false
	}
	for i := range m.Members {
		if m.Members[i] != o.Members[i] {
			return false
		}
	}
	return true
}

// Presented is a roster handed to the relay: valid by section 3, its pq rules not yet judged.
type Presented struct {
	*Roster
	tree    map[string]any
	key     []byte // networkKeyPq
	sig     []byte // signaturePq
	formErr error  // the pq rules that take no signature to judge
}

// Malformed reports whether the roster has a pq field and fails the pq rules by its form alone.
func (p *Presented) Malformed() bool { return p.formErr != nil }

// CheckPQ applies the pq rules of section 13.3: nil for an unmoved roster, and for a moved one
// whose fields are well formed and whose signaturePq verifies.
func (p *Presented) CheckPQ() error {
	if p.formErr != nil || p.Moved == nil {
		return p.formErr
	}
	msg, err := SigningInputPQ(p.tree)
	if err != nil {
		return err
	}
	if !VerifyMLDSA(p.key, msg, p.sig, ContextRosterPQ) {
		return errors.New("roster: signaturePq does not verify")
	}
	return nil
}

// readPQ reads the roster's pq fields, and sets Moved when they are well formed.
func (p *Presented) readPQ() error {
	keyField, hasKey := p.tree["networkKeyPq"]
	sigField, hasSig := p.tree["signaturePq"]
	if !hasKey && !hasSig {
		return nil // unmoved: whatever pq an entry lists means nothing
	}
	keyStr, _ := keyField.(string)
	sigStr, _ := sigField.(string)
	var ok bool
	if p.key, ok = DecodeKey(keyStr, MLDSAPublicBytes); !ok {
		return errors.New("roster: networkKeyPq missing or malformed")
	}
	if p.sig, ok = DecodeKey(sigStr, MLDSASignatureBytes); !ok {
		return errors.New("roster: signaturePq missing or malformed")
	}
	m := &Moved{NetworkKey: PQDigestOf(p.key), Members: make([]Recorded, len(p.Members))}
	for i, mv := range p.tree["members"].([]any) {
		field, has := mv.(map[string]any)["pq"]
		if !has {
			if p.Members[i].ID == p.Primary {
				return errors.New("roster: the primary has no pq")
			}
			continue
		}
		s, _ := field.(string)
		d, ok := DecodeKey(s, len(PQDigest{}))
		if !ok {
			return fmt.Errorf("roster: member %d: pq is not a b64u 32-byte digest", i)
		}
		m.Members[i] = Recorded{PQ: PQDigest(d), OK: true}
	}
	p.Moved = m
	return nil
}

// RecordedPQ is the pq digest the roster records for id, if it records one.
func (r *Roster) RecordedPQ(id ID) (PQDigest, bool) {
	if r.Moved == nil {
		return PQDigest{}, false
	}
	for i := range r.Members {
		if r.Members[i].ID == id {
			return r.Moved.Members[i].PQ, r.Moved.Members[i].OK
		}
	}
	return PQDigest{}, false
}

// SignMovedRoster adds "networkKeyPq", "signaturePq" and "signature" to roster, in that order,
// with deterministic ML-DSA signatures. For tests and vectors.
func SignMovedRoster(roster map[string]any, network *NetworkKeys, pq *mldsa.PrivateKey) error {
	roster["networkKeyPq"] = B64u.EncodeToString(pq.PublicKey().Bytes())
	msg, err := SigningInputPQ(roster)
	if err != nil {
		return err
	}
	sig, err := pq.SignDeterministic(msg, &mldsa.Options{Context: ContextRosterPQ})
	if err != nil {
		return err
	}
	roster["signaturePq"] = B64u.EncodeToString(sig)
	return SignRoster(roster, network.Ed25519)
}
