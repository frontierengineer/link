package link

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/flynn/noise"
)

// The primitives and keys of section 13 (13.1, 13.2): ML-KEM-768 and ML-DSA-65 from Go's
// standard library, and what each seed yields besides its classical keys. No connection uses them
// yet, and nothing here is exported.
//
// Whatever draws on randomness (an ephemeral ML-KEM key pair, an encapsulation, a hedged
// signature) goes through a quantumSource, so that vectors can fix it.

// The context string of each ML-DSA signature (section 13).
const (
	contextRoster      = "frontier-link/2/roster"
	contextRegister    = "frontier-link/2/register"
	contextSessionInit = "frontier-link/2/session-init"
	contextSessionResp = "frontier-link/2/session-resp"
	contextEnrol       = "frontier-link/2/enrol"
)

const pqDigestLabel = "frontier-link/2/pq-key"

var mldsaParams = mldsa.MLDSA65()

// ephemeralKEM is an ML-KEM-768 key pair made for one handshake.
type ephemeralKEM struct {
	ek []byte // the encapsulation key, 1184 bytes
	dk *mlkem.DecapsulationKey768
}

func newEphemeralKEM(dk *mlkem.DecapsulationKey768) *ephemeralKEM {
	return &ephemeralKEM{ek: dk.EncapsulationKey().Bytes(), dk: dk}
}

// decapsulate returns the secret ct holds, once: the key is dropped whatever the outcome. A
// ciphertext of a wrong length is an error; any other wrong one yields a wrong secret (implicit
// rejection), never an error.
func (k *ephemeralKEM) decapsulate(ct []byte) ([]byte, error) {
	dk := k.dk
	if dk == nil {
		return nil, errors.New("ml-kem: this key was used already")
	}
	k.erase()
	return dk.Decapsulate(ct)
}

// erase drops the decapsulation key; for a handshake that ends before it is used.
func (k *ephemeralKEM) erase() { k.dk = nil }

// quantumSource is where key pairs, encapsulations and signatures come from: random ones, or a
// vector's.
type quantumSource interface {
	kemKeyPair() (*ephemeralKEM, error)
	// encapsulate fails when ek is not an encapsulation key (FIPS 203 section 7.2).
	encapsulate(ek []byte) (ct, secret []byte, err error)
	sign(key *mldsa.PrivateKey, message []byte, context string) ([]byte, error)
}

// randomSource draws fresh randomness for every call, and makes hedged signatures.
type randomSource struct{}

func (randomSource) kemKeyPair() (*ephemeralKEM, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return newEphemeralKEM(dk), nil
}

func (randomSource) encapsulate(ek []byte) (ct, secret []byte, err error) {
	key, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, nil, err
	}
	secret, ct = key.Encapsulate()
	return ct, secret, nil
}

func (randomSource) sign(key *mldsa.PrivateKey, message []byte, context string) ([]byte, error) {
	return key.Sign(rand.Reader, message, &mldsa.Options{Context: context})
}

// mldsaKeyFromSeed is the ML-DSA-65 key pair of a 32-byte seed (FIPS 204 Algorithm 6).
func mldsaKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(mldsaParams, seed)
}

// verifyMLDSA verifies an ML-DSA-65 signature. A key or a signature of another length is refused.
func verifyMLDSA(publicKey, message, sig []byte, context string) bool {
	if len(publicKey) != mldsa.MLDSA65PublicKeySize || len(sig) != mldsa.MLDSA65SignatureSize {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsaParams, publicKey)
	if err != nil {
		return false
	}
	return mldsa.Verify(pub, message, sig, &mldsa.Options{Context: context}) == nil
}

// pqDigest is the pq digest of an ML-DSA public key (13.2): what a roster entry lists.
func pqDigest(publicKey []byte) [32]byte {
	return sha256.Sum256(append([]byte(pqDigestLabel), publicKey...))
}

// quantumSuite is the suite byte of section 13's handshake and pairing messages.
const quantumSuite = 0x02

// hybridPsk is the pre-shared key of 13.4 and 13.7: secret is what ct holds for ek, extra what
// else goes in.
func hybridPsk(label string, secret, ek, ct []byte, extra string) ([]byte, error) {
	ikm := slices.Concat(secret, []byte(extra))
	defer clear(ikm)
	d := sha256.Sum256(slices.Concat(ek, ct))
	return hkdf.Key(sha256.New, ikm, nil, label+string(d[:]), 32)
}

// jsonOf is the JSON object a message carries.
func jsonOf(b []byte) (map[string]any, error) {
	tree, err := parseJSON(b)
	if err != nil {
		return nil, err
	}
	m, ok := tree.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	return m, nil
}

func nodeMLDSASeed(seed []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, seed, nil, "frontier-link/2/ml-dsa-65", 32)
}

func networkMLDSASeed(networkSeed []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, networkSeed, nil, "frontier-link/2/network-ml-dsa-65", 32)
}

// quantumIdentity is a node's identity with the ML-DSA key its seed also yields.
type quantumIdentity struct {
	*Identity
	mldsa *mldsa.PrivateKey
	pq    string // the pq digest, b64u, as the node's roster entry lists it
}

func quantumIdentityFromSeed(seed []byte) (*quantumIdentity, error) {
	id, err := IdentityFromSeed(seed)
	if err != nil {
		return nil, err
	}
	xi, err := nodeMLDSASeed(seed)
	if err != nil {
		return nil, err
	}
	defer clear(xi)
	key, err := mldsaKeyFromSeed(xi)
	if err != nil {
		return nil, err
	}
	d := pqDigest(key.PublicKey().Bytes())
	return &quantumIdentity{Identity: id, mldsa: key, pq: b64u(d[:])}, nil
}

// quantumNetworkKey is a network's two keys, both from its network seed.
type quantumNetworkKey struct {
	*NetworkKey
	mldsa        *mldsa.PrivateKey
	networkKeyPq string // the ML-DSA public key, b64u: a moved roster's networkKeyPq
}

func quantumNetworkKeyFromSeed(seed []byte) (*quantumNetworkKey, error) {
	key, err := NetworkKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	xi, err := networkMLDSASeed(seed)
	if err != nil {
		return nil, err
	}
	defer clear(xi)
	pq, err := mldsaKeyFromSeed(xi)
	if err != nil {
		return nil, err
	}
	return &quantumNetworkKey{NetworkKey: key, mldsa: pq, networkKeyPq: b64u(pq.PublicKey().Bytes())}, nil
}

// pskHandshake is the configuration of a handshake whose pre-shared key goes in at the end of
// message 2 (IKpsk2, NNpsk2). The key itself is given to the state with SetPresharedKey once it is
// known: before the responder writes message 2, and before the initiator reads it.
func pskHandshake(pattern noise.HandshakePattern) noise.Config {
	return noise.Config{CipherSuite: noiseSuite, Pattern: pattern, PresharedKeyPlacement: 2}
}
