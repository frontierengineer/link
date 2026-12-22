package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// checkQuantum checks the block of section 13 with Go's own ML-KEM and ML-DSA: the primitives,
// what each seed yields, and both signatures of the valid rosters over the bytes given.
func checkQuantum(q map[string]any) {
	obj := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }

	k := obj(obj(q["primitives"])["mlKem768"])
	dk, err := mlkem.NewDecapsulationKey768(append(h(str(k, "d")), h(str(k, "z"))...))
	check(err == nil && hex.EncodeToString(dk.EncapsulationKey().Bytes()) == k["ek"], "ml-kem: ek from d || z")
	secret, ct, err := mlkemtest.Encapsulate768(dk.EncapsulationKey(), h(str(k, "m")))
	check(err == nil && hex.EncodeToString(ct) == k["ct"] && hex.EncodeToString(secret) == k["secret"], "ml-kem: ct and secret from ek and m")
	altered := obj(k["altered"])
	secret, err = dk.Decapsulate(h(str(altered, "ct")))
	check(err == nil && hex.EncodeToString(secret) == altered["secret"], "ml-kem: implicit rejection")
	for _, c := range list(k["refusedKeys"]) {
		_, err := mlkem.NewEncapsulationKey768(h(str(obj(c), "ek")))
		check(err != nil, "ml-kem: refused, "+str(obj(c), "name"))
	}

	verify := func(pub, msg, sig []byte, context string) bool {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
		return err == nil && mldsa.Verify(key, msg, sig, &mldsa.Options{Context: context}) == nil
	}
	s := obj(obj(q["primitives"])["mlDsa65"])
	for _, c := range list(s["verify"]) {
		c := obj(c)
		pub := str(c, "publicKey")
		if pub == "" {
			pub = str(s, "publicKey")
		}
		check(verify(h(pub), h(str(c, "message")), h(str(c, "signature")), str(c, "context")) == c["valid"], "ml-dsa: "+str(c, "name"))
	}

	derive := func(seed, info string) (string, []byte) {
		xi, _ := hkdf.Key(sha256.New, h(seed), nil, info, 32)
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), xi)
		if err != nil {
			panic(err)
		}
		return hex.EncodeToString(xi), key.PublicKey().Bytes()
	}
	digest := func(pub []byte) string {
		d := sha256.Sum256(append([]byte("frontier-link/2/pq-key"), pub...))
		return base64.RawURLEncoding.EncodeToString(d[:])
	}
	for _, c := range list(q["keys"]) {
		c := obj(c)
		xi, pub := derive(str(c, "seed"), "frontier-link/2/ml-dsa-65")
		check(xi == c["mldsaSeed"] && hex.EncodeToString(pub) == c["mldsaPublic"] && digest(pub) == c["pq"], "ml-dsa key and pq digest of a node seed")
	}
	for _, c := range list(q["networkKeys"]) {
		c := obj(c)
		xi, pub := derive(str(c, "networkSeed"), "frontier-link/2/network-ml-dsa-65")
		check(xi == c["mldsaSeed"] && hex.EncodeToString(pub) == c["mldsaPublic"] && digest(pub) == c["pqDigestB64u"], "ml-dsa key and pq digest of a network seed")
	}

	rosters := obj(q["rosters"])
	named := obj(rosters["named"])
	for _, c := range list(rosters["valid"]) {
		c := obj(c)
		signed := str(c, "signedBytes")
		if signed == "" {
			continue
		}
		r := obj(named[str(c, "name")])
		check(ed25519.Verify(b64(str(r, "networkKey")), h(signed), b64(str(r, "signature"))), "signature: "+str(c, "name"))
		if c["moved"] == true {
			pq := h(str(c, "signedBytesPq"))
			check(verify(b64(str(r, "networkKeyPq")), pq, b64(str(r, "signaturePq")), "frontier-link/2/roster"), "signaturePq: "+str(c, "name"))
			check(!bytes.Contains(pq, []byte(`"signature`)) && bytes.Contains(h(signed), []byte(`"signaturePq":`)), "signature covers signaturePq, which covers neither: "+str(c, "name"))
		}
	}
}
