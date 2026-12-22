// Section 13's primitives and keys: the published vectors (NIST ACVP, Wycheproof, cacophony), and
// ours from spec/vectors/client.json.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { b64u, concat, fromHex, toHex, utf8 } from '../src/bytes.js';
import { x25519Public } from '../src/crypto.js';
import { HandshakeState, PATTERNS, type Transport } from '../src/noise.js';
import {
  EphemeralKem,
  KEM_CIPHERTEXT_BYTES,
  MLDSA_PUBLIC_BYTES,
  MLDSA_SIGNATURE_BYTES,
  mldsaKeyFromSeed,
  mldsaVerify,
  networkMldsaSeed,
  nodeMldsaSeed,
  pqDigest,
  quantumIdentity,
  quantumNetworkKey,
  randomSource,
  SIGN_CONTEXT,
} from '../src/quantum.js';
import { fixedSource } from '../scripts/quantum-vectors.js';
import { VECTORS_PATH } from '../scripts/vectors.js';

const json = (name: string) => JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), 'utf8'));
const v = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')).quantum;

test('ML-KEM-768: the ACVP cases', () => {
  const a = json('acvp-ml-kem-768.json');
  for (const c of a.keyGen) {
    const k = ml_kem768.keygen(concat(fromHex(c.d), fromHex(c.z)));
    assert.equal(toHex(k.publicKey), c.ek);
    assert.equal(toHex(k.secretKey), c.dk);
  }
  for (const c of a.encapsulation) {
    const r = fixedSource(new Uint8Array(64), fromHex(c.m)).encapsulate(fromHex(c.ek));
    assert.equal(toHex(r.ct), c.c);
    assert.equal(toHex(r.secret), c.k);
  }
  const reasons = new Set<string>();
  for (const c of a.decapsulation) {
    reasons.add(c.reason);
    assert.equal(toHex(new EphemeralKem(new Uint8Array(), fromHex(c.dk)).decapsulate(fromHex(c.c))), c.k, c.reason);
  }
  assert.equal(reasons.size, 2);
  let refused = 0;
  for (const c of a.encapsulationKeyCheck) {
    if (c.testPassed) randomSource.encapsulate(fromHex(c.ek));
    else {
      assert.throws(() => randomSource.encapsulate(fromHex(c.ek)), c.reason);
      refused++;
    }
  }
  assert.ok(refused >= 3 && refused < a.encapsulationKeyCheck.length);
});

test('ML-DSA-65: the ACVP cases', () => {
  const a = json('acvp-ml-dsa-65.json');
  for (const c of a.keyGen) {
    const k = mldsaKeyFromSeed(fromHex(c.seed));
    assert.equal(toHex(k.publicKey), c.pk);
    assert.equal(toHex(k.secretKey), c.sk);
  }
  for (const c of [...a.sigGenDeterministic, ...a.sigGenHedged]) {
    const extraEntropy = c.rnd ? fromHex(c.rnd) : (false as const);
    assert.equal(toHex(ml_dsa65.sign(fromHex(c.message), fromHex(c.sk), { context: fromHex(c.context), extraEntropy })), c.signature);
    assert.ok(ml_dsa65.verify(fromHex(c.signature), fromHex(c.message), fromHex(c.pk), { context: fromHex(c.context) }));
  }
  const seen = new Set<boolean>();
  for (const c of a.sigVer) {
    assert.equal(ml_dsa65.verify(fromHex(c.signature), fromHex(c.message), fromHex(c.pk), { context: fromHex(c.context) }), c.testPassed, c.reason);
    seen.add(c.testPassed);
  }
  assert.equal(seen.size, 2);
});

test('ML-DSA-65: the Wycheproof cases of hints, norms, lengths and contexts', () => {
  const { verify } = json('wycheproof-ml-dsa-65.json');
  assert.equal(verify.length, 20);
  for (const c of verify) {
    let valid = false;
    try {
      const [sig, pk] = [fromHex(c.sig), fromHex(c.pk)];
      valid = sig.length === MLDSA_SIGNATURE_BYTES && pk.length === MLDSA_PUBLIC_BYTES && ml_dsa65.verify(sig, fromHex(c.msg), pk, { context: fromHex(c.ctx) });
    } catch {
      // A context of over 255 bytes is refused as an argument.
      assert.ok(c.flags.includes('InvalidContext'), c.comment);
    }
    assert.equal(valid, c.valid, c.comment);
  }
});

test('Noise IKpsk2 and NNpsk2: the cacophony cases, with the psk given after message 1', () => {
  const { vectors } = json('noise-psk-cacophony.json');
  assert.deepEqual(vectors.map((x: { protocol_name: string }) => x.protocol_name.split('_')[1]).sort(), ['IKpsk2', 'NNpsk2']);
  for (const n of vectors) {
    const pattern = PATTERNS[n.protocol_name.split('_')[1] as 'IKpsk2'];
    const kp = (h?: string) => (h ? { s: { priv: fromHex(h), pub: x25519Public(fromHex(h)) } } : {});
    const init = new HandshakeState({
      pattern,
      initiator: true,
      prologue: fromHex(n.init_prologue),
      ...kp(n.init_static),
      ...(n.init_remote_static ? { rs: fromHex(n.init_remote_static) } : {}),
      fixedEphemeral: fromHex(n.init_ephemeral),
    });
    const resp = new HandshakeState({ pattern, initiator: false, prologue: fromHex(n.resp_prologue), ...kp(n.resp_static), fixedEphemeral: fromHex(n.resp_ephemeral) });
    const [m1, m2, ...rest] = n.messages;
    const one = init.writeMessage(fromHex(m1.payload));
    assert.equal(toHex(one.message), m1.ciphertext);
    assert.equal(toHex(resp.readMessage(one.message).payload), m1.payload);
    assert.throws(() => resp.writeMessage(), /psk/, 'message 2 needs the psk');
    // That attempt spent the state: section 13 never retries one either.
    const again = new HandshakeState({ pattern, initiator: false, prologue: fromHex(n.resp_prologue), ...kp(n.resp_static), fixedEphemeral: fromHex(n.resp_ephemeral) });
    again.readMessage(one.message);
    again.setPsk(fromHex(n.resp_psks[0]));
    init.setPsk(fromHex(n.init_psks[0]));
    const two = again.writeMessage(fromHex(m2.payload));
    assert.equal(toHex(two.message), m2.ciphertext);
    const got = init.readMessage(two.message);
    assert.equal(toHex(got.payload), m2.payload);
    const [ti, tr] = [got.transport!, two.transport!] as [Transport, Transport];
    rest.forEach((m: { payload: string; ciphertext: string }, i: number) => {
      const [s, r] = i % 2 === 0 ? [ti, tr] : [tr, ti];
      const ct = s.send.encryptWithAd(new Uint8Array(0), fromHex(m.payload));
      assert.equal(toHex(ct), m.ciphertext);
      assert.equal(toHex(r.recv.decryptWithAd(new Uint8Array(0), ct)), m.payload);
    });
    assert.equal(toHex(ti.handshakeHash), n.handshake_hash);
  }
});

test('Noise psk: another psk fails message 2; a pattern without one takes none', () => {
  const mk = (initiator: boolean, psk: number) => new HandshakeState({ pattern: PATTERNS.NNpsk2, initiator, psk: new Uint8Array(32).fill(psk) });
  const [i, r] = [mk(true, 1), mk(false, 2)];
  r.readMessage(i.writeMessage().message);
  const { message } = r.writeMessage(utf8('x'));
  assert.throws(() => i.readMessage(message));
  assert.throws(() => new HandshakeState({ pattern: PATTERNS.NN, initiator: true, psk: new Uint8Array(32) }), /not a psk pattern/);
  assert.throws(() => mk(true, 1).setPsk(new Uint8Array(31)), /32 bytes/);
});

test('group 1: ML-KEM-768 as recorded, with what is refused', () => {
  const k = v.primitives.mlKem768;
  const source = fixedSource(concat(fromHex(k.d), fromHex(k.z)), fromHex(k.m));
  const pair = source.kemKeyPair();
  assert.equal(toHex(pair.ek), k.ek);
  const { ct, secret } = source.encapsulate(pair.ek);
  assert.equal(toHex(ct), k.ct);
  assert.equal(toHex(secret), k.secret);
  assert.equal(toHex(pair.decapsulate(ct)), k.secret);
  assert.throws(() => pair.decapsulate(ct), /used already/);
  // An altered ciphertext gives another secret and no error.
  assert.equal(toHex(source.kemKeyPair().decapsulate(fromHex(k.altered.ct))), k.altered.secret);
  assert.notEqual(k.altered.secret, k.secret);
  for (const c of k.refusedKeys) assert.throws(() => randomSource.encapsulate(fromHex(c.ek)), c.name);
  for (const n of k.refusedCiphertextBytes) assert.throws(() => source.kemKeyPair().decapsulate(new Uint8Array(n)), `${n} bytes`);
  // The library's own randomness, both ways round.
  const own = randomSource.kemKeyPair();
  const e = randomSource.encapsulate(own.ek);
  assert.equal(e.ct.length, KEM_CIPHERTEXT_BYTES);
  assert.equal(toHex(own.decapsulate(e.ct)), toHex(e.secret));
});

test('group 1: ML-DSA-65 as recorded, with what is refused', () => {
  const s = v.primitives.mlDsa65;
  const key = mldsaKeyFromSeed(fromHex(s.seed));
  assert.equal(toHex(key.publicKey), s.publicKey);
  assert.equal(toHex(fixedSource(new Uint8Array(64), new Uint8Array(32)).sign(key, fromHex(s.message), s.context)), s.signature);
  for (const c of s.verify) {
    assert.equal(mldsaVerify(fromHex(c.signature), fromHex(c.message), fromHex(c.publicKey ?? s.publicKey), c.context), c.valid, c.name);
  }
  assert.equal(s.verify.filter((c: { valid: boolean }) => c.valid).length, 2);
  // Our own are hedged: two over the same bytes differ, and both verify.
  const [a, b] = [randomSource.sign(key, fromHex(s.message), s.context), randomSource.sign(key, fromHex(s.message), s.context)];
  assert.notEqual(toHex(a), toHex(b));
  for (const sig of [a, b]) assert.ok(mldsaVerify(sig, fromHex(s.message), key.publicKey, SIGN_CONTEXT.register));
});

test('group 2: the ML-DSA key and pq digest of each seed, beside unchanged ids', () => {
  assert.equal(v.keys.length, 5);
  for (const k of v.keys) {
    const q = quantumIdentity(fromHex(k.seed));
    assert.equal(q.identity.id, k.nodeId);
    assert.equal(toHex(nodeMldsaSeed(fromHex(k.seed))), k.mldsaSeed);
    assert.equal(toHex(q.mldsa.publicKey), k.mldsaPublic);
    assert.equal(q.pq, k.pq);
  }
  for (const k of v.networkKeys) {
    const q = quantumNetworkKey(fromHex(k.networkSeed));
    assert.equal(q.key.id, k.networkId);
    assert.equal(toHex(networkMldsaSeed(fromHex(k.networkSeed))), k.mldsaSeed);
    assert.equal(toHex(q.mldsa.publicKey), k.mldsaPublic);
    assert.equal(q.networkKeyPq, k.networkKeyPq);
    assert.equal(b64u(pqDigest(q.mldsa.publicKey)), k.pqDigestB64u);
  }
  // A node seed and a network seed of the same bytes still give two keys.
  assert.notEqual(toHex(nodeMldsaSeed(fromHex(v.keys[0].seed))), toHex(networkMldsaSeed(fromHex(v.keys[0].seed))));
});
