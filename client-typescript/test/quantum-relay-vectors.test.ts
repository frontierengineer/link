// The relay's file (spec/vectors/relay.json): its keys, rosters and registrations of section 13,
// by this client's rules.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64u, fromB64u } from '../src/bytes.js';
import { ed25519Verify } from '../src/crypto.js';
import { quantumProblem, quantumSigningBytes } from '../src/quantum-roster.js';
import { mldsaVerify, quantumIdentity, SIGN_CONTEXT } from '../src/quantum.js';
import { rosterProblem, rosterSigningBytes } from '../src/roster.js';
import { registerSigningBytes } from '../src/signed.js';

const q = JSON.parse(readFileSync(new URL('../../spec/vectors/relay.json', import.meta.url), 'utf8')).quantum;

test("the relay's section 13 keys, rosters and registrations", () => {
  assert.equal(q.keys.length, 4);
  for (const k of q.keys) {
    const id = quantumIdentity(fromB64u(k.seed));
    assert.equal(id.identity.id, k.nodeId);
    assert.equal(b64u(id.mldsa.publicKey), k.mlDsa65);
    assert.equal(id.pq, k.pq);
  }
  assert.ok(q.rosters.length >= 12);
  for (const c of q.rosters) {
    assert.equal(rosterProblem(c.roster) === null, c.valid, c.name);
    assert.equal(quantumProblem(c.roster) === null, c.validPq, c.name);
    assert.equal(b64u(rosterSigningBytes(c.roster)), c.signingInput, c.name);
    if (c.signingInputPq) assert.equal(b64u(quantumSigningBytes(c.roster)), c.signingInputPq, c.name);
  }
  assert.equal(q.registrations.length, 3);
  for (const g of q.registrations) {
    const m = registerSigningBytes({ network: g.network, node: g.node, challenge: fromB64u(g.challenge), ts: g.ts, origin: g.origin });
    assert.equal(b64u(m), g.message, g.description);
    assert.ok(ed25519Verify(fromB64u(g.sig), m, fromB64u(g.ed25519)), g.description);
    assert.equal(mldsaVerify(fromB64u(g.sigPq), m, fromB64u(g.key), SIGN_CONTEXT.register), g.validPq, g.description);
  }
});
