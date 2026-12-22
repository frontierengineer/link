// Groups 3, 4 and 5 of section 13.11, from spec/vectors/client.json, and what they do not show.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64u, fromHex, toHex, utf8 } from '../src/bytes.js';
import { sha256 } from '../src/crypto.js';
import { InvalidError, RosterFullError } from '../src/errors.js';
import { canonicalize } from '../src/jcs.js';
import * as published from '../src/index.js';
import { rosterProblem, rosterSigningBytes, rosterSize, signRoster, type Roster } from '../src/roster.js';
import { quantumIdentity, quantumNetworkKey, type QuantumIdentity } from '../src/quantum.js';
import {
  createMovedNetwork,
  ENTRY_FULL_BYTES,
  fullSize,
  isMoved,
  membersOverLimit,
  nextRoster,
  placeQuantum,
  quantumAcceptance,
  quantumProblem,
  resignHolds,
  quantumSigningBytes,
  recordedPq,
  signBody,
  startOn,
  unrecordedMembers,
  type QuantumRoster,
} from '../src/quantum-roster.js';
import { answerReturn, beginReturn, leaveDuringReturn, openQuestions, resignDuringReturn, sessionDuringReturn, settleReturn, settlesReturn, type Return } from '../src/quantum-return.js';
import { fixedSource } from '../scripts/quantum-vectors.js';
import { VECTORS_PATH } from '../scripts/vectors.js';

const v = JSON.parse(readFileSync(VECTORS_PATH, 'utf8')).quantum;
const named = v.rosters.named as Record<string, QuantumRoster>;
const source = fixedSource(new Uint8Array(64), new Uint8Array(32));
const same = (a: unknown, b: unknown, what?: string) => assert.equal(canonicalize(a), canonicalize(b), what);
const digest = (r: unknown) => toHex(sha256(utf8(canonicalize(r))));

const identities = new Map<string, QuantumIdentity>();
const identityOf = (seed: string) => {
  let q = identities.get(seed);
  if (!q) identities.set(seed, (q = quantumIdentity(fromHex(seed))));
  return q;
};
const signerOf = (c: { identitySeed: string; networkSeed: string }) => ({ identity: identityOf(c.identitySeed), network: quantumNetworkKey(fromHex(c.networkSeed)), source });

const crowds = new Map<string, Roster>();
for (const c of v.rosters.crowds) {
  const net = quantumNetworkKey(fromHex(v.rosters.crowdNetworkSeed));
  const all = [identityOf(v.rosters.crowdPrimarySeed)];
  for (let i = 1; i < c.members; i++) all.push(identityOf(toHex(sha256(utf8(`frontier-link/vectors/member/${i}`)))));
  const body = {
    network: net.key.id,
    version: c.version,
    issuedAt: 1790000000000,
    relay: c.relayBytes === 0 ? '' : 'wss://r.example/'.padEnd(c.relayBytes, 'a'),
    networkKey: b64u(net.key.ed25519.pub),
    primary: all[0]!.identity.id,
    members: all
      .map((q) => ({ id: q.identity.id, ed25519: b64u(q.identity.ed25519.pub), x25519: b64u(q.identity.x25519.pub), ...(c.moved ? { pq: q.pq } : {}) }))
      .sort((a, b) => (a.id < b.id ? -1 : 1)),
  };
  crowds.set(c.name, c.moved ? signBody({ ...body, networkKeyPq: net.networkKeyPq }, net, source) : signRoster(body, net.key));
}

test('no part of section 13 is exported', () => {
  for (const name of Object.keys(published)) assert.doesNotMatch(name, /quantum|moved|mldsa|kem|pq/i);
});

test('group 3: valid rosters, with the bytes each signature covers; valid to section 3 too', () => {
  for (const r of Object.values(named)) {
    assert.equal(quantumProblem(r), null);
    assert.equal(rosterProblem(r), null);
  }
  for (const c of v.rosters.valid) {
    const r = named[c.name]!;
    assert.equal(isMoved(r), c.moved);
    assert.equal(rosterSize(r), c.bytes);
    if (c.signedBytes) assert.equal(toHex(rosterSigningBytes(r)), c.signedBytes);
    if (c.signedBytesPq) assert.equal(toHex(quantumSigningBytes(r)), c.signedBytesPq);
  }
  assert.equal(rosterSize(named['moved, exactly 65000 bytes']!), 65000);
  for (const c of v.rosters.crowds) {
    const r = crowds.get(c.name)!;
    assert.equal(rosterSize(r), c.bytes, c.name);
    assert.equal(fullSize(r), c.fullSize, c.name);
    assert.equal(digest(r), c.sha256, c.name);
  }
});

test('group 3: invalid rosters, and which of them section 3 alone takes', () => {
  for (const c of v.rosters.invalid) {
    assert.notEqual(quantumProblem(c.roster), null, c.name);
    assert.equal(rosterProblem(c.roster) === null, c.classical, c.name);
  }
  assert.ok(v.rosters.invalid.some((c: { classical: boolean }) => !c.classical));
});

test('group 4: full sizes', () => {
  for (const c of v.fullSize.sizes) {
    assert.equal(fullSize(named[c.roster]!), c.fullSize, c.name);
    assert.equal(c.fullSize, 7367 + Math.max(c.relayBytes, 213) + ENTRY_FULL_BYTES * named[c.roster]!.members.length);
  }
  for (const c of v.fullSize.mustGo) assert.equal(membersOverLimit(named[c.roster] ?? crowds.get(c.roster)!), c.members, c.roster);
});

test('groups 4 and 5: every change of a roster, as recorded', () => {
  const made = new Map<string, Roster>();
  for (const c of v.next) {
    const prev = named[c.prev] ?? crowds.get(c.prev) ?? made.get(c.prev);
    assert.ok(prev, c.prev);
    const before = canonicalize(prev);
    const run = () =>
      c.change.kind === 'place'
        ? placeQuantum({ roster: prev, networkSeed: fromHex(c.networkSeed), relay: c.change.relay, now: c.now, source })
        : nextRoster(prev, c.change, signerOf(c), c.now, c.above);
    if (c.error) assert.throws(run, (e: { code?: string }) => e.code === c.error, c.name);
    else {
      const r = run();
      if (c.sha256) {
        assert.equal(digest(r), c.sha256, c.name);
        assert.equal(isMoved(r!), c.moved);
        made.set(`after: ${c.name}`, r!);
      } else if (c.roster === null) assert.equal(r, null, c.name);
      else same(r, named[c.roster], c.name);
    }
    assert.equal(canonicalize(prev), before, 'the roster before is not changed in place');
  }
  for (const c of v.created) {
    const run = () => createMovedNetwork({ signer: signerOf(c), relay: c.relay, now: c.now, members: c.members });
    if (c.error) assert.throws(run, (e: { code?: string }) => e.code === c.error, c.name);
    else same(run(), named[c.roster], c.name);
  }
});

test('group 5: acceptance against the pinned keys', () => {
  const accepts: boolean[] = [];
  for (const c of v.acceptance) {
    const roster = c.roster ? named[c.roster] : v.rosters.invalid.find((x: { name: string }) => x.name === c.invalid).roster;
    const pins = { networkKey: c.networkKey, version: c.version, anchor: c.anchor ? named[c.anchor]! : null, ...(c.networkKeyPq ? { networkKeyPq: c.networkKeyPq } : {}) };
    assert.equal(quantumAcceptance(roster, pins) === null, c.accept, c.name);
    accepts.push(c.accept);
  }
  assert.deepEqual(accepts, [true, true, false, true, false, false, false, true, false]);
});

test('group 5: what a client starts on', () => {
  const at = (n: string | null) => (n === null ? null : named[n]!);
  for (const c of v.starting) {
    const s = startOn(at(c.stored), at(c.anchor), c.networkKeyPq);
    assert.equal(s.roster, at(c.starts), c.name);
    assert.equal(s.anchor, at(c.anchorAfter), c.name);
    assert.equal(s.disbelieved, c.disbelieved, c.name);
  }
  // A corrupt anchor is the caller's mistake, never a reason to go back to classical trust.
  const broken = { ...named['moved, all recorded']!, version: 99 };
  assert.throws(() => startOn(named['unmoved'], broken), InvalidError);
});

test('group 5: a primary returns, and asks', () => {
  for (const c of v.returning.cases) {
    const signer = signerOf(c);
    const [anchor, stored] = [named[c.anchor]!, named[c.stored]!];
    const self = signer.identity.identity.id;
    const s = beginReturn(anchor, stored, self, c.given);
    assert.equal(s.waiting !== null, c.waits, c.name);
    assert.equal(s.above, c.above, c.name);
    assert.deepEqual(s.lapsed, c.lapsed ? c.given : null, c.name);
    if (!s.waiting) continue;
    let r: Return = s.waiting;
    const check = (want: { open: string[]; answers: unknown; roster: string | null }) => {
      assert.deepEqual(openQuestions(r).map((q) => (q.kind === 'relay' ? 'relay' : `${q.kind} ${q.id}`)), want.open, c.name);
      assert.deepEqual(r.answers, want.answers, c.name);
      const signed = settleReturn(r, signer, c.now);
      if (want.roster === null) assert.equal(signed, null, c.name);
      else same(signed, named[want.roster], c.name);
    };
    check(c.start);
    for (const [id, yes] of Object.entries(c.sessions)) assert.equal(sessionDuringReturn(r, id), yes);
    for (const step of c.steps) {
      if (step.restart) r = beginReturn(anchor, stored, self, JSON.parse(JSON.stringify(r.answers))).waiting!;
      else if (step.leave) {
        r = leaveDuringReturn(r, step.leave);
        assert.equal(sessionDuringReturn(r, step.leave), false);
      } else if (step.resign) {
        assert.equal(resignDuringReturn(r, self, step.message), null);
        r = resignDuringReturn(r, step.resign, step.message)!;
        assert.equal(resignDuringReturn(r, step.resign, step.message), null, 'no session is left to resign on');
      } else r = answerReturn(r, openQuestions(r).find((q) => (q.kind === 'relay' ? 'relay' : `${q.kind} ${q.id}`) === step.answer)!, step.yes);
      check(step);
    }
  }
  const s = v.returning.settling;
  const waiting = beginReturn(named[s.anchor]!, named[s.stored]!, named[s.anchor]!.primary).waiting!;
  for (const c of s.cases) assert.equal(settlesReturn(waiting, named[c.roster]), c.settles, c.roster);
});

test('group 5: a resign is judged by who signed it, and not by its time', () => {
  const { roster, cases } = v.resigning;
  assert.ok(cases.length > 10);
  for (const c of cases) assert.equal(resignHolds(named[roster]!, c.from, c.message), c.taken, c.name);
});

test('a return: what is refused, and an addition past the limit', () => {
  const c = v.returning.cases.find((x: { name: string }) => x.name === 'everything confirmed');
  const signer = signerOf(c);
  const self = signer.identity.identity.id;
  const { waiting } = beginReturn(named[c.anchor]!, named[c.stored]!, self);
  assert.throws(() => leaveDuringReturn(waiting!, self), InvalidError);
  assert.throws(() => leaveDuringReturn(waiting!, 'a'.repeat(26)), InvalidError);
  assert.throws(() => answerReturn(waiting!, { kind: 'added', id: self, member: named[c.anchor]!.members[0]! }, true), InvalidError);
  const added = openQuestions(waiting!)[0]!;
  assert.ok(added.kind === 'added');
  assert.throws(() => answerReturn(leaveDuringReturn(waiting!, added.id), added, true), InvalidError);

  // 290 at the anchor, one of them removed by the old build and another member added.
  const net = signer.network;
  const anchor = crowds.get('290, moved') as QuantumRoster;
  const gone = anchor.members.find((m) => m.id !== self)!;
  const extra = named['moved, a fourth member']!.members.find((m) => !anchor.members.some((a) => a.id === m.id))!;
  const strip = (m: { id: string; ed25519: string; x25519: string }) => ({ id: m.id, ed25519: m.ed25519, x25519: m.x25519 });
  const { networkKeyPq: _k, signaturePq: _p, signature: _s, ...rest } = anchor;
  const stored = signRoster({ ...rest, version: 2, members: [...anchor.members.filter((m) => m !== gone).map(strip), strip(extra)] }, net.key);
  let r = beginReturn(anchor, stored, self).waiting!;
  const q = (kind: string) => openQuestions(r).find((x) => x.kind === kind)!;
  const add = q('added');
  assert.throws(() => answerReturn(r, add, true), RosterFullError);
  assert.equal(openQuestions(r).length, 2, 'the question stands');
  r = answerReturn(r, q('removed'), true);
  r = answerReturn(r, add, true);
  const signed = settleReturn(r, signer, 1)!;
  assert.equal(signed.members.length, 290);
  assert.equal(recordedPq(signed, extra.id), undefined, 'an added member enrols');
  assert.equal(unrecordedMembers(signed).length, 1);
});

test('a primary whose own entry has another key signs nothing (wrong-key)', () => {
  const q = named['moved, all recorded']!;
  const net = quantumNetworkKey(fromHex(v.rosters.crowdNetworkSeed));
  const { signature: _s, signaturePq: _p, ...body } = q;
  const stolen = signBody({ ...body, members: body.members.map((m) => (m.id === q.primary ? { ...m, pq: b64u(new Uint8Array(32)) } : m)) }, net, source);
  const signer = { identity: identityOf(v.rosters.crowdPrimarySeed), network: net, source };
  for (const change of [{ kind: 'move' } as const, { kind: 'remove', id: q.members.find((m) => m.id !== q.primary)!.id } as const]) {
    assert.throws(() => nextRoster(stolen, change, signer, 1), (e: { code?: string }) => e.code === 'wrong-key');
  }
  // Nor with a network seed that is not the network's.
  assert.throws(() => nextRoster(q, { kind: 'move' }, { ...signer, network: quantumNetworkKey(new Uint8Array(32)) }, 1), InvalidError);
});

test('quantumProblem never throws, whatever it is given', () => {
  const r = named['moved, all recorded']!;
  for (const x of [null, 1, 'x', [], {}, { ...r, members: null }, { ...r, members: [null] }, { ...r, signaturePq: {} }, { ...r, networkKeyPq: [] }]) {
    assert.equal(typeof quantumProblem(x), 'string');
  }
});
