// Groups 3, 4 and 5 of section 13.11, from spec/vectors/client.json, and what they do not show.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { b64u, fromHex, toHex, utf8 } from '../src/bytes.js';
import { sha256 } from '../src/crypto.js';
import { InvalidError } from '../src/errors.js';
import { canonicalize } from '../src/jcs.js';
import * as published from '../src/index.js';
import { rosterProblem, rosterSigningBytes, rosterSize, signRoster, type Roster } from '../src/roster.js';
import { quantumIdentity, quantumNetworkKey, type QuantumIdentity } from '../src/quantum.js';
import {
  createMovedNetwork,
  ENTRY_FULL_BYTES,
  fullSize,
  hasRoom,
  isMoved,
  membersOverLimit,
  nextRoster,
  placeQuantum,
  quantumAcceptance,
  quantumProblem,
  resignHolds,
  quantumSigningBytes,
  signBody,
  startOn,
  type QuantumRoster,
} from '../src/quantum-roster.js';
import {
  answerReturn,
  arrivesDuringReturn,
  beginReturn,
  leaveDuringReturn,
  openQuestions,
  resignDuringReturn,
  sessionDuringReturn,
  settleReturn,
  type Return,
  type ReturnQuestion,
} from '../src/quantum-return.js';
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
  const listed = [...all.filter((_, i) => !(c.skip ?? []).includes(i))].map((q) => ({
    id: q.identity.id,
    ed25519: b64u(q.identity.ed25519.pub),
    x25519: b64u(q.identity.x25519.pub),
    ...(c.moved || c.fields ? { pq: q.pq } : {}),
    ...(c.fields ? { k: 1 } : {}),
  }));
  const body = {
    network: net.key.id,
    version: c.version,
    issuedAt: 1790000000000,
    relay: c.relayBytes === 0 ? '' : 'wss://r.example/'.padEnd(c.relayBytes, 'a'),
    networkKey: b64u(net.key.ed25519.pub),
    primary: all[0]!.identity.id,
    members: [...listed, ...(c.extra ?? [])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    ...(c.fields ? { note: 'n' } : {}),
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
  for (const c of v.pairing.room) assert.equal(hasRoom(named[c.roster] ?? crowds.get(c.roster)!), c.room, c.roster);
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
    if (c.error) {
      const anchor = c.anchorInvalid ? v.rosters.invalid.find((x: { name: string }) => x.name === c.anchorInvalid).roster : at(c.anchor);
      assert.throws(() => startOn(at(c.stored), anchor), (e: { code?: string }) => e.code === c.error, c.name);
      assert.throws(() => beginReturn(anchor, at(c.stored), 'a'.repeat(26)), (e: { code?: string }) => e.code === c.error, c.name);
      continue;
    }
    const s = startOn(at(c.stored), at(c.anchor), c.networkKeyPq);
    assert.equal(s.roster, at(c.starts), c.name);
    assert.equal(s.anchor, at(c.anchorAfter), c.name);
    assert.equal(s.disbelieved, c.disbelieved, c.name);
  }
  // Whatever is there in an anchor's place is not "no anchor".
  for (const x of [{}, '', 0, false]) assert.throws(() => startOn(named['unmoved'], x as unknown as Roster), InvalidError);
});

const rosterNamed = (name: string) => named[name] ?? crowds.get(name)!;
/** A roster signed, as recorded: by name, by digest, or none. */
const sameAs = (r: Roster | null, want: { roster?: string | null; sha256?: string }, what: string) => {
  if (want.sha256) assert.equal(r && digest(r), want.sha256, what);
  else if (!want.roster) assert.equal(r, null, what);
  else same(r, rosterNamed(want.roster), what);
};
const keyOf = (q: ReturnQuestion) => (q.kind === 'relay' ? 'relay' : `${q.kind} ${q.id}`);

for (const c of v.returning) {
  test(`group 5: a primary returns: ${c.name}`, () => {
    const signer = signerOf(c);
    const [anchor, stored] = [rosterNamed(c.anchor) as QuantumRoster, rosterNamed(c.stored)];
    const self = signer.identity.identity.id;
    const s = beginReturn(anchor, stored, self, c.given);
    assert.equal(s.waiting !== null, c.waits);
    assert.equal(s.above, c.above);
    assert.deepEqual(s.lapsed, c.lapsed ? c.given : null);
    if (!s.waiting) return;
    let r: Return = s.waiting;
    const check = (want: { open: string[]; answers: unknown; roster?: string | null; sha256?: string }, what: string) => {
      assert.deepEqual(openQuestions(r).map(keyOf), want.open, what);
      assert.deepEqual(r.answers, want.answers, what);
      sameAs(settleReturn(r, signer, c.now), want, what);
    };
    check(c.start, 'at the start');
    for (const [id, yes] of Object.entries(c.sessions ?? {})) assert.equal(sessionDuringReturn(r, id), yes);
    for (const [i, step] of c.steps.entries()) {
      const what = `step ${i + 1}`;
      if (step.arrives) {
        const a = arrivesDuringReturn(r, rosterNamed(step.arrives));
        assert.equal(a.outcome, step.outcome, what);
        if (a.outcome === 'primary-no-more') {
          assert.deepEqual([a.open.map(keyOf), a.gone], [step.open, step.gone], what);
          continue;
        }
        if (a.outcome === 'settles') {
          assert.deepEqual(a.remove, step.remove, what);
          const kind = a.roster.primary === self ? 'remove' : 'claim';
          sameAs(nextRoster(a.roster, { kind, ids: a.remove }, signer, c.now), step, what);
          continue;
        }
        if (a.outcome === 'new-anchor') r = a.waiting;
      } else if (step.restart) r = beginReturn(r.anchor, stored, self, JSON.parse(JSON.stringify(r.answers))).waiting!;
      else if (step.leave) {
        r = leaveDuringReturn(r, step.leave);
        assert.equal(sessionDuringReturn(r, step.leave), false);
        assert.equal(leaveDuringReturn(r, step.leave), r, 'said twice');
      } else if (step.resign) {
        assert.equal(resignDuringReturn(r, self, step.message), null);
        r = resignDuringReturn(r, step.resign, step.message)!;
        assert.equal(resignDuringReturn(r, step.resign, step.message), null, 'no session is left to resign on');
      } else {
        const [kind, id] = step.answer.split(' ');
        const run = () => answerReturn(r, { kind, id } as ReturnQuestion, step.yes);
        if (step.error) assert.throws(run, (e: { code?: string }) => e.code === step.error, what);
        else r = run();
      }
      check(step, what);
    }
  });
}

test('group 5: a resign is judged by who signed it, and not by its time', () => {
  const { roster, cases } = v.resigning;
  assert.ok(cases.length > 10);
  for (const c of cases) assert.equal(resignHolds(named[roster]!, c.from, c.message), c.taken, c.name);
});

test('a return: what is refused', () => {
  const c = v.returning.find((x: { name: string }) => x.name === 'everything confirmed');
  const signer = signerOf(c);
  const self = signer.identity.identity.id;
  const { waiting } = beginReturn(named[c.anchor]!, named[c.stored]!, self);
  assert.throws(() => leaveDuringReturn(waiting!, self), InvalidError);
  assert.throws(() => leaveDuringReturn(waiting!, 'a'.repeat(26)), InvalidError);
  assert.throws(() => answerReturn(waiting!, { kind: 'added', id: self, member: named[c.anchor]!.members[0]! }, true), InvalidError);
  const added = openQuestions(waiting!)[0]!;
  assert.ok(added.kind === 'added');
  assert.throws(() => answerReturn(leaveDuringReturn(waiting!, added.id), added, true), InvalidError);
});

test('a primary whose own entry has another key signs nothing (wrong-key)', () => {
  const q = named['moved, all recorded']!;
  const net = quantumNetworkKey(fromHex(v.rosters.crowdNetworkSeed));
  const { signature: _s, signaturePq: _p, ...body } = q;
  const stolen = signBody({ ...body, members: body.members.map((m) => (m.id === q.primary ? { ...m, pq: b64u(new Uint8Array(32)) } : m)) }, net, source);
  const signer = { identity: identityOf(v.rosters.crowdPrimarySeed), network: net, source };
  for (const change of [{ kind: 'move' } as const, { kind: 'remove', ids: [q.members.find((m) => m.id !== q.primary)!.id] } as const]) {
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
