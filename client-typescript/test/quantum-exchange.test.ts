// Section 13's session handshake, enrolment and expiry, and pairing: groups 7, 9 and 10 of
// 13.11 from spec/vectors/client.json, and what fresh randomness and a hostile peer add.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { concat, fromB64u, fromHex, randomBytes, toHex, utf8 } from '../src/bytes.js';
import { parsePairingLink, parsePairingParams } from '../src/code.js';
import { seal } from '../src/crypto.js';
import { canonicalize } from '../src/jcs.js';
import type { CipherState } from '../src/noise.js';
import { hybridPsk, quantumIdentity, quantumNetworkKey } from '../src/quantum.js';
import {
  beginExpiry,
  enrolMessage,
  EnrolRefusals,
  enrolRetryMs,
  enrolSigningBytes,
  expiryHeard,
  expiryPaused,
  expiryRoster,
  expiryShown,
  judgeEnrolment,
  ownRecord,
  reviewExpiry,
  type ExpiryWarning,
} from '../src/quantum-enrolment.js';
import {
  buildQuantumAddress,
  buildQuantumLink,
  buildQuantumParams,
  cutPieces,
  formatLongCode,
  generateLongCode,
  normalizeLongCode,
  PieceReader,
  QuantumNewcomer,
  quantumPairPrologue,
  quantumPairPsk,
  QuantumPrimary,
  readScanned,
} from '../src/quantum-pairing.js';
import { createMovedNetwork, hasRoom, nextRoster, type QuantumRoster } from '../src/quantum-roster.js';
import { answerInit, QuantumInitiator, quantumSessionPrologue, readVersionField, versionField, type Responding } from '../src/quantum-session.js';
import { memberFromIdentity, type Roster } from '../src/roster.js';
import { edited } from '../scripts/quantum-exchange-vectors.js';
import { fixedSource } from '../scripts/quantum-vectors.js';

const v = JSON.parse(readFileSync(new URL('../../spec/vectors/client.json', import.meta.url), 'utf8')).quantum;
const named: Record<string, Roster> = v.rosters.named;
const at = (name: string): Roster => {
  assert.ok(named[name], name);
  return named[name];
};
const keyOf = (c: CipherState) => toHex((c as unknown as { k: Uint8Array }).k);
const NONE = new Uint8Array(0);

// ── Sessions ──

const s = v.sessions;
const sessionSource = fixedSource(fromHex(s.inputs.kemSeed), fromHex(s.inputs.m));
const who = (name: string) => quantumIdentity(fromHex(s.seeds[name]));
const beginOf = (hs: any) =>
  new QuantumInitiator({
    identity: who(hs.initiator),
    roster: at(hs.initiatorRoster),
    peer: who(hs.responder).identity.id,
    index: hs.index,
    stamp: BigInt(hs.stamp),
    source: sessionSource,
    fixedEphemeral: fromHex(s.inputs.initiatorEphemeral),
  });
const responding = (over: Partial<Responding>): Responding => ({
  identity: who('primary'),
  roster: at('moved, all recorded'),
  from: who('second').identity.id,
  admit: () => true,
  stampFloor: 0n,
  stampCeiling: 2n ** 63n,
  newIndex: () => s.handshakes[0].responderIndex,
  source: sessionSource,
  fixedEphemeral: fromHex(s.inputs.responderEphemeral),
  ...over,
});

test('group 7: whole handshakes', () => {
  assert.ok(s.handshakes.length >= 2);
  for (const hs of s.handshakes) {
    const i = beginOf(hs);
    assert.equal(toHex(i.body), hs.init, hs.name);
    assert.equal(i.body.length, 6562);
    const r = answerInit(i.body, responding({ roster: at(hs.responderRoster), from: who(hs.initiator).identity.id }));
    assert.ok(r.accepted, hs.name);
    assert.equal(toHex(r.body), hs.resp, hs.name);
    assert.equal(r.body.length, 6414);
    const o = i.onResp(who(hs.responder).identity.id, r.body, at(hs.initiatorRoster));
    assert.ok(o.accepted, hs.name);
    const ek = fromHex(hs.ek);
    assert.equal(toHex(quantumSessionPrologue({ network: at(hs.responderRoster).network, initiator: who(hs.initiator).identity.id, responder: who(hs.responder).identity.id, index: hs.index, ek })), hs.prologue);
    assert.equal(toHex(hybridPsk('frontier-link/2/session-psk', fromHex(hs.secret), ek, fromHex(hs.ct))), hs.psk);
    assert.equal(hs.m1, hs.prologue + hs.init.slice(2 * 1189, 2 * 1301));
    assert.equal(hs.m2, hs.m1 + hs.resp.slice(0, 8) + hs.resp.slice(2 * 9, 2 * 1153));
    assert.deepEqual([r.index, r.peerIndex, o.peerIndex, r.stamp], [hs.responderIndex, hs.index, hs.responderIndex, BigInt(hs.stamp)]);
    assert.deepEqual([r.version, r.moved, o.version, o.moved], [hs.initiatorShows.version, hs.initiatorShows.moved, hs.responderShows.version, hs.responderShows.moved]);
    assert.deepEqual([r.peerKey, o.peerKey], [who(hs.initiator).mldsa.publicKey, who(hs.responder).mldsa.publicKey]);
    for (const t of [r.transport, o.transport]) assert.equal(toHex(t.handshakeHash), hs.handshakeHash);
    assert.deepEqual([keyOf(o.transport.send), keyOf(r.transport.recv)], [hs.keys.toResponder, hs.keys.toResponder]);
    assert.deepEqual([keyOf(o.transport.recv), keyOf(r.transport.send)], [hs.keys.toInitiator, hs.keys.toInitiator]);
    assert.equal(toHex(o.transport.send.encryptWithAd(NONE, utf8(hs.first.toResponder.text))), hs.first.toResponder.ciphertext);
    assert.equal(toHex(r.transport.send.encryptWithAd(NONE, utf8(hs.first.toInitiator.text))), hs.first.toInitiator.ciphertext);
  }
});

test('group 7: what a responder makes of an init', () => {
  assert.ok(s.inits.length >= 36);
  for (const c of s.inits) {
    let indices = 0;
    const got = answerInit(
      edited(fromHex(s.handshakes[0].init), c.edit),
      responding({
        identity: who(c.responder),
        roster: at(c.roster),
        from: c.from,
        admit: () => c.budget,
        stampFloor: BigInt(c.stampFloor),
        stampCeiling: BigInt(c.stampCeiling),
        newIndex: () => (indices++, 7),
      }),
    );
    assert.equal(got.accepted, c.accepted, c.name);
    assert.equal(indices, c.accepted ? 1 : 0, c.name);
    if (got.accepted) assert.equal(Number(got.stamp), c.stamp, c.name);
    else assert.deepEqual([got.step, got.refused ?? 0, got.failed, got.hint], [c.step, c.refused, c.failed, c.hint], c.name);
  }
});

test('group 7: what an initiator makes of a resp', () => {
  assert.ok(s.resps.length >= 22);
  for (const c of s.resps) {
    const hs = s.handshakes[c.handshake];
    const i = beginOf(hs);
    const got = i.onResp(c.from, edited(fromHex(hs.resp), c.edit), at(c.roster));
    assert.equal(got.accepted ? 0 : got.step, c.step, c.name);
    assert.equal(i.onResp(who(hs.responder).identity.id, fromHex(hs.resp), at(c.roster)).accepted, c.step === 1 || c.step === 2, `${c.name}: then the genuine one`);
  }
  const ended = beginOf(s.handshakes[0]);
  ended.end();
  assert.equal(ended.onResp(who('primary').identity.id, fromHex(s.handshakes[0].resp), at('moved, all recorded')).accepted, false);
});

test('group 7: a version and the bit beside it', () => {
  for (const c of s.versions) assert.deepEqual(readVersionField(BigInt(`0x${c.bits}`)), { version: c.version, moved: c.moved });
  assert.equal(versionField(at('unmoved')), 12n);
  assert.equal(versionField(at('moved, all recorded')), (1n << 63n) | 13n);
});

test('a handshake on fresh randomness: no two alike, and messages both ways', () => {
  const [a, b] = [who('second'), who('primary')];
  const roster = at('moved, all recorded');
  const begin = () => new QuantumInitiator({ identity: a, roster, peer: b.identity.id, index: 5, stamp: 1n });
  const [i, again] = [begin(), begin()];
  assert.notDeepEqual(i.body.slice(5, 1189), again.body.slice(5, 1189));
  const r = answerInit(i.body, { identity: b, roster, from: a.identity.id, admit: () => true, stampFloor: 0n, stampCeiling: 9n, newIndex: () => 6 });
  assert.ok(r.accepted);
  assert.equal(again.onResp(b.identity.id, r.body, roster).accepted, false, 'made for another init');
  const o = i.onResp(b.identity.id, r.body, roster);
  assert.ok(o.accepted);
  for (const [from, to] of [[o.transport.send, r.transport.recv], [r.transport.send, o.transport.recv]] as const) {
    for (const text of ['one', 'two']) assert.deepEqual(to.decryptWithAd(NONE, from.encryptWithAd(NONE, utf8(text))), utf8(text));
  }
  assert.throws(() => new QuantumInitiator({ identity: a, roster, peer: who('fourth').identity.id, index: 5, stamp: 1n }), (e: any) => e.code === 'invalid');
});

test('ids off the roster never cost a signature, nor a spent budget any work', () => {
  const init = fromHex(s.handshakes[0].init);
  let work = 0;
  const watched = { ...sessionSource, encapsulate: () => (work++, assert.fail()), sign: () => (work++, assert.fail()) };
  let asked = 0;
  answerInit(init.slice(1), responding({ admit: () => (asked++, true), source: watched }));
  assert.equal(asked, 0, 'a malformed body spends no budget');
  for (const over of [{ admit: () => false }, { from: who('fourth').identity.id }, { stampFloor: 2n ** 62n }]) {
    assert.equal(answerInit(init, responding({ ...over, source: watched })).accepted, false);
  }
  assert.equal(work, 0);
});

// ── Enrolment and expiry ──

const e = v.enrolment;

test('group 9: the enrolment message, and what a primary makes of one', () => {
  const third = quantumIdentity(fromHex(e.seeds.third));
  assert.equal(toHex(enrolSigningBytes({ network: e.network, node: third.identity.id, key: third.mldsa.publicKey })), e.signedBytes);
  assert.equal(toHex(enrolMessage(third, e.network, fixedSource(NONE, NONE))), e.message);
  const genuine = fromHex(e.message).slice(1);
  assert.ok(e.cases.length >= 27);
  for (const c of e.cases) {
    const got = judgeEnrolment({
      roster: at(c.roster),
      from: quantumIdentity(fromHex(e.seeds[c.from])).identity.id,
      message: c.hex ? fromHex(c.hex) : c.text === undefined ? genuine : utf8(c.text),
      sessionKey: c.session ? quantumIdentity(fromHex(e.seeds[c.session])).mldsa.publicKey : undefined,
      awaiting: c.awaiting,
    });
    const { outcome, reason, id, pq } = c;
    assert.deepEqual(got, JSON.parse(JSON.stringify({ outcome, reason, id, pq })), c.name);
  }
  // Hedged, as a client makes it, and recorded in the next roster.
  const roster = at('moved, one unrecorded');
  const got = judgeEnrolment({ roster, from: third.identity.id, message: enrolMessage(third, e.network).slice(1), sessionKey: third.mldsa.publicKey, awaiting: false });
  assert.ok(got.outcome === 'taken');
  const signer = { identity: quantumIdentity(fromHex(e.seeds.primary)), network: quantumNetworkKey(fromHex(v.networkKeys[0].networkSeed)) };
  const next = nextRoster(roster, { kind: 'record', members: [got] }, signer, 1790000000000)!;
  assert.equal(ownRecord(next, third), 'recorded');
});

test('group 9: refusals told, the own entry, and when to try again', () => {
  const log = new EnrolRefusals();
  for (const t of e.told) assert.deepEqual(log.add(t.id, t.reason, t.at), t.times ? { id: t.id, reason: t.reason, times: t.times } : null, `${t.at}`);
  const { id } = e.told[0];
  assert.equal(log.last(id), 'not-now');
  log.forget(id);
  assert.equal(log.last(id), undefined);
  assert.equal(log.add(id, 'not-now', e.told.at(-1).at)?.times, 1);
  for (const o of e.own) assert.equal(ownRecord(at(o.roster), quantumIdentity(fromHex(o.seed))), o.record, o.roster);
  assert.deepEqual(e.retries.map((_: number, i: number) => enrolRetryMs(i + 1)), e.retries);
  assert.equal(enrolRetryMs(100_000), 600_000);
});

for (const c of v.expiry.cases) {
  test(`group 9: expiry: ${c.name}`, () => {
    let clock = 1e9;
    let stored: unknown = JSON.parse(JSON.stringify(c.stored ?? {}));
    let held = at(c.roster);
    let refusals = new EnrolRefusals();
    let enrolled: string[] = [];
    let x = beginExpiry(held, stored);
    let got: { warnings: ExpiryWarning[]; expired: string[]; stores: number };
    const review = () => {
      const r = reviewExpiry(x, { refusals, enrolled });
      x = r.expiry;
      got.warnings.push(...r.warnings);
      got.expired = r.expired;
      if (r.store) (stored = JSON.parse(JSON.stringify(r.store))), got.stores++;
    };
    for (const [i, step] of c.steps.entries()) {
      got = { warnings: [], expired: [], stores: 0 };
      if (step.every) {
        for (let n = 0; n < step.times; n++) {
          x = expiryHeard(x, (clock += step.every));
          review();
        }
      } else {
        if (step.pause) x = expiryPaused(x);
        else if (step.seen) x = expiryShown(x, step.seen);
        else if (step.roster) x = expiryRoster(x, (held = at(step.roster)));
        else if (step.refused) refusals.add(step.refused, step.reason, clock);
        else if (step.enrolled) enrolled = step.enrolled;
        else if (step.restart) {
          [refusals, enrolled] = [new EnrolRefusals(), []];
          x = beginExpiry(held, step.restart === 'with the counts' ? stored : undefined);
        }
        review();
      }
      const counts = [...x.counts];
      assert.deepEqual(Object.fromEntries(counts.map(([id, k]) => [id, k.counted])), step.counted, `step ${i}`);
      assert.deepEqual(Object.fromEntries(counts.filter(([, k]) => k.shown !== undefined).map(([id, k]) => [id, k.shown])), step.shown, `step ${i}`);
      assert.deepEqual(got, { warnings: step.warnings, expired: step.expired, stores: step.stores }, `step ${i}`);
    }
  });
}

// ── Pairing ──

const p = v.pairing;
const x = p.exchange;
const pairSource = fixedSource(fromHex(x.kemSeed), fromHex(x.m));
const fourth = quantumIdentity(fromHex(x.newcomerSeed));
const newcomer = (code = x.code) => new QuantumNewcomer({ network: x.network, code, codeId: fromB64u(x.codeId), source: pairSource, fixedEphemeral: fromHex(x.newcomerEphemeral) }, fourth);
const primary = (code = x.code) => new QuantumPrimary({ network: x.network, code, codeId: fromB64u(x.codeId), source: pairSource, fixedEphemeral: fromHex(x.primaryEphemeral) });
const code = (want: string | null) => (err: any) => err.code === want;

test('group 10: one whole exchange, its frames, and the code as typed', () => {
  // The code as a person may type it.
  const typed = formatLongCode(x.code).toLowerCase().replaceAll('0', 'o').replaceAll('1', 'l');
  const [a, b] = [newcomer(typed), primary()];
  const p1 = a.p1();
  assert.equal(toHex(p1), x.p1);
  assert.deepEqual(cutPieces(p1).map(toHex), x.p1Pieces);
  const [ek, ct] = [fromHex(x.ek), fromHex(x.ct)];
  assert.equal(toHex(quantumPairPrologue(x.network, fromB64u(x.codeId), ek)), x.prologue);
  assert.equal(toHex(quantumPairPsk(fromHex(x.secret), normalizeLongCode(typed), ek, ct)), x.psk);
  const p2 = b.onP1(p1);
  assert.equal(toHex(p2), x.p2);
  const t = (b as any).transport;
  assert.deepEqual([keyOf(t.recv), keyOf(t.send), toHex(t.handshakeHash)], [x.keys.toPrimary, x.keys.toNewcomer, x.handshakeHash]);
  const p3 = a.onP2(p2);
  assert.equal(toHex(p3), x.p3);
  assert.equal(toHex(seal(fromHex(x.keys.toPrimary), 0n, NONE, utf8(x.p3Text))), x.p3);
  assert.deepEqual(b.onP3(p3), { ...memberFromIdentity(fourth.identity), pq: fourth.pq });
  const p4 = b.p4(at(x.roster));
  assert.equal(toHex(p4), x.p4);
  assert.deepEqual(a.onP4(p4), at(x.roster));
});

test('group 10: what is refused', () => {
  const genuine = (name: string) => fromHex(x[name.toLowerCase()]);
  for (const c of p.refused) {
    const bytes = edited(genuine(c.message), c.edit);
    const [a, b] = [newcomer(), primary()];
    const failed = { P1: () => b.onP1(bytes), P2: () => a.onP2(bytes), P3: () => (b.onP1(genuine('P1')), b.onP3(bytes)), P4: () => (a.onP2(genuine('P2')), a.onP4(bytes)) }[c.message as 'P1'];
    assert.throws(failed, code('pairing'), `${c.message} ${c.name}`);
    // It has ended: the genuine message is not taken after it.
    const after = { P1: () => b.onP1(genuine('P1')), P2: () => a.onP2(genuine('P2')), P3: () => b.onP3(genuine('P3')), P4: () => a.onP4(genuine('P4')) }[c.message as 'P1'];
    assert.throws(after, code('pairing'), `${c.message} ${c.name}: then the genuine one`);
  }
  assert.throws(() => newcomer(p.wrongCode).onP2(fromHex(x.p2)), code('pairing'));
  for (const c of p.p3Texts) {
    const b = primary();
    b.onP1(fromHex(x.p1));
    const run = () => b.onP3(seal(fromHex(x.keys.toPrimary), 0n, NONE, utf8(c.text)));
    if (c.error) assert.throws(run, code(c.error), c.name);
    else assert.equal(run().pq, fourth.pq, c.name);
  }
  for (const c of p.p4Texts) {
    const a = newcomer();
    a.onP2(fromHex(x.p2));
    const text = c.text ?? canonicalize({ roster: at(c.roster) });
    assert.throws(() => a.onP4(seal(fromHex(x.keys.toNewcomer), 0n, NONE, utf8(text))), code(c.error), c.name);
  }
  const [a, full] = [newcomer(), primary()];
  assert.throws(() => full.p4Full(), code('pairing'), 'P4 before P3');
  full.onP1(fromHex(x.p1));
  assert.throws(() => full.p4(at(x.roster)), code('pairing'), 'P4 before P3');
  full.onP3(a.onP2(fromHex(x.p2)));
  const p4 = full.p4Full();
  assert.equal(toHex(p4), p.p4Full);
  assert.throws(() => a.onP4(p4), code('roster-full'));
});

test('group 10: pieces', () => {
  const p1 = fromHex(x.p1);
  for (const cut of p.cuts) {
    const reader = PieceReader.forPrimary();
    let from = 0;
    for (const [i, n] of cut.entries()) {
      const more = i < cut.length - 1;
      const got = reader.take(concat(Uint8Array.of(more ? 1 : 0), p1.slice(from, (from += n))));
      assert.deepEqual(got, more ? null : p1);
    }
  }
  assert.ok(p.reading.length >= 15);
  for (const c of p.reading) {
    const reader = c.side === 'primary' ? PieceReader.forPrimary() : PieceReader.forNewcomer();
    const run = () => {
      let got: Uint8Array | null = null;
      for (const [flags, bytes] of c.pieces) got = reader.take(flags < 0 ? NONE : concat(Uint8Array.of(flags), new Uint8Array(bytes)));
      return got as Uint8Array | null;
    };
    if (c.bytes === null) assert.throws(run, code('pairing'), c.name);
    else assert.equal(run()?.length, c.bytes, c.name);
  }
  // The largest roster there may be goes to a newcomer whole.
  const largest = new Uint8Array(65000 + '{"roster":}'.length + 16);
  assert.deepEqual(PieceReader.forNewcomer().take(cutPieces(largest, 1_000_000)[0]!), largest);
});

test('group 10: the code, its parameters, the link, the address and the QR code', () => {
  assert.equal(formatLongCode(x.code), p.display);
  for (const c of p.typed) {
    if (c.code === null) assert.throws(() => normalizeLongCode(c.input), code('invalid'), c.input);
    else assert.equal(normalizeLongCode(c.input), c.code);
  }
  for (const b of p.built) {
    const { network, code: c, codeId, relay } = b;
    const parts = { network, code: c, relay, ...(codeId ? { codeId } : {}) };
    assert.equal(buildQuantumParams(parts), b.params);
    assert.equal(buildQuantumLink(parts), b.link);
    assert.equal(b.qr, b.link);
    assert.equal(buildQuantumAddress(b.address, parts), b.web);
    assert.equal(buildQuantumAddress(`${b.address}/`, parts), b.web);
    for (const text of [b.params, b.link, b.web]) assert.deepEqual(readScanned(text), { ...parts, codeId: codeId ?? 'AAAAAAAAAAA' });
    for (const bad of p.badAddresses) assert.throws(() => buildQuantumAddress(bad, parts), code('invalid'), bad);
    // An old reader refuses it, before it dials.
    assert.throws(() => parsePairingParams(b.params), code('invalid'));
    assert.throws(() => parsePairingLink(b.link));
  }
  const relay = p.built[1].relay;
  assert.ok(p.reads.length >= 22);
  for (const r of p.reads) {
    if (r.ok) assert.deepEqual(readScanned(r.text), { network: x.network, code: x.code, codeId: x.codeId, relay }, r.name);
    else {
      assert.throws(() => readScanned(r.text), (err: any) => err.code === 'invalid' && !err.message.includes(x.code) && !err.message.includes('ABCD0123'), r.name);
    }
  }
  const made = new Set(Array.from({ length: 200 }, generateLongCode));
  assert.equal(made.size, 200);
  for (const c of made) assert.equal(normalizeLongCode(c), c);
  // Every character comes up: 5000 draws miss one of 32 with a chance below 10^-66.
  assert.equal(new Set([...made].join('')).size, 32);
});

test('a pairing on fresh randomness; and room for one more', () => {
  const net = quantumNetworkKey(randomBytes(32));
  const signer = { identity: quantumIdentity(randomBytes(32)), network: net };
  const first = createMovedNetwork({ signer, relay: 'wss://r.example/v1', now: 1 });
  const joining = quantumIdentity(randomBytes(32));
  const of = { network: net.key.id, code: generateLongCode(), codeId: randomBytes(8) };
  const [a, b] = [new QuantumNewcomer(of, joining), new QuantumPrimary(of)];
  const member = b.onP3(a.onP2(b.onP1(a.p1())));
  const roster = nextRoster(first, { kind: 'add', member }, signer, 2)!;
  assert.deepEqual(a.onP4(b.p4(roster)), roster);
  assert.equal(ownRecord(roster, joining), 'recorded');

  assert.ok(hasRoom(roster));
  // Full at 290: seen on the vectors' own largest network, and on that without its last member.
  const largest = at('moved, exactly 65000 bytes') as QuantumRoster;
  assert.equal(hasRoom(largest), false);
});
