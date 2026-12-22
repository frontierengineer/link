// Groups 7, 9 and 10 of section 13.11 in the `quantum` block of spec/vectors/client.json: the
// session handshake, enrolment and expiry, and pairing. What must come of each case is written
// here by hand, and generation stops where the client says otherwise.

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { b64u, concat, fromB64u, fromHex, toHex, u32be, utf8 } from '../src/bytes.js';
import { seal } from '../src/crypto.js';
import { canonicalize } from '../src/jcs.js';
import type { CipherState } from '../src/noise.js';
import { EphemeralKem, hybridPsk, KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES, quantumIdentity, SIGN_CONTEXT, type QuantumIdentity, type QuantumSource } from '../src/quantum.js';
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
  type EnrolOutcome,
  type EnrolRefusal,
  type ExpiryWarning,
} from '../src/quantum-enrolment.js';
import {
  buildQuantumAddress,
  buildQuantumLink,
  buildQuantumParams,
  cutPieces,
  formatLongCode,
  normalizeLongCode,
  PieceReader,
  QuantumNewcomer,
  quantumPairPrologue,
  quantumPairPsk,
  QuantumPrimary,
  readScanned,
} from '../src/quantum-pairing.js';
import { answerInit, INIT_BYTES, QuantumInitiator, quantumSessionPrologue, readVersionField, type InitOutcome } from '../src/quantum-session.js';
import type { Roster } from '../src/roster.js';
import { fixedSource } from './quantum-vectors.js';

const seedHex = (n: number) => toHex(Uint8Array.from({ length: 32 }, (_, i) => (n * 16 + i) & 0xff));
const now = 1790000000000;
const DAY = 86_400_000;

function expect(what: string, got: unknown, want: unknown): void {
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error(`vector: ${what}: ${JSON.stringify(got)}, and not ${JSON.stringify(want)}`);
}

function codeOf(f: () => unknown): string | null {
  try {
    f();
    return null;
  } catch (e) {
    return (e as { code?: string }).code ?? 'error';
  }
}

const keyOf = (c: CipherState) => (c as unknown as { k: Uint8Array }).k;

/** How a case's bytes differ from the genuine ones. */
export type Edit =
  /** The byte at this offset has its lowest bit changed. */
  | { flip: number }
  /** The byte at this offset is another. */
  | { at: number; byte: number }
  /** Cut off at this length, or filled up to it with zeros. */
  | { length: number }
  /** Quite other bytes. */
  | { body: string }
  | Record<string, never>;

export function edited(genuine: Uint8Array, e: Edit): Uint8Array {
  if ('body' in e) return fromHex(e.body as string);
  const out = genuine.slice(0, 'length' in e ? (e.length as number) : undefined);
  if ('flip' in e) out[e.flip as number]! ^= 1;
  if ('at' in e) out[e.at as number] = e.byte as number;
  return 'length' in e ? concat(out, new Uint8Array((e.length as number) - out.length)) : out;
}

export function buildExchanges(named: Record<string, Roster>): object {
  const roster = (name: string): Roster => {
    if (!named[name]) throw new Error(`vector: no roster ${name}`);
    return named[name];
  };
  const seeds = { primary: seedHex(1), second: seedHex(2), third: seedHex(3), fourth: seedHex(4) };
  const ids = Object.fromEntries(Object.entries(seeds).map(([k, s]) => [k, quantumIdentity(fromHex(s))])) as Record<keyof typeof seeds, QuantumIdentity>;
  const id = (who: keyof typeof seeds) => ids[who].identity.id;
  const recorded = 'moved, all recorded';
  const partly = 'moved, one unrecorded';
  return {
    sessions: sessions(),
    enrolment: enrolment(),
    expiry: expiry(),
    pairing: pairing(),
  };

  // ── Group 7 ──

  function sessions() {
    const inputs = {
      kemSeed: seedHex(9) + seedHex(10),
      m: seedHex(11),
      initiatorEphemeral: seedHex(12),
      responderEphemeral: seedHex(13),
    };
    const source = fixedSource(fromHex(inputs.kemSeed), fromHex(inputs.m));
    const [index, responderIndex, stamp] = [0x0a0b0c0d, 0x01020304, BigInt(now)];
    const W = 600_000;

    const begin = (who: QuantumIdentity, peer: string, held: string, over: { index?: number; stamp?: bigint; source?: QuantumSource } = {}) =>
      new QuantumInitiator({ identity: who, roster: roster(held), peer, index, stamp, source, fixedEphemeral: fromHex(inputs.initiatorEphemeral), ...over });
    interface At {
      responder: keyof typeof seeds;
      roster: string;
      from: string;
      stampFloor: number;
      stampCeiling: number;
      budget: boolean;
    }
    const answer = (body: Uint8Array, at: At, src = source, identity = ids[at.responder]) =>
      answerInit(body, {
        identity,
        roster: roster(at.roster),
        from: at.from,
        admit: () => at.budget,
        stampFloor: BigInt(at.stampFloor),
        stampCeiling: BigInt(at.stampCeiling),
        newIndex: () => responderIndex,
        source: src,
        fixedEphemeral: fromHex(inputs.responderEphemeral),
      });
    const usual = (from: string, held = recorded): At => ({ responder: 'primary', roster: held, from, stampFloor: now - W, stampCeiling: now + W, budget: true });

    const { publicKey: ek, secretKey: dk } = ml_kem768.keygen(fromHex(inputs.kemSeed));
    const { cipherText: ct, sharedSecret: secret } = ml_kem768.encapsulate(ek, fromHex(inputs.m));
    const whole = (name: string, initiator: keyof typeof seeds, initiatorRoster: string, responderRoster: string) => {
      const i = begin(ids[initiator], id('primary'), initiatorRoster);
      const r = answer(i.body, usual(id(initiator), responderRoster));
      if (!r.accepted) throw new Error(`vector: ${name}: refused at ${r.step}`);
      const o = i.onResp(id('primary'), r.body, roster(initiatorRoster));
      if (!o.accepted) throw new Error(`vector: ${name}: the initiator refused at ${o.step}`);
      const prologue = quantumSessionPrologue({ network: roster(recorded).network, initiator: id(initiator), responder: id('primary'), index, ek });
      const m1 = concat(prologue, i.body.slice(5 + KEM_PUBLIC_BYTES, 5 + KEM_PUBLIC_BYTES + 112));
      const m2 = concat(m1, u32be(responderIndex), r.body.slice(9, 9 + KEM_CIPHERTEXT_BYTES + 56));
      const keys = { toResponder: toHex(keyOf(o.transport.send)), toInitiator: toHex(keyOf(o.transport.recv)) };
      expect(`${name}: keys`, [toHex(keyOf(r.transport.recv)), toHex(keyOf(r.transport.send))], [keys.toResponder, keys.toInitiator]);
      const say = (from: CipherState, to: CipherState, text: string) => {
        const ciphertext = from.encryptWithAd(new Uint8Array(0), utf8(text));
        expect(`${name}: a message`, toHex(to.decryptWithAd(new Uint8Array(0), ciphertext)), toHex(utf8(text)));
        return { text, ciphertext: toHex(ciphertext) };
      };
      return {
        name,
        initiator,
        responder: 'primary',
        initiatorRoster,
        responderRoster,
        index,
        responderIndex,
        stamp: now,
        ek: toHex(ek),
        dk: toHex(dk),
        ct: toHex(ct),
        secret: toHex(secret),
        prologue: toHex(prologue),
        psk: toHex(hybridPsk('frontier-link/2/session-psk', secret, ek, ct)),
        m1: toHex(m1),
        m2: toHex(m2),
        init: toHex(i.body),
        resp: toHex(r.body),
        handshakeHash: toHex(o.transport.handshakeHash),
        keys,
        first: { toResponder: say(o.transport.send, r.transport.recv, 'from the initiator'), toInitiator: say(r.transport.send, o.transport.recv, 'from the responder') },
        /** What each side learns of the other's roster. */
        initiatorShows: { version: r.version, moved: r.moved },
        responderShows: { version: o.version, moved: o.moved },
      };
    };
    const handshakes = [
      whole('two recorded members', 'second', recorded, recorded),
      whole('an unrecorded initiator, whose own roster is not moved', 'third', 'unmoved', partly),
    ];
    expect('what an unmoved roster shows', handshakes[1]!.initiatorShows, { version: 12, moved: false });
    expect('what a moved roster shows', handshakes[1]!.responderShows, { version: 13, moved: true });

    // Inits, all to the primary. The first handshake's, edited, but where a whole body is given.
    const genuine = fromHex(handshakes[0]!.init);
    type Want = { accepted: true } | { accepted: false; step: number; refused?: number; failed?: boolean; hint?: boolean };
    const inits: object[] = [];
    const init = (name: string, e: Edit, want: Want, over: Partial<At> = {}) => {
      const at = { ...usual(id('second')), ...over };
      const got: InitOutcome = answer(edited(genuine, e), at);
      const brief = got.accepted ? { accepted: true } : { accepted: false, step: got.step, refused: got.refused ?? 0, failed: got.failed, hint: got.hint };
      const full = want.accepted ? want : { accepted: false, step: want.step, refused: want.refused ?? 0, failed: want.failed ?? false, hint: want.hint ?? false };
      expect(`init: ${name}`, brief, full);
      inits.push({ name, edit: e, ...at, ...full, ...(got.accepted ? { stamp: Number(got.stamp) } : {}) });
    };
    const drop = (step: number, failed = step >= 3): Want => ({ accepted: false, step, failed });
    const of = (i: QuantumInitiator): Edit => ({ body: toHex(i.body) });
    const at = { ek: 5, noise1: 5 + KEM_PUBLIC_BYTES, key: 1301, sig: 3253 };
    init('genuine', {}, { accepted: true });
    init('the index changed', { flip: 3 }, drop(3));
    init('the index 0', of(begin(ids.second, id('primary'), recorded, { index: 0 })), drop(1));
    init('another suite', { at: 4, byte: 1 }, drop(1));
    init('ek changed', { flip: at.ek + 100 }, drop(3));
    init("noise1's ephemeral changed", { flip: at.noise1 }, drop(3));
    init("noise1's static key changed", { flip: at.noise1 + 32 }, drop(3));
    init("noise1's payload changed", { flip: at.noise1 + 80 }, drop(3));
    init('the ML-DSA key changed', { flip: at.key + 7 }, drop(5));
    init('sig1 changed', { flip: at.sig + 7 }, drop(6));
    init('a byte short', { length: INIT_BYTES - 1 }, drop(1));
    init('a byte long', { length: INIT_BYTES + 1 }, drop(1));
    init('empty', { length: 0 }, drop(1));
    init('of the length of a resp', { length: 6414 }, drop(1));
    const signs = (body: Uint8Array, context: string, who = ids.second) => {
      // M1 as the body has it, signed anew.
      const prologue = quantumSessionPrologue({ network: roster(recorded).network, initiator: id('second'), responder: id('primary'), index, ek: body.slice(5, at.noise1) });
      return { body: toHex(concat(body.slice(0, at.sig), source.sign(who.mldsa, concat(prologue, body.slice(at.noise1, at.key)), context))) };
    };
    const otherEk = ml_kem768.keygen(fromHex(seedHex(14) + seedHex(15))).publicKey;
    init('another ek, with a valid signature over it', signs(concat(genuine.slice(0, 5), otherEk, genuine.slice(at.noise1)), SIGN_CONTEXT.sessionInit), drop(3));
    init("sig1 under sig2's context", signs(genuine, SIGN_CONTEXT.sessionResp), drop(6));
    init('sig1 by another key', signs(genuine, SIGN_CONTEXT.sessionInit, ids.third), drop(6));
    init('sent again to another responder', {}, drop(3), { responder: 'third' });
    init("sent again under another member's id", {}, drop(3), { from: id('third') });
    init('sent again under an id off the roster', {}, drop(3, false), { from: id('fourth') });
    const withKey = (who: QuantumIdentity, mldsaOf: QuantumIdentity): QuantumIdentity => ({ identity: who.identity, mldsa: mldsaOf.mldsa, pq: mldsaOf.pq });
    init("a recorded member's classical keys and another ML-DSA key", of(begin(withKey(ids.second, ids.fourth), id('primary'), recorded)), drop(5));
    init("an unrecorded member's classical keys and another ML-DSA key: nothing tells", of(begin(withKey(ids.third, ids.fourth), id('primary'), partly)), { accepted: true }, { from: id('third'), roster: partly });
    const otherStatic: QuantumIdentity = { ...ids.second, identity: { ...ids.second.identity, x25519: ids.fourth.identity.x25519 } };
    init("a member's id on another X25519 key", of(begin(otherStatic, id('primary'), recorded)), { accepted: false, step: 3, refused: 1, failed: true });
    init('an id off the roster, with a roster as old', of(begin(ids.fourth, id('primary'), recorded)), { accepted: false, step: 3, refused: 1 }, { from: id('fourth') });
    init('an id off the roster, with a newer roster', of(begin(ids.fourth, id('primary'), 'moved, a fourth member')), { accepted: false, step: 3, refused: 1, hint: true }, { from: id('fourth') });
    const overModulus = ek.slice();
    overModulus[0] = 3329 & 0xff;
    overModulus[1] = (overModulus[1]! & 0xf0) | (3329 >> 8);
    const badEk: QuantumSource = { ...source, kemKeyPair: () => new EphemeralKem(overModulus, dk) };
    init('an ek with a coefficient of q, and all else genuine', of(begin(ids.second, id('primary'), recorded, { source: badEk })), drop(7));
    init('stamped as the last one accepted', {}, drop(4), { stampFloor: now });
    init('stamped a millisecond after the last one accepted', {}, { accepted: true }, { stampFloor: now - 1 });
    init('stamped as far ahead as is taken: 10 minutes', {}, { accepted: true }, { stampFloor: 0, stampCeiling: now });
    init('stamped a millisecond further ahead', {}, drop(4), { stampFloor: 0, stampCeiling: now - 1 });
    init('a budget spent', {}, drop(2), { budget: false });
    init('a budget spent, of an id off the roster', {}, { accepted: false, step: 2, hint: true }, { from: id('fourth'), budget: false });
    init('malformed, with a budget spent', { length: 5 }, drop(1), { budget: false });
    init('an old init, from a member', { length: 116 }, { accepted: false, step: 1, refused: 2 });
    init('an old init, from an id off the roster', { length: 116 }, { accepted: false, step: 1, refused: 1, hint: true }, { from: id('fourth') });
    init('an old init, from a member with a budget spent', { length: 116 }, drop(2), { budget: false });

    // Resps, all to the second member, that began the first handshake, but where one says the other.
    const resps: object[] = [];
    const resp = (name: string, e: Edit, step: number, over: { handshake?: number; roster?: string; from?: string } = {}) => {
      const hs = handshakes[over.handshake ?? 0]!;
      const i = begin(ids[hs.initiator], id('primary'), hs.initiatorRoster);
      const held = over.roster ?? hs.initiatorRoster;
      const from = over.from ?? id('primary');
      const got = i.onResp(from, edited(fromHex(hs.resp), e), roster(held));
      expect(`resp: ${name}`, got.accepted ? 0 : got.step, step);
      // A malformed one, or one for another handshake, leaves this one going.
      const after = i.onResp(id('primary'), fromHex(hs.resp), roster(held));
      expect(`resp: ${name}: then the genuine one`, after.accepted, step === 1 || step === 2);
      resps.push({ name, handshake: over.handshake ?? 0, from, edit: e, roster: held, step });
    };
    const rat = { ct: 9, noise2: 1097, key: 1153, sig: 3105 };
    resp('genuine', {}, 0);
    resp("the responder's index changed", { flip: 3 }, 4);
    resp("the initiator's index changed", { flip: 7 }, 2);
    resp("the responder's index 0", { body: `00000000${handshakes[0]!.resp.slice(8)}` }, 1);
    resp('another suite', { at: 8, byte: 1 }, 1);
    resp('ct changed', { flip: rat.ct + 100 }, 4);
    resp("noise2's ephemeral changed", { flip: rat.noise2 }, 4);
    resp("noise2's payload changed", { flip: rat.noise2 + 40 }, 4);
    resp('the ML-DSA key changed', { flip: rat.key + 7 }, 3);
    resp('the ML-DSA key changed, of an unrecorded peer', { flip: rat.key + 7 }, 4, { handshake: 1 });
    resp('sig2 changed', { flip: rat.sig + 7 }, 4);
    resp('a byte short', { length: 6413 }, 1);
    resp('a byte long', { length: 6415 }, 1);
    resp('an old resp', { length: 64 }, 1);
    resp('empty', { length: 0 }, 1);
    resp("the genuine body under another member's id", {}, 2, { from: id('third') });
    resp('the genuine body under an id off the roster', {}, 2, { from: id('fourth') });
    resp("a changed body with this side's index, under another member's id", { flip: rat.sig + 7 }, 2, { from: id('third') });
    const answered = (src: QuantumSource, identity = ids.primary): Edit => {
      const r = answer(genuine, usual(id('second')), src, identity);
      if (!r.accepted) throw new Error('vector: the init was refused');
      return { body: toHex(r.body) };
    };
    resp("sig2 under sig1's context", answered({ ...source, sign: (k, m) => source.sign(k, m, SIGN_CONTEXT.sessionInit) }), 4);
    resp("the responder's classical keys and another ML-DSA key", answered(source, withKey(ids.primary, ids.fourth)), 3);
    resp('made with another secret than ct holds, and signed', answered({ ...source, encapsulate: () => ({ ct: ct.slice(), secret: new Uint8Array(32) }) }), 5);
    resp('the responder has left the roster meanwhile', {}, 6, { roster: 'stored: without the primary' });

    const versions = ['000000000000000d', '800000000000000d', '801fffffffffffff', '8020000000000000', '0020000000000001', '7fffffffffffffff', 'ffffffffffffffff'].map((bits) => ({ bits, ...readVersionField(BigInt(`0x${bits}`)) }));
    expect('version fields', versions.map((v) => [v.version, v.moved]), [[13, false], [13, true], [2 ** 53 - 1, true], [2 ** 53 - 1, true], [2 ** 53 - 1, false], [2 ** 53 - 1, false], [2 ** 53 - 1, true]]);
    return {
      about:
        'Group 7. Rosters by name, from rosters.named. inputs are the random values of every handshake: kemSeed is d || z. inits are the first init, changed as edit says (flip: the lowest bit of the byte at that offset; at and byte: that byte set; length: cut off, or filled up with zeros; body: all of it), arriving at responder in the name of from: accepted, or the step of 13.4 that stops it, the reason of the refused that answers it (0: dropped unanswered), whether it is charged to the failure budget (failed) and whether it is a hint. budget false: step 2 lets nothing through. stamp is what is stored; where there is none nothing is. resps are the resp of handshake, changed likewise, arriving at its initiator in the name of from, judged by roster: step 0 accepted, else 1 the length, the suite and an index of 0, 2 another handshake, by its sender or its index, 3 the key against pq, 4 sig2, 5 the secret and noise2, 6 the roster. After steps 1 and 2 the genuine resp is still taken, after any other it is not. versions: the 64 bits of a payload that carry a version, and what is read.',
      seeds,
      inputs,
      handshakes,
      inits,
      resps,
      versions,
    };
  }

  // ── Group 9 ──

  function enrolment() {
    const source = fixedSource(new Uint8Array(64), new Uint8Array(32));
    const network = roster(recorded).network;
    const key = ids.third.mldsa.publicKey;
    const message = enrolMessage(ids.third, network, source);
    const text = new TextDecoder().decode(message.subarray(1));
    const parts = JSON.parse(text) as Record<string, string>;
    const cases: object[] = [];
    interface Over {
      roster?: string;
      from?: keyof typeof seeds;
      /** Whose ML-DSA key the session's handshake carried; null for an old session. */
      session?: keyof typeof seeds | null;
      awaiting?: boolean;
    }
    const run = (name: string, json: string | { hex: string }, want: EnrolOutcome, over: Over = {}) => {
      const c = { roster: partly, from: 'third' as keyof typeof seeds, session: 'third' as keyof typeof seeds | null, awaiting: false, ...over };
      const got = judgeEnrolment({
        roster: roster(c.roster),
        from: id(c.from),
        message: typeof json === 'string' ? utf8(json) : fromHex(json.hex),
        sessionKey: c.session ? ids[c.session].mldsa.publicKey : undefined,
        awaiting: c.awaiting,
      });
      expect(`enrolment: ${name}`, got, want);
      cases.push({ name, ...(json === text ? {} : typeof json === 'string' ? { text: json } : json), ...c, ...want });
    };
    const taken: EnrolOutcome = { outcome: 'taken', id: id('third'), pq: ids.third.pq };
    const no = (reason: EnrolRefusal): EnrolOutcome => ({ outcome: 'refused', reason });
    const flipped = (s: string) => {
      const b = fromB64u(s);
      b[9]! ^= 1;
      return b64u(b);
    };
    const withParts = (over: Record<string, unknown>) => JSON.stringify({ ...parts, ...over });
    run('of an unrecorded member: it is recorded', text, taken);
    run('with a field the protocol does not define', withParts({ note: 'x' }), taken);
    run('of a member recorded with that key', text, { outcome: 'known' }, { roster: recorded });
    run('of a member recorded with that key, while an answer is awaited', text, { outcome: 'known' }, { roster: recorded, awaiting: true });
    run('of a member recorded with another key', text, no('recorded-otherwise'), { roster: 'moved, the third member recorded with another key' });
    run('of a member that was revoked', text, { outcome: 'off-roster' }, { roster: 'after: a member removed' });
    run('of a member revoked, and paired again with the same seed', text, { outcome: 'known' }, { roster: 'after: a clock behind the roster before it' });
    run('sig changed', withParts({ sig: flipped(parts.sig!) }), no('bad-signature'));
    run('sigPq changed', withParts({ sigPq: flipped(parts.sigPq!) }), no('bad-signature'));
    run('sig wrong, of a member recorded with that key', withParts({ sig: flipped(parts.sig!) }), no('bad-signature'), { roster: recorded });
    const elsewhere = new TextDecoder().decode(enrolMessage(ids.third, roster('another network, moved').network, source).subarray(1));
    run('made for another network', elsewhere, no('bad-signature'));
    run("another key than the session's", text, no('not-session-key'), { session: 'fourth' });
    run('over an old session', text, no('old-session'), { session: null });
    run('the roster is not moved', text, no('not-now'), { roster: 'unmoved' });
    run("a person's answer is awaited", text, no('not-now'), { awaiting: true });
    const attacker: QuantumIdentity = { identity: ids.third.identity, mldsa: ids.fourth.mldsa, pq: ids.fourth.pq };
    run("another's ML-DSA key, by whoever broke the member's classical ones: taken, and told", new TextDecoder().decode(enrolMessage(attacker, network, source).subarray(1)), { outcome: 'taken', id: id('third'), pq: ids.fourth.pq }, { session: 'fourth' });
    run("another member's, sent again inside a session of one's own", text, no('malformed'), { from: 'second', session: 'second' });
    run('not JSON', text.slice(0, -1), no('malformed'));
    run('not an object', '[]', no('malformed'));
    run('empty', '', no('malformed'));
    run('without sigPq', withParts({ sigPq: undefined }), no('malformed'));
    run('a key a byte short', withParts({ key: b64u(key.slice(0, -1)) }), no('malformed'));
    run('a sig a byte long', withParts({ sig: b64u(new Uint8Array(65)) }), no('malformed'));
    run('a key that is no string', withParts({ key: 1 }), no('malformed'));
    run('a name given twice', text.replace('{', `{"node":"${id('third')}",`), no('malformed'));
    run('not UTF-8', { hex: toHex(concat(utf8(text.slice(0, -1)), Uint8Array.of(0xff, 0x7d))) }, no('malformed'));
    run('after a byte order mark', { hex: `efbbbf${toHex(utf8(text))}` }, no('malformed'));

    // Told once, then at most once an hour, with how many came since.
    const HOUR = 3_600_000;
    const log = new EnrolRefusals();
    const [a, b] = [id('second'), id('third')];
    const told = (
      [
        [0, a, 'not-now', 1],
        [1000, a, 'not-now', 0],
        [3000, a, 'not-now', 0],
        [3000, b, 'not-now', 1],
        [4000, a, 'bad-signature', 1],
        [HOUR - 1, a, 'not-now', 0],
        [HOUR, a, 'not-now', 4],
        [HOUR + 1, a, 'not-now', 0],
        [HOUR + 4000, a, 'bad-signature', 1],
        [3 * HOUR, a, 'not-now', 2],
      ] as [number, string, EnrolRefusal, number][]
    ).map(([at, who, reason, times]) => {
      expect(`refusal at ${at}`, log.add(who, reason, at), times ? { id: who, reason, times } : null);
      return { at, id: who, reason, times };
    });
    const own = (
      [
        ['unmoved', 'third', 'unmoved'],
        [partly, 'third', 'unrecorded'],
        [recorded, 'third', 'recorded'],
        ['moved, the third member recorded with another key', 'third', 'wrong-key'],
        ['unmoved, with a pq in entries', 'third', 'unmoved'],
        [recorded, 'fourth', 'not-listed'],
      ] as [string, keyof typeof seeds, string][]
    ).map(([held, who, record]) => {
      expect(`own record in ${held}`, ownRecord(roster(held), ids[who]), record);
      return { roster: held, seed: seeds[who], record };
    });
    const retries = Array.from({ length: 12 }, (_, i) => enrolRetryMs(i + 1));
    expect('retries', retries, [1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, 600000, 600000]);
    return {
      about:
        "Group 9, enrolment. message is the third member's whole session message, its type byte included. cases: what follows the type byte (that of message, or text, or hex) comes inside the session of from, whose handshake carried the ML-DSA key of session (null: a session not of 13.4), to the primary holding roster. told: refusals in order, at milliseconds of a monotonic clock, with times what the application is told, 0 for nothing. own: what a roster says of the node itself. retries: the waits after the first enrolment, the second and so on.",
      seeds,
      network,
      signedBytes: toHex(enrolSigningBytes({ network, node: id('third'), key })),
      message: toHex(message),
      cases,
      told,
      own,
      retries,
    };
  }

  function expiry() {
    const [a, b] = [id('second'), id('third')];
    const both = 'just moved';
    type Step =
      /** The relay is heard `times` times, `every` milliseconds apart, the first so long after the last time. */
      | { every: number; times: number }
      | { pause: true }
      /** The application says that a person has seen the warning about this member. */
      | { seen: string }
      | { roster: string }
      | { restart: 'with the counts' | 'without them' }
      | { refused: string; reason: EnrolRefusal }
      | { enrolled: string[] };
    type Want = { counted?: Record<string, number>; shown?: Record<string, number>; warnings?: [string, number, string?][]; expired?: string[] };
    const cases: object[] = [];
    const run = (name: string, { want = {}, ...start }: { roster: string; stored?: unknown; want?: Want }, steps: [Step, Want][]) => {
      let clock = 5_000;
      let stored: unknown = start.stored ?? {};
      let held = start.roster;
      let refusals = new EnrolRefusals();
      let enrolled: string[] = [];
      let e = beginExpiry(roster(held), stored);
      let warnings: ExpiryWarning[] = [];
      let expired: string[] = [];
      let stores = 0;
      const review = () => {
        const r = reviewExpiry(e, { refusals, enrolled });
        e = r.expiry;
        warnings.push(...r.warnings);
        expired = r.expired;
        if (r.store) {
          stored = r.store;
          stores++;
        }
      };
      const out: object[] = [];
      const check = (what: string, step: object, want: Want) => {
        const counted = Object.fromEntries([...e.counts].map(([k, c]) => [k, c.counted]));
        const shown = Object.fromEntries([...e.counts].flatMap(([k, c]) => (c.shown === undefined ? [] : [[k, c.shown]])));
        if (want.counted) expect(`expiry: ${name}: ${what}: counted`, counted, want.counted);
        expect(`expiry: ${name}: ${what}: shown`, shown, want.shown ?? {});
        expect(`expiry: ${name}: ${what}: warnings`, warnings.map((w) => [w.id, w.days, ...(w.refused ? [w.refused] : [])]), want.warnings ?? []);
        expect(`expiry: ${name}: ${what}: expired`, expired, want.expired ?? []);
        out.push({ ...step, counted, shown, warnings, expired, stores });
        warnings = [];
        stores = 0;
      };
      review();
      check('at the start', {}, want);
      for (const [i, [step, after]] of steps.entries()) {
        if ('every' in step) {
          for (let n = 0; n < step.times; n++) {
            clock += step.every;
            e = expiryHeard(e, clock);
            review();
          }
        } else {
          if ('pause' in step) e = expiryPaused(e);
          else if ('seen' in step) e = expiryShown(e, step.seen);
          else if ('roster' in step) e = expiryRoster(e, roster((held = step.roster)));
          else if ('refused' in step) refusals.add(step.refused, step.reason, clock);
          else if ('enrolled' in step) enrolled = step.enrolled;
          else {
            [refusals, enrolled] = [new EnrolRefusals(), []];
            e = beginExpiry(roster(held), step.restart === 'with the counts' ? stored : {});
          }
          review();
        }
        check(`step ${i + 1}`, step, after);
      }
      cases.push({ name, ...start, steps: out });
    };
    const only = (n: number) => ({ [b]: n });
    /** The first thing heard counts nothing, for nothing was heard before it. */
    const first: [Step, Want] = [{ every: 1000, times: 1 }, { counted: only(0) }];
    const PING = 30_000;
    const days = (n: number) => ({ every: PING, times: (n * DAY) / PING });
    const oneStep = { every: PING, times: 1 };
    const daily = (from: number, to: number, reason?: string): [string, number, string?][] => Array.from({ length: from - to + 1 }, (_, i) => [b, from - i, ...(reason ? [reason] : [])] as [string, number, string?]);
    const almost = (n: number) => ({ every: PING, times: (n * DAY) / PING - 1 });

    run('30 days counted, the warning shown at 23', { roster: partly }, [
      first,
      [almost(23), { counted: only(23 * DAY - PING) }],
      [oneStep, { counted: only(23 * DAY), warnings: [[b, 7]] }],
      [{ seen: b }, { shown: only(23 * DAY) }],
      [almost(7), { counted: only(30 * DAY - PING), shown: only(23 * DAY), warnings: daily(6, 1) }],
      [oneStep, { counted: only(30 * DAY), shown: only(23 * DAY), expired: [b] }],
      [{ roster: 'after: a member removed' }, { counted: {} }],
    ]);
    run('the warning shown at 29: 7 days more', { roster: partly }, [
      first,
      [days(29), { counted: only(29 * DAY), warnings: Array.from({ length: 7 }, () => [b, 7]) }],
      [{ seen: b }, { shown: only(29 * DAY) }],
      [{ seen: b }, { shown: only(29 * DAY) }],
      [almost(7), { shown: only(29 * DAY), warnings: daily(6, 1) }],
      [oneStep, { counted: only(36 * DAY), shown: only(29 * DAY), expired: [b] }],
    ]);
    run('never shown: not expired at 400', { roster: partly }, [
      [{ every: 75_000, times: 1 }, { counted: only(0) }],
      [{ every: 75_000, times: (400 * DAY) / 75_000 }, { counted: only(400 * DAY), warnings: Array.from({ length: 378 }, () => [b, 7]) }],
    ]);
    run('a warning after a refused enrolment says why', { roster: partly, stored: { [b]: { counted: 23 * DAY - 2 * PING } } }, [
      [{ refused: b, reason: 'not-session-key' }, {}],
      [{ refused: b, reason: 'bad-signature' }, {}],
      [{ every: PING, times: 3 }, { counted: only(23 * DAY), warnings: [[b, 7, 'bad-signature']] }],
    ]);
    run('what is counted between two things heard', { roster: partly }, [
      first,
      [{ every: 75_000, times: 1 }, { counted: only(75_000) }],
      [{ every: 75_001, times: 1 }, { counted: only(75_000) }],
      [{ every: 76_000, times: 5 }, { counted: only(75_000) }],
      [{ every: DAY, times: 1 }, { counted: only(75_000) }],
      [{ every: 60_000, times: 10 }, { counted: only(675_000) }],
    ]);
    run('not registered, or waiting for answers: nothing is counted', { roster: partly }, [
      first,
      [{ every: PING, times: 4 }, { counted: only(4 * PING) }],
      [{ pause: true }, { counted: only(4 * PING) }],
      [{ every: PING, times: 1 }, { counted: only(4 * PING) }],
      [{ every: PING, times: 1 }, { counted: only(5 * PING) }],
    ]);
    run('off for 40 days, and started with the counts and without', { roster: partly }, [
      first,
      [days(10), { counted: only(10 * DAY) }],
      [{ restart: 'with the counts' }, { counted: only(10 * DAY) }],
      [{ every: 40 * DAY, times: 1 }, { counted: only(10 * DAY) }],
      [{ every: PING, times: 2 }, { counted: only(10 * DAY + 2 * PING) }],
      // Stored once an hour: what was counted since is lost with the start.
      [{ restart: 'with the counts' }, { counted: only(10 * DAY) }],
      [{ restart: 'without them' }, { counted: only(0) }],
    ]);
    const atEnd = { [b]: { counted: 30 * DAY, shown: 23 * DAY } };
    run('a start past the end: warned at once, and expired when the count runs', { roster: partly, stored: atEnd, want: { counted: only(30 * DAY), shown: only(23 * DAY), warnings: [[b, 0]] } }, [
      [{ every: 1000, times: 1 }, { counted: only(30 * DAY), shown: only(23 * DAY), expired: [b] }],
      [{ pause: true }, { shown: only(23 * DAY) }],
    ]);
    run('an enrolment taken as the count ends: the member stays', { roster: partly, stored: { [b]: { counted: 30 * DAY - PING, shown: 23 * DAY } }, want: { shown: only(23 * DAY), warnings: [[b, 1]] } }, [
      [{ every: PING, times: 1 }, { shown: only(23 * DAY) }],
      [{ enrolled: [b] }, { shown: only(23 * DAY) }],
      [{ every: PING, times: 1 }, { counted: only(30 * DAY), shown: only(23 * DAY) }],
      [{ roster: recorded }, { counted: {} }],
    ]);
    const two = (n: number) => ({ [a]: n, [b]: n });
    run('two that expire together', { roster: both }, [
      [{ every: 1000, times: 1 }, { counted: two(0) }],
      [days(23), { counted: two(23 * DAY), warnings: [[a, 7], [b, 7]] }],
      [{ seen: a }, { shown: { [a]: 23 * DAY } }],
      [{ seen: b }, { shown: two(23 * DAY) }],
      [days(7), { counted: two(30 * DAY), shown: two(23 * DAY), warnings: daily(6, 1).flatMap(([, d]) => [[a, d], [b, d]] as [string, number][]), expired: [a, b] }],
      [{ roster: 'after: two members removed together: one roster, one version up' }, { counted: {} }],
    ]);
    run('a count that starts later, and one that ends', { roster: 'unmoved' }, [
      [{ every: PING, times: 5 }, { counted: {} }],
      [{ roster: both }, { counted: two(0) }],
      [{ every: PING, times: 1 }, { counted: two(0) }],
      [{ every: PING, times: 2 }, { counted: two(2 * PING) }],
      [{ roster: 'after: a member enrolled' }, { counted: only(2 * PING) }],
    ]);
    run('shown before there is a warning: not taken; and stored counts that cannot be', { roster: both, stored: { [a]: { counted: 22 * DAY, shown: 3 * DAY }, [b]: { counted: -1 }, [id('fourth')]: { counted: DAY } } }, [
      [{ seen: a }, { counted: { [a]: 22 * DAY, [b]: 0 } }],
    ]);
    return {
      about:
        'Group 9, expiry. Milliseconds of a monotonic clock; no wall clock enters, so none can be set wrong. A primary starts with stored counts, if any, and then: every and times, the relay is heard that many times, so far apart, after each of which all that is due is asked for; pause, it is no longer registered, or waits for an answer; seen, the application says that a person has seen the warning about that member; roster, the roster it holds now; restart; refused, an enrolment refused; enrolled, enrolments taken and in no roster yet. After each step: counted and shown for each member, the warnings given during it, who is to be removed at its end, and how often counts were handed over for storing.',
      cases,
    };
  }

  // ── Group 10 ──

  function pairing() {
    const code = 'ABCDE01234FGHJK56789MNPQR';
    const codeId = 'ERITFBUWFxg';
    const holding = 'moved, a fourth member';
    const network = roster(holding).network;
    const relay = 'wss://frontierengineer.link/v1';
    const inputs = { kemSeed: seedHex(16) + seedHex(2), m: seedHex(3), newcomerEphemeral: seedHex(4), primaryEphemeral: seedHex(5) };
    const source = fixedSource(fromHex(inputs.kemSeed), fromHex(inputs.m));
    const newcomer = (c = code) => new QuantumNewcomer({ network, code: c, codeId: fromB64u(codeId), source, fixedEphemeral: fromHex(inputs.newcomerEphemeral) }, ids.fourth);
    const primary = (c = code) => new QuantumPrimary({ network, code: c, codeId: fromB64u(codeId), source, fixedEphemeral: fromHex(inputs.primaryEphemeral) });

    const typed = [
      ['ABCDE-01234-FGHJK-56789-MNPQR', code],
      ['  abcde olz34 fghjk 56789 mnpqr ', 'ABCDE01Z34FGHJK56789MNPQR'],
      ['abcde-oi234-fghjk-56789-mnpqr', code],
      ['abcde-ol234-fghjk-56789-mnpqr', code],
      ['ABCDEO1234FGHJK56789MNPQR', code],
      ['ABCDE01234FGHJK56789MNPQ', null],
      ['ABCDE01234FGHJK56789MNPQRS', null],
      ['ABCDE01234FGHJK56789MNPQU', null],
      ['ABCD-0123', null],
      ['', null],
    ].map(([input, want]) => {
      let got: string | null = null;
      const error = codeOf(() => (got = normalizeLongCode(input!)));
      expect(`the code ${input}`, error ?? got, want ?? 'invalid');
      return { input, code: got };
    });

    const n = newcomer();
    const p = primary();
    const p1 = n.p1();
    const p2 = p.onP1(p1);
    const p3 = n.onP2(p2);
    const t = (p as unknown as { transport: { send: CipherState; recv: CipherState; handshakeHash: Uint8Array } }).transport;
    const keys = { toPrimary: toHex(keyOf(t.recv)), toNewcomer: toHex(keyOf(t.send)) };
    const got = p.onP3(p3);
    expect('P3', [got.id, got.ed25519, got.x25519, got.pq], [id('fourth'), b64u(ids.fourth.identity.ed25519.pub), b64u(ids.fourth.identity.x25519.pub), ids.fourth.pq]);
    const p4 = p.p4(roster(holding));
    expect('P4', canonicalize(n.onP4(p4)), canonicalize(roster(holding)));
    const { publicKey: ek, secretKey: dk } = ml_kem768.keygen(fromHex(inputs.kemSeed));
    const { cipherText: ct, sharedSecret: secret } = ml_kem768.encapsulate(ek, fromHex(inputs.m));
    const psk = toHex(quantumPairPsk(secret, code, ek, ct));
    const pieces = cutPieces(p1);
    expect('P1 in frames', pieces.map((x) => [x[0], x.length]), [[1, 1006], [0, 229]]);
    const whole = {
      network,
      code,
      codeId,
      newcomerSeed: seeds.fourth,
      ...inputs,
      roster: holding,
      ek: toHex(ek),
      dk: toHex(dk),
      ct: toHex(ct),
      secret: toHex(secret),
      prologue: toHex(quantumPairPrologue(network, fromB64u(codeId), ek)),
      psk,
      p1: toHex(p1),
      p1Pieces: pieces.map(toHex),
      p2: toHex(p2),
      p3: toHex(p3),
      p3Text: JSON.stringify({ ed25519: got.ed25519, x25519: got.x25519, pq: got.pq }),
      p4: toHex(p4),
      handshakeHash: toHex(t.handshakeHash),
      keys,
    };

    // Under another code: the newcomer finds out at P2, the primary at P3.
    const otherCode = 'ABCDE01234FGHJK56789MNPQS';
    expect('a wrong code, for the newcomer', codeOf(() => newcomer(otherCode).onP2(p2)), 'pairing');
    const wrong = newcomer(otherCode);
    const p3Wrong = wrong.onP2(primary(otherCode).onP1(wrong.p1()));

    const badEk = concat(p1.slice(0, 1), Uint8Array.of(0x01, 0x0d), p1.slice(3));
    const refused = (
      [
        ['P1', 'a byte short', { length: 1232 }],
        ['P1', 'a byte long', { length: 1234 }],
        ['P1', 'another first byte', { at: 0, byte: 1 }],
        ['P1', 'empty', { length: 0 }],
        ['P1', "another section's: pA", { length: 65 }],
        ['P1', 'ek changed', { flip: 100 }],
        ['P1', 'noise1 changed', { flip: 1190 }],
        ['P1', 'an ek with a coefficient of q', { body: toHex(badEk) }],
        ['P2', 'a byte short', { length: 1136 }],
        ['P2', 'a byte long', { length: 1138 }],
        ['P2', 'another first byte', { at: 0, byte: 1 }],
        ['P2', 'ct changed', { flip: 100 }],
        ['P2', 'noise2 changed', { flip: 1090 }],
        ['P2', 'made under another code', { body: toHex(primary(otherCode).onP1(p1)) }],
        ['P3', 'changed', { flip: 5 }],
        ['P3', 'empty', { length: 0 }],
        ['P3', 'made under another code', { body: toHex(p3Wrong) }],
        ['P4', 'changed', { flip: 5 }],
        ['P4', 'cut short', { length: 40 }],
      ] as [string, string, Edit][]
    ).map(([message, name, edit]) => {
      const c = { message, name, edit };
      expect(`${message} ${name}`, codeOf(() => refuse(c)), 'pairing');
      return c;
    });
    function refuse(c: { message: string; edit: Edit }) {
      if (c.message === 'P1') return primary().onP1(edited(p1, c.edit));
      const a = newcomer();
      if (c.message === 'P2') return a.onP2(edited(p2, c.edit));
      const b = primary();
      b.onP1(p1);
      if (c.message === 'P3') return b.onP3(edited(p3, c.edit));
      a.onP2(p2);
      return a.onP4(edited(p4, c.edit));
    }

    // Sealed with the exchange's own key, as the first message of its direction.
    const sealed = (key: string, text: string) => seal(fromHex(key), 0n, new Uint8Array(0), utf8(text));
    const p3Parts = JSON.parse(whole.p3Text) as Record<string, unknown>;
    const p3Texts = (
      [
        ['with a field the protocol does not define', JSON.stringify({ ...p3Parts, note: 'x' }), null],
        ['without a pq', JSON.stringify({ ...p3Parts, pq: undefined }), 'pairing'],
        ['a pq a byte short', JSON.stringify({ ...p3Parts, pq: b64u(new Uint8Array(31)) }), 'pairing'],
        ['an ed25519 that is no string', JSON.stringify({ ...p3Parts, ed25519: 5 }), 'pairing'],
        ['not JSON', '{', 'pairing'],
        ['not an object', '[]', 'pairing'],
      ] as [string, string, string | null][]
    ).map(([name, text, error]) => {
      const b = primary();
      b.onP1(p1);
      expect(`P3 ${name}`, codeOf(() => b.onP3(sealed(keys.toPrimary, text))), error);
      return { name, text, error };
    });
    const p4Texts = (
      [
        ['the roster is not moved, though the newcomer is on it with its pq', { roster: 'stored: one added with a pq, one removed, another x25519 for a third, another relay' }, 'pairing'],
        ['the roster is not moved', { roster: 'stored: an old build ran again' }, 'pairing'],
        ['the roster does not list the newcomer', { roster: recorded }, 'pairing'],
        ['the roster is of another network', { roster: 'another network, moved' }, 'pairing'],
        ['the newcomer is on it without its pq', { roster: 'settled: everything confirmed' }, 'pairing'],
        ['the network has no room', { text: '{"refused":"roster-full"}' }, 'roster-full'],
        ['refused with another word', { text: '{"refused":"busy"}' }, 'pairing'],
        ['refused with no word', { text: '{"refused":1}' }, 'pairing'],
        ['neither', { text: '{}' }, 'pairing'],
        ['not JSON', { text: '{"roster":' }, 'pairing'],
      ] as [string, { roster?: string; text?: string }, string][]
    ).map(([name, what, error]) => {
      const c = { name, ...what, error };
      const a = newcomer();
      a.onP2(p2);
      const text = c.text ?? canonicalize({ roster: roster(c.roster!) });
      expect(`P4 ${name}`, codeOf(() => a.onP4(sealed(keys.toNewcomer, text))), error);
      return c;
    });
    const full = primary();
    full.onP1(p1);
    full.onP3(p3);
    const p4Full = toHex(full.p4Full());

    // Pieces, each given by its flags and how many bytes follow them.
    const many = (count: number, bytes: number, last = 0): [number, number][] => Array.from({ length: count }, (_, i) => [i === count - 1 ? last : 1, bytes]);
    const reading = (
      [
        ['primary', 'one piece', [[0, 1233]], 1233],
        ['primary', 'two pieces', [[1, 1005], [0, 228]], 1233],
        ['primary', 'three pieces', [[1, 400], [1, 400], [0, 433]], 1233],
        ['primary', 'an empty piece first', [[1, 0], [0, 1233]], null],
        ['primary', 'an empty piece last', [[1, 1233], [0, 0]], null],
        ['primary', 'a piece without flags', [[-1, 0]], null],
        ['primary', 'another flag bit', [[2, 10]], null],
        ['primary', 'eight pieces', many(8, 100), 800],
        ['primary', 'an eighth piece that says more follow', many(8, 100, 1), null],
        ['primary', 'nine pieces', many(9, 100), null],
        ['primary', '4096 bytes', [[1, 1005], [1, 1005], [1, 1005], [1, 1005], [0, 76]], 4096],
        ['primary', '4096 bytes, and more to follow', [[1, 1005], [1, 1005], [1, 1005], [1, 1005], [1, 76]], null],
        ['primary', '4095 bytes, and one more', [[1, 1005], [1, 1005], [1, 1005], [1, 1005], [1, 75], [0, 1]], 4096],
        ['primary', '4097 bytes', [[1, 1005], [1, 1005], [1, 1005], [1, 1005], [0, 77]], null],
        ['newcomer', '66000 bytes in one piece', [[0, 66000]], 66000],
        ['newcomer', '66001 bytes', [[0, 66001]], null],
        ['newcomer', 'sixty-six pieces', many(66, 1000), 66000],
        ['newcomer', 'one more byte', [...many(66, 1000, 1), [0, 1]], null],
      ] as [string, string, [number, number][], number | null][]
    ).map(([side, name, list, want]) => {
      const reader = side === 'primary' ? PieceReader.forPrimary() : PieceReader.forNewcomer();
      let read: number | null = null;
      const error = codeOf(() => {
        for (const [flags, bytes] of list) read = reader.take(flags < 0 ? new Uint8Array(0) : concat(Uint8Array.of(flags), new Uint8Array(bytes).fill(0x61)))?.length ?? null;
      });
      expect(`pieces: ${side}: ${name}`, error ?? read, want ?? 'pairing');
      return { side, name, pieces: list, bytes: want };
    });

    // What a person scans, opens or pastes.
    const address = 'https://link.example:8443';
    const built = [{ network, code, relay }, { network, code, codeId, relay }].map((parts) => {
      const params = buildQuantumParams(parts);
      const link = buildQuantumLink(parts);
      const web = buildQuantumAddress(address, parts);
      expect('the forms', [link, web], [`frontier://pair?${params}`, `${address}/#${params}`]);
      const parsed = { ...parts, codeId: parts.codeId ?? 'AAAAAAAAAAA' };
      for (const text of [params, link, web]) expect(text, canonicalize(readScanned(text)), canonicalize(parsed));
      return { ...parts, params, link, address, web, qr: link };
    });
    expect('the characters of a QR code', built.map((x) => x.qr.length), [117, 131]);
    const params = built[1]!.params;
    const reads = (
      [
        ['the code as displayed, in lower case', params.replace(code, 'abcde-oi234-fghjk-56789-mnpqr'), true],
        ['in another order, with an unknown name', `x=1&${params.split('&').reverse().join('&')}`, true],
        ['an https address with a capital scheme', `HTTPS://link.example/#${params}`, true],
        ['an https address with a port', `${address}/#${params}`, true],
        ['an https address of an IPv6 host and a port', `https://[2001:db8::1]:8443/#${params}`, true],
        ['an https address with a low line in its host', `https://link_1.example/#${params}`, true],
        ['v=1', params.replace('v=2', 'v=1'), false],
        ['v=1 with a code of 8', params.replace('v=2', 'v=1').replace(code, 'ABCD0123'), false],
        ['no v', params.replace('v=2&', ''), false],
        ['a code of 8', params.replace(code, 'ABCD0123'), false],
        ['a code of 24', params.replace(code, code.slice(1)), false],
        ['a code of 26', params.replace(code, `${code}A`), false],
        ['a part without a value', `${params}&${code}`, false],
        ['a name twice', `${params}&c=${code}`, false],
        ['no relay', params.replace(/&r=.*/, ''), false],
        ['a relay that is a web page', params.replace('wss%3A', 'https%3A'), false],
        ['a code id a byte short', params.replace(codeId, 'ERITFBUWFw'), false],
        ['an https address with the parameters in its query', `${address}/?${params}`, false],
        ['an https address with the parameters in its path', `${address}/${params}`, false],
        ['an https address with a query and the parameters in its fragment', `${address}/?a=1#${params}`, false],
        ['an https address with a name before its host', `https://a@link.example/#${params}`, false],
        ['an https address with a name and a password before its host', `https://a:b@link.example/#${params}`, false],
        ['an https address with an @ after its port', `${address}@other.example/#${params}`, false],
        ['an https address with a path and the parameters in its fragment', `${address}/pair#${params}`, false],
        ['an https address with a path that ends in /', `${address}/pair/#${params}`, false],
        ['an https address with a query and no path', `${address}?a=1/#${params}`, false],
        ['an https address without the / before its fragment', `${address}#${params}`, false],
        ['an https address with a fragment before the /#', `${address}#/#${params}`, false],
        ['an https address with two /', `${address}//#${params}`, false],
        ['an https address with a reversed / before its host ends', `https://link.example\\other.example/#${params}`, false],
        ['an https address with an empty port', `https://link.example:/#${params}`, false],
        ['an https address with a port that is no number', `https://link.example:84a/#${params}`, false],
        ['an https address with two ports', `${address}:1/#${params}`, false],
        ['an https address without a host', `https:///#${params}`, false],
        ['an https address of a port alone', `https://:8443/#${params}`, false],
        ['an https address with a space before its host', `https:// link.example/#${params}`, false],
        ['an http address', `http://link.example/#${params}`, false],
        ['an https address without parameters', `${address}/`, false],
        ['another scheme', `other://pair?${params}`, false],
        ['empty', '', false],
      ] as [string, string, boolean][]
    ).map(([name, text, ok]) => {
      let read: object | null = null;
      const error = codeOf(() => (read = readScanned(text)));
      expect(`scanned: ${name}`, error, ok ? null : 'invalid');
      if (ok) expect(`scanned: ${name}`, canonicalize(read), canonicalize({ network, code, codeId, relay }));
      return { name, text, ok };
    });
    const badAddresses = ['http://link.example', 'https://link.example/pair', 'https://link.example/?a', 'https://link.example?a', 'https://a@link.example', 'https://link.example:', 'https://link.example/#', 'https://', ''];
    for (const bad of badAddresses) {
      expect(`address ${bad}`, codeOf(() => buildQuantumAddress(bad, { network, code, relay })), 'invalid');
    }

    return {
      about:
        "Group 10. exchange: one whole pairing; kemSeed is d || z; keys are the transport keys. refused: that message of the exchange, changed as edit says (as in sessions), to a side that took all before it. p3Texts and p4Texts: sealed with the exchange's keys as the first message of their direction; p4Texts with a roster carry it as {\"roster\":...} in JCS. reading: pieces by flags and count of bytes after them (flags -1: an empty body), and how many bytes the message has, null when malformed. reads: what a scanner is given; where ok it reads the exchange's network, code, codeId and built's relay.",
      display: formatLongCode(code),
      typed,
      exchange: whole,
      wrongCode: otherCode,
      refused,
      p3Texts,
      p4Texts,
      p4Full,
      cuts: [[1233], [1005, 228], [400, 400, 433]],
      reading,
      built,
      reads,
      badAddresses,
      room: [
        { roster: '289, moved', room: true },
        { roster: '290, moved', room: false },
      ],
    };
  }
}
