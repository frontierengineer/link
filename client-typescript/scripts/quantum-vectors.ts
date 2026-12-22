// The `quantum` block of spec/vectors/client.json: section 13.11's groups 1 to 6, as far as they
// are this client's to make (group 6 is public vectors alone, in test/vectors/). Deterministic
// signatures, and every random input given.
//
// A roster is written once, under `rosters.named`, and named wherever a case uses it. One of
// hundreds of members is given by recipe instead (`rosters.crowds`), with the SHA-256 of its JCS.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { b64u, concat, fromB64u, fromHex, toHex, utf8 } from '../src/bytes.js';
import { sha256 } from '../src/crypto.js';
import { canonicalize } from '../src/jcs.js';
import { compareIds, memberFromIdentity, rosterProblem, rosterSigningBytes, rosterSize, signRoster, type Roster } from '../src/roster.js';
import { signResignation } from '../src/signed.js';
import {
  EphemeralKem,
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_BYTES,
  MLDSA_SIGNATURE_BYTES,
  mldsaKeyFromSeed,
  mldsaVerify,
  networkMldsaSeed,
  nodeMldsaSeed,
  pqDigest,
  quantumIdentity,
  quantumNetworkKey,
  SIGN_CONTEXT,
  type QuantumSource,
} from '../src/quantum.js';
import {
  createMovedNetwork,
  fullSize,
  isMoved,
  MAX_VERSION,
  membersOverLimit,
  nextRoster,
  placeQuantum,
  quantumAcceptance,
  quantumProblem,
  quantumSigningBytes,
  resignHolds,
  signBody,
  startOn,
  type QuantumMember,
  type QuantumRoster,
  type QuantumSigner,
  type RosterChange,
} from '../src/quantum-roster.js';
import {
  answerReturn,
  beginReturn,
  leaveDuringReturn,
  openQuestions,
  resignDuringReturn,
  sessionDuringReturn,
  settleReturn,
  settlesReturn,
  type Return,
  type ReturnAnswers,
  type ReturnQuestion,
} from '../src/quantum-return.js';

const seedHex = (n: number) => toHex(Uint8Array.from({ length: 32 }, (_, i) => (n * 16 + i) & 0xff));
const now = 1790000000000;

/** Every random input fixed: `d || z` and `m` for ML-KEM, and deterministic ML-DSA signatures. */
export function fixedSource(kemSeed: Uint8Array, m: Uint8Array): QuantumSource {
  return {
    kemKeyPair() {
      const { publicKey, secretKey } = ml_kem768.keygen(kemSeed);
      return new EphemeralKem(publicKey, secretKey);
    },
    encapsulate(ek) {
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek, m);
      return { ct: cipherText, secret: sharedSecret };
    },
    sign: (key, message, context) => ml_dsa65.sign(message, key.secretKey, { context: utf8(context), extraEntropy: false }),
  };
}

const source = fixedSource(new Uint8Array(64), new Uint8Array(32));

function codeOf(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    return (e as { code?: string }).code ?? 'error';
  }
  throw new Error('vector: nothing was refused');
}

// ── Group 1 ──

function primitives() {
  const d = fromHex(seedHex(1));
  const z = fromHex(seedHex(3));
  const m = fromHex(seedHex(5));
  const kemSeed = concat(d, z);
  const { publicKey: ek, secretKey: dk } = ml_kem768.keygen(kemSeed);
  const { cipherText: ct, sharedSecret: secret } = ml_kem768.encapsulate(ek, m);
  const altered = ct.slice();
  altered[100]! ^= 1;
  // The first coefficient set to 3329, the modulus itself: 12 bits, little-endian.
  const overModulus = ek.slice();
  overModulus[0] = 3329 & 0xff;
  overModulus[1] = (overModulus[1]! & 0xf0) | (3329 >> 8);
  const refusedKeys = [
    { name: 'a coefficient of q', ek: overModulus },
    { name: 'a byte short', ek: ek.slice(0, KEM_PUBLIC_BYTES - 1) },
    { name: 'a byte long', ek: concat(ek, new Uint8Array(1)) },
  ];

  const seed = fromHex(seedHex(6));
  const key = mldsaKeyFromSeed(seed);
  const message = utf8('Link: quantum safety');
  const context = SIGN_CONTEXT.register;
  const signature = source.sign(key, message, context);
  const rnd = fromHex(seedHex(7));
  const hedged = ml_dsa65.sign(message, key.secretKey, { context: utf8(context), extraEntropy: rnd });
  const edit = (f: (s: Uint8Array) => void) => {
    const s = signature.slice();
    f(s);
    return s;
  };
  // The hint: 55 index bytes, then for each of 6 polynomials where its indices end.
  const hintAt = MLDSA_SIGNATURE_BYTES - 61;
  if (signature[hintAt + 55]! < 2) throw new Error('hint vector: the first polynomial has too few hints');
  const cases = [
    { name: 'deterministic', signature },
    { name: 'hedged', signature: hedged },
    { name: 'a hint index repeated', signature: edit((s) => (s[hintAt + 1] = s[hintAt]!)) },
    { name: 'hint indices out of order', signature: edit((s) => ([s[hintAt], s[hintAt + 1]] = [s[hintAt + 1]!, s[hintAt]!])) },
    { name: 'a hint count over the limit', signature: edit((s) => (s[MLDSA_SIGNATURE_BYTES - 1] = 56)) },
    { name: 'a response over its norm', signature: edit((s) => ((s[48] = 0), (s[49] = 0), (s[50]! &= 0xf0))) },
    { name: 'the commitment changed', signature: edit((s) => (s[0]! ^= 1)) },
    { name: 'a byte short', signature: signature.slice(0, -1) },
    { name: 'a byte long', signature: concat(signature, new Uint8Array(1)) },
    { name: 'another context', signature, context: SIGN_CONTEXT.roster as string },
    { name: 'no context', signature, context: '' },
    { name: 'another message', signature, message: utf8('Link: quantum safetx') },
    { name: 'another key', signature, publicKey: mldsaKeyFromSeed(fromHex(seedHex(9))).publicKey },
    { name: 'the key a byte short', signature, publicKey: key.publicKey.slice(0, -1) },
  ].map((c) => {
    const all = { publicKey: key.publicKey, message, context: context as string, ...c };
    return {
      name: c.name,
      ...(all.publicKey === key.publicKey ? {} : { publicKey: toHex(all.publicKey) }),
      message: toHex(all.message),
      context: all.context,
      signature: toHex(all.signature),
      valid: mldsaVerify(all.signature, all.message, all.publicKey, all.context),
    };
  });
  if (cases.map((c) => c.valid).lastIndexOf(true) !== 1) throw new Error('ml-dsa vector: an invalid signature verifies');
  return {
    mlKem768: {
      d: toHex(d),
      z: toHex(z),
      ek: toHex(ek),
      dk: toHex(dk),
      m: toHex(m),
      ct: toHex(ct),
      secret: toHex(secret),
      altered: { ct: toHex(altered), secret: toHex(ml_kem768.decapsulate(altered, dk)) },
      refusedKeys: refusedKeys.map((c) => ({ name: c.name, ek: toHex(c.ek) })),
      refusedCiphertextBytes: [0, KEM_CIPHERTEXT_BYTES - 1, KEM_CIPHERTEXT_BYTES + 1],
    },
    mlDsa65: { seed: toHex(seed), publicKey: toHex(key.publicKey), message: toHex(message), context, signature: toHex(signature), rnd: toHex(rnd), verify: cases },
  };
}

// ── Group 2 ──

function keyVector(seed: string) {
  const q = quantumIdentity(fromHex(seed));
  return { seed, nodeId: q.identity.id, mldsaSeed: toHex(nodeMldsaSeed(fromHex(seed))), mldsaPublic: toHex(q.mldsa.publicKey), pq: q.pq };
}

function networkKeyVector(networkSeed: string) {
  const q = quantumNetworkKey(fromHex(networkSeed));
  return {
    networkSeed,
    networkId: q.key.id,
    mldsaSeed: toHex(networkMldsaSeed(fromHex(networkSeed))),
    mldsaPublic: toHex(q.mldsa.publicKey),
    networkKeyPq: q.networkKeyPq,
    pqDigestB64u: b64u(pqDigest(q.mldsa.publicKey)),
  };
}

// ── Groups 3 to 5 ──

/** The seed of the `i`th member of a crowd: SHA-256 of this label and the number in decimal. */
const crowdSeed = (i: number) => sha256(utf8(`frontier-link/vectors/member/${i}`));

/** A relay URL of exactly `bytes` bytes. */
const relayOf = (bytes: number) => (bytes === 0 ? '' : 'wss://r.example/'.padEnd(bytes, 'a'));

export function buildQuantum(): unknown {
  const seeds = { primary: seedHex(1), second: seedHex(2), third: seedHex(3), fourth: seedHex(4), fifth: seedHex(5) };
  const ids = Object.fromEntries(Object.entries(seeds).map(([k, s]) => [k, quantumIdentity(fromHex(s))])) as Record<keyof typeof seeds, ReturnType<typeof quantumIdentity>>;
  const networkSeeds = { network: seedHex(8), other: '77'.repeat(32) };
  const net = quantumNetworkKey(fromHex(networkSeeds.network));
  const otherNet = quantumNetworkKey(fromHex(networkSeeds.other));
  const signer: QuantumSigner = { identity: ids.primary, network: net, source };
  const secondSigner: QuantumSigner = { identity: ids.second, network: net, source };
  const signers = { primary: signer, second: secondSigner };
  const relay = 'wss://eu.frontierengineer.link/v1';
  const entry = (q: (typeof ids)['primary']): QuantumMember => ({ ...memberFromIdentity(q.identity), pq: q.pq });
  const plain = (q: (typeof ids)['primary']): QuantumMember => memberFromIdentity(q.identity);
  const other32 = b64u(new Uint8Array(32).fill(0x5a));

  const named: Record<string, Roster> = {};
  const nameOf = new Map<string, string>();
  const add = <T extends Roster>(name: string, r: T): T => {
    const text = canonicalize(r);
    const had = nameOf.get(text);
    if (had !== undefined) throw new Error(`vector: ${name} is ${had}`);
    if (name in named) throw new Error(`vector: two rosters named ${name}`);
    named[name] = r;
    nameOf.set(text, name);
    return r;
  };
  const named_ = (r: Roster) => {
    const n = nameOf.get(canonicalize(r));
    if (n === undefined) throw new Error('vector: a roster without a name');
    return n;
  };

  const sorted = (ms: QuantumMember[]) => [...ms].sort((a, b) => compareIds(a.id, b.id));
  const moved = (members: QuantumMember[], over: Partial<QuantumRoster> = {}) =>
    signBody(
      {
        network: net.key.id,
        version: 13,
        issuedAt: now,
        relay,
        networkKey: b64u(net.key.ed25519.pub),
        primary: ids.primary.identity.id,
        members: sorted(members),
        networkKeyPq: net.networkKeyPq,
        ...over,
      },
      net,
      source,
    );
  const unmoved = (members: QuantumMember[], over: Partial<Roster> = {}) =>
    signRoster(
      { network: net.key.id, version: 12, issuedAt: now, relay, networkKey: b64u(net.key.ed25519.pub), primary: ids.primary.identity.id, members, ...over },
      net.key,
    );
  /** What an old build's next roster is: one signature, and no field section 3 does not define. */
  const byOldBuild = (members: QuantumMember[], version: number, over: Partial<Roster> = {}) =>
    unmoved(members.map(({ id, ed25519, x25519 }) => ({ id, ed25519, x25519 })), { version, ...over });

  const three = [entry(ids.primary), entry(ids.second), entry(ids.third)];
  const full = add('moved, all recorded', moved(three));
  const partly = add('moved, one unrecorded', moved([three[0]!, three[1]!, plain(ids.third)]));
  const withUnknown = add('moved, with fields the protocol does not define', moved([three[0]!, three[1]!, { ...three[2]!, kind: 'label' } as QuantumMember], { note: 'kept' } as Partial<QuantumRoster>));
  const old = add('unmoved', unmoved(three.map(({ pq: _pq, ...m }) => m)));
  const oldPq = add('unmoved, with a pq in entries', unmoved([plain(ids.primary), three[1]!, { ...plain(ids.third), pq: other32 }]));

  // The same crowd at every size: the primary, then members 1, 2, ... of the recipe.
  const crowdMembers = Array.from({ length: 299 }, (_, i) => entry(quantumIdentity(crowdSeed(i + 1))));
  const crowdOf = (n: number) => [entry(ids.primary), ...crowdMembers.slice(0, n - 1)];
  const crowds: { name: string; members: number; relayBytes: number; version: number; moved: boolean; bytes: number; fullSize: number; sha256: string }[] = [];
  const digest = (r: Roster) => toHex(sha256(utf8(canonicalize(r))));
  const crowd = (name: string, n: number, relayBytes: number, isMovedOne: boolean) => {
    const members = crowdOf(n);
    const r: Roster = isMovedOne
      ? moved(members, { relay: relayOf(relayBytes), version: 1 })
      : unmoved(members.map(({ pq: _pq, ...m }) => m), { relay: relayOf(relayBytes), version: 1 });
    crowds.push({ name, members: n, relayBytes, version: 1, moved: isMovedOne, bytes: rosterSize(r), fullSize: fullSize(r), sha256: digest(r) });
    crowdByName.set(name, r);
    return r;
  };
  const crowdByName = new Map<string, Roster>();
  const c289 = crowd('289, moved', 289, 33, true);
  const c290 = crowd('290, moved', 290, 33, true);
  crowd('290, moved, unplaced', 290, 0, true);
  const c300 = crowd('300, unmoved', 300, 33, false);
  crowd('300, unmoved, unplaced', 300, 0, false);

  // Exactly 65000 bytes, by the length of its relay URL; and the same with one byte more.
  const spare = 65000 - rosterSize(c290);
  const at = add('moved, exactly 65000 bytes', moved(crowdOf(290), { relay: relayOf(33 + spare), version: 1 }));
  if (rosterSize(at) !== 65000) throw new Error(`vector: ${rosterSize(at)} bytes`);
  const sign2 = (body: Omit<QuantumRoster, 'signature' | 'signaturePq'>, f: (r: QuantumRoster) => void = () => {}, over?: Uint8Array): QuantumRoster => {
    const r = { ...body, signaturePq: b64u(source.sign(net.mldsa, over ?? quantumSigningBytes(body), SIGN_CONTEXT.roster)) } as QuantumRoster;
    f(r);
    return { ...r, signature: b64u(net.key.sign(rosterSigningBytes(r))) };
  };
  const bodyOf = ({ signature: _s, signaturePq: _p, ...b }: QuantumRoster) => b;

  const valid = [full, partly, withUnknown, old, oldPq, at].map((r) => ({
    name: named_(r),
    moved: isMoved(r),
    bytes: rosterSize(r),
    ...(r === at ? {} : { signedBytes: toHex(rosterSigningBytes(r)), ...(isMoved(r) ? { signedBytesPq: toHex(quantumSigningBytes(r)) } : {}) }),
  }));

  const invalid: { name: string; classical: boolean; roster: unknown }[] = [];
  const bad = (name: string, roster: unknown) => {
    if (quantumProblem(roster) === null) throw new Error(`invalid roster case passes: ${name}`);
    invalid.push({ name, classical: rosterProblem(roster) === null, roster });
  };
  const base = bodyOf(partly);
  const flipped = (s: string) => {
    const b = fromB64u(s);
    b[40]! ^= 1;
    return b64u(b);
  };
  bad('signature does not verify', { ...partly, signature: flipped(partly.signature) });
  bad('signaturePq does not verify', sign2(base, (r) => (r.signaturePq = flipped(r.signaturePq!))));
  bad('signaturePq by another ML-DSA key', sign2(base, (r) => (r.signaturePq = b64u(source.sign(otherNet.mldsa, quantumSigningBytes(base), SIGN_CONTEXT.roster)))));
  bad('signaturePq under another context', sign2(base, (r) => (r.signaturePq = b64u(source.sign(net.mldsa, quantumSigningBytes(base), SIGN_CONTEXT.register)))));
  bad('signaturePq made over a roster that still had signature', sign2(base, undefined, utf8(canonicalize({ ...base, signature: partly.signature }))));
  bad('signaturePq over the bytes signature covers, label and all', sign2(base, undefined, rosterSigningBytes(base as Roster)));
  bad('signaturePq changed after signature was made', { ...partly, signaturePq: flipped(partly.signaturePq!) });
  bad('networkKeyPq alone', sign2(base, (r) => delete r.signaturePq));
  bad('signaturePq alone', sign2(bodyOf(old as QuantumRoster)));
  bad('networkKeyPq a byte short', sign2({ ...base, networkKeyPq: b64u(net.mldsa.publicKey.slice(1)) }));
  bad('signaturePq a byte short', sign2(base, (r) => (r.signaturePq = b64u(fromB64u(r.signaturePq!).slice(0, -1)))));
  bad('networkKeyPq null', sign2({ ...base, networkKeyPq: null as unknown as string }));
  bad('a pq of 31 bytes', sign2({ ...base, members: base.members.map((m) => (m.id === ids.second.identity.id ? { ...m, pq: b64u(new Uint8Array(31)) } : m)) }));
  bad('a pq that is null', sign2({ ...base, members: base.members.map((m) => (m.id === ids.third.identity.id ? { ...m, pq: null as unknown as string } : m)) }));
  bad('the primary has no pq', sign2({ ...base, members: base.members.map((m) => (m.id === ids.primary.identity.id ? plain(ids.primary) : m)) }));
  bad('one byte over 65000', sign2({ ...bodyOf(at), relay: `${at.relay}a` }));

  // ── Group 4 ──
  const sizes: { name: string; relayBytes: number; roster: string; fullSize: number }[] = [];
  for (const bytes of [0, 212, 213, 214]) {
    const url = relayOf(bytes);
    const label = bytes === 0 ? 'no relay' : `a relay URL of ${bytes} bytes`;
    const v1 = add(`version 1, ${label}`, unmoved([plain(ids.primary)], { version: 1, relay: url }));
    const u = add(`unmoved, ${label}`, unmoved(three.map(({ pq: _pq, ...m }) => m), { relay: url }));
    const mv = add(`moved, ${label}`, moved([three[0]!, three[1]!, plain(ids.third)], { relay: url }));
    for (const r of [v1, u, mv]) sizes.push({ name: named_(r), relayBytes: bytes, roster: named_(r), fullSize: fullSize(r) });
  }

  type Case = Record<string, unknown>;
  const next: Case[] = [];
  const prevOf = (name: string) => named[name] ?? crowdByName.get(name) ?? later.get(name);
  const later = new Map<string, Roster>();
  /** One change of `prev`, with what comes of it: a roster by name, or its digest, or an error. */
  const change = (
    name: string,
    prev: string,
    c: RosterChange | { kind: 'place'; relay: string },
    opts: { by?: 'primary' | 'second'; now?: number; above?: number; expect: 'roster' | 'digest' | 'nothing' | string; as?: string },
  ) => {
    const from = prevOf(prev);
    if (!from) throw new Error(`vector: no roster ${prev}`);
    const by = signers[opts.by ?? 'primary'];
    const at_ = opts.now ?? now + 60_000;
    const run = () =>
      c.kind === 'place'
        ? placeQuantum({ roster: from, networkSeed: fromHex(networkSeeds.network), relay: c.relay, now: at_, source })
        : nextRoster(from, c, by, at_, opts.above ?? 0);
    const out: Case = { name, prev, identitySeed: seeds[opts.by ?? 'primary'], networkSeed: networkSeeds.network, change: c, now: at_, above: opts.above ?? 0 };
    if (opts.expect === 'roster' || opts.expect === 'digest') {
      const r = run();
      if (!r || quantumProblem(r) !== null || rosterProblem(r) !== null) throw new Error(`vector: ${name} signs nothing valid`);
      if (opts.expect === 'roster') out.roster = nameOf.get(canonicalize(r)) ?? named_(add(opts.as ?? `after: ${name}`, r));
      else {
        out.sha256 = digest(r);
        out.moved = isMoved(r);
        later.set(`after: ${name}`, r);
      }
    } else if (opts.expect === 'nothing') {
      if (run() !== null) throw new Error(`vector: ${name} signs something`);
      out.roster = null;
    } else {
      const code = codeOf(run);
      if (code !== opts.expect) throw new Error(`vector: ${name} is refused ${code}`);
      out.error = code;
    }
    next.push(out);
  };
  const id = (k: keyof typeof ids) => ids[k].identity.id;

  change('the 290th member', '289, moved', { kind: 'add', member: crowdMembers[288]! }, { expect: 'digest' });
  change('the 291st member', '290, moved', { kind: 'add', member: crowdMembers[289]! }, { expect: 'roster-full' });
  change('290 members placed at a URL of 213 bytes', '290, moved, unplaced', { kind: 'place', relay: relayOf(213) }, { expect: 'digest' });
  change('290 members placed at a URL of 214 bytes', '290, moved, unplaced', { kind: 'place', relay: relayOf(214) }, { expect: 'roster-full' });
  change('300 members: too many to move', '300, unmoved', { kind: 'move' }, { expect: 'nothing' });
  change('300 members: nobody is added', '300, unmoved', { kind: 'add', member: entry(ids.second) }, { expect: 'roster-full' });
  change('300 members: nobody is recorded', '300, unmoved', { kind: 'record', members: [{ id: crowdMembers[0]!.id, pq: crowdMembers[0]!.pq! }] }, { expect: 'invalid' });
  change('300 members, over the limit before: placed at a URL of 214 bytes', '300, unmoved, unplaced', { kind: 'place', relay: relayOf(214) }, { expect: 'digest' });
  let before = '300, unmoved';
  for (let i = 1; i <= 10; i++) {
    const name = `300 members: revocation ${i}`;
    change(name, before, { kind: 'remove', id: crowdMembers[299 - i]!.id }, { expect: 'digest' });
    before = `after: ${name}`;
    if (isMoved(later.get(before)!) !== (i === 10)) throw new Error('vector: moved at another revocation than the tenth');
  }
  const mustGo = [c289, c290, c300, old, partly].map((r) => ({ roster: nameOf.get(canonicalize(r)) ?? crowds.find((c) => c.sha256 === digest(r))!.name, members: membersOverLimit(r) }));

  // ── Group 5 ──
  change('moving an unmoved roster', 'unmoved', { kind: 'move' }, { expect: 'roster', as: 'just moved' });
  change('moving one with a pq in entries, which is left out', 'unmoved, with a pq in entries', { kind: 'move' }, { expect: 'roster' });
  change('moving a moved one', 'just moved', { kind: 'move' }, { expect: 'nothing' });
  change('a member enrolled', 'just moved', { kind: 'record', members: [{ id: id('second'), pq: ids.second.pq }] }, { expect: 'roster' });
  change('two members enrolled together', 'just moved', { kind: 'record', members: [{ id: id('second'), pq: ids.second.pq }, { id: id('third'), pq: ids.third.pq }] }, { expect: 'roster' });
  change('a member recorded already, with its key', 'moved, one unrecorded', { kind: 'record', members: [{ id: id('second'), pq: ids.second.pq }] }, { expect: 'nothing' });
  change('a member recorded already, with another key', 'moved, one unrecorded', { kind: 'record', members: [{ id: id('second'), pq: other32 }] }, { expect: 'wrong-key' });
  change('nobody is recorded in an unmoved network', 'unmoved', { kind: 'record', members: [{ id: id('second'), pq: ids.second.pq }] }, { expect: 'invalid' });
  change('a member added', 'moved, one unrecorded', { kind: 'add', member: entry(ids.fourth) }, { expect: 'roster', as: 'moved, a fourth member' });
  change('a member added to an unmoved network, which moves', 'unmoved', { kind: 'add', member: entry(ids.fourth) }, { expect: 'roster' });
  change('a member added without its pq', 'moved, one unrecorded', { kind: 'add', member: plain(ids.fourth) }, { expect: 'invalid' });
  change('a member removed', 'moved, one unrecorded', { kind: 'remove', id: id('third') }, { expect: 'roster' });
  change('a member removed from an unmoved network, which moves', 'unmoved', { kind: 'remove', id: id('third') }, { expect: 'roster' });
  change('the primary claimed by a recorded member', 'moved, one unrecorded', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('the primary claimed by an unrecorded member', 'just moved', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('the primary claimed in an unmoved network', 'unmoved', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('fields the protocol does not define are kept', 'moved, with fields the protocol does not define', { kind: 'remove', id: id('second') }, { expect: 'roster' });
  change('numbered above another version too', 'moved, one unrecorded', { kind: 'remove', id: id('third') }, { above: 40, expect: 'roster' });
  change('a clock behind the roster before it', 'just moved', { kind: 'record', members: [{ id: id('third'), pq: ids.third.pq }] }, { now: 1, expect: 'roster' });
  add('moved, unplaced', moved(three, { relay: '', version: 1 }));
  add('unmoved, unplaced, with a pq in an entry', unmoved([plain(ids.primary), three[1]!], { relay: '', version: 1 }));
  change('placing a moved network', 'moved, unplaced', { kind: 'place', relay }, { expect: 'roster' });
  change('placing an unmoved network, which stays so', 'unmoved, unplaced, with a pq in an entry', { kind: 'place', relay }, { expect: 'roster' });
  change('placing a placed network', 'moved, all recorded', { kind: 'place', relay }, { expect: 'invalid' });

  const created = [
    { name: 'the primary alone', relay, members: [] as QuantumMember[] },
    { name: 'unplaced, with a member', relay: '', members: [entry(ids.second)] },
    { name: 'a member without its pq', relay, members: [plain(ids.second)] },
  ].map((c) => {
    const base_ = { name: c.name, identitySeed: seeds.primary, networkSeed: networkSeeds.network, relay: c.relay, now, members: c.members };
    const run = () => createMovedNetwork({ signer, relay: c.relay, now, members: c.members });
    if (c.members.some((m) => m.pq === undefined)) return { ...base_, error: codeOf(run) };
    return { ...base_, roster: named_(add(`created: ${c.name}`, run())) };
  });

  // The same network under another ML-DSA key: what a quantum attacker with the classical key signs.
  const forged = (members: QuantumMember[], version: number) =>
    add(`another networkKeyPq, version ${version}`, signBody({ ...bodyOf(full), version, members: sorted(members), networkKeyPq: otherNet.networkKeyPq }, { ...net, mldsa: otherNet.mldsa }, source));
  const forged14 = forged(three, 14);
  const oldBuild14 = add('an old build, version 14, nothing else changed', byOldBuild(three, 14));
  const v14 = add('moved, version 14', moved(three, { version: 14 }));
  const v14Without = add('moved, version 14, without the second member', moved([three[0]!, three[2]!], { version: 14 }));

  const acceptance = (
    [
      ['the first moved roster pins its networkKeyPq', full, { version: 12, anchor: null }],
      ['the first moved roster, on a node that holds the network seed', full, { version: 12, anchor: null, networkKeyPq: net.networkKeyPq }],
      ['the first moved roster, with another networkKeyPq than the network seed derives', forged14, { version: 12, anchor: null, networkKeyPq: net.networkKeyPq }],
      ['newer and moved, with the pinned networkKeyPq', v14, { version: 13, anchor: full }],
      ['newer and unmoved, once one was moved', oldBuild14, { version: 13, anchor: full }],
      ['newer, with another networkKeyPq', forged14, { version: 13, anchor: full }],
      ['the same version', full, { version: 13, anchor: full }],
      ['unmoved, before any was moved', old, { version: 11, anchor: null }],
      ['the pq fields invalid', invalid.find((c) => c.name === 'signaturePq does not verify')!.roster, { version: 11, anchor: null }],
    ] as [string, unknown, { version: number; anchor: Roster | null; networkKeyPq?: string }][]
  ).map(([name, roster, pins]) => ({
    name,
    ...(nameOf.has(canonicalize(roster)) ? { roster: named_(roster as Roster) } : { invalid: 'signaturePq does not verify' }),
    networkKey: full.networkKey,
    version: pins.version,
    anchor: pins.anchor ? named_(pins.anchor) : null,
    ...(pins.networkKeyPq ? { networkKeyPq: pins.networkKeyPq } : {}),
    accept: quantumAcceptance(roster, { networkKey: full.networkKey, ...pins }) === null,
  }));

  const otherAnchor = add('another network, moved', signBody({ ...bodyOf(full), network: otherNet.key.id, networkKey: b64u(otherNet.key.ed25519.pub), networkKeyPq: otherNet.networkKeyPq }, otherNet, source));
  const starting = (
    [
      ['no anchor, unmoved', old, null],
      ['no anchor, moved: it is the anchor', full, null],
      ['newer and unmoved: on the anchor', oldBuild14, full],
      ['newer and moved: on the stored one', v14, full],
      ['newer, moved, and without the second member: on the stored one, which revokes it', v14Without, full],
      ['newer, with another networkKeyPq: on the anchor', forged14, full],
      ['older and moved: on the anchor', full, v14],
      ['an anchor of another network is ignored', old, otherAnchor],
      ['nothing stored: on the anchor', null, full],
      ['no anchor, with another networkKeyPq than the network seed derives: nothing', forged14, null, net.networkKeyPq],
      ['an anchor with another networkKeyPq than the network seed derives is ignored', oldBuild14, forged14, net.networkKeyPq],
    ] as [string, Roster | null, Roster | null, string?][]
  ).map(([name, stored, anchor, networkKeyPq]) => {
    const s = startOn(stored, anchor, networkKeyPq);
    return {
      name,
      stored: stored ? named_(stored) : null,
      anchor: anchor ? named_(anchor) : null,
      ...(networkKeyPq ? { networkKeyPq } : {}),
      starts: s.roster ? named_(s.roster) : null,
      anchorAfter: s.anchor ? named_(s.anchor) : null,
      disbelieved: s.disbelieved,
    };
  });

  // ── A primary's return ──
  const anchor = add('anchor of a return', moved([three[0]!, three[1]!, plain(ids.third)], { version: 20 }));
  const onlyVersion = add('stored: only the version, and no pq', byOldBuild(three, 25));
  const changed = add(
    'stored: one added with a pq, one removed, another x25519 for a third, another relay',
    unmoved([plain(ids.primary), { ...plain(ids.third), x25519: other32 }, entry(ids.fourth)], { version: 26, relay: 'wss://other.example/v1' }),
  );
  const greatest = add('stored: version 2^53 - 1', byOldBuild(three, MAX_VERSION));
  const againChanged = add('stored: an old build ran again', byOldBuild([three[0]!, three[2]!, entry(ids.fourth), entry(ids.fifth)], 27));
  const key = (q: ReturnQuestion) => (q.kind === 'relay' ? 'relay' : `${q.kind} ${q.id}`);
  const start = (stored: Roster, given: ReturnAnswers | null = null) => beginReturn(anchor, stored, id('primary'), given);
  type Step = { answer: string; yes: boolean } | { leave: string } | { resign: string; message: string } | { restart: true };
  const returns: Case[] = [];
  // Resigning (13.8): the primary's clock shows `now`.
  const resignOf = (who: keyof typeof ids, ts: number, network = anchor.network) => JSON.stringify(signResignation(ids[who].identity, network, ts));
  const third = resignOf('third', now);
  const resigns = [
    { name: 'at once', from: id('third'), message: third },
    { name: '10 minutes behind', from: id('third'), message: resignOf('third', now - 600_000) },
    { name: '10 minutes ahead', from: id('third'), message: resignOf('third', now + 600_000) },
    { name: "in another member's session", from: id('second'), message: third },
    { name: 'signed by another', from: id('third'), message: JSON.stringify({ ...JSON.parse(resignOf('second', now)), node: id('third') }) },
    { name: 'another ts than the one signed', from: id('third'), message: JSON.stringify({ ...JSON.parse(third), ts: now + 1 }) },
    { name: 'of another network', from: id('third'), message: resignOf('third', now, 'a'.repeat(26)) },
    { name: 'the primary', from: id('primary'), message: resignOf('primary', now) },
    { name: 'not a member', from: id('fifth'), message: resignOf('fifth', now) },
    { name: 'no ts', from: id('third'), message: JSON.stringify({ ...JSON.parse(third), ts: undefined }) },
    { name: 'not JSON', from: id('third'), message: third.slice(1) },
  ].map((c) => ({ ...c, now, taken: resignHolds(anchor, c.from, c.message) }));
  if (resigns.filter((c) => c.taken).length !== 3) throw new Error('vector: resigning');
  const ret = (name: string, stored: Roster, given: ReturnAnswers | null, steps: Step[]) => {
    const s = start(stored, given);
    const at_ = now + 120_000;
    const out: Case = { name, anchor: named_(anchor), stored: named_(stored), identitySeed: seeds.primary, networkSeed: networkSeeds.network, now: at_, given, above: s.above, lapsed: s.lapsed !== null };
    let r: Return | null = s.waiting;
    if (!r) {
      returns.push({ ...out, waits: false });
      return;
    }
    const report = (x: Return) => {
      const signed = settleReturn(x, signer, at_);
      if (signed && nameOf.get(canonicalize(signed)) === undefined) add(`settled: ${name}`, signed);
      return { open: openQuestions(x).map(key), answers: x.answers, roster: signed ? named_(signed) : null };
    };
    const first = report(r);
    out.waits = true;
    out.sessions = Object.fromEntries(Object.values(ids).map((q) => [q.identity.id, sessionDuringReturn(r!, q.identity.id)]));
    out.start = first;
    out.steps = steps.map((step) => {
      if ('restart' in step) r = start(stored, r!.answers).waiting!;
      else if ('leave' in step) r = leaveDuringReturn(r!, step.leave);
      else if ('resign' in step) r = resignDuringReturn(r!, step.resign, step.message)!;
      else r = answerReturn(r!, openQuestions(r!).find((q) => key(q) === step.answer)!, step.yes);
      return { ...step, ...report(r) };
    });
    returns.push(out);
  };
  const added = `added ${id('fourth')}`;
  const removed = `removed ${id('second')}`;
  ret('only the version differs: signed at once', onlyVersion, null, []);
  ret('a stored version of 2^53 - 1: numbered above the anchor alone', greatest, null, []);
  ret('everything confirmed', changed, null, [{ answer: added, yes: true }, { answer: removed, yes: true }, { answer: 'relay', yes: true }]);
  ret('everything denied', changed, null, [{ answer: added, yes: false }, { answer: removed, yes: false }, { answer: 'relay', yes: false }]);
  ret('a restart with no answer given', changed, null, [{ restart: true }]);
  ret('a restart with one answer given', changed, null, [{ answer: added, yes: true }, { restart: true }, { answer: removed, yes: false }, { answer: 'relay', yes: false }]);
  ret('a revocation of an added member, the last answer', changed, null, [{ answer: removed, yes: false }, { answer: 'relay', yes: true }, { leave: id('fourth') }]);
  ret('a resign of a member in both, which leaves the questions open', changed, null, [{ resign: id('third'), message: resignOf('third', now) }, { answer: added, yes: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('a resign 10 minutes from the clock, among the answers', changed, null, [{ answer: added, yes: false }, { resign: id('third'), message: resignOf('third', now - 480_000) }, { restart: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('a revocation over an answer given', changed, null, [{ answer: added, yes: true }, { leave: id('fourth') }, { restart: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('answers about another stored roster count for nothing', againChanged, { version: 26, added: { [id('fourth')]: true }, removed: {}, gone: [id('third')] }, []);
  const believed = add('stored: moved and newer', moved(three, { version: 22 }));
  ret('a stored roster to be believed asks nothing', believed, null, []);
  const olderStored = add('stored: older than the anchor', byOldBuild([three[0]!], 5));
  ret('a stored roster older than the anchor asks nothing', olderStored, null, []);

  const waiting = start(changed).waiting!;
  const settling = [
    add('settling: moved, newer than both', moved(three, { version: 27 })),
    add('settling: moved, as new as the stored one', moved(three, { version: 26 })),
    againChanged,
    forged(three, 27),
  ].map((r) => ({ roster: named_(r), settles: settlesReturn(waiting, r) }));

  for (const [name, r] of Object.entries(named)) {
    if (rosterProblem(r) !== null) throw new Error(`vector: ${name} is not valid by section 3: ${rosterProblem(r)}`);
  }

  return {
    description:
      'Section 13 (quantum safety), groups 1 to 5 of 13.11. ML-DSA signatures are deterministic but for those said to be hedged. Rosters are named, and written once in rosters.named; rosters.crowds gives larger ones by recipe: the primary (seed crowdPrimarySeed) and members 1 to n - 1, the seed of member i being SHA-256("frontier-link/vectors/member/" || i in decimal), each entry with its pq if moved, relay "wss://r.example/" filled with "a" to relayBytes bytes, issuedAt 1790000000000, network seed crowdNetworkSeed; sha256 is of its JCS.',
    primitives: primitives(),
    keys: Object.values(seeds).map(keyVector),
    networkKeys: Object.values(networkSeeds).map(networkKeyVector),
    rosters: { crowdPrimarySeed: seeds.primary, crowdNetworkSeed: networkSeeds.network, named, crowds, valid, invalid },
    fullSize: { sizes, mustGo },
    next,
    created,
    acceptance,
    starting,
    returning: { cases: returns, settling: { anchor: named_(anchor), stored: named_(changed), cases: settling } },
    resigning: { roster: named_(anchor), cases: resigns },
  };
}
