// The `quantum` block of spec/vectors/client.json: section 13.11's groups 1 to 5 (group 6 is
// public vectors alone, in test/vectors/; 7, 9 and 10 are in quantum-exchange-vectors.ts). Deterministic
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
  arrivesDuringReturn,
  beginReturn,
  leaveDuringReturn,
  openQuestions,
  resignDuringReturn,
  sessionDuringReturn,
  settleReturn,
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

export function buildQuantum() {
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
    const n = nameOf.get(canonicalize(r)) ?? crowdName.get(digest(r));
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
  add('moved, the third member recorded with another key', moved([three[0]!, three[1]!, { ...plain(ids.third), pq: other32 }]));
  const withUnknown = add('moved, with fields the protocol does not define', moved([three[0]!, three[1]!, { ...three[2]!, kind: 'label' } as QuantumMember], { note: 'kept' } as Partial<QuantumRoster>));
  const old = add('unmoved', unmoved(three.map(({ pq: _pq, ...m }) => m)));
  const oldPq = add('unmoved, with a pq in entries', unmoved([plain(ids.primary), three[1]!, { ...plain(ids.third), pq: other32 }]));

  // The same crowd at every size: the primary, then members 1, 2, ... of the recipe.
  const crowdMembers = Array.from({ length: 299 }, (_, i) => entry(quantumIdentity(crowdSeed(i + 1))));
  const crowdOf = (n: number) => [entry(ids.primary), ...crowdMembers.slice(0, n - 1)];
  /** `skip`: numbers of members left out. `extra`: entries besides. `fields`: every entry has a `pq` and `k`: 1, and the roster `note`: 'n'. */
  type Recipe = { skip?: number[]; extra?: QuantumMember[]; fields?: boolean; version?: number };
  const crowds: ({ name: string; members: number; relayBytes: number; version: number; moved: boolean; bytes: number; fullSize: number; sha256: string } & Recipe)[] = [];
  const digest = (r: Roster) => toHex(sha256(utf8(canonicalize(r))));
  const crowd = (name: string, n: number, relayBytes: number, isMovedOne: boolean, { version = 1, ...recipe }: Recipe = {}) => {
    const { skip = [], extra = [], fields = false } = recipe;
    const members = [...crowdOf(n).filter((_, i) => !skip.includes(i)), ...extra];
    const over = { relay: relayOf(relayBytes), version };
    const r: Roster = isMovedOne
      ? moved(members, over)
      : unmoved(members.map((m) => (fields ? { ...m, k: 1 } : { id: m.id, ed25519: m.ed25519, x25519: m.x25519 })), { ...over, ...(fields ? { note: 'n' } : {}) });
    crowds.push({ name, members: n, relayBytes, version, moved: isMovedOne, ...recipe, bytes: rosterSize(r), fullSize: fullSize(r), sha256: digest(r) });
    crowdByName.set(name, r);
    crowdName.set(digest(r), name);
    return r;
  };
  const crowdName = new Map<string, string>();
  const crowdByName = new Map<string, Roster>();
  const c289 = crowd('289, moved', 289, 33, true);
  const c290 = crowd('290, moved', 290, 33, true);
  crowd('290, moved, unplaced', 290, 0, true);
  const c300 = crowd('300, unmoved', 300, 33, false);
  crowd('300, unmoved, unplaced', 300, 0, false);
  const c300Fields = crowd('300, unmoved, with fields the protocol does not define', 300, 33, false, { fields: true });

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

  // A character JCS escapes counts as it is written, and one it does not in UTF-8.
  for (const url of [`wss://r.example/"${'a'.repeat(195)}`, `wss://r.example/"${'a'.repeat(196)}`, `wss://r.example/\u00e9${'a'.repeat(196)}`]) {
    const relayBytes = utf8(JSON.stringify(url)).length - 2;
    const u = add(`unmoved, a relay URL of ${relayBytes} bytes in JCS: ${url.slice(16, 17)}`, unmoved(three.map(({ pq: _pq, ...m }) => m), { relay: url }));
    sizes.push({ name: named_(u), relayBytes, roster: named_(u), fullSize: fullSize(u) });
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
    change(name, before, { kind: 'remove', ids: [crowdMembers[299 - i]!.id] }, { expect: 'digest' });
    before = `after: ${name}`;
    if (isMoved(later.get(before)!) !== (i === 10)) throw new Error('vector: moved at another revocation than the tenth');
  }
  const above = '300, unmoved, with fields the protocol does not define';
  change('300 members with other fields: a revocation leaves the fields out, unmoved', above, { kind: 'remove', ids: [crowdMembers[298]!.id] }, { expect: 'digest' });
  change('300 members with other fields: the tenth to go moves it', above, { kind: 'remove', ids: crowdMembers.slice(289).map((m) => m.id) }, { expect: 'digest' });
  change('300 members with other fields: nine to go do not', above, { kind: 'remove', ids: crowdMembers.slice(290).map((m) => m.id) }, { expect: 'digest' });
  const mustGo = [c289, c290, c300, c300Fields, old, partly].map((r) => ({ roster: nameOf.get(canonicalize(r)) ?? crowds.find((c) => c.sha256 === digest(r))!.name, members: membersOverLimit(r) }));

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
  change('a member removed', 'moved, one unrecorded', { kind: 'remove', ids: [id('third')] }, { expect: 'roster' });
  change('a member removed from an unmoved network, which moves', 'unmoved', { kind: 'remove', ids: [id('third')] }, { expect: 'roster' });
  change('the primary claimed by a recorded member', 'moved, one unrecorded', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('the primary claimed by an unrecorded member', 'just moved', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('the primary claimed in an unmoved network', 'unmoved', { kind: 'claim' }, { by: 'second', expect: 'roster' });
  change('a claim that leaves out a member revoked while it waited', 'moved, one unrecorded', { kind: 'claim', ids: [id('third')] }, { by: 'second', expect: 'roster' });
  change('a claim that leaves out the primary before it', 'just moved', { kind: 'claim', ids: [id('primary')] }, { by: 'second', expect: 'roster' });
  change('a claim that leaves out one who is no member', 'just moved', { kind: 'claim', ids: [id('fifth')] }, { by: 'second', expect: 'invalid' });
  change('a claim that leaves out the node that claims', 'just moved', { kind: 'claim', ids: [id('second')] }, { by: 'second', expect: 'invalid' });
  change('a claim by the primary itself, which removes nobody so', 'just moved', { kind: 'claim', ids: [id('third')] }, { expect: 'invalid' });
  change('fields the protocol does not define, of a moved roster, are kept', 'moved, with fields the protocol does not define', { kind: 'remove', ids: [id('second')] }, { expect: 'roster' });
  add('unmoved, with fields the protocol does not define', unmoved([plain(ids.primary), { ...plain(ids.second), kind: 'label' } as QuantumMember, plain(ids.third)], { note: 'by a classical key' } as Partial<Roster>));
  change('moving one with fields the protocol does not define, which are left out', 'unmoved, with fields the protocol does not define', { kind: 'move' }, { expect: 'roster' });
  change('a member added to one with such fields, which are left out', 'unmoved, with fields the protocol does not define', { kind: 'add', member: { ...entry(ids.fourth), kind: 'label' } as QuantumMember }, { expect: 'roster' });
  change('two members removed together: one roster, one version up', 'just moved', { kind: 'remove', ids: [id('second'), id('third')] }, { expect: 'roster' });
  change('nobody removed', 'just moved', { kind: 'remove', ids: [] }, { expect: 'nothing' });
  change('two removed, one of them no member', 'just moved', { kind: 'remove', ids: [id('second'), id('fifth')] }, { expect: 'invalid' });
  change('two removed, one of them the primary', 'just moved', { kind: 'remove', ids: [id('second'), id('primary')] }, { expect: 'invalid' });
  change('numbered above another version too', 'moved, one unrecorded', { kind: 'remove', ids: [id('third')] }, { above: 40, expect: 'roster' });
  change('a clock behind the roster before it', 'just moved', { kind: 'record', members: [{ id: id('third'), pq: ids.third.pq }] }, { now: 1, expect: 'roster' });
  add('moved, unplaced', moved(three, { relay: '', version: 1 }));
  add('unmoved, unplaced, with a pq in an entry', unmoved([plain(ids.primary), three[1]!], { relay: '', version: 1 }));
  change('placing a moved network', 'moved, unplaced', { kind: 'place', relay }, { expect: 'roster' });
  change('placing an unmoved network, which stays so', 'unmoved, unplaced, with a pq in an entry', { kind: 'place', relay }, { expect: 'roster' });
  add('unmoved, unplaced, with fields the protocol does not define', unmoved([plain(ids.primary), { ...plain(ids.second), kind: 'label' } as QuantumMember], { relay: '', version: 1, note: 'kept' } as Partial<Roster>));
  change('placing keeps the fields the protocol does not define', 'unmoved, unplaced, with fields the protocol does not define', { kind: 'place', relay }, { expect: 'roster' });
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

  // An anchor that is there and is not a valid moved roster is damaged: never taken for none.
  const damaged = ['signature does not verify', 'signaturePq does not verify', 'networkKeyPq alone', 'the primary has no pq'].map((anchorInvalid) => {
    const roster = invalid.find((c) => c.name === anchorInvalid)!.roster as Roster;
    return { name: `a damaged anchor: ${anchorInvalid}`, stored: named_(v14), anchorInvalid, error: codeOf(() => startOn(v14, roster)) };
  });
  const unmovedAnchor = { name: 'a damaged anchor: not moved', stored: named_(v14), anchor: named_(old), error: codeOf(() => startOn(v14, old)) };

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
  /** `error`: the answer is refused so, and nothing changes. `arrives`: a roster that comes in the wait. */
  type Step = { answer: string; yes: boolean; error?: string } | { leave: string } | { resign: string; message: string } | { restart: true } | { arrives: Roster };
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
  /** A roster signed: by name, or a large one by the digest of its JCS. */
  const signedAs = (name: string, r: QuantumRoster) => {
    if (rosterSize(r) > 20_000) return { sha256: digest(r) };
    return { roster: nameOf.get(canonicalize(r)) ?? named_(add(name, r)) };
  };
  const ret = (name: string, anchor_: QuantumRoster, stored: Roster, steps: Step[] = [], opts: { given?: ReturnAnswers; by?: 'primary' | 'second'; now?: number } = {}) => {
    const { given = null, by = 'primary', now: at_ = now + 120_000 } = opts;
    const s = beginReturn(anchor_, stored, id(by), given);
    const out: Case = { name, anchor: named_(anchor_), stored: named_(stored), identitySeed: seeds[by], networkSeed: networkSeeds.network, now: at_, given, above: s.above, lapsed: s.lapsed !== null };
    let r: Return | null = s.waiting;
    if (!r) {
      if (steps.length > 0) throw new Error(`vector: ${name} waits for nothing`);
      returns.push({ ...out, waits: false });
      return;
    }
    const report = (x: Return) => {
      const signed = settleReturn(x, signers[by], at_);
      return { open: openQuestions(x).map(key), answers: x.answers, ...(signed ? signedAs(`settled: ${name}`, signed) : { roster: null }) };
    };
    out.waits = true;
    out.start = report(r);
    if (anchor_.members.length < 10) out.sessions = Object.fromEntries(Object.values(ids).map((q) => [q.identity.id, sessionDuringReturn(r!, q.identity.id)]));
    out.steps = steps.map((step) => {
      if (!r) throw new Error(`vector: ${name} goes on after its end`);
      if ('arrives' in step) {
        const a = arrivesDuringReturn(r, step.arrives);
        const did = { arrives: named_(step.arrives), outcome: a.outcome };
        if (a.outcome === 'not-believed') return { ...did, ...report(r) };
        if (a.outcome === 'new-anchor') return { ...did, ...report((r = a.waiting)) };
        r = null;
        if (a.outcome === 'primary-no-more') return { ...did, open: a.open.map(key), gone: a.gone };
        const after = nextRoster(a.roster, { kind: a.roster.primary === id(by) ? 'remove' : 'claim', ids: a.remove }, signers[by], at_);
        return { ...did, remove: a.remove, ...(after ? signedAs(`after it arrived: ${name}`, after) : { roster: null }) };
      }
      if ('restart' in step) r = beginReturn(r.anchor, stored, id(by), r.answers).waiting!;
      else if ('leave' in step) r = leaveDuringReturn(r, step.leave);
      else if ('resign' in step) r = resignDuringReturn(r, step.resign, step.message)!;
      else {
        const [kind, member] = step.answer.split(' ');
        const run = () => answerReturn(r!, { kind, id: member } as ReturnQuestion, step.yes);
        if (step.error === undefined) r = run();
        else if (codeOf(run) !== step.error) throw new Error(`vector: ${name}: ${step.answer} is refused ${codeOf(run)}`);
      }
      return { ...step, ...report(r) };
    });
    returns.push(out);
  };
  const added = `added ${id('fourth')}`;
  const removed = `removed ${id('second')}`;
  const third_ = plain(ids.third);
  ret('only the version differs: signed at once', anchor, onlyVersion);
  ret('a stored version of 2^53 - 1: numbered above the anchor alone', anchor, greatest);
  ret('a stored version 2^32 above the anchor: passed', anchor, add('stored: 2^32 above the anchor', byOldBuild(three, 20 + 2 ** 32)));
  ret('a stored version of one more: numbered above the anchor alone', anchor, add('stored: 2^32 + 1 above the anchor', byOldBuild(three, 21 + 2 ** 32)));
  ret('everything confirmed', anchor, changed, [{ answer: added, yes: true }, { answer: removed, yes: true }, { answer: 'relay', yes: true }]);
  ret('everything denied', anchor, changed, [{ answer: added, yes: false }, { answer: removed, yes: false }, { answer: 'relay', yes: false }]);
  ret('an answer given anew', anchor, changed, [{ answer: added, yes: true }, { answer: added, yes: false }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('a restart with no answer given', anchor, changed, [{ restart: true }]);
  ret('a restart with one answer given', anchor, changed, [{ answer: added, yes: true }, { restart: true }, { answer: removed, yes: false }, { answer: 'relay', yes: false }]);
  ret('a revocation of an added member, the last answer', anchor, changed, [{ answer: removed, yes: false }, { answer: 'relay', yes: true }, { leave: id('fourth') }]);
  ret('a revocation of a member in both, which leaves the questions open', anchor, changed, [{ leave: id('third') }, { answer: added, yes: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('a resign of a member in both, which leaves the questions open', anchor, changed, [{ resign: id('third'), message: resignOf('third', now) }, { answer: added, yes: false }, { answer: removed, yes: false }, { answer: 'relay', yes: false }]);
  ret('a resign 10 minutes from the clock, among the answers', anchor, changed, [{ answer: added, yes: false }, { resign: id('third'), message: resignOf('third', now - 480_000) }, { restart: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('a revocation over an answer given', anchor, changed, [{ answer: added, yes: true }, { leave: id('fourth') }, { restart: true }, { answer: removed, yes: true }, { answer: 'relay', yes: false }]);
  ret('answers about another stored roster count for nothing', anchor, againChanged, [], { given: { version: 26, added: { [id('fourth')]: true }, removed: {}, gone: [id('third')] } });
  ret('a stored roster to be believed asks nothing', anchor, add('stored: moved and newer', moved(three, { version: 22 })));
  ret('a stored roster older than the anchor asks nothing', anchor, add('stored: older than the anchor', byOldBuild([three[0]!], 5)));
  ret('a stored roster that leaves out the primary asks nothing of it', anchor, add('stored: without the primary', byOldBuild([three[1]!, three[2]!], 28, { primary: id('second') })));
  ret('a stored roster that names another primary asks nothing of it', anchor, add('stored: another primary', byOldBuild(three, 28, { primary: id('second') })));
  ret('a stored roster whose relay is "" asks nothing of it', anchor, add('stored: unplaced', byOldBuild(three, 28, { relay: '' })));
  ret('a clock behind the anchor', anchor, onlyVersion, [], { now: 1 });
  ret('a stored issuedAt far ahead is not believed', anchor, add('stored: issued far ahead', byOldBuild(three, 25, { issuedAt: now + 10 ** 12 })));
  ret('a node about to claim, whom the anchor does not name primary', anchor, changed, [{ answer: added, yes: false }, { answer: 'relay', yes: false }], { by: 'second' });

  // A roster that arrives in the wait.
  const v27 = add('arriving: newer than both', moved(three, { version: 27 }));
  const v23 = add('arriving: newer than the anchor alone', moved(three, { version: 23 }));
  const v26 = add('arriving: newer than the anchor, as new as the stored one', moved(three, { version: 26 }));
  const without2 = add('arriving: newer than the anchor, without the second member', moved([three[0]!, third_, entry(ids.fifth)], { version: 23 }));
  const farAhead = add('stored: one added and one removed, 2^32 + 1 above the anchor', byOldBuild([three[0]!, three[2]!, entry(ids.fourth)], 21 + 2 ** 32));
  const otherPrimary = add('arriving: names another primary', moved(three, { version: 27, primary: id('second') }));
  const otherPrimary23 = add('arriving: names another primary, not newer than the stored one', moved(three, { version: 23, primary: id('second') }));
  ret('a roster newer than both settles', anchor, changed, [{ answer: added, yes: true }, { arrives: v27 }]);
  ret('a roster newer than the anchor alone takes its place', anchor, changed, [{ answer: 'relay', yes: false }, { arrives: v23 }, { answer: removed, yes: true }, { answer: added, yes: true }]);
  ret('a roster as new as the stored one leaves nothing to ask: signed at once, above both', anchor, changed, [{ leave: id('third') }, { arrives: v26 }]);
  ret('an answer about a difference that is gone falls away', anchor, changed, [{ answer: removed, yes: false }, { answer: added, yes: true }, { arrives: without2 }, { answer: `removed ${id('fifth')}`, yes: true }, { answer: 'relay', yes: false }]);
  ret('a stored version that counts as forged: a roster newer than the anchor settles', anchor, farAhead, [{ answer: added, yes: true }, { arrives: v27 }]);
  ret('rosters that are not believed', anchor, changed, [{ arrives: againChanged }, { arrives: forged(three, 27) }, { arrives: v14 }, { arrives: anchor }]);
  ret('a revocation stands over a roster that settles, and is signed after it', anchor, changed, [{ leave: id('third') }, { arrives: v27 }]);
  ret('a resign stands over a roster that settles, and is signed after it', anchor, changed, [{ resign: id('third'), message: resignOf('third', now) }, { arrives: v27 }]);
  ret('a revocation and a resign, both signed after it', anchor, changed, [{ leave: id('second') }, { resign: id('third'), message: resignOf('third', now) }, { arrives: v27 }]);
  ret('a revocation of a member the settling roster does not list', anchor, changed, [{ leave: id('fourth') }, { arrives: v27 }]);
  ret('a revocation and a resign stand beside a new anchor', anchor, changed, [{ leave: id('second') }, { resign: id('third'), message: resignOf('third', now) }, { arrives: v23 }, { restart: true }, { answer: added, yes: true }, { answer: 'relay', yes: false }]);
  ret('a revocation stands for an id in neither roster', anchor, changed, [{ leave: id('second') }, { arrives: without2 }, { restart: true }, { answer: added, yes: false }, { answer: `removed ${id('fifth')}`, yes: false }, { answer: 'relay', yes: true }]);
  ret('one that names another primary ends it', anchor, changed, [{ answer: added, yes: true }, { leave: id('third') }, { arrives: otherPrimary }]);
  ret('one that names another primary ends it, though not newer than the stored one', anchor, changed, [{ resign: id('third'), message: resignOf('third', now) }, { arrives: otherPrimary23 }]);
  const elsewhere = add('anchor of a return: another primary', moved(three, { version: 20, primary: id('third') }));
  const elsewhere23 = add('arriving: the same other primary', moved(three, { version: 23, primary: id('third') }));
  const elsewhere27 = add('arriving: the same other primary, newer than both', moved(three, { version: 27, primary: id('third') }));
  ret('a node about to claim: the anchor replaced under the same other primary', elsewhere, changed, [{ leave: id('second') }, { arrives: elsewhere23 }, { answer: added, yes: false }, { answer: 'relay', yes: false }]);
  // The node about to claim is the second member, and the anchor names the third.
  const claiming = { by: 'second' } as const;
  const without = (version: number) => moved([three[0]!, three[2]!], { version, primary: id('third') });
  ret('a node about to claim: settled by a roster that names another, and claims without the revoked', elsewhere, changed, [{ leave: id('primary') }, { arrives: elsewhere27 }], claiming);
  ret('a node about to claim: settled by a roster that names another, and claims at once with nobody revoked', elsewhere, changed, [{ answer: added, yes: true }, { arrives: elsewhere27 }], claiming);
  ret('a node about to claim: its claim after a new anchor is without the revoked', elsewhere, changed, [{ leave: id('primary') }, { arrives: elsewhere23 }, { answer: added, yes: false }, { answer: 'relay', yes: false }], claiming);
  ret('a node about to claim: settled by a roster that names it', elsewhere, changed, [{ leave: id('third') }, { arrives: otherPrimary }], claiming);
  ret('a node about to claim: a new anchor names it, and it claims no more', elsewhere, changed, [{ leave: id('third') }, { arrives: otherPrimary23 }, { arrives: elsewhere27 }], claiming);
  ret('a node about to claim: a roster newer than both does not list it', elsewhere, changed, [{ leave: id('third') }, { arrives: add('arriving: without the second member, newer than both', without(27)) }], claiming);

  // One of exactly the stored version.
  const v26Second = add('arriving: as new as the stored one, names another primary', moved(three, { version: 26, primary: id('second') }));
  const v26Third = add('arriving: as new as the stored one, names a third primary', moved(three, { version: 26, primary: id('third') }));
  ret('as new as the stored one, and names another primary: ended', anchor, changed, [{ leave: id('third') }, { arrives: v26Second }]);
  ret('as new as the stored one, to a node about to claim: claims at once, above both, without the revoked', elsewhere, changed, [{ leave: id('primary') }, { arrives: v26Third }], claiming);
  ret('as new as the stored one, and does not list a node about to claim: ended', elsewhere, changed, [{ leave: id('third') }, { arrives: add('arriving: as new as the stored one, without the second member', without(26)) }], claiming);
  const far = farAhead.version;
  const vFar = add('arriving: as new as a stored one that counts as forged', moved(three, { version: far }));
  ret('as new as a stored one that counts as forged: signed at once, above both', anchor, farAhead, [{ arrives: vFar }]);
  ret('as new as a stored one that counts as forged: signed at once without the revoked', anchor, farAhead, [{ leave: id('third') }, { arrives: vFar }]);
  ret('as new as a stored one that counts as forged, and names another primary: ended', anchor, farAhead, [{ leave: id('third') }, { arrives: add('arriving: as new as a forged one, names another primary', moved(three, { version: far, primary: id('second') })) }]);
  ret('as new as a stored one that counts as forged, to a node about to claim: claims at once, above both', elsewhere, farAhead, [{ leave: id('primary') }, { arrives: add('arriving: as new as a forged one, names a third primary', moved(three, { version: far, primary: id('third') })) }], claiming);
  ret('a node about to claim: removed by a roster that arrives', elsewhere, changed, [{ leave: id('second') }, { arrives: add('arriving: without this node', moved([three[1]!, three[2]!], { version: 23, primary: id('third') })) }]);

  // Room (13.6): a network of 290, full.
  const fourth = [plain(ids.fourth)];
  const gone5 = `removed ${crowdMembers[4]!.id}`;
  const oneForOne = crowd('an old build: 290, one of them gone and another in its place', 290, 33, false, { skip: [5], extra: fourth, version: 3 });
  const andRelay = crowd('an old build: 290, one gone, another in its place, another relay', 290, 40, false, { skip: [5], extra: fourth, version: 3 });
  const oneMore = crowd('an old build: 290 and one more', 290, 33, false, { extra: fourth, version: 3 });
  const c290v2 = crowd('290, moved, version 2', 290, 33, true, { version: 2 }) as QuantumRoster;
  const [m289, m290] = [c289 as QuantumRoster, c290 as QuantumRoster];
  const crowdResign = JSON.stringify(signResignation(quantumIdentity(crowdSeed(7)).identity, net.key.id, now));
  ret('an addition refused, and taken once a removal is confirmed; a restart keeps both', m290, oneForOne, [{ answer: added, yes: true, error: 'roster-full' }, { answer: gone5, yes: true }, { answer: added, yes: true }, { restart: true }]);
  ret('a restart before the last answer keeps both', m290, andRelay, [{ answer: gone5, yes: true }, { answer: added, yes: true }, { restart: true }, { answer: 'relay', yes: false }]);
  ret('a removal denied after all leaves no room, and is refused', m290, andRelay, [{ answer: gone5, yes: true }, { answer: added, yes: true }, { answer: gone5, yes: false, error: 'roster-full' }]);
  ret('an addition that fits only because a member was revoked', m290, oneMore, [{ answer: added, yes: true, error: 'roster-full' }, { leave: crowdMembers[6]!.id }, { answer: added, yes: true }]);
  ret('an addition that fits only because a member resigned', m290, oneMore, [{ answer: added, yes: true, error: 'roster-full' }, { resign: crowdMembers[6]!.id, message: crowdResign }, { restart: true }, { answer: added, yes: true }]);
  ret('an addition for which a newer anchor leaves no room is open again', m289, crowd('an old build: 289 and one more, another relay', 289, 40, false, { extra: fourth, version: 3 }), [{ answer: added, yes: true }, { arrives: c290v2 }, { answer: `removed ${crowdMembers[288]!.id}`, yes: true }, { answer: added, yes: true }]);

  // A relay URL that fits beside the anchor, and beside a newer one does not, even without the addition.
  const m288 = crowd('288, moved', 288, 33, true) as QuantumRoster;
  const sameLong = crowd('an old build: the same 289, another relay of 214 bytes', 289, 214, false, { version: 3 });
  const oneAndLong = crowd('an old build: 288 and one more, another relay of 214 bytes', 288, 214, false, { extra: fourth, version: 3 });
  const [joined288, joined289] = [288, 289].map((n) => `removed ${crowdMembers[n - 1]!.id}`) as [string, string];
  ret('a longer relay URL for which a newer anchor leaves no room is asked again', m289, sameLong, [{ answer: 'relay', yes: true }, { arrives: c290v2 }, { answer: 'relay', yes: true, error: 'roster-full' }, { answer: joined289, yes: true }, { answer: 'relay', yes: true }]);
  ret('an addition and a longer relay URL that does not fit without it are both asked again', m288, oneAndLong, [{ answer: added, yes: true }, { answer: 'relay', yes: true }, { arrives: c290v2 }, { answer: 'relay', yes: false }, { answer: joined288, yes: true }, { answer: added, yes: true }, { answer: joined289, yes: false }]);

  for (const [name, r] of Object.entries(named)) {
    if (rosterProblem(r) !== null) throw new Error(`vector: ${name} is not valid by section 3: ${rosterProblem(r)}`);
  }

  return {
    description:
      'Section 13 (quantum safety), groups 1 to 5, 7, 9 and 10 of 13.11. ML-DSA signatures are deterministic but for those said to be hedged. Rosters are named, and written once in rosters.named; rosters.crowds gives larger ones by recipe: the primary (seed crowdPrimarySeed) and members 1 to n - 1, the seed of member i being SHA-256("frontier-link/vectors/member/" || i in decimal), each entry with its pq if moved, relay "wss://r.example/" filled with "a" to relayBytes bytes, issuedAt 1790000000000, network seed crowdNetworkSeed; sha256 is of its JCS.',
    primitives: primitives(),
    keys: Object.values(seeds).map(keyVector),
    networkKeys: Object.values(networkSeeds).map(networkKeyVector),
    rosters: { crowdPrimarySeed: seeds.primary, crowdNetworkSeed: networkSeeds.network, named, crowds, valid, invalid },
    fullSize: { sizes, mustGo },
    next,
    created,
    acceptance,
    starting: [...starting, ...damaged, unmovedAnchor],
    returning: returns,
    resigning: { roster: named_(anchor), cases: resigns },
  };
}
