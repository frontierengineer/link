// Moved rosters (section 13.3), as pure functions: what makes one valid, what a member accepts
// and starts on, and the next roster a primary signs. No connection uses them yet, and index.ts
// exports none of this.
//
// A roster is *moved* once it carries the network's ML-DSA key and signature beside the
// classical ones; a member is *recorded* in it once its entry lists the pq digest of its own
// ML-DSA key.

import { b64u, fromB64uLen, utf8 } from './bytes.js';
import { InvalidError, RosterFullError } from './errors.js';
import { canonicalize } from './jcs.js';
import { integerMember, parseJson } from './json.js';
import {
  MLDSA_PUBLIC_BYTES,
  MLDSA_SIGNATURE_BYTES,
  mldsaVerify,
  PQ_DIGEST_BYTES,
  quantumNetworkKey,
  randomSource,
  SIGN_CONTEXT,
  type QuantumIdentity,
  type QuantumNetworkKey,
  type QuantumSource,
} from './quantum.js';
import {
  compareIds,
  isPlaced,
  isPlainObject,
  isRelayUrl,
  MAX_ROSTER_BYTES,
  memberFromIdentity,
  memberProblem,
  placeNetwork,
  rosterProblem,
  rosterSigningBytes,
  rosterSize,
  type Roster,
  type RosterMember,
} from './roster.js';
import { verifyResignation, type Resignation } from './signed.js';

/** A roster entry as section 13 has it: `pq` is the b64u digest of the member's ML-DSA key. */
export interface QuantumMember extends RosterMember {
  pq?: string;
}

/** A roster that may be moved. Fields neither section defines are kept, as signed. */
export interface QuantumRoster extends Roster {
  members: QuantumMember[];
  networkKeyPq?: string;
  signaturePq?: string;
}

/** An entry lists an ML-DSA key that is not the node's own (section 13.5). */
export class WrongKeyError extends Error {
  readonly code = 'wrong-key';
  override readonly name = 'WrongKeyError';
}

/** Refused as the caller's mistake for want of a pq digest, or because a version cannot follow. */
const invalid = (what: string) => new InvalidError(what);

export const MAX_VERSION = Number.MAX_SAFE_INTEGER;

/** What the primary signs with. */
export interface QuantumSigner {
  identity: QuantumIdentity;
  network: QuantumNetworkKey;
  /** Where signatures come from (default: hedged). */
  source?: QuantumSource;
}

export function isMoved(roster: Roster): boolean {
  return Object.hasOwn(roster, 'networkKeyPq');
}

export function networkKeyPqOf(roster: Roster): string | undefined {
  return (roster as QuantumRoster).networkKeyPq;
}

/** The pq digest a moved roster records for `id`; undefined when it records none. */
export function recordedPq(roster: Roster, id: string): string | undefined {
  if (!isMoved(roster)) return undefined;
  return (roster as QuantumRoster).members.find((m) => m.id === id)?.pq;
}

export function unrecordedMembers(roster: Roster): string[] {
  return roster.members.filter((m) => recordedPq(roster, m.id) === undefined).map((m) => m.id);
}

/** The bytes `signaturePq` signs: JCS of the roster without `signature` and `signaturePq`. */
export function quantumSigningBytes(roster: object): Uint8Array {
  const { signature: _s, signaturePq: _p, ...rest } = roster as QuantumRoster;
  return utf8(canonicalize(rest));
}

/**
 * Why `value` is not a valid roster to an implementation of section 13, or `null` when it is:
 * section 3's rules, then for a roster with either pq field the pq rules. `signature` is verified
 * first, so nobody without a roster the network key signed causes the second verification.
 */
export function quantumProblem(value: unknown): string | null {
  const problem = rosterProblem(value);
  if (problem) return problem;
  const r = value as QuantumRoster;
  if (!Object.hasOwn(r, 'networkKeyPq') && !Object.hasOwn(r, 'signaturePq')) return null;
  let key: Uint8Array;
  let sig: Uint8Array;
  let primaryRecorded = false;
  try {
    key = fromB64uLen(r.networkKeyPq, MLDSA_PUBLIC_BYTES, 'networkKeyPq');
    sig = fromB64uLen(r.signaturePq, MLDSA_SIGNATURE_BYTES, 'signaturePq');
    for (const m of r.members) {
      if (!Object.hasOwn(m, 'pq')) continue;
      fromB64uLen(m.pq, PQ_DIGEST_BYTES, 'member pq');
      if (m.id === r.primary) primaryRecorded = true;
    }
  } catch (e) {
    return (e as Error).message;
  }
  if (!primaryRecorded) return 'the primary has no pq';
  if (!mldsaVerify(sig, quantumSigningBytes(r), key, SIGN_CONTEXT.roster)) return 'signaturePq does not verify';
  return null;
}

/** Whether `value` is a valid moved roster. */
export function isValidMoved(value: unknown): value is QuantumRoster {
  return quantumProblem(value) === null && isMoved(value as Roster);
}

// ── Size (13.3) ──

const b64uLength = (bytes: number) => Math.ceil((bytes * 4) / 3);
const FILL_KEY_PQ = 'A'.repeat(b64uLength(MLDSA_PUBLIC_BYTES));
const FILL_SIGNATURE_PQ = 'A'.repeat(b64uLength(MLDSA_SIGNATURE_BYTES));
const FILL_SIGNATURE = 'A'.repeat(b64uLength(64));
const FILL_PQ = 'A'.repeat(b64uLength(PQ_DIGEST_BYTES));
/** 16 digits, and exact as a double. */
const FILL_INTEGER = 1_000_000_000_000_000;
/** The room every roster keeps for a relay URL. */
export const RELAY_ROOM = 213;
/** What one entry with no field but the protocol's adds to the full size. */
export const ENTRY_FULL_BYTES = 198;

/**
 * The roster's full size: its JCS length counted with both pq fields, `signature`, and a `pq` in
 * every entry, there or not; `version` and `issuedAt` at 16 digits; and `relay` at its own length
 * or 213 bytes, whichever is more.
 */
export function fullSize(roster: Omit<Roster, 'signature'>): number {
  const relayBytes = utf8(canonicalize(roster.relay)).length - 2;
  return utf8(
    canonicalize({
      ...roster,
      version: FILL_INTEGER,
      issuedAt: FILL_INTEGER,
      relay: relayBytes < RELAY_ROOM ? 'A'.repeat(RELAY_ROOM) : roster.relay,
      networkKeyPq: FILL_KEY_PQ,
      signaturePq: FILL_SIGNATURE_PQ,
      signature: FILL_SIGNATURE,
      members: roster.members.map((m) => ({ ...m, pq: FILL_PQ })),
    }),
  ).length;
}

/** How many members must go before the network can move: 0 when it fits already. Counted for the
 * roster the primary would sign, so of an unmoved one without the fields that are left out. */
export function membersOverLimit(roster: Roster): number {
  return Math.max(0, Math.ceil((fullSize(carriedOver(roster)) - MAX_ROSTER_BYTES) / ENTRY_FULL_BYTES));
}

/** Whether the network has room for one more member: without it a primary opens no pairing code (13.7). */
export function hasRoom(roster: Roster): boolean {
  return fullSize(carriedOver(roster)) + ENTRY_FULL_BYTES <= MAX_ROSTER_BYTES;
}

// ── Signing ──

type Body = Omit<QuantumRoster, 'signature' | 'signaturePq'>;

/** An entry's id and two keys, and nothing else it carried. */
export const plainEntry = (m: RosterMember): RosterMember => ({ id: m.id, ed25519: m.ed25519, x25519: m.x25519 });

function bodyOf(roster: QuantumRoster): Body {
  const { signature: _s, signaturePq: _p, ...rest } = roster;
  return rest;
}

/**
 * What of `prev` goes into the roster after it (13.3): of a moved one everything, its fields this
 * document does not define included; of an unmoved one those section 3 defines and no more, for a
 * classical key alone vouches for the rest.
 */
function carriedOver(prev: Roster): Body {
  if (isMoved(prev)) return bodyOf(prev as QuantumRoster);
  const { network, version, issuedAt, relay, networkKey, primary, members } = prev;
  return { network, version, issuedAt, relay, networkKey, primary, members: members.map(plainEntry) };
}

/** Signs `body` with one key when it is unmoved, and with both when it has `networkKeyPq`:
 * `signaturePq` first, and `signature` over it. */
export function signBody(body: Body, network: QuantumNetworkKey, source: QuantumSource = randomSource): QuantumRoster {
  let signed: object = body;
  if (Object.hasOwn(body, 'networkKeyPq')) {
    signed = { ...body, signaturePq: b64u(source.sign(network.mldsa, quantumSigningBytes(body), SIGN_CONTEXT.roster)) };
  }
  const roster = { ...signed, signature: b64u(network.key.sign(rosterSigningBytes(signed as Roster))) } as QuantumRoster;
  const size = rosterSize(roster);
  if (size > MAX_ROSTER_BYTES) throw new RosterFullError(size);
  const problem = quantumProblem(roster);
  if (problem) throw invalid(`roster: ${problem}`);
  return roster;
}

/** How far above the anchor a stored version is still taken for an old build's (13.6). */
export const VERSION_REACH = 2 ** 32;

/** Whether a stored version counts as forged beside the anchor's: more than 2^32 above it, or 2^53 - 1. */
export function countsAsForged(version: number, anchor: number): boolean {
  return version === MAX_VERSION || version - anchor > VERSION_REACH;
}

/** The version the stored roster gives, for the next one to pass (13.6): 0 when it gives none, or one that counts as forged. */
export function versionToPass(stored: unknown, anchor: number): number {
  const v = isPlainObject(stored) ? stored.version : undefined;
  return Number.isSafeInteger(v) && (v as number) > 0 && !countsAsForged(v as number, anchor) ? (v as number) : 0;
}

/** The version of the roster that follows `versions`, all of them. */
export function versionAfter(...versions: number[]): number {
  const v = Math.max(...versions);
  if (v >= MAX_VERSION) throw invalid('no version can follow this roster');
  return v + 1;
}

/** Signs a roster by the rules every roster a new primary signs keeps (13.3). */
export function signAs(
  signer: QuantumSigner,
  prev: Roster,
  next: { members: readonly QuantumMember[]; version: number; now: number; relay?: string; joining?: string },
): QuantumRoster {
  const self = signer.identity.identity.id;
  const moved = isMoved(prev);
  // Of an unmoved roster's entries none keeps a pq, but a member that joins now brings its own.
  const members = next.members.map((m) => (moved || m.id === next.joining ? { ...m } : plainEntry(m)) as QuantumMember).sort((a, b) => compareIds(a.id, b.id));
  const own = members.find((m) => m.id === self);
  if (!own) throw invalid('the primary is not a member of the roster');
  if (own.pq === undefined) own.pq = signer.identity.pq;
  else if (own.pq !== signer.identity.pq) throw new WrongKeyError("this node's entry lists another ML-DSA key");
  const body: Body = {
    ...carriedOver(prev),
    version: next.version,
    issuedAt: Math.max(next.now, prev.issuedAt),
    relay: next.relay ?? prev.relay,
    primary: self,
    members,
    networkKeyPq: signer.network.networkKeyPq,
  };
  if (!moved && fullSize(body) > MAX_ROSTER_BYTES) {
    // Too big to move until members are removed: signed as section 3 has it.
    const { networkKeyPq: _k, ...unmoved } = body;
    return signBody({ ...unmoved, members: members.map(plainEntry) }, signer.network, signer.source);
  }
  return signBody(body, signer.network, signer.source);
}

export function checkSigner(prev: Roster, signer: QuantumSigner): void {
  const problem = quantumProblem(prev);
  if (problem) throw invalid(`the roster is not valid: ${problem}`);
  if (prev.networkKey !== b64u(signer.network.key.ed25519.pub)) throw invalid("the network seed does not derive the roster's networkKey");
  if (isMoved(prev) && networkKeyPqOf(prev) !== signer.network.networkKeyPq) throw invalid("the network seed does not derive the roster's networkKeyPq");
}

export type RosterChange =
  /** A member paired or admitted. Without its pq digest it is refused. */
  | { kind: 'add'; member: QuantumMember }
  /** Members revoked, resigned or expired, several at once if they go together (13.5.1). */
  | { kind: 'remove'; ids: readonly string[] }
  /** Members that enrolled (13.5), several at once if they came together. */
  | { kind: 'record'; members: readonly { id: string; pq: string }[] }
  /** This node becomes the primary (section 3.1). `ids`: members revoked or resigned while the claim waited (13.6). */
  | { kind: 'claim'; ids?: readonly string[] }
  /** Nothing but moving the network, or recording the primary itself: what a primary does when it starts. */
  | { kind: 'move' };

/** An entry for a member that is added: its id, its two keys and its pq digest, and no more. */
function newEntry(m: QuantumMember): QuantumMember {
  const problem = memberProblem(m);
  if (problem) throw invalid(problem);
  try {
    fromB64uLen(m.pq, PQ_DIGEST_BYTES, 'member pq');
  } catch (e) {
    throw invalid((e as Error).message);
  }
  return { id: m.id, ed25519: m.ed25519, x25519: m.x25519, pq: m.pq! };
}

function without(members: QuantumMember[], ids: readonly string[], self: string): QuantumMember[] {
  for (const id of ids) {
    if (id === self) throw invalid('the primary does not remove itself');
    if (!members.some((m) => m.id === id)) throw invalid(`${id} is not a member`);
  }
  return members.filter((m) => !ids.includes(m.id));
}

/**
 * The next roster a primary signs after `prev`, or `null` when the change leaves nothing to sign.
 * `above` is a version the next one must also pass (13.6). Throws RosterFullError when an added
 * member takes the full size past 65000 bytes, InvalidError for a change that cannot be made, and
 * WrongKeyError when a member is recorded with another key.
 */
export function nextRoster(prev: Roster, change: RosterChange, signer: QuantumSigner, now: number, above = 0): QuantumRoster | null {
  checkSigner(prev, signer);
  const self = signer.identity.identity.id;
  if (change.kind !== 'claim' && prev.primary !== self) throw invalid('this node is not the primary');
  const held = prev.members as QuantumMember[];
  let members: QuantumMember[] = held;
  let joining: string | undefined;
  switch (change.kind) {
    case 'add': {
      const entry = newEntry(change.member);
      if (held.some((m) => m.id === entry.id)) throw invalid(`${entry.id} is a member already`);
      members = [...held, entry];
      const carried = carriedOver(prev);
      const size = fullSize({ ...carried, members: [...carried.members, entry] });
      if (size > MAX_ROSTER_BYTES) throw new RosterFullError(size);
      joining = entry.id;
      break;
    }
    case 'remove':
      if (change.ids.length === 0) return null;
      members = without(held, change.ids, self);
      break;
    case 'record': {
      if (!isMoved(prev)) throw invalid('nobody is recorded in a network that has not moved');
      const fresh = new Map<string, string>();
      for (const { id, pq } of change.members) {
        const entry = held.find((m) => m.id === id);
        if (!entry) throw invalid(`${id} is not a member`);
        try {
          fromB64uLen(pq, PQ_DIGEST_BYTES, 'member pq');
        } catch (e) {
          throw invalid((e as Error).message);
        }
        const has = entry.pq ?? fresh.get(id);
        if (has !== undefined && has !== pq) throw new WrongKeyError(`${id} is recorded with another key`);
        if (entry.pq === undefined) fresh.set(id, pq);
      }
      if (fresh.size === 0) return null;
      members = held.map((m) => (fresh.has(m.id) ? { ...m, pq: fresh.get(m.id)! } : m));
      break;
    }
    case 'claim':
    case 'move':
      if (!held.some((m) => m.id === self)) throw invalid('this node is not a member');
      if (prev.primary !== self) {
        if (change.kind === 'claim') members = without(held, change.ids ?? [], self);
        break;
      }
      if (change.kind === 'claim' && change.ids?.length) throw invalid('this node is the primary already');
      // Already the primary: all that can be left is moving the network.
      if (isMoved(prev)) return checkOwn(prev, signer);
      if (membersOverLimit(prev) > 0) return null;
      break;
  }
  return signAs(signer, prev, { members, version: versionAfter(prev.version, above), now, ...(joining ? { joining } : {}) });
}

/** A moved roster whose primary is this node records it already (a pq rule), with its own key or not. */
function checkOwn(prev: Roster, signer: QuantumSigner): null {
  if (recordedPq(prev, prev.primary) !== signer.identity.pq) throw new WrongKeyError("this node's entry lists another ML-DSA key");
  return null;
}

/** A network a new client creates: version 1, moved, every member recorded (13.3, 13.8). */
export function createMovedNetwork(opts: { signer: QuantumSigner; relay?: string; now: number; members?: readonly QuantumMember[] }): QuantumRoster {
  const { identity, network } = opts.signer;
  const members: QuantumMember[] = [{ ...memberFromIdentity(identity.identity), pq: identity.pq }];
  for (const m of opts.members ?? []) {
    const entry = newEntry(m);
    if (members.some((x) => x.id === entry.id)) throw invalid(`member ${entry.id} is listed twice`);
    members.push(entry);
  }
  const body: Body = {
    network: network.key.id,
    version: 1,
    issuedAt: opts.now,
    relay: opts.relay ?? '',
    networkKey: b64u(network.key.ed25519.pub),
    primary: identity.identity.id,
    members: members.sort((a, b) => compareIds(a.id, b.id)),
    networkKeyPq: network.networkKeyPq,
  };
  const size = fullSize(body);
  if (size > MAX_ROSTER_BYTES) throw new RosterFullError(size);
  return signBody(body, network, opts.signer.source);
}

/**
 * Places a network (sections 3.2 and 13.3): `relay` alone changes. A moved roster is signed with
 * both keys, an unmoved one with one. A relay URL that takes the full size past 65000 bytes is
 * refused (RosterFullError), unless the network was above it before.
 */
export function placeQuantum(opts: { roster: Roster; networkSeed: Uint8Array; relay: string; now: number; source?: QuantumSource }): QuantumRoster {
  const { roster: prev, relay, now } = opts;
  const problem = quantumProblem(prev);
  if (problem) throw invalid(`placeNetwork: the roster is not valid: ${problem}`);
  if (isPlaced(prev)) throw invalid('placeNetwork: the network is placed already');
  if (!isRelayUrl(relay)) throw invalid('placeNetwork: relay must be a ws:// or wss:// URL');
  const size = fullSize({ ...prev, relay });
  if (size > MAX_ROSTER_BYTES && fullSize(prev) <= MAX_ROSTER_BYTES) throw new RosterFullError(size);
  if (!isMoved(prev)) return placeNetwork({ roster: prev, networkSeed: opts.networkSeed, relay, now });
  const network = quantumNetworkKey(opts.networkSeed);
  if (b64u(network.key.ed25519.pub) !== prev.networkKey) throw invalid("placeNetwork: networkSeed does not derive the roster's networkKey");
  if (network.networkKeyPq !== networkKeyPqOf(prev)) throw invalid("placeNetwork: networkSeed does not derive the roster's networkKeyPq");
  const body = { ...bodyOf(prev as QuantumRoster), version: versionAfter(prev.version), issuedAt: Math.max(now, prev.issuedAt), relay };
  return signBody(body, network, opts.source);
}

// ── Accepting and starting (13.3) ──

/** What a member judges a roster against. */
export interface Pins {
  /** The network key pinned at pairing. */
  networkKey: string;
  /** The version held. */
  version: number;
  /** The last moved roster accepted or signed, if any: its `networkKeyPq` is the second pinned key. */
  anchor: Roster | null;
  /** The `networkKeyPq` the network seed derives, on a node that holds it. */
  networkKeyPq?: string;
}

/** Why a member does not accept `candidate`, or `null` when it does. A moved roster that is accepted is the new anchor. */
export function quantumAcceptance(candidate: unknown, pins: Pins): string | null {
  const problem = quantumProblem(candidate);
  if (problem) return problem;
  const r = candidate as Roster;
  if (r.networkKey !== pins.networkKey) return 'roster is signed by another network key';
  if (r.version <= pins.version) return 'roster is not newer than the one held';
  if (pins.anchor && !isMoved(r)) return 'roster is not moved, and this network is';
  const pinned = pins.networkKeyPq ?? (pins.anchor ? networkKeyPqOf(pins.anchor) : undefined);
  if (isMoved(r) && pinned !== undefined && networkKeyPqOf(r) !== pinned) return 'roster is signed by another ML-DSA network key';
  return null;
}

export interface Start {
  /** What the client starts on; `null` when it has nothing it may believe (13.8). */
  roster: Roster | null;
  /** Its anchor from now on. */
  anchor: Roster | null;
  /** The stored roster was passed over for the anchor. */
  disbelieved: boolean;
}

/**
 * What a client starts on, given its anchor and the roster stored beside it. `networkKeyPq` is
 * what the network seed derives, on a node that holds it: it goes before the anchor's.
 */
export function startOn(stored: unknown, anchor: Roster | null, networkKeyPq?: string): Start {
  const network = isPlainObject(stored) && typeof stored.network === 'string' ? stored.network : undefined;
  let held = anchor;
  if (held !== null) {
    if (!isValidMoved(held)) throw invalid('the anchor is not a valid moved roster');
    if (network !== undefined && held.network !== network) held = null;
    else if (networkKeyPq !== undefined && networkKeyPqOf(held) !== networkKeyPq) held = null;
  }
  const valid = quantumProblem(stored) === null;
  const moved = valid && isMoved(stored as Roster);
  const pinned = networkKeyPq ?? (held ? networkKeyPqOf(held) : undefined);
  const foreign = moved && pinned !== undefined && networkKeyPqOf(stored as Roster) !== pinned;
  if (!held) {
    if (!valid || foreign) return { roster: null, anchor: null, disbelieved: false };
    return { roster: stored as Roster, anchor: moved ? (stored as Roster) : null, disbelieved: false };
  }
  if (moved && !foreign) {
    const newer = (stored as Roster).version > held.version ? (stored as Roster) : held;
    return { roster: newer, anchor: newer, disbelieved: false };
  }
  return { roster: held, anchor: held, disbelieved: true };
}

/**
 * Whether a primary takes a `resign` that came inside `from`'s own session, which must not be bare
 * (sections 13.6, 13.8): the member signed it. Its `ts` is not judged, for two registered nodes may
 * be 10 minutes apart.
 */
export function resignHolds(roster: Roster, from: string, json: string): boolean {
  let r: Resignation;
  try {
    r = parseJson(json) as Resignation;
  } catch {
    return false;
  }
  if (!isPlainObject(r) || r.node !== from || integerMember(r, 'ts') === undefined) return false;
  const member = roster.members.find((m) => m.id === from);
  if (!member || from === roster.primary) return false;
  return verifyResignation(r, roster.network, fromB64uLen(member.ed25519, 32, 'ed25519'));
}
