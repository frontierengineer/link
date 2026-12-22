// The session handshake of section 13.4: Noise IK with an ephemeral ML-KEM exchange as its
// pre-shared key, and an ML-DSA signature on each message. No connection uses it yet, and
// index.ts exports none of this.
//
// Both sides are given what they judge by (the roster, the stamps, a budget) and say what came
// of a frame. Sending, budgets, timers and the stored stamps are the caller's.

import { b64u, concat, fromB64uLen, lenStr, readU32be, readU64be, u32be, u64be } from './bytes.js';
import { InvalidError } from './errors.js';
import { nodeIdToBytes } from './identity.js';
import { HandshakeState, PATTERNS, type Transport } from './noise.js';
import {
  hybridPsk,
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_BYTES,
  MLDSA_PUBLIC_BYTES,
  MLDSA_SIGNATURE_BYTES,
  mldsaVerify,
  pqDigest,
  randomSource,
  SIGN_CONTEXT,
  SUITE,
  type EphemeralKem,
  type QuantumIdentity,
  type QuantumSource,
} from './quantum.js';
import { isMoved, MAX_VERSION, recordedPq } from './quantum-roster.js';
import { findMember, type Roster } from './roster.js';

const NOISE1_BYTES = 112;
const NOISE2_BYTES = 56;
export const INIT_BYTES = 5 + KEM_PUBLIC_BYTES + NOISE1_BYTES + MLDSA_PUBLIC_BYTES + MLDSA_SIGNATURE_BYTES;
export const RESP_BYTES = 9 + KEM_CIPHERTEXT_BYTES + NOISE2_BYTES + MLDSA_PUBLIC_BYTES + MLDSA_SIGNATURE_BYTES;
/** The body of section 7.1's handshake-init. */
export const OLD_INIT_BYTES = 116;

/** What a `refused` says: the sender is not on the roster, or must update (13.6). */
export const REFUSED = { notOnRoster: 1, update: 2 } as const;

const MOVED_BIT = 1n << 63n;

/** The 64 bits that carry a roster's version in a handshake: the top one is set when it is moved. */
export function versionField(roster: Roster): bigint {
  return BigInt(roster.version) | (isMoved(roster) ? MOVED_BIT : 0n);
}

/** Reads those 64 bits. No roster has a version past 2^53 - 1, so one that is claimed counts as that. */
export function readVersionField(v: bigint): { version: number; moved: boolean } {
  const low = v & (MOVED_BIT - 1n);
  return { version: low > BigInt(MAX_VERSION) ? MAX_VERSION : Number(low), moved: (v & MOVED_BIT) !== 0n };
}

export function quantumSessionPrologue(p: { network: string; initiator: string; responder: string; index: number; ek: Uint8Array }): Uint8Array {
  return concat(
    lenStr('frontier-link/2/session'),
    lenStr(p.network),
    Uint8Array.of(SUITE),
    nodeIdToBytes(p.initiator),
    nodeIdToBytes(p.responder),
    u32be(p.index),
    p.ek,
  );
}

const sessionPsk = (secret: Uint8Array, ek: Uint8Array, ct: Uint8Array) => hybridPsk('frontier-link/2/session-psk', secret, ek, ct);

/** What an accepted message 1 or 2 says of the peer, and the session it makes. */
export interface Opened {
  /** The index the peer gave the session. */
  peerIndex: number;
  transport: Transport;
  /** The peer's ML-DSA public key, which its signature verified under. */
  peerKey: Uint8Array;
  version: number;
  moved: boolean;
}

/**
 * The initiator's failures, by the step of 13.4 that found them: 1 the length, the suite and an
 * index of 0, 2 the handshake it is for (its sender and this side's index), 3 the key against the
 * entry's `pq`, 4 `sig2`, 5 the secret and `noise2`, 6 the roster.
 */
export type RespOutcome = ({ accepted: true } & Opened) | { accepted: false; step: 1 | 2 | 3 | 4 | 5 | 6 };

/** One handshake this node began. */
export class QuantumInitiator {
  /** The handshake-init frame's body. */
  readonly body: Uint8Array;
  private readonly hs: HandshakeState;
  private readonly m1: Uint8Array;
  private kem: EphemeralKem | undefined;

  constructor(
    private readonly o: {
      identity: QuantumIdentity;
      roster: Roster;
      peer: string;
      /** This side's index: random, and not 0. */
      index: number;
      stamp: bigint;
      source?: QuantumSource;
      /** Fixes the X25519 ephemeral; only for vectors. */
      fixedEphemeral?: Uint8Array;
    },
  ) {
    const member = findMember(o.roster, o.peer);
    if (!member) throw new InvalidError(`${o.peer} is not on the roster`);
    const source = o.source ?? randomSource;
    this.kem = source.kemKeyPair();
    const { ek } = this.kem;
    const prologue = quantumSessionPrologue({ network: o.roster.network, initiator: o.identity.identity.id, responder: o.peer, index: o.index, ek });
    this.hs = new HandshakeState({
      pattern: PATTERNS.IKpsk2,
      initiator: true,
      prologue,
      s: o.identity.identity.x25519,
      rs: fromB64uLen(member.x25519, 32, 'x25519'),
      ...(o.fixedEphemeral ? { fixedEphemeral: o.fixedEphemeral } : {}),
    });
    const noise1 = this.hs.writeMessage(concat(u64be(versionField(o.roster)), u64be(o.stamp))).message;
    this.m1 = concat(prologue, noise1);
    const sig1 = source.sign(o.identity.mldsa, this.m1, SIGN_CONTEXT.sessionInit);
    this.body = concat(u32be(o.index), Uint8Array.of(SUITE), ek, noise1, o.identity.mldsa.publicKey, sig1);
  }

  /**
   * A handshake-resp that the relay says is `from` that id, judged by the roster held now. One that
   * is malformed or for another handshake (steps 1 and 2) is ignored: it does not show that it is
   * about this one, which goes on and keeps its timeout. Any later failure ends the handshake.
   */
  onResp(from: string, body: Uint8Array, roster: Roster): RespOutcome {
    const kem = this.kem;
    if (!kem || from !== this.o.peer) return { accepted: false, step: 2 };
    const fail = (step: 3 | 4 | 5 | 6): RespOutcome => {
      this.end();
      return { accepted: false, step };
    };
    if (body.length !== RESP_BYTES || body[8] !== SUITE || readU32be(body, 0) === 0) return { accepted: false, step: 1 };
    if (readU32be(body, 4) !== this.o.index) return { accepted: false, step: 2 };
    let at = 9;
    const take = (n: number) => body.slice(at, (at += n));
    const [ct, noise2, key, sig2] = [take(KEM_CIPHERTEXT_BYTES), take(NOISE2_BYTES), take(MLDSA_PUBLIC_BYTES), take(MLDSA_SIGNATURE_BYTES)];
    const recorded = recordedPq(roster, this.o.peer);
    if (recorded !== undefined && b64u(pqDigest(key)) !== recorded) return fail(3);
    const m2 = concat(this.m1, body.subarray(0, 4), ct, noise2);
    if (!mldsaVerify(sig2, m2, key, SIGN_CONTEXT.sessionResp)) return fail(4);
    let payload: Uint8Array;
    let transport: Transport | undefined;
    try {
      const secret = kem.decapsulate(ct);
      const psk = sessionPsk(secret, kem.ek, ct);
      secret.fill(0);
      this.hs.setPsk(psk);
      psk.fill(0);
      ({ payload, transport } = this.hs.readMessage(noise2));
    } catch {
      return fail(5);
    }
    if (!transport || payload.length !== 8) return fail(5);
    const member = findMember(roster, this.o.peer);
    if (!member || member.x25519 !== b64u(this.hs.remoteStatic!)) return fail(6);
    this.end();
    return { accepted: true, peerIndex: readU32be(body, 0), transport, peerKey: key, ...readVersionField(readU64be(payload, 0)) };
  }

  /** Ends the handshake: its keys are erased, and no resp is taken for it. */
  end(): void {
    this.kem?.erase();
    this.kem = undefined;
  }
}

/** What the responder judges an init by. */
export interface Responding {
  identity: QuantumIdentity;
  roster: Roster;
  /** The id the relay named as the frame's sender. */
  from: string;
  /** Step 2: takes from the budgets of section 7.4, the failure budget looked at too; false when one is spent. */
  admit(): boolean;
  /** The init must be stamped after this: the last stamp accepted, or section 7.1's `F` if later. */
  stampFloor: bigint;
  /** And no later than this: 10 minutes ahead of this side's wall clock. */
  stampCeiling: bigint;
  /** This side's index for the session: random, not 0 and not in use. Asked for once the init is accepted. */
  newIndex(): number;
  source?: QuantumSource;
  fixedEphemeral?: Uint8Array;
}

export type InitOutcome =
  | ({
      accepted: true;
      /** The handshake-resp frame's body. */
      body: Uint8Array;
      index: number;
      /** To store as the last accepted from this member. */
      stamp: bigint;
    } & Opened)
  | {
      accepted: false;
      /** The step of 13.4 that stopped it. */
      step: 1 | 2 | 3 | 4 | 5 | 6 | 7;
      /** The reason of the `refused` that answers it; otherwise it is dropped unanswered. */
      refused?: 1 | 2;
      /** It is charged to the sender's failure budget. */
      failed: boolean;
      /** It hints that a newer roster lists the sender (section 7.4). */
      hint: boolean;
    };

/** The responder's side: judges a handshake-init and, when it is accepted, answers it. */
export function answerInit(body: Uint8Array, r: Responding): InitOutcome {
  const member = findMember(r.roster, r.from);
  const stop = (step: 1 | 2 | 3 | 4 | 5 | 6 | 7, more: { refused?: 1 | 2; hint?: boolean } = {}): InitOutcome => ({
    accepted: false,
    step,
    failed: step >= 3 && member !== undefined,
    hint: false,
    ...more,
  });
  // 1. An old init is not read. Its sender is told what it can do about it.
  const old = body.length === OLD_INIT_BYTES;
  if (!old && (body.length !== INIT_BYTES || body[4] !== SUITE || readU32be(body, 0) === 0)) return stop(1);
  // 2.
  if (!r.admit()) return stop(2, { hint: !member });
  if (old) return stop(1, member ? { refused: REFUSED.update } : { refused: REFUSED.notOnRoster, hint: true });
  const peerIndex = readU32be(body, 0);
  let at = 5;
  const take = (n: number) => body.slice(at, (at += n));
  const [ek, noise1, key, sig1] = [take(KEM_PUBLIC_BYTES), take(NOISE1_BYTES), take(MLDSA_PUBLIC_BYTES), take(MLDSA_SIGNATURE_BYTES)];
  // 3.
  const prologue = quantumSessionPrologue({ network: r.roster.network, initiator: r.from, responder: r.identity.identity.id, index: peerIndex, ek });
  const hs = new HandshakeState({
    pattern: PATTERNS.IKpsk2,
    initiator: false,
    prologue,
    s: r.identity.identity.x25519,
    ...(r.fixedEphemeral ? { fixedEphemeral: r.fixedEphemeral } : {}),
  });
  let payload: Uint8Array;
  try {
    payload = hs.readMessage(noise1).payload;
  } catch {
    return stop(3);
  }
  const claim = payload.length === 16 ? readVersionField(readU64be(payload, 0)) : undefined;
  if (!member) return stop(3, { refused: REFUSED.notOnRoster, hint: claim !== undefined && claim.version > r.roster.version });
  if (member.x25519 !== b64u(hs.remoteStatic!)) return stop(3, { refused: REFUSED.notOnRoster });
  // 4.
  if (!claim) return stop(4);
  const stamp = readU64be(payload, 8);
  if (stamp <= r.stampFloor || stamp > r.stampCeiling) return stop(4);
  // 5.
  const recorded = recordedPq(r.roster, r.from);
  if (recorded !== undefined && b64u(pqDigest(key)) !== recorded) return stop(5);
  // 6.
  const m1 = concat(prologue, noise1);
  if (!mldsaVerify(sig1, m1, key, SIGN_CONTEXT.sessionInit)) return stop(6);
  // 7. The library checks the key as it encapsulates to it.
  const source = r.source ?? randomSource;
  let ct: Uint8Array;
  let secret: Uint8Array;
  try {
    ({ ct, secret } = source.encapsulate(ek));
  } catch {
    return stop(7);
  }
  // 8.
  const psk = sessionPsk(secret, ek, ct);
  secret.fill(0);
  hs.setPsk(psk);
  psk.fill(0);
  const { message: noise2, transport } = hs.writeMessage(u64be(versionField(r.roster)));
  const index = r.newIndex();
  const sig2 = source.sign(r.identity.mldsa, concat(m1, u32be(index), ct, noise2), SIGN_CONTEXT.sessionResp);
  return {
    accepted: true,
    body: concat(u32be(index), u32be(peerIndex), Uint8Array.of(SUITE), ct, noise2, r.identity.mldsa.publicKey, sig2),
    index,
    stamp,
    peerIndex,
    transport: transport!,
    peerKey: key,
    ...claim,
  };
}
