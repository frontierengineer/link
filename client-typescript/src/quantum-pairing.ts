// Pairing by a code of 25 characters (section 13.7): the code, its parameters in a link, an https
// address and a QR code, the pieces a message travels in, and the exchange as two state machines.
// No connection uses them yet, and index.ts exports none of this.
//
// No error here repeats a code, or what was read where one belongs.

import { b64u, concat, EMPTY, fromB64uLen, lenStr, randomBytes, utf8 } from './bytes.js';
import { canonicalCode, CODE_ID_LENGTH, CROCKFORD, paramString, readParams, type PairingLink, type PairingParts, type ParamsForm } from './code.js';
import { InvalidError, LinkError, PairingError } from './errors.js';
import { nodeIdFromEd25519 } from './identity.js';
import { canonicalize } from './jcs.js';
import { HandshakeState, PATTERNS, type Transport } from './noise.js';
import {
  hybridPsk,
  jsonOf,
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_BYTES,
  PQ_DIGEST_BYTES,
  randomSource,
  SUITE,
  type EphemeralKem,
  type QuantumIdentity,
  type QuantumSource,
} from './quantum.js';
import { isMoved, quantumProblem, recordedPq, type QuantumMember, type QuantumRoster } from './quantum-roster.js';
import { findMember, isPlainObject, isRelayUrl, type Roster } from './roster.js';

// ── The code ──

export const LONG_CODE_LENGTH = 25;

/** A fresh code, canonical: 25 characters, 125 bits. */
export function generateLongCode(): string {
  // 256 is a multiple of 32, so `byte & 31` is uniform.
  return [...randomBytes(LONG_CODE_LENGTH)].map((b) => CROCKFORD[b & 31]!).join('');
}

/** The canonical form of a code as typed; `invalid` when it is not one. */
export function normalizeLongCode(input: string): string {
  try {
    return canonicalCode(input, LONG_CODE_LENGTH);
  } catch (e) {
    throw new InvalidError((e as Error).message);
  }
}

/** `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`. */
export function formatLongCode(code: string): string {
  return normalizeLongCode(code).match(/.{5}/g)!.join('-');
}

// ── Parameters, link, address, QR code ──

const V2: ParamsForm = { version: '2', codeLength: LONG_CODE_LENGTH, quiet: true };
const LINK_PREFIX = 'frontier://pair?';
/** A web address that is a host alone, with its port if it has one: checked as text, by no URL parser. */
const HOST = /^https:\/\/(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?/i;

export function buildQuantumParams(p: PairingParts): string {
  if (!isRelayUrl(p.relay)) throw new InvalidError('pairing parameters: relay must be a ws:// or wss:// URL');
  return paramString(p, InvalidError, V2);
}

export function parseQuantumParams(params: string): PairingLink {
  const p = readParams(params, 'pairing parameters', InvalidError, undefined, V2);
  if (!isRelayUrl(p.relay)) throw new InvalidError('pairing parameters: relay must be a ws:// or wss:// URL');
  return p;
}

/** The pairing link. It is also, character for character, what a QR code holds. */
export function buildQuantumLink(p: PairingParts): string {
  return LINK_PREFIX + buildQuantumParams(p);
}

/** The https form, for the address (`https://<host>`) the application itself is served from, and no other. */
export function buildQuantumAddress(address: string, p: PairingParts): string {
  const host = HOST.exec(address)?.[0];
  if (host === undefined || (address !== host && address !== `${host}/`)) throw new InvalidError('pairing address: must be https://<host>');
  return `${host}/#${buildQuantumParams(p)}`;
}

/** Reads what a person scanned, opened or pasted: the pairing link, the https form, or the
 * parameters alone. An address is never opened. */
export function readScanned(text: string): PairingLink {
  if (text.startsWith(LINK_PREFIX)) return parseQuantumParams(text.slice(LINK_PREFIX.length));
  if (/^https:/i.test(text)) {
    const host = HOST.exec(text)?.[0];
    // In the path or the query the server would have seen the code.
    if (host === undefined || !text.startsWith('/#', host.length)) {
      throw new InvalidError('pairing address: the parameters must stand in the fragment, https://<host>/#...');
    }
    return parseQuantumParams(text.slice(host.length + 2));
  }
  return parseQuantumParams(text);
}

// ── Pieces ──

/** The most a newcomer puts in one piece: a relay's 1024, less the frame's header and the flags. */
export const PIECE_BYTES = 1005;
const MORE = 0x01;

/** The bodies of the `pair` frames that carry `message`. The primary's go whole. */
export function cutPieces(message: Uint8Array, pieceBytes = PIECE_BYTES): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let at = 0; at < message.length; at += pieceBytes) {
    out.push(concat(Uint8Array.of(at + pieceBytes < message.length ? MORE : 0), message.subarray(at, at + pieceBytes)));
  }
  return out;
}

/** Puts messages together again, within what a side takes. */
export class PieceReader {
  private pieces: Uint8Array[] = [];
  private bytes = 0;

  constructor(
    private readonly maxBytes: number,
    private readonly maxPieces: number,
  ) {}

  static forPrimary(): PieceReader {
    return new PieceReader(4096, 8);
  }

  static forNewcomer(): PieceReader {
    return new PieceReader(66000, Infinity);
  }

  /** A `pair` frame's body: the whole message with its last piece, else null. Throws when malformed. */
  take(body: Uint8Array): Uint8Array | null {
    if (body.length < 2 || body[0]! > MORE) throw new PairingError('a malformed pairing piece');
    const more = body[0]!;
    this.pieces.push(body.slice(1));
    this.bytes += body.length - 1;
    // Another piece is to come, of at least a byte.
    if (this.bytes + more > this.maxBytes || this.pieces.length + more > this.maxPieces) throw new PairingError('a pairing message over the limit');
    if (more) return null;
    const message = concat(...this.pieces);
    this.pieces = [];
    this.bytes = 0;
    return message;
  }
}

// ── The exchange ──

export const P1_BYTES = 1 + KEM_PUBLIC_BYTES + 48;
export const P2_BYTES = 1 + KEM_CIPHERTEXT_BYTES + 48;

export interface PairingCodeOf {
  network: string;
  /** Canonical. */
  code: string;
  codeId: Uint8Array;
  source?: QuantumSource;
  /** Fixes the X25519 ephemeral; only for vectors. */
  fixedEphemeral?: Uint8Array;
}

export function quantumPairPrologue(network: string, codeId: Uint8Array, ek: Uint8Array): Uint8Array {
  if (codeId.length !== CODE_ID_LENGTH) throw new InvalidError(`a code id is ${CODE_ID_LENGTH} bytes`);
  return concat(lenStr('frontier-link/2/pair'), lenStr(network), Uint8Array.of(SUITE), codeId, ek);
}

export function quantumPairPsk(secret: Uint8Array, code: string, ek: Uint8Array, ct: Uint8Array): Uint8Array {
  return hybridPsk('frontier-link/2/pair-psk', secret, ek, ct, utf8(code));
}

const noiseFor = (o: PairingCodeOf, initiator: boolean, ek: Uint8Array) =>
  new HandshakeState({
    pattern: PATTERNS.NNpsk2,
    initiator,
    prologue: quantumPairPrologue(o.network, o.codeId, ek),
    ...(o.fixedEphemeral ? { fixedEphemeral: o.fixedEphemeral } : {}),
  });

const sealJson = (t: Transport, json: string) => t.send.encryptWithAd(EMPTY, utf8(json));

function openJson(t: Transport, message: Uint8Array, what: string): Record<string, unknown> {
  let plain: Uint8Array;
  try {
    plain = t.recv.decryptWithAd(EMPTY, message);
  } catch {
    throw new PairingError(`${what} does not open`);
  }
  let value: unknown;
  try {
    value = jsonOf(plain);
  } catch {
    throw new PairingError(`${what} is not JSON`);
  }
  if (!isPlainObject(value)) throw new PairingError(`${what} is not an object`);
  return value;
}

/** The newcomer: P1 and P3 out, P2 and P4 in. Whatever throws has ended it. */
export class QuantumNewcomer {
  private kem: EphemeralKem | undefined;
  private readonly hs: HandshakeState;
  private transport: Transport | undefined;
  private readonly first: Uint8Array;

  constructor(
    private readonly o: PairingCodeOf,
    private readonly self: QuantumIdentity,
  ) {
    const code = normalizeLongCode(o.code);
    this.o = { ...o, code };
    this.kem = (o.source ?? randomSource).kemKeyPair();
    this.hs = noiseFor(this.o, true, this.kem.ek);
    this.first = concat(Uint8Array.of(SUITE), this.kem.ek, this.hs.writeMessage().message);
  }

  p1(): Uint8Array {
    return this.first;
  }

  /** P2 in, P3 out. P2 opens only if the primary holds the code. */
  onP2(p2: Uint8Array): Uint8Array {
    const kem = this.kem;
    this.kem = undefined;
    if (!kem) throw new PairingError('P2 out of turn');
    try {
      if (p2.length !== P2_BYTES || p2[0] !== SUITE) throw new PairingError('P2 is malformed');
      const ct = p2.slice(1, 1 + KEM_CIPHERTEXT_BYTES);
      const secret = kem.decapsulate(ct);
      const psk = quantumPairPsk(secret, this.o.code, kem.ek, ct);
      secret.fill(0);
      this.hs.setPsk(psk);
      psk.fill(0);
      try {
        this.transport = this.hs.readMessage(p2.subarray(1 + KEM_CIPHERTEXT_BYTES)).transport!;
      } catch {
        throw new PairingError('the primary did not prove the code');
      }
    } finally {
      kem.erase();
    }
    const { ed25519, x25519 } = this.self.identity;
    return sealJson(this.transport, JSON.stringify({ ed25519: b64u(ed25519.pub), x25519: b64u(x25519.pub), pq: this.self.pq }));
  }

  /** P4 in: the roster, which is this node's anchor now. Fails `roster-full` when the network has no room. */
  onP4(p4: Uint8Array): QuantumRoster {
    const t = this.transport;
    this.transport = undefined;
    if (!t) throw new PairingError('P4 out of turn');
    const m = openJson(t, p4, 'P4');
    if (Object.hasOwn(m, 'refused')) {
      if (m.refused === 'roster-full') throw new LinkError('roster-full', 'the network has no room for another member');
      throw new PairingError(typeof m.refused === 'string' ? `the primary refused: ${m.refused}` : 'P4 is malformed');
    }
    const problem = quantumProblem(m.roster);
    if (problem) throw new PairingError(`the primary sent an invalid roster: ${problem}`);
    const roster = m.roster as QuantumRoster;
    if (roster.network !== this.o.network) throw new PairingError('the roster is for a different network');
    if (!isMoved(roster)) throw new PairingError('the roster is not moved');
    const { id, ed25519, x25519 } = this.self.identity;
    const me = findMember(roster, id);
    if (!me || me.ed25519 !== b64u(ed25519.pub) || me.x25519 !== b64u(x25519.pub) || recordedPq(roster, id) !== this.self.pq) {
      throw new PairingError('the roster does not list this node with its keys');
    }
    return roster;
  }

  /** Erases what is left, for an exchange that ends early. */
  end(): void {
    this.kem?.erase();
    this.kem = this.transport = undefined;
  }
}

/** The primary: P2 and P4 out, P1 and P3 in. Whatever throws in `onP1` or `onP3` is a failed attempt. */
export class QuantumPrimary {
  private started = false;
  private transport: Transport | undefined;
  private paired = false;

  constructor(private readonly o: PairingCodeOf) {
    this.o = { ...o, code: normalizeLongCode(o.code) };
  }

  /** P1 in, P2 out. */
  onP1(p1: Uint8Array): Uint8Array {
    if (this.started) throw new PairingError('P1 out of turn');
    this.started = true;
    if (p1.length !== P1_BYTES || p1[0] !== SUITE) throw new PairingError('P1 is malformed');
    const ek = p1.slice(1, 1 + KEM_PUBLIC_BYTES);
    const hs = noiseFor(this.o, false, ek);
    let ct: Uint8Array;
    let secret: Uint8Array;
    try {
      hs.readMessage(p1.subarray(1 + KEM_PUBLIC_BYTES));
      ({ ct, secret } = (this.o.source ?? randomSource).encapsulate(ek));
    } catch {
      throw new PairingError('P1 is malformed');
    }
    const psk = quantumPairPsk(secret, this.o.code, ek, ct);
    secret.fill(0);
    hs.setPsk(psk);
    psk.fill(0);
    let message: Uint8Array;
    try {
      const written = hs.writeMessage();
      message = written.message;
      this.transport = written.transport!;
    } catch {
      throw new PairingError('P1 is malformed'); // its X25519 key is of low order
    }
    return concat(Uint8Array.of(SUITE), ct, message);
  }

  /** P3 in: the newcomer's entry. It opens only if the newcomer holds the code. */
  onP3(p3: Uint8Array): QuantumMember {
    if (!this.transport || this.paired) throw new PairingError('P3 out of turn');
    const t = this.transport;
    this.transport = undefined;
    const m = openJson(t, p3, 'P3');
    let entry: QuantumMember;
    try {
      const ed25519 = fromB64uLen(m.ed25519, 32, 'ed25519');
      entry = {
        id: nodeIdFromEd25519(ed25519),
        ed25519: b64u(ed25519),
        x25519: b64u(fromB64uLen(m.x25519, 32, 'x25519')),
        pq: b64u(fromB64uLen(m.pq, PQ_DIGEST_BYTES, 'pq')),
      };
    } catch (e) {
      throw new PairingError(`P3 is malformed: ${(e as Error).message}`);
    }
    this.transport = t;
    this.paired = true;
    return entry;
  }

  /** P4 with the roster that lists the newcomer. */
  p4(roster: Roster): Uint8Array {
    return this.last(canonicalize({ roster }));
  }

  /** P4 when the room went between the code's opening and P3: nobody is added, and the attempt is refunded. */
  p4Full(): Uint8Array {
    return this.last(canonicalize({ refused: 'roster-full' }));
  }

  private last(json: string): Uint8Array {
    const t = this.transport;
    if (!t || !this.paired) throw new PairingError('P4 before P3');
    this.transport = undefined;
    return sealJson(t, json);
  }
}
