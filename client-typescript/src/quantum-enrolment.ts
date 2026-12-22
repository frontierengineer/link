// Enrolment (section 13.5) and expiry (13.5.1), as pure functions: what an unrecorded member
// sends, what the primary makes of it, and how long a member that never does stays. No connection
// uses them yet, and index.ts exports none of this.

import { b64u, concat, equalBytes, fromB64uLen, lenStr, utf8 } from './bytes.js';
import { ed25519Verify } from './crypto.js';
import {
  jsonOf,
  MLDSA_PUBLIC_BYTES,
  MLDSA_SIGNATURE_BYTES,
  mldsaVerify,
  pqDigest,
  randomSource,
  SIGN_CONTEXT,
  type QuantumIdentity,
  type QuantumSource,
} from './quantum.js';
import { isMoved, MAX_VERSION, recordedPq, unrecordedMembers } from './quantum-roster.js';
import { compareIds, findMember, isPlainObject, type Roster } from './roster.js';

/** The session message (section 7.3's table). */
export const ENROL_TYPE = 0x06;

export function enrolSigningBytes(p: { network: string; node: string; key: Uint8Array }): Uint8Array {
  return concat(lenStr('frontier-link/2/enrol'), lenStr(p.network), lenStr(p.node), p.key);
}

/** The whole session message, its type byte included. */
export function enrolMessage(identity: QuantumIdentity, network: string, source: QuantumSource = randomSource): Uint8Array {
  const node = identity.identity.id;
  const key = identity.mldsa.publicKey;
  const signed = enrolSigningBytes({ network, node, key });
  const json = JSON.stringify({
    node,
    key: b64u(key),
    sig: b64u(identity.identity.sign(signed)),
    sigPq: b64u(source.sign(identity.mldsa, signed, SIGN_CONTEXT.enrol)),
  });
  return concat(Uint8Array.of(ENROL_TYPE), utf8(json));
}

/**
 * What a node's roster says of the node itself. Only `unrecorded` has it enrol; with `wrong-key`,
 * someone else enrolled in its name, and it opens and answers no session.
 */
export function ownRecord(roster: Roster, self: QuantumIdentity): 'not-listed' | 'unmoved' | 'unrecorded' | 'recorded' | 'wrong-key' {
  if (!findMember(roster, self.identity.id)) return 'not-listed';
  if (!isMoved(roster)) return 'unmoved';
  const pq = recordedPq(roster, self.identity.id);
  if (pq === undefined) return 'unrecorded';
  return pq === self.pq ? 'recorded' : 'wrong-key';
}

/** How long to wait before an enrolment is sent again, after `sent` of them: 1 second, doubled up to 10 minutes. */
export function enrolRetryMs(sent: number): number {
  return Math.min(1000 * 2 ** Math.min(Math.max(sent - 1, 0), 30), 600_000);
}

export type EnrolRefusal =
  /** Not the message of 13.5, or one that names another node than the session's. */
  | 'malformed'
  /** Not come over a session of 13.4. */
  | 'old-session'
  /** The key is not the one the session's handshake carried. */
  | 'not-session-key'
  /** `sig` or `sigPq` does not verify. */
  | 'bad-signature'
  /** Recorded with another key. */
  | 'recorded-otherwise'
  /** The roster is not moved, or a person's answer is awaited (13.6). */
  | 'not-now';

export type EnrolOutcome =
  /** To be recorded in the next roster, and told to the application. */
  | { outcome: 'taken'; id: string; pq: string }
  /** Recorded with that key already: the primary sends its roster. */
  | { outcome: 'known' }
  /** The sender is off the roster, and has no session: nothing is done or told. */
  | { outcome: 'off-roster' }
  | { outcome: 'refused'; reason: EnrolRefusal };

/** What the primary makes of an enrolment (what follows the type byte) that came inside `from`'s own session. */
export function judgeEnrolment(p: {
  roster: Roster;
  from: string;
  message: Uint8Array;
  /** The ML-DSA key the session's handshake carried; undefined for a session not of 13.4. */
  sessionKey: Uint8Array | undefined;
  /** This primary has returned, and waits for a person's answers. */
  awaiting: boolean;
}): EnrolOutcome {
  const refused = (reason: EnrolRefusal): EnrolOutcome => ({ outcome: 'refused', reason });
  const member = findMember(p.roster, p.from);
  if (!member) return { outcome: 'off-roster' };
  let key: Uint8Array;
  let sig: Uint8Array;
  let sigPq: Uint8Array;
  try {
    const m = jsonOf(p.message);
    if (!isPlainObject(m) || m.node !== p.from) return refused('malformed');
    key = fromB64uLen(m.key, MLDSA_PUBLIC_BYTES, 'key');
    sig = fromB64uLen(m.sig, 64, 'sig');
    sigPq = fromB64uLen(m.sigPq, MLDSA_SIGNATURE_BYTES, 'sigPq');
  } catch {
    return refused('malformed');
  }
  if (!p.sessionKey) return refused('old-session');
  if (!equalBytes(key, p.sessionKey)) return refused('not-session-key');
  const signed = enrolSigningBytes({ network: p.roster.network, node: p.from, key });
  if (!ed25519Verify(sig, signed, fromB64uLen(member.ed25519, 32, 'ed25519')) || !mldsaVerify(sigPq, signed, key, SIGN_CONTEXT.enrol)) {
    return refused('bad-signature');
  }
  const pq = b64u(pqDigest(key));
  const recorded = recordedPq(p.roster, p.from);
  if (recorded !== undefined) return recorded === pq ? { outcome: 'known' } : refused('recorded-otherwise');
  if (!isMoved(p.roster) || p.awaiting) return refused('not-now');
  return { outcome: 'taken', id: p.from, pq };
}

export const REFUSAL_REPEAT_MS = 3_600_000;

/** Which refusals the application is told: each reason of each member once, then at most once an hour. */
export class EnrolRefusals {
  private readonly told = new Map<string, Map<EnrolRefusal, { at: number; since: number }>>();
  private readonly latest = new Map<string, EnrolRefusal>();

  /** One more at `now`, on the monotonic clock. What to tell, with how many came since it was last told, this one included. */
  add(id: string, reason: EnrolRefusal, now: number): { id: string; reason: EnrolRefusal; times: number } | null {
    this.latest.set(id, reason);
    let reasons = this.told.get(id);
    if (!reasons) this.told.set(id, (reasons = new Map()));
    const t = reasons.get(reason);
    if (t && now - t.at < REFUSAL_REPEAT_MS) {
      t.since++;
      return null;
    }
    reasons.set(reason, { at: now, since: 0 });
    return { id, reason, times: (t?.since ?? 0) + 1 };
  }

  /** Why the member's last enrolment was refused, for the warning of 13.5.1. */
  last(id: string): EnrolRefusal | undefined {
    return this.latest.get(id);
  }

  /** The member was recorded, or left the roster. */
  forget(id: string): void {
    this.told.delete(id);
    this.latest.delete(id);
  }
}

// ── Expiry (13.5.1) ──

const DAY_MS = 86_400_000;
export const EXPIRE_MS = 30 * DAY_MS;
export const WARN_MS = 23 * DAY_MS;
/** What must be counted after the warning was shown. */
export const SHOWN_MS = 7 * DAY_MS;
/** The longest time between two things heard from the relay that counts. */
export const HEARD_GAP_MS = 75_000;
/** How often a client that sees no pings asks for `usage` while a count runs. */
export const EXPIRY_USAGE_MS = 60_000;
const STORE_MS = 3_600_000;

/** One member's count, as the application stores it. */
export interface StoredCount {
  /** Milliseconds counted. */
  counted: number;
  /** The count at which a person had first seen the warning. */
  shown?: number;
}

interface Count extends StoredCount {
  /** When the relay was last heard, on the monotonic clock; null when nothing was since the count last stood still. */
  readonly heard: number | null;
  /** The count at which the application was last warned; null when it was not since the start. */
  readonly warned: number | null;
  /** The count last handed over for storing. */
  readonly stored: number;
}

export interface Expiry {
  readonly counts: ReadonlyMap<string, Count>;
  /** A count began or ended, or a warning was shown, since the counts were handed over. */
  readonly changed: boolean;
}

export interface ExpiryWarning {
  id: string;
  /** Counted milliseconds until the member expires, if the warning is shown now or was before. */
  left: number;
  /** The same in days, rounded up. */
  days: number;
  /** Why its last enrolment was refused, if one was. */
  refused?: EnrolRefusal;
}

const span = (v: unknown): v is number => typeof v === 'number' && v >= 0 && v <= Math.floor(MAX_VERSION / 1000);

/** The counts of a primary that starts, with those stored; one that was lost starts at 0. */
export function beginExpiry(roster: Roster, stored: unknown = {}): Expiry {
  const given = isPlainObject(stored) ? stored : {};
  const counts = new Map<string, Count>();
  for (const [id, c] of Object.entries(given)) {
    if (!isPlainObject(c) || !span(c.counted)) continue;
    const shown = span(c.shown) && c.shown >= WARN_MS && c.shown <= c.counted ? { shown: c.shown } : {};
    counts.set(id, { counted: c.counted, ...shown, heard: null, warned: null, stored: c.counted });
  }
  return expiryRoster({ counts, changed: false }, roster);
}

/** The primary signed or took `roster`: a count starts for each member newly unrecorded in it, and ends for the others. */
export function expiryRoster(e: Expiry, roster: Roster): Expiry {
  const ids = isMoved(roster) ? unrecordedMembers(roster) : [];
  const counts = new Map(ids.sort(compareIds).map((id) => [id, e.counts.get(id) ?? { counted: 0, heard: null, warned: null, stored: 0 }]));
  const same = counts.size === e.counts.size && ids.every((id) => e.counts.has(id));
  return { counts, changed: e.changed || !same };
}

const eachCount = (e: Expiry, f: (c: Count) => Count): Expiry => ({ ...e, counts: new Map([...e.counts].map(([id, c]) => [id, f(c)])) });

/** Anything came from the relay at `now`, on the monotonic clock, while this node was the primary,
 * registered, on a moved roster, and waiting for no answer. */
export function expiryHeard(e: Expiry, now: number): Expiry {
  return eachCount(e, (c) => {
    const gap = c.heard === null ? 0 : now - c.heard;
    return { ...c, heard: now, counted: c.counted + (gap > 0 && gap <= HEARD_GAP_MS ? gap : 0) };
  });
}

/** One of those is no longer so: the time until the relay is next heard is not counted. */
export function expiryPaused(e: Expiry): Expiry {
  return eachCount(e, (c) => ({ ...c, heard: null }));
}

/** The application says that a person has seen the warning about `id`. The first time stands. */
export function expiryShown(e: Expiry, id: string): Expiry {
  const c = e.counts.get(id);
  if (!c || c.shown !== undefined || c.counted < WARN_MS) return e;
  return { counts: new Map(e.counts).set(id, { ...c, shown: c.counted }), changed: true };
}

/** What is due after any of the above: warnings to give, members to remove in one roster, counts to store. */
export function reviewExpiry(
  e: Expiry,
  known: { refusals?: EnrolRefusals; /** Members whose enrolment is taken, and not yet in a roster. */ enrolled?: readonly string[] } = {},
): { expiry: Expiry; warnings: ExpiryWarning[]; expired: string[]; store: Record<string, StoredCount> | null } {
  const warnings: ExpiryWarning[] = [];
  const expired: string[] = [];
  const counts = new Map(e.counts);
  let due = e.changed;
  for (const [id, c] of e.counts) {
    if (c.counted - c.stored >= STORE_MS) due = true;
    if (c.counted < WARN_MS || known.enrolled?.includes(id)) continue;
    const left = Math.max(EXPIRE_MS, (c.shown ?? c.counted) + SHOWN_MS) - c.counted;
    // Nothing is signed for a count that stands still, a primary's that waits for answers among them.
    if (left <= 0 && c.heard !== null) expired.push(id);
    else if (c.warned === null || c.counted - c.warned >= DAY_MS) {
      const refused = known.refusals?.last(id);
      warnings.push({ id, left: Math.max(0, left), days: Math.ceil(Math.max(0, left) / DAY_MS), ...(refused ? { refused } : {}) });
      counts.set(id, { ...c, warned: c.counted });
    }
  }
  if (!due) return { expiry: { counts, changed: false }, warnings, expired, store: null };
  const store: Record<string, StoredCount> = {};
  for (const [id, c] of counts) {
    store[id] = { counted: Math.floor(c.counted), ...(c.shown === undefined ? {} : { shown: Math.floor(c.shown) }) };
    counts.set(id, { ...c, stored: c.counted });
  }
  return { expiry: { counts, changed: false }, warnings, expired, store };
}
