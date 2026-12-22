// A primary's return (section 13.6): its anchor, and beside it a roster an old build stored that
// is newer and not to be believed. What differs is asked of a person, and one roster is signed
// when every question is answered. Pure functions; no connection uses them yet, and index.ts
// exports none of this.

import { InvalidError, RosterFullError } from './errors.js';
import {
  checkSigner,
  countsAsForged,
  fullSize,
  isValidMoved,
  networkKeyPqOf,
  plainEntry,
  resignHolds,
  signAs,
  versionAfter,
  versionToPass,
  type QuantumMember,
  type QuantumRoster,
  type QuantumSigner,
} from './quantum-roster.js';
import { MAX_ROSTER_BYTES, rosterProblem, type Roster, type RosterMember } from './roster.js';

/** One difference: was this done by a person? */
export type ReturnQuestion =
  /** The stored roster lists a member the anchor does not. */
  | { kind: 'added'; id: string; member: RosterMember }
  /** The anchor lists a member the stored roster does not. */
  | { kind: 'removed'; id: string; member: RosterMember }
  | { kind: 'relay'; relay: string; was: string };

/** The answers given so far, in JSON: the application stores them beside the anchor. */
export interface ReturnAnswers {
  /** The version of the stored roster they are about. */
  version: number;
  added: Record<string, boolean>;
  removed: Record<string, boolean>;
  relay?: boolean;
  /** Members revoked, or that resigned, during the wait: these stand, whatever is compared. */
  gone: string[];
}

export interface Return {
  readonly anchor: QuantumRoster;
  readonly stored: Roster;
  readonly answers: ReturnAnswers;
  /** This node: started with the network seed, so the primary, whoever the anchor names. Nothing is asked about it. */
  readonly self: string;
}

export interface ReturnStart {
  /** What is to be settled before anything is signed; `null` when the stored roster asks nothing. */
  waiting: Return | null;
  /** Answers given about another stored roster: they count for nothing, and are asked for again. */
  lapsed: ReturnAnswers | null;
  /** The version the next roster must pass, besides the anchor's. */
  above: number;
}

const listed = (r: Roster, id: string) => r.members.some((m) => m.id === id);
const said = (o: Record<string, boolean>, id: string, yes: boolean) => Object.hasOwn(o, id) && o[id] === yes;

/** What a primary that starts on its anchor makes of the roster stored beside it. */
export function beginReturn(anchor: QuantumRoster, stored: unknown, self: string, given: ReturnAnswers | null = null): ReturnStart {
  if (!isValidMoved(anchor)) throw new InvalidError('the anchor is not a valid moved roster');
  const above = versionToPass(stored, anchor.version);
  const compared =
    rosterProblem(stored) === null &&
    (stored as Roster).network === anchor.network &&
    (stored as Roster).version > anchor.version &&
    !(isValidMoved(stored) && networkKeyPqOf(stored) === anchor.networkKeyPq);
  if (!compared) return { waiting: null, lapsed: given, above };
  const version = (stored as Roster).version;
  const current = given !== null && given.version === version;
  const answers = current ? given : { version, added: {}, removed: {}, gone: [] };
  return { waiting: compare(anchor, stored as Roster, self, answers), lapsed: current ? null : given, above };
}

/**
 * The comparison with answers given before, at an earlier start or beside an older anchor. One
 * about a difference that is gone falls away; `gone` never does. They are weighed once, all
 * together: if they no longer fit, the additions among them are open again.
 */
function compare(anchor: QuantumRoster, stored: Roster, self: string, given: ReturnAnswers): Return {
  const answers: ReturnAnswers = { version: given.version, added: {}, removed: {}, gone: [...new Set(given.gone)].filter((id) => id !== self) };
  const r: Return = { anchor, stored, self, answers };
  for (const q of allQuestions(r)) {
    if (q.kind === 'relay') {
      if (typeof given.relay === 'boolean') answers.relay = given.relay;
    } else if (!answers.gone.includes(q.id) && (said(given[q.kind], q.id, true) || said(given[q.kind], q.id, false))) answers[q.kind][q.id] = given[q.kind][q.id]!;
  }
  if (sizeSoFar(r) > MAX_ROSTER_BYTES) for (const id of Object.keys(answers.added)) if (answers.added[id]) delete answers.added[id];
  // Beside a newer anchor with more members a long relay URL may not fit either.
  if (answers.relay && sizeSoFar(r) > MAX_ROSTER_BYTES) delete answers.relay;
  return r;
}

function allQuestions(r: Return): ReturnQuestion[] {
  const out: ReturnQuestion[] = [];
  // Beside an anchor as new as itself the stored roster asks nothing: only its number is passed.
  if (r.stored.version <= r.anchor.version) return out;
  for (const m of r.stored.members) if (m.id !== r.self && !listed(r.anchor, m.id)) out.push({ kind: 'added', id: m.id, member: plainEntry(m) });
  for (const m of r.anchor.members) if (m.id !== r.self && !listed(r.stored, m.id)) out.push({ kind: 'removed', id: m.id, member: plainEntry(m) });
  // A placed network is never unplaced (section 3.2), so a stored roster without a relay asks nothing.
  if (r.stored.relay !== '' && r.stored.relay !== r.anchor.relay) out.push({ kind: 'relay', relay: r.stored.relay, was: r.anchor.relay });
  return out;
}

/** The questions no answer is given to yet. */
export function openQuestions(r: Return): ReturnQuestion[] {
  return allQuestions(r).filter((q) =>
    q.kind === 'relay' ? r.answers.relay === undefined : !Object.hasOwn(r.answers[q.kind], q.id) && !r.answers.gone.includes(q.id),
  );
}

/** The members and relay the answers so far give; a member whose removal is not confirmed counts. */
function settledSoFar(r: Return): { members: QuantumMember[]; relay: string } {
  const { added, removed, relay, gone } = r.answers;
  return {
    members: [
      ...r.anchor.members.filter((m) => !gone.includes(m.id) && !said(removed, m.id, true)),
      // Without any pq it carried: it enrols.
      ...r.stored.members.filter((m) => !gone.includes(m.id) && !listed(r.anchor, m.id) && said(added, m.id, true)).map(plainEntry),
    ],
    relay: relay === true ? r.stored.relay : r.anchor.relay,
  };
}

const sizeSoFar = (r: Return) => fullSize({ ...r.anchor, ...settledSoFar(r) });

/**
 * Takes an answer, or takes one anew. One that takes the roster past its limit is refused
 * (RosterFullError) and not kept: an addition may fit once a removal is confirmed.
 */
export function answerReturn(r: Return, q: ReturnQuestion, yes: boolean): Return {
  const asked = allQuestions(r).some((x) => x.kind === q.kind && (x.kind === 'relay' || x.id === (q as { id: string }).id));
  if (!asked) throw new InvalidError('nothing of the kind is asked');
  if (q.kind !== 'relay' && r.answers.gone.includes(q.id)) throw new InvalidError(`${q.id} is revoked or has resigned already`);
  const answers = q.kind === 'relay' ? { ...r.answers, relay: yes } : { ...r.answers, [q.kind]: { ...r.answers[q.kind], [q.id]: yes } };
  const next: Return = { ...r, answers };
  const size = sizeSoFar(next);
  if (size > MAX_ROSTER_BYTES && size > sizeSoFar(r)) throw new RosterFullError(size);
  return next;
}

/** A revocation asked of the primary while it waits: taken at once, and the answer if one is asked for about that id. */
export function leaveDuringReturn(r: Return, id: string): Return {
  if (r.answers.gone.includes(id)) return r;
  if (id === r.self) throw new InvalidError('the primary does not remove itself');
  if (!listed(r.anchor, id) && !listed(r.stored, id)) throw new InvalidError(`${id} is not a member`);
  // In place of any answer given about it before.
  const without = ({ [id]: _said, ...rest }: Record<string, boolean>) => rest;
  return { ...r, answers: { ...r.answers, added: without(r.answers.added), removed: without(r.answers.removed), gone: [...r.answers.gone, id] } };
}

/** A `resign` that came inside `from`'s own session, or `null`, not taken. It leaves every open
 * question open, for sessions are held only with ids that both rosters list. */
export function resignDuringReturn(r: Return, from: string, json: string): Return | null {
  return from !== r.self && sessionDuringReturn(r, from) && resignHolds(r.anchor, from, json) ? leaveDuringReturn(r, from) : null;
}

/** Whether the primary holds sessions with `id` while it waits. */
export function sessionDuringReturn(r: Return, id: string): boolean {
  return listed(r.anchor, id) && listed(r.stored, id) && !r.answers.gone.includes(id);
}

/** The one roster that settles it, or `null` while a question is open. */
export function settleReturn(r: Return, signer: QuantumSigner, now: number): QuantumRoster | null {
  if (openQuestions(r).length > 0) return null;
  if (signer.identity.identity.id !== r.self) throw new InvalidError('this node is not the primary');
  checkSigner(r.anchor, signer);
  return signAs(signer, r.anchor, {
    ...settledSoFar(r),
    version: versionAfter(r.anchor.version, versionToPass(r.stored, r.anchor.version)),
    now,
  });
}

/** What a roster that arrives during the wait does (13.6). */
export type ReturnArrival =
  /** Not a valid moved roster of this network's keys, or not newer than the anchor. */
  | { outcome: 'not-believed' }
  /**
   * It settles the questions, and is the anchor and the roster now. `remove`: members revoked or
   * resigned in the wait that it lists. The next roster is without them, and signed at once: if
   * there are any, or, by a node about to claim, whose claim it is, if it names another primary.
   */
  | { outcome: 'settles'; roster: QuantumRoster; remove: string[] }
  /** It is the anchor from now on, and that alone. With no question left open, settleReturn signs. */
  | { outcome: 'new-anchor'; waiting: Return }
  /** This node is the primary no more. It signs nothing, and hands these to its application. */
  | { outcome: 'primary-no-more'; roster: QuantumRoster; open: ReturnQuestion[]; gone: string[] };

export function arrivesDuringReturn(r: Return, candidate: unknown): ReturnArrival {
  const believed =
    isValidMoved(candidate) &&
    candidate.network === r.anchor.network &&
    candidate.networkKeyPq === r.anchor.networkKeyPq &&
    candidate.version > r.anchor.version;
  if (!believed) return { outcome: 'not-believed' };
  // A node about to claim (section 3.1) goes on under another primary, as long as it is a member.
  if (candidate.primary !== r.self && (r.anchor.primary === r.self || !listed(candidate, r.self))) {
    return { outcome: 'primary-no-more', roster: candidate, open: openQuestions(r), gone: r.answers.gone };
  }
  // One of exactly the stored version, forged or not, leaves nothing to ask, but the next roster is
  // signed above that number at once: it is the anchor, and settleReturn signs.
  const { version } = r.stored;
  if (candidate.version > version || (candidate.version < version && countsAsForged(version, r.anchor.version))) {
    return { outcome: 'settles', roster: candidate, remove: r.answers.gone.filter((id) => listed(candidate, id)) };
  }
  return { outcome: 'new-anchor', waiting: compare(candidate, r.stored, r.self, r.answers) };
}
