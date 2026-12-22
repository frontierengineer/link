package link

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Enrolment (section 13.5) and expiry (13.5.1), as pure functions: what an unrecorded member
// sends, what the primary makes of it, and how long a member that never does stays. No connection
// uses them yet, and nothing here is exported.

// sessEnrol is the session message's type (section 7.3's table).
const sessEnrol byte = 0x06

func enrolSigningBytes(network, node string, key []byte) []byte {
	b := appendLenStr(nil, "frontier-link/2/enrol")
	return append(appendLenStr(appendLenStr(b, network), node), key...)
}

// enrolMessage is the whole session message, its type byte included.
func enrolMessage(id *quantumIdentity, network string, source quantumSource) ([]byte, error) {
	key := id.mldsa.PublicKey().Bytes()
	signed := enrolSigningBytes(network, id.ID(), key)
	sigPq, err := source.sign(id.mldsa, signed, contextEnrol)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Node  string `json:"node"`
		Key   string `json:"key"`
		Sig   string `json:"sig"`
		SigPq string `json:"sigPq"`
	}{id.ID(), b64u(key), b64u(id.Sign(signed)), b64u(sigPq)})
	return append([]byte{sessEnrol}, body...), err
}

// ownRecord is what a node's roster says of the node itself. Only recordNone has it enrol; with
// recordWrongKey, someone else enrolled in its name, and it opens and answers no session.
type ownRecord string

const (
	recordNotListed ownRecord = "not-listed"
	recordUnmoved   ownRecord = "unmoved"
	recordNone      ownRecord = "unrecorded"
	recordOwn       ownRecord = "recorded"
	recordWrongKey  ownRecord = "wrong-key"
)

func (r *Roster) ownRecord(self *quantumIdentity) ownRecord {
	switch pq := r.recordedPq(self.ID()); {
	case r.member(self.ID()) == nil:
		return recordNotListed
	case !r.moved():
		return recordUnmoved
	case pq == "":
		return recordNone
	case pq == self.pq:
		return recordOwn
	}
	return recordWrongKey
}

// enrolRetry is how long to wait before an enrolment is sent again, after sent of them: 1 second,
// doubled up to 10 minutes.
func enrolRetry(sent int) time.Duration {
	return min(time.Second<<min(max(sent-1, 0), 30), 10*time.Minute)
}

type enrolRefusal string

const (
	// Not the message of 13.5, or one that names another node than the session's.
	enrolMalformed enrolRefusal = "malformed"
	// Not come over a session of 13.4.
	enrolOldSession enrolRefusal = "old-session"
	// The key is not the one the session's handshake carried.
	enrolNotSessionKey enrolRefusal = "not-session-key"
	// sig or sigPq does not verify.
	enrolBadSignature enrolRefusal = "bad-signature"
	// Recorded with another key.
	enrolRecordedOtherwise enrolRefusal = "recorded-otherwise"
	// The roster is not moved, or a person's answer is awaited (13.6).
	enrolNotNow enrolRefusal = "not-now"
)

type enrolOutcome string

const (
	// To be recorded in the next roster, and told to the application.
	enrolTaken enrolOutcome = "taken"
	// Recorded with that key already: the primary sends its roster.
	enrolKnown enrolOutcome = "known"
	// The sender is off the roster, and has no session: nothing is done or told.
	enrolOffRoster enrolOutcome = "off-roster"
	enrolRefused   enrolOutcome = "refused"
)

// enrolJudgement is what a primary makes of an enrolment: pq is set when it is taken, reason when
// it is refused.
type enrolJudgement struct {
	outcome enrolOutcome
	pq      string
	reason  enrolRefusal
}

// judgeEnrolment judges an enrolment (what follows the type byte) that came inside from's own
// session. sessionKey is the ML-DSA key the session's handshake carried, nil for a session not of
// 13.4; awaiting says that this primary has returned, and waits for a person's answers.
func (r *Roster) judgeEnrolment(from string, message, sessionKey []byte, awaiting bool) enrolJudgement {
	refused := func(reason enrolRefusal) enrolJudgement {
		return enrolJudgement{outcome: enrolRefused, reason: reason}
	}
	member := r.member(from)
	if member == nil {
		return enrolJudgement{outcome: enrolOffRoster}
	}
	m, err := jsonOf(message)
	if err != nil || m["node"] != from {
		return refused(enrolMalformed)
	}
	key, err1 := b64uField(m["key"], mldsaPublicBytes, "key")
	sig, err2 := b64uField(m["sig"], 64, "sig")
	sigPq, err3 := b64uField(m["sigPq"], mldsaSignatureBytes, "sigPq")
	if err1 != nil || err2 != nil || err3 != nil {
		return refused(enrolMalformed)
	}
	if sessionKey == nil {
		return refused(enrolOldSession)
	}
	if !equalBytes(key, sessionKey) {
		return refused(enrolNotSessionKey)
	}
	signed := enrolSigningBytes(r.Network, from, key)
	ed, err := fromB64uLen(member.Ed25519, 32, "ed25519")
	if err != nil || !verifyEd25519(ed, signed, sig) || !verifyMLDSA(key, signed, sigPq, contextEnrol) {
		return refused(enrolBadSignature)
	}
	d := pqDigest(key)
	pq := b64u(d[:])
	switch recorded := r.recordedPq(from); {
	case recorded == pq:
		return enrolJudgement{outcome: enrolKnown}
	case recorded != "":
		return refused(enrolRecordedOtherwise)
	case !r.moved() || awaiting:
		return refused(enrolNotNow)
	}
	return enrolJudgement{outcome: enrolTaken, pq: pq}
}

const refusalRepeat = time.Hour

// enrolRefusals is which refusals the application is told: each reason of each member once, then
// at most once an hour.
type enrolRefusals struct {
	told   map[string]map[enrolRefusal]*toldRefusal
	latest map[string]enrolRefusal
}

type toldRefusal struct {
	at    time.Duration
	since int
}

// add takes one more at now, on the monotonic clock. It returns how many to tell of, those that
// came since it was last told and this one included; 0 is nothing to tell.
func (l *enrolRefusals) add(id string, reason enrolRefusal, now time.Duration) int {
	if l.told == nil {
		l.told, l.latest = map[string]map[enrolRefusal]*toldRefusal{}, map[string]enrolRefusal{}
	}
	l.latest[id] = reason
	if l.told[id] == nil {
		l.told[id] = map[enrolRefusal]*toldRefusal{}
	}
	t := l.told[id][reason]
	if t == nil {
		l.told[id][reason] = &toldRefusal{at: now}
		return 1
	}
	if now-t.at < refusalRepeat {
		t.since++
		return 0
	}
	times := t.since + 1
	t.at, t.since = now, 0
	return times
}

// last is why the member's last enrolment was refused, for the warning of 13.5.1; "" for none.
func (l *enrolRefusals) last(id string) enrolRefusal { return l.latest[id] }

// forget is for a member that was recorded, or left the roster.
func (l *enrolRefusals) forget(id string) {
	delete(l.told, id)
	delete(l.latest, id)
}

// Expiry (13.5.1).
const (
	day         = 24 * time.Hour
	expireAfter = 30 * day
	warnAfter   = 23 * day
	// shownBefore is what must be counted after the warning was shown.
	shownBefore = 7 * day
	// heardGap is the longest time between two things heard from the relay that counts.
	heardGap = 75 * time.Second
	// expiryUsage is how often a client that sees no pings asks for usage while a count runs.
	expiryUsage = time.Minute
	storeEvery  = time.Hour
)

// storedCount is one member's count, as the application stores it: what is counted, and the count
// at which a person had first seen the warning, in milliseconds.
type storedCount struct {
	Counted int64  `json:"counted"`
	Shown   *int64 `json:"shown,omitempty"`
}

type expiryCount struct {
	counted time.Duration
	shown   *time.Duration
	heard   *time.Duration // when the relay was last heard, on the monotonic clock; nil when nothing was since the count last stood still
	warned  *time.Duration // the count at which the application was last warned; nil when it was not since the start
	stored  time.Duration  // the count last handed over for storing
}

// expiry is the counts of a primary, by member. It is changed in place.
type expiry struct {
	counts  map[string]*expiryCount
	changed bool // a count began or ended, or a warning was shown, since the counts were handed over
}

type expiryWarning struct {
	id string
	// left is the counted time until the member expires, if the warning is shown now or was
	// before; days the same in days, rounded up.
	left    time.Duration
	days    int
	refused enrolRefusal // why its last enrolment was refused, "" if none was
}

// expiryDue is what is due: warnings to give, members to remove in one roster, counts to store
// (nil for none).
type expiryDue struct {
	warnings []expiryWarning
	expired  []string
	store    map[string]storedCount
}

// beginExpiry is the counts of a primary that starts, with those stored; one that was lost starts
// at 0.
func beginExpiry(r *Roster, stored map[string]storedCount) *expiry {
	e := &expiry{counts: map[string]*expiryCount{}}
	for id, s := range stored {
		if s.Counted < 0 || s.Counted > maxVersion/1000 {
			continue
		}
		c := &expiryCount{counted: time.Duration(s.Counted) * time.Millisecond}
		c.stored = c.counted
		if s.Shown != nil && *s.Shown >= warnAfter.Milliseconds() && *s.Shown <= s.Counted {
			shown := time.Duration(*s.Shown) * time.Millisecond
			c.shown = &shown
		}
		e.counts[id] = c
	}
	e.roster(r)
	return e
}

// roster is for a roster the primary signed or took: a count starts for each member newly
// unrecorded in it, and ends for the others.
func (e *expiry) roster(r *Roster) {
	counts := map[string]*expiryCount{}
	if r.moved() {
		for _, id := range r.unrecorded() {
			c := e.counts[id]
			if c == nil {
				c, e.changed = &expiryCount{}, true
			}
			counts[id] = c
		}
	}
	e.changed = e.changed || len(counts) != len(e.counts)
	e.counts = counts
}

// heard is for anything that came from the relay at now, on the monotonic clock, while this node
// was the primary, registered, on a moved roster, and waiting for no answer.
func (e *expiry) heard(now time.Duration) {
	for _, c := range e.counts {
		if c.heard != nil {
			if gap := now - *c.heard; gap > 0 && gap <= heardGap {
				c.counted += gap
			}
		}
		c.heard = &now
	}
}

// paused is for when one of those is no longer so: the time until the relay is next heard is not
// counted.
func (e *expiry) paused() {
	for _, c := range e.counts {
		c.heard = nil
	}
}

// shown is the application's word that a person has seen the warning about id. The first time
// stands.
func (e *expiry) shown(id string) {
	if c := e.counts[id]; c != nil && c.shown == nil && c.counted >= warnAfter {
		at := c.counted
		c.shown, e.changed = &at, true
	}
}

// review is what is due after any of the above. enrolled are the members whose enrolment is
// taken, and not yet in a roster.
func (e *expiry) review(refusals *enrolRefusals, enrolled []string) expiryDue {
	var due expiryDue
	store := e.changed
	for _, id := range slices.Sorted(maps.Keys(e.counts)) {
		c := e.counts[id]
		store = store || c.counted-c.stored >= storeEvery
		if c.counted < warnAfter || slices.Contains(enrolled, id) {
			continue
		}
		seen := c.counted
		if c.shown != nil {
			seen = *c.shown
		}
		left := max(expireAfter, seen+shownBefore) - c.counted
		// Nothing is signed for a count that stands still, a primary's that waits for answers
		// among them.
		if left <= 0 && c.heard != nil {
			due.expired = append(due.expired, id)
		} else if c.warned == nil || c.counted-*c.warned >= day {
			left = max(0, left)
			at := c.counted
			c.warned = &at
			due.warnings = append(due.warnings, expiryWarning{id: id, left: left, days: int((left + day - 1) / day), refused: refusals.last(id)})
		}
	}
	if !store {
		return due
	}
	e.changed, due.store = false, map[string]storedCount{}
	for id, c := range e.counts {
		s := storedCount{Counted: c.counted.Milliseconds()}
		if c.shown != nil {
			at := c.shown.Milliseconds()
			s.Shown = &at
		}
		due.store[id], c.stored = s, c.counted
	}
	return due
}
