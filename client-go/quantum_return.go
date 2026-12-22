package link

import (
	"maps"
	"slices"
)

// A primary's return (section 13.6): its anchor, and beside it a roster an old build stored that
// is newer and not to be believed. What differs is asked of a person, and one roster is signed
// when every question is answered. Pure functions; no connection uses them yet, and nothing here
// is exported.

type questionKind string

const (
	questionAdded   questionKind = "added"   // the stored roster lists a member the anchor does not
	questionRemoved questionKind = "removed" // the anchor lists a member the stored roster does not
	questionRelay   questionKind = "relay"   // the stored roster names another relay
)

// returnQuestion is one difference: was this done by a person?
type returnQuestion struct {
	kind   questionKind
	member RosterMember // added, removed
	relay  string       // relay
}

func (q returnQuestion) same(o returnQuestion) bool {
	return q.kind == o.kind && q.member.ID == o.member.ID
}

// returnAnswers are the answers given so far, in JSON: the application stores them beside the
// anchor.
type returnAnswers struct {
	Version int64           `json:"version"` // of the stored roster they are about
	Added   map[string]bool `json:"added"`
	Removed map[string]bool `json:"removed"`
	Relay   *bool           `json:"relay,omitempty"`
	// Gone are members revoked, or that resigned, during the wait: these stand, whatever is
	// compared.
	Gone []string `json:"gone"`
}

func (a returnAnswers) clone() returnAnswers {
	a.Added, a.Removed, a.Gone = maps.Clone(a.Added), maps.Clone(a.Removed), slices.Clone(a.Gone)
	return a
}

// primaryReturn is a wait: what is to be settled before anything is signed.
type primaryReturn struct {
	anchor, stored *Roster
	// self is this node: started with the network seed, so the primary, whoever the anchor names.
	// Nothing is asked about it.
	self    string
	answers returnAnswers
}

// returnStart is what a primary that starts on its anchor makes of the roster stored beside it.
type returnStart struct {
	waiting *primaryReturn // nil when the stored roster asks nothing
	lapsed  *returnAnswers // answers about another stored roster: they count for nothing
	above   int64          // the version the next roster must pass, besides the anchor's
}

func beginReturn(anchor, stored *Roster, self string, given *returnAnswers) (returnStart, error) {
	if !anchor.validMoved() {
		return returnStart{}, invalidError("the anchor is not a valid moved roster")
	}
	s := returnStart{lapsed: given, above: versionToPass(stored, anchor.Version)}
	if stored == nil || stored.Problem() != nil || stored.Network != anchor.Network || stored.Version <= anchor.Version ||
		stored.validMoved() && stored.networkKeyPq() == anchor.networkKeyPq() {
		return s, nil
	}
	answers := returnAnswers{Version: stored.Version}
	if given != nil && given.Version == stored.Version {
		s.lapsed, answers = nil, *given
	}
	w, err := compareReturn(anchor, stored, self, answers)
	if err != nil {
		return returnStart{}, err
	}
	s.waiting = w
	return s, nil
}

// compareReturn is the comparison with answers given before, at an earlier start or beside an
// older anchor. One about a difference that is gone falls away; gone never does. They are weighed
// once, all together: if they no longer fit, the additions among them are open again.
func compareReturn(anchor, stored *Roster, self string, given returnAnswers) (*primaryReturn, error) {
	w := &primaryReturn{anchor: anchor, stored: stored, self: self, answers: returnAnswers{
		Version: given.Version, Added: map[string]bool{}, Removed: map[string]bool{}, Gone: []string{},
	}}
	for _, id := range given.Gone {
		if id != self && !slices.Contains(w.answers.Gone, id) {
			w.answers.Gone = append(w.answers.Gone, id)
		}
	}
	for _, q := range w.questions() {
		if slices.Contains(w.answers.Gone, q.member.ID) {
			continue
		}
		switch q.kind {
		case questionAdded:
			if yes, ok := given.Added[q.member.ID]; ok {
				w.answers.Added[q.member.ID] = yes
			}
		case questionRemoved:
			if yes, ok := given.Removed[q.member.ID]; ok {
				w.answers.Removed[q.member.ID] = yes
			}
		case questionRelay:
			w.answers.Relay = given.Relay
		}
	}
	size, err := w.soFar().fullSize()
	if err == nil && size > MaxRosterBytes {
		maps.DeleteFunc(w.answers.Added, func(_ string, yes bool) bool { return yes })
		size, err = w.soFar().fullSize()
	}
	if err != nil {
		return nil, invalidError(err.Error())
	}
	if size > MaxRosterBytes && w.answers.Relay != nil && *w.answers.Relay {
		// Beside a newer anchor with more members a long relay URL may not fit either.
		w.answers.Relay = nil
	}
	return w, nil
}

func (w *primaryReturn) questions() []returnQuestion {
	var out []returnQuestion
	// Beside an anchor as new as itself the stored roster asks nothing: only its number is passed.
	if w.stored.Version <= w.anchor.Version {
		return out
	}
	for _, m := range w.stored.Members {
		if m.ID != w.self && w.anchor.member(m.ID) == nil {
			out = append(out, returnQuestion{kind: questionAdded, member: plainEntry(m)})
		}
	}
	for _, m := range w.anchor.Members {
		if m.ID != w.self && w.stored.member(m.ID) == nil {
			out = append(out, returnQuestion{kind: questionRemoved, member: plainEntry(m)})
		}
	}
	// A placed network is never unplaced (section 3.2), so a stored roster without a relay asks
	// nothing.
	if w.stored.Relay != "" && w.stored.Relay != w.anchor.Relay {
		out = append(out, returnQuestion{kind: questionRelay, relay: w.stored.Relay})
	}
	return out
}

// open are the questions no answer is given to yet.
func (w *primaryReturn) open() []returnQuestion {
	return slices.DeleteFunc(w.questions(), func(q returnQuestion) bool {
		if q.kind == questionRelay {
			return w.answers.Relay != nil
		}
		answers := w.answers.Added
		if q.kind == questionRemoved {
			answers = w.answers.Removed
		}
		_, ok := answers[q.member.ID]
		return ok || slices.Contains(w.answers.Gone, q.member.ID)
	})
}

// soFar is the anchor with the members and relay the answers so far give; a member whose removal
// is not confirmed counts.
func (w *primaryReturn) soFar() *Roster {
	r := w.anchor.Clone()
	r.Members = slices.DeleteFunc(r.Members, func(m RosterMember) bool {
		return slices.Contains(w.answers.Gone, m.ID) || w.answers.Removed[m.ID]
	})
	for _, m := range w.stored.Members {
		if w.answers.Added[m.ID] && !slices.Contains(w.answers.Gone, m.ID) && w.anchor.member(m.ID) == nil {
			r.Members = append(r.Members, plainEntry(m)) // without any pq it carried: it enrols
		}
	}
	sortMembers(r.Members)
	if w.answers.Relay != nil && *w.answers.Relay {
		r.Relay = w.stored.Relay
	}
	return r
}

// answer takes an answer, or takes one anew. One that takes the roster past its limit is refused,
// roster-full, and not kept: an addition may fit once a removal is confirmed.
func (w *primaryReturn) answer(q returnQuestion, yes bool) (*primaryReturn, error) {
	if !slices.ContainsFunc(w.questions(), q.same) {
		return nil, invalidError("nothing of the kind is asked")
	}
	if q.kind != questionRelay && slices.Contains(w.answers.Gone, q.member.ID) {
		return nil, invalidError(q.member.ID + " is revoked or has resigned already")
	}
	next := *w
	next.answers = w.answers.clone()
	switch q.kind {
	case questionAdded:
		next.answers.Added[q.member.ID] = yes
	case questionRemoved:
		next.answers.Removed[q.member.ID] = yes
	case questionRelay:
		next.answers.Relay = &yes
	}
	before, err := w.soFar().fullSize()
	if err != nil {
		return nil, invalidError(err.Error())
	}
	size, err := next.soFar().fullSize()
	if err != nil {
		return nil, invalidError(err.Error())
	}
	if size > MaxRosterBytes && size > before {
		return nil, rosterFullError(size)
	}
	return &next, nil
}

// leave takes a revocation asked of the primary while it waits: at once, and as the answer if one
// is asked for about that id.
func (w *primaryReturn) leave(id string) (*primaryReturn, error) {
	if slices.Contains(w.answers.Gone, id) {
		return w, nil
	}
	if id == w.self {
		return nil, invalidError("the primary does not remove itself")
	}
	if w.anchor.member(id) == nil && w.stored.member(id) == nil {
		return nil, invalidError(id + " is not a member")
	}
	next := *w
	next.answers = w.answers.clone()
	next.answers.Gone = append(next.answers.Gone, id)
	// In place of any answer given about it before.
	delete(next.answers.Added, id)
	delete(next.answers.Removed, id)
	return &next, nil
}

// resign takes a resign that came inside from's own session; nil when it is not taken. It leaves
// every open question open, for sessions are held only with ids that both rosters list.
func (w *primaryReturn) resign(from string, body []byte) *primaryReturn {
	if from == w.self || !w.sessionWith(from) || !w.anchor.resignHolds(from, body) {
		return nil
	}
	next, err := w.leave(from)
	if err != nil {
		return nil
	}
	return next
}

// sessionWith reports whether the primary holds sessions with id while it waits.
func (w *primaryReturn) sessionWith(id string) bool {
	return w.anchor.member(id) != nil && w.stored.member(id) != nil && !slices.Contains(w.answers.Gone, id)
}

// settle is the one roster that settles it, or nil while a question is open.
func (w *primaryReturn) settle(s *quantumSigner, now int64) (*Roster, error) {
	if len(w.open()) > 0 {
		return nil, nil
	}
	if s.identity.ID() != w.self {
		return nil, invalidError("this node is not the primary")
	}
	if err := s.check(w.anchor); err != nil {
		return nil, err
	}
	return signAs(s, w.anchor, w.soFar(), "", versionToPass(w.stored, w.anchor.Version), now)
}

// arrivalOutcome is what a roster that arrives during the wait does (13.6).
type arrivalOutcome string

const (
	// Not a valid moved roster of this network's keys, or not newer than the anchor.
	arrivalNotBelieved arrivalOutcome = "not-believed"
	// It settles the questions, and is the anchor and the roster now.
	arrivalSettles arrivalOutcome = "settles"
	// It is the anchor from now on, and that alone. With no question left open, settle signs.
	arrivalNewAnchor arrivalOutcome = "new-anchor"
	// This node is the primary no more. It signs nothing, and hands what is left to its application.
	arrivalPrimaryNoMore arrivalOutcome = "primary-no-more"
)

type returnArrival struct {
	outcome arrivalOutcome
	waiting *primaryReturn // new-anchor
	// settles: the members revoked or resigned in the wait that the roster lists. The next one is
	// without them, and signed at once: if there are any, or, by a node about to claim, whose claim
	// it is, if the roster names another primary.
	remove []string
	// primary-no-more: the questions left open, and all who were revoked or resigned.
	open []returnQuestion
	gone []string
}

func (w *primaryReturn) arrives(r *Roster) (returnArrival, error) {
	if !r.validMoved() || r.Network != w.anchor.Network || r.networkKeyPq() != w.anchor.networkKeyPq() || r.Version <= w.anchor.Version {
		return returnArrival{outcome: arrivalNotBelieved}, nil
	}
	// A node about to claim (section 3.1) goes on under another primary, as long as it is a member.
	if r.Primary != w.self && (w.anchor.Primary == w.self || r.member(w.self) == nil) {
		return returnArrival{outcome: arrivalPrimaryNoMore, open: w.open(), gone: slices.Clone(w.answers.Gone)}, nil
	}
	// One of exactly the stored version, forged or not, leaves nothing to ask, but the next roster is
	// signed above that number at once: it is the anchor, and settle signs.
	version := w.stored.Version
	if r.Version > version || r.Version < version && countsAsForged(version, w.anchor.Version) {
		still := slices.DeleteFunc(slices.Clone(w.answers.Gone), func(id string) bool { return r.member(id) == nil })
		return returnArrival{outcome: arrivalSettles, remove: still}, nil
	}
	next, err := compareReturn(r, w.stored, w.self, w.answers)
	if err != nil {
		return returnArrival{}, err
	}
	return returnArrival{outcome: arrivalNewAnchor, waiting: next}, nil
}
