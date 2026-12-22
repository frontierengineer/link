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
	// Gone are members revoked, or that resigned, during the wait: an answer that stands.
	Gone []string `json:"gone"`
}

func (a returnAnswers) clone() returnAnswers {
	a.Added, a.Removed, a.Gone = maps.Clone(a.Added), maps.Clone(a.Removed), slices.Clone(a.Gone)
	return a
}

// primaryReturn is a wait: what is to be settled before anything is signed.
type primaryReturn struct {
	anchor, stored *Roster
	self           string // the primary itself, about which nothing is asked
	answers        returnAnswers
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
	s := returnStart{lapsed: given, above: versionToPass(stored)}
	if stored == nil || stored.Problem() != nil || stored.Network != anchor.Network || stored.Version <= anchor.Version ||
		stored.validMoved() && stored.networkKeyPq() == anchor.networkKeyPq() {
		return s, nil
	}
	w := &primaryReturn{anchor: anchor, stored: stored, self: self, answers: returnAnswers{
		Version: stored.Version, Added: map[string]bool{}, Removed: map[string]bool{}, Gone: []string{},
	}}
	if given != nil && given.Version == stored.Version {
		s.lapsed = nil
		// Each is taken by the same rules as when it was given.
		var err error
		for _, id := range given.Gone {
			if w, err = w.leave(id); err != nil {
				return returnStart{}, err
			}
		}
		for _, q := range w.open() {
			var yes, ok bool
			switch q.kind {
			case questionAdded:
				yes, ok = given.Added[q.member.ID]
			case questionRemoved:
				yes, ok = given.Removed[q.member.ID]
			case questionRelay:
				if ok = given.Relay != nil; ok {
					yes = *given.Relay
				}
			}
			if !ok {
				continue
			}
			if w, err = w.answer(q, yes); err != nil {
				return returnStart{}, err
			}
		}
	}
	s.waiting = w
	return s, nil
}

func (w *primaryReturn) questions() []returnQuestion {
	var out []returnQuestion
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

// answer takes an answer. One that takes the roster past its limit is refused, roster-full, and
// the question stands.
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

// leave takes a revocation asked of the primary while it waits as the answer for that id.
func (w *primaryReturn) leave(id string) (*primaryReturn, error) {
	if id == w.self {
		return nil, invalidError("the primary does not remove itself")
	}
	if w.anchor.member(id) == nil && w.stored.member(id) == nil {
		return nil, invalidError(id + " is not a member")
	}
	if slices.Contains(w.answers.Gone, id) {
		return w, nil
	}
	next := *w
	next.answers = w.answers.clone()
	next.answers.Gone = append(next.answers.Gone, id)
	return &next, nil
}

// resign takes a resign that came inside from's own session as the answer for that id; nil when it
// is not taken.
func (w *primaryReturn) resign(from string, body []byte) *primaryReturn {
	if !w.sessionWith(from) || !w.anchor.resignHolds(from, body) {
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
	return signAs(s, w.anchor, w.soFar(), "", versionToPass(w.stored), now)
}

// settledBy reports whether a roster that arrives settles the questions: another holder of the
// network seed signed it.
func (w *primaryReturn) settledBy(r *Roster) bool {
	return r.validMoved() && r.Network == w.anchor.Network && r.networkKeyPq() == w.anchor.networkKeyPq() &&
		r.Version > w.anchor.Version && r.Version > w.stored.Version
}
