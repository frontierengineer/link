package relay

import (
	"encoding/json"

	"github.com/gobwas/ws"

	"github.com/frontierengineer/link/relay/internal/link"
)

// Telling a member why it is closed (section 13.8). A close code proves nothing, so a node whose
// register had a key is sent, before the close, what does prove it. Everything about these two
// messages (what is in them, and who is sent them) is in this file.

// farewell is a message written just before a close frame, as it goes on the wire; nil for none.
// It is only read, so one may go to many connections.
type farewell []byte

func newFarewell(v any) farewell { return frameWire(ws.OpText, marshal(v)) }

type rosterMsg struct {
	Type   string          `json:"type"`
	Roster json.RawMessage `json:"roster"`
}

// removedFarewell goes before 4008: the effective roster, if the relay holds it in full. The relay
// cannot tell a member revoked from one that resigned or expired, and does not try: each is a
// member the roster no longer lists.
func removedFarewell(effective *link.Roster) farewell {
	if effective.Raw == nil {
		return nil
	}
	return newFarewell(rosterMsg{Type: "roster", Roster: effective.Raw})
}

type replacedMsg struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Ts        uint64 `json:"ts"`
	Sig       string `json:"sig"`
	SigPq     string `json:"sigPq"`
}

// replacedFarewell goes before 4005: what the register that replaces the connection was signed
// over, and both its signatures, which only a holder of the node's seed can have made. nil when
// that register had no sigPq.
func replacedFarewell(by *registration) farewell {
	if by.sigPq == nil {
		return nil
	}
	return newFarewell(replacedMsg{
		Type: "replaced", Challenge: link.B64u.EncodeToString(by.challenge[:]), Ts: by.ts,
		Sig: link.B64u.EncodeToString(by.sig), SigPq: link.B64u.EncodeToString(by.sigPq),
	})
}

// closeTelling closes c, dropping what is queued for it, and sends f first if c's register had a
// key. A node without one, an older client, is closed as it always was.
func (c *conn) closeTelling(code int, reason string, f farewell) {
	if !c.hasKey {
		f = nil
	}
	c.closeAfter(code, reason, false, f)
}
