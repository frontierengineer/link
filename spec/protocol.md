# Link protocol, version 1

Link is a private network for one install. Every member holds one outbound WebSocket to a relay
and exchanges end-to-end encrypted messages with other members of its network. The relay routes
by member id and never sees content.

This document is the wire specification. Every implementation (the Go relay, the TypeScript
client, and any later client) must follow it exactly and pass the vectors in `spec/vectors/`.

Section 13 says how Link is made safe from a quantum computer. It is not built yet: sections 1 to
12 are what every implementation does today, and are not safe from one.

Notation: `||` is concatenation. `u32be(x)`, `u64be(x)` are big-endian unsigned integers.
`lenStr(s)` is `u32be(byte length of the UTF-8 encoding) || UTF-8 bytes`. `b64u` is base64url
without padding. `b32` is RFC 4648 base32, lowercase, without padding.

## 1. Primitives

| Use | Primitive |
|---|---|
| Identity and signatures | Ed25519 (RFC 8032), verified as below |
| Session key agreement | X25519 |
| Sessions | `Noise_IK_25519_ChaChaPoly_SHA256`, Noise revision 34 |
| Pairing | SPAKE2, RFC 9382, ciphersuite P256-SHA256-HKDF-HMAC |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Hash | SHA-256 |
| Pairing transport | ChaCha20-Poly1305 (RFC 8439) |
| Canonical JSON for signing | JSON Canonicalization Scheme, RFC 8785 (JCS) |

**Ed25519 verification.** A signature `R || S` by public key `A` over message `M` is valid
exactly when all of these hold, and every implementation checks exactly these:

- `A` and `R` are canonical encodings: the encoded `y` is below `p = 2^255 - 19`, and the sign
  bit is not set when `x = 0` (the points with `y = 1` and `y = p - 1`);
- neither `A` nor `R` is one of the eight points of small order;
- `S < L`, the order of the prime subgroup;
- the equation is cofactorless: `[S]B = R + [k]A`, with `k = SHA-512(R || A || M) mod L`.

No other check is made: in particular no subgroup check, so a key or `R` of mixed order (a
point of the prime subgroup plus one of small order) is valid whenever the cofactorless
equation holds, as one vector shows.

Implementations disagree out of the box (on non-canonical and small-order keys, and on the
cofactored against the cofactorless equation), and every implementation must accept exactly
the same signatures, or members holding the same roster can disagree about whether it is valid.
Lax keys are worse: under a small-order key, anyone can forge a signature on any message (`R` the
identity, `S = 0`). `spec/vectors/relay.json` holds a vector for each of these rules
(section 12).

**JSON.** Every JSON document of the protocol (control messages, rosters, the `roster` and
`resign` session messages, sealed pairing messages) is I-JSON, RFC 7493: UTF-8, one value with
nothing after it but whitespace, no member name twice in one object, no lone surrogate in a
string or a name, escaped (`"\ud800"`) or not, and every number finite as an IEEE 754 double
(`1e309` overflows to infinity and is refused). At most 32 arrays and objects are open at once
(a roster needs three). Member names match exactly, case included: `"Type"` is not `type`. A
receiver refuses a document that breaks any of this, whatever a lenient parser would make of it
(keeping the last of two names, turning a lone surrogate into U+FFFD, matching names without
regard to case, reading `1e309` as infinity): the relay closes the connection `4000`, a member
ignores the document. A field this document gives as an integer (`version`, `issuedAt`, `ts`) is
written as a non-negative integer literal: digits only, with no sign, fraction or exponent. `12`
and `0` are integers; `12.0`, `1.2e1` and `-0` are not, and make the document invalid as a wrong
type would. `spec/vectors/relay.json` holds such documents as text (section 12).

## 2. Keys and ids

- Each node has a 32-byte **seed** from a secure random source. It never leaves the node.
- `ed25519Seed = HKDF-SHA256(ikm = seed, salt = empty, info = "frontier-link/1/ed25519", L = 32)`;
  the Ed25519 keypair is derived from it as RFC 8032 specifies.
- `x25519Private = HKDF-SHA256(ikm = seed, salt = empty, info = "frontier-link/1/x25519", L = 32)`,
  clamped as X25519 requires.
- **Node id** = `b32(SHA-256(ed25519Public)[0..16])`: 26 characters.
- Each network has its own 32-byte **network seed**, from a secure random source, minted once
  when the network is created, apart from every node's seed. Its custody is the application's
  (section 3.1): Link never stores, sends or deletes it.
- `networkEd25519Seed = HKDF-SHA256(ikm = network seed, salt = empty, info = "frontier-link/1/network", L = 32)`;
  the **network key**, an Ed25519 keypair, is derived from it as RFC 8032 specifies.
- **Network id** = `b32(SHA-256(networkKeyPublic)[0..16])`, derived from the network key as a
  node id is from a node's key. It never changes, whichever node is primary.
- Public keys in JSON are `b64u` of the raw 32 bytes.

## 3. The roster

```json
{
  "network": "<network id>",
  "version": 12,
  "issuedAt": 1790000000000,
  "relay": "wss://frontierengineer.link/v1",
  "networkKey": "<b64u>",
  "primary": "<node id>",
  "members": [
    { "id": "<node id>", "ed25519": "<b64u>", "x25519": "<b64u>" }
  ],
  "signature": "<b64u>"
}
```

- `version` is a positive integer that increases with every change. `issuedAt` is Unix
  milliseconds. Both are non-negative integer literals (section 1) of at most 2^53 − 1.
- A roster's JCS encoding (with its signature) is at most **65000 bytes**, about 440 members,
  so that it always fits in one session message. A primary refuses to add a member beyond that,
  and a roster over the limit is invalid everywhere.
- `networkKey` is the network key's public half (section 2).
- `relay` is the URL of the relay the network's members dial (section 3.2 says which URLs), or
  `""`: the network is not placed yet (section 3.2). Validity asks only that it is a string.
- `members` is sorted by `id`, each id once.
- `primary` is the node id of the **primary**, the member that holds the network seed; it must
  be the `id` of one of `members`. It has nothing to do with `network`.
- A roster or a member entry may carry other fields: they are signed like the rest and
  otherwise ignored. An application that sorts its members into categories keeps them in its
  own data, by node id.
- **Signature** = Ed25519 by the network key over
  `UTF-8("frontier-link/1/roster") || JCS(roster with the "signature" member removed)`.
- **Valid** when: the signature verifies against `networkKey`; `network` equals the id derived
  from `networkKey`; every member's `id` is derived from its `ed25519`; `primary` is a member's
  `id`; the rules above hold.
- A member **accepts** a roster only if it is valid, `networkKey` equals the key the member
  pinned at pairing, and `version` is greater than the version it holds.

### 3.1 The network seed and the primary

Being primary is a trait of one member, the one the roster names primary, and of its relay
connection: nothing more. A node keeps its own seed, its node id and its connection when it
becomes primary or stops being one, and nobody is disconnected when the primary changes.

- **Creating a network.** A node mints a network seed, derives the network key and id, and signs
  version 1 listing itself as `primary`, alongside any other members its application names (by
  default none). Its `relay` is the relay's URL, or `""` for a network not placed yet (section
  3.2).
- **Custody.** The application that runs a node keeps the network seed and gives it to the node
  it wants to be the primary. Link never stores, sends or deletes it: no message of this
  protocol carries it. Whoever holds the seed can make its node the primary, so keeping it to one
  node is the application's.
- **Signing.** Only a node holding the network seed signs a roster, and only while the roster it
  holds names it primary.
- **Becoming the primary.** A node started with the network seed whose roster names another
  member primary claims it once registered: it signs the next roster with itself as `primary`,
  nothing else changed (the former primary is an ordinary member of it), and publishes it
  as any change (sections 4.2 and 8). It is the primary from then on. It claims only when it
  starts: a node whose roster later names another member primary stops being the primary in
  place (it closes its codes and ends its pairing channels, section 5.3) and signs nothing more,
  whatever seed it holds.
- **The relay** follows the roster: the primary is whichever member its roster names primary,
  and when a newer roster names another, the relay demotes the former primary's connection in
  place (section 4.2).

### 3.2 Placing a network

A network can be made before it has a relay: on a machine that is offline, or that cannot reach
the relay directory yet. It is placed on a relay the first time its primary can reach the
directory, and its members connect from then on. There is no mode: the same node, on the same
code path, makes the network, places it and connects.

- **Unplaced.** A roster whose `relay` is `""` is valid, and its network is **not placed**. No
  member dials it: a node is started on an unplaced roster only when it is given a relay URL apart
  from the roster, and otherwise refuses to start, at once, as a caller error (`invalid`), never
  as a connection that fails or retries. A pairing link from a primary so started names the relay
  it dials.
- **Placing.** A network is placed by the next roster version that changes `relay` alone, from
  `""` to a relay URL: `version` one more, `issuedAt` the later of now and the previous one,
  every other field (`members`, `primary`, fields this document does not define) as it was, and
  signed by the network key. Placing needs the roster and the network seed, nothing else: no
  identity and no connection. A client refuses (`invalid`) to place a roster that is placed
  already, at a URL that is not a relay URL, or with a seed that does not derive `networkKey`.
- **A relay URL**, for placing, begins `ws://` or `wss://` in lower case, followed at once by a
  host (the text before the next `/`, `?` or `#` is not empty), and parses as a URL (the WHATWG
  URL Standard): `wss://eu.frontierengineer.link/v1` and `ws://127.0.0.1:8080/v1` are;
  `https://eu.frontierengineer.link/v1`, `wss:///v1`, `ws:/eu.frontierengineer.link` and
  `WSS://eu.frontierengineer.link/v1` are not.
- **Once placed**, a network is not placed again, and no roster sets its `relay` back to `""`.
  Moving a network to another relay is as before: close code `4009` and the client looking the
  network up again (section 11).
- **At the relay** a placed roster is an ordinary newer version: presented at registration or
  pushed, it replaces the version the relay holds (section 4.2). The relay reads `relay` as a
  string and nothing more, so it neither knows nor minds whether a network is placed.
- Choosing the relay (a directory timed from the client, and the network's shard, which derives
  from the network id) is the client's, before it places: an unplaced roster already has its
  network id.

## 4. Connecting to the relay

WebSocket over TLS, path `/v1`. Text frames carry control messages, one JSON object each with a
`type`, at most 131072 bytes (128 KiB; a roster, at most 65000 bytes, travels inside some of
them). Larger ones close the connection `4000`, as does one that is not I-JSON (section 1); a
node ignores such a message from the relay. Binary frames carry routed frames (section 6).

### 4.1 Registration

1. Relay → node: `{"type":"hello","version":1,"challenge":"<b64u 32 bytes>","features":["control","shaping"]}`

   `features` lists optional behaviours the relay supports; a node ignores names it does not
   know, and treats a missing `features` as empty. `control`: the relay accepts routed frames of
   type `0x08` (section 6). `shaping`: the relay tells its members the rate their network is
   shaped at with `shaping` messages (section 9).
2. Node → relay:
   ```json
   {"type":"register","network":"<id>","node":"<id>","ed25519":"<b64u>",
    "ts":1790000000000,"sig":"<b64u>","roster":{ ... }}
   ```
   `sig` = Ed25519 by the node over
   `lenStr("frontier-link/1/register") || lenStr(network) || lenStr(node) || challenge (32 raw bytes) || u64be(ts) || lenStr(origin)`,
   where `origin` is the lowercased `host[:port]` of the URL the node dialled, with the port
   omitted when it is `80` or `443`, whatever the scheme. The relay builds its side the same way
   from `LINK_ORIGIN` or the request's `Host`. (A relay behind a TLS terminator cannot tell the
   scheme, so both ports are dropped on both sides.)
3. The relay checks, in this order, and closes with the given code on the first failure:
   1. the message's shape (`4000`);
   2. `node` equals the id derived from `ed25519` (`4007`);
   3. the signature, rebuilt with the relay's own origin and the challenge it sent (`4007`);
   4. `|now - ts| <= 300000` (`4007`);
   5. the roster is valid and its `network` equals `network` (`4008`);
   6. the **effective roster** is the newer of the presented roster and the newest the relay
      holds for the network. A presented roster newer than the relay's replaces it (it is signed
      with the network key, so any member may deliver it);
   7. `node` is a member of the effective roster (`4008`).
4. Relay → node: `{"type":"registered","node":"<id>","rosterVersion":12}`, followed at once by
   `shaping` (section 9) from a relay that lists that feature. When the relay held a
   newer roster than the node presented, it adds `"roster":{ ... }` with that newer roster, and
   the node applies the acceptance rules of section 3, before it counts itself registered. A
   member that was offline while the roster changed is therefore brought up to date at
   registration, and is closed `4008` only if the newest roster no longer lists it. A node that
   accepts a `roster` here that does not list it enters the terminal `revoked` state at once
   (section 8): it never counts itself registered, and does not reconnect. A relay that keeps
   only a compact record of its newest roster (section 9) sends a higher `rosterVersion`
   without `roster`; the node then learns the roster from the primary or from its peers
   (section 7.1).

A node must send nothing but `register` (or `pair`) before `registered`, and must send it within
30 seconds of `hello`; otherwise the relay closes `4000`. A connection that has not registered
(a pairing newcomer's included) may send at most 16 WebSocket frames, control frames included;
the 17th closes it `4000`. Malformed ids, or keys and signatures of
the wrong length, are shape errors (`4000`). Per-IP limits are checked before signatures; over
the limit, the relay answers `rate_limited` and closes `4002`. Membership is checked before a
network the relay does not know is created, so a non-member never uses up an IP address's
allowance of new networks. A second registration for the same node replaces the first
connection, which is closed `4005`.

When a presented roster has the same version as the relay's but different contents, the relay's
copy wins and nothing is sent back.

### 4.2 Rosters at the relay

- The relay keeps, in memory, the newest valid roster per network. The network's **primary**,
  for the relay, is the member that roster names primary; its connection is the **primary
  connection**, and every other is a member connection.
- The primary pushes every new roster: `{"type":"roster","roster":{ ... }}`. The relay accepts it
  from any member of the network, if valid and newer: it is signed with the network key, so
  whoever delivers it, a holder of the network seed signed it (a node claiming the primary is
  not yet the relay's primary when it pushes, section 3.1). It then closes `4008` every
  connection of that network whose node is no longer a member. There is no acknowledgement. An
  invalid or older roster is answered with error `bad_request`, and an equal version is ignored.
- **A new primary.** When the roster the relay adopts, at a push or at a registration, names another
  member primary, the relay demotes the former primary's connection in place: it MUST NOT close
  or disconnect it, and no close code is used. That connection stays registered as an ordinary
  member connection, and the node goes on sending and receiving as before. The relay ends every
  pairing channel of the demoted connection as when a primary leaves (section 5.2: `pairEnd` to
  both sides, the newcomer closed `1000`), answers that node's `usage` asks `forbidden` from
  then on, and treats the new primary's connection, if it is connected, as the primary
  connection at once.
- After registration, an unknown control message type is answered `bad_request` and the
  connection stays open. A node sending a frame of type `0x04` or an unknown type is closed
  `4000`.
- The relay's roster is a cache: it forgets a network's roster once it has had no connected
  member for `LINK_NETWORK_TTL` (default 7 days), or sooner to stay within
  `LINK_IDLE_ROSTERS_BYTES`, first cutting it to a compact record (section 9). Members do not
  depend on it for revocation (section 8).

### 4.3 Usage

Usage is request-only: the relay never pushes these figures. What a member needs to know at
once, whether its network is slowed and the rate it is shaped at, the relay pushes as `shaping`
(section 9), so no one polls usage for it.

- The primary may send `{"type":"usage","id":"<request id>"}`. The relay answers:
  ```json
  {"type":"usage","id":"<request id>",
   "network":{"bytesHour":0,"connections":3,
              "limits":{"rateBps":1048576,"quotaBytesHour":0,"trickleBps":16384},
              "quotaUsed":0.0,"slowed":false}}
  ```
  `bytesHour` is what the network was charged (section 9) over the last hour, in five-minute
  steps. `connections` counts its connected members. A `quotaBytesHour` of `0` means no quota,
  and `quotaUsed` is then `0`. Each member counts its own traffic; the relay keeps no
  per-member figures.
- Asks are limited per network: one every 10 seconds, with no burst. An ask within 10 seconds
  of the last one the relay took is refused at once, not queued:
  `{"type":"error","code":"rate_limited","id":"<request id>"}`. The limit is what keeps anyone
  from hammering the relay; an ask within it is answered at once (section 9), however busy the
  network.
- A `usage` request from a node that is not the primary (section 4.2) is answered
  `{"type":"error","code":"forbidden","id":"<request id>"}`.
- Asks, answers and refusals are charged to the network like any other traffic (section 9).

### 4.4 Errors

Non-fatal problems are answered `{"type":"error","code":"<code>","message":"<text>"}`, with `id`
when answering a request. Codes: `forbidden`, `bad_request`, `unreachable`, `rate_limited`.

## 5. Pairing

### 5.1 Codes

- A pairing code is 8 characters from Crockford's base32 alphabet
  (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), displayed as `XXXX-XXXX`. The hyphen is not part of the
  code; input is upper-cased, and `I`/`L` read as `1`, `O` as `0`.
- Each code has a **code id**: 8 bytes, `b64u` in links and JSON. A primary holds at most one
  **default code**, whose id is 8 zero bytes (`AAAAAAAAAAA`): opening a default code closes the
  default code open before it, which admits nobody from then on. Every other code's id is 8
  random bytes, never 8 zero bytes, and any number of them may be open beside the default code.
  A newcomer that holds a code and no id is pairing with the default code. An id is public: it
  says which open code a newcomer holds, so that the primary builds its SPAKE2 messages from that
  code, and is never derived from the code, which would let anyone who sees it try every code
  offline.
- A code lives 15 minutes and admits one node.
- Five failed confirmations burn the code. A slot is reserved when an attempt starts; a failed
  confirmation keeps it; a timeout or a dropped connection refunds it.
- **Pairing parameters.** What a newcomer needs is the string
  `v=1&n=<network id>&c=<code>&i=<code id b64u>&r=<relay URL>`, with no `i` for the default
  code: parameters separated by `&`, each `name=value`, every value percent-encoded as
  ECMAScript's `encodeURIComponent` does (its UTF-8 bytes, all but `A-Z a-z 0-9 - _ . ! ~ * ' ( )`
  as `%XX` in upper-case hex). `c` carries the code without the hyphen. A writer writes them in
  this order, leaves `i` out for the default code, and refuses a relay that is not a relay URL
  (section 3.2). A reader takes them in any order, skips empty parts, ignores names it does not
  know, accepts the code in its displayed form or any spelling the first item allows, reads a
  missing `i` as the default code's id, and refuses (`invalid`): a part without `=`; a
  name given twice; a value whose percent-encoding is malformed or does not decode to UTF-8 (`+`
  stays `+`, not a space); a missing or empty `v`, `n`, `c` or `r`; an empty `i`; a `v` other
  than `1`; an `n` that is not a network id, a `c` that is not a code, an `i` that is not 8
  bytes; an `r` that is not a relay URL.
- **Wrappings.** Link defines the pairing parameters, not a scheme. An application carries them
  as it likes, and each form it uses is one wrapping of them, read by taking the parameters back
  out. The clients write and read one, the **pairing link**
  `frontier://pair?<pairing parameters>`. Another is an https URL's fragment,
  `https://<host>/#<pairing parameters>`, which a browser never sends to the host.
- A malformed pairing message (an invalid point, a wrong length, a P5 that will not open) counts
  as a failed confirmation.

### 5.2 Finding the primary

1. The newcomer connects to the relay, receives `hello`, and sends
   `{"type":"pair","network":"<id>","code":"<code id b64u>"}` instead of `register`.
2. If the network's primary (section 4.2) is not connected, the relay answers
   `{"type":"error","code":"unreachable"}` and closes `1000`.
3. Otherwise the relay picks a random 16-byte **channel id**, sends
   `{"type":"pairing","channel":"<b64u>"}` to the newcomer, and
   `{"type":"pairing","channel":"<b64u>","code":"<code id b64u>"}` to the primary.
4. From then on, binary frames of type `pair` (section 6) between them carry the channel id in
   the peer field, and the relay forwards them. The relay ends the channel (and closes the
   newcomer's connection `1000`) when either side sends `{"type":"pairEnd","channel":"<b64u>"}`,
   when the newcomer disconnects, or after 60 seconds. In every case the relay sends `pairEnd`
   to whichever side is still connected, so the primary learns that a newcomer left mid-pairing
   and can refund its guess slot.
5. Pairing attempts are limited per IP address (section 9). Anyone holding a code id (the
   relay, an observer of a `ws://` connection, or whoever has the link) can deny pairing on
   that code without burning it, by opening channels on it and holding all five attempts in
   flight until each times out. This is accepted: the code id travels with the code, so it
   cannot be kept from those who see the code travel, and the relay can stop any pairing
   anyway by not forwarding it. The primary opens a new code.
6. The primary refuses a `pairing` it cannot serve with `pairEnd`, and a relay can stream
   such `pairing`s, so neither answers nor events are one per message:
   - for a code it issued (now closed, expired, used or out of attempts, remembered for the
     last 1024 codes closed; the default code's id counts as issued once a default code has been
     opened, and is refused as closed while none is open), a `pairEnd` for the first refusal on each pairing channel, and
     for repeats on that channel at most once a second per code and channel; an event for its
     application at most once a second per code and reason. These are kept apart from the
     budget below, and the repeats are counted per channel, not per code, so that neither
     made-up ids nor anyone else holding the code id can use up the answer an honest newcomer
     with a mistyped or expired code is owed (it would otherwise wait out the relay's 60
     seconds);
   - for a code id it never issued, which only a relay can make up, a `pairEnd` within one
     budget of 32 a second with a burst of 64, and never an event.
7. Setting up a pairing channel costs the primary a SPAKE2 setup, and a `pairEnd` refunds the
   attempt it reserved (section 5.1), so the five attempts do not bound how often a relay (or a
   holder of the link) can set channels up and end them. Each open code therefore has a budget
   of channel setups, 4 a second with a burst of 8; a `pairing` beyond it is refused as for a
   code out of attempts (item 6), with the same reason code, but any text that goes with it says
   to try again: the code is not spent, and an honest newcomer caught by it can retry. A channel
   that ends without a failed attempt (the newcomer left, the relay or the primary timed it out,
   the primary's connection dropped, the newcomer is already a member) tells the application at
   most once a second per code and reason, as a refusal does. Failed attempts are bounded by the
   five already, and each is told.

### 5.3 The exchange

SPAKE2 exactly as RFC 9382 with ciphersuite P256-SHA256-HKDF-HMAC, with these parameters:

```
w     = HKDF-SHA256(ikm = UTF-8(code without hyphen, upper-case), salt = empty,
                    info = "frontier-link/1/spake2/w", L = 40), read big-endian, mod n.  w = 0 is refused.
A     = newcomer (uses M);  B = primary (uses N)
idA   = "frontier-link/1/newcomer"     idB = "frontier-link/1/primary"
pA, pB: uncompressed SEC1 points (65 bytes). x, y from 48 random bytes, mod n.
TT    = as RFC 9382: L(idA) idA L(idB) idB L(pA) pA L(pB) pB L(K) K L(w) w   (L = u64 little-endian length; w as 32 bytes big-endian)
hash  = SHA-256(TT);  Ke = hash[0..16];  Ka = hash[16..32]
KcA || KcB = HKDF-SHA256(ikm = Ka, salt = empty, info = "ConfirmationKeys" || codeId (8 raw bytes), L = 32)
cA    = HMAC-SHA256(KcA, TT);   cB = HMAC-SHA256(KcB, TT)
```

Messages, each the body of one `pair` frame:

| # | Direction | Body |
|---|---|---|
| P1 | newcomer → primary | `pA` (65 bytes) |
| P2 | primary → newcomer | `pB` (65 bytes) |
| P3 | newcomer → primary | `cA` (32 bytes) |
| P4 | primary → newcomer | `cB` (32 bytes), sent only after `cA` verifies (constant-time compare) |
| P5 | newcomer → primary | sealed `{"ed25519":"<b64u>","x25519":"<b64u>"}` |
| P6 | primary → newcomer | sealed `{"roster":{ ... }}`: the new roster, already including the newcomer |

Sealing for P5 and P6:

```
okm = HKDF-SHA256(ikm = Ke, salt = hash, info = "frontier-link/1/pair-transport", L = 64)
newcomer → primary key = okm[0..32];  primary → newcomer key = okm[32..64]
ChaCha20-Poly1305, nonce = 4 zero bytes || u64le(counter), counter starting at 0 per direction,
empty associated data. Plaintext is UTF-8 JSON.
```

After P6 the primary burns the code, pushes the new roster to the relay and its members (all but
the newcomer, which holds it already from P6 and is not yet connected as a member, so a push to
it would only fail and be tried again, section 8), and sends `pairEnd`. It tells its
application the new member's node id and the code id that admitted it: an application that
labels its members does so by the code it opened for each. The newcomer pins
`networkKey` from the roster, checks it lists itself, and reconnects to register as a member.

A primary that stops being one (section 3.1) closes every code it opened and ends every pairing
channel it holds; the relay ends them too.

### 5.4 Admission by public key

- A primary MAY add a member whose public keys reached it over a channel it already trusts
  instead of a pairing code: a process on the primary's own machine is the case it serves,
  where the operating system's account is the trust boundary and no relay need be reachable.
- The newcomer makes its own seed, as for pairing, and hands over only `ed25519` and
  `x25519`. The primary derives the id from `ed25519` (section 2), refuses a node already on
  the roster, and publishes the next roster with the member added, as after pairing: signed,
  pushed to the relay and to every member, each push tried again until it goes (section 8).
  It needs no relay connection; the pushes go once one is reached.
- The result is exactly a pairing's: one roster member and the network's signature over the
  roster. The newcomer is handed that roster over the same trusted channel and connects as a
  member with it. Nothing on the wire changes; a relay cannot tell an admitted member from a
  paired one.

## 6. Routed frames

Every binary WebSocket frame:

```
offset 0   1 byte    version = 1
offset 1   1 byte    type
offset 2   16 bytes  peer
offset 18  ...       body
```

`peer` is a raw 16-byte node id (the bytes before `b32`). On a frame a node sends, it names the
recipient; the relay replaces it with the sender's id before delivery. For `pair` frames it is
the channel id, unchanged.

| Type | Name | Body |
|---|---|---|
| `0x01` | handshake-init | `u32be(sender index) || Noise message 1` |
| `0x02` | handshake-resp | `u32be(sender index) || u32be(receiver index) || Noise message 2` |
| `0x03` | data | `u32be(receiver index) || ciphertext` |
| `0x04` | unreachable | empty; relay → sender: the named peer is not connected |
| `0x05` | refused | `u8(reason)`; a member will not talk to the sender. Reason `1`: not on my roster |
| `0x06` | pair | a pairing message (section 5.3) |
| `0x07` | reset | `u32be(index)`; member → member: I hold no session with this receiver index |
| `0x08` | control | as `0x03`; a session message other than `message` (section 7.3) |

- The maximum binary frame is 1 MiB (1048576 bytes) including the header. Larger frames close
  the connection `4000`.
- The relay forwards `0x01`–`0x03`, `0x05`, `0x07` and `0x08` only between registered members of
  the same network, and answers `0x04` when the peer is not connected. It never parses bodies.
- **Control.** A node may send a session message other than `message` (credit,
  roster-request, roster, resign) as `0x08` instead of `0x03`, only to a relay whose `hello`
  lists `control`. The body is exactly that of `0x03`: the same session, the same nonce
  sequence. The relay delivers it as `0x03`, so a receiver never sees `0x08` and needs no new
  behaviour; the type only lets the relay keep such frames ahead of shaping (section 9). A
  relay without `control` closes `4000` on `0x08`.
- A pairing newcomer's `pair` frames are at most 1024 bytes each; a larger one closes it `4000`.

## 7. Sessions

### 7.1 Handshake

`Noise_IK_25519_ChaChaPoly_SHA256`. The initiator takes the responder's static key from the
roster.

- Prologue: `UTF-8("frontier-link/1/session") || UTF-8(network id)`.
- Message 1 payload: `u64be(roster version the sender holds) || u64be(stamp)`, 16 bytes.
  Message 2 payload: `u64be(roster version the sender holds)`, 8 bytes.
- **Stamps.** `stamp` is milliseconds since the Unix epoch, greater than every stamp this node
  has sent before, to any peer, since it started: `stamp = max(wall clock now, last stamp + 1)`.
  The last stamp is kept in memory only; after a restart a node's stamps come from its wall
  clock alone. The stamp is the one use of the wall clock in a handshake, so that it outlasts a
  restart.
  Let `W` be 10 minutes. The relay refuses a registration whose `ts` is more than 5 minutes from
  its own clock (section 4.1), so any two registered members' clocks are within 10 minutes of
  each other: `W` covers every honest difference, slow or fast.
  The responder keeps, per member id, the stamp of the last init it accepted from it. When an id
  leaves the roster its stamp is kept, among the last 1024 ids to leave, and restored if the id
  is admitted again, so inits from before a revocation stay refused exactly, whatever the clocks
  say. An init must be stamped after the greater of that stamp (if any) and `F = S - W`, where
  `S` is the later of the responder's start and the moment the id joined its roster, taken on
  the monotonic clock and read as wall time when used (`wall now - (monotonic now - instant)`),
  so a correction of the wall clock after it does not move `F`. `F` is what refuses old
  recordings after a responder restarts, when no stamp is stored; with a stamp kept across a
  removal, it still refuses an init recorded but never delivered before the removal once the
  re-admission is more than `W` after it. A registered member is never refused by `F`: its clock
  is at most `W` behind. The responder also refuses an init stamped more than `W` ahead of its
  own wall clock, and stores nothing for it. A refused init is dropped unanswered, counts as a
  failed init (section 7.4), and changes nothing (no session, no stamp, and its version is
  ignored). An init that passes the key check and is accepted stores its stamp as it is; nothing
  else changes the stored stamp. The table outlives every session with a member: it changes only
  as above, never when sessions end or go idle, or a replay of a member's last init would be
  accepted again. A message 1 whose payload is not 16 bytes is malformed, a failed init too.
  This closes IK's replay gap: message 1 has no replay protection of its own, so before stamps a
  relay or a `ws://` observer that recorded one genuine init could send it again at will, to
  evict a live session, cost the responder a full handshake, or draw a roster push. What
  remains, and is accepted:
  - after a responder restarts, an init recorded in the `W` (10 minutes) before the restart can
    be replayed, each at most once and in ascending order: the table is not persisted, and `F`
    bounds how far back it reaches;
  - an initiator whose clock runs more than `W` ahead of a responder's is refused, visibly, for
    as long as it does (the relay refuses its registration then anyway), and accepted again as
    soon as its clock is right: nothing it sent while ahead was stored;
  - an initiator whose clock steps back below a stamp a responder stored for it (corrected, or a
    different device restored from the same seed) is refused by that responder until its clock
    passes that stamp again, for at most `W` when the stamp was within `W` of the responder's
    clock. A browser member restarts on every page load, which by itself costs nothing: its
    stamps come from its wall clock again, still ahead of every stamp it sent before.
- **Indices.** Each side picks a random non-zero 32-bit index for the session and sends it as
  `sender index`. A data frame names the **receiver's** index, so a receiver can tell sessions
  apart during rekeying.
- The responder looks up the initiator's static key (learned from message 1) on its current
  roster, and requires that entry to be the member the relay named as the frame's sender. Either
  check failing: it answers `refused` with reason `1` and drops the handshake. The initiator
  likewise checks the responder's key when it reads message 2.
- **Rosters spread member to member.** If a payload shows the peer holds a newer roster, the
  side that is behind asks that peer for it (`roster-request`, section 7.3; the primary when it
  cannot open a session to the peer). If it shows the peer is behind, and the peer is on this
  side's roster, this side sends the peer its roster. A roster is accepted only under section
  3's rules, signed by the pinned network key, so it may come from any member.
- Handshake timeout: 10 seconds per message.

### 7.2 Transport

- After the handshake, each direction uses its Noise CipherState: ChaCha20-Poly1305 with the
  64-bit counter nonce, never transmitted. Frames for one pair arrive in order, so a frame that
  fails to decrypt ends the session; the next send starts a new one.
- A Noise message is at most 65535 bytes, so one transport plaintext is at most 65519 bytes.
  A receiver checks this before decrypting: a data frame whose ciphertext is longer ends the
  session, as a frame that fails to decrypt does.
- **Unknown sessions.** A data frame naming a receiver index the receiver does not hold is
  answered with `reset` (within the rates of section 7.4). The sender drops that session, and
  its next send starts a new handshake.
  The message in that frame is lost.
- **What the relay can do to sessions.** The relay cannot read, forge or alter a session
  message, but it routes every frame, so it can drop, delay or replay frames and forge `reset`,
  `refused` and `unreachable` naming any peer. Each of these ends sessions or the handshakes
  behind them, and the next send starts again. This is inherent in routing through it and
  accepted: it denies service, as a relay that stops forwarding does anyway, and never yields
  content, keys or membership. The rates of section 7.4 keep it from turning such frames into
  unbounded work.
- **Delivery is at most once.** `send` completing means the message was handed to the relay.
  Applications that need confirmation build it on top. A client ends all its sessions when its
  own relay connection drops.
- **Rekeying:** the initiator starts a new handshake after 10 minutes or 2^32 messages in either
  direction, whichever comes first. A responder treats a session older than 10 minutes and 30
  seconds as expired, and answers `reset`, except while a message is still crossing it, which
  always completes first. Both sides keep the previous session's keys for 30
  seconds, for frames already in flight, and longer while a message is still crossing it: a
  message is never split across two sessions.
- **Idle:** a session with no frame in either direction for 10 minutes is forgotten.

### 7.3 Session messages

Each decrypted plaintext starts with a type byte:

| Type | Name | Rest |
|---|---|---|
| `0x01` | message | `u8(flags) || bytes`. Flag bit 0 set: more fragments follow. |
| `0x02` | credit | `u32be(bytes)`: the receiver allows this many more message bytes |
| `0x03` | roster-request | empty |
| `0x04` | roster | UTF-8 JSON roster |
| `0x05` | resign | UTF-8 JSON `{"node":"<id>","ts":1790000000000,"sig":"<b64u>"}`, sent to the primary |

- **Messages** larger than one fragment (65517 bytes of `bytes`) are split, joined by the
  receiver, and delivered to the application whole and in order. Maximum message size: 64 MiB.
  A fragment with flag bit 0 set carries at least one byte. A session message that breaks the
  table (an empty fragment saying more follow, a `credit` not of 4 bytes, an unknown type) ends
  the session; so does a message over 64 MiB.
- **Credit (flow control).**
  - Every session starts with **1 MiB** of credit in each direction. A sender may only send
    message bytes (the `bytes` of `message` plaintexts) up to the credit it holds, and waits
    otherwise.
  - The receiver enforces it. Per session it counts the credit it has granted (the initial
    1 MiB and every `credit` it sent) less the message bytes received; a peer that sends message
    bytes beyond that ends the session. Credit still on its way only leaves the sender holding
    less than the receiver counts, never more.
  - The receiver returns credit with `credit` messages: for complete messages as its application
    takes them, and for fragments of a message still arriving while the application has
    nothing waiting, so a message larger than the window cannot deadlock.
  - Credit is returned in batches: at once when 65536 bytes or more are owed, and otherwise
    no later than 250 ms after credit began to be owed. One `credit` message per received
    message would make credits a large share of all frames.
  - A receiver that wants a larger window (a client setting) simply grants extra credit at any
    time. Nothing is negotiated.
  - Credit and reassembly belong to one session.
- **Per-peer bounds.** Whatever a peer does, a receiver keeps for it, over all its sessions with
  that peer: at most `2 × 64 MiB + 4 × window` message bytes in reassembly or waiting for the
  application (`window`: the credit this receiver grants each session, 1 MiB by default); at
  most 65536 whole messages waiting for the application; at most 8 sessions. A fragment that
  would take the peer past either message bound ends its session, and the message is lost
  (delivery is at most once); a ninth session ends the oldest that is not current. An honest
  sender stays within them: credit is returned for fragments only while nothing waits on that
  session, so at most one whole message waits on a session while the next arrives on the
  session a rekey made, and a reassembly buffer never holds more than its message's bytes.
- **Reassembly memory.** These bounds count payload bytes, so an implementation must also keep
  the memory reassembly takes in proportion to them, however the message was cut. A peer may
  send one-byte fragments, and storing each as its own buffer or list entry multiplies the
  bounds by that per-fragment overhead, many times over; joining fragments into one buffer as
  they arrive keeps it within twice the payload.
- **Rosters.** Any member answers `roster-request` with the newest roster it holds, within the
  rates of section 7.4. A member that receives a `roster` applies the acceptance rules of
  section 3.
- **Resigning.** `sig` = Ed25519 by the member over
  `lenStr("frontier-link/1/resign") || lenStr(network) || lenStr(node) || u64be(ts)`. The primary
  accepts it only from that member's own session and with `ts` within 5 minutes of its clock,
  then publishes a roster without the member. Neither the primary nor a node started with the
  network seed resigns.

### 7.4 Rates

What a peer (or a relay forging frames, which it can) gets a member to do in return is bounded,
so that small frames cannot buy large or costly answers. Every budget belongs to one id: a peer
that floods spends only its own, and can never use up what another peer is owed. A budget
shared between peers would let one starve the others (a single bucket for all resets let one
member's flood cost another peer the resets it was owed; one bucket for all ids off the roster
let forged ids drop a newly added member's handshakes). A limit over many ids together exists
only as a backstop on memory or work that a relay forging ids could otherwise reach; members
never share a rate budget.

- **Rosters to a peer.** A member sends one peer its roster, whether answering a
  `roster-request` or pushing it because a handshake showed the peer behind (section 7.1), at
  most once per 250 ms; offers within that interval are coalesced into one at its end. A roster
  can be 65000 bytes; the routed frame asking for it is 39. A push needs no request at all: a
  peer that sends handshakes showing an old roster version draws one each time, so pushes are
  coalesced like answers. (A replayed init no longer can: its stamp refuses it, section 7.1.)
- **One roster in flight.** A member does not queue a roster to a peer while one at least as
  new is still waiting, unsent, in its connection's send buffer: that one already says as much.
  This holds for every roster sent, answered, pushed or published.
- **Resets.** A `reset` for one peer and receiver index goes out at most once per second, and to
  one peer at most 32 a second with a burst of 64. Resets to ids off the roster also draw on a
  ceiling for all of them together, 128 a second with a burst of 256, which only forged ids
  reach. A frame beyond that is dropped unanswered.
- **Handshakes.** A responder does the Diffie-Hellman work of a `handshake-init` from one roster
  member at most 16 times a second with a burst of 32. An id off its roster gets its own budget
  of 4 a second with a burst of 8, and its own reset budget; budgets are kept for the 256 most
  recently seen such ids, the least recently seen forgotten first. Beyond those, inits from all
  ids off the roster together are processed at most 128 a second with a burst of 256: a
  ceiling on work, which only a relay forging ids can reach, since a member always arrives
  under its own id. An init beyond a budget is dropped unanswered; its sender times out and
  retries (section 7.1).
- **Failed inits.** A relay can label inits built on its own key with a roster member's id, and
  a member can send inits under its own id with a bogus static key, so per-member init budgets
  alone leave the Diffie-Hellman work of failures to anyone who wants it. Each member id
  therefore also has a failure budget, 2 a second with a burst of 4, apart from its init budget.
  An init labelled with that id fails when it does not read, when its static key is not that
  member's, when it is on the member's key but its payload is not the 16 bytes of section 7.1
  (malformed), or when its stamp is not later than the last accepted (a replay); each failure
  spends the budget, and while it is spent that id's inits are dropped before any Diffie-Hellman
  work. An init on another key is answered `refused`; the other failures are dropped unanswered.
  The version a failed init claims is ignored: it says nothing about the member named, so it
  triggers neither a roster push nor a `roster-request` to that member (a forged one could
  otherwise steer full rosters at any member). The budget is per id, never shared: a shared one
  (tried, and proven exploitable) let a few members sending bad inits under their own ids block
  every honest member's handshakes. Per id, a member sending bad inits starves only itself, a
  relay forging an id silences only that id (which it can do anyway by not forwarding its
  frames), and the work all failures cause stays within the roster's size times 2 a second.
- **Ids off the roster.** An id off the roster may be one a roster the member has not seen lists
  (a newcomer, say). Two things hint at that: any init from an id off the roster that a budget
  drops, whatever it carries (its version is never read), and an init from such an id that is
  read and refused, if the version it carries is newer than the member's. On a hint the member
  asks the primary for its roster, then waits before the next: 1 second at first, doubled after
  each hint that brought no newer roster, up to 5 minutes, and back to 1 second once a newer
  roster arrives. A relay can provoke hints on every node at once, and each answer is a full
  roster from the primary, so a fixed once a second would cost the primary as many rosters a
  second as there are members. A hint that comes within the wait is deferred, not dropped: one
  request goes when the wait ends, however many hints came, so a node at the longest wait still
  learns of a newer roster (one that revokes someone, say) within it. No other init prompts that
  request, and a failed init labelled with a member's id never does.
- **Reconnecting.** Budgets carry across relay connections and refill only with time, from
  their last use: a relay that forces reconnects gains no budget by it. An offer coalesced for
  the end of an interval is dropped with the old connection, but when the last roster went to
  each peer is kept.

Every rate, interval and timeout of this section and of sections 5.2, 7.2 and 11 is measured on
a monotonic clock, one that never goes back. The wall clock serves only for times that are
signed or shown (`ts`, `issuedAt`, a code's expiry as displayed): a wall clock stepped back (by
NTP, or a restored virtual machine) would otherwise strand a budget, or hold back a roster
offer, for as long as the step, and budgets now carry across reconnects, so nothing else would
reset them.

The rates are token buckets: a burst's worth to begin with, refilled at the rate. They are
maxima: an implementation may answer, push or process less (a separate budget for `refused`
answers, say), never more. A peer must not rely on any answer a rate may drop; each has a
timeout or a retry behind it. The same holds for the limits of sections 5.2 and 11.

## 8. Revocation

- The primary publishes a roster without the member, pushes it to the relay (section 4.2) and to
  every member. A push to a member that fails (the member unreachable, the primary's own
  connection down) is tried again after 1 second, doubling to at most 10 minutes, until it goes,
  the member leaves the roster, or a newer roster replaces it (which is then pushed in its
  stead). Without that, a member with no traffic of its own would keep the old roster, still
  trusting the revoked member, until its next handshake.
- Members drop sessions with peers no longer on the roster, and refuse their handshakes. A
  member that was offline learns the new roster from the relay at registration, or from the
  first up-to-date member it meets (section 7.1), so revocation reaches it with the primary
  offline and whatever the relay remembers: members enforce it themselves, and the relay is not
  trusted to.
- A network whose seed is lost cannot change its roster again: there is no second key that
  could sign one, by design, since any such key could also admit or revoke. The way back is a
  new network, with every node paired again. A new primary (section 3.1) uses the one seed; it
  never makes a second.
- A client whose registration is closed `4008`, or that accepts a roster no longer listing it
  (in `registered`, from the primary or from a peer), enters a terminal `revoked` state and
  stops retrying. It is never `registered` (connected) after that, not even for the
  `registered` message that carried the roster.

## 9. Relay limits and flow control

All limits apply per network unless stated, slow traffic rather than closing, and are settings.
A self-hosted relay defaults every limit to off; the values below are the public relay's.

| Setting | Meaning | Public default |
|---|---|---|
| `LINK_RATE_BPS` | bytes per second charged to a network | 1048576 |
| `LINK_QUOTA_BYTES_HOUR` | quota over the last hour (0 = none) | set per deployment |
| `LINK_TRICKLE_BPS` | rate once the quota is spent | 16384 |
| `LINK_QUEUE_BYTES` | bytes held in the relay for one recipient before its senders pause | 0 |
| `LINK_SLOW_PEER_SEC` | a recipient that drains nothing this long with a full queue is closed `4006` | 30 |
| `LINK_IP_REGISTER_PER_MIN` | registrations per IP address | 60 |
| `LINK_IP_PAIR_PER_MIN` | pairing attempts per IP address | 60 |
| `LINK_IP_NETWORKS_PER_HOUR` | new networks first seen from one IP address | 10 |
| `LINK_IP_PENDING` | connections from one IP address not registered yet (pairing newcomers included) | 16 |
| `LINK_IP_CONNECTIONS` | connections from one IP address in all | 1024 |
| `LINK_NETWORK_TTL` | forget an idle network's roster after | 168h |
| `LINK_IDLE_ROSTERS_BYTES` | memory for the rosters of networks nobody is connected to; beyond it, room is made at the address holding the most | 1073741824 |
| `LINK_ORIGIN` | the origin used to check signatures (else the request's Host) | — |
| `LINK_TRUST_PROXY` | the number of proxies in front of the relay (`true` = 1, `false` = 0) | 0 |
| `LINK_ADDR` | listen address | `:8080` |

- **Charging.** Every frame a registered member sends the relay (routed frames, the primary's
  `pair` frames included, control messages, WebSocket pings and pongs) and every answer the
  relay sends it in return (`error`, `usage`, `unreachable`) is charged to the member's network,
  by its size on the wire (the WebSocket frame, header included), whether or not it reaches a
  recipient. The rate and the quota both count charged bytes. A pairing newcomer, which has no
  network yet, is not charged; its frames are limited instead (sections 4.1 and 6).
- **Shaping.** When a network is over its rate, the relay holds back the connection that
  sends next: it reads the header of its next data frame and does not read that frame's body,
  or anything behind it, until the network's bucket allows (one second of burst). A network
  over its quota is shaped at `LINK_TRICKLE_BPS`. Frames are never dropped. The **rate in
  force** is `LINK_RATE_BPS` (`0`: none), or `LINK_TRICKLE_BPS` once the quota is spent.
- **The shaping notice.** `{"type":"shaping","rateBps":16384,"slowed":true}`: `rateBps` is the
  rate in force, `0` for none; `slowed` is whether the trickle rate is in force (as `usage`
  says). The relay sends it to a member right after `registered`, and to every connected member
  of the network as soon as either value changes: the charge that spends the quota, the
  trickle lifting (the last hour's charges below the quota again, which the relay looks for
  at least once a second while a network is slowed, with or without traffic), and a reload of
  the limits (`LINK_LIMITS_FILE`) that changes them. Notices go out in the order the changes
  happened. A notice is not charged. A member keeps to it (section 11), and a node ignores
  fields it does not know.
- **Grace.** When the quota is spent, the trickle is announced at once, but the relay goes on
  shaping the network at `LINK_RATE_BPS` (or not at all, without one) for one second more:
  what members had handed their connections before the notice reached them is read then,
  rather than at the trickle rate in front of their control. A grace begins only when the
  network becomes slowed, which its hour's window allows at most once per five-minute step,
  and at a reload; every byte is charged as ever.
- **Control ahead of shaping.** Text control messages, WebSocket pings and pongs, and routed
  frames of types `0x01`, `0x02`, `0x05`, `0x06`, `0x07` and `0x08`, each sent as one
  unfragmented WebSocket frame, are read at once while the sending member's own control budget
  allows: 4096 bytes per second, with 131072 bytes of burst. Beyond the budget, and for any
  fragmented message, control waits like data. It is charged like data either way. The budget is
  each member's, never the network's: one budget for the network let one member spend it and
  hold back every other member's handshakes and control. It belongs to the member, kept by node
  id across its connections, so reconnecting buys no fresh burst. A ceiling for the whole
  network bounds them all together, and is tied to the rate in force: 64 members' budgets
  (262144 bytes per second), but never more than half the network's rate, and half the trickle
  rate once its quota is spent; its burst is four members' bursts, or a second of the ceiling if
  more, up to 64 members'. Control read ahead is charged but not held back, so a ceiling above
  the rate in force would let members, each within its own budget, carry ordinary traffic past
  the network's rate or quota in `0x08` frames. At half of it, control read ahead moves no more
  than half the rate in force over time, beyond its burst (512 KiB, or a second of the ceiling
  if more): a one-off allowance that then refills at half the rate. No one member's burst
  empties the ceiling. This lets control past held data only when it is the next frame on its
  connection: one stream is read in order, so data a member has already sent, in its socket
  and the relay's, is read at the rate in force before anything behind it. A member therefore
  keeps its data in its own queue and paces it to the rate in force (section 11).
- **The relay's own messages first.** What the relay writes to a member goes in two lanes. The
  relay's own messages (`hello`, `registered`, `shaping`, `error`, `usage` and, on a pairing
  channel, `pairing`, `pairEnd` and the `pair` frames it forwards) are written ahead of the
  routed frames queued for that member, and WebSocket pings and pongs ahead of both. Each lane
  keeps its order, so routed frames stay in order and a channel's `pairing`, `pair` frames and
  `pairEnd` stay in theirs; `unreachable` goes with routed frames; a frame begun is finished
  first. The relay also keeps what its kernel holds unsent for a connection small (64 KiB,
  through `TCP_NOTSENT_LOWAT` where the system has it), so an answer waits behind at most
  that, the frame being written and what is in flight, never behind the routed frames queued
  for a member, whatever `LINK_QUEUE_BYTES` lets the relay hold.
- **Back-pressure.** A sender that hands a frame to a recipient whose queue in the relay (both
  lanes) then holds more than `LINK_QUEUE_BYTES` (0: anything at all) stops being read until
  that queue drains. With the default, each sender has at most one frame waiting for a
  recipient, the relay holds no other buffer, and everything else is TCP's own flow control:
  the relay stops reading, and the sender's kernel stops sending. A connection's own answers
  (`error`, `usage`, `unreachable`) pause its reading beyond 65536 bytes queued.
- **Liveness.** The relay sends a WebSocket ping every 30 seconds and drops a connection that
  has not answered by the next one. A connection the relay is currently pausing is exempt, since
  its answer may be stuck behind frames held back. A node's own pings are answered with one pong
  for the latest ping.
- **Slowed** means the trickle rate is in effect. A quota without a trickle rate is reported but
  never slows.
- **Connections per address.** An upgrade that would take an address over `LINK_IP_PENDING` or
  `LINK_IP_CONNECTIONS` is answered HTTP 429 before any WebSocket exists. The client backs off
  and retries as after any failed connection.
- **Idle networks.** The relay's roster is a cache of what the primary signed: forgetting it is
  what a restart does, and the next member to register brings it back. It is kept while anyone
  of the network is connected, and after that for `LINK_NETWORK_TTL`, within
  `LINK_IDLE_ROSTERS_BYTES`. While kept, it closes revoked members at registration and brings
  members that were offline up to date, even with the primary offline. An idle network counts
  against the address of the last member connected to it. Over the budget, room is made at the
  address holding the most: its longest idle roster is cut to a compact record (version and
  member ids, enough to go on refusing members it does not list, but not to hand the roster
  out), and a record is forgotten only once all that address's full rosters are cut. A node
  that creates networks to fill memory therefore evicts its own first. A member presenting the
  version a record was cut from restores the full roster.
- **Addresses.** Per-IP limits count IPv6 addresses by their /64 prefix. With
  `LINK_TRUST_PROXY` set to n, the client address is the n-th `X-Forwarded-For` entry counted
  from the right (the one the outermost trusted proxy added), never one the client wrote.
- With `LINK_QUEUE_BYTES` at 0, a recipient's queue counts as full for the slow-peer rule as
  soon as anything is waiting for it.

## 10. Close codes

| Code | Meaning |
|---|---|
| `1000` | normal (pairing finished, or nothing to pair with) |
| `1001` | relay shutting down |
| `4000` | bad request: malformed, oversized or out of order |
| `4002` | rate limited |
| `4005` | replaced by a newer connection for the same node |
| `4006` | slow peer |
| `4007` | registration failed: bad signature, stale time or wrong key |
| `4008` | not a member: not on the roster, revoked or resigned |
| `4009` | moved: the network now lives on another relay node; look it up again |

## 11. Client behaviour

- Reconnect after 500 ms, doubling to at most 10 seconds, forever; reset after `registered`.
  Never after `4008` (revoked) or `4005` (replaced): a replaced connection belongs to a copy of
  the identity that is no longer the current one, and it stops rather than fight the new one.
- A send to a peer that answers `unreachable` fails at once with a typed error. Nothing is queued
  for absent peers.
- On `4009`, look the network up again and reconnect. An answer that is not a URL is ignored,
  as no answer is: the node keeps the relay URL it had.
- **Offline.** A node never stops or crashes for want of a network. An unreachable relay
  (connection refused, a name that does not resolve, no route), a relay that goes away, a lookup
  that fails, or a WebSocket that cannot be made is a connection that failed: the node says so
  through its states (`disconnected`, then `connecting` again) and retries as above, and a call
  that needs the relay (a send, a usage ask, a roster sync) fails with its own error. Nothing is
  thrown out of a socket's callbacks or a timer, and no promise is left to reject unhandled. Only
  what its caller gives wrongly at the start (a roster not placed and no relay URL, section 3.2;
  a relay URL that is not a URL) is refused at once, as a caller error.
- **A new primary closes nothing.** A node whose roster stops naming it primary, or starts to,
  keeps its connection and its sessions: it neither closes nor reconnects (section 3.1), and the
  relay closes neither (section 4.2).
- **Relay errors.** `error` messages from the relay reach the application at most 16 a second
  with a burst of 64; the rest are dropped. A relay's messages never raise an event each without
  a bound.
- **Shaping.** A client holds the last `shaping` its relay sent (section 9), as a property an
  application can read at any time, and raises an event when it changes, so an application
  never polls usage to learn its network is slowed. Before any notice, and on a connection to
  a relay whose `hello` does not list `shaping`, it is `rateBps` 0 and not slowed. A notice
  whose `rateBps` is not a non-negative integer, or whose `slowed` is not a boolean, is ignored.
- **Pacing.** A client keeps message fragments in its own queue (section 7.3), and hands each
  to its connection only when that keeps little in its socket in front of whatever follows, so
  that control, which it hands over at once, ahead of queued fragments, arrives within about a
  second however busy the network. With `R` the `rateBps` in force:
  - `R` = 0: fragments go when the socket holds at most 64 KiB, each of at most 65517 bytes but
    never more than the room under the session's window, at least 16384 bytes, and a session
    has at most the larger of 65536 bytes and one and a half times `C` un-credited, `C` the
    credit returned on it over the last second (the larger of the last whole second and the
    one under way).
  - `R` > 0: the socket rule as above, and the connection's fragments, together, go at most at
    `7R/8` bytes a second, each counted at its frame's size (40 bytes more than its message
    bytes), with no burst: a fragment goes no sooner than the last one's size after the last
    one at that pace. A fragment carries at most `F` = max(1024, min(65517, ⌊7R/32⌋)) message
    bytes, a quarter of a second of the pace, and at least min(16384, `F`), and a session has
    at most max(`F`, min(`C`, ⌊R/2⌋)) message bytes un-credited. The eighth of `R` left over is
    for the frames that are not fragments (credit, handshakes, the peer's own) and WebSocket
    headers.
  A member sending alone is then read as fast as it sends, and its control waits behind about
  one fragment. Members sending at once share the rate: each is read at about its share `S`
  and keeps about a second of `S` un-credited, of which a quarter of a second is the credit
  on its way back, so control waits about 0.75 s behind its own data with two to four members
  sending at once; with more, at least one fragment of each is ahead, about `7N/32 − 1/4` s for
  `N` members. A notice that lowers `R` applies at once to what has not yet been handed over;
  what was handed over before it is what the relay's grace reads.
- **Send buffer.** A client holds at most 64 MiB (67108864 bytes) handed to its connection and
  not yet sent. Message fragments wait in the client's own queue (pacing, above), but control
  (handshakes, `credit`, `reset`, rosters, control messages) is handed over at once; a send that
  would pass the bound drops the connection, which reconnects as after any close, rather than
  growing behind a relay that has stopped reading. The bound is set by the largest honest
  burst: a primary publishing a full roster to about 440 members queues some 29 MB at once, and
  must never be cut off for it, with room left for the handshakes and messages around it and a
  slow link. A bound much nearer 29 MB would drop a primary for doing its job.

## 12. Vectors

`spec/vectors/` holds JSON vectors for: key and id derivation, of nodes and of networks (a
network seed, its network key and network id); roster signing and validation (valid and invalid
cases, among them a roster whose primary is not the node that created the network); the registration signature; SPAKE2 (RFC 9382's, plus this
profile's); the Noise IK handshake and first transport messages; frame encoding; session message
encoding; rosters given as text (`rosterTexts` in `relay.json`), whose validity turns on the
bytes themselves: repeated names, `12.0`, `1.2e1`, `-0` and `1e309`, escaped lone surrogates,
nesting; Ed25519 verification (`ed25519` in `relay.json`): small-order, non-canonical and
mixed-order keys and `R`, `S >= L`, and the order-4 forgery; placing a network
(`roster.placing` in `client.json`: an unplaced version 1 made with a second member listed, its
placed version 2, placings at other relay URLs, and placings refused); pairing parameters
(`pairing.params`: built, wrapped as a pairing link and as an https fragment, a non-ASCII relay,
and cases a reader takes or refuses). Every implementation runs all that apply to it.

## 13. Quantum safety

A quantum computer of sufficient size breaks X25519, Ed25519 and P-256: it computes the private
key from the public one. ChaCha20-Poly1305, SHA-256 and HKDF with 256-bit keys stand. This
section says how Link stops resting on the first three alone. It is written to be built from,
and **no client or relay does any of it yet**: until they do, sections 1 to 12 describe what
runs. Where this section and an earlier one differ, this one holds for an implementation of it.

An implementation of this section is called **new** below, one of sections 1 to 12 alone **old**.
An attacker who has such a computer is called a **quantum attacker**. TLS certificates are
classical, so one who is on the way between a member and its relay can also pose as that relay.

The rule throughout is *both, never either*: every key agreement mixes X25519 with ML-KEM-768,
and every identity the roster has recorded (13.3) is proven with the existing key and an ML-DSA-65
key. An attacker must break both. There is no negotiation: nothing a peer or a relay sends, or
fails to send, makes a new member do less than its signed roster asks for. What this does not
protect, the crossing from the old way above all, is in 13.9.

### 13.1 Primitives added

| Use | Primitive | Sizes in bytes |
|---|---|---|
| Key agreement, beside X25519 | ML-KEM-768 (FIPS 203) | encapsulation key 1184, ciphertext 1088, shared secret 32 |
| Signatures, beside Ed25519 | ML-DSA-65 (FIPS 204), pure, not HashML-DSA | public key 1952, signature 3309, key seed 32 |
| Sessions | `Noise_IKpsk2_25519_ChaChaPoly_SHA256`, Noise revision 34 | |
| Pairing | `Noise_NNpsk2_25519_ChaChaPoly_SHA256`, Noise revision 34 | |

- **ML-KEM.** A key pair is made for one handshake, used for one decapsulation and erased,
  whatever the outcome. The side that encapsulates first checks the encapsulation key as FIPS 203
  section 7.2 says (its length, and that every coefficient is below q), and the side that
  decapsulates checks the ciphertext's length (section 7.3). Decapsulation reports no other
  error: a wrong ciphertext yields a wrong secret, and the handshake then fails to decrypt.
- **ML-DSA.** Signing and verifying are FIPS 204 Algorithms 2 and 3 with the context string each
  use below names (ASCII, no terminator). Signing SHOULD be hedged (fresh `rnd`), which FIPS 204
  makes the default; vectors use the deterministic variant (`rnd` of 32 zero bytes). A verifier
  accepts both, since it cannot tell them apart. A key or signature of another length is refused
  before anything else.
- **Both signatures.** Where this section asks for two signatures, a verifier requires both, and in
  this protocol's own messages (sessions, enrolments, registrations, rosters) an error or a refusal
  says only that verification failed, not which of the two. Where 13.8 has a relay check one before
  the other, its answer may show which; that is all. The rule is for these messages alone. It keeps
  no secret: whoever holds a public file signed with both, a build's manifest say, can check each
  signature, and a program that verifies such a file may name the one that failed.
- X25519 still fails on an all-zero result, and Ed25519 is still verified as section 1 says.

New labels begin `frontier-link/2/`. The routed frame version (section 6) and `version` in
`hello` stay `1`, because old relays and clients refuse any other.

### 13.2 Keys and ids

All new long-term keys derive from the seeds that exist, so no member and no network has a new
secret to store, back up or hand over:

- `mldsaSeed = HKDF-SHA256(ikm = seed, salt = empty, info = "frontier-link/2/ml-dsa-65", L = 32)`.
- `networkMldsaSeed = HKDF-SHA256(ikm = network seed, salt = empty, info = "frontier-link/2/network-ml-dsa-65", L = 32)`.
- Each is the seed ξ of FIPS 204's ML-DSA.KeyGen_internal (Algorithm 6) for ML-DSA-65.
- The **pq digest** of an ML-DSA public key is
  `SHA-256(UTF-8("frontier-link/2/pq-key") || public key)`, 32 bytes.

Breaking a member's X25519 or Ed25519 key yields an output of HKDF, or a hash of one, not the
seed, and so says nothing of its ML-DSA key.

**Ids do not change.** A node id is still derived from the Ed25519 key and a network id from the
Ed25519 network key. An id is a name, not a proof: what binds a member's id to its ML-DSA key is
the roster, which lists the key's pq digest in that member's entry and is signed by the network's
two keys (13.3). How a member's key gets there is pairing (13.7), admission (13.8) or, for a
member that was there before, enrolment (13.5).

### 13.3 The roster

A roster gains three fields. They are fields an old implementation does not know, which section 3
already has it ignore while the signature covers them; an old client or relay therefore takes a
new roster for valid, as long as it is handed the whole of it (13.6 has the case where it is not).

```json
{
  "network": "...", "version": 13, "issuedAt": 1790000000000, "relay": "...",
  "networkKey": "<b64u>",
  "networkKeyPq": "<b64u, 1952 bytes: the network's ML-DSA public key>",
  "primary": "<node id>",
  "members": [
    { "id": "<node id>", "ed25519": "<b64u>", "x25519": "<b64u>", "pq": "<b64u, the 32-byte pq digest>" }
  ],
  "signaturePq": "<b64u, 3309 bytes>",
  "signature": "<b64u>"
}
```

- `signaturePq` = ML-DSA by the network's ML-DSA key, context `frontier-link/2/roster`, over
  `JCS(roster with the "signature" and "signaturePq" members removed)`.
- `signature` is exactly section 3's, over the roster without `signature` alone. It is made
  second and covers `signaturePq`.
- A member with a `pq` is **recorded**. One without is **unrecorded**: it was a member before the
  network moved and has not enrolled (13.5). Only a moved roster, next, records anyone: a `pq` in
  an unmoved one means nothing, for a classical key alone vouches for it.
- **Moved.** A roster with `networkKeyPq` is a **moved** roster, and a network whose roster is one
  has moved. A roster with neither `networkKeyPq` nor `signaturePq` is an unmoved one, valid by
  section 3 alone. To a new implementation a moved roster is valid only if it is valid by section
  3 and by the **pq rules**: `networkKeyPq` and `signaturePq` are both there, each of its length;
  `signaturePq` verifies; every `pq` is 32 bytes; and the primary's entry has a `pq`. `signature`
  is verified first, so nobody without a roster the network key signed can cause the second
  verification.
- **The anchor.** A new client keeps the last moved roster it accepted or signed, whole, as a
  value of its own: its **anchor**. Its `networkKeyPq` is the network's second pinned key, beside
  `networkKey`: a newcomer pins it from the roster pairing gives it, a member paired before from
  the first moved roster it accepts, and a node that holds the network seed derives it instead.
  From then on the client accepts only moved rosters with that same `networkKeyPq`. The client's
  API hands the anchor to its application apart from the roster of sections 3 to 8, and the
  application stores it under a name of its own, before the roster is acted on: an old build put
  back for a while writes over the roster it knows and leaves the anchor alone.
- **Starting.** A client given an anchor and a stored roster of the same network starts on the
  newer of the two if the stored one is a valid moved roster with the anchor's `networkKeyPq` (an
  old build may have taken it, whole, while it ran), and that one is its anchor from then on. Any
  other stored roster it does not believe: an old build may have taken it on a classical signature
  alone. A member then starts on the anchor; so does a primary, which has a rule of its own for
  what the stored roster changed (13.6). An anchor of another network is ignored. What a node does
  whose stored roster is not valid, and that has no anchor, is in 13.8. An anchor that is there but
  is not a valid moved roster is damaged: the client does not start, and fails with a caller's
  error (`invalid`) that says so. It never goes on as if it had been given none, for that would
  take it back before the crossing without a word (13.9); an application starts it without one only
  when a person who has been told this says so.
- **Every roster a new primary signs is moved.** Whatever the change (a member added, removed or
  recorded, a claim of the primary), it adds `networkKeyPq`, `signaturePq` and its own `pq` where
  they are absent. It keeps every other `pq` of a moved roster, and leaves out every `pq` an
  unmoved one carries: those members enrol. It does so too when the roster it signs must stay
  unmoved, below. Fields that this document does not define, the roster's own and those of its
  entries, go from a moved roster into the next as they were: they may be a later version's. From
  an unmoved roster it carries none of them, as it carries no `pq`: a classical key alone vouches
  for them, and the first moved roster would put the ML-DSA key's word behind what a forger wrote.
  A new node that is the primary and holds a roster that is not moved, or has not its own `pq`,
  signs the next version for that alone when it starts, and publishes it. That is all there is to
  **moving a network**. There are two exceptions: a network too big to move, below, and placing.
- **Placing** (section 3.2) still changes `relay` alone, since it has no identity to record: a
  moved roster is signed with both keys, an unmoved one with one, and is moved when its primary
  starts. Since nothing else changes, a `pq` in an unmoved roster, or a field this document does
  not define, stays where it is, and still has a classical key's word alone; since it stays, the
  full size of a placed roster, below, counts such a field. A network a new client creates is moved
  from version 1.
- A new primary never changes or removes a `pq` its anchor has: a member whose key must change is
  revoked and paired again. It never adds an unrecorded member, with one exception: a member an old
  build added while it ran in the primary's place, once a person has confirmed it (13.6). It
  removes a member without being asked in one case alone, an unrecorded one that has expired
  (13.5.1).
- **Size.** A valid roster is still at most 65000 bytes, for an old member must accept it, and it
  must fit one session message. What a new primary may add to is less: the limit is on the
  roster's **full size**, its JCS length counted
  - with `networkKeyPq`, `signaturePq` and `signature`, and with a `pq` in every entry, whether or
    not they are there yet;
  - with `version` and `issuedAt` at 16 digits each, and `relay` at its length in bytes as JCS
    writes it, in UTF-8 with its escapes and without the quotes, but no less than 213, whether the
    network is placed or not.

  A new primary adds a member, by pairing, by admission or when it creates the network, only if the
  next roster's full size is at most **65000 bytes**. The limit is a size and not a count, so that
  every implementation applies it alike whatever other fields the roster carries. A roster with no
  field but this document's has a full size of `7367 + max(relay, 213) + 198 × members`, so with a
  relay URL of up to 213 bytes, or none yet, it holds **290 members** (section 3's held about 440
  members). Counting what is not there yet is what makes sure that no later enrolment or version
  number takes the roster over, nor a placing at a URL of up to 213 bytes. A placing at a longer
  one that takes the full size past 65000 bytes is refused, `roster-full`; the network stays
  unplaced, and can be placed at a shorter one. A network already above the limit, below, is placed
  as long as the roster itself stays within 65000. (Full ML-DSA keys in the entries, at 2603
  characters each, would leave room for about 20, which is why an entry carries a digest and the
  key itself travels in the handshake.)
- **Past the limit** the primary refuses as section 3 has it refuse, with the error
  **`roster-full`**: to its application when it asks for a pairing code, an admission or a new
  network, and to a newcomer whose code was opened while there was still room, as 13.7 says.
- **A network already above the limit** (an old primary may have taken it to about 440) cannot move
  until members are removed. Its new primary tells its application so when it starts, `roster-full`
  with how many must go (what the full size of the roster it would sign is over 65000 by, divided by
  198 and rounded up: exact when each entry is 198, as it is without the fields the primary leaves
  out, and the most that must go when a placing keeps a field in place), and signs what it must (a
  revocation, a placing, a claim) unmoved, as section 3 has it, until the first roster whose full
  size fits: that one is moved. Meanwhile nobody can join, nobody enrols, no member is recorded, and
  a new member's proof of who it is rests on classical keys (13.4). The members stay paired, but its
  new members and its old ones cannot open ordinary sessions with each other (13.6). There is no
  other way round: an installation is one person's devices, and none is expected near this size.

### 13.4 Sessions

One new handshake replaces section 7.1's. It is Noise IK with an ephemeral ML-KEM exchange fed in
as Noise's pre-shared key, and an ML-DSA signature on each message. Stamps, indices, roster
versions, transport and session messages are as in section 7, but for what is said here.

```
prologue = lenStr("frontier-link/2/session") || lenStr(network id) || suite (1 byte)
           || initiator (16 raw bytes) || responder (16 raw bytes)
           || u32be(initiator index) || ek
psk      = HKDF-SHA256(ikm = K, salt = empty,
                       info = UTF-8("frontier-link/2/session-psk") || SHA-256(ek || ct), L = 32)
M1       = prologue || noise1
M2       = M1 || u32be(responder index) || ct || noise2
sig1     = ML-DSA by the initiator over M1, context "frontier-link/2/session-init"
sig2     = ML-DSA by the responder over M2, context "frontier-link/2/session-resp"
```

`suite` is `0x02`. `ek` is the initiator's ephemeral encapsulation key, `ct` and `K` the ciphertext
and secret the responder encapsulates to it. `initiator` and `responder` are node ids as raw bytes:
each side puts its own, and for the other the peer its frame names. The Noise payloads are section
7.1's: 16 bytes in message 1 (`u64be(roster version) || u64be(stamp)`), 8 in message 2. But here
the 64 bits that carry the roster version carry two things: the top bit is set when the sender's
roster is moved, and the low 63 are the version (at most 2^53 − 1, so the top bit is free).
Whatever reads the version of a 13.4 handshake, the hints of section 7.4 included, takes the low 63
bits alone. A number above 2^53 − 1 in them is no roster's version, and is read as 2^53 − 1:
whoever claims it gains nothing over claiming that. In JavaScript the bit is masked off while the
value is still a `BigInt`: a `Number` made of all 64 bits has lost it among the rounded ones, and
the version with it. The payloads of a handover session (13.6.1) are section 7.1's own, and never
have the bit set: an old peer would read it as an enormous version.

**handshake-init** (`0x01`), a body of exactly **6562** bytes:

| Offset | Bytes | |
|---|---|---|
| 0 | 4 | `u32be(initiator index)` |
| 4 | 1 | suite, `0x02` |
| 5 | 1184 | `ek` |
| 1189 | 112 | `noise1` (ephemeral 32, sealed static 48, sealed payload 32) |
| 1301 | 1952 | the initiator's ML-DSA public key |
| 3253 | 3309 | `sig1` |

**handshake-resp** (`0x02`), a body of exactly **6414** bytes:

| Offset | Bytes | |
|---|---|---|
| 0 | 4 | `u32be(responder index)` |
| 4 | 4 | `u32be(initiator index)` |
| 8 | 1 | suite, `0x02` |
| 9 | 1088 | `ct` |
| 1097 | 56 | `noise2` (ephemeral 32, sealed payload 24) |
| 1153 | 1952 | the responder's ML-DSA public key |
| 3105 | 3309 | `sig2` |

An old init's body is exactly 116 bytes and an old resp's 64, so length alone tells old from new.
A body of a right length with another suite, or of any other length, is malformed.

**The responder**, on an init, in this order, stopping at the first failure:

1. The length; for a body of 6562 bytes, the suite and the initiator's index, which is not 0
   (section 7.1): an init of index 0 is malformed. A malformed body is dropped unanswered and spends
   no budget: nothing was computed for it. A body of 116 bytes is an old init (13.6), and goes no
   further here.
2. The budgets of section 7.4, the sender's failure budget among them.
3. It reads `noise1`, with the PSK not yet set (`IKpsk2` does not use it until the end of message
   2). The static key must be the one its roster lists for the sender, as section 7.1 says, with
   the same `refused`, reason `1`, and for an id off the roster the same hint (section 7.4).
4. The payload's length, and the stamp. The stamp is not stored yet.
5. The ML-DSA key: if the sender is recorded, its pq digest equals the entry's `pq`.
6. `sig1`. It comes this late because it costs most, so ids off the roster never cause one.
7. The encapsulation key check. Only now is the stamp stored, and the init accepted.
8. It encapsulates, derives `psk`, writes `noise2` and signs.

A failure at 3 to 7 by an id on the roster is a failed init (section 7.4): it is charged to that
id's failure budget and changes nothing, and but for the `refused` of step 3 it is dropped
unanswered. The stamp is stored after `sig1` because an attacker who has broken X25519 could
otherwise raise it and shut the real member out; for an unrecorded member it still can (13.9).

**The initiator**, on a resp, looks for its handshake in progress with the peer the frame names as
its sender, and with no other. It checks, in this order: the length, the suite, and that the
responder's index is not 0; the initiator's index, against that handshake's; the responder's pq
digest against its entry's `pq`, if recorded; `sig2`; then it decapsulates, derives `psk` and reads
`noise2`, and checks that the responder is still on its roster with the static key it used.

- A resp that fails one of the first two, being malformed or naming another index, is **ignored**:
  it does not show that it is about this handshake, which goes on and keeps its timeout. (It may be
  a late one, or belong to a handover, 13.6.1.)
- Any later failure ends the handshake. The initiator's next attempt is a new one with new keys,
  never an old one.

Another member cannot end a handshake so, for its frames come under its own id. Whoever is the
relay, or poses as it, can: it sees the index, and can put any body under the peer's id. It gains
nothing over dropping the genuine resp (section 7.2), and each handshake so ended costs the
initiator at most the work of one genuine resp: one ML-DSA verification, and with an unrecorded
responder a decapsulation and the reading of `noise2` too.

**An unrecorded peer** is given this handshake and no less: its key agreement is hybrid. Only its
proof of who it is rests on X25519 alone, for there is nothing in the roster to hold its ML-DSA key
against; its signature is verified under the key it sends all the same. What the session may then
carry depends on the roster the side holds when the session opens. (A side that must first wait for
its peer's roster, under *rosters first* below, goes by the roster it holds once the wait is over.)

- **In an unmoved network** nobody is recorded, and a session carries what section 7.3 says. That
  is today's trust in who a peer is, with better secrecy.
- **In a moved network**, a session is **bare** while the side's own roster does not record both
  itself and the peer. A bare session carries `roster-request`, `roster` and `enrol` (13.5), and
  nothing else in either direction: a side sends no other session message on it, not even `credit`,
  and one that arrives on it ends the session. Rosters prove themselves by their signatures, and an
  enrolment is judged by the primary alone, so a peer that only claims to be the member gains no
  message by it. This is what makes a stale roster harmless here: a member kept from the roster
  that records a peer refuses that peer's messages; it does not take them from an impostor on the
  peer's classical keys.
- **From bare to whole.** When a side accepts a roster that records both, the session goes on, and
  is bare no more, if the ML-DSA key the peer's handshake carried has the digest the roster gives;
  with another digest it ends.
- **Rosters first.** Two sides may hold different rosters when a session opens, and the one that is
  behind would end it at the first `message`, which would be lost. So, on every session:
  - *The side ahead.* A side whose roster is moved, and whose peer the handshake shows to hold an
    older one, sends its roster on that session before its first `message` there. So does a side
    that takes, while a session that was bare is open, the roster that records both. A session's
    frames arrive in order, so the roster is there before what depends on it. This roster goes at
    once, and is not held to section 7.4's one in 250 ms, nor left out because the same roster is
    on its way by another session. It goes at most once on a session for each version, and only
    when there is a `message` to send, so a peer cannot draw rosters by it.
  - *The side behind.* A side whose own roster is unmoved, and whose peer shows a moved and newer
    one, asks for it (section 7.1) and sends no `message` on the session until it has taken it. If
    it has not come in 10 seconds the send fails `unrecorded`.

  Nobody else waits. In an unmoved network neither side shows a moved roster; and a side whose own
  roster is moved and records both needs no newer one to be understood, for no later roster takes a
  `pq` away.
- **A send to a peer that is unrecorded**, or by a member that is, opens the session, counts as a
  hint (section 7.4: the primary is asked for its roster), and goes if a roster recording both
  comes within 10 seconds. Otherwise it fails with an error of its own, `unrecorded`.
- **With the primary away**, for minutes or for days, recorded members go on among themselves as
  ever, for nothing here asks the primary anything about them. A member that is not recorded can
  reach nobody until the primary is back to record it: every other member answers its handshake,
  and exchanges rosters and nothing more. Its own sends fail `unrecorded`. It stays on the roster
  and connected to the relay, and tries the primary as 13.5 says. Its application tells the person
  that this device waits for the primary to record it, and goes on by itself once a roster does;
  nobody has to do anything at the device.
- **At the move**, a session opened under an unmoved roster goes on as it was opened until it ends
  or is rekeyed by section 7.2, about 10 minutes at most and the message then crossing it.

A client tells its application, for each member, whether it is recorded.

**Why these pieces.** No published standard defines a hybrid Noise IK. The Noise revision 34 text
does define the PSK modifiers, and mixing a post-quantum secret in at that point is the use
WireGuard's optional pre-shared key was made for. So the Noise part is unmodified and has public
vectors, ML-KEM is used through its public interface alone, and what is new is the order they are
called in. What holds it:

- *Secrecy.* Transport keys come from a chaining key that has absorbed the X25519 results and
  then `psk`. If X25519 falls, `psk` is still unknown; if ML-KEM falls, the chaining key is. That
  asks HMAC-SHA256 to be a pseudorandom function keyed by either input (a dual PRF), which other
  hybrid exchanges, and post-quantum versions of WireGuard and Noise, ask of it too.
- *Binding.* `ek` is in the prologue and `ek` and `ct` in `psk`, both X25519 ephemerals are mixed
  into the key (Noise section 9.2), and the suite, both ids, the initiator's index and the network
  are in the prologue, which every sealed part of the handshake is checked against. The
  responder's index is in what `sig2` covers. Changing any of them on the way makes the handshake
  fail.
- *Who it is.* X25519 static keys authenticate as in IK today. Each ML-DSA signature covers the
  whole transcript so far, both ids included: the signed key exchange whose signatures name both
  parties. For a recorded member, an attacker who has broken X25519 cannot make `sig1` or `sig2`;
  one who has broken ML-DSA lacks the static keys.
- *Forward secrecy.* Every handshake has fresh X25519 and ML-KEM keys, erased after it. Stealing
  a seed later opens no recorded session, even with a quantum computer. A session lasts ten
  minutes, as before.

This is an argument, not a proof: no published proof covers this exact composition.

#### 13.4.1 What handshakes cost, and how they are paced

The two frames are 6580 and 6432 bytes, their headers included, against 134 and 82: with the
WebSocket's own headers a handshake is 13028 bytes, where it was 230. The relay's
control budget for one member (131072 bytes of burst, then 4096 a second, section 9) takes about 19
of either frame at once ahead of shaping, then one every 1.6 seconds; beyond it they wait like
data. A network at the public trickle rate, 16384 bytes a second, carries 1.25 handshakes a second
if it carries nothing else. With section 7.1's 10 seconds for a message, 13 handshakes begun
together there would begin to time out, and be begun again, with the bytes of the lost ones already
charged. So, with `R` the `rateBps` in force (section 11):

- **In flight.** While `R` > 0, a client has at most `max(1, ⌊5R / 13028⌋)` handshakes it began and
  that are not yet answered, over all peers: 6 at the trickle rate, 402 at the public rate. One that
  ends, however it ends, makes room for the next. Responses are never held back: each finishes a
  handshake already paid for. `R` = 0 sets no bound.
- **Queueing.** Further handshakes wait in the client, one place for each peer. A waiting one has
  not been made: its keys, its stamp and its timeout begin when its turn comes, so a stamp is never
  old for having waited. Sends to one peer keep their order, as they do behind any handshake.
- **Order.** Handshakes that something waits for (a send, a rekey, an `enrol`, a `resign`, a
  `roster-request`, and the push of a roster that removes a member) go in the order they were asked
  for, ahead of those that only push another roster; but while both kinds wait, every fourth place
  goes to the second kind, so that neither starves. A push whose peer meanwhile has a session or a
  newer roster gives up its place.
- **Timeout.** The initiator waits for the response 10 seconds from when the init has left its
  socket's queue, and while `R` > 0 a further `2 × members × 13028 / R` seconds, `members` those on
  its roster; at most 5 minutes in all, counted from when it handed the init to the socket. The
  init has *left the queue* when the socket reports no more bytes unsent than were handed to it
  after the init: in a browser, when `bufferedAmount` has fallen to that, looked at four times a
  second while an init waits, or as often as the browser lets a hidden page. What the system or the
  network still holds is not counted, since a browser cannot see it. A client whose socket reports
  nothing of the kind counts from the handing over. The wait comes to 26 seconds for 10 members at
  the trickle rate, and 10.2 at the public rate. A peer that is not connected is still answered
  `unreachable` at once.
- **After a timeout**, while `R` > 0, the next handshake to that peer waits: 1 second, doubled after
  each further timeout up to 1 minute, each time a random part of it from a half to the whole, and
  back to nothing once one completes. A send meanwhile waits for it.
- **Rekeying.** The initiator starts the new handshake at a random moment from 9 to 10 minutes into
  the session, not at 10, so that sessions opened together are not all renewed together. The old
  session carries on meanwhile, as in section 7.2.

The rates of section 7.4 stand. What remains: each client paces only itself, so many members
beginning at once still queue at the relay, and on a network at its trickle rate a session can take
from seconds to minutes to open. If 290 members all open one there, that is 231 seconds of
everything the network may send, where it was 4; a send may fail by its application's own time
limit first. For an installation of 10 it is 8 seconds, and within the relay's bursts.

### 13.5 Enrolment

An unrecorded member that runs a new client acquires its ML-DSA key by deriving it (13.2). It then
tells the primary, in a new session message:

| Type | Name | Rest |
|---|---|---|
| `0x06` | enrol | UTF-8 JSON `{"node":"<id>","key":"<b64u, 1952 bytes>","sig":"<b64u>","sigPq":"<b64u>"}`, sent to the primary |

`sig` is Ed25519 and `sigPq` ML-DSA (context `frontier-link/2/enrol`), each by the member, over
`lenStr("frontier-link/2/enrol") || lenStr(network) || lenStr(node) || key (1952 raw bytes)`.
The Ed25519 signature is what ties the new key to the key the id is made from.

- A member sends it when the roster it holds is moved and its own entry has no `pq`, over a session
  of 13.4 with the primary, and again after 1 second, doubling to at most 10 minutes, until a
  roster records it.
- The primary accepts it only from that member's own session, only of 13.4, with `key` the ML-DSA
  key that session's handshake carried, both signatures valid, and the member unrecorded. It
  publishes a roster with that member's `pq`. It may gather the enrolments of up to 2 seconds into
  one roster.
- For a member already recorded with that key, it sends its roster. With another key, it refuses,
  tells its application and changes nothing: otherwise whoever broke the classical keys could
  replace the new one.
- **It carries no time, and needs none,** for an old one sent again changes nothing. It is taken
  only on a session whose handshake was signed with the ML-DSA key it names, so only a holder of
  that key can bring it, new or old. A member's key is derived from its seed and is the same for
  good, so an old enrolment names the key a new one would. Case by case: for a member *unrecorded*,
  it records the right key; for one *recorded*, it brings a roster and no change; for one *off the
  roster* (revoked, resigned, expired), there is no session to bring it on; for one *paired again*
  with the same seed, pairing has recorded the same key already; for one *back on the roster
  unrecorded* (13.6 has the only way), it records the right key; and in *another network* it does
  not verify. Whoever holds a member's classical private key can sign an enrolment of a key of
  their own at any moment, so a time in it would not stop them either. A time would do harm: two
  registered members' clocks may be 10 minutes apart (section 7.1), and a narrower window would
  refuse an honest member for good.
- **Every refusal is told.** The primary tells its application of each enrolment it does not take,
  with the member whose session it came on and the first of these reasons that holds, checked in
  this order: malformed, which an enrolment whose `node` is not that member is too; not come over a
  session of 13.4; a key that is not the session's; `sig` or `sigPq` does not verify (one reason
  for both); recorded with another key; or not taken now, because the roster is not moved or a
  person's answer is awaited (13.6). Since the member goes on trying, the same reason for the same
  member is told once and then at most once an hour, with how often it has come since it was last
  told, this time included. The application shows it with that member, and in the warning of
  13.5.1. Nothing is sent to the member, which goes on as unrecorded.
- **Every enrolment is told.** An enrolment is taken on classical keys, so a quantum attacker who
  gets there before the member can enrol a key of its own in the member's name, and the member then
  leaves the list of the unrecorded, as if all were well. So the primary tells its application of
  each one: the member, the key's pq digest and the time. The application keeps them where a person
  sees them and can hold them against when each device was in fact updated. An enrolment of a
  device nobody updated is that attack, and the answer to it is to revoke the member.
- **A member that finds a `pq` in its own entry that is not its key's** has been enrolled by
  someone else. It tells its application so, as an error of its own (`wrong-key`), and the person
  at that device is told to have it revoked and pair it again. Until then it opens no session,
  answers none and sends no `enrol`, since every peer would hold its key to the other's. The one
  thing it goes on doing is to register: a new relay closes it `4007`, and it tries again as 13.8
  says after a `4007`; an old relay lets it stay connected. Either way it takes any newer roster
  the relay gives it, so that it learns that it was revoked.

No member pairs again to cross, if it is updated and enrols before it expires (13.5.1). Until then
its entry rests on classical keys. A primary therefore tells its application which members are
unrecorded, and an application shows them, so that a person can update one, or revoke one that is
not coming back. **A network has crossed when its roster is moved and has no unrecorded member.**
For each member that holds that roster, or a later one, no proof of who a member is and no change
of the roster then rests on a classical key alone; one that has yet to receive it is as it was
before.

#### 13.5.1 Expiry

An entry that nobody ever records would rest on classical keys for good. So a member that is still
unrecorded after **30 days** expires: the primary removes it from the roster.

- **What is counted** is the time in which the member could have enrolled and did not, and not the
  date. The primary keeps a count for each unrecorded member, of the time during which it was
  itself the primary, registered with a relay, on a moved roster, and not waiting for answers
  (13.6). It starts at 0 with the first moved roster this primary signs or holds that lists the
  member unrecorded, and ends when a roster records or removes the member.
- **Whose clock.** The primary's monotonic one, and no date at all. Each time it hears anything
  from the relay it adds the time since it last did, but only if that is at most 75 seconds (the
  relay pings every 30); a longer gap adds nothing. A count that starts, or goes on after it stood
  still, adds nothing at the first thing heard, and counts from there. A client whose socket shows
  it no pings, as a browser's does not, asks the relay for `usage` (section 4.3) once a minute
  while a count runs, and hears that. So a wall clock that jumps does not enter into it, and
  neither does a machine that slept, a virtual machine restored, or a monotonic clock that ran on
  through either. The error is always to the late side.
- **A primary that was off** counts nothing for that time. Off for a month, it goes on from where
  it was; on for 8 hours a day, it takes 90 days to count 30. An old build in its place counts
  nothing either.
- **Kept.** The client hands the counts to its application to store beside the anchor, at least
  once an hour while they grow and whenever one starts or ends, each with the member's id. A count
  that is lost or was never stored starts at 0 again, with no warning shown; nothing else is ever
  put in its place. Another node that becomes the primary starts its own counts at 0.
- **The person is told first.** From **23 days** on the count, the primary tells its application,
  for each such member, that it will expire and in how many counted days, again at every start and
  each time another day has been counted. The warning says why the member's last enrolment was
  refused, if one was: that device is updated and trying, and it is the reason that wants
  attention. The application shows this to a person who can act on it, and tells the client when it
  *has been shown*: seen on a screen that a person has open, not merely sent or logged. The client
  stores the count at which that first happened; said of a member whose count is below 23 days, it
  is ignored, for there was no warning to show. **A member expires when its count has reached 30
  days and at least 7 days have been counted since the warning was shown.** While nobody has seen a
  warning, because no Surface is updated yet or none has been opened, nothing expires, however long
  that lasts. Nor does anything while the count stands still, that is, while one of the conditions
  of the first bullet does not hold, or after a start until the primary is registered and has heard
  the relay: a member is not removed on a stored count alone.
- **How it is signed.** As any removal: the next roster is without the member, moved, signed with
  both network keys, pushed to the relay and the members as in section 8. An enrolment the primary
  has taken by then goes first, and the member stays. Members that expire together go in one
  roster. There is no other statement and no field that says why: to anyone who holds the roster,
  an expired member is one the primary removed. The primary tells its application which were
  expiries, and the application keeps that where the enrolments are kept.
- **What the member is told.** What any removed member is. A new client on a new relay gets the
  roster that proves it (13.8), and is `revoked`; on an old relay it stays *unproven*. Its client
  also tells its application whether the last roster it held had recorded it. If not, the
  application says that this device was removed, that a device which is not updated and connected
  within 30 days is removed for that, and that it can be paired again; it does not claim to know
  that this was the reason, since a person may have revoked it. An old build is closed `4008` and
  says what it says today.
- **Coming back after that** is pairing (13.7), with a new code, by a new client: an old one is
  first updated by hand, since neither Link nor a handover reaches a device off the roster. It may
  keep its seed, and then has the same id; `revoked` does not stand in the way of pairing. The
  roster pairing gives it is its anchor, and it is recorded from the start. What an application
  kept under the id is the application's to give back or not.

An attacker who can keep a member from the primary for all that time gets it expired (13.9). It
gains nothing but that: the person has been warned, and the device is paired again.

### 13.6 Old members, old relays, and the way across

A new member refuses the old way. It answers an old init from a member on its roster with
`refused`, reason **`2`** (*your handshake is not one I accept; update*), if neither that id's init
budget nor its failure budget (section 7.4) is spent; such an init takes from the first and, not
being read, is no failure and takes nothing from the second. It never starts an old handshake
because a new one failed, timed out or was refused. The one exception is 13.6.1. An old init from
an id off its roster it answers with reason `1`, unread, within that id's own budget, and takes for
a hint (section 7.4).

| | Old member | New member |
|---|---|---|
| **Old member** | as today | refused: the old side sees `refused`, reason 2; a new init sent to it is not read, and times out |
| **New member** | refused, as above | the handshake of 13.4 |

- **Old members stay on the roster** until they expire (13.5.1). They take new rosters for valid
  (13.3), stay registered at the relay, and need only the update.
- **Their applications must store a roster whole.** One that writes only the fields it knows stores
  a moved roster without the new ones, and `signature` no longer verifies: an old build of it runs
  until it next starts, and then cannot start on what it stored, or is closed `4008`. The member is
  still on the roster, and is not to be paired again: its new build recovers as 13.8 says, through
  a new relay. But an old build in that state cannot be told of its update over Link. Every
  application therefore stores rosters whole in a build that is released first, and no primary of
  its networks is updated **before** that build has reached their members. Link cannot check that;
  the application's releases must see to it.
- **The primary moves first.** Until it does, new members talk to one another as unrecorded, and
  not to it. A new newcomer cannot pair with an old primary, nor an old newcomer with a new one
  (13.7).
- **A new member whose primary is still old waits** for it, and falls back to nothing: it opens no
  old handshake and no handover. It takes the primary for old when an old init arrives in the
  primary's name, or when its roster is unmoved and its 13.4 handshake with the primary times out
  though the relay has not said `unreachable`. Sends to the primary then fail with an error of
  their own, `primary-old`, and the application tells the person that the primary (in Frontier, the
  Host) needs its update, not that something is wrong with this device. The member tries again
  after 1 second, doubled up to 1 minute, and at once when it takes a newer roster. This is a guess
  and no proof: a relay that drops frames or forges an old init can bring it about. It costs only
  the wait and the wrong message, and the application shows it as what seems to be so.
- **Old relays** carry all of this: the frame types are the same, the bodies are never parsed,
  registration's added fields are ignored, and pairing keeps to the 1024-byte limit. An old relay
  does not check ML-DSA, and does not say what 13.8 has a new one say to a member it closes. **New
  relays** serve old members as before. Relays and clients may therefore be updated in either
  order; relays first is better, for the sake of 13.8 and of what a quantum attacker can do on an
  old one (13.9).
- **Going back is said first.** An application that is about to put an old build back, on any node,
  tells the person before it does what the two items below come to: this device is cut off until it
  goes forward again, or, on the primary, every updated device is, and what is added or removed
  meanwhile waits to be confirmed. It goes back only on that person's word. One that goes back by
  itself, as when a new build does not start, cannot ask then; it says so when it installs the
  first new build, and again as soon as it can afterwards.
- **Going back: a member.** An old build put back on a recorded member still has its place on the
  roster, but every new member refuses it (reason 2) and every new relay closes it `4007`, which it
  retries, until the new build returns. That one starts as 13.3 says and goes on.
- **Going back: a primary.** An old build put back on a primary can still sign rosters, but not
  moved ones: it drops the new fields, or keeps a `signaturePq` that no longer verifies. New
  members refuse those rosters and new relays set them aside (13.8), so nothing it does reaches a
  new member: above all, **a revocation it signs is not one** there. The revoked member stays
  connected to new relays and trusted by new members until the new build has returned and a person
  has confirmed it, below. A new relay closes the old build itself `4007`, which it retries: until
  the new build returns the network has no primary there.
- **When the new build returns** to a primary, which here is any node started with the network
  seed, whether its anchor names it primary or it is about to claim that (section 3.1), it has its
  anchor, and perhaps a stored roster that is newer and not to be believed (13.3): the old build
  took rosters on a classical signature alone, so what that one changed may be a person's doing or
  a quantum attacker's. If the stored one is newer than the anchor and valid by section 3, the
  primary compares the two: ids added, ids removed, another `relay`. (If it is not, the primary
  goes on from its anchor, and only numbers its next roster above both.) For an id in both, the
  anchor's entry stands, whole, whatever the stored one says, so that members that were recorded
  stay recorded though the old build dropped the fields (the Rust client drops them all). Two
  things in the stored roster are told to the application and not asked about, since no answer
  could change what is signed: that it does not list this node, or names another primary, for a
  node started with the network seed is the primary whoever was named, and a person who has given
  that part to another node starts this one without the seed; and that its `relay` is `""`, for a
  placed network is never unplaced, so the anchor's relay stands.
  - *Nothing differs*, as when the old build only signed the roster anew: it signs the next roster
    at once, from the anchor.
  - *Something differs*: it signs **nothing** yet. It tells its application each difference, and
    the application asks a person about each: was this device added, was that one removed, by you?
    When all are answered, it signs one roster: the anchor's members, less the removals confirmed,
    plus the additions confirmed, with the relay confirmed. An added member goes in with its `id`,
    `ed25519` and `x25519` alone, without any `pq` it carried, and enrols. The roster's `issuedAt`
    is the later of now and the anchor's: the stored one's is not believed.
  - *Room.* An answer is weighed when it is given, against the anchor's members less the removals
    confirmed so far, plus the additions confirmed so far, less the members revoked or resigned in
    the wait, with the relay as answered so far. One that takes that past 13.3's limit is refused
    `roster-full`: it is not kept, and its question stays open or, if it was given anew in place of
    an earlier answer, keeps that earlier one. So an addition refused now may fit once a removal is
    confirmed, and an application asks about the removals first. Until the last question is answered
    any answer may be given anew. The order decides only when an answer is refused, not what the
    same answers sign. Answers given back at a start, or compared again with a newer anchor (below),
    are weighed once, all together, never one by one; if they no longer fit, the additions among
    them are open again, and if a longer relay URL still does not fit without those, so is the
    question of the relay.

  Either roster is moved, and numbered above both the anchor and the stored one. (A stored version
  **more than 2^32 above the anchor's**, or of 2^53 − 1, **counts as forged**: at one roster a
  second an old build would need 136 years to get so far. The next is then numbered above the
  anchor alone, or a forger could leave the network at its last number, 2^53 − 1, with none to
  follow; a forged version that is passed takes it at most 2^32 nearer. Old members and old relays
  that took one that is not passed take no other until the network's numbers reach it.)
- **Why it waits**, rather than signing the anchor at once and the rest later. An old member the
  old build had paired would be missing from that first roster, closed `4008` for it, and lost for
  good, though it was paired honestly; and a member the old build had rightly revoked would be
  back, at old relays and among old members, until someone confirmed. Waiting leaves both as they
  are: at an old relay the old build's roster goes on holding, and at a new one the anchor's.
- **While it waits**, the primary runs on its anchor, registers with it, and holds sessions only
  with ids that the anchor and the stored roster both list: it drops an init from any other id
  unanswered. It enrols nobody, and a pairing code or an admission asked of it fails with an error
  of its own, `unconfirmed`, that says what is waiting. A valid moved roster newer than the anchor,
  with the anchor's `networkKeyPq`, is to be believed if one arrives: another holder of the network
  seed signed it. It **settles** the questions if it is newer than the stored one too, or if the
  stored one's version counts as forged, above. Otherwise it takes the anchor's place, stored as
  the anchor and as that alone, and the comparison is made again with the answers given so far:
  from the older anchor the primary would undo what the newer one changed. One with exactly the
  stored one's version, whether or not that version counts as forged, leaves nothing to ask, for the
  stored one is no longer the newer; unless it names another primary or does not list this node
  (below), the next roster, from it and without the members revoked or resigned in the wait, is then
  signed at once, above both, since an old member that holds the stored one takes no other of that
  number. An answer about a difference that is gone falls away, but a revocation or a `resign` taken
  in the wait never does; it stands, whatever the comparison. So it does where the questions are
  settled: if the roster that settled them lists that member and still names this node primary, the
  primary signs the next one without it at once. If the roster that arrives names another primary
  where the anchor named this node, section 3.1 holds instead, whether or not that roster settles
  the questions: this node is the primary no more, signs nothing, and tells its application which
  questions were left open, and which revocations and resignations it had taken, so that they can be
  asked of the new primary. A node whose anchor named another primary already, and that was about to
  claim (its claim of section 3.1 waits with the questions), does not stop for a roster that names
  another: what arrives settles the questions or takes the anchor's place, as above, and the node
  claims with the next roster it signs, at once if the questions are settled, which is without the
  members revoked or resigned in the wait. If what arrives names this node, the node is no longer
  about to claim, and the case above holds. Only a roster that does not list it ends that: it is
  `revoked`, signs nothing, and tells its application the same.
- **What it stores while it waits: nothing.** The client hands its application no roster to store
  in the stored one's place, neither its anchor nor any other, until the new one is signed or
  another has settled the questions. The application would write it over the old build's stored
  roster; after a restart nothing would differ any more, and the primary would sign from the anchor
  at once, which closes the members the old build had honestly paired. So the questions outlast a
  restart: the anchor and the stored roster are both still there, and are compared again. Answers
  already given are handed to the application to store beside the anchor, with the version of the
  stored roster they are about, and are given back at the start. For another stored roster (an old
  build ran again) they count for nothing, and the application is told which they were, revocations
  above all, so that they can be asked for again.
- **Who leaves while it waits.** A revocation asked of the primary is taken at once, and needs no
  confirming: *removed*, whether the id is in the anchor, in the stored roster or in both. If a
  question is open about that id, this is its answer, in place of any given before, and if it was
  the last one open the roster is signed at once. A `resign` is taken the same way, when it is
  valid by 13.8; the member has signed it. But it can never answer a question: it comes over a
  session, the primary holds those only with ids that both rosters list, and about these nothing is
  asked. So a `resign`, like the revocation of an id in both, leaves the open questions open, and
  the member is off the roster that is signed when they are answered. Both are kept with the
  answers given. The primary ends its sessions with that id and holds none from then on. Until the
  roster is signed the member is still listed, at the relay and with the others, and the primary
  says so to whoever asked: a revocation that waits has not reached them. The member that resigned
  is not closed yet either, so its own call may end by its timeout; the resignation stands.

#### 13.6.1 Handover sessions

A member may learn of its update only through Link: a Frontier Worker is told which build to run
by its Host, over a session. A flat refusal would cut that Worker off from the one message that
could bring it across. So a new client MAY hold a **handover session**: the handshake of section
7.1, unchanged, under all of these rules.

- **With whom.** Only the primary holds one, only with a member unrecorded in the roster it holds,
  and only if the application has turned it on for that member. It is off by default. The primary
  alone knows from its own signing who is recorded; another member might be going by a stale
  roster, and one whose primary is old waits instead (13.6).
- **Who starts it.** Either side. The new one starts it by a call of its own, for a member it is
  turned on for, and never as the outcome of another handshake. The old one knows nothing of it: its
  ordinary old init, from such a member, is answered by section 7.1 as a handover instead of with
  `refused`, reason 2.
- **Kept apart.** The client's session indices come from one space, and each is marked with the
  kind of its session, so a data frame finds its session by index alone and the kind with it. A
  handshake in progress of each kind may exist with one peer, told apart by index, and a resp of
  the other kind's length is dropped. An ordinary send never uses a handover session: it goes by
  13.4, and fails as that does. The application sends over a handover by a call of its own, and
  what arrives by one is marked. Both kinds count together toward section 7.3's bounds for a peer.
  Stamps do not mix: the last stamp a handover's init carried is kept apart from the one 13.4
  keeps, or whoever broke the member's X25519 key could raise it by an old init and shut the
  member's new ones out.
- **When it ends.** When a roster records the member or removes it, when the application turns it
  off, and when the node stops being the primary. The new side then forgets the keys, sends one
  `reset` for the session, and answers further old inits with `refused`, reason 2.
- **What it is for: the update, and nothing else.** The update's *notice*, that is: which build to
  run and where it is published. The build itself is fetched from there, not over Link. The notice
  names the build **exactly**: by its id, and by the SHA-256 of its signed manifest's payload, the
  bytes the maker's signature covers, which in turn name every file with its own SHA-256. The old
  side takes that build and no other, and only with the maker's signature, checked with a key it
  already has. So the place it is fetched from cannot put another in its stead.
- **What the client enforces.** It sends and takes only `message` and `credit`. It sends no roster
  and asks for none, whatever versions the handshake shows; a `roster-request`, `roster`, `resign`
  or `enrol` that arrives is dropped, unanswered. (An old member gets newer rosters from its relay
  when it registers, and leaves by being revoked.) A message it sends is at most one fragment,
  65517 bytes, and all the messages it sends on one session at most 1 MiB; a larger one fails at
  the call. A message that arrives in more than one fragment is credited, so that the old side does
  not stall, and dropped. Nothing from a handover reaches the application's ordinary handler, and
  no ordinary call sends on one, so what was written for members in good standing cannot answer by
  accident.
- **What only the application can enforce,** for the client cannot read what the bytes mean, and
  the old side sends all it sends any day: it answers a member's question for its update, tells it
  its update, and drops all else unread by the rest of the application. It neither acts on nor
  stores a report, a request or a result that came this way, and sends nothing secret or personal.
- **What the old side does, only a release can bring about.** It is an old build, and nothing here
  changes what it checks. It acts on a notice only from the primary's id, on the session it has
  with it; whatever of this, of the hash and of the signatures it does not check already must be in
  a release that has reached it *before* the primary is updated, in every program that takes part
  in the check. One that does not know the hash goes by the id and the signature. In Frontier the
  id is the commit the build was made from: it stands for the source and not for the files, so it
  does not replace the hash, and it is the signed manifest alone that ties the two.
- **What it is worth.** Nothing against a quantum attacker, who can read what crosses it, now or
  from a recording, and can also **forge** it both ways, posing as either side; a forged notice
  names the hash the forger likes. Only the maker's signature then stands between that attacker and
  the member. **Where it is classical, the attacker can forge the build along with the notice.**
  The cure is a second signature on every build, ML-DSA-65, that the old side requires beside the
  first. It protects a member from the release on that requires both; the update to that release
  still rests on the first alone.
- **An older build is not refused.** A member follows its primary back when that is taken back on
  purpose, so whoever can forge a notice can name an older build, if it carries the signatures the
  member requires, and bring back what was wrong with it. With classical signatures alone this
  gives a forger nothing more; once both are required, it is what is left.

It is a way to deliver an update, not a way to run a mixed installation.

### 13.7 Pairing

**The problem.** A pairing code of 8 characters holds 40 bits. That is safe only behind a
password-authenticated exchange, which gives an attacker one guess for each attempt. No standard
one resists a quantum computer. CPace (`draft-irtf-cfrg-cpace-21`) and OPAQUE (RFC 9807) rest on
elliptic curves, as SPAKE2 does; CPace's own text claims only that each guess costs a discrete
logarithm. The post-quantum proposal, `draft-vos-cfrg-pqpake-05` (21 December 2026), is an
individual draft that no group has adopted, says that no protocol suitable for deployment exists,
and needs an encoding of ML-KEM keys that the libraries of 13.10 do not offer.

**The answer** is to make the code strong enough not to need one. With a shared secret that cannot
be guessed, pairing is an ordinary key exchange authenticated by a pre-shared key, which is
standard and rests on symmetric cryptography. The code becomes **25 characters** of section 5.1's
alphabet, drawn uniformly at random: 125 bits, shown as `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` and read
with the same allowances. It is typed, scanned or pasted; how a link and a QR code carry it is
below. An application can no longer choose a code, since one a person makes up could be guessed
offline.

Code ids, the 15 minutes, one node a code, five failed attempts, refusals and budgets stay as
section 5 has them. The five attempts now bound work, not guessing.

**Pairing parameters** are section 5.1's with `v=2` and a `c` of 25 characters. A new reader
refuses `v=1` and an old one `v=2`, each at once, before it dials.

**Link and QR code.** Nobody should have to type 25 characters where a machine can carry them. An
application offers a QR code wherever the Surface can show one, scans one wherever it has a camera,
and offers the link to copy or open; the typed code always remains, since some devices have none of
these. A primary's application shows all it can at once.

- **The pairing link** is section 5.1's, `frontier://pair?` and the pairing parameters:
  `frontier://pair?v=2&n=<network id>&c=<25 characters>&i=<code id>&r=<relay URL>`, all in one
  line, `i` left out for the default code. It is opened by the application on the device, and no
  server is asked anything.
- **The QR code** holds the pairing link's characters and nothing else, in byte mode, at error
  correction level M or better. With the relay URL `wss://frontierengineer.link/v1` that is 117
  characters, a version 7 symbol at level M, 45 modules a side; with a code id it is 131, a version
  8 one of 49. A scanner takes the link, the https form below, and the bare parameters (which some
  applications' codes hold today), reads the parameters out of what it scanned, and never opens it
  as a web address.
- **The https form**, `https://<host>/#<pairing parameters>`, is for a member that is a web page.
  The address is checked as text, not by a URL parser: after `https://` (any case) come the host,
  then optionally `:` and the port, then `/#`, with no `@`, `?` or other `/` before that `#`; any
  other address is refused, even if the parameters are in its fragment, so that no reader has to
  judge which part a server saw. The parameters stand in the **fragment** and nowhere else, never in
  the path or the query: a browser sends no fragment to the server, so neither the server nor its
  log sees the code. But the *page* reads it, and the page is whatever that server sent. So a writer
  offers this form only for the address its own application is served from, whose page would hold
  the device's seed in any case, and never for a page that merely forwards. The page takes the
  fragment out of the address (`history.replaceState`) before it does anything else, loads nothing
  from another origin until then, and does not store the code.
- **The relay** gets the network id and the code id (section 5.2) and never `c`, in this form or
  any other. A client puts neither the link nor the code in a log, an error or a report.
- **Whoever sees it has it.** A link in a chat or a photograph of a QR code is the code itself,
  until it is used or its 15 minutes are over. The scheme `frontier:` can be claimed by another
  program on the same device, which would then be given the code; that program could pair in the
  device's place, and the person would see a device they did not add. An application says that a
  link is a secret, and shows the person each device that joins. One that copied a link or a code
  to the clipboard clears it there once the code is used or has lapsed, if the clipboard still
  holds it and the system lets it look; a clipboard's history, or its copy on another device, is
  out of its reach.

```
code     = the code in its canonical form: 25 characters of the alphabet, no hyphens, upper-case,
           I and L already read as 1 and O as 0
prologue = lenStr("frontier-link/2/pair") || lenStr(network id) || suite (1 byte, 0x02)
           || code id (8 raw bytes) || ek
psk      = HKDF-SHA256(ikm = K || UTF-8(code), salt = empty,
                       info = UTF-8("frontier-link/2/pair-psk") || SHA-256(ek || ct), L = 32)
```

The newcomer is the initiator and makes `ek`; the primary encapsulates to it. Noise payloads in
the two handshake messages are empty.

| # | Direction | Message |
|---|---|---|
| P1 | newcomer → primary | `0x02 || ek (1184) || noise1 (48)`: exactly 1233 bytes |
| P2 | primary → newcomer | `0x02 || ct (1088) || noise2 (48)`: exactly 1137 bytes |
| P3 | newcomer → primary | the first Noise transport message: `{"ed25519":"<b64u>","x25519":"<b64u>","pq":"<b64u, the pq digest>"}` |
| P4 | primary → newcomer | the first Noise transport message back: `{"roster":{ ... }}`, the roster as its JCS encoding, already including the newcomer; or `{"refused":"roster-full"}` |

- P1 or P2 of another length, or whose first byte is not `0x02`, is malformed.
- **Pieces.** P1 is over the 1024 bytes a relay takes from a newcomer in one frame. So the body of
  every `pair` frame becomes `u8(flags) || bytes`, flag bit 0 set when more of the same message
  follows and the other bits zero. The newcomer puts at most 1005 bytes in a piece (1024, less the
  frame's header of 18 and the flags), and P1 is two frames. Every piece, the last included,
  carries at least one byte. The primary takes at most 4096 bytes for one message, in at most 8
  pieces, and the newcomer at most 66000; anything else is malformed. A piece is refused as soon as
  the limit is sure to be passed: one that says more follow promises at least a byte and a piece
  more, so an eighth that says so is malformed, as is one that says so when the message's bytes so
  far, this piece's included, have reached the limit.
- P2 opens only for the code, so the newcomer then knows the primary holds it. P3 opening tells the
  primary the same of the newcomer. A P3 that does not open is a failed attempt, and so is any
  malformed message, as in section 5.1.
- **No room.** A primary opens no code when one more member would pass the limit of 13.3: its
  application gets `roster-full`. If the room went between the code's opening and P3, the primary
  answers P4 with `refused`, adds nobody, refunds the attempt and ends the channel; the code is not
  used up. The newcomer's client fails with the same error, `roster-full`, and its application tells
  the person joining that this network has no room for another device, and that one must be
  removed from it first. A P4 with any other `refused` fails the pairing with that word.
- After P4 with a roster all goes on as section 5.3 says after P6. The newcomer also requires the
  roster to be moved, and its own entry to have the `pq` it sent. It pins both network keys, and the
  roster is its anchor, in place of any it had.

**Why it holds.** Without the code nobody can make a P2 or P3 that opens, whatever they do to the
elliptic curve or to ML-KEM. An attacker may send a P1 and test codes offline against the P2 it
draws, and has 15 minutes before the code is worthless. At 125 bits that is out of reach, and
Grover's algorithm would still need some 2^62 steps one after another, which 15 minutes do not
hold. A recording gives no guess to test unless X25519 and ML-KEM are both broken, so a code that
leaks after it has lapsed opens nothing. What pairing carries is public keys and the roster; no
private key is ever on the wire.

**Set aside:** keeping 8 characters by running SPAKE2 inside an ML-KEM channel. It would stop
someone who records now, but not one with a quantum computer who stands in the middle within the
minute.

### 13.8 Admission, registration and the relay

- **Admission by public key** (section 5.4) takes the newcomer's pq digest beside its two keys.
  Without it the primary refuses (`invalid`). The same goes for members named when a network is
  created.
- **Resigning** keeps the message of section 7.3, its `ts` and `sig` included. The primary takes
  one only inside a session of 13.4 that is not bare, with `node` the member whose session it is,
  `ts` an integer and `sig` valid over both. It does not hold the `ts` against its clock: two
  registered nodes may be 10 minutes apart (section 7.1), and section 7.3's 5 minutes would refuse
  a member further off than that every time. Nothing is lost by it, for only a holder of the
  member's own keys can open that session, so nobody else can bring a `resign`, old or new. A
  client sends one only when its application asks it to resign, and never one it made before, so an
  old one cannot undo a later pairing. An unrecorded member of a moved network enrols first. A
  member still on the old build has no session with a new primary to resign on, so it updates
  first, or is revoked.

**Registering.** A new node adds two fields to `register`: `"key":"<b64u, 1952 bytes>"`, its ML-DSA
public key, and `"sigPq":"<b64u>"`, ML-DSA (context `frontier-link/2/register`) over the same bytes
as `sig`. It sends them to every relay. The message, at most 72309 bytes, stays within the 128
KiB of section 4.

**A new relay** lists `pq` in `hello`'s `features`, which tells a client what the relay does and
changes nothing a client asks of a peer. It does as section 4.1 says, but for this:

- *Step 1.* `key` without `sigPq` or the reverse, or either of a wrong length, is a shape error
  (`4000`). A `register` with both may leave `roster` out (*without a roster*, below).
- *Step 3* checks `sig` alone. `sigPq` waits until something depends on it, so a client that is
  nobody's member costs the relay no ML-DSA verification.
- *Step 5* is section 3's rules, as before (`4008`). Then, only if the presented roster is newer
  than the relay's or the relay has none, it is held to 13.3's pq rules and, once the relay holds a
  moved roster for the network, must itself be moved, with the same `networkKeyPq`. A roster that
  is valid by section 3 and fails only this is **set aside**: it is never adopted, the relay's own
  stays the effective roster, and nobody is closed on the strength of it. If the relay has no
  roster of the network, it closes `4007`. (An old build put back on a primary signs such rosters,
  13.6, and `4008` would stop it for good.) A node that presents a newer roster which is set aside,
  and is let in by the relay's own, gets `registered` with the version of the relay's, lower than
  its own, and no roster with it: it could not accept an older one. A client learns nothing from a
  lower `rosterVersion` and changes nothing for it.
- *Step 6*, whoever brings it. A newer roster that passes step 5 is adopted, and those it leaves
  out are closed, even if the node that presented it is then refused, by step 7 or after it: the
  roster is proven by its own signatures, and any member may deliver it (section 4.1). Only a relay
  that has no roster of the network keeps none from a node that the roster does not list.
- *Step 7* judges by the effective roster, as ever: setting a roster aside admits nobody whom the
  relay's own does not list. A node that only a roster set aside lists is closed `4007`, and any
  other node not listed `4008`.
- *After step 7*, before it admits the node or replaces its former connection, if the effective
  roster records the node: `key` and `sigPq` must be there, the key's pq digest equal the entry's
  `pq`, and `sigPq` verify (`4007`). For an unrecorded node `sigPq` proves nothing to the relay,
  and is not checked.
- *A pushed roster* that would be set aside is answered `bad_request` and closes nothing.
- *The compact record* (section 9) keeps the digest of `networkKeyPq` and each member's `pq`. A
  roster of the same version that would restore the full one must have the same, the same member
  ids and the same `primary`, and be valid by the pq rules, `signaturePq` verified, if the record
  is of a moved one. Otherwise the record stays as it is, and the node is judged by it: whoever had
  broken the network's Ed25519 key could else have the relay hold, and hand out as proof, a roster
  with another `relay` or other keys that no new member believes.

**Without a roster.** A new node whose stored roster is not valid, and that has no anchor (its
application dropped the fields of a moved roster it did not know, 13.6), registers without one, at
a relay that lists `pq`. The relay takes its own full roster of the network for the effective one,
goes on from step 7 and answers `registered` with that roster; if it has none, or only a compact
record, it closes `4007`, and the node tries again. At a relay that does not list `pq` the node
does not register, and says why.

The node has nothing the relay's roster must be newer than, so a hostile relay could give it any
genuine one, from before it joined, or from before others were revoked. So it takes the roster only
if all of these hold:

- it is a valid moved roster (13.3), as the node's own was before it lost its fields; its `network`
  is the node's, and its `networkKey` the one the node has stored;
- it lists the node, with the node's own `ed25519` and `x25519`;
- its version is no lower than the one the node's stored roster gives, if that can be read: the
  copy is damaged for a signature, but its number is the node's own;
- for a node that holds the network seed, its `networkKeyPq` is the one that seed derives.

The roster it takes is its anchor. A node whose stored version cannot be read takes the first that
passes the rest, and may so be given an old one; it takes any newer after it as ever. A node that
holds the network seed must not sign from an old one, which would bring back members it had
revoked: without a version of its own to go by, it signs nothing until its application has shown a
person the members the roster lists, and had them confirmed (`unconfirmed`, as in 13.6).

A roster that fails any of these **proves nothing, and one that does not list the node is no
exception**: the node does not enter `revoked` on it. It closes the connection, tells its
application what it was given, and tries again with the waits of a `4008`, below. A bare `4008` it
treats the same. So a node that lost its roster and was meanwhile removed is not told for certain:
it stays *unproven* until its person removes it.

**Telling a member why it is closed.** A close code is a bare number, and proves nothing. Before a
new relay closes a node whose `register` had a `key`, it sends it, where it can, what does:

- before `4008`, to a node that the roster it presented lists, or that was registered, whether it
  was revoked, resigned or expired: `{"type":"roster","roster":{ ... }}`, the effective roster, if
  the relay holds it in full. (So a removed member sees the ids and public keys of those who joined
  up to then; no secret is among them. A node that registered without a roster has shown no sign of
  ever having been a member, and is sent none. Neither has one whose roster fails section 3 or is
  another network's, which step 5 closes: anyone can write such a roster. One whose own newer
  roster was adopted and leaves it out holds the proof already, and is sent none either.)
- before `4005`, if the `register` that replaces it had a `sigPq`:
  `{"type":"replaced","challenge":"<b64u>","ts":1790000000000,"sig":"<b64u>","sigPq":"<b64u>"}`,
  that `register`'s own.

And a new primary that removes a member sends it the new roster over the session it has with it, if
any, before it pushes the roster to the relay, so that a member connected at the time is told
through an old relay too, though the close may overtake it.

**What a new client makes of a close.** Section 11 has `4008` and `4005` end a member for good. To
a new client neither does by itself, since whoever poses as the relay can send them:

- It enters **`revoked`** only when it accepts a roster (13.3: newer than the one it holds, and
  against both pinned keys once it has them) that does not list it, wherever that comes from; or on
  a `4008` that follows a `resign` it sent itself.
- It enters **`replaced`** only on a `replaced` message whose `sig` and `sigPq` both verify, under
  its *own* Ed25519 and ML-DSA keys, over its own network, id and origin with the `challenge` and
  `ts` given, where `ts` is later than every `ts` it has itself registered with, and at most 10
  minutes ahead of its clock. Only another holder of its seed can have made that. It then stops, as
  section 11 says. The greatest `ts` it has registered with is kept beside the anchor, through the
  same API, and stored before the `register` goes out, never lowered: otherwise a registration of
  its own, recorded before its clock was set back and it restarted, would pass for a copy's. It
  compares with the greatest it read when it started or used since, not with what is stored now,
  for a copy in another tab may share the store. A client that cannot store it takes no `replaced`
  for proof. If a clock once ran ahead, a real copy goes unproven until time has passed that `ts`,
  which costs a wait of 10 minutes at a time and no more.
- **Otherwise** it is `disconnected`, tells its application what the relay said and that it is not
  proven, and tries again: after `4008`, in 10 seconds, doubled each time up to 10 minutes; after
  `4005`, in 10 minutes; after `4007`, as section 11 says but doubled up to 1 minute. These waits
  start over only once it has been registered for 10 minutes. An application may have it try at once
  when a person asks, or stop it for reasons of its own (a page that knows it was opened again in
  another tab).

So a member truly removed is told by proof at a new relay, if it still has a roster to show, or
while connected to its primary. One removed while it was away, in a network on an old relay, never
gets that proof: it registers in vain every 10 minutes, which costs the network nothing, for it is
not charged, and shows its person *the relay says this device was removed, unproven*, until they
remove it. Two copies of one identity settle it at once if both are new and the relay is. If the
relay or the newer copy is old, the older copy comes back after 10 minutes and takes the
connection, and an old copy stops for good at that: running two live copies of an identity remains
a mistake (section 11).

### 13.9 What is not protected

- **What was recorded before.** Sessions made the old way can be opened once a large enough
  quantum computer exists. Nothing done now changes that.
- **Who talks to whom.** The relay sees ids, sizes and times. So does anyone who can open the TLS
  around it: that TLS is hybrid only where both ends' libraries make it so, and its certificates
  are classical. Rosters given to the relay and registrations are inside that TLS alone. They hold
  public keys, ids and the relay's address, and no secret. Link's secrecy never rests on TLS.
- **The first message of a handshake.** `noise1` is sealed under X25519 alone. It holds the
  initiator's public key, a roster version and a time.
- **The crossing itself.** Until a member is recorded, its entry rests on classical keys: a quantum
  attacker can enrol its own key for it (13.5 is how that is noticed, not how it is stopped), can
  raise the stamp a responder keeps for it, and in an unmoved network can take its place in any
  session. A member paired before pins `networkKeyPq` on the word of an Ed25519 signature, and in
  an unmoved network accepts any roster on that word: whoever forges one can give it a false
  network, or revoke it for good. This holds for each member until it itself has a roster that
  records it and its peers; one kept from the moved roster is still where it was before. An old
  build put back on a member or a primary is open to the same while it runs; what it took on a
  primary goes no further than a person lets it (13.6), so an attacker's member confirmed by
  mistake is a member. In an unmoved network a forged roster of the highest version leaves none
  that could follow it: a primary that took it cannot move the network, and the way out is a new
  network. A client that loses its anchor is back before the crossing: it pins again on a classical
  signature, and a primary that does has every member enrol again. That is why the crossing should
  be done early, unrecorded members seen or revoked, and the anchor stored with the same care as
  the roster.
- **Expiry by obstruction.** Whoever can keep an updated member from the primary for the whole 30
  days of 13.5.1 gets it removed, and the person has to pair it again.
- **A withheld roster.** Whoever controls a member's relay connection can keep newer rosters from
  it, as a relay always could. It then goes on trusting a member that was revoked, and a former
  primary goes on taking itself for the primary, until one gets through.
- **Handover sessions** (13.6.1), wholly; and any update whose maker's signature is classical,
  however it is told. A second, ML-DSA signature on the build, required by the member that takes
  it, is the cure for a false build, though not for a genuine older one (13.6.1).
- **Denial of service.** It takes less than before: a quantum attacker on the way to the relay can
  pose as it, and close, drop and delay as a relay can. A new client gets over that by itself: it
  lasts as long as the attacker keeps it up, and up to 10 minutes more. (A forged roster is another
  matter: *the crossing itself*, above.) An old client stops for good at one forged `4008` or
  `4005`, as it does today at a hostile relay's. An attacker who breaks a member's Ed25519 key can
  also register in its place at an old relay, or at a new one while the member is unrecorded, and
  cut it off for 10 minutes each time.
- **A relay's roster cache.** At an old relay, or at a new one that holds no moved roster of the
  network (it pins nothing across a restart, nor once it has forgotten the network), a quantum
  attacker who has broken the network's Ed25519 key can put a false roster first. The network's
  members are then kept off that relay for as long as it holds it, which is while anyone is
  connected under it and up to `LINK_NETWORK_TTL` after; the way out is for that relay to restart,
  or the network to move to another. New members do not believe the false roster once they have
  pinned; old ones do, and those it leaves out stop for good.
- **A stolen device or seed.** It is that member, or that network, whatever the cryptography.
- **Deniability.** Today's handshake leaves no proof that a member took part. A signed one does:
  a peer can show others that a member shook hands with it at a given time, though nothing of what
  was said. This is a loss, accepted for signatures that need no further keys.
- **Side channels in a browser.** The TypeScript library claims no constant time, for ML-DSA
  signing least of all, and JavaScript gives no means to it.

### 13.10 Libraries

As found on 22 December 2026. "Reviewed" is said only where a review was found.

| | ML-KEM-768 | ML-DSA-65 | State |
|---|---|---|---|
| Go | `crypto/mlkem`, standard library since Go 1.24 | `crypto/mldsa`, standard library since Go 1.27 | ML-KEM was in Trail of Bits' audit of Go's cryptography (2025). ML-DSA came after it; no independent audit found. Both modules are on Go 1.27.1 |
| Rust | `aws-lc-rs` 1.20.0 | `aws-lc-rs` 1.20.0, which signs from a seed and with a context | AWS's maintained library over AWS-LC; it needs a C compiler, as `ring`, which the crate already uses, does. It takes no ML-KEM key from its seed `d || z`, only the expanded 2400-byte key, lets nobody fix `m`, and signs hedged only: 13.11 allows for that. Pure Rust: `ml-kem` 0.3.8 and `ml-dsa` 0.1.3, which can do these, but whose own pages say they were never independently audited; advisories against `ml-dsa` were fixed before 0.1.0 |
| TypeScript | `@noble/post-quantum` 0.7.1 | `@noble/post-quantum` 0.7.1 | Same author as the `@noble` packages in use. Audited by its author only (0.6.1, April 2026), and tested against NIST's vectors. No independent audit. 0.8.0 was out, but less than two weeks old, so the version before it is the one pinned |

**What an unaudited library can cost.** `@noble/post-quantum` is used because both halves of every
use stand together: if its ML-KEM or its ML-DSA were wrong, X25519 and Ed25519 are still there,
from other code. That holds for what a browser *agrees* and for what it *signs* alike:

- a session's transport keys need X25519's results as well as ML-KEM's;
- a session's `sig1` and `sig2` stand beside the X25519 static keys, and every other ML-DSA
  signature here (`roster`, `enrol`, `register`, and a `replaced`, which is that `register`'s)
  beside an Ed25519 one over the same matter, and both must verify. No ML-DSA signature is ever
  enough by itself.

So a fault in it gives nothing to an attacker without a quantum computer. What that reason does
**not** cover:

- **A quantum attacker.** Against one the classical half is gone, and everything rests on the new
  half alone. A fault there is then a break: of what was recorded, if ML-KEM's; of who a member is,
  if ML-DSA's.
- **A primary that runs the TypeScript client** signs rosters with it. A fault in that one
  signature, or a leak of the key, is the network's and not one member's.
- **Leaks while signing.** JavaScript cannot promise constant time (13.9). What leaks of an ML-DSA
  seed is of no use today, and is of use to a quantum attacker later. It does not lead back to the
  node's seed or to its classical keys (13.2).
- **What the two halves share:** the device's random source, the seed they are derived from, and
  the process they run in. Code that is malicious, and not merely wrong, reads the seed and needs
  no fault. The package is therefore pinned to an exact version and hash, as the other `@noble`
  packages are to be.
- **Wrong but consistent keys.** Keys are derived from seeds, so a later version that derived
  another key from the same seed would lock its members out. Vector group 2 is what catches it, and
  every new version of any of these libraries must pass it.
- **Refusing what is right.** A verifier that wrongly fails cuts members off. It lets nobody in.

Noise: Go's `github.com/flynn/noise` v1.1.0 has `IKpsk2` and `NNpsk2` and lets the PSK be set after
message 1. The Rust and TypeScript engines are Link's own and gain one token: `psk` calls
MixKeyAndHash, and in a PSK handshake every `e` is followed by MixKey of that public key (Noise
sections 9.1 and 9.2).

### 13.11 Vectors

Each implementation passes all that apply to it, and each side checks the other's file, as in
section 12. Existing vectors stay, for unmoved rosters and for the relay.

Vectors are made with deterministic signatures, and give every random input: the X25519
ephemeral keys; for ML-KEM the seed `d || z`, the expanded 2400-byte decapsulation key it makes, and
`m`; and also every result in between, `ek`, `ct` and `K` among them. What a library cannot be made
to do is replaced thus, and by nothing weaker:

- no key from `d || z`: the expanded key is loaded, and used with the vector's `ek`;
- no encapsulation with a given `m`: the responder's side is run with the vector's `ct` and `K` in
  place of the library's answer, and the library's own encapsulation is checked by decapsulating
  what it makes with the vector's key;
- hedged signing only: the vector's signatures are verified, the implementation's own are verified
  over the same bytes, and every byte that is not a signature is compared. Key generation from the
  seed is compared in full.

So an implementation keeps its handshake apart from where `ek`, `ct`, `K` and signatures come from.

1. **Primitives.** NIST's ACVP cases for ML-KEM-768 and ML-DSA-65 that the library can run as
   above, among them: an encapsulation key with a coefficient of q or more; a ciphertext of a wrong
   length; an altered ciphertext and the secret implicit rejection gives; for ML-DSA a repeated or
   unordered hint index, a response over its norm, a wrong length, a context that differs, and a
   hedged signature.
2. **Keys.** From a node seed and from a network seed: the ML-DSA seed, public key and pq digest,
   beside the unchanged ids.
3. **Rosters.** A moved roster with every member recorded and one with some unrecorded, each with
   the bytes both signatures cover; one of exactly 65000 bytes and one over. Invalid: either
   signature wrong; one of `networkKeyPq` and `signaturePq` alone; a `pq` of a wrong length; a
   primary without a `pq`; `signaturePq` made over a roster that still had `signature`. Every valid
   one is also run through the *old* clients and relay, which must accept it.
4. **Full size.** The full size of an unplaced version 1, of an unmoved roster and of a moved one,
   with no relay URL and with ones of 212, 213 and 214 bytes; adding the 290th member taken and the
   291st refused `roster-full`; 290 members placed at a URL of 213 bytes, and at one of 214 refused
   `roster-full`; an unmoved roster of 300 members, from which nine revocations are signed unmoved
   and the tenth moved; a relay URL with a character that JCS escapes; how many must go, of a
   network whose entries carry other fields too, which do not count.
5. **Acceptance.** Pinning at the first moved roster; then a newer unmoved roster, and one with
   another `networkKeyPq`, both refused. A moving, before and after, of an unmoved roster with a
   `pq` in an entry, which is left out, and is left out too of the next one a network above the
   limit signs unmoved; fields this document does not define, the roster's and an entry's, kept
   from a moved roster to the next, left out of the first moved one and of the next one signed
   unmoved, and kept in placing. An anchor that is not a valid moved roster, refused `invalid`. A
   member starting with an anchor beside a newer stored roster: unmoved, on the anchor; moved with
   the same `networkKeyPq`, on the stored one, and `revoked` if that does not list it. A primary
   returning to a stored roster that differs from the anchor only in version and in lacking every
   `pq`, signed at once; and to one that adds a member with a `pq`, removes one and has another
   `x25519` for a third, for which nothing is signed until each is answered, with the roster signed
   for each answer; the same after a restart in the middle of the wait, with one answer given and
   with none, where no roster has been handed over for storing and the same questions stand; a
   revocation of an id a question is open about, which is its answer and signs at once when it is
   the last; a revocation and a `resign` of an id in both, which leave the questions open and take
   the member off the roster signed in the end; an addition refused `roster-full`, and taken once a
   removal is confirmed, with a restart after that, which keeps both answers; a stored roster that
   leaves out the primary, one that names another and one with `relay` `""`, nothing asked for any
   of these; a stored version 2^32 above the anchor's, passed, and one of one more and one of 2^53
   − 1, numbered above the anchor alone; a moved roster that arrives in the wait: newer than both,
   settling; newer than the anchor alone, taking its place with the questions compared again, or
   settling where the stored version counts as forged; one that lists a member revoked in the wait,
   settling or not, after which that member is off the next roster signed; one that names another
   primary, after which nothing is asked or signed and the revocations taken are told; the same to
   a node about to claim, which goes on, and whose claim leaves out a member revoked in the wait,
   or is `revoked` if it is not listed; one of exactly the stored version, after which the next is
   signed at once; an addition that fits only because a member was revoked or resigned in the wait;
   `issuedAt` with a clock behind the anchor's, and with a stored one far ahead. A placing of a
   moved roster and of an unmoved one. A `resign` whose `ts` is 10 minutes from the primary's
   clock, taken.
6. **Noise.** Public vectors for `IKpsk2` and `NNpsk2` with this suite.
7. **Sessions.** One whole handshake: every input, `prologue`, `psk`, `M1`, `M2`, both frame
   bodies, the handshake hash, both transport keys and the first message each way. Refused, with
   the step that refuses, what is answered, whether the failure budget is spent and whether the
   stamp was stored: a flipped byte in each field of each body; `ek` swapped with its own valid
   signature; an init replayed to another responder or under another id; an ML-DSA key that does
   not match `pq`; `sig1` under `sig2`'s context; an old init from a member (`refused` 2) and from
   an id off the roster (`refused` 1); another suite; an index of 0; a body one byte short and one
   long. For each refused resp, whether the handshake goes on: after a malformed one and one of
   another index the genuine resp is still taken, after any other it is not. A version above 2^53 −
   1, read as that.
8. **Bare sessions.** A `message` on one ends it; a roster that records both makes it whole; one
   that records the peer with another key ends it; the side ahead sends its roster before its first
   `message`, within 250 ms of another roster to the same peer; the side behind waits, takes it and
   sends; a hint and a push from a version with the top bit set, read by its low 63 bits; no wait
   between two sides with unmoved rosters, nor for one whose moved roster records both; a send that
   fails `unrecorded` with the primary away, and goes, with nothing done at the device, once the
   primary is back and has recorded it.
9. **Enrolment and expiry.** The signed bytes and message; refused: either signature wrong, another
   key than the handshake's, a member recorded with another key; each told to the application with
   its reason, and again only as often as 13.5 says. No time in it: one made a year before, sent
   again, taken for an unrecorded member and recording the same key; without effect for a recorded
   one, for one revoked and for one revoked and paired again with the same seed; two members
   registered with clocks 10 minutes apart, one the primary, enrolled at once. A member whose own
   entry has another's `pq`. Expiry, on clocks of the test's: 30 days counted with the warning
   shown at 23, expired then and not a step before; the warning shown at 29, expired at 36; never
   shown, not expired at 400; a warning after a refused enrolment, with the reason; the wall clock
   set a year on and back, no change; the monotonic clock jumping a day between two pings, nothing
   added; 75 seconds between them added and 76 not; the primary off for 40 days, waiting for
   answers, and unregistered, nothing added; a restart with the counts, and one without them, from
   0; an enrolment taken as the count ends, kept; a client that sees no pings, counting by its
   `usage` asks; two that expire together, both gone from the one next roster, a single version up.
10. **Pairing.** One whole exchange with its frames as cut; a wrong code, failing at P2 for the
    newcomer and at P3 for the primary; P1 in one, two and three pieces; an empty piece, first and
    last; P1 and P2 a byte short, a byte long and with another first byte; one over the limit; a P4
    whose roster is not moved, and a P4 that refuses `roster-full`. The `psk` of a code typed in
    lower case with `o`, `i` and `l`. Parameters `v=2`, a `v=1` refused, and codes of 24 and 26
    characters refused. The pairing link and the https form built from the same parameters, with
    and without a code id, and read back; the text a QR code holds, and the three a scanner takes;
    an https address with the parameters in its query, refused.
11. **Registration and closes.** The signed bytes; for the relay, each refusal of 13.8 with its
    close code; a registration without the new fields taken for an unrecorded member and refused
    for a recorded one; an unmoved roster, one with a `signaturePq` that does not verify and one
    with another `networkKeyPq`, each presented and pushed against a moved one held, with nobody
    closed; a node that only the roster set aside lists; a member the held roster has removed,
    presenting an older one; one without a roster. A member revoked, one resigned and one expired,
    each sent the roster before its `4008`, and a node that showed no roster, an invalid one or
    another network's sent none. A newer roster adopted though its presenter does not prove itself;
    one set aside from a node the relay's own lists, answered with the lower version and no roster.
    A compact record: restored by its own roster, and not by one of the same version, ids and
    digests whose `signaturePq` does not verify. For the client: a bare `4008` and a bare `4005`,
    both retried; each with its proof, both final; a `replaced` with either signature wrong, not
    final; one made from the client's own earlier registration, with its clock set back and a
    restart in between, not final. For a client without a roster: one that lists it, taken; one
    from before it joined, one of a version below its stored one and one with another key for it,
    none taken and none final; a holder of the network seed that knows no version, signing nothing
    until confirmed.
12. **Pacing**, on a clock of the test's: the handshakes in flight, their order, timeouts and waits
    at `R` of 0, 16384 and 1048576.
13. **The crossing**, in `test/`, against real old builds: an old network moved with nobody pairing
    again; each cell of 13.6's table; a new client on an old relay and the reverse; a primary and a
    member taken back to an old build and forward again, with everyone still recorded; the same
    with a member paired and one revoked by the old build, each through an old relay and a new one,
    before and after the answer; a stored roster stripped of its new fields; a new member with an
    old primary, waiting, told `primary-old`, and going on by itself once the primary is updated; a
    handover from each side, its payloads without the top bit, and its end; on it a roster, a
    `roster-request`, a `resign` and a message of two fragments, each dropped with the session
    going on, a message to send of 65518 bytes refused, and one that passes 1 MiB on the session,
    and an ordinary send that does not use it; none for a node that is not the primary; a member
    that expires, told by a new relay and by an old one, and pairs again with the same seed; no old
    handshake ever sent to a recorded member, whatever a hostile relay drops, forges or answers.

### 13.12 Sources

FIPS 203 and FIPS 204 (NIST, August 2024). RFC 10024, hybrid key agreement for TLS 1.3 (August
2026). The Noise Protocol Framework, revision 34, sections 7 and 9. RFC 5869, HKDF.
`draft-irtf-cfrg-cpace-21`, section 10.12; RFC 9807, OPAQUE; `draft-vos-cfrg-pqpake-05`. Backendal,
Bellare, Günther and Scarlata, *When Messages are Keys: Is HMAC a dual-PRF?* (CRYPTO 2023).

Three points where this section leaves a source's letter: FIPS 204 has ξ come fresh from an
approved random generator, and here it is derived by HKDF from a seed that did; RFC 10024 joins
its two secrets by concatenation inside TLS's own transcript, and says that its security does not
carry over to other protocols by itself, so 13.4 makes its own argument; and an ML-DSA key is
listed by digest rather than whole.
