# Wire protocol

Nodes talk over TLS 1.3 with post-quantum key exchange and post-quantum node authentication. This
file gives the transport profile and the session policy, node identity, the message framing and the
route catalogue, the hello, the online attestation, the forger link, the limits and the refusal
codes. The API and the indexer are in `api.md` and `indexer.md`; the signing messages are in
`README.md`; the witness encoding used by the attestation is in `primitives.md`.

Integers are little-endian except in the frame header (below), which is big-endian.

## Transport profile

| Property | Value |
|---|---|
| Protocol | TLS 1.3 only. TLS 1.2 and earlier are not compiled in. Every connection is `wss://`; there is no plaintext fallback |
| Handshakes | Full handshakes only: no session tickets, no session storage on the server, no resumption on the client, no early data (`max_early_data_size` 0), no post-handshake client authentication, no server name sent by the client (a peer is named by node id), no TLS key log |
| Key exchange | `X25519MLKEM768` only. A peer that offers anything else fails inside the handshake, before either side signs; the negotiated group is checked after every handshake on both sides |
| Cipher suite | `TLS13_AES_256_GCM_SHA384` only, compared after every handshake |
| Signature scheme | ML-DSA-65 (TLS signature scheme code point `0x0905`) only; the verifier advertises and accepts nothing else |
| Authentication | Mutual. Each side presents its ML-DSA-65 node key as a raw public key (RFC 7250) and signs the handshake transcript with it. The key is the 1974-byte SubjectPublicKeyInfo below; nothing of X.509 is parsed |
| Handshake kinds | Only a full handshake. A handshake that went through a HelloRetryRequest is refused on both sides |
| Handshake time | A handshake that has not finished within 10 seconds of the first byte of the connection is dropped |

**After every handshake**, before the first application byte is read, both sides check that the
version is TLS 1.3, the kind is a full handshake, the group is `X25519MLKEM768`, the suite is
`TLS13_AES_256_GCM_SHA384`, and the peer presented exactly one key and it is a canonical
SubjectPublicKeyInfo of an ML-DSA-65 key. The TLS library cannot report which signature scheme the
peer used, so the scheme is enforced by the verifier (the one accepted algorithm) and this check
looks at the key. Any failure closes the connection (`tls_profile_violation`).

**Raw public key encoding.** The SubjectPublicKeyInfo of an ML-DSA-65 key is the 22-byte prefix
`308207b2300b0609608648016503040312038207a100` followed by the 1,952 key bytes. The prefix is a DER sequence of
1,970 bytes (`30 82 07b2`) holding the algorithm identifier for ML-DSA-65
(OID 2.16.840.1.101.3.4.3.18: `30 0b 06 09 60 86 48 01 65 03 04 03 12`) and a bit string of 1,953
bytes (`03 82 07a1`) whose first byte, the number of unused bits, is `00`. A verifier checks: exactly
one certificate entry, the exact prefix, the exact length (1974), a `t1` part of the key that
is not all zero, and, when the peer is expected, that the key hashes to the expected node id.

**Node identity.** `node_id = TH("heartwood/node-id/v1", u8 scheme ‖ node key)`, with the scheme byte
`0x02`. There is no certificate authority. The identity is derived after the handshake from the one
key the transport authenticated, because a verifier is shared by all connections and cannot hand an
id to one of them.

```example node_identity
key = example key alice
spki_prefix_hex = 308207b2300b0609608648016503040312038207a100
spki_prefix_length = 22
spki_length = 1974
node_id = d3ccd06b5ab6a46faf27f746eda8af0f36ddefe0a01c1aeb514901dc7b0b0665
```

**Separation from signing.** The input of a TLS 1.3 signature (CertificateVerify) is 64 bytes of
`0x20`, a context string (`TLS 1.3, server CertificateVerify` or `TLS 1.3, client CertificateVerify`,
33 bytes each), a zero byte and the 48-byte transcript hash: 146 bytes, starting with
`20`. Every signing message of this specification starts with the tag length (at most 64) and then
the letter `h` (`0x68`) of `heartwood/`, for example `1d6865…`; no signing message can equal a TLS signature
input. A node builds a TLS signing payload only from bytes shaped as such an input and refuses every
other message.

### Who signs, and what a dial reveals

A TLS 1.3 server signs its handshake flight before it learns who the client is. A client that dials
a node it knows by node id checks the server's key against that id **before it signs anything**, so a
client pinned to a node never signs for another. A server cannot do the same: every client whose hello
the profile accepts, a HelloRetryRequest handshake included, costs the server one key exchange and one
ML-DSA-65 signature. The accept-time refusals and the handshake limits below are the only defence
against that cost.

### Dialling

- A dial to a node known by id (a seed entry, a peers-list entry, a relay, a registered validator) is
  pinned to that id: another key is refused before the client signs or sends anything.
- A dial to an operator-supplied address with no id accepts any well-formed ML-DSA-65 key from the
  server and authenticates nobody. A caller that has an id never falls back to this form when a lookup
  of the id comes back empty.
- On the listening side, a connection from an address that is pinned to a key and does not present
  that key is ended.

### Validator check

The check depends on the kind of connection.

- **A peer** (any connection that is not a forger link) whose hello names a validator must present
  a node key that validator registered (role 3). A relay hosts several validators that share its one
  node key, so the check is a set lookup after the handshake and passes for whichever hosted
  validator the hello names.
- **A forger link** whose hello names a validator must present, as its TLS client key, the
  consensus key (role 2) of that validator that is active for the round or pending for the next
  (see The forger link). A forger registers no node key for the link.

A key that fails its check is refused with `validator_key_mismatch`. The `node_id` of a link is the
id of the presented consensus key, `TH("heartwood/node-id/v1", u8 scheme ‖ key)` like any node id; the
hello's `nodeId` must equal it (`node_id_mismatch`). The TLS profile is unchanged by either check.

## Session policy

- **One session per node id.** A newer authenticated session of the same node id replaces the older
  one only after its own handshake has finished; a connection that has not finished its handshake
  evicts nothing. A forger link has one session per consensus key (see The forger link).
- **Bans and scores** are kept per node id and per source address and subnet. A ban on the address or
  the subnet refuses a connection at accept time, before any ML-DSA work, so a peer that makes a new node
  key for every connection stays banned by its address. A banned node id is known, and refused, only once
  the handshake has shown the peer's key.
- **Admission.** Handshakes are rate-limited per source address, per /24 (IPv4) or /48 (IPv6), and in
  total; inbound connections are
  capped per subnet (a development network may raise the cap for loopback). A connection that fails
  the post-handshake check, the hello or the validator check is closed and the peer is scored.
- **Outbound peers** are spread across subnets, up to 2 per /24 (IPv4) or /48 (IPv6), except when private IP ranges are allowed. A relay may run privately behind
  sentries, public relays that carry no validator identity.
- **Misbehaviour** accumulates in a score; the peer is banned when the score crosses a limit.
- **Finality conflicts.** A peer whose chain conflicts with the node's finality (`docs/finality.md` section 7) is
  disconnected for the period of the option `finalityConflictDisconnectSeconds` (`config.md`): its node id's sessions
  are refused and not dialled until the period ends. It is not scored or banned, and its address and subnet are not
  limited.
- **No weaker transport.** The listener has no plaintext port, and a dial that does not complete the
  profile is not retried in plaintext.

## Framing and routes

Messages are WebSocket messages inside the TLS stream. Each carries one frame:

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | version | 2 in the dialer's hello (the first frame of a connection), 0 in every other frame |
| 1 | 1 | type | 0 hello, 1 ping, 3 request or response, 9 error |
| 2 | 4 | id | `u32` big-endian, the request id; at least 1 |
| 6 | 2 | status | `u16` big-endian; 200 for a request and for success; 400 to 599 for an error: 499 fails the request and leaves the socket open, any other error status fails the request and closes the socket |
| 8 | 1 | path length | in bytes, 0 to 255 |
| 9 | 1 | socket length | in bytes, 0 to 100 |
| 10 | 2 | heartbeat interval | `u16` big-endian, milliseconds; set by the server's hello reply |
| 12 | 2 | heartbeat timeout | `u16` big-endian, milliseconds; set by the server's hello reply |
| 14 | path length | path | the route id, ASCII |
| 14 + path | socket length | socket id | opaque, set by the server |
| after | rest | payload | the message |

A frame shorter than 14 bytes, with a type other than the four, with a version other than the one
its place requires, with an id of 0, with a status that is neither 200 nor in 400 to 599, with a path
or socket that runs past the frame, with a socket length above 100, or with a path that is not
ASCII, is refused (`bad_frame`). PROVISIONAL (hello-layout): the refusals of the version, the id and the status. The path is a route id such as `p2p.peer.getStatus`; the first frame of a connection is
the hello (type 0), a request is type 3 with the route id as its path and the next request id, and a
response carries the id of its request. A ping (type 1) is sent by the server every 15 seconds and
answered by the client within 5 seconds with a type 1 frame; every received message restarts the
timeout. A node does not use the WebSocket protocol's own ping and pong frames; one received ends the connection.

### Route catalogue

| Route id | Who may call | Request | Reply |
|---|---|---|---|
| `p2p.peer.getPeers` | any peer | none | up to 2,000 entries, each an address and port and a node id |
| `p2p.peer.getCommonBlocks` | any peer | 1 to 10 block ids | the highest of them the node has |
| `p2p.peer.getStatus` | any peer | none | the tip header (249 bytes) and the newest attestation per validator the node holds (at most `activeValidators`) |
| `p2p.blocks.getBlocks` | any peer | a height and a block count of 1 to 400 | blocks after that height |
| `p2p.blocks.postBlock` | any peer | one block | an acknowledgement |
| `p2p.transactions.getUnconfirmedTransactions` | any peer | an exclusion list of up to 15,000 transaction ids | up to 1,000 transactions of the pool |
| `p2p.transactions.postTransactions` | any peer | up to 40 transactions, or up to the pool's per-request count (`maxTransactionsPerRequest`) when that is higher; a relay posts at most 40 at once | an acknowledgement |
| `p2p.internal.getCurrentRound` | forger link | none | the round and its forging order |
| `p2p.internal.getSlotNumber` | forger link | a time | the slot at that time |
| `p2p.internal.getNetworkState` | forger link | none | the network's view of the chain |
| `p2p.internal.syncBlockchain` | forger link | none | a request to download blocks |
| `p2p.internal.emitEvent` | forger link | an event | an acknowledgement |
| `p2p.internal.getAttestationRequest` | forger link | none (a long poll) | the round to attest, or nothing when the poll times out |
| `p2p.internal.postAttestation` | forger link | one attestation object | an acknowledgement |
| `p2p.internal.getOwnLatest` | forger link | one validator account (64 lowercase hexadecimal digits) | that validator's account and the height of its latest block on the relay's current chain, 0 when it has none (a relay of the finality release serves it) |
| `p2p.internal.getFinalityView` | forger link | `{"validators":[...]}`: at most 53 distinct accounts (64 lowercase hexadecimal digits each), possibly none | `{"tipHeight","tipId","expectedMaxHeightPrevoted","finalizedHeight","ownLatest":[{"validator","height","withheldUntilRound"},...],"setSequence"}`: the relay's tip (height and id), the `maxHeightPrevoted` expected of the next header, the finalized height on the chain of the tip, one entry for each account asked, in the order asked, and the set sequence of the round of the block after the tip (a relay of the finality release serves it). An entry is the `getOwnLatest` answer (the account and the height) and `withheldUntilRound`, that validator's withheld bound (`docs/finality.md` section 9.3, `r + R` for evidence in round `r`): the rewards of its blocks whose round is below it are withheld, and it is 0 when none are. `setSequence` is the sequence that the block after the tip carries in its validator-set hash (`docs/finality.md` section 5: the count of gated changes and recoveries on a network that enforces finality, 0 on any other); under rounds by slot it is that of the round of the slot the relay's clock is in, the round whose seats the relay's round answer gives. In a slot whose round no block can open on the relay's chain, because a due recovery record is not applicable there (`docs/finality.md` section 14.2), the round answer refuses the slot and the view carries the tip's `setSequence` and `expectedMaxHeightPrevoted`. Both are unsigned 32-bit integers written only when they are not 0, `setSequence` as the object's last member and `withheldUntilRound` as its entry's last; a reader takes an absent one as 0 and refuses one written as 0, so the writer gives each view one text and on a network that does not enforce finality the reply is the text it was before the two existed. Both bodies have exactly these members and no others, and the reply is at most 207 bytes plus 133 for each account asked, less one when any is asked (7,255 bytes for 53 accounts). A relay that cannot give the view answers a graceful error (499) whose message is `finality view unavailable`; the link stays open |

Blocks and transactions travel as opaque bytes in the formats of `blocks.md` and `transactions.md`.
Public routes carry protobuf messages and internal routes carry JSON; the field-level schema of those
messages is the codec's and is frozen with the wire gate, not here.

> **PROVISIONAL (hello-layout).** The names of the two attestation routes of the forger link and
> the long-poll shape are this specification's proposal, because the forger has no listener and the
> relay must ask it.

## The hello

After the TLS handshake and the WebSocket upgrade, each side sends a hello. The dialer's hello is the
first frame (type 0); the accepting side's hello is the payload of its reply to that frame. The hello
carries these fields:

| Field | Meaning |
|---|---|
| `chainId` | The network's chain id; a different value disconnects (`chain_id_mismatch`) |
| `genesisHash` | The genesis hash; a different value disconnects (`genesis_mismatch`) |
| `protocolVersion` | The `protocolVersion` of the latest milestone entry at or below the sender's tip that sets it (`config.md`). Peers are compatible when the two `protocolVersion` values are equal; or when exactly one side announces an activation (`next` set) whose version equals the other side's `protocolVersion`: the announcing side is about to pass what the other has passed; or when the peer's `protocolVersion` and `next` are exactly the pair the judging node's own milestones give at some tip at or above height 1 (the version at that tip and the first entry above it that sets one, or none above the last): the peer is only behind or ahead on the same schedule, such as a node syncing from genesis; or when the peer's `protocolVersion` is the version of the judging node's own `next`, whatever the peer announces: the peer has passed the step the node is about to take, such as peers past the first of two scheduled steps judged by a node whose release knows only that first step and that is still behind it (a version of a later step is not admitted this way). Each side judges with its own milestones; the hello carries no tip height. The third and fourth cases are for ordinary peers: a forger link is judged by the first two and by its own rule for the next block. Otherwise `incompatible_protocol` |
| `next` | Height and `protocolVersion` of the first milestone entry above the tip that sets one, or none; an unknown one (not the node's own, above its version, and not an entry of its milestones) is only a warning, never a disconnect |
| `nodeId` | Must equal the id of the key the transport authenticated (`node_id_mismatch`) |
| `validator` | Optional: the validator address the peer claims (`validator_key_mismatch` if its node key is not the presented one) |
| ports | The peer's listening ports: peer-to-peer, API, indexer |
| `version` | The software version |

> **PROVISIONAL (hello-layout).** The serialization below, and the compatibility rule above, are this
> specification's.

Layout (`has_validator` decides the offsets after it):

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `layout` | `u8`, 1 |
| 1 | 8 | `chain_id` | `u64` |
| 9 | 32 | `genesis_hash` | |
| 41 | 2 | `protocol_version` | `u16`, 1 to 65,535 |
| 43 | 4 | `next_height` | `u32`, 0 for none |
| 47 | 2 | `next_protocol_version` | `u16`, 0 exactly when `next_height` is 0 |
| 49 | 32 | `node_id` | |
| 81 | 1 | `has_validator` | `u8`, 0 or 1 |
| 82 | 0 or 32 | `validator` | present only if `has_validator` is 1 |
| `v` | 2 | `p2p_port` | `u16`; `v` is 82 or 114 |
| `v` + 2 | 2 | `api_port` | `u16` |
| `v` + 4 | 2 | `indexer_port` | `u16` |
| `v` + 6 | 1 | `version_len` | `u8`, 1 to 32 |
| `v` + 7 | `version_len` | `version` | printable ASCII |

- `next_height` 0 means no activation is scheduled, and then `next_protocol_version` is 0; otherwise
  both are non-zero. `protocol_version` is 1 to 65,535.
- A port of 0 means the peer does not offer that service (a forger sends 0 for all three).
- `version` is the software version, `version_len` is 1 to 32 and every byte is printable ASCII
  (`0x20` to `0x7e`).
- A hello that is cut short, has bytes left over, has another `layout`, a `has_validator` above 1, a
  protocol version of 0, a half-set activation, or a version out of these limits is `bad_hello`. The
  size is 90 to 153 bytes. Everything else (the chain id, the genesis hash, the node id, the
  compatibility of versions) is checked after the hello is read, and a mismatch is answered with its
  code and then disconnects ("Refusal codes of this file").
- A dialer's hello whose frame version is not 2 is refused with the reference text "Incorrect protocol version (expected 2 but received v)", where `v` is the version it carried, and not with `bad_frame`; every other frame is judged by the frame rules above.

```example hello
hello_plain_length = 94
hello_plain_hex = 01146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e0100000000000000d3ccd06b5ab6a46faf27f746eda8af0f36ddefe0a01c1aeb514901dc7b0b066500146c156c166c05302e342e32
hello_forger_length = 126
hello_forger_hex = 01146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e0100e80300000200d3ccd06b5ab6a46faf27f746eda8af0f36ddefe0a01c1aeb514901dc7b0b066501616161616161616161616161616161616161616161616161616161616161616100000000000005302e342e32
```

The first hello has no validator, no scheduled activation, ports 27668 to 27670 and the version
`0.4.2`; the second is a forger's: it claims the validator `6161…61`, announces an activation at height
1000 to protocol version 2, and has all three ports 0. Both use chain id 27668, the stand-in genesis
hash of `README.md` and the node id of the key `alice` above.

A node may also warn its operator when a peer or a seat announces an activation it does not know.
Fewer than the finality supermajority of the seats never make it halt or refuse to forge; at that
supermajority a relay holds below the activation (see "Announced activations"). A separate
minimum software version,
`p2p.minimumVersions`, keeps known-bad software off the network (`config.md`).
When the election entry is scheduled, advertise `next = (H, 3)` before H. From a local
tip of H, require protocol 3 or a compatible announced transition and software
`>=0.2.0`. A relay catching up on 0.2.0 with the matching announcement can still sync.

### Announced activations

A node warns its operator when a peer announces an activation `(H, v)` it does not know: the
peer's `next` is not the node's own, `v` is above the node's `protocolVersion`, and no entry of the
node's milestones sets `v` from `H`. The node counts
such announcements in seats, not in peers. A seated validator of the node's round counts toward
`(H, v)` when one of the node keys it registered (role 3) is the key the transport authenticated
for a peer whose hello announces `(H, v)`, or who announced exactly `(H, v)` and has since crossed
it (its hello states a `protocolVersion` of `v` or more, which the node refuses as
`incompatible_protocol` unless it is the version of the node's own next step). A seat counts only toward an activation it named: a peer that runs `v`
or later without the node ever having heard it name `(H, v)` names no height and counts for
nothing through its hello (its own attestation, below, carries the height). A relay that hosts
several validators counts once for each of them; a peer whose key no seated validator registered
counts for nothing. What a peer stated is kept after its session closes and is replaced by its
next hello; once a peer has crossed the activation it announced, its hello names it no more (or
names a later one) and the node keeps the crossed activation, up to four, the highest versions.
The statements of keys that no seated validator registers any more are dropped.

A seat also announces for itself, in the online attestation its consensus key signs (see "Online
attestation, version 2"). A forger whose milestones schedule an activation names it in the version
text: the entry above height 1 with the highest height that raises the protocol version, as
`+at.H.v`. The text is the same every round and stays after `H`, so a seat that has crossed still
names it. A seated validator of the node's round counts toward `(H, v)` when its own newest
verified attestation names `(H, v)`, whichever peer carried it: only the validator's consensus key
can make that signature, the signing message is bound to the chain id and genesis, and an
attestation counts only in its round or the next. An attestation of a lower round than the one the
node holds for the validator changes nothing; a newer one replaces it, so a seat whose newer
attestation names nothing, or another activation, no longer counts toward `(H, v)`. A tag for an
activation the node's milestones schedule, or with `v` at or below the node's own protocol version,
is ignored, and so are the attestations of validators that hold no seat. A seat counts once,
whether its relay's hello, its own attestation or both vouch for it. A relay that predates the
tag verifies and forwards the attestation unchanged and shows its text as an opaque version.

The warning, the relay's `/network/status` (`api.md`, section 4.2) and the doctor's `sync.state`
name the activation with its count of seats.

A relay holds when the seats that count toward one such activation `(H, v)` reach the finality
supermajority of the network's seats (`threshold(seats)` of `finality.md`, 36 of 53), and never
for fewer. Of the activations that reach it, the lowest `H` holds. While it holds:

- it applies no block at or above `H`: a block there, or a branch that needs one, is refused
  with no fault held against the block or its sender, and no block below `H` is taken back;
- it refuses its forgers the round of every block at or above `H` (`upgrade_required`), and the
  forger's network state reads as held;
- `/network/status` reports `synced: false` with stage `upgrade_required` once its next block is at
  or above `H` (the tip is at least `H - 1`); a relay held far below `H` still reports `idle` or
  `syncing` as usual, and `metadata.unknown_activation` names the activation (`api.md`, section 4.2).

A relay whose tip is already at or above `H` when it learns of the activation holds at its tip
and says so; it takes nothing back by itself (`heartwood snapshot rollback --network <network>
--height H` after the upgrade, if the new release refuses that store). The relay keeps what the peers stated and what
the seats' attestations announce in its data directory (`activation-record.json`, readable by its
own user only; a file of the earlier format, statements only, is still read), so a restart of the
same software holds again before any peer speaks. A seat whose newest attestation names nothing is
kept with that round, so an older attestation that names an activation does not count after a
restart either. The hold lifts when the relay runs software whose
milestones schedule the activation, or when fewer seats announce it. The hold is the node's own
policy, not a rule of the chain: to the network a held relay is a relay that is behind.
A hello below the milestone floor is answered with `incompatible_protocol`, the same
code as a protocol mismatch. Check existing sessions again when the protocol changes.
A release stamp such as `v0.2.0-testnet.1` never replaces the plain `0.2.0` in the hello.

## Online attestation, version 2

A validator's consensus key attests that its forger is online. One attestation per validator per
round:

```text
body    = [32] validator ‖ u32 round ‖ u8 version_len (1 to 32) ‖ version (printable ASCII)
digest  = TH("heartwood/attestation/v1", body)
message = SM("heartwood/sign/attestation/v1", digest)
object  = body ‖ W      with W a witness of one entry
```

| Part | Offset | Size | Field | Rule |
|---|---:|---:|---|---|
| body | 0 | 32 | `validator` | the validator account's address |
| body | 32 | 4 | `round` | `u32` |
| body | 36 | 1 | `version_len` | `u8`, 1 to 32 |
| body | 37 | `version_len` | `version` | printable ASCII (`0x20` to `0x7e`) |
| `W` | 0 | 1 | count | 1 |
| `W` | 1 | 1 | scheme | `0x02` |
| `W` | 2 | 1 | member | 0 |
| `W` | 3 | 2 | `key_len` | `u16`, 0 |
| `W` | 5 | 2 | `sig_len` | `u16`, 3,309 |
| `W` | 7 | 3,309 | signature | ML-DSA-65 |

> **PROVISIONAL (hello-layout).** The byte layout of the object; the body fields, the signing rule
> and the validity window come from the design, not from this layout.

`W` is a witness of `primitives.md` with one entry: the count 1, the scheme `0x02`, the member 0 (a
consensus key is a single key, so its signer is member 0), `key_len` 0 (the key is never carried: the
verifier takes the validator's consensus key from its state) and the signature. The object is `body`
(38 to 69 bytes) followed by 3,316 bytes and nothing else, 3,354 to 3,385 bytes in all. Any other
shape, a count, scheme, member or key length other than these, a signature length other than 3,309,
a cut or longer object, or a version outside the limits, is `bad_attestation`.

**Optional signed release.** The version text can carry two values as
`software_version+hw.release`, for example `0.2.0+hw.v0.2.0-testnet.1`. The literal `+hw.`
introduces the exact build stamp, including a leading `v` when present. The software version
is three dot-separated decimal numbers. The release has the same three-number form, optionally
prefixed with `v` and optionally followed by `-` and one or more dot-separated identifiers.
Each identifier contains one or more ASCII letters, digits or hyphens. The entire version field
still fits in 32 bytes. A forger with no stamp, an invalid stamp or a combination that would be
too long signs the software version alone. It never truncates a stamp.

**Optional announced activation.** A forger whose milestones schedule a protocol activation
(see "Announced activations") signs `software_version+at.H.v`, for example `0.3.0+at.36000.3`,
with `H` and `v` written in decimal without leading zeros, neither 0. The release then follows in
compact form when it fits: `.r` when the release is `v` followed by the software version, and
`.r.pre` when it is `v`, the software version, `-` and the prerelease identifiers `pre`, for
example `0.3.0+at.36000.3.r.testnet.1` (28 bytes) for the release `v0.3.0-testnet.1`. A reader
rebuilds the release from the software version. A release of any other form, or one that would
not fit, is left out: the activation comes first, and while a forger announces one its release
label may be missing from the signed text. When `+at.H.v` itself would not fit, the forger signs
the text without it (and so announces nothing) and logs that once at its start. A text with `+at.`
that does not follow this form is an opaque software version that announces nothing.

The length and all version bytes are signed together. A reader verifies the original bytes before
interpreting the text for display. Any other printable version within the existing bounds remains
an opaque software version with no release. Earlier relays verify and forward any of these forms
unchanged and may display the combined text: a relay from before the activation tag shows
`0.3.0+at.36000.3.r.testnet.1` as the software version, with no release. Appending bytes after the witness would invalidate the object.
The peer hello and the software version gate continue to use the plain software version.

**Signer and validity.** The signature is made by the validator's consensus key that is active for
`round` (a pending key signs only from the round in which it becomes active), by the forger when its
relay asks over that validator's authenticated link. An attestation is valid while the verifying
node's round is `round` or `round + 1`. A node verifies it with the consensus key its state holds
as active for `round`. The key active for `round` is the validator's consensus key in that round
whether it held a seat in it or waited for one. For an attestation of the previous round it does
not count one signed with a key that was replaced at the start of the current round. The node's
round for this window is the round of its tip. An attestation of the round that has just ended, made by a key enacted at the start
of the next round, stops counting when the block that ends the round is applied; this does not shorten
the window for a key that did not change. The attestation must name a registered
validator, since otherwise no key can verify it; a node ignores an attestation it cannot verify
(`bad_attestation` when the object is malformed, silence otherwise).

**Keeping and forwarding.** A node keeps the newest valid attestation per validator (the highest
round) and forwards it in its status replies, within the limit of the next paragraph. The forging
gate counts each validator once, however many keys its forger's key file lists.

**Which attestations a reply carries.** A status reply carries at most `activeValidators`
attestations, and a reader looks at no more than that many. The validators called seated here are
those that the round of the node's tip seats and those that the next round seats. When the node
holds no more attestations than the limit, the reply carries all of them: the seated validators
first, then the others, each group by highest round and then by address. When it holds more, the
reply still carries exactly `activeValidators` of them, but keeps at least `min(U, 16, ⌊activeValidators / 3⌋)`
places for validators that are not seated, `U` being the number of their attestations the node holds
(with fewer than 8 seats nothing is reserved); if the seated attestations held do not fill the other
places, the unseated ones take what is left as well. The reserved places go first to the unseated
validators that the node holds as hosted, then to the others, lowest rank first. A validator is
marked hosted when a valid attestation of it arrives over one of the node's own forger links, and the mark
is kept for the validator, not for that object: it clears only when the node no longer holds an
attestation of the validator that counts (the attestation has left its two-round window, or its key
changed), at the next reply the node builds. Unlinking the forger, the validator being seated, and a
peer's attestation replacing the one the forger posted do not clear it. The rank of a validator is the first eight bytes, read
big-endian, of the SHA-256 of a rotation key, the validator's address and the node's round (as 8
bytes, big-endian); the rotation key is the SHA-256 of the node's id followed by a 32-byte secret
that the node draws at random when it starts and never stores or sends. So different nodes, and
one node in different rounds, offer different attestations, and nobody else can compute which. The
seated attestations that give way to the reserved places are those of the lowest rounds, and
among equal rounds those of the higher rank. Where no places are reserved, the reply is the first
`activeValidators` attestations of the order above. None of this changes an object, a field or a
route, and a node's choice binds no other node; but a receiver feels it. The forging gate counts a
seated validator through a peer only when that peer's latest reply carried its attestation (the
validators attributed to a peer are replaced by each reply that is read), so an attestation a reply
leaves out stops counting through that peer at once. A reply that reserves places still carries
all the seated attestations its node holds, up to `activeValidators` minus the reserve of at most
`⌊activeValidators / 3⌋` and 16: of those it holds, at least 37 of 53 when it holds that many, against
the 27 that the gate needs. Seated here includes the next round's seats, so at a seat change one of
the attestations carried can be that of a validator that leaves, and the count for the next round's
gate is 36. A reader applies no rule to the mix of seated and unseated attestations in a reply, so a
node that reserves four places and one that reserves sixteen read each other's replies alike. The pool retains a verified announcement through its
round plus five. Neither this retention nor the separate production rule for vote admission
([operations.md](operations.md#77-vote-2--2)) changes what counts toward forging reach. A node whose
`p2p` option `minimumValidatorReach` is set above that number, and which learns of the validators from a
single peer, can be held below it while that peer's replies reserve places.

**The forging gate** is a local liveness safeguard and not a consensus rule; a block's validity never
depends on it. A forger produces a block only when its relay counts at least `⌊activeValidators / 2⌋ + 1`
of the seated validators online (27 of 53) through valid attestations that reached it in its direct peers' status
replies, and the relay's separate quorum check on its peers also passes. A valid attestation counts
from whichever authenticated peer presents it during `round` and `round + 1`, so re-presenting a
captured one inside that window is indistinguishable from forwarding; the window ends with
`round + 1` by height and has no clock bound. It is separate from the finality threshold.

```example attestation
validator = 6161616161616161616161616161616161616161616161616161616161616161
round = 7
version = 0.4.2
chain_id = 27668
context = bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e
body_length = 42
body_hex = 61616161616161616161616161616161616161616161616161616161616161610700000005302e342e32
digest = 1175dec2d2e28d86fcd242dae2a20365ff20a7e73e4d5c42fe4ce50d19f040f7
message_length = 102
message_hex = 1d6865617274776f6f642f7369676e2f6174746573746174696f6e2f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e1175dec2d2e28d86fcd242dae2a20365ff20a7e73e4d5c42fe4ce50d19f040f7
```

The message begins `1d` (the tag length 29) and the tag `heartwood/sign/attestation/v1`, then the chain
id as a `u64` (`146c000000000000`), the 32-byte context and the digest. The signature, 3,309 bytes
from the consensus key, is not shown. The object is the 42 bytes of the body followed by `W`, whose first
seven bytes are `01 02 00 00 00 ed 0c`: the count 1, the scheme 2, the member 0, the key length 0 and
the signature length 3,309 (`0x0ced` as a `u16`).

## The forger link

A forger that signs for validators connects to up to three relays it names. Each relay is listed with
its node id (mandatory); the forger aborts the handshake before it sends its own CertificateVerify
when the relay's key does not hash to that id. A forger never signs a block or an attestation for a
link that was not pinned.

The link authenticates the forger with its consensus key, used as the TLS client key of the link. A
relay admits the internal routes only to a connection whose key is the registered consensus key of a
validator it hosts, active for the round or pending for the next, and whose source address is in its
`remoteAccess` list, which is a second check; an empty list admits nobody.

A relay that hosts no validators (it has no list of them) admits the consensus key of any registered
validator that has not resigned for good, and that of every validator seated in the current or the
next round (a seated validator that resigned for good keeps forging until its round ends); a relay with
a hosted list admits only the keys of the validators on it. The text of the refusal is the same in
both cases. This is a rule of the relay, not of the chain, and no byte on the wire changes.

- A forger that holds several validators' keys keeps one link per consensus key to each relay.
- A newer link with the same key replaces the older only after its own handshake completes.
- Signatures and attestations are verified with the key active for their round, whichever key the
  link used.
- The link reaches the internal routes of the catalogue; the public routes work as for any peer.
- A forger connects to up to three relays, in order, with failover.
- A relay answers `p2p.internal.getCurrentRound`, `getSlotNumber`, `getAttestationRequest`, `postAttestation`, `getOwnLatest` and `getFinalityView` on a link only when the protocol version that the
  link's hello states for the block after the relay's tip is the relay's own for that block. Both
  are read from `protocolVersion` and `next` as the hello reads them: the announced version from its
  height on, `protocolVersion` below it; the heights are the entries' heights as the hello carries
  them, on both sides, not the block at which an entry takes effect, so a forger can be refused a
  slot or two early (under rounds by slot, from the entry's height up to the block at which it takes
  effect: the safe direction) and is never served a round of another version. Otherwise the relay answers a graceful error (499; the link
  stays open and its other routes, which read no round, answer) whose message begins with `incompatible_protocol`. The
  hello read is the one the link was accepted with, so a forger that has not stated an activation
  is refused from the block before it, and a forger that restarts on the relay's release states a
  new hello and is served. A hello names only the first activation above the tip it was made at, so
  a forger that reads the refusal reads the relay's tip, ends its links and links again with the
  facts there, again while it could not read the tip; a forger of an earlier release states a version it
  does not know and stays refused. The rule differs from the hello's own only at the block before an
  activation that just one side states: the hello accepts, the round route refuses.

## Limits

| Limit | Value |
|---|---|
| TLS handshake | 10 s |
| WebSocket message inside TLS | at most 20 MiB (20,971,520 bytes) |
| Unwritten bytes queued per socket | at most 40 MiB; at most 64 KiB at a close |
| Request head | 60 s |
| First message of a connection, until the hello is accepted | at most 522 bytes, the size of the largest hello |
| Heartbeat | the server pings every 15 s; the client answers within 5 s |
| Ban list | swept when it exceeds 10,000 entries |
| `getPeers` reply | 2,000 entries |
| `getCommonBlocks` request | 1 to 10 ids |
| `getBlocks` request / reply | 1 to 400 blocks |
| Transactions per post | the pool's per-request count (40 by default) |
| Transactions per reply | 1,000; exclusion list 15,000 ids |
| Per-route request payload | `getPeers` 1 KiB, `getCommonBlocks` 10 KiB, `getStatus` 1 KiB, `getBlocks` 1 KiB, `getUnconfirmedTransactions` 512 KiB, `postBlock` and `postTransactions` 20 MiB |

After queuing a reply, the node drops that socket if its unwritten backlog exceeds 40 MiB,
or if the node-wide backlog exceeds 1 GiB and the socket has more than 1 MiB queued. Above half
the node budget, reads pause on sockets with more than 1 MiB queued. Reads resume once the
socket has at most 1 MiB queued or the node backlog falls to half the budget or below.
Between the 15-second heartbeat checks, a socket must write at least 64 KiB of the bytes that were
waiting at the previous check, or all of those bytes if fewer were waiting. These are local node
limits.

Discovery samples entries from collected `getPeers` replies and merges them in query order. The
first sampled reply in merge order that includes an address supplies its candidate port. Selected
candidates go through peer acceptance, which pings an existing peer again.

Block download pacing is unchanged from the previous release: one request per peer every 2 seconds and
at most 10 chunks in parallel. A block reply ends at its block count or its byte limit, whichever comes
first, the byte limit derived from `block.maxPayload`; status replies carry the header and up to
`activeValidators` attestations; a transaction post carries up to the pool's per-request count times
`block.maxTransactionBytes` (32,768) bytes. There is no snapshot synchronisation. The sizes and the
cadence are measured again on the public test network.

The genesis block is never sent as a block: every node has it from its release or its network file.

## Seeds

A release lists seed entries as `(address, node id)`, refreshed from the project's website over HTTPS
when reachable, plus the operator's peers. The HTTPS fetch is the one place a web PKI client exists,
outside every consensus and peer-to-peer component; its output is hints only (an address and a node
id), each authenticated by the node key on connect. Its TLS configuration is separate from the one
above in every respect.

## Ports

7668 on mainnet, 17668 on the public test network and 27668 on development networks for the
peer-to-peer service, with the next two numbers for the node API and the indexer. Operators can
change any port.

## Refusal codes of this file

Refusals close the connection; the wire carries the close, and the codes name the cause in logs,
events, scores and tests. A refused hello is the one refusal that is also answered (below the table).

| Code | When |
|---|---|
| `tls_profile_violation` | The handshake or the post-handshake check is not the profile |
| `bad_frame` | A frame does not parse |
| `bad_hello` | The hello does not parse |
| `chain_id_mismatch` | The hello's chain id differs |
| `genesis_mismatch` | The hello's genesis hash differs |
| `incompatible_protocol` | The protocols are neither equal, nor related by an announced activation, nor a pair the node's own milestones give at some tip, nor (for an ordinary peer) the peer's version the version of the node's own next step, or the hello misses the active coordinated software floor |
| `node_id_mismatch` | The hello's node id is not the id of the key the transport authenticated |
| `validator_key_mismatch` | The claimed validator's registered node key is not the presented key |
| `bad_attestation` | An attestation object is malformed |
| `finality_conflict` | The peer's chain holds another block at a height at or below the node's finalized height (no fault) |

> **PROVISIONAL (hello-layout).** An accepting side that refuses a hello, after the TLS handshake and the
> upgrade, for `chain_id_mismatch`, `genesis_mismatch`, `incompatible_protocol`, `node_id_mismatch` or
> `validator_key_mismatch` answers the dialer's hello (type 0, the id of that hello) with status 403 and
> the code as the whole payload, in ASCII and with no other text, and then closes; `bad_hello` and a hello
> that does not come in time are not answered (there is no hello to answer), and a dialer that reads
> any other payload under that status treats it as a plain failure.
