# Hardening a validator

This is the first draft of the validator hardening guide. It says how to lay out and protect the
machines of a validator so that an attack on the network's open parts costs the attacker more and
reaches the validator's keys less. It builds on [Operating Heartwood Core](operating.md), which has the
commands, files and options this guide names, and on the [specification](spec/README.md). It describes
what the code in this repository does today.

**What this guide claims.** It claims three kinds of thing, and says which each statement is.

- *What the nodes enforce.* Rules in the code: a limit, a refusal, a check. They are exact, and each
  names the option that sets it.
- *Friction.* Measures that make an attack slower, costlier or more cumbersome (a spread of peers over
  address blocks, a private relay behind sentries, a rate limit). They raise a price; none of them is a
  guarantee, and none makes a validator safe.
- *Advice.* Practice that rests on the operator's own care (where keys live, how hosts are linked). It
  is as good as it is followed.

It makes no promise of safety and no claim about who runs a validator. Figures marked **provisional** are
the code's defaults, chosen before long-chain measurement; measurements that will be updated from public
testnet telemetry are noted in section 9.

## 1. The risk in plain words

A validator forges at known times. The forging order of a round is fixed when the round starts, from the
seated validators, so who forges next is known for as long as a round (53 blocks of 8 seconds, 424
seconds) ([blocks.md](spec/blocks.md)). A validator that cannot be reached at its slot misses it. The
nodes of a network can be found by anyone who can connect to its peer-to-peer port, and a relay that
proves a validator's registered node key identifies that validator to whoever asks. Two things follow
for the layout:

- the machine that forges, and the relay that proves the validator's node key, are better not exposed to
  the whole network;
- the open parts (public relays, the API) should be many, cheap and separate from the keys.

An attack of this kind threatens liveness, the validator's slots and the network's pace. What protects a
chain's history is its rules and its signatures, not this guide.

## 2. Keys first

The consensus key signs blocks and attestations; the node key authenticates a relay on the wire; the
account key (which holds funds) is a third key and never belongs on a node. Three practices carry most of
the protection, and all three are in the operating guide:

- **Seal every key file.** Make keys with `heartwood key new`, name them in `validators.json` and
  `node-key.json`, and never keep a plain seed. A real network refuses plain keys; a development network
  is the only place they are allowed (operating guide, sections 7 and 12). The passphrase goes in a
  service manager's credential, not next to the key file.
- **One key on exactly one forger**, and never restore a signing record from a backup (operating guide,
  section 7).
- **Keep the keys off the machines that face the network.** A forger holds consensus keys and opens no
  listening port. A relay holds a node key and no consensus key. The core role holds both in one process
  that listens, so it does not belong on a validator.

A process that holds a seed turns off core files and attaches, and keeps its seeds in locked pages. A
sample unit for a forger shows the settings that complete it. The directives are systemd's; the paths and
the user are yours. A unit written by `heartwood service install` already has `Type=exec`,
`Restart=always`, `KillSignal=SIGINT`, `TimeoutStopSec=30`, `UMask=0077`, `NoNewPrivileges=yes` and
`LimitNOFILE=65536`; add the rest to it:

```ini
[Service]
# the forger's secrets stay out of swap: pages locked for the seeds, no swap for the rest
LimitMEMLOCK=16M
MemorySwapMax=0
# the passphrase arrives as a file only this service can read
LoadCredentialEncrypted=key-passphrase:/etc/credstore.encrypted/key-passphrase.cred
ExecStart=/usr/local/bin/heartwood forger run --token=heartwood --network=NETWORK --passphrase-file=%d/key-passphrase
```

`16M` is a generous figure, not a measured one: the lock is exact, a page for the passphrase and two for
each key (the forger holds one copy for signing and one for TLS), so 1 MiB covers more than a hundred keys. Replace the generated `ExecStart` line with the one
here, which adds `--passphrase-file`. Under a unit the service manager's variables make `heartwood <role> status` report
`online (systemd)`.

For a system unit with `User=`, systemd hands the credential over as a file of root's, mode 0400, with an
access control list entry that lets the service's user read it; `ls` and `stat` show it as 0440. A passphrase
file of that form is accepted when all of these hold: it is owned by root and group root, it has no group
write or execute bit and no bit for others, and it lies directly in the directory `$CREDENTIALS_DIRECTORY`
names (`%d`), compared after both paths are resolved. Every other passphrase file, and every key file, must
still be owned by the user the node runs as (or by root) with no group or other permission, and none may be
a symbolic link.

## 3. Three layouts

**A. One machine, two processes.** The relay and the forger on one host, the forger linked to the relay on
loopback. The simplest layout and the one with the most exposed keys: the relay's port faces the network
on the machine that forges. It is the layout to practise with.

**B. The forger apart, failover relays.** The forger on a host of its own that opens no port, linked over a
private link to two or three relays it names by address and node id (operating guide, sections 9 and 16).
The relays' `remoteAccess` lists only the forger's address. A relay down or flooded costs the forger its
first choice and not its slot: it goes to the next. A relay that answers, but so slowly that no time is
left for the block, costs the forger one slot: it then uses the next relay that is ready until the first
one answers quickly again. The forger link is authenticated by the consensus key,
so the relays admit no one else to the internal routes.

**C. A private relay behind sentries.** The relay that proves the validator's node key runs privately: it
dials its sentries and no one else, and admits its sentries and the forger and no one else. The sentries are
ordinary public relays that carry no validator identity and never name the private relay. A flood then
meets the sentries, which have no slot to miss. Section 4 gives the steps. It is optional, and it costs
more hosts to run.

Layouts B and C combine: the forger links to the private relay and to a second relay it names.

## 4. Sentries, step by step

The options are in the `heartwood-p2p` entry of `app.json`. They are node-local and change nothing about
what makes a block valid. Keys not named here keep the defaults of the operating guide.

**Private addresses need an explicit setting on both sides.** On the private relay and on every sentry,
set `HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES` to a non-empty value in that host's `.env`. Without it,
each node refuses peers at private, link-local or unique-local addresses, so the private relay cannot
reach its sentries and the sentries cannot reach the private relay. Set this only on the private relay
and its sentries, and only on networks you control: the setting permits private address ranges generally,
not just the addresses listed in `sentries` or `hiddenPeers`. Loopback and the node's own addresses remain
unacceptable as peer addresses. See [Operating Heartwood Core](operating.md) for the setting's full rules.

1. **Make the sentries.** Two or three public relays on hosts of their own, each with its own node key
   (sealed, operating guide section 8). They hold no `validators.json` and host no validator. Give each
   `relayRole: "sentry"` and a `hiddenPeers` list naming the private relay: its address, an address with
   a prefix length, or its node id (64 lowercase hexadecimal digits). A sentry refuses to start with the
   role and an empty `hiddenPeers`, because it would otherwise name the private relay in its answers. When
   the private relay shares its public address with another node, name it by that address as well as by
   its node id: the node id alone is not enough there.

```json
{
    "package": "heartwood-p2p",
    "options": {
        "relayRole": "sentry",
        "hiddenPeers": ["10.0.0.20", "<node id of the private relay>"]
    }
}
```

2. **Keep peer disclosure off.** `hiddenPeers` filters the sentry's answers to `getPeers`, the
   peer-to-peer route, and the peer list of the sentry's API (`peers` in `/network/status`). That
   list is built from the node's connected peers that proved a node id, and it leaves out the peers
   `hiddenPeers` hides, by address or by node id. It is absent unless the operator switched peer
   disclosure on (`options.disclosePeers` of `heartwood-api`, off by default). Leave disclosure off
   on every node of the layout all the same: the list would still name the sentry's other peers.
3. **Make the private relay.** On its own host, with the validator's node key registered on the chain and
   `validators.json` naming the validators it hosts (operating guide, section 8). Give it
   `relayRole: "private"` and `sentries`, the same kind of entries: addresses, address blocks or node ids.
   A private relay with no sentry is refused at start, and so is a role with `sentries` that is not
   `private`. List the sentries as seeds in its `peers.json` with their node ids, since a private relay
   dials its sentries and no one else.
   Name the sentries by address or address block, and name none by node id. One entry that is a
   node id makes the relay unable to tell a stranger's address from a sentry's before the TLS
   handshake: it completes the handshake with any address, which sends the relay's own node key, and
   only then turns the address away. A scanner that reaches the port learns the relay's node id, and
   learns that it is a private relay (the handshake completes and the connection ends before the
   upgrade). If that key is the one a validator registered on the chain, the address is tied to the
   validator. With address entries only, an address that no entry names is turned away before any TLS
   work and nothing is shown.

```json
{
    "package": "heartwood-p2p",
    "options": {
        "relayRole": "private",
        "sentries": ["10.0.0.31", "10.0.0.32"],
        "remoteAccess": ["127.0.0.1", "::ffff:127.0.0.1", "::1", "10.0.0.40"]
    }
}
```

4. **Link the forger.** `remoteAccess` of the private relay admits the forger's address whatever the role.
   The forger's `relays` names the private relay first and, if you run one, a second relay after it.
5. **Close the host firewalls.** The private relay's P2P port admits the sentries and the forger only. The
   address entries are enforced at accept time, before any key exchange. If a sentry entry is a node id,
   the address cannot decide: the connection goes on to its handshake and a key that is not listed is
   refused and scored (a TLS 1.3 server signs before it learns who the client is, so the signature is spent
   on a stranger first; the handshake limits and scores below bound it). Prefer address entries for the
   private relay's firewall and add node ids where an address can change.
6. **Check it.** From a host that is not a sentry, a peer list taken from a sentry (`p2p.peer.getPeers`) does
   not hold the private relay, and the sentry's `/network/status` answer has no `peers` field. `heartwood doctor` on the
   private relay reports `remoteAccess` (check `net.remote-access`); the forger's link and the relay's
   attestation of its forger (checks `forger.link`, `quorum.attestation`) skip there, because no forger
   runs on that host, and report on the forger's host. Measured live-network sentry validation
   results will be recorded here from public testnet telemetry.

`pinnedPeers` is a separate tool: entries `<ip>@<node id>` that make a connection to or from that address
prove the key of that id, in both directions, and refuse it otherwise before any message. Use it for the
links you control (the forger's relays are always pinned by their node id in `relays`; a failover relay in
your own fleet can be pinned the same way).

## 5. What the relay does for you

These are enforced by every relay and need no action, but you should know them to size your own limits and
to read your logs. The values are the code's defaults and are provisional: the measurement that was to
freeze them has not been run on the new formats.

| What | Default | Set by |
| --- | --- | --- |
| Handshakes a source address may start in 10 seconds (an IPv6 source counts by its /64), the sources of one block (/24, IPv6 /48) together, and all sources together | 20, 62 and 500 | fixed |
| Peers in the table per block of addresses (/24, IPv6 /48), seeds aside | 16 | `maxPeersPerSubnet` |
| Inbound sockets open or opening per block of addresses (/24, IPv6 /48) | 256 | `maxSubnetConnections` |
| Inbound sockets still in their handshake per block | 32 | `maxSubnetHandshakes` |
| Inbound sockets from one address | 8 | `maxAddressConnections` |
| Inbound sockets from all addresses together, and the part of them only known peers may use | 512 and 128 | `maxInboundConnections`, `reservedInboundConnections` |
| Time an inbound session may make no request after its hello before it is closed, pings answered or not | 60 s | `idleAfterHelloSeconds` |
| Requests per second to one peer; `postTransactions` per second | 100; 25 | `rateLimit`, `rateLimitPostTransactions` |
| The score at which an address (an IPv6 address counts by its /64) or a node id is banned; the decay | 100; 20 points a minute | fixed |
| The weights of an offence | 10 for an invalid signature or a request over the limit; 25 for a refusal or a failed handshake check | fixed |
| The score at which a block of addresses (/24, IPv6 /64) is banned; the decay | 500; 100 points a minute | fixed |
| How long a ban lasts | 10 seconds | `server.banSeconds` |

An address that crosses its own line leaves its block's score, so one abusive address does not take its
neighbours with it, and many addresses of one block each below their line together do. The addresses in
`remoteAccess` are never banned and never refused by the caps. A connection from a banned address or
block is refused at accept time, before any TLS work; a banned node id is refused as soon as its handshake
has shown the key. A node id holds one session: a newer authenticated session replaces the older only
after its own handshake has finished, so a half-open connection evicts nothing.

A node that errs once or twice keeps its place; one that floods is banned within seconds. The ban is short
(10 seconds) by default and is the node's to lengthen with `server.banSeconds`. These limits are
provisional defaults and will be tuned using public testnet flood and sentry telemetry.

## 6. Spreading your own peers

A node picks the peers it connects out to so that no address block holds more than a few of its outbound
links, and the emptiest blocks are served first, so that an attacker who controls one block cannot be most
of a node's outbound peers. Every peer the node holds counts for its block, one that connected to the node
too: while a block holds two peers, discovery connects out to no further one there.
The spread is by block (/24 for IPv4, /48 for IPv6). It does not spread by
hosting provider: the table of address blocks to providers does not exist yet, and a provider is an open
item. Two measures are yours: choose seeds in more than one block and more than one provider
(`peers.json`), and run your failover relays at different providers. Provider-level outbound spread remains
an open item pending an address-block-to-provider dataset.

A `sources` entry in `peers.json` is a plain-HTTP list that nobody authenticates. The node reads its
entries by address and port only, ignores any node id in them, does not pin the dial and accepts the
addresses under the peer caps, like any other peer. Someone on the path to the source can feed a node
that has few or no listed peers a first view made of addresses of their choosing, though every peer's
chain is still verified. Keep your own `peers.json` entries (with `nodeId`, which pins them) as the
first and main source of peers, and treat a source as a hint list only.

## 7. The API

- A validator's relay serves no public API. Turn the API off on it (`server.http.enabled` false in the
  `heartwood-api` entry) or leave it on loopback, the default.
- A public API runs on a separate API node: a relay with no validator, behind a reverse proxy that
  terminates TLS (the node serves plain HTTP only), caches what it can and limits each client. The node's
  own limit is 300 requests per 60 seconds per client address (`plugins.rateLimit`); behind a proxy, list
  the proxy in `plugins.trustedProxies` so the client address is the one the proxy reports. The
  edge options (`options.edge`) bound the connections, the requests in flight and the time a connection
  may idle or take to send a body. All are in [config.md](spec/config.md).
- A client over the limit gets HTTP 429, a small body and a `Retry-After` header ([api.md](spec/api.md),
  section 8). The wording of the body's `description` is not normative.
- The indexer has no rate limit of its own; open it only behind the same kind of edge.

## 8. Hosts, links and discipline

- **Hosting.** Choose a host with DDoS protection at its network edge for relays that face the network.
  The node cannot do what the edge does.
- **A private link** such as WireGuard between the forger and its relays, with the firewalls open to the
  tunnel addresses only. The forger opens no port, so its host needs no inbound rule except SSH from your
  own addresses.
- **Clocks.** NTP or chrony on every host; the forger refuses to sign a slot more than one slot from its
  clock. `heartwood doctor` checks `clock.sync`; `clock.vs-chain` is not built yet (operating
  guide, section 22), so the doctor always skips it. A relay warns in its log when the middle one of the
  last five new blocks of its peers came half a block time or more from the start of its slot (`This
  host's clock and the chain are about ... s apart`): its clock may be wrong, or those of the hosts that
  forge. `heartwood doctor` finds the line in `clock.symptoms`.
- **One operator, one validator's hosts.** The relay, the forger and the failover relays all work for one
  validator (operating guide, section 1).
- **Watch.** `heartwood doctor` (also with `--json` for your own tooling) reports the process, peers,
  sync, slots, quorum, network, clock, disk, configuration, version and host checks; the disk checks matter
  because a node's own log is bounded (rotated by date and at 25 MiB, with at most 10 rotated files and 100 MiB), and the database only grows. The
  doctor's `slots.missed` is not built yet and always skipped: see a validator's missed slots with the indexer's
  `/search/missed-slots` and its `validator_identifier` ([indexer.md](spec/indexer.md), section 2.5).
- **Upgrade before activation heights**, relays one at a time, the forger last (operating guide, section
  19). A node whose version is below a milestone's floor is cut off at that height.
- **Reports.** Report a security problem privately, not in public (operating guide, section 21).

## 9. Measurements pending public testnet telemetry

Each item below is a provisional default or measurement that will be refined using public testnet telemetry;
no figure is invented ahead of measurement.

- Missed-slot measurements under a targeted next-forger flood with and without sentries, confirming how
  the sentry layout of section 4 performs under load.
- Refined peer rate limits and ban scores replacing the provisional defaults in section 5.
- WAN latency and packet-loss measurements between separated forgers and relays to establish minimum
  link quality guidance.
- Provider-level outbound peer spread table (or a confirmed decision to keep subnet-only spread, section 6).
- Measured hardware utilization (CPU, memory, and daily disk growth) for relays and forgers (operating
  guide, section 2).
- Live public-testnet verification record for the sentry layout of section 4.
