# Operating Heartwood Core

This guide is for people who run Heartwood nodes on the IceRoot network (the token is ROOT): a relay
that follows a network and serves its API, a forger that holds a validator's consensus keys and signs
blocks, an indexer that keeps a history database, the optional `core` role that runs a relay and a
forger in one process, and the local practice devnet of a development build. It describes what the
code in this repository does today. The rules of the chain are in the [specification](spec/README.md);
this guide does not repeat them.

- Prebuilt Linux x86-64 binaries for the public testnet are published on
  [GitHub Releases](https://github.com/iceroot-network/heartwood-core/releases)
  with SHA-256 checksums (`SHA256SUMS`) and GPG signatures (`SHA256SUMS.asc`, `signing-key.asc`), or you
  can build from source as shown below. From `v0.1.0-testnet.3` on, a release also carries an
  ML-DSA-65 signature of its checksums (`SHA256SUMS.mldsa65.sig`), which `heartwood update` checks
  (section 19).
- Heartwood nodes run on Linux only. Every command here is for Linux.
- For step-by-step instructions to join the live public testnet (`chain_id: 17668`), see
  [Run a testnet node](https://docs.iceroot.com/network/run-a-testnet-node/) and the published seed list
  at `https://iceroot.com/seeds.json`. The commands in this reference guide teach every operational flow
  locally using a throwaway development network so every `sh` block can be reproduced offline.
- What is not built yet is marked **Not built yet** and listed in the last section.
- Every block in the language `sh` runs as written on a Linux machine with a release build:
  `make ops-doc-check` builds the release binary and runs those blocks in order on two private
  machines in distinct network namespaces. Local runs need no root access. On GitHub-hosted
  runners the check uses sudo to set up and enter the networks, then drops privileges before
  each command block. A command that stops working fails the check. Blocks marked `text`, `json` and `ini` are shown, never run, so the
  commands in a `text` block are not checked by it. The flows that need a development build are `text`
  blocks for that reason.

The practice network's keys come from a seed that anyone can read in the specification. Never use a
key, an address or a file of a development network for anything of value.

## 1. What a node runs

One binary, `heartwood`, runs each role as its own operating system process.

- **The relay** talks to other nodes over TLS 1.3, checks blocks and transactions, keeps the chain in
  a local database and serves the node's HTTP API. It holds a node key (section 8) and never reads
  the forger's consensus keys.
- **The forger** holds the consensus keys of one or more validators (`validators.json`). It signs the
  blocks that are due, and it signs its relay's online attestations when the relay asks. It opens no
  listening port, keeps no chain database and serves no API. It connects to up to three relays that
  it names, each pinned by node id, and asks them for work.
- **The indexer** is a validating follower of one relay with a history database of its own, and serves
  the indexer's routes and event stream (section 12, "The indexer"). It never forges.
- **The core role** is a relay and a forger in one process. It exists for tests and small setups and
  no default configuration or command selects it. It puts the validator's keys in the process that
  serves the network's peer-to-peer port and the API, so a bug or an attack on either can reach the
  keys. Run the split roles on a validator.

List two or three relays for each seat's forger so it can fail over (section 16). The forger tries
ready relays in list order and can pass over a failing relay. One validator belongs to one operator:
its relay, its forger and any failover or API relays all work for that validator.

**The forger link is authenticated.** A forger connects to its relay over the same TLS 1.3 profile as
every node. It checks the relay's key against the node id you configured before it signs anything, and
the relay admits the forger's internal routes only to a connection that presents the registered
consensus key of a validator it hosts, or, on a relay with no list of hosted validators, of any
registered validator that has not resigned for good, and whose address is in the relay's `remoteAccess`
list (the rules are in [wire.md](spec/wire.md), "The forger link"). A forger on another machine is therefore a
supported shape; section 9 shows it. Long-running two-machine forger telemetry will be updated from
public testnet operation.

## 2. Requirements

These are planning figures; measured minimums (CPU, memory, and daily disk growth) will be updated from
public testnet telemetry.

| Role | CPU | Memory | Disk | Network |
| --- | --- | --- | --- | --- |
| Testnet / devnet relay | 4 vCPU | 8 GB | 250 GB local NVMe SSD | 1 Gbit/s port |
| Mainnet relay | 8 vCPU | 16 GB | Local NVMe SSD | 1 Gbit/s port |
| Forger | 2 vCPU | 2 GB | 20 GB local NVMe SSD | A private link to two or three relays |

If one machine runs both roles, add the figures and still run two processes.

- **Linux, x86-64**, a normal user account (not root), and the `HOME` variable set: the relay and
  the forger stop at start without it.
- **Disk.** A node keeps every block and the database only grows. Use a local SSD or NVMe, never a
  network filesystem. Keep a validator's data directory on local NVMe or SSD, not on
  network-attached block storage (a cloud volume or a storage-area network): the forger's signing
  record (section 7) lives in it, the forger signs and records each block within a 50 ms step, and
  network block storage measured well above that at the 99th percentile.
- **Clock.** A block comes every 8 seconds. The forger does not forge when less than 2 seconds of
  its slot are left and refuses to sign for a slot more than one slot from its own clock. Run NTP or
  chrony on every host. The node does not check that the clock is synchronized; `heartwood doctor`
  does (section 21).
- **Rust**, only to build from source: 1.98 or later and a C compiler (for example the
  `build-essential` package), because the build compiles the bundled SQLite and the C sources of the
  TLS crypto library.

## 3. Installing

Build the node from source. Build the `heartwood-core` package alone; do not use `--workspace` for a
release, because the test tools enable features that must not enter the node.

```text
cargo build --release --locked -p heartwood-core
```

The file is `target/release/heartwood`. Put it on your path, for example in `/usr/local/bin`. Check
what you have:

```sh
heartwood version
```

```sh expect="features:" expect="store_schema:"
heartwood version --verbose
```

The version is the Heartwood release, such as `0.1.0`. The first public test network release
(`v0.1.0-testnet.1`) reported `4.3.1-heartwood.0.1.0` instead, a fixed label followed by the
release; `v0.1.0-testnet.2` and later report the plain release. `-V` prints the same as `version`.
`--verbose` also prints:

- `release:` the release tag the binary was built as, such as `v0.1.0-testnet.3`. The release build
  sets it (the `HEARTWOOD_RELEASE` build stamp); a binary built by hand, and every release up to
  `v0.1.0-testnet.2`, prints `none (built without a release stamp)`. The stamp is only shown and
  read by `heartwood update`: the version above, the one peers see in the hello and the version floor
  judge, does not change with it.
- `target:` the platform.
- `features:` the features the build has. A release build lists none (`features: none`); a build
  that lists `devnet`, `difftest`, `malicious` or `test-program` is a development or test build and
  does not belong on a validator.
- `store_schema:` the schema version of the relay's store that this binary reads (section 19).

**Verifying a download.** Each release on the release page carries `SHA256SUMS`, the SHA-256 checksum
of every download, with two signatures of it:

- `SHA256SUMS.asc`, a GPG signature by the maintainer's release key (`signing-key.asc`). Check it
  with `gpg --verify SHA256SUMS.asc SHA256SUMS` against the fingerprint the announcement gives.
- `SHA256SUMS.mldsa65.sig` (from `v0.1.0-testnet.3` on), a pure ML-DSA-65 signature over the exact
  bytes of `SHA256SUMS` by the node release key that `heartwood update` checks (section 19, "The
  node release keys").

Compare the checksum with the one in the announcement, then compute your file's (the check does
not run this; it has no download):

```text
sha256sum -c --ignore-missing SHA256SUMS
```

If a signature or a checksum does not match, stop. The first install on a machine, and the first
install of a release that has `heartwood update` (`v0.1.0-testnet.3`) over an earlier one, is checked
by hand this way; later releases can be installed with `heartwood update`, which makes these checks
itself.

> **Not built yet.** There is no install script and no package. A binary you build yourself may not
> match a published checksum if the original build inputs are unknown.

**Comparing Linux builds.** A checksum of the archive covers the whole download. To check the
executable separately, take `commit`, `release` and `binary_sha256` from the verified archive's
`BUILD-INFO.txt`. Use two clean checkouts of that commit in different directories. For builds
that name `tools/release/rebuild_linux.py` in the metadata, match the recorded Rust and Cargo
versions, GCC (including G++), LLD and GNU ar, and glibc. Use a clean x86-64 Linux
environment with no Cargo overrides, compiler wrappers or custom flags. Use absolute checkout,
Cargo home and target paths without whitespace or `=`. Give each build a fresh target directory.
From each checkout run the following, substituting the recorded values.

```text
HEARTWOOD_RELEASE=<release> python3 tools/release/rebuild_linux.py --expect <binary_sha256>
```

For an unstamped local comparison, omit the stamp and the first `--expect`, then use the first
digest for the second run. The recipe builds only the stock node with the lockfile. It maps
checkout, Cargo home and output paths to `/src/heartwood`, `/cargo` and `/build` in Rust and C,
checks for leftover local paths, and fails on a different digest. Include its output in
`BUILD-INFO.txt` once, replacing the old `binary_sha256` line. Record the exact build image
digest as well when using a container. A matching local pair does not verify a published
download. Older packages can lack these inputs.

**The practice build.** The practice flows of sections 5, 6 and 10 need a build that can sign a
development chain deterministically and run the local devnet. That is a development build, with the
`devnet` feature, and it is never a release:

```text
cargo build --release --locked -p heartwood-core --features devnet
```

`heartwood version --verbose` of that build prints `features: devnet`. It accepts plaintext key files
only on networks named `devnet` or `devnet-<name>` (section 7). Use it for practice only.

Every node, at every start, runs a self-test of its signature scheme and refuses to start if it fails or
if the environment holds `OPENSSL_ia32cap` or `SSLKEYLOGFILE` (they change what the crypto libraries
do). A passing start logs one line with the counts.

## 4. Where files live

Heartwood follows the standard Linux directories. Under each it uses a directory named
`<token>/<network>`. The token is `heartwood` unless you give another with `--token`. A token or a network
name holds letters, digits, `-` and `_` only. A node starts only on a network named `devnet` or
`devnet-<name>` (a development network), `testnet` (the public test network) or `mainnet`; any other
name is refused ("... is not a network this release starts on: use a name beginning with devnet, or
testnet or mainnet"). This guide's practice network is `devnet-guide`. It uses `testnet` as the
instance name in the commands that only write or read files and never start a node (a node cannot start
on `testnet` until its genesis exists, below).

| What | Default | Override |
| --- | --- | --- |
| Configuration | `~/.config/<token>/<network>` | `HEARTWOOD_PATH_CONFIG` |
| Data: database, signing record, run files | `~/.local/share/<token>/<network>` | `HEARTWOOD_PATH_DATA` |
| Cache | `~/.cache/<token>/<network>` | `HEARTWOOD_PATH_CACHE` |
| Logs | `~/.local/state/<token>/<network>` | `HEARTWOOD_PATH_LOG` |
| Temporary files | `<tmp>/<user>/<token>/<network>` | `HEARTWOOD_PATH_TEMP` |

`<tmp>` is `$TMPDIR`, else `$TMP`, `$TEMP` or `/tmp`; `<user>` is the last part of your home
directory's path. The `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME` and `XDG_STATE_HOME`
variables are honoured. An override replaces the whole path, network directory included; a leading
`~` is expanded. `heartwood env paths` prints the five paths of an instance. The earlier node's
variables (`CORE_PATH_DATA` and the others) and directories (`<token>-core/<network>`) are not read:
a start that meets an old variable name stops and names the new one.

The configuration directory holds:

| File | Read by | What it is |
| --- | --- | --- |
| `crypto/network.json`, `crypto/milestones.json`, `crypto/genesisBlock.json` | all roles | The network's definition, its rule changes by height with the version floor (section 19), and its first block ([config.md](spec/config.md), [genesis.md](spec/genesis.md)) |
| `crypto/exceptions.json` | all roles | Must hold exactly `{}`; the node refuses to start without it |
| `genesis-manifest.json` | all roles, optional | The genesis manifest that `network generate` writes beside `crypto/`. When it is there, the milestones it records must be those of `crypto/milestones.json` (section 21); a node given the four `crypto` files only has no manifest and skips the check |
| `app.json` | all roles | The components each role starts, in the profiles `relay`, `forger`, `core` and, for the indexer, `indexer`. The first three must all be present, even on a machine that runs one role |
| `peers.json` | relay, core, indexer | A `list` of seed peers, each `{"ip": ..., "port": ..., "nodeId": ...}` (`nodeId` optional, 64 lowercase hexadecimal digits), and an optional `sources` list |
| `.env` | all roles | Settings, one `NAME=value` per line. Required, even when empty |
| `node-key.json` | relay, core, indexer | The relay's node key, or the name of the encrypted key file that holds it (section 8). A relay does not start without it |
| `validators.json` | forger, core; read by the relay on its own machine | The validators' consensus keys (section 7) |
| `config.json` | the commands | Optional: the token and the network the commands use when no flag names them |

All four `crypto` files are required, and where they come from depends on the network. A development
network reads all four from its configuration directory, and its genesis hash is the one in its
`network.json`. The public test network and mainnet are compiled into the release (their `network.json`,
`milestones.json` and genesis hash), so that a file cannot point a release at another network's genesis:
the directory supplies `genesisBlock.json` and `exceptions.json`, and a `network.json` or
`milestones.json` there must equal the release's bytes exactly or the start is refused and names the
file. A release built without data for a network carries no text for it: a start on `testnet` or
`mainnet` stops with "this release carries no genesis for <network>: that network has not started".
Put the files in place before the first start.

The public test network's texts are the files of `packages/kernel/networks/testnet/`, read when the
release is built. To give a release its genesis, add to that directory, and change nothing else,
`network.json` and `milestones.json` (both, or the build stops), and when the network has them
`checkpoint.json` and `peers.json` (the release's seeds, in the form of section 4). The genesis hash
is the `genesisHash` of `network.json`; `genesisBlock.json` and `exceptions.json` stay in the node's
directory and the genesis block is checked against that hash. Before tagging the launch release:
`cargo test --locked -p heartwood-kernel` (its test of the build's data reads the added files with the
strict schema, checks that the network is named `testnet` and that `genesisHash` is there, and fails
when a file is refused), then a start on `testnet` from a directory that holds only the genesis block
and exceptions must get past the network files. The binary of the release before genesis and the launch
binary then differ by those files only. Mainnet has no such directory: it is always refused. For the
public testnet (`testnet`, `chain_id: 17668`), the sealed `join-bundle.tar.gz` containing the four
network files is published with the
[v0.1.0-testnet.1 release](https://github.com/iceroot-network/heartwood-core/releases/tag/v0.1.0-testnet.1).

- A component in `app.json` is named `heartwood-<crate>` (`heartwood-p2p`, `heartwood-api`, and so on).
  A package under the earlier scope (`@solar-network/...`) stops the start and names the new name.
- Only the first entry of `sources` in `peers.json` is read: a plain HTTP URL. An HTTPS entry in the
  list stops the relay at start. A path is not accepted as a source. What a source serves is an
  unauthenticated hint list: it travels over plain HTTP, so anyone on the path to it (or who controls
  its name or server) can rewrite it, and the node reads each entry by address and port only (a
  `nodeId` in an entry is ignored, and the dial is not pinned to a key). The node accepts the
  addresses under the peer caps (the 1,000 peer limit and the per-block bounds), as it accepts any
  other peer, and every peer it reaches still has its chain verified. A source is therefore a help to
  find peers and no more: list your own peers in `peers.json` with their `nodeId`, which pins the
  dial, and use a source only as an addition to them. The node program's own HTTPS refresh of the
  release's seeds reads node ids and pins them.
- A relay with no seed at all stops, unless it is on a development network or was started with
  `--network-start`: then it starts alone, with a warning, and waits for peers to find it. A peer at a private address (`10.x.x.x`, `172.16.x.x`,
  `192.168.x.x`, or a link-local or unique-local one) is accepted only when
  `HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES` is set to a non-empty value in `.env`. A loopback address and
  any address of the machine itself are never accepted as a peer (a devnet node's own addressing is
  separate).
- An entry of `peers.json` with a `nodeId` is dialled pinned to that node id: a server that presents
  another key is refused before the client signs anything. Give a `nodeId` for every seed you
  choose yourself.
- A variable set in the process's own environment wins over the same name in `.env`.
- The names of the node's settings begin with `HEARTWOOD_`. A key in `.env` that begins with `CORE_` stops
  the start: either it has a new name (the message says it) or the setting is gone (the message says
  why).
- The relay does not need `validators.json` to run, but it reads it when it is there to learn which
  validators it hosts (section 8). A validator that is registered and waits for a seat needs no list on
  its relay: a relay with none admits its forger link and carries its attestation (see "A validator that
  waits for a seat", below). Keep the consensus seeds off every machine that runs a relay only
  (section 7 shows the encrypted form).

**Choosing the instance.** Every role command takes `--token` and `--network`; a flag always wins. To
save typing, put `{"token": "...", "network": "..."}` in a `config.json` one level up,
`${XDG_CONFIG_HOME:-$HOME/.config}/<token>/config.json`. Use the `heartwood` directory for
defaults when you omit `--token`. If nothing names the network and exactly one network directory under
the token's configuration directory holds a complete `crypto` directory, that network is used by the
commands that manage an instance (`start`, `stop`, `restart`, `status`, `log`, `env`, `config`,
`service`). The `run` commands do not look for it: give them `--network`, or name it in `config.json`.
The colon spellings of the earlier node (`relay:start`, `config:forger`) work for every command. This guide
always names the network.

Place instance flags **after** the subcommand. For example, to inspect a release checkpoint
with `checkpoint show`, first publish the relay profile in a fresh directory. Even with an
explicit network the command reads `.env` and `app.json`. Skip the first command if the
profile already exists.

```text
heartwood config publish --token history --network testnet
heartwood checkpoint show --token history --network testnet
```

## 5. A practice network

A practice network exists to learn the flows; it holds nothing of value. A development build
(section 3, "The practice build") makes one. `network generate --chain-only` writes a whole development
chain: the four `crypto` files, a genesis manifest, the consensus seeds of its 53 validators in
`validators.json` and every seed of the chain in `wallets.json`. The name of the network must be
`devnet` or `devnet-<name>` (the generator also accepts `iceroot-devnet`, but no node starts on that
name); any other name is refused, because the keys of a development network are public. The same options and ceremony nonce give the same bytes: `--epoch` fixes the time (the current
second when absent) and `--ceremony-nonce` the nonce (64 hexadecimal digits; drawn from the system when
absent). `--seed` is required and is not read for the development profile, whose keys come from the
public fixture; `--token`, `--symbol` and `--explorer` are refused, because the token is ROOT with 18
decimals on every network. It signs 159 signatures, so it takes a moment.

```text
heartwood network generate --network devnet-guide --seed operating-guide --chain-only --out ~/.config/heartwood/devnet-guide
chmod 700 ~/.config/heartwood/devnet-guide
heartwood config publish --network devnet-guide --force
```

The command refuses a directory that is not empty unless you pass `--force`. It writes `validators.json`
and `wallets.json` at mode 0600; the `chmod` closes the directory itself to other users, as every
configuration directory with a key in it should be. `wallets.json` holds every seed of the practice
network, the account, consensus and node keys of each validator included; a real network has no such
file. This generator refuses `--profile`, `--token`, `--symbol` and `--explorer`.
`network generate` without `--chain-only` (the single-node instance files) is not built: it stops
with "not yet built". `--chain-only` writes the four files of `crypto/`, `exceptions.json` (exactly `{}`)
included. The last line writes the template's files (`app.json`, `peers.json`, `.env`, `config.json`) into the
directory, over any of those names that are already there and leaving every other file (the `crypto`
files, `validators.json`) as it is; run it only in a directory where you have edited none of them. The
template's `.env` sets the P2P port 27668 on a development network.

`config publish` is the same command a release uses (section 12) and runs on a release build:

```sh expect="Published the configuration"
heartwood config publish --network testnet
```

```sh expect="HEARTWOOD_P2P_PORT"
heartwood env paths --network testnet
heartwood env list --network testnet
```

`env get --key NAME` prints one variable, `env list` all of them, `env set --key NAME --value VALUE`
changes one and `env paths` prints the five directories. `env set` writes the file again from its parsed
form: every variable as `NAME=value` in the same order, comment lines and blank lines dropped. It
replaces the file through a temporary file and a rename, keeping the file's mode, and refuses a
symbolic link where the file should be. It refuses a key with a line break, `=`, `:` or `#`, a value
with a line break, a carriage return or a Unicode line separator, and anything the node would read
differently from what you gave (a value with white space at its ends, one inside double quotes, or
digits the node reads as a number that prints otherwise, such as `007`), so that what `env get` shows is what you set.

The ports of a network come from its name when `config publish` writes `.env`: 27668 for a
development network (`devnet`, `devnet-<name>`), 17668 for `testnet`, 7668 for any other name; the API
takes the next number and the indexer the one after (`ports` in `network.json`, [config.md](spec/config.md)).
The peer-to-peer listener reads its port from `HEARTWOOD_P2P_PORT` (or the `server.port` option of the
`heartwood-p2p` entry), not from `network.json`; without either it uses 4002.

## 6. A relay and a forger on one machine

This is the shape of a small validator. The commands below are `text` blocks: they need a network's
files, which only a development build can make for practice. A relay needs a node key first. On a
development network a plaintext one is allowed:

```text
heartwood config node-key --network devnet-guide
```

It writes `node-key.json` at mode 0600 and prints the key id, the public key and the **node id**, the
id other nodes and your own forger pin this relay by. Mind the check of section 8: a relay that finds
`validators.json` in its configuration directory hosts the validators it lists, and refuses a node key
none of them registered on the chain. The `validators.json` that `network generate --chain-only` writes
lists all 53 validators of the development chain, whose node keys are the public fixture seeds, so a
node key made here is refused beside it. For a practice network use `heartwood devnet init` (section 10),
which writes each node's node key from the fixture, or run a relay with no `validators.json`.

Start the relay. A new network's first node starts with `--network-start`, which lets it begin the chain
without peers; use it only to start a new network, never to join one that exists.

```text
heartwood relay start --network devnet-guide --network-start
```

`start` runs the relay under the built-in supervisor, as a daemon, prints
`started heartwood-devnet-guide-relay (pid N, supervisor)` and returns once the supervisor holds
its lock: the relay itself is still starting. The API answers `POST` requests under `/api`
([api.md](spec/api.md)); the one `GET` route is `/api/api.json`. Wait until the status route answers
(the port is the network's API port, 27669 on a development network):

```text
until curl -fsS -X POST -H 'Content-Type: application/json' \
    -d '{"network_identifier": {"blockchain": "iceroot", "network": "devnet-guide"}}' \
    http://127.0.0.1:27669/api/network/status >/dev/null 2>&1; do sleep 1; done
```

The answer holds `current_block_identifier` (the tip's height as `index`), `sync_status` and the
chain's `metadata`. Now the forger. It reads `validators.json`, connects to the relay named by the
`relays` option of its `app.json` entry (section 9) and forges the blocks that are due. The core role
(section 11) is the one-process form that needs no `relays` option.

```text
heartwood forger start --network devnet-guide
heartwood relay status --network devnet-guide
heartwood forger status --network devnet-guide
```

`status` prints a table row with the process id, name (`<token>-<network>-<role>`, for example
`heartwood-devnet-guide-relay`), version, status, uptime, restarts, CPU and memory. The statuses are
`launching`, `online`, `online (unsupervised)` (a node started with `run` in a terminal),
`online (systemd)` (section 14), `stopping`, `stopped` and `errored`. `heartwood top` lists every
instance of a token, across its networks, that runs under the supervisor (a role started with `start`)
or under a systemd unit, with the same columns; a node started with `run` in a terminal is not listed.
With no `--token`, `top` lists the token `heartwood` even when `config.json` names another.
`top --token NAME` lists another token's instances, `--network NAME` and `--role ROLE` narrow the list,
and `--json` prints the rows as JSON (as `status --json` prints its row). With nothing running it says
"No processes are running" and exits with status 1:

```sh fails expect="No processes are running"
heartwood top
```

Each role keeps its own logs, so one role's problems never bury the other's (section 18):

```text
heartwood forger log --network devnet-guide --lines 5
```

`log` prints the last lines of what the process printed and follows it until you press Ctrl+C;
`--no-follow` prints them and stops, and `--node` reads the node's own log file instead (section 18).

## 7. The forger's keys

The forger reads its consensus keys from one file, `validators.json`, in its configuration directory.
Its text is JSON of this shape (`config forger` writes it; do not write it by hand):

```text
{"format": "heartwood-validator-keys/1",
 "validators": [
   {"address": "<the validator account's address>",
    "consensus": {"keystore": "consensus-1.key", "keyId": "<64 hex digits>"},
    "pendingConsensus": {"keystore": "consensus-2.key", "keyId": "<64 hex digits>"}}]}
```

`consensus` is the validator's enacted consensus key. `pendingConsensus` is optional and names the key
that a pending `VALIDATOR_UPDATE` of role 2 will enact at a round start (an update takes effect from
the first block of the round after the next one or two; [operations.md](spec/operations.md) section
7.9 has the table). A key is either **sealed**, as above: the entry names an encrypted key file in the
configuration directory and the id of the key it holds, with no secret in `validators.json`; or, on a
development network only, **plain**: `{"seed": "<64 hex digits>", "keyId": ...}`. The file lists at most
256 validators, and a key may be listed only once.

There is no second key kind: attestations are signed with the consensus keys, and there is no
secp256k1 key anywhere in the node. The account key (the one that holds funds) is not in this file and
the forger never needs it: the validator's block-signing key is its own consensus key, and the node key
is a third, separate key (section 8). Registering the keys on the chain is a transaction the wallet or
the SDK sends (`VALIDATOR_REGISTER`, `VALIDATOR_UPDATE`); the node has no command that does it.

**Stagger consensus-key updates.** A `VALIDATOR_UPDATE` of role 2 (a consensus-key update) by a validator that was
seated by an election makes that validator silent for finality proofs from the round the update takes effect until its
block is final in a proof verifier's count, and the entrant of a pending election is silent in the same way
([finality.md](finality.md) section 15). A proof verifier can no longer count finality once more than `N - T` seats are
silent at one moment (`N` the seats, `T = floor(2N/3) + 1`: 1 at 4 to 6 seats, 17 at 53), and then every proof from a
trusted point before that block is refused for good; the node answers such a request `too_many_silent_seats`
([api.md](spec/api.md) section 4.28). So rotate consensus keys one validator at a time: send the next update only after
the block that carries the previous one is final (the finalized height is above it, and a `/finality/proof` request for
a block above it answers `final: true`); send none while an election is pending or in the two rounds before one takes
effect; and never schedule all validators to rotate in one window, since the margin is shared by every validator on the
network and offline seats use it too. Keep the number of silent seats at no more than half of `N - T`, rounded down, and
on a network of 4 to 6 seats at most one update at a time, with no election in flight.

**Changing a validator's keys: do not show the new key early.** A key named as a multisig member of any account
cannot also be registered as a consensus key, a node key, a second key or a rotation target
([operations.md](spec/operations.md) section 6, "Accepted exposure"), and a member entry needs no proof of the key. Anyone who
sees a new public key in the transaction pool can therefore name it first, for one fee, and the update is then not
included. To keep that from happening to a replacement key: generate the key just before the update and do not
publish or broadcast its public key earlier; send the `VALIDATOR_UPDATE` to the validator's own relay so that the
update is included in the validator's own block (a producer orders the transactions of its own block), at the start of
the validator's slot, so that the pool holds the key for as short a time as possible; and if the update was refused
with `key_in_use`, generate another key and send the update again. A seated validator that must replace a key at once
should do this from its own slot rather than wait for another producer's.

Rules the forger enforces:

- The file must exist and list at least one validator. A file of the earlier node's names
  (`delegates.json`, `delegates-v2.json`) in the configuration directory stops the start and names
  `validators.json`.
- **The file must be private.** The forger refuses to start when the group or others have any
  permission on it, even to read, as SSH refuses a private key file. Use mode 600 on the file and 700
  on its directory.
- **Plaintext keys are for devnets.** A `validators.json` that holds a plain seed is accepted only on a
  network named `devnet` or beginning with `devnet-`, judged by the name of the instance's `--network`.
  On any other network the forger and `config forger` refuse it before asking for a passphrase or reading a
  secret, and the message names `heartwood key encrypt` as the way to move. A file of sealed entries
  only is accepted on every network.
- The node never rewrites the file. Its secrets are wiped from memory after use and no key is written
  to a log.
- A forger process takes the precautions of a seed holder at start: it turns off core files and
  attaches (`RLIMIT_CORE` 0, not dumpable) and makes its data, log and cache directories mode 0700.
  On a network that is not a devnet it refuses to run if it could not do the first; on a devnet it says
  so and goes on.

Also remember:

- **One key on exactly one forger.** Two forgers with the same key can sign two different blocks for
  one slot. Never start a standby forger with the same key while the first might still run. The
  forger also takes a [host lock](#the-signing-record) that spans data directories for the same
  chain, validator, home-derived lock root and token. Keep one active signer per validator
  across accounts, tokens and hosts.
  On a network that enforces finality the two need not even meet in one slot: each forger signs
  from its own record, so a block one of them signs in a later slot can contradict a block the
  other signed before (its previous forged height is below that block's height). A relay that
  validated both blocks builds the evidence of the two headers by itself and offers it to its
  pool while it still remembers both headers, for a pair of one slot and for a pair of two slots
  alike ([finality.md](finality.md) section 9.2 says what a relay remembers: not a header that
  left its memory by a bound, and after a restart only those of the newest blocks of its chain);
  the block that carries it jails the validator and withholds its rewards (section 9.3 there).
  The relay logs "Evidence offered to the pool" with the two block ids when its pool takes one.
- **If two forgers did run one key.** What they signed stays signed, and no command takes it
  back. While the validator is jailed or its rewards are withheld, no block can carry evidence
  against it ([operations.md](spec/operations.md), `EVIDENCE`, rules EVR-5 and EVR-6). After both
  have ended a block can carry evidence of two of their blocks, unless the rounds of both blocks
  are at or below the round of the block that recorded the last penalty (rule EVR-10 there;
  [finality.md](finality.md) section 9.3). What you can prevent is a further pair. Stop both
  forgers. Keep one data directory (the survivor) and never start the other again with that key.
  The survivor's record does not hold the blocks the other forger signed, so its next block could
  contradict one of them: before it forges again, raise its record. Read the other forger's record file of the validator
  (`<data>/forger/signing-record-by-validator/<address hex>.json`): its `height`,
  `maxHeightPreviouslyForged` and `maxHeightPrevoted`. Then, with the survivor stopped and its
  relay synced, run from the survivor's instance

```text
heartwood forger confirm-record --validator <address> --height <H> --prevoted <P>
```

  with `H` the highest of the other record's `height` and `maxHeightPreviouslyForged`, and `P` its
  `maxHeightPrevoted`. The command takes the forger's lock (it refuses while that forger runs),
  asks the relay for the validator's latest block on its chain, the tip and the expected prevoted
  height, and prints those, the record as it is, the values it would write and the risk. It
  accepts a record that is not below the chain; it refuses a validator with no record. Without
  `--yes` it writes nothing. With `--yes` it writes two bounds and keeps the recorded block: the
  previous forged height bound becomes the highest of the validator's latest block on the chain,
  the tip, `H` and the bound on file; the prevoted bound the highest of the relay's expected
  prevoted height, `P` and the bound on file. A value of yours below the chain's is not used, and
  a bound is never lowered. Afterwards the forger skips a slot whose block would not stand above
  the height bound, and a slot while the relay's expected prevoted height is below the prevoted
  bound, so it may miss slots until the chain has passed both. Without `--height` the bound is
  the tip, which covers every block the other forger signed at or below it; without `--prevoted`
  a block of the other forger with a higher prevoted height (signed on a branch that had prevoted
  more) can still be contradicted. If you cannot read the other record, give values you know to
  be at or above everything that forger signed.
- Use the file only on the forger host. A relay on another machine never needs it.
- Typing a seed with `config forger --consensus-seed` or `--next-consensus-seed` can leave it in your
  shell history and expose it in the process list while the command runs. These flags accept seeds
  only on a development network. On a public network the refusal tells you to treat the typed seed
  as exposed and make a new one.

### The signing record

On a chain that does not run its rounds by slot, the forger keeps a record of the last block
it signed for each consensus key, one file per key id, in
`<data>/forger/signing-record-by-key/<key id>.json`, by default
`~/.local/share/<token>/<network>/forger/signing-record-by-key/<key id>.json`, beside a small marker
file `<data>/forger/signing-record-by-key.json`. It creates the files with mode 0600 and the
directories with mode 0700. It writes a key's file and forces it to disk before that key's block leaves
the forger, inside the block's own 50 ms step, so the data directory belongs on local NVMe or SSD
(section 2). With the record the forger:

- never signs a different block for a slot it has already signed: a retry sends the same block again;
- refuses a slot earlier than the last one it signed for that key;
- refuses a slot more than one slot away from its own clock.

A record that belongs to another network, or cannot be read, stops the forger. So does a marker whose
key files' directory is missing, a key file whose name is not its key id, a file that holds a key it
does not define (a record made under the names of an earlier layout is refused, with the key to use
instead, and is never read as the new one) and a directory of more than 16,384 files. A key file
names the validator it was signed for under the key `validator`. **If the record is missing (no
marker and no directory), the forger creates a new empty one and starts without asking**, with no
memory of what it signed before. The record holds no secret, only public block data, but it is part
of the key's safety:

- Never delete, edit or replace it to get around a refusal. If the forger will not start because of the
  record, stop and ask the team.
- **Never restore a signing record from an old copy or a backup.** An old record can let the forger
  sign a block it should refuse.
- When you move a forger to another machine, stop the old forger first, then move the keys and their
  signing record (the marker and the directory) together, delete both from the old machine, and start
  the new forger.

The record of the earlier node (`signing-record.json`, `signing-record/`, keyed by public key) is not
read or written. A key file of a retired key is kept for 10,000 slots and then removed.

**On a chain that runs its rounds by slot** the record is one file per validator, at most 16 MiB
per file. The forger refuses to sign if the record is missing or the validator's latest on-chain
block is above the record's height bound. File age can trigger a warning. For an existing record
below the chain, follow [Raise an existing signing record](#raise-an-existing-signing-record).

- **Never signed and no record.** From v0.1.0-testnet.5, install the forger service with
  `heartwood service install --role forger --never-signed [ADDRESS,...]`. When reinstalling a unit,
  keep its token, network, unit scope and passphrase file. Once the unit is in its manager's directory,
  run `systemctl --user daemon-reload` and `systemctl --user restart <token>-<network>-forger.service`.
  For a system unit, run the two `systemctl` commands as root without `--user`.
  You assert that each named validator has never signed on this chain, including blocks that
  never reached it. The relay must report itself synced and show no block for the validator.
  An earlier-layout record blocks this path. Name the intended addresses on a multi-validator
  forger. With no address, the flag covers every validator it holds. The first signature writes
  the signing record. After that, the flag has no effect for that validator. For foreground
  operation, use `heartwood forger run --never-signed [ADDRESS,...]`.

  On v0.1.0-testnet.4 and earlier, start with the installed service stopped.
  Keep `heartwood forger run --never-signed <address>` running until the validator forges its first block.
  The first signature writes the signing record. Then stop the foreground forger and start the installed service.
- **Signed before and lost the record.** Stop any existing signer before running
  `heartwood forger run --first-start-without-record` once. This flag is unscoped and can rebuild
  a record for any hosted validator whose record is missing. The forger requires the validator's
  latest on-chain block and writes the rebuilt record before signing. The rebuilt record cannot
  account for signed blocks that never reached the chain.

The signature on the latest on-chain block must verify under a consensus key the forger holds
for that validator. If a retired key signed that block, list the retired key file with the
validator's keys in `validators.json` for the recovery run.

`heartwood forger start` refuses both flags. If `core` is forging, stop it first and use `forger run`
from the same data directory. The host lock spans data directories for the same chain, validator,
home-derived lock root and token. Keep one active signer per validator across accounts, tokens
and hosts.

On restart and before each new signature under a record, the next height may be at most the
last signed block's height plus the wall-clock slots since its slot plus `FORK_MARGIN_BLOCKS`
(106 blocks). A clock behind the last signed slot adds zero slots. The forger refuses a higher
block and logs the refusal.

#### Raise an existing signing record

1. Stop the instance that forges this validator and keep any other signer stopped.
2. From the stopped instance, run `heartwood forger confirm-record --validator <address>`
   without `--yes`. Check the latest block, tip, expected prevoted height and proposed bounds
   in the dry run against a synced relay. If another signer ran, use the
   [two-forger procedure](#7-the-forgers-keys) above to account for its signatures.
3. After confirming the values, repeat the command with `--yes` to write the record. The
   command raises bounds while preserving the last signed block. The height-rise check
   still uses that block's height and slot.

## 8. A relay

A relay that serves the network and holds no consensus keys is the safe shape for every machine that
does not forge: a failover relay (section 16), an API relay, a node that only follows. It still holds
one key, its **node key**, because every connection of the wire is authenticated by it: a relay without
`node-key.json` does not start.

The node key is an ML-DSA-65 key. Its **node id** is the hash of its public key that peers pin it by
(`peers.json`, `pinnedPeers`, a forger's `relays`). A relay logs it at start in the line "The relay is
serving at ... (node id ...)", and `config node-key` prints it when it makes a plaintext key. A relay
that hosts validators (the ones `validators.json` lists on its own machine) presents a node key that one
of them registered on the chain, and refuses to start with another; a relay that hosts none does not
check, and neither does one whose hosted validators have not registered a node key on the chain yet (it
warns that the key is not checked). Several hosted validators share the relay's one node key.

On a network that is not a development network the node key must be sealed (next subsection), so the
steps for a real relay are: make the key file, name it in `node-key.json`, give the relay its peers and
the network's `crypto` files (section 4 says which of them the directory supplies), and start it. These steps run on a release build:

```sh
printf 'a passphrase of this guide\n' > ~/pass
chmod 600 ~/pass
cd ~/.config/heartwood/testnet && chmod 700 .
heartwood key new node.key --passphrase-file ~/pass --memory-mib 19 --iterations 2
```

```sh expect="Wrote the node key file"
heartwood config node-key --network testnet --keystore node.key
cat ~/.config/heartwood/testnet/node-key.json
```

The second form of `node-key.json` is `{"format": "heartwood-node-key/1", "keystore": "node.key",
"keyId": "..."}`: the name of a key file in the configuration directory and the id of the key it must
hold. The command reads the id from the key file's header and does not open it, and it prints no node
id, because the public key is sealed. The node id is the other id, the one peers pin: to read it, open
the key with `config node-key --show-node-id`. It asks for the passphrase (typed, the echo off, or read
with `--passphrase-file` from a private file, as `key inspect --unlock` does), prints the node id alone
on one line, and prints no key and writes no file; it is the id the relay's log line shows for the same
key. A wrong passphrase, a missing `node-key.json` and a plaintext key on a network that does not accept
one are refused as the relay's start refuses them.

```sh
heartwood config node-key --network testnet --show-node-id --passphrase-file ~/pass | grep -Ex '[0-9a-f]{64}'
```

On a development network the same command prints the node id of a plaintext key, with no passphrase.

The guide's key above uses `--memory-mib 19 --iterations 2`, the least the command accepts, so that a
check is quick; use the defaults (256 MiB, 3 passes) for a real key.

The permission rule: `node-key.json` in either form, and the key file it names, are refused when they
are a link or when their group or others have any permission; the key file is read through the
descriptor that was checked. A relay process sets core files off, becomes not dumpable and makes its
data, log and cache directories mode 0700 at start.

Peers. A relay needs at least one seed in `peers.json`, in the form shown in section 4 (a development
network, or a start with `--network-start`, may have none), and a
non-development relay also fetches a seed list once, in the background, from the project's website over
HTTPS (`https://iceroot.com/seeds.json`): the list only adds hints (an address and a node id each,
authenticated by the node key on connect, at most two for any one /24 or /48, and its node ids are only
learned: a dial pinned to one that fails drops it), it never changes or removes a seed you have, and a failed
fetch is one debug line and nothing else. When the release carries seeds for the network (the `peers.json` of
the build's data, above), a relay of that network lists them first, then the entries of its own `peers.json`
that do not repeat a seed's address and port, and it needs no `peers.json` of its own. A development network fetches nothing from the web.
Current public testnet seed entries (address, port `17668`, and pinned 64-hex `nodeId`) are published at
`https://iceroot.com/seeds.json` and in [Run a testnet node](https://docs.iceroot.com/network/run-a-testnet-node/).

On a second machine of its own, with a separate token so that it does not collide with the first
machine's instance, the follower's steps are: `config publish --token follower --network devnet-guide`,
copy the network's `crypto` directory, write its `peers.json` with the first machine's address and node
id, bind the first machine's relay to a reachable address (`HEARTWOOD_P2P_HOST`, default `0.0.0.0` in the
template), and start it:

```text
heartwood config publish --token follower --network devnet-guide
scp -r ~/.config/heartwood/devnet-guide/crypto forger-host:.config/follower/devnet-guide/
heartwood env set --token follower --network devnet-guide --key HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES --value true
heartwood relay start --token follower --network devnet-guide
```

The peer in this example is at a private address, which a relay accepts only with
`HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES`; keep that setting for private networks only. This node has no
consensus key anywhere, and nothing it can do would sign a block.

## 9. A forger on a second machine

The forger can run on another machine and drive a relay over the network. Use this for a forger that
must not share a host with a public-facing relay. The forger link is authenticated (section 1), so the
relay attests a forger on another machine as it does one on the same machine.

The forger moves to the second machine, with its keys and its signing record, and the relay learns to
admit it.

**1. Move the keys and their signing record together.** Stop the forger, make the second machine's
directories private before the keys arrive, copy `validators.json`, the encrypted key files it names and
the signing record (the marker and its directory), and delete all of them from the old machine. The
first machine's relay then holds no consensus key, which is what a relay's machine should hold.

```text
heartwood forger stop --network devnet-guide
ssh forger-host 'mkdir -p -m 700 ~/.config/heartwood ~/.local/share/heartwood/devnet-guide/forger'
scp -p -r ~/.config/heartwood/devnet-guide/crypto forger-host:.config/heartwood/devnet-guide/
scp -p ~/.config/heartwood/devnet-guide/validators.json forger-host:.config/heartwood/devnet-guide/
scp -p -r ~/.local/share/heartwood/devnet-guide/forger/signing-record-by-key.json ~/.local/share/heartwood/devnet-guide/forger/signing-record-by-key forger-host:.local/share/heartwood/devnet-guide/forger/
```

**2. Let the relay admit the forger's address.** A relay answers the forger's internal routes only to a
connection whose key is a registered consensus key of a validator in its own configuration, and only
for addresses in the `remoteAccess` option of its `heartwood-p2p` entry in `app.json`. The default is
loopback only. Put the forger's plain IP address in the list and restart the relay. An entry
with a prefix length (`10.90.0.0/24`) is accepted by the option and matches no address: the relay
warns that it "admits no forger", so list plain IP addresses. An empty list admits nobody
and the relay logs a warning. The firewall of a private relay must let the forger's address, and no
other, reach the peer-to-peer port (section 15).

```json
{
    "package": "heartwood-p2p",
    "options": {"remoteAccess": ["127.0.0.1", "::ffff:127.0.0.1", "::1", "10.90.0.2"]}
}
```

**3. Point the forger at the relay.** In the forger's `app.json`, the `heartwood-forger` entry names the
relays it uses in its `relays` option: one to three, each with the relay's address (an IP address, not a
host name), its P2P port and its **node id**. The node id is mandatory: the forger signs nothing for a
relay it cannot name, and it stops the handshake before its own signature if the relay's key does not
hash to that id. `localAddress` binds the forger's sockets to one local address; `delay` is a debugging
aid. The option `hosts` of the earlier node is refused by name.

```json
{
    "package": "heartwood-forger",
    "options": {
        "relays": [
            {"address": "10.90.0.1", "port": 27668, "nodeId": "<the relay's node id, 64 hex digits>"}
        ],
        "localAddress": "10.90.0.2"
    }
}
```

The file still holds the `core` and `relay` profiles, which this machine never runs; the template
(`config publish`) has all of them. The forger's profile needs only the logger, the transaction code
and the forger. Then start it:

```text
heartwood forger start --network devnet-guide --passphrase-file ~/pass
```

The forger holds one link to a relay for each consensus key and signs a block only when the scheduled
validator's key is one it holds. Notes for a real split:

- Link the forger to its relays over a private link such as WireGuard and allow only the tunnel
  addresses.
- A host name is not accepted in `relays` or in `remoteAccess`; list plain IP addresses.
- `heartwood doctor` checks the forger's relays, link and history (section 21).
- The forger tells a relay of its own events (`forger.started`, `block.forged`, `forger.failed`; the
  route `emitEvent` of [wire.md](spec/wire.md)) only if the address text of one entry of `relays`, as
  written in `app.json`, contains `127.0.0.1` or `::1`. The test is on the text and not on the
  address: `127.0.0.10`, `127.0.0.100` and a global IPv6 address that contains `::1` in its text pass,
  and `127.1.0.1`, `0:0:0:0:0:0:0:1` and `::ffff:7f00:1` do not. The event is sent to the relay the
  forger has selected (the first ready relay in the list), not to the entry that passed the test. A
  forger with no entry that passes sends nothing and logs `emitEvent: unable to find any local hosts`
  for each event. The rule is kept as the forger of the earlier node has it; nothing secret is in an
  event, and the relay already knows the validators of a link from its hello.

## 10. Five nodes on one machine

A development build (section 3) has `heartwood devnet`, which builds a practice network on one machine:
five validators, each a relay and a forger under their own supervisors, each node at its own loopback
address (node k at `<prefix>.(10 + k)`, P2P on port 27668 and the API on 27669). The prefix is the
first three octets of an address in 127.0.0.0/8 (`127.0.0` unless `--address-prefix` says otherwise), so
devnets with different prefixes run side by side. This is the only one-machine mode: it needs no root on
Linux, because the loopback interface carries the whole range. Do not run it on a validator. The
examples use the prefix 127.49.0, so the nodes are at 127.49.0.11 to 127.49.0.15. The commands are
`text` blocks, because a release build has no `devnet` command.

```text
heartwood devnet --dir ~/devnet init --validators 5 --address-prefix 127.49.0
heartwood devnet --dir ~/devnet start
heartwood devnet --dir ~/devnet wait --height 3
heartwood devnet --dir ~/devnet status
```

`init` generates the chain from a seed, writes each node's configuration (its token `node<k>`, the network
`devnet`, its `.env`, an `app.json` with the relay's `remoteAccess` and the forger's `relays` with each
relay's node id, a `peers.json` with the other nodes' addresses and node ids, a `node-key.json`, and the
crypto files) and its share of the validators' keys in `validators.json` (11, 11, 11, 10 and 10 of the
53), and refuses a listener address another process holds. `status` shows every node's processes and
height, whether every relay has the same chain (`consistent`, or `DIVERGED at` a height), and how many
validators are online of the quorum a forging network needs (27 of 53). Each node has its own token
(`node1`, `node2`, ...) and its own logs, one file per role:

```text
heartwood top --token node1
heartwood devnet --dir ~/devnet logs --node 1 --role relay --lines 3
heartwood devnet --dir ~/devnet stop-node 2 --role forger
heartwood devnet --dir ~/devnet start-node 2 --role forger
heartwood devnet --dir ~/devnet stop
```

`stop-node`, `start-node`, `restart-node` (each with `--role relay|forger` and `--kill` for a SIGKILL),
`reset` (a node's chain, logs and caches; its signing record stays; `--regenerate` makes a new chain and needs `--yes` to confirm that it deletes the devnet's files),
`logs --follow`, `env N` (a node's environment), `wait --height H`, `status --json` and
`status --resources` act on the nodes, `init --core` makes each validator one `core` process,
`init --failover 1:1,6,7` a forger that uses several relays, `--relays N` extra relay-only nodes,
`init --donation-validators 51,52` the accounts of two fixture validators (two distinct numbers from 0 to 52) as the
recipients of the milestones' donations in place of the accounts `genesis-1` and `genesis-2`, for a run that funds from
the accounts `genesis-1` and `genesis-2` (the chain has another `milestones.json` and genesis manifest, but its genesis
hash does not change; the devnet
manifest records the choice so that a re-stamp or `reset --regenerate` keeps it),
`init --rounds-by-slot` a chain that counts its rounds by slot from its first block (the milestone entry at height 1
sets `finality.roundsBySlot`, so the round length and the block time stay those of that entry; the chain has another
`milestones.json` and genesis manifest, its genesis hash does not change, and the devnet manifest records the choice
as `roundsBySlot` so that a re-stamp or `reset --regenerate` keeps it),
`init --fields-from` a development option for a chain by slot: the finality fields of the block header are lifted from
the first block above the genesis block (the milestone entry at height 1 also sets `finality.fieldsFrom`; the option
needs `--rounds-by-slot`, because the milestones loader allows the key at height 1 only and only with rounds by slot,
and it is refused without it; the chain has another `milestones.json` and genesis manifest than the chain by slot, its
genesis hash does not change, and the devnet manifest records the choice as `fieldsFrom` so that a re-stamp or
`reset --regenerate` keeps it),
`start` of a devnet by slot (`init --rounds-by-slot`) that has never run starts each forger with
`--never-signed`, the flag of section 7 for a validator that has no block and no record: only when
the chain stands at its genesis block on every relay the forger uses, the forger's data directory holds no record
file of any layout, and the relays' APIs were waited for (not with `--no-wait`); a `core` devnet gets none,
`init --seat-split 17,10,9,9,8` how many of the chain's 53 seats each validator node hosts (one number per
`--validators` node, each from 1 up, adding up to 53; the validators go to the nodes in the genesis block's order, so
node 1 hosts the first 17; the default is the even split, 11, 11, 11, 10 and 10 over five nodes; the chain is the same
chain, only the nodes differ, and the devnet manifest records the split as `seatSplit` so that `reset --regenerate`
keeps the layout),
`init --milestone-entry 54:protocolVersion=2` a development option: one more entry in the chain's `milestones.json`, in
its existing format (`HEIGHT:KEY=VALUE`, the value is JSON, settings at one height make one entry, the option may be
given again; the milestones loader judges the key and the value, and nothing is written when it refuses them; a chain by
slot takes settings at height 1 only, such as `1:finality.fieldsFrom=true`, which are added to its first entry (a key
the first entry sets already is refused), and none above it for now; a chain by height takes none at height 1; the
chain has another `milestones.json` and genesis manifest, which holds the digest of the file with the entry, its genesis
hash does not change, and the devnet manifest records the entries as `milestoneEntries` so that a re-stamp or `reset
--regenerate` keeps them),
`init --node-option p2p.minimumNetworkReach=3` a development option: an option of the nodes' components, written into the
component's entry in each node's `app.json` (`[NODE:]KEY=VALUE`: without `NODE:` for every node, `2:p2p.rateLimit=7`
for node 2 only; the value is JSON; the option may be given again for other keys or nodes; a key the nodes'
configuration does not know, a value of the wrong kind, a node that is not the devnet's and an option set twice for one
node are refused before anything is written, and the refusal lists the known keys; the node judges the value as it
judges any option when it starts (the app.json entry wins over `--min-network-reach`, which is the node's environment); the chain is the same chain, and the devnet manifest records the options as
`nodeOptions` so that `reset --regenerate` makes the same node files),
`init --node-option '2:p2p.devnet.denyFile="/abs/run/node2/partition.deny"'` test tooling, in devnet builds only: the
deny file of node 2's relay, an absolute path (a JSON string; a relative path is refused), written into the `devnet`
block of its p2p entry. The relay reads the file each second: each line that is a loopback address names a peer it does
not take as a new peer, whose connections it refuses at accept and whose open inbound sessions it closes (no score, no
ban); a session that the relay itself opened to a listed peer closes when that peer's own file lists the relay, so a cut
holds when both sides list each other, as the partition tool writes them; a missing or empty file denies nothing,
and a forger's address (`remoteAccess`) is never denied. A relay that names a deny file without devnet addressing, or
on a network that is not a devnet, does not start. The partition tool `tools/devnet_partition.py` writes the files
(`apply --dir <devnet> --isolate 1,3` cuts nodes 1 and 3 from the others, `heal --dir <devnet>` empties every file;
each file is replaced whole, and it never writes an address the receiving relay lists in `remoteAccess`);
`"frozen": true` in the `devnet` block of a relay's p2p entry, test tooling in devnet builds only: a frozen relay
downloads no block, tip, transaction or peer list from any peer, answers every block posted to it `false` and hands
none to its node, answers every post of transactions with no accepted id and hands none to its pool (each refusal
logged as `Devnet freeze: refused ...`), and serves its own store as it is (its status, its common blocks and its
blocks); a relay that sets it without devnet addressing, or on a network that is not a devnet, does not start, and a
frozen relay logs `Devnet freeze: this relay takes no block, tip or transaction from any peer` at its start. A build
without the `devnet` feature (every release build) has no such option: it reads the `devnet` block as an unknown key
and ignores it, so the key cannot freeze a production relay. What a frozen relay writes while it serves (the byte audit `make frozen-audit`,
`packages/core/tests/devnet_frozen_audit.rs`, which fails on any other change in the relay's configuration and data
directories): the chain store `data/database/blockchain.db` stays byte-identical and every row of it the same, and
its write-ahead log `blockchain.db-wal` holds no frame (the log an earlier run left, whose frames the store's file
already holds, is emptied when the store opens); what changes is `blockchain.db-shm` (SQLite's WAL index,
rewritten by every open, no chain data), `data/pool/pool.sqlite-wal` and `pool.sqlite-shm` while the pool's store is
open (the pool's start-up restore deletes and rewrites its rows, here none; `pool.sqlite` is byte-identical after the
stop), and the process files `data/run/relay.pid` (written at the start, removed at the stop),
`data/run/relay.state.json` (the supervisor's state) and `data/run/relay.supervisor.lock` (the supervisor's PID).
The configuration directory (`peers.json` with it) is not written, and no sanction record is: sanctions are memory
only. The test peer
`tools/devnet_testpeer.py run --dir <devnet> --node N --report <file>` uses it: it waits until node N has finalized a
block above the fork point of N and the one node the deny files cut from it (`--copy K` names another), stops that
node's relay, copies its configuration (without its node key and its validators' keys) and its data (without the run
directory and the forger's signing record) to `node6/`, starts the relay again with `--keep-epoch`, heals the
partition, gives the copy its own address (`<prefix>.16`), a new node key, node N as its one peer, discovery on and
the freeze, starts it (`relay run --token node6`, its PID and start time in `node6/testpeer-relay.pid`, SIGINT as its
parent-death signal so that it ends with the tool), notes the sessions between the copy and node N (none before the
copy's log shows the freeze's start line; without that line within 20 s the copy is stopped and the run fails) and
node N's finality conflict sanction lines about it, answers a stop between the copy, the heal and the start without
starting the copy, and on SIGINT or SIGTERM stops the copy by its PID record and writes the report, a list `events` of `{"event", "unix"}` (`healed`,
`connected`, `first_request`, `disconnected`, `reconnected`, `refused`); and
`start --keep-epoch --no-wait` start options. `devnet init` always makes a chain named `devnet`
from the public seed fixture: the chain generator refuses any other network name and the prefix `ice` before it writes a
file, and `init` refuses a chain that is not named `devnet` and removes what it wrote. `run` runs a scenario file with the test harness. The
devnet commands refuse a prefix outside 127.0.0.0/8, a network whose name is neither `devnet` nor starts
with `devnet-`, and a node whose `.env` binds a listener to an address that is not loopback.

## 11. The core role

`heartwood core` runs a relay and a forger in one process. The forger reaches its relay on the loopback
address with the relay's node id pinned, and the relay admits it: the core role adds `127.0.0.1` to the
relay's `remoteAccess` when the list lacks it (and says so in the log if you listed other addresses). When
the relay is bound to one specific address, the forger still dials that address, from loopback of its family, so
`127.0.0.1` is the address the relay sees for an IPv4 bind; for an IPv6 bind (a specific address, or `::1`) put
`::1` in `remoteAccess` too, which the core does not add: it warns in the log when the list lacks it.
The commands are the roles' own: `core run`, `core start`, `core stop`, `core restart`, `core status`
and `core log`, also typed verb first (`heartwood start core`, section 17). `core start` is a daemon
by default. Because a core forges, `start all` treats it as a forger: it starts a stopped core only
with `--forger`, after the same checks (section 17).

**It holds the keys in the process that serves the network.** The peer-to-peer port and the API are in
the process that signs. Use it for tests and small setups, never by default on a validator. It needs
the relay's node key and the forger's `validators.json` in the same configuration directory, and it
takes `--passphrase-file` once for everything it opens.

One process holds the core's, the relay's and the forger's locks of its instance, so the split commands
refuse while it runs, naming it ("<name> runs inside <core name>: use core <verb>", for a `stop`,
`restart`, `status` or `log` of the relay or the forger, and "... is already running" for a `start`).
An indexer never runs inside a core and is never told so; its `start` refuses while a relay or a core
of its token runs:

```text
heartwood core start --network devnet-solo --network-start
heartwood core status --network devnet-solo
heartwood relay start --network devnet-solo
heartwood core stop --network devnet-solo
```

If the forger inside the core process stops with an error, the whole node stops with the error. `core
stop` asks the node to shut down in order, the forger first and then the relay.

## 12. The configuration commands

**`config publish`** writes an instance's configuration from the built-in template: `.env` with the
network's default P2P port, an `app.json` with the `relay`, `forger`, `core` and `indexer` profiles, an
empty `peers.json` and `config.json`. It writes no `crypto` file, no `validators.json` and no
`node-key.json`: the first come with the network's release and the others from the commands below. It
refuses a configuration that is there unless you pass `--force`; with `--force` it writes the template's
files over the ones there. Run it as shown in section 5, and see the refusal:

```sh fails expect="--force"
heartwood config publish --network testnet
```

The template's `.env` holds the log levels (`debug` for the console and the file; the built-in defaults
are `info` and `debug`), the P2P host `0.0.0.0` and the P2P port. The API answers on `127.0.0.1` unless
the `server.http.host` option of the `heartwood-api` entry in `app.json` names another address
(section 15).

**`config forger`** writes `validators.json`. A validator is named by its account address (a Bech32m
text beginning `ice1` or `tice1`) and given its consensus key in one of three ways, in the order of the
addresses: `--consensus-keystore FILE` (an encrypted key file of the configuration directory, made by
`key new` or `key encrypt`), or, on a development network only, `--consensus-seed SEED` or
`--consensus-seed-file FILE` (the file must be private to its user and not a link). With none of the
three, the command generates a seed for each address (also a development network only). `--force`
replaces a file that is there. The pending key of a validator is added with `--address ADDRESS` and
`--next-consensus-keystore FILE` or `--next-consensus-seed [SEED]`, and made the enacted key with
`--address ADDRESS --promote-consensus-seed` when the chain has enacted it. The command writes the
file at mode 0600 through a temporary file and a rename and refuses a symbolic link where the file
should be. With an encrypted key, `validators.json` records the file name and key id. The command
prints the id and says the public key is sealed and not shown. Use `key inspect FILE --unlock` to
see the public key. The command never prints a seed.

For the published testnet profile of the default token, change into its configuration directory
first. `key new` writes relative to your working directory and `config forger` reads file names
relative to the profile. Substitute the validator's testnet account address for `ADDRESS`.

```text
cd "${HEARTWOOD_PATH_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/heartwood/testnet}" || exit 1
heartwood key new consensus-1.key
heartwood config forger --network testnet --address ADDRESS --consensus-keystore consensus-1.key
heartwood key new consensus-2.key
heartwood config forger --network testnet --address ADDRESS --next-consensus-keystore consensus-2.key
```

**`config node-key`** makes the relay's node key (section 8).

### The encrypted key file

`heartwood key` makes and looks after key files that hold one seed under a passphrase. The file is 146
bytes; its format is in [keystore-format.md](keystore-format.md). Argon2id turns the passphrase into a
key (256 MiB of memory and 3 passes unless you say otherwise, recorded in the file), and
XChaCha20-Poly1305 seals the seed. Every byte of the file's header is part of what the seal protects, so
a changed byte makes the file fail to open. The one kind of key is `ml-dsa-65`, which is a consensus key
or a node key.

```text
heartwood key new consensus.key
heartwood key encrypt node-key.json --out node.key
heartwood key change-passphrase consensus.key
heartwood key inspect consensus.key
heartwood key inspect consensus.key --unlock
```

- **`key new FILE`** makes a key from the operating system's randomness and writes it to `FILE`. The
  seed exists in that file and nowhere else, and the command never prints it. It refuses a file that
  exists.
- **`key encrypt SEED-FILE --out FILE`** seals a plain seed into a new key file: the seed file holds 64
  hexadecimal digits, or is a JSON object with a `seed` member, as a plaintext `node-key.json` is. The
  plain file stays where it is; delete it once the key file is in use, and remember that a deleted
  file's bytes may stay on the disk.
- **`key change-passphrase FILE`** seals the same seed under a new passphrase, with a fresh salt and
  nonce. Before the rename, a failure (including a wrong current passphrase) leaves the old file.
  After replacement, a directory sync or read-back failure can leave the new file in place even
  when the command reports failure. Keep a secure backup and both passphrases. Without writing
  again, try `heartwood key inspect FILE --unlock` with the new passphrase, then the old one if
  needed. Match the id to the original key, resolve any filesystem errors and check again before
  discarding either passphrase. A concurrent `change-passphrase` on the same file at the same time is refused (a private `.<name>.lock`
  file beside the key file carries the lock; leave it in place).
- **`key inspect FILE`** shows the kind of key, the key-derivation cost and the key's id, never the
  seed. Without `--unlock` the id is the file's own statement; with `--unlock` the file is opened, which
  proves the passphrase and that the seed makes that key, and the public key is shown.
- `--memory-mib` and `--iterations` set the cost for `new`, `encrypt` and `change-passphrase` (at least
  19 MiB and 2 passes). A higher cost slows every unlock, including a forger's start.

```sh expect="key kind: ml-dsa-65"
heartwood key inspect ~/.config/heartwood/testnet/node.key
```

**Passphrases.** A passphrase is typed at the terminal (the command asks on `/dev/tty` with the echo
off, and twice for a new one), or read with `--passphrase-file` from a file. `change-passphrase` takes
the new one from `--new-passphrase-file`. There is no flag and no environment variable that carries the
passphrase itself, because either leaves it in the process list or the shell history. Ctrl-C at the
prompt ends the command and leaves the terminal as it was. The key commands also set the limit on core
files to zero and make their process not dumpable, so that a crash leaves no dump of the passphrase or
the seed and another process of the same user cannot read the command's memory (best effort). The
passphrase, the key derived from it and the opened seed are held in pages of their own that the system
is asked to keep out of swap, left out of core files and wiped when the command ends; if the system
refuses the lock the command goes on and says so once on its error output. A passphrase file is held to
the rule the key files are: a symbolic link, or a file that its group or others have any permission
over, is refused. One trailing line end is not part of the passphrase. A new passphrase is at least 8
bytes.

For a service that must start without a person, put the passphrase where the service manager keeps
secrets and point `--passphrase-file` at it. With systemd, an encrypted credential is sealed to the host
(and its TPM, if it has one) and handed to the service as a file only that service reads:

```text
systemd-creds encrypt --name=key-passphrase - /etc/credstore.encrypted/key-passphrase.cred
# in the service unit:
#   LoadCredentialEncrypted=key-passphrase:/etc/credstore.encrypted/key-passphrase.cred
# the service reads: $CREDENTIALS_DIRECTORY/key-passphrase
#   heartwood forger run --passphrase-file %d/key-passphrase
```

A passphrase file next to the key file protects nothing: whoever copies one copies the other.

### Unlocking the keys at start

One passphrase opens all of a node's key files, so seal them under the same one. The roles open them
when they start, once:

- **At a terminal** (`heartwood forger run`, `relay run`), the process asks for the passphrase on
  `/dev/tty` with the echo off.
- **Without a terminal**, give `--passphrase-file FILE`: a systemd credential, or any file only its user
  can reach. A started node (`forger start`, `relay start`) has no terminal, so `start` refuses a
  configuration with encrypted key files without `--passphrase-file`. `relay start` (and `core start`)
  also opens the relay's node key once itself, so that a wrong passphrase is found where you are and
  not in the background; `forger start` only checks that the file is given, and a wrong passphrase
  shows in the started forger's log. The supervisor restarts the node with the same flag. A restart
  without a terminal and without the file fails with a message that names both.
- The core role takes `--passphrase-file` too (`core run`, `core start`) and asks once for the relay's
  node key and the forger's key files.
- There is no environment variable and no flag that carries the passphrase itself.

**Process protections.** Before it reads a passphrase or a key, a forger, a relay and the core role
turn off core files and attach, as the key commands do. Under systemd set `LimitMEMLOCK=` high enough
and `MemorySwapMax=0` in the unit: a service whose swap is off cannot swap any of its memory.

**Secret memory.** The passphrase, the key derived from it, the sealed seed while it is decrypted and the
opened seed of each key file are held in a buffer of their own: a private mapping of whole pages that
nothing else uses, which the process asks the system to lock in memory (`mlock`, so the pages are never
written to swap), to leave out of core files (`MADV_DONTDUMP`) and to give a forked child as zeros
(`MADV_WIPEONFORK`). The buffer is overwritten, unlocked and given back when the secret is dropped.
The passphrase and each key copy occupy separate pages. The forger holds two copies of each encrypted
consensus key, one for signing and one for TLS. Memory protection is best effort. The process logs
the first memory-lock refusal and names each encrypted consensus key the forger holds in unlocked
memory. What it does not cover: a copy that code makes of a
secret for a moment (each signature builds one and wipes it; the cipher takes a copy of the derived key
for the length of a seal or an open), the working memory of the key derivation, and a passphrase file's
bytes, which pass through one wiped read buffer on their way into a locked one.

A process that is not dumpable also closes its `/proc/PID/fd`, `maps` and `environ` to other processes
of its own user. `heartwood doctor` run as that user therefore cannot list a running forger's sockets
and reports the checks that need them as unknown (only root can read them). It matches the relay's
listening sockets by address, port and owner instead, so the relay's checks still run.

### Replacing key files

When you intentionally replace an encrypted key file, use the key registered for that role on the network. Stop the forger before replacing its keys, and keep its data directory and signing record. Use the configuration commands to rewrite `node-key.json` or `validators.json`. Never edit those files by hand.

```text
heartwood config node-key --network <net> --keystore <file> --force
heartwood config forger --network <net> --address <addr> --consensus-keystore <file> --force
```

Use the filename within that role's configuration directory. Add `--token <token>` if you run the node with a custom token. The forger command rewrites the validator list. Include an `--address` and `--consensus-keystore` pair for every validator you intend to keep, and re-add any pending keys with `heartwood config forger --network <net> --address <addr> --next-consensus-keystore <file>` before starting the forger.

Stop a hand-started forger with `heartwood forger stop --network <net>` before starting the installed service. A relay stop or restart leaves a hand-started forger running with the keys it opened at startup.

### The indexer

`heartwood indexer run` (foreground) or `heartwood indexer start` (under the supervisor; `--daemon` is on
by default and `--daemon=false` keeps it in the foreground) runs the indexer role with the flags
`--token`, `--network`, `--env` and `--passphrase-file` (the file that holds the passphrase of the node
key the indexer dials with). `heartwood indexer stop|restart|status|log` manage a started indexer. The
indexer follows one relay: its `peers.json` lists exactly one peer, with its `nodeId`, and no seed
source. It keeps its own copy of the chain and state in its data directory and its history in
`<data>/indexer/index.sqlite`, and serves its routes and the event stream (`GET /api/events`) on
`server.http` of its `heartwood-indexer` entry in `app.json`: by default `127.0.0.1` at the network's
indexer port. Its options and fixed bounds are in [config.md](spec/config.md); its routes in
[indexer.md](spec/indexer.md). It has no rate limit and no HTTPS of its own. Put it behind an edge
if others can reach it. The indexer still bounds request time, connection life and buffered bodies
as described in the configuration spec.

The indexer bounds what one client may hold: 64 connections, 8 event streams and 3 requests in flight
(`options.clients.maxConnections`, `maxStreams`, `maxInFlight`, in [config.md](spec/config.md)). A client is
the peer address of the connection (an IPv6 address by its /64 prefix). The indexer uses that address
even if a proxy sends a forwarded-client header. With `options.clients.trustLoopback` off (the
default), users behind one loopback proxy share one client's 64 connections, 8 event streams and 3
requests in flight and one heavy read. Give an explorer or portal backend a separate indexer.
Set `options.clients.trustLoopback` to `true` only where outside clients cannot reach the indexer
through an exempt proxy. The exemption covers `127.0.0.1` and `::1`. IPv4-mapped addresses
are treated as their IPv4 addresses.

The shipped profile asks the relay once at boot (`skipDiscovery`) and keeps the follower's retry on: it
sets `minimumNetworkReach` to 1, the number of relays in `peers.json`, and does not set
`ignoreMinimumNetworkReach`. A relay answers peers as not ready until its own boot has ended, so an
indexer started a few seconds before its relay is refused at boot and accepts the relay again within
seconds, while the peers it holds are fewer than the minimum. Keep both in a profile of your own:
`ignoreMinimumNetworkReach` switches the retry off, so such an indexer never gets a peer, and a
`minimumNetworkReach` above 1 makes the indexer drop its one relay and accept it again every second.

After each restart, `/indexer/status` omits `relay` until the configured relay answers in this run.
The indexer checks once a second for a verified tip with a successful ping in the last two minutes
and no outstanding errors. Without one, `/network/status` omits the target and lag and reports
`synced: false`, even if the last saved height matches. Look for `Indexer relay answered at`
in the indexer's info log for the last observed ping time in Unix milliseconds and the relay height.

The indexer checks the history schema before opening the chain store or switching the history to WAL.
An older index schema stops startup with both files unchanged. The message
gives the file's path and the two versions. The way out is to stop the indexer, delete `<data>/indexer` and
`<data>/database` and nothing else in the data directory (the same data directory can hold a forger's signing
record and a relay's store, which must stay), and start it again: it rebuilds its history from its relay.

An index that is behind the indexer's own store (a halt left blocks the index never saved, or the file is an older
copy) is caught up at the start: the store goes back to the last block of the round before the index's tip, read
by slot on a chain whose rounds are counted by slot, and the blocks come again from the relay. The indexer keeps no
finality anchor file; when that rollback goes below the finalized height of its store it says so in a warning and
goes on.

## 13. Joining the genesis ceremony

A network that starts from a distribution genesis registers its first validators in the genesis block.
A validator operator takes part by making a signed request file, which carries no secret, and a
coordinator assembles the block from all request files. The commands are `heartwood genesis ceremony`
(the coordinator's, writes `ceremony.json` with a fresh nonce), `request` (a validator, a conversion or a
name; for a validator it writes two private seed files, `consensus.seed` and `node.seed`, into the
directory named by `--seeds-dir`), `attach` (adds a wallet's account signature to an unsigned
registration when the wallet signs), `assemble` (the coordinator's, judges the inputs and builds the
genesis block and its manifest), `verify` (anyone: rebuilds the genesis from the published inputs and
compares) and `team-lock build|verify`. Their files and refusals are in
[genesis.md](spec/genesis.md), "The ceremony commands and their files". The genesis block carries the
`DRAFT` marking for this draft profile.

`assemble` writes `genesis-manifest.json` with the genesis block. Place it beside `crypto/` in the configuration
directory of every node of the network, with the four `crypto` files: a node that holds it refuses to start on a
`milestones.json` that the build did not record (section 21). `heartwood devnet init` and the devnet's re-stamp
place it in every node directory themselves.

Seal the two seed files with `key encrypt` and delete the plain files, then register the keys with
`config forger --consensus-keystore` and `config node-key --keystore`. Genesis ceremony coordination and
request submission windows for future network ceremonies are announced via
[Network status](https://docs.iceroot.com/network/status/).

## 14. Running under systemd

`heartwood service install` writes a systemd unit for one role of an instance. It only writes: it calls
no service manager, and it prints the commands that enable the unit. The unit is
`<token>-<network>-<role>.service` in the user unit directory, `$XDG_CONFIG_HOME/systemd/user`
when `XDG_CONFIG_HOME` is absolute, otherwise `~/.config/systemd/user`. With `--system`
the command writes nothing under `/etc`: it prints a system unit to save as
`/etc/systemd/system/<unit>`. `--out DIR` writes the unit into a directory of your choice instead, so
that you can read it and place it yourself. The roles are `relay`, `forger`, `core` and `indexer`.
Add `--dry-run` to print the unit without creating a directory or replacing a file. Forger
signing-record warnings go to standard error before the unit is written.

```sh expect="heartwood-testnet-relay.service"
heartwood service install --role relay --network testnet --out ~/units --dry-run
heartwood service install --role relay --network testnet --out ~/units
cat ~/units/heartwood-testnet-relay.service
grep -E '^Environment="?HEARTWOOD_PATH_DATA=.' ~/units/heartwood-testnet-relay.service
```

The unit starts `<binary> <role> run --token=<token> --network=<network>` in the foreground, with
`Type=exec`, `Restart=always`, `KillSignal=SIGINT` and `TimeoutStopSec=30` (the node stops on SIGINT
and gets 30 seconds to finish), `UMask=0077` and `NoNewPrivileges=yes`, and whichever sandboxing
directives the host's systemd supports (in a user unit, only those that need no mount namespace). The
binary's path in `ExecStart` is the real file of the binary you ran `service install` with, every
symbolic link resolved: run it from the binary at its permanent place, and after an upgrade that puts
the binary somewhere else, install the unit again. A link you repoint later does not change a unit that
is already written.

**The unit's directories.** The unit names the instance's five directories as `HEARTWOOD_PATH_*`
`Environment=` lines, as `service install` resolved them in your shell, with your `HEARTWOOD_PATH_*` and
`XDG_*_HOME` values (section 4). The node under the unit therefore uses the same database, signing
record and lock as the `heartwood` commands you run from that shell, whatever the service manager's own
environment holds. If you move a directory later, install the unit again. Stop a role you started with
`start` before you enable its unit: the unit's node refuses to start while it runs.

**The service manager.** The unit sets `HEARTWOOD_SERVICE_MANAGER=systemd`, `HEARTWOOD_SERVICE_UNIT`
to its own name and `HEARTWOOD_SERVICE_SCOPE` to `user` or `system`, which the node records at its
start. Under a unit, `heartwood <role> status` reports `online (systemd)` and `top` lists the node.

**The role commands go through the unit.** For a role whose unit is installed, `start`, `stop`,
`restart` and `log` act through the service manager, so a stop never fights it and one node never
runs twice:

| Command | Under a user unit | Under a system unit |
| --- | --- | --- |
| `heartwood start relay` | `systemctl --user start <unit>` | run as root: `systemctl start <unit>`; anyone else is given the command and the exit status is 1 |
| `heartwood stop relay` | `systemctl --user stop <unit>` (also for a stopped node, so that the manager does not start it again), then waits until the node's lock is released | the same rule as `start` |
| `heartwood restart relay` | `systemctl --user restart <unit>`; a node that does not run is refused, as without a unit | the same rule as `start` |
| `heartwood log relay` | `journalctl --user -u <unit> -n N`, followed unless `--no-follow` | `journalctl -u <unit>` when this account may read the system journal (root, or a member of `systemd-journal`, `adm` or `wheel`); otherwise the command is given |

Each command it runs is printed first, as `ran: systemctl --user stop heartwood-testnet-relay.service`,
then its result (`started heartwood-testnet-relay (pid N, systemd)`). `systemctl` and `journalctl` are
found on `PATH`. Heartwood never calls `sudo`.

- **Which unit.** The unit file `<token>-<network>-<role>.service` in the user unit directory (a user
  unit) or `/etc/systemd/system` (a system unit) is what says that a unit runs the role, also while
  the node is stopped. A `<role>.manager.json` left by an earlier start that names another unit or
  scope is ignored, with a warning. An older unit without the scope line is a user unit when its
  file is in the user unit directory, and a system unit otherwise.
- **The login session.** `systemctl --user` needs the user's own session: `XDG_RUNTIME_DIR` (a
  directory that exists) and `DBUS_SESSION_BUS_ADDRESS` (or the bus socket in that directory). Without
  them the command exits with status 1 and says
  `systemctl --user needs a login session: set XDG_RUNTIME_DIR=/run/user/$(id -u); for start at boot
  run loginctl enable-linger $USER`. It never falls back to the supervisor for a unit's node. Log in
  to the node's account directly (`ssh`, or `machinectl shell <user>@`), not with `su`.
- **A start is watched.** `systemctl start` returns as soon as the manager has started the node's
  process, so after it `start` looks at the unit's state for about a second. A unit that is not
  `active` by then (a node that died at its start and is being restarted by the manager) is not
  reported as started: the command exits with status 1 and says
  `its unit <unit> is activating after the start, not active: see journalctl --user -u <unit> -n 50` (with the unit's real state in place of `activating`).
  A node that dies later is not caught here: `status` and the journal show it.
- **The supervisor instead.** `start --supervisor` starts the role under the built-in supervisor
  although a unit is installed; it is refused while the unit is enabled. Node flags (such as
  `--passphrase-file`) on a `start` through a unit are refused: the unit's own command line runs.

**A forger's unit is ordered after its relay's.** `service install --role forger` adds
`After=<token>-<network>-relay.service` and `Wants=` on the same unit when the relay's unit is
already in the directory it writes to, so install the relay's unit first. After a reboot the relay
then starts first. A start of the forger's unit therefore also starts the relay's unit when that does
not run, and the command says so first
(`<forger unit> wants <relay unit>: systemd starts that unit too, if it does not run`). The order does
not wait for the relay's sync, and needs not: a forger signs only
when its relay's view of the network allows it (a quorum of the active validators online at the
relay's height, section 21), which a relay behind its peers does not give.

```sh expect="After=heartwood-testnet-relay.service" expect="HEARTWOOD_SERVICE_SCOPE=user"
heartwood service install --role forger --network testnet --out ~/units
cat ~/units/heartwood-testnet-forger.service
```

**First start for a new validator.** From v0.1.0-testnet.5, add `--never-signed ADDRESS` when
installing the forger unit. This asserts that the validator has never signed on this chain.
The unit keeps the flag across starts, and the forger waits for a synced relay before making
the first signature. Install without the flag for a validator that already has a signing record.
If a record was lost, use the recovery procedure in section 7.

**A system unit** carries a `User=` line with the account that ran `service install`, whose directories
the unit names. Run `heartwood service install --system` as the node's own account, not as root: it
writes nothing under `/etc`, so it needs no root. A node runs as a normal user, never as root.

**Temporary files.** No unit gets a private `/tmp`, so the marker files that `state clear` and
`pool clear` leave in the instance's temporary directory (section 19) reach the relay under the unit at
its next start: restart the unit after either command.

**Output.** Under a unit the node's output goes to the journal: read it with
`heartwood <role> log`, which runs `journalctl --user -u <unit>` (`journalctl -u <unit>` for a system
unit) as above; the node's own log file (section 18) is written either way, and `log --node` reads it.

Check the unit before you install it, where `systemd-analyze` exists. It exits 0 even on a key it does
not know or a value it cannot read (systemd then ignores that line), so read what it prints: a line that
names the unit is a problem to fix; lines about other units of your account are not about this one.

```sh optional=systemd-analyze
out=$(systemd-analyze --user verify ~/units/heartwood-testnet-relay.service 2>&1)
if printf '%s\n' "$out" | grep -F heartwood-testnet-relay; then exit 1; fi
```

Then place the unit and enable it. These commands reach your service manager, so the guide's check shows
them and does not run them:

```text
case "${XDG_CONFIG_HOME:-}" in
    /*) units="$XDG_CONFIG_HOME/systemd/user" ;;
    *)  units="$HOME/.config/systemd/user" ;;
esac
mkdir -p "$units"
cp ~/units/heartwood-testnet-relay.service "$units/"
systemctl --user daemon-reload
systemctl --user enable --now heartwood-testnet-relay.service
loginctl enable-linger "$USER"
```

The last line lets a user unit run when you are not logged in. Run the forger and the relay as two
units; start the relay first, wait for its sync, then start the forger (`heartwood start all --forger`
does this in order, section 17). A unit has no terminal, so a sealed key needs the passphrase file in the
unit's command. Give it to `service install` with `--passphrase-file PATH`, and the unit's `ExecStart`
ends in `--passphrase-file PATH`; every role's `run` takes the flag (`relay`, `forger`, `core` and
`indexer`):

```text
heartwood service install --role forger --network testnet --out ~/units --passphrase-file /srv/node/key-passphrase
# ExecStart=/usr/local/bin/heartwood forger run --token=heartwood --network=testnet --passphrase-file /srv/node/key-passphrase
```

The path must be absolute (the unit does not run in your directory): a relative path is refused. A path
with spaces or other characters systemd reads is quoted in the unit as systemd reads it back. The file
is not read by `service install`; the node reads it at each start, under the rules of the passphrase
file above (private to its user, not a link). `service install` writes no credential: to read the
passphrase from a systemd credential (`%d/key-passphrase`, section 12), add the
`LoadCredentialEncrypted=` line and edit the unit's `ExecStart` by hand (see section 22).

To remove a unit, stop and disable it while its file is still in place, then remove the file and reload
the manager (not run by the check either):

```text
systemctl --user disable --now heartwood-testnet-relay.service
heartwood service uninstall --role relay --network testnet
systemctl --user daemon-reload
```

`service uninstall` removes the named unit from the user unit directory. With `--out DIR` it
removes only the file in `DIR`, leaving any installed copy in place. For example, remove the
staged file with `heartwood service uninstall --role relay --network testnet --out ~/units`.
The command leaves the node's configuration, keys and data alone. It keeps a unit that is
still enabled or whose node still runs, exits with status 1 and prints the steps above. With `--system`
and no `--out` it removes nothing and prints the steps for `/etc/systemd/system`.

## 15. Ports and firewall

The relay listens on two ports and the indexer on one. The forger listens on none.

| Port | What | Who should reach it |
| --- | --- | --- |
| P2P port | Node-to-node traffic over TLS 1.3 (`wss://`), and the port a forger uses to reach its relay | Public peers, or only your own forger and failover relays if the relay is private |
| API port | The node's HTTP API (plain HTTP) | Not the public: keep it on loopback or on a private address, or put a separate API relay behind an edge |
| Indexer port | The indexer's routes and event stream (plain HTTP) | Behind an edge only |

The P2P number comes from `HEARTWOOD_P2P_HOST` and `HEARTWOOD_P2P_PORT` in `.env` (or the `server.hostname`
and `server.port` options of the `heartwood-p2p` entry). Without them the node's built-in default is
4002, on every address (`0.0.0.0`); the template writes the network's number (section 5). The API's
address and port are the `server.http.host` and `server.http.port` options of the `heartwood-api`
entry in `app.json`; no environment variable sets them (the variables `HEARTWOOD_API_HOST` and
`HEARTWOOD_API_PORT` are accepted without a warning and not read). Without the options the API listens
on `127.0.0.1` at the network's API port (`ports.api` of `network.json`). There is no plaintext P2P
transport: `server.transport` is refused as not an option. On the public testnet (`chain_id: 17668`), the
default ports are `17668` (P2P, open inbound on public relays), `17669` (API, loopback or behind a TLS
reverse proxy), and `17670` (indexer, loopback or behind a TLS reverse proxy).

- On a validator's relay, leave `server.http.host` unset (the default is `127.0.0.1`) or set it to
  `127.0.0.1`, so the API answers on the machine only, or turn the API off (section 16). The API limits
  each client address to 300 requests per 60 seconds by default (`plugins.rateLimit`), which protects
  it from one client, not from public load. Its options are in [config.md](spec/config.md).
- The relay refuses to start when `server.https.enabled` is `true` in the `heartwood-api` entry: it
  serves plain HTTP. Put a reverse proxy in front if you need TLS (`CORE_API_SSL` in `.env` stops the
  start with the same advice).
- Allow the P2P port in from other nodes, or, on a private relay, only from your forger and your
  failover relays. The forger needs no inbound port; let it connect out to its relays' P2P ports. Allow
  SSH from your own addresses only.
- A relay limits what it accepts by address, by node id and by block of addresses (next subsection).

### Which forger addresses a relay accepts

A relay answers the forger's internal routes only to a connection that presents a registered
consensus key of a hosted validator, from an address in `remoteAccess`, an option of the
`heartwood-p2p` entry in `app.json`. The default is the local machine (`127.0.0.1`,
`::ffff:127.0.0.1` and `::1`). **An empty list admits nobody**, and the relay logs a warning ("remoteAccess
is empty: no forger can reach this relay's internal routes"): an empty list does not open the relay to
everyone. A host name is refused and the relay does not start. See section 9 for the split-machine case.

A relay that hosts no validators (it has no `validators.json`) admits the consensus key of any
registered validator that has not resigned for good, active for the round or pending for the next, and
that of every validator seated in the current or the next round; a relay with a hosted list admits only
the keys of the validators on it. The link still needs the validator's own consensus key in the TLS
handshake and a source address in `remoteAccess`, so widen `remoteAccess` only to machines you trust:
anyone who registers a validator has a key a relay with no list admits. A validator that resigned
temporarily is admitted on purpose, because it has to attest before it can be revoked.

**A validator that waits for a seat.** A validator that is registered and ranks below the seats can run
its forger before it has a seat. From the release that carries this rule, its relay needs no
`validators.json`: the forger links, the relay asks it for an attestation once a round, and the
attestation travels in the relay's status replies (up to 16 waiting validators in a reply, first the
ones the relay hosts). A vote that names a validator that no round seats is not refused as
`validator_offline`; a vote that names a validator that the current round or the next seats and whose
attestation the node does not hold still is. On an earlier release a relay with no list refuses the
link of a validator that no round seats: put `validators.json` in that relay's configuration directory
until the relay is upgraded. The refusal is logged once a request as "A forger link from ... was
refused: the key is not the consensus key of a registered validator that has not resigned for good".

### Bans, scores and limits by address, by node id and by block of addresses

A relay refuses a misbehaving peer by address and by node id at once, so that a peer that changes only
one thing about itself stays refused. A **block** of addresses is the /24 of an IPv4 address and the
/48 of an IPv6 address for the caps, and the /24 or the /64 for scores and bans. A **node id** is the hash of the node key a
peer proved to hold in the TLS handshake. The inbound limits below apply to ordinary peers.
Forger sockets count toward occupancy and can be admitted beyond the ordinary socket caps.
They have a separate handshake budget and are exempt from the ordinary request limiter.
The options are in the `heartwood-p2p` entry of `app.json`. The environment names in brackets
set the same defaults in `.env`.

| What | Default | Option (environment) |
| --- | --- | --- |
| How long an address is banned | 10 seconds | `server.banSeconds` (`HEARTWOOD_P2P_BAN_SECONDS`) |
| Addresses with an open socket, per /24 or /48 | 256 | `maxSameSubnetPeers` (`HEARTWOOD_P2P_MAX_PEERS_SAME_SUBNET`) |
| Peers in the table taken on a caller's or a peer list's word (seeds aside), per /24 or /48 | 16 | `maxPeersPerSubnet` |
| Sockets open or opening, per /24 or /48 | 256 | `maxSubnetConnections` |
| Handshakes under way, per /24 or /48 | 32 | `maxSubnetHandshakes` |
| Sockets open or opening from one source (an IPv6 source is its /64) | 8 | `maxAddressConnections` |
| Sockets open or opening from all addresses together | 512 total, including 128 reserved for seeds and peers the node dialled | `maxInboundConnections`, `reservedInboundConnections` |
| Time an inbound session may make no request after its hello before the node closes it, whatever pings it answers (the forger's links excepted) | 60 s | `idleAfterHelloSeconds` |
| Handshakes started by strangers, per source, per /24 or /48, and in all | 20, 62 and 500 in 10 seconds | none: fixed |
| Handshakes started by seeds and peers the node dialled, per source and in all | 20 and 500 in 10 seconds, counted separately | none: fixed |
| Failed requests in a row before a peer is dropped | 3 | `maxPeerSequentialErrors` (`HEARTWOOD_P2P_MAX_PEER_SEQUENTIAL_ERRORS`) |
| Requests received per second from one source | 100 | `rateLimit` (`HEARTWOOD_P2P_RATE_LIMIT`) |
| `postTransactions` requests received per second from one source | 25 | `rateLimitPostTransactions` (`HEARTWOOD_P2P_RATE_LIMIT_POST_TRANSACTIONS`) |
| The peers below which the node looks for more | 20 | `minimumNetworkReach` (`HEARTWOOD_P2P_MIN_NETWORK_REACH`) |
| How long a peer whose chain conflicts with the node's finality stays disconnected, by its node id only and after its fetch is answered for one minute (no fault: not scored, not banned, its address and subnet not limited) | 600 seconds (1 to 86,400) | `finalityConflictDisconnectSeconds` (no environment name) |

A source is one IPv4 address or one IPv6 /64. When the strangers' share of sockets is full, a new
address from a /24 or /48 holding at least two fewer stranger sockets than the fullest block can
take the place of that block's newest stranger socket.

An address or block that is banned is refused when the connection is accepted, before any key exchange
or signature. A node id that is banned is refused as soon as its handshake has shown the key: a TLS
server signs before it learns who the client is, so the id cannot be refused earlier, and the cost of that
one signature is bounded by the limits above. The addresses in `remoteAccess` are never banned and are
exempt from the ordinary socket caps. A devnet that puts many nodes in one /24 (the
default devnet block does) should raise `maxSubnetHandshakes` to the node count if it starts them all at
once. These limits are provisional defaults and will be tuned using public testnet flood telemetry (see
[hardening.md](hardening.md)).

A relay that a peer asks to judge a fork block that opens a later round (the peer verifier, [finality.md](finality.md) section 7) works within local limits that are set in the code and are not rules of the chain: it rewinds its own copy of the state by at most 5,000 blocks, and never below its finalized height on a network that enforces finality: a question about a block below that height is answered at once as a conflict with local finality ([finality.md](finality.md) section 7, Conflicting peers), with no copy; it makes at most one such copy at a time, and after a copy that took a time `t` it makes no further copy for the longer of one second and ten times `t`, at most sixty seconds; and it turns away the subnet that caused the last copy while another subnet's question is waiting. The fork choice's replay of a candidate branch ([finality.md](finality.md) section 7) has its own bound: one branch at a time, the best claim first; it does not take the verifier's turn, and the verifier's copies do not take its turn. A candidate that ends without the relay reaching its tip is remembered by the id of that tip, in memory only, and is not chosen again for 600 seconds after it ended, whichever peer names it; at most 64 such tips are remembered, the oldest forgotten first, and another tip that the same peer names is judged afresh. Ending a candidate blames no peer: a peer is held to account only for what it served ([finality.md](finality.md) section 7, Bad objects and bad branches), never for a branch that grew too deep, did not link or did not win. Another implementation may choose other limits.

### Pinning, hiding and sentries

`pinnedPeers` lists `<ip>@<node id>` entries: the node at that address must prove it holds the key
with that id, in both directions, and a connection that does not is refused before any message is
sent. `hiddenPeers`, `relayRole` and `sentries` build a layout in which a validator's relay stays
private behind public sentries; they are described in [hardening.md](hardening.md).

## 16. Validator shapes

These are the shapes a validator uses on a public network. Each uses the files and options above.

**A co-located primary relay with remote failover relays.** The validator's machine runs the forger and
its primary relay. One or two more relays on other machines are the forger's failover relays. In the
forger's `relays`, list the relay on the forger's machine first, as `127.0.0.1`, then the failover
relays by IP address, each with its node id (up to three in all):

```json
"options": {
    "relays": [
        {"address": "127.0.0.1", "port": 27668, "nodeId": "<node id of the primary relay>"},
        {"address": "10.0.0.12", "port": 27668, "nodeId": "<node id of the failover relay>"}
    ]
}
```

The configuration accepts one to three relays. The forger selects a ready relay in list order.
A failed or timed-out `getCurrentRound` or `getNetworkState` call returns its error and demotes
the relay for 30 seconds. During that time the forger prefers another ready relay and can fall
back to a demoted relay if no undemoted relay is ready. The slot loop can also demote a relay on
clock skew or consecutive out-of-sync attempts. The `getCurrentRound` call has a 4-second
deadline after relay selection. The wait before checking the slot again is capped at the end of
the next slot by the forger's own clock, with a minimum wait of 200 ms. To add a failover relay,
set up the relay on another
machine and sync it fully; add the forger's address to its `remoteAccess`; make sure the validator's
registered node key or a hosted validator is known to it as section 8 says; add its address and node id
to the forger's `relays` after the first; restart the forger. Another validator's relay is not a
failover relay: a relay with a list of hosted validators admits only the keys on it ([wire.md](spec/wire.md),
the forger link). Failover changes which relay the forger talks to. It does not add a second forger:
keep one forger per key. Link the forger to its relays over a private link.

**A relay whose API is off.** A relay can run without serving the API: set the `server.http.enabled`
option of the `heartwood-api` entry in the relay's profile to `false`, or leave the API component out of
the relay's profile:

```json
{"package": "heartwood-api", "options": {"server": {"http": {"enabled": false}}}}
```

The relay then opens one port, the P2P port. Nothing else of the node changes: the forger does not use
the API, and `heartwood doctor` works without it. Use this on the primary relay of a validator.

**An API-only relay without validators.** A relay that serves the public API holds no consensus keys and
serves no forger: it has no `validators.json`, no forger runs against it, and its `remoteAccess` is
empty. An empty list makes the relay log a warning, which is the expected state of such a relay. Put it
behind a reverse proxy with its own rate limits and caching, and run it on a different machine from the
validator.

Restrict access to the API listener to your reverse proxy. List its exact IP address in
`plugins.trustedProxies`. For a CDN that publishes CIDR ranges, put the local proxy between the
CDN and the API. Have the proxy verify the CDN hop before trusting the CDN's client-IP header.
Replace all incoming `X-Forwarded-For` values with that verified client IP.

For request limits, the API reads that header from right to left and uses the first address
outside its trust list. If only the local proxy is trusted, a chain ending in the CDN's IP
counts against the CDN. Keep per-client limits on the proxy. Its upstream connections are
exempt from the API's per-client connection cap and still use the global connection allowance.

**The API rate limit and its table.** The API counts requests per client: an IPv4 address by itself, an
IPv6 address by its /64 prefix, so all the addresses of one /64 share one counter. The table holds at most
100,000 clients. When it is full, a new client takes the place of the oldest window. Expired windows
are the oldest and go first.

**Sentries.** A relay that proves a validator's registered node key can stay private behind public
sentry relays that carry no validator identity: see [hardening.md](hardening.md).

**Joining the public testnet.** See [Run a testnet node](https://docs.iceroot.com/network/run-a-testnet-node/)
for the exact release URL, checksums, and seed entries. The workflow is: download or build the release and
verify its checksum and GPG signature (section 3); `config publish` the instance and unpack the network's
`crypto` files and `peers.json`; make and seal the node key (section 8); start the relay and wait until it
is in sync (`relay status`, and the API's `/api/network/status`); check the machine with
`heartwood doctor --profile onboarding` (section 21); then, for a validator, start the forger.

## 17. Starting and stopping

Each role takes six common verbs in three forms.

```text
heartwood <role> <verb> [flags]      heartwood relay start
heartwood <verb> <role> [flags]      heartwood start relay
heartwood <role>:<verb> [flags]      heartwood relay:start
```

The roles are `relay`, `forger`, `core` and `indexer`; the verbs are `run`, `start`, `stop`,
`restart`, `status` and `log`. The spelling `logs relay` also means `relay log`. For a signing
record use the role first, `heartwood forger confirm-record` or `heartwood forger:confirm-record`.

| Command | What it does |
| --- | --- |
| `heartwood relay run` | Runs the relay in the foreground, with no supervisor |
| `heartwood start relay` | Starts the relay: through its systemd unit when one is installed (section 14), else under the supervisor, in the background; returns once the supervisor runs and prints `started heartwood-testnet-relay (pid N, supervisor)` |
| `heartwood stop relay` | Stops it and waits until it has exited, then prints `stopped <name>`; also stops a relay started with `run`. A relay that is not running is left as it is: `already stopped: <name>`, exit status 0 |
| `heartwood restart relay` | Stops it and starts it again with the command line its supervisor recorded and your current environment, as a daemon, and prints `restarted <name> (pid N)`. Refused, before anything stops: a relay that is not running (`not running: use start`), one started with `run`, which has no recorded command line (`stop` it and `start` it), one whose supervisor runs in the foreground of another terminal (`start --no-daemon`), and one whose recorded program is no longer on disk |
| `heartwood status relay` | Shows its row of the process table; `--json` prints the row as JSON |
| `heartwood log relay` | Shows the last lines of what it printed and follows it (section 18) |

Replace `relay` with `forger`, `indexer` or `core` for the other roles. Add `--token` and `--network`
unless `config.json` names them. `start` refuses a role that already runs for that token and network
("... is already running"): a lock file in the instance's data directory prevents a second copy that
uses the same data directory, as a unit's node does (section 14). The relay and the forger refuse to
start while the core role of the same instance runs, and the core role refuses while either does. To
keep a started role in the foreground use `--daemon=false` (or `--no-daemon`), or use `run`. `--quiet`
(`-q`) on `start`, `stop` and `restart` prints nothing but errors. An unknown flag is an error, with a
usage line and exit status 2. Errors go to standard error and begin with the instance's name.

```sh expect="already stopped: heartwood-testnet-relay"
heartwood stop relay --network testnet
```

The relay takes some more flags: `--network-start`, `--disable-discovery`, `--skip-discovery`,
`--ignore-minimum-network-reach` and `--launch-mode` (its value `seed` is the one launch mode). They
are for starting or testing a network. Do not use them on a node that joins an existing network. The
forger takes `--skip-prompts` (accepted and ignored) and `--passphrase-file`; the indexer takes only
`--passphrase-file`. Flags are written in kebab case; the earlier camelCase spellings
(`--networkStart`, `--skipPrompts`, `--chainOnly` and the others) are still accepted, so that older
scripts keep working, and are not shown in the help. The forger's one-time record flags
(`--never-signed`, `--first-start-without-record`, section 7) belong to `forger run`, not to `start`.
`--yes` (`-y`) confirms without a question wherever a command asks one; `--force` means "overwrite"
(`config publish`, `network generate`, `config forger`), and on `pool clear` and `state clear` it is
still accepted as the earlier spelling of `--yes`.

### Several roles at once

`all` names every **known** role of one token and network. A role is known when it has a
supervisor's state file in `<data>/run`, a service manager's record or an installed unit, or runs.
`--token` may be repeated to take several tokens (such as a relay's and an indexer's).

| Command | What it does |
| --- | --- |
| `heartwood status` or `heartwood status all` | One row per known role, or one stopped relay row when no role is known; `--json` prints the rows as JSON |
| `heartwood stop all` | Stops the forgers first, then the indexers, then the relays and cores, each confirmed by its locks being released. Roles already stopped are named and left; with nothing known it says `nothing to stop: no role is known here` |
| `heartwood start all` | Starts the known stopped relay or core of each token, waits until it is in sync (`--sync-timeout`, default `10m`), then starts its indexers. **It starts a forger, or a core (which forges), only when `--forger` is given**; without it it says `forger not started: <name>: pass --forger to start it`, after the `started` line of the relay and before the wait for its sync. `--no-wait` skips the sync wait and is refused together with `--forger`. With nothing known it says ``nothing to start: no role is known here; start it the first time with `heartwood relay start` ``. `--sync-timeout` is at most `168h` |
| `heartwood restart all` | Restarts only the roles that run now, in the order of an upgrade: forgers stopped first, then indexers, then relays and cores; relays and cores started again, their sync waited for, then indexers and forgers. A role it finds already stopped when it comes to stop it (stopped by another hand meanwhile) is not started |
| `heartwood log all` | Refused: name one role |

**Why the forger rule.** A leftover state file is enough to make a forger known, and the usual
leftover comes from moving a validator to another machine. `heartwood start all` on the old machine
would then start a second forger with the same key. Starting a forger therefore always takes the
word `--forger`, and `restart all` and `heartwood update` start again only a forger that was running a
moment before, in the same command. A relay that is not in sync within `--sync-timeout` leaves its
forgers stopped and the command exits with status 1
(`<name> not synced after 10m (...): no forger was started`); a wait that no forger follows says the
same without the last words. A relay that serves no API (a relay profile without `heartwood-api`) can
never be read for its sync: the wait fails at once, with `--no-wait` named when no forger follows.

- **Relay or core.** They never run together. When both have state and neither runs, `start all`
  takes the one that stands when only one does (it has a unit, or its supervisor's last run did not
  end `errored`: a core that started and died at once loses to a relay with a unit), else the one
  started last (from the start time in its state file), and refuses with
  `both <relay> and <core> have state and neither has a start time: name one` when neither has one.
- **Passphrases.** `start all` and `restart all` start a role with the command line its supervisor
  recorded, or its unit's. A forger or a core with sealed keys that recorded no `--passphrase-file`
  needs `--passphrase-file PATH`; a relay or an indexer with a sealed node key needs
  `--relay-passphrase-file PATH`. Every start is checked, the keys included, before any role is
  stopped or started. A forger that was never started by the supervisor here (known only by an old
  service manager's record, for instance after you moved it from a unit to the supervisor) is started
  with the plain command `heartwood forger start` would run, `<this program> forger run --token T
  --network N`, and the `--passphrase-file` you give; a forger with a unit file installed is started
  through the unit.
- **A forger unit that wants a stopped relay.** The forger's unit has `Wants=` on the relay's unit,
  so `systemctl start` of the forger also starts a stopped relay, and does not wait for its sync. A
  run that would start such a forger while that relay does not run, and does not start the relay
  earlier in the same run (as `start all --forger` does), is refused before anything is stopped, with
  `<forger>: its unit wants <relay>, which does not run: ...` and the advice to start the relay with
  `heartwood start relay`, wait until it is synced, and run the command again. This is the case of
  `restart all` and `update --restart` with only the forger running.
- **A token twice.** `--token` given twice with the same token (from `config.json` and on the command
  line) is one token: its roles are stopped, started and listed once.
- **A node that dies at its start.** `heartwood <role> start`, `restart` and `start all` watch the node
  for a third of a second after the supervisor starts it. A node that has exited and left the role
  `errored` in that time is not a started node: the command exits with status 1 and says
  `it exited at its start (exit status: N): <the last line of its error log>`, then names
  `heartwood <role> log --error`.
- **Several tokens.** Stop order: all forgers, then indexers, then relays and cores. Start order:
  relays and cores, the wait for their sync, indexers, then forgers (only with `--forger`).
- A bare `start`, `stop` or `restart` is a usage error (exit status 2), because a command that
  changes what runs must name what it changes; a bare `status` is `status all`. The error shows the
  verb's own usage line, and the role must come right after the verb, before any flag
  (`heartwood start relay --token t1`, not `heartwood start --token t1 relay`). `heartwood help start`
  is `heartwood start --help`.

```sh expect="heartwood-testnet-relay" expect="stopped"
heartwood status --network testnet
```

```sh fails expect="name a role"
heartwood start
```

```sh fails expect="--no-wait"
heartwood start all --forger --no-wait --network testnet
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, or nothing to do (a role already stopped, an update with nothing newer) |
| 1 | Refused or failed: any step of `all` or `update`, a sync timeout included |
| 2 | A usage error: an unknown command or flag, a missing role |

`heartwood doctor` keeps its own codes, 0 to 3 ([the doctor](doctor.md)); `checkpoint verify` exits
with 2 when it cannot check; a node exits with 70 on a conservation violation. `heartwood top` exits
with 1 when no instance runs.

**What the supervisor does.** It is a small helper that `start` launches; you never run it by hand.

- If the node exits without being asked to stop, the supervisor starts it again at once.
- If the node dies within a second of starting five times during the supervisor's first five seconds,
  the supervisor gives up: the status shows `errored` and the supervisor exits. Read the log to find out
  why.
- After those first seconds, a node that dies within a second of starting is started again after a
  pause that doubles with each such death in a row: 1 s, 2 s, 4 s, up to 60 s (the status shows
  `launching` meanwhile, and a `stop` ends the wait). A run of a second or more ends the row. At the
  20th death in a row the supervisor gives up as above: the status shows `errored`, and the log says
  "not restarted". A node that runs for a while and then fails is started again at once. Watch the
  `Restarts` column.
- `stop` asks the node to shut down cleanly (SIGINT to the node). If it has not gone after 30 seconds it
  is killed.
- A hangup signal is ignored, so closing your terminal does not stop a started node.

The node and its supervisor keep small files in `<data>/run`: `<role>.lock`, `<role>.pid`,
`<role>.supervisor.lock`, `<role>.state.json`, and `<role>.manager.json` for a node started under a
systemd unit (section 14). The directory has mode 700; the tools refuse it if it is a symbolic link, or
if its owner is neither the user the command runs as nor root, and the same for each file in it.
This holds for `stop`, `kill` and `restart` too, so a command run as root never signals a process or
runs a command line that another account's run directory names; run the command as the node's user.

## 18. Logs

When a log file is replaced during live follow, reading resumes at the start of the new file.

Each role writes two kinds of log, in `<log>`, by default `~/.local/state/<token>/<network>`:

| Log | File | Rotation |
| --- | --- | --- |
| The node's own log | `<token>-<network>-<role>-current.log` | At the first write after midnight UTC and whenever the live file reaches 25 MiB; old files are compressed to `<name>-<date>.log.gz` (`<name>-<date>.<n>.log.gz` for the next of a date), at most 10 of them and 100 MiB |
| What the process printed, for a role started with `start` | `<token>-<network>-<role>-out.log` and `-error.log` | At 500 MB into 7 numbered files, `.1` to `.7`, not compressed |

The relay, the forger, the indexer and the core role each have their own files, so the roles' logs are
independent. `heartwood <role> log` reads the captured output of a role started with `start`; `--node`
reads the node's own log file instead. A node under a systemd unit prints to the journal, and `log`
runs `journalctl` for it (section 14). The forms below are shown, not run by the check:

```text
heartwood log relay --network <network>
heartwood log relay --network <network> --error
heartwood log relay --network <network> --lines 100 --no-follow
heartwood log relay --network <network> --node
```

The default is the last 15 lines, followed live until you press Ctrl+C; `--no-follow` prints them and
stops, and `--error` reads the error capture. A capture that does not exist is said to be missing
("it has not run here, or wrote nothing yet"), never "not running", and the exit status is 1. While a
core role runs, `log` of its relay or forger is refused and names `core log`. You can also read the
node's own log with ordinary tools, for example `tail -f`. The console level is `HEARTWOOD_LOG_LEVEL` (default
`info`) and the file's is `HEARTWOOD_LOG_LEVEL_FILE` (default `debug`); the template's `.env` sets both
to `debug`. The node's own log rotates by date and by size (25 MiB for the live file; the limit is the logger's
`fileRotator.maxLiveBytes` option in `app.json`, 0 for none, and has no environment variable), so with the rotated files it takes
at most about 150 MiB. A rotation that fails, for lack of room for the compressed file for instance, is
written to the log as a warning, tried again 30 seconds later, up to 5 times, then at the next midnight;
while it keeps failing, a live file that has grown to twice its limit is emptied (a line says how many
bytes of the oldest lines were discarded) instead of filling the disk. `heartwood devnet
logs` (a development build) merges a devnet's logs in time order. Text that comes from outside the node
(a peer's reply, a host name) is escaped before it reaches a log. `<log>` is created with mode 0700 and the node's own
log files, rotated files and history file with mode 0600, and none is opened through a symbolic link.
The supervisor creates its stdout and stderr captures with mode 0600 and missing parents of
`<data>/run` with mode 0700. Emoji codes such as
`:dove_of_peace:` become emoji (or are removed, when the logger's `emojify` is off) only where they stand
alone in the message text, never in a field's value, so addresses (IPv6 groups included), times and
`key:value` text are logged as they are.

The logger may delete any file in the log directory named `<role>-*.log.gz`, including files absent
from the history, oldest first. Keep archives you want somewhere else. The pattern uses the full
log stem, for example `heartwood-testnet-relay`. Pruning counts each regular file directly in `<log>`
once and uses only the basename from each history entry. The wildcard accepts ASCII digits and
hyphens before an optional dot and ASCII digits after it. Either part may be empty. Pruning orders
files by status-change time in milliseconds, with ties broken by history order, then discovered
filename order, then the new archive if unlisted. It stops when the positive count and byte limits
are met or all candidates have been tried. It rebuilds unreadable history and drops missing entries.
It warns about examination and deletion errors and keeps failed deletions in the history.

## 19. Upgrades and the version floor

A release that changes the rules for blocks or transactions names the height at which each change
begins. A release that changes no rule, such as a crash fix, names no height. Your node must run a
version that the rule in force at each height accepts. The rule is the `p2p.minimumVersions` list in
`crypto/milestones.json` ([config.md](spec/config.md)), and the node checks it for you:

- **At start**, the floor at your stored tip must accept your version. If not, the node will not start
  and names the height. On a first start the tip is height 1.
- **Later heights.** If a later rule change would refuse your version, the node starts and logs a
  warning with the height.
- **Peer software versions.** The milestone list `p2p.minimumVersions` takes precedence.
  When it is absent, the node uses the `minimumVersions` option of `heartwood-p2p`
  in `app.json`. A peer must match at least one range. An explicitly empty option admits no
  peer. Omitting the option sets the default floor to the node's own major and minor version
  (`>=MAJOR.MINOR.0`).
- **The version format of `v0.1.0-testnet.2`.** A `v0.1.0-testnet.1` node reported
  `4.3.1-heartwood.0.1.0`; later releases report the plain release, `0.1.0`. On the public test
  network the milestones name the floor `>=0.1.0`, which both pass (a version with a `-` suffix counts
  only off `mainnet`), so nodes of the two releases keep talking to each other while operators
  upgrade. On a devnet with no milestone floor or configured minimum, each node uses its own
  floor. For example, a `v0.1.0-testnet.1` node asks for `>=4.3.0` and refuses `0.1.0`, so move every relay of such
  a network to the new release at once.
- Peers announce the next protocol version they will pass in their hello; a node that sees an
  activation it does not know only warns its operator and never halts or forges because of it
  ([wire.md](spec/wire.md)).

From `v0.1.0-testnet.3` on, `heartwood update` makes these steps for you and checks the release's
signatures first ("Upgrading with `heartwood update`", below). The steps by hand stay for the first
install of a release that has `update` (an earlier binary cannot update itself), for a binary built
from source, and for a machine that does not use `update`. To upgrade by hand:

1. Read the release announcement at [Network status](https://docs.iceroot.com/network/status/#release-announcements)
   and note every activation height it lists.
2. Get the new file: build the release tag, or download it and check its checksum (section 3).
3. Stop the forger, then the relay. Before the first start of a release that steps the store from schema version 3
   to 4, copy `<data>/database` (the note below).
4. Replace the binary and run `heartwood version`.
5. Start the relay and wait until it is in sync.
6. Start the forger with its existing configuration. If a validator has no record on a chain
   that runs its rounds by slot, follow [the signing record procedure](#the-signing-record).
   It covers both first start with an installed service and recovery of a lost record.

**A store of an earlier release.** A release whose store has a new layout does not upgrade the store of an earlier
release: at the first start of the new release the relay stops, and its message names the two schema versions and
says that the store was written by an earlier release. Delete the `database` directory of the data directory
(`<data>/database`, the relay's store) and nothing else: the forger's signing record and `<data>/finality-anchor.json`
stay. Then start the relay again: it syncs the chain again from the network, which takes time (section 20).
A store of schema version 3 that an earlier build of this release made without one of the tables kept since (the
decided recovery records, `recovery_decisions`, or the set changes that took effect, `finality_changes`, which the
relay's finality proofs read) is refused at the start the same way, by the node and by a command that only reads the
store, and its message names the first missing table: the release does not add the table; delete `<data>/database` and
nothing else, and start again.

**Back up before upgrading from schema version 3.** The node checks the chain identity on a version 3
store before upgrading it. Once the identity check passes, later startup errors can still leave an upgraded
store. This release makes one step in place. At the first start it
changes a kept store of schema version 3 to schema version 4 by adding the asset and escrow tables. The step is made on
every kept store, on every network, whether or not the network uses assets, and it cannot be undone. A store of
schema version 4 cannot be opened by a build of the finality release, which reads schema version 3 only: that build refuses it and
names the two versions. So before the first start of this release, stop the relay and keep a copy of `<data>/database`. To go back to the earlier release, put that copy back and start the earlier
build; restore nothing else from it, and never the signing record (section 20). Without that copy the only way back is to delete
`<data>/database` and sync the chain again from the network.

**Going back after the undo records of the asset layer changed.** From this build on, the undo record a relay stores
for a block at or above the asset layer's first block keeps the supply counters that the block touched, not a copy
of every asset's counters (form 2 of the layer part, [state.md](spec/state.md)); it is smaller, and its size no longer
grows with the number of assets. A build that does not know form 2 refuses those records at its start and replays the
relay's state from the stored blocks, which writes every undo record again: nothing is lost, and that start takes the
time of a replay. A chain without the asset layer is not affected: its records are unchanged.

Upgrade well before the earliest activation height. With failover relays, upgrade them one at a time and
keep the forger pointing at one that runs. Before an activation, the first relay in the forger's list
must run the forger's release: a refused round does not fail over to the next relay. If the unit files
name the binary's path, keep the path.

**The forger is upgraded with the relay, at every upgrade.** It is a process of its own and runs the
release it was started from. A forger left on the previous release across an activation is refused
the round: the relay compares the protocol version that the forger's hello states for the block after
its tip with its own, and from the block before the activation answers the round with
`incompatible_protocol` ([wire.md](spec/wire.md), "The forger link"). The forger writes one warning,
"The relay refused the round", for as long as the refusal lasts and signs nothing on a refused round;
a forger of a release before that check logs the answer as a failed request in every slot. The cure
is the order above: stop the forger and the relay, replace the binary of both, start the relay, wait
for sync, start the forger. A forger of the same release as its relay is served at every height: the
relay judges it by the hello its link was made with, which names the first activation above the tip
at that time, so a forger that is refused after a later activation links again by itself with the
facts at the relay's tip (once for each run of refusals, and again while it could not read the tip)
and is served from the next slot.

### Upgrading with `heartwood update`

`heartwood update` replaces the `heartwood` binary with a signed release and restarts the roles that
run it, in the order above. It never runs by itself: there is no timer and no check at a node's start.
You run it, and `--yes --restart` makes it run without questions. The release that brings it,
`v0.1.0-testnet.3`, is installed by hand (the steps above); later releases can be installed with it.

```text
heartwood update --check                   is a newer release published? changes nothing
heartwood update                           the newest release, with a question for each running role
heartwood update --yes --restart           the newest release, every running role restarted, no question
heartwood update --to v0.1.0-testnet.4     that release instead of the newest
heartwood update --rollback                put the previous binary back
heartwood update --reinstall               download, check and install the installed release again
```

| Flag | What it does |
| --- | --- |
| `--check` | Reads the network's channel file and says `update available: <installed> -> <newest>`, `up to date: <installed>`, or, when the channel's newest release is older than the installed one, `the channel is behind this binary: ...`; changes nothing. It is refused together with `--to` (it always names the newest release) |
| `--to TAG` | Installs `TAG` (`vX.Y.Z-testnet.N` on the test network, `vX.Y.Z` on mainnet) instead of the newest. A tag older than the installed one is refused unless `--yes` is also given |
| `--rollback` | Puts `heartwood.prev` back and restarts as an update does (below) |
| `--reinstall` | Downloads, checks and installs the installed release again |
| `--release-dir DIR` | Reads the release's files and the channel file from `DIR` instead of downloading them (a machine without internet access) |
| `--yes`, `-y`; `--force` | Confirms without asking. `--force` is the same; it does not choose what is restarted |
| `--restart` | Restarts every running role of the tokens on the new binary; refused together with the `--restart-<role>` flags, which choose roles one by one |
| `--restart-relay`, `--restart-core` | Restarts the relay (or the core) and the running forger of its token: the forger is stopped first and started after the relay's sync |
| `--restart-forger` | Restarts the forger, only one that runs; it starts after its running relay is synced |
| `--restart-indexer` | Restarts the indexer |
| `--no-restart` | Restarts nothing and asks nothing about it |
| `--sync-timeout DURATION` | How long to wait for a relay's sync before its forger starts again (default `10m`, at most `168h`) |
| `--passphrase-file PATH`, `--relay-passphrase-file PATH` | For supervised restarts, `--passphrase-file` overrides the saved path for forgers and cores. `--relay-passphrase-file` overrides it for relays and indexers. Omit either flag to keep that group's saved paths. Supply both to override both groups. Systemd uses the path in the unit regardless of these flags. |
| `--token T` (repeatable), `--network N` | Which instances' roles may be restarted |
| `--json`, `--quiet` | The result as JSON; nothing but errors and questions |

**What it checks, before anything is stopped.**

1. **One at a time.** All tokens that use the same binary share the lock
   `<binary>.d/update/lock`, where `<binary>` is the full path after resolving symbolic links.
   A second `update` exits with status 1 and says `another update is running (pid N)`.
2. **Which release.** The newest release of a network is named by its **channel file**,
   `channel-<network>.json`, published with its signature `channel-<network>.json.mldsa65.sig` on the
   fixed GitHub release named `channel`. It holds the network, the newest release, the lowest
   release still supported, when it was issued and when it expires (at most 180 days later). Its
   signature is checked before it is read. If it cannot be fetched or checked, `update` exits with
   status 1 and says `could not check for updates: ...`, never "up to date" (a channel file whose
   signature file is missing says `its signature <name> cannot be read, so it is not trusted`). When it has expired it
   says `channel file is stale (issued <date>): the release list may be withheld` and exits with 1:
   a list that someone holds back is an error, not "up to date". `--to TAG` still works then. A tag
   below the lowest supported release is refused.
3. **The installed release** is the binary's release stamp (`version --verbose`, section 3). A binary
   without one (`v0.1.0-testnet.2` and earlier, or one built by hand) cannot be ordered against a
   tag: `update` says `installed binary has no release stamp: cannot tell if <tag> is older` and
   needs `--yes`. From a stamped binary, a release older than the installed one is refused unless
   you name it with `--to TAG` and give `--yes`; the installed release itself is `up to date`.
4. **The download.** The files come from
   `https://github.com/iceroot-network/heartwood-core/releases/download/<tag>/` over HTTPS (TLS 1.3),
   with at most 3 redirects and only to `github.com` or `release-assets.githubusercontent.com`. The
   archive may be at most 64 MiB and its files together at most 128 MiB. They are written to
   `<binary>.d/update/<tag>/`, each as `<name>.part` renamed only once its size and
   hash are checked; any failure, a full disk included, removes that directory before anything is
   stopped.
5. **The signature.** `SHA256SUMS.mldsa65.sig` must be a signature over the exact bytes of
   `SHA256SUMS` by one of the two node release keys pinned in the binary (below). `SHA256SUMS` must
   list `heartwood-<tag>-x86_64-unknown-linux-gnu.tar.gz` with the archive's SHA-256; the name holds
   the tag, so a signed list of one release cannot pass for another's. The archive must hold exactly
   `heartwood`, `LICENSE`, `NOTICE` and `BUILD-INFO.txt`, in a `tar` archive of the gnu (GNU tar's
   default) or ustar format: a pax-format archive (`tar --format=posix`) is refused, so the release
   script must not write one. A download that ends before the length it announced is
   `...: cut short (N of M bytes arrived)`. A file signed by another key fails with
   `... is not signed by a Heartwood release key`, a wrong hash with
   `...: SHA-256 does not match the signed SHA256SUMS`.
6. **The new binary.** It is asked what it is (`version --verbose`): it must say `release: <tag>` and
   `features: none`, and it gives its `store_schema`.
7. **Each role to restart.** Its restart must run the file being replaced: the program its supervisor
   recorded, or its unit's `ExecStart` program. Otherwise the update is refused:
   `<name>: runs <path>, not <file>: restart would start the old file` (install the unit again from the
   binary at its permanent place, section 14). Its start checks, the keys included, must pass, and
   the new binary must accept its command line (a flag a release removed or renamed is refused here).
   A forger or a relay with sealed keys needs a passphrase file in its recorded command line, a
   `--passphrase-file` or `--relay-passphrase-file` given to `update`, or a terminal. A node run with
   `run` in a terminal, or under a system unit when you are not root, is refused, as its own `restart`
   would refuse it.
8. **The version floor.** The version floor in force on the network at the relay's tip must accept the
   new version: `the version floor in force on <network> refuses version <v>: not installed`.
   Without a relay instance to read it from, or when it cannot be read, the update needs `--yes`.
9. **Chain stores.** The updater checks the store of every selected token, including stopped
   profiles and those running a core or indexer. SQLite reads the committed schema version,
   including changes in the write-ahead log. A missing store needs no check. An unreadable store
   stops the update. A different version requires `--yes` and the updater names every affected
   file with `the store has schema <old> and the new binary reads schema <new>: back up the database first`.
10. **The file to replace** is the running binary's real file, every link resolved. A binary deleted
    or replaced since it started, a file in a directory of the system's package manager (`/usr/bin`,
    `/bin` and the like) and a directory you cannot write to are refused.

Then it prints `update <installed> -> <tag> (signed by the primary release key)`, the processes that
use the binary and that it will not restart (`also uses this binary, not restarted: pid ...`), and
`restart: <names>`, and asks `go on?` unless `--yes` or `--force` is given. Without a terminal and
without `--yes` it changes nothing (`no terminal to confirm on: pass --yes`).

**Which roles it restarts.** Only roles that run now. For each known stopped forger, it prints
`<name> is not running: update leaves it stopped`. The flags `--restart` and `--restart-<role>`
apply across the selected tokens. Without a restart flag, the terminal asks
`restart <name> on the new binary?` for each running instance. A yes applies only to that
instance. Choosing a relay or core also restarts its own running forger. Check the list before
confirming. With no restart flag and no terminal, or with `--no-restart`, it restarts nothing.
For instances left running it says
`still on the old binary: <names> (a crash restart of its supervisor starts the new one)`.

**The order.** Stop the forgers, then the indexers, then the relays and cores, each confirmed by its
locks being released; replace the binary; start the relays and cores, each checked to run the new
file; wait for their sync; start the indexers and the forgers, each checked the same way. The check
never reads the node's own `/proc/<pid>/exe`: a node that holds keys is not dumpable
(`PR_SET_DUMPABLE 0`), so its own user cannot read that link. A role runs the new file when its node
(and its supervisor) started after the binary was replaced, from its start time in `/proc/<pid>/stat`,
and the program its restart runs (its unit's `ExecStart`, or the command line its supervisor
recorded) is the file replaced. A stop that fails ends the update before the binary is replaced. A role
that another hand stopped meanwhile is not started. A relay that is not in sync within
`--sync-timeout` leaves its forger stopped, and the exit status is 1. Under `left stopped:` the updater
prints the command to start each affected forger once its relay is synced.

**The replacement** is atomic: the new file is written beside the old one (`.heartwood.new.<pid>`,
mode 0755) and synced; the old file is kept as `heartwood.prev` in the same directory (a hard link,
so a process still running from it is untouched, or a copy). All profiles using this binary share
`<binary>.d/update/installed.json`, which records the installed tag, the previous tag, the SHA-256
of both files and the time. The updater then renames the new file over the path. If preparation
fails before that rename, the earlier rollback file and record stay available. Unit files that
name the path need no change.

**When the new release does not start.** A relay or core that does not come up on the new file is
stopped, `heartwood.prev` is put back and started again, its sync waited for, and its forger started
only once it is synced; the update exits with status 1 and says
`...: rolled back to the previous binary`. `update` never deletes the database and never touches the
forger's signing record; it keeps nothing but the database in place and the previous binary
(`heartwood.prev`), and has no option that copies the database: copy it yourself, as below. A release that changes the store in place at its first start cannot be undone
by a rollback: when step 9 warns, or the announcement says the store changes, stop the forger and the
relay (`heartwood stop all`), copy `<data>/database` as in step 3 above, run
`heartwood update --yes`, then `heartwood start all --forger`.

If an older updater installed the current binary, select the token used for that update on the
first rollback. When no shared record exists, the updater accepts a selected token's earlier
`<data-root>/update/installed.json` only if both file hashes match.

**`--rollback`** puts `heartwood.prev` back after checking its SHA-256 against `installed.json`, with
the same checks of the version floor and the store schema, and restarts the same way. If the
old binary gives no usable schema, every selected store gets a compatibility warning. It keeps the
binary it replaces for the length of the run: when a relay or core does not come up on the binary put
back, that binary is put back in turn (and `heartwood.prev` and `installed.json` are as they were), and
the roles that ran before start again on it. No role that ran before is left stopped by a rollback that
could be undone. It is refused
when `update` has installed nothing on this machine (`cannot roll back: update has installed nothing
here`), or when `heartwood.prev` is missing or does not match (`cannot roll back: ... is missing or does
not match the SHA-256 in installed.json`).

`--json` prints one object: `{"network", "installed", "newest", "lowest_supported",
"update_available"}` for `--check`, `{"installed", "up_to_date": true}` when nothing is newer,
`{"installed", "previous", "restarted"}` after an update, and `{"rolled_back_to", "restarted"}` after a
rollback.

On a machine without a release published for it, or offline, the check fails rather than say anything
is up to date:

```sh fails expect="could not check for updates"
mkdir -p ~/no-release
heartwood update --check --network testnet --release-dir ~/no-release
```

#### The node release keys

Two ML-DSA-65 public keys are pinned in the binary: the **primary** key, which signs releases now, and
a **standby** key, so that the signing key can be replaced without a release nobody could check. A
signature by either is accepted, and `update` names the one that signed. The keys are in the repository
as DER `SubjectPublicKeyInfo` files, `packages/update/keys/primary.spki.der` and
`packages/update/keys/standby.spki.der`; their SHA-256 hashes are:

| Key | SHA-256 of the DER `SubjectPublicKeyInfo` |
| --- | --- |
| primary | `62bf76052765edd245524b3985fb17289f5c35feb118444e213073a817fbe190` |
| standby | `f7a3487d637f6cbe18ef6217018f5d31451bbff24fe20e5f72c215a3493cb931` |

A signature file holds the 3,309 bytes of a pure ML-DSA-65 signature with an empty context over the
exact bytes of the signed file, as `openssl pkeyutl -sign -rawin` makes it; nothing is hashed first.
The same check by hand, with OpenSSL 3.5 or later, from a clone of the repository (shown, not run by the
check):

```text
sha256sum packages/update/keys/primary.spki.der
openssl pkey -pubin -inform DER -in packages/update/keys/primary.spki.der -out primary.pub.pem
openssl pkeyutl -verify -pubin -inkey primary.pub.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa65.sig
```

The last command prints `Signature Verified Successfully`. The GPG signature (`SHA256SUMS.asc`)
stays for those who check by hand; `update` does not call `gpg`.

### Recovery commands (danger)

These are for recovery only, and act on the relay. None of them touches the forger's signing record.

- `heartwood state clear` makes the relay replay its state from its stored blocks, from the genesis
  block, at its next start. `heartwood pool clear` empties the transaction pool at the next start. Both
  ask first; `--yes` (`-y`) skips the question (`--force`, the earlier spelling, still does). Each
  says what it wrote. Both leave a marker in the instance's temporary directory,
  which the relay reads at its next start, under a unit too (section 14). A marker is honoured only when
  it and its directory belong to the user of the relay's data directory, and every directory above
  it, up to the root of the file system, belongs to that user or to root (a sticky directory of root's,
  such as `/tmp`, counts): another user who owns one of them could move the whole subtree away and back.
  `state clear` and `pool clear` refuse, before they make anything, when one of them belongs to someone else. The `state clear` marker is
  honoured by the start of each role that keeps the instance's chain store: a relay, a core and an
  indexer (the indexer's start is the relay's, and the instance's directories are the same for every
  role). It deletes the saved states from the store, keeping the blocks and the applied milestone
  entries, then removes the marker, logs "Cleared the saved states", and replays. If the start stops
  between the two, the marker stays and the next start does it again. The forger keeps no chain store
  and does not read the marker. The relay's start clears the transaction pool the same way: it removes
  `pool.sqlite` and its `-shm` and `-wal` files (one that is not there is already gone) and the marker last. If a file
  cannot be removed, the start stops with an error that names the file, and the marker stays, so the next start clears
  again. A `pool.sqlite` that SQLite does not accept, or one with a row that cannot be read, also stops the start; the
  error names the file (and the row) and says to run `heartwood pool clear` or delete the file with its `-shm` and
  `-wal` files, because the file only mirrors the pool.
- `heartwood snapshot rollback --height H` rolls a stopped relay's store back to the last block of the
  round before height `H` (`--number N` counts N blocks down from the tip); the relay syncs the rest
  from its peers. The command reads the network identity and judges the rollback before opening the
  writer. An accepted rollback can upgrade a version 3 store, so back it up first.
  On a chain whose rounds are counted by slot the round of each stored block is read
  from its slot. The target is that landing block, not `H`: a `--height` at the anchor's height, or anywhere in
  the anchor's round, lands below the anchor. On a relay that enforces finality, a target below the height of
  `<data>/finality-anchor.json` (the finalized height the relay has recorded) is refused: the command logs
  `The rollback to height <target> is refused: it goes below the finality anchor at height <h> (<id>)` and how to
  go below it, changes nothing in the store and exits with 1. A target at the anchor's height or above it goes on,
  and the file is not changed ([finality.md](finality.md) section 7, Persisted anchor). An anchor file that the
  relay's start would refuse (another chain or format, a link, a file that gives its group or others any access)
  makes the command refuse too, naming the file. While a marker of an owed anchor write is there
  (`<data>/finality-anchor.owed` or `<data>/database/finality-anchor.owed`, below), or a marker's place cannot be
  looked at or a marker cannot be read, the command refuses, whatever the target, before it reads the anchor
  file.
  Both `snapshot rollback` and `state clear` keep the applied milestone entries at or below the tip they leave. On
  a relay that enforces finality the next start compares them with `crypto/milestones.json` and refuses to start
  when an entry at or below that tip has changed, naming its height; an entry above it may change. Both commands
  also keep the decided recovery records of the blocks at or below that tip (a decision of a removed block goes with
  its block), and the next start compares them with the release's records before it reads or replays the state. A
  release whose first milestone entry drops `finality.rulesFrom` never reads them: its start is refused at height 1
  (below), and the records stay in the store with their blocks. On every relay,
  whether or not it enforces finality, the start of a store that holds blocks first compares the applied entry at
  height 1 with the first entry of `crypto/milestones.json`, before it reads `finality.rulesFrom` from that file
  and before any replay. It refuses a first entry whose consensus keys changed (`the milestone entry at height 1
  differs from the one this chain applied`): the first entry never changes once blocks are stored. It refuses a
  store that holds blocks and no applied entry at height 1 too, whatever the file says (`the store holds blocks and
  no applied milestone entry at height 1: delete the database and let the node sync again`): the genesis block
  writes that entry, so only a store whose entries an earlier build's recovery command deleted holds none, and it
  cannot show what its blocks were applied under. Delete `<data>/database` and let the relay sync again.
  `snapshot rollback` makes the same comparison before it plans the rollback, and so before it looks at the markers
  and judges the anchor, and refuses with `The rollback is refused:` and the same words, changing nothing: with a
  first entry that drops `finality.rulesFrom` it would otherwise not read the anchor file.
  A store whose tip is the genesis block is refused when a validator record holds a penalty (`malformed
  record: a validator record at the genesis tip holds a penalty`): run `heartwood state clear`, and the next start
  replays the genesis block.
- Going below the anchor is a manual step: stop the relay, delete `<data>/finality-anchor.json` (and
  `<data>/finality-anchor.owed` and `<data>/database/finality-anchor.owed`, if they are there) by hand, and run the
  rollback again. The relay then has no record of
  its finalized height: its next start replays the state from the genesis block over the blocks left, takes no
  anchor, and syncs the rest from its peers as a new node would, trusting their branches down to the finalized
  height of the blocks it kept; it writes the file again at that start when the blocks it kept finalize a block
  above the genesis block, else after the next commit that does. Treat it as a fresh resync. A store older than the
  file (a copy, or the store started again) is caught at the start instead: until the relay applies the anchored
  block again it does not forge (its forgers read the network state as below the minimum of validators), and its
  log names the anchor and the height still to be reached at every round start.
- The variables `CORE_RESET_DATABASE` and `CORE_RESET_POOL` of the earlier node are gone: a start that
  meets one stops and names the commands above.
- A relay that enforces finality and fails to write `<data>/finality-anchor.json` (its log has an error naming the
  file) leaves two markers, `<data>/finality-anchor.owed` beside it and `<data>/database/finality-anchor.owed`, each
  holding the owed height (the highest finalized height the relay served that the file does not hold) on one line. It
  tries again after its next commit and at its next start or clean stop; a write that succeeds removes the markers
  whose height the file then holds. A marker that cannot be made is named in an error (`The marker ... was not made`;
  or `... holds the older height <a> and was not raised to <b>` for one that is still there and stale; or `... cannot
  be read, so it is left as it is and counts as not made` for one that is there and whose bytes the relay cannot open
  or read: the relay never removes a marker to make it again, never empties one and never writes over one it could
  not read, so that one stays as it is and still refuses the rollback); the relay goes on while the other marker is
  made. Where there was no marker and its height cannot be written, the relay makes none (never an empty file) and
  removes the write's temporary file: that marker is not made. A marker that is there and holds no height (an empty
  file, other text, a link, a directory: made by an earlier build where it could not write the height, or put there
  by hand) is not raised either: it is left as it is and counts as not made (`... holds no height, so it is left as
  it is and counts as not made`). If the file cannot be written and neither marker can be made (for example `<data>`
  and `<data>/database` both lost their write bit, or belong to another user; or the disk is full; or both markers
  hold no height; or the process has no file descriptor left, so it can read neither marker), the relay stops before
  it reports the new finalized height anywhere (its status, the `finalized` members of its blocks, its events): the log
  has `The node stops: the finalized height <h> is recorded nowhere, so it is not served: the finality anchor file
  <file> was not written (<error>) and no marker of the owed write was made: <marker> (<error>), <marker> (<error>)`
  (`it holds no height` in place of the error for a marker without a height)
  and the process exits with 1. Fix what the errors name (the user and the mode of the two directories and of the
  marker files, a full disk) and start the relay again; delete nothing. The block of that commit is in the store, so
  the start reads the finalized height from its stored chain and writes the file at that height before it serves it.
  While the paths still refuse, the start stops with the same error. After such a stop the highest height the relay
  served is the highest one the file or a marker holds (a marker without a height holds none, and the relay never
  counts one as recording a height; an earlier build that made one may have served a higher height than the file's):
  a rollback below the file's height is refused as above, and every rollback while a marker is there. On a full disk
  the relay stops as above when its finalized height rises above what the markers hold, whether or not markers were
  there: it makes no marker, not an empty one, and markers that hold an older height are left as they are. Free space
  and start it again. The relay stops the same way before it takes back the first block of a
  removal or a branch switch, after a removal's commit, and at a clean stop: a clean stop makes one more attempt, goes
  on when the file is not written while a marker records the height, and ends with the same `The node stops: ...`
  line and exit status 1 when the height is then recorded nowhere (for example both markers were deleted while the
  relay ran). After such a clean stop do not roll back below the highest finalized height the relay reported; a later
  start writes the file only at the height its stored chain finalizes then, which can be lower. A write that fails
  removes its temporary file (`finality-anchor.json.tmp` beside the file, `finality-anchor.owed.tmp` beside a
  marker); one cut off by a crash or a kill, or whose temporary file could not be removed (a path taken by a
  directory), can leave it: nothing reads it, the next write of that file or marker removes it, and it may be deleted
  by hand. While either marker is there, `heartwood snapshot rollback` refuses on every network whatever the
  target, deletes no block, leaves the files as they are and exits with 1, logging `The rollback is refused while
  <marker> is there: the finality anchor may be behind the node's finalized height; a marker that holds a height is
  removed by a start of the node that writes the anchor, a marker that holds no height is removed by no start and is
  deleted by hand once the anchor is up to date; or delete the anchor and both markers by hand`, where `<marker>` is
  the first of the two it finds. If it cannot look at a marker's
  place (a directory it may not read, a path that is not a directory), or cannot read a marker that is there (its
  mode, or a file of another user), it refuses the same way, logging `The rollback
  is refused: whether <marker> is there cannot be told (<error>), so the finality anchor may be behind the node's
  finalized height`; fix the place and run it again. The anchor file may be below a finalized height the relay served,
  and a rollback could take back a block it served as final. The two ways on:
  1. Start the relay once, after fixing what made the write fail (a full disk, the user or the mode of the directory,
     a path that is taken). Its start writes the file at least at the height the markers hold, with the id of the
     stored block there, and removes them (a start that has nothing to write, because the file already holds a
     marker's height, removes that marker too); stop it and run the rollback again. If a marker is still there after the
     start: the write failed again (see the log); or its stored chain has no block at the marker's height (an error
     naming the marker and the height); or the marker holds no height (a warning `The marker ... holds no height: a
     start does not remove it ...`; the relay never makes such a marker, but an earlier build made one where there
     was none and it could not write the height, and one can be put there by hand), and a start never removes such a
     marker. A start that cannot read a marker (its mode, a file of another user, no file descriptor left) does not
     start: it stops with `The marker <marker> of an owed finality anchor write cannot be read (<error>): the start
     stops until it can be read or is deleted by hand`; give the file back to the relay's user, readable by that
     user, and start the relay again (it may hold a height the relay served that the anchor file does not, so delete
     it by hand only as for a marker without a height, below, or by the second way). The relay never removes a
     marker without a height, not even after a later write that succeeds. When the anchor file is up to date (no
     `was not written` error after the last start, and the `height` in `<data>/finality-anchor.json` is the highest finalized height
     the relay reported), stop the relay and delete that marker alone, keeping the file. Otherwise only the second
     way is left.
  2. Stop the relay and delete `<data>/finality-anchor.json`, `<data>/finality-anchor.owed` and
     `<data>/database/finality-anchor.owed` by hand. The relay then has no record of its finalized height: its next
     start begins at the genesis anchor (height 1), and a block the relay served as final can be taken back. Treat it
     as a fresh resync.

## 20. Backups

Back up:

- The configuration directory, except the plain key files of a development network: `app.json`,
  `peers.json`, `.env`, the `crypto` files, `config.json`, and `validators.json`, `node-key.json` and
  the encrypted key files they name (these hold no plain secret on a real network, so a copy is
  safe to keep only as far as its passphrase is).
- The passphrase of the key files, somewhere else than the key files.

**Never back up in plain text** a seed file, a plain `validators.json` or a plain `node-key.json`. Never
copy a key or a passphrase to cloud storage, email, chat or an unencrypted disk. If you must keep a
copy of a validator's keys, keep it offline, encrypted with a tool you trust, with the password
somewhere else.

The signing record holds no secret, but it must stay with its key. Never restore an old copy of it: an
old record can let the forger sign a block it should refuse. On a chain that runs its rounds by
slot, follow [the signing record procedure](#the-signing-record) if a record is missing. Never run
one key on two forgers, even for a short test.

You do not need to back up the relay's database or its logs, with one exception: before an upgrade from schema
version 3, keep a copy of the database (section 19). The database can be rebuilt by syncing
again from the network, which takes time: a fresh sync is plan B, not a routine. The indexer's
`index.sqlite` is rebuilt the same way, and an index file that belongs to another chain stops the
indexer's start.

`<data>/finality-anchor.json` stays with the data directory: a copy of the store that is older than the file is
caught by it; deleting the file removes that guard. A copy of `<data>/database` carries the second marker of an owed
anchor write, `<data>/database/finality-anchor.owed`, when the relay it was taken from had one: a relay started on
such a copy refuses `snapshot rollback` while the marker is there, and its start raises its finalized height to the
marker's height when the copied chain holds a block there, writes its own anchor file at that height and removes the
marker (section 19). To start a new chain (another genesis) in an old data directory,
the operator deletes the file first: a file of another chain stops the start of a relay that enforces finality. A
marker of an owed anchor write holds a height and names no chain, so an operator who uses a data directory again for
another chain deletes both markers (`<data>/finality-anchor.owed` and `<data>/database/finality-anchor.owed`) with the
file: a marker left there from the other chain would refuse the rollback and raise the new chain's finalized height at
a start to a block that is not final on it.

## 21. When something goes wrong

Start with the diagnostics command. `heartwood doctor` examines your node on this machine, prints what
is wrong and what to do, reads only and never opens a key file. Run it as the node's user, with the same
`--token` and `--network` as your roles. [The doctor](doctor.md) describes its checks, its report and its
exit codes. The forms below are shown, not run by the check:

```text
heartwood doctor --network <network>
heartwood doctor --network <network> --json
heartwood doctor checks
heartwood doctor explain keys.file
```

By symptom:

**The process will not start.**

- Run `heartwood <role> status`. If it says `errored`, read `heartwood <role> log --error` and the node's
  own log (section 18).
- A message that names an old setting ("... is an old name: use HEARTWOOD_..." or "... is no longer
  read"): rename the variable in `.env`, or delete the setting the message says is gone.
- "... node-key.json is missing: the relay's wire is authenticated by its node key": make one
  (section 8).
- A message that names `heartwood key encrypt`: a plaintext key on a network that is not a development
  network. Seal the key (section 12).
- A message that a file "can be read or written by others": run `chmod 600` on the file.
- "... is already running", or "another relay of this instance holds ...": another copy of that role,
  or the core role, runs for the same token and network. Run `status`, then `stop`.
- "... is below the minimum versions ... in force at height ...": your version is below the floor.
  Install the new release (section 19).
- "the database has schema version ...; this node reads version ...: the store was written by an earlier
  release": the new release does not upgrade the store; delete `<data>/database` and nothing else, and start
  again to sync from the network (section 19, A store of an earlier release).
- "the database has schema version 3 but no table recovery_decisions" (or `finality_changes`): an earlier build of this release made the
  store; delete `<data>/database` and nothing else, and start again to sync from the network (section 19).
- "cannot read .../.env": create the file in the configuration directory; it may be empty.
- The run directory is refused: it must belong to you and must not be a symbolic link.
- "the self-test refused the start: the variable ... is set": unset `OPENSSL_ia32cap` or
  `SSLKEYLOGFILE`.
- A signing-record message (section 7): do not delete the record; ask the team.
- "... is not a network this release starts on", or "this release carries no genesis for ...": the
  network's name is not `devnet`, `devnet-<name>`, `testnet` or `mainnet`, or it is `testnet` or `mainnet`
  before their genesis exists (section 4).
- "... in the configuration directory differs from the one built into this release": remove the file or
  use the release that matches.
- "the crypto configuration lacks ...; all four files are required": a development network needs all four
  files in `crypto/`, `exceptions.json` (exactly `{}`) included.
- "milestones.json does not match genesis-manifest.json: the manifest records the milestones digest ...":
  the `genesis-manifest.json` beside `crypto/` was made with other milestones than the `milestones.json`
  the node loaded, so the two belong to different chains (two chains with the same network name, epoch
  and ceremony nonce share a genesis hash and fork at the first height their milestones differ). Put
  the files of one chain back. A `genesis-manifest.json` is optional: a node given the four `crypto`
  files only has none and is not checked. If you added a milestone to a running chain on purpose, the
  manifest still records the first file; do not hand-edit it, ask the team.
- "genesis-manifest.json cannot be used": the file is there but is not a genesis manifest, records no
  milestones, or gives a milestones digest that is not 64 hexadecimal digits; take the file from the
  chain's output, or remove it if the node should start without it.
- No network named: give `--network`, or name it in `config.json`.
- "systemctl --user needs a login session ...": the role has a user unit and the shell has no session
  of the node's account; log in to it directly, or set `XDG_RUNTIME_DIR` as the message says
  (section 14).
- "... not synced after ...: no forger was started": `start all --forger`, `restart all` or `update`
  waited `--sync-timeout` for the relay's sync and left the forger stopped. Check the relay (below),
  then start the forger yourself once it is in sync.

**`heartwood update` refuses.** Nothing was stopped or replaced unless it says so.

- "could not check for updates: ...": the channel file could not be fetched or checked. Check the
  machine's access to `github.com`, or use `--release-dir`. It never means "up to date".
- "channel file is stale ...": the channel file has expired; tell the team. `--to TAG` still works.
- "... is not signed by a Heartwood release key" or "...: SHA-256 does not match the signed
  SHA256SUMS": the download is not the release; stop and tell the team.
- "<name>: runs <path>, not <file>: restart would start the old file": the role's supervisor or unit
  starts another file; restart it from the binary at its permanent place, or install its unit again
  (section 14).
- "the version floor in force on <network> refuses version ...": the release cannot run on this
  network at its tip; read the announcement.
- "the store has schema ...: back up the database first": copy `<data>/database` first (section 19),
  then give `--yes`.
- "another update is running (pid N)": wait for it.
- "<forger>: its unit wants <relay>, which does not run ...": see section 17, "Several roles at once":
  start the relay, wait for its sync, run the update again.
- The message "it serves no API to read its sync from" means a planned forger restart needs to
  check its relay's sync.
  Run `heartwood update --no-restart`. Then stop the forger, restart the relay, wait for its sync
  and start the forger manually.

**The relay does not sync, or has no peers.** Check that the P2P port is open and that `peers.json` has at
least one working seed, with its node id. Check the clock (`timedatectl`, `chronyc tracking`), the free
disk space, and that the database is on a local SSD.

**The forger runs but the relay ignores it.** The relay's `remoteAccess` must include the forger's
address as a plain IP; the forger's `relays` must be IP addresses with the right port and the relay's
node id; and the key in `validators.json` must be the validator's registered consensus key, active for
the round or pending for the next, of a validator that has not resigned for good.

**The forger will not forge or sign a slot.**

- If the forger reports "the validator has no signing record", check its data directory. For a service,
  use the `HEARTWOOD_PATH_DATA` in its unit. The expected file is
  `<data>/forger/signing-record-by-validator/<address hex>.json`. Run
  `heartwood doctor --check forger.signing-record --validator ADDRESS` with the same instance
  and data directory to check for the file. If the record is missing, follow
  [the signing record procedure](#the-signing-record) for the validator's signing history.
- "Validator will not sign: ... which this key has already signed" or "another key of this validator
  has signed slot ...": the signing record holds a block by this key, or by another key of the
  validator, for that slot or a later one. Right after the forger restarts or fails over inside a
  slot it had already signed, it sends the recorded block again ("sends block ... again"), which is
  expected. At any other time another forger may be using the same key: stop and find the other
  copy before you do anything else.
- A message that the signing record refuses a slot the key has passed: never delete the record to make
  the message go away.
- A message about more than one slot away from this forger's slot: check the clock first, then the
  link to the relay and the relay's load.
- The forging gate (a local liveness rule, not a consensus rule): a forger forges only when its relay
  counts at least 27 of the 53 seated validators online through valid attestations. The forger
  writes "The relay's quorum does not allow forging" at debug level only, one line a slot; at a
  higher log level the line is not there. If too few are online, check the relay's peers (as for a
  relay that does not sync, above) and that your own validators' attestations are made (a validator
  that waits for a seat attests through any relay that admits its link, section 8):
  `heartwood doctor` has the `quorum.*` checks.

If you suspect a security problem, do not post it in public: report it privately as
[SECURITY.md](../SECURITY.md) says, through the IceRoot organisation's GitHub private vulnerability
reporting form, or by email to legal@mono-labs.org.

## 22. Not built yet

| Item | State |
| --- | --- |
| Install script and packages | Not built: the first install is by hand, with the checks of section 3; later releases install with `heartwood update` (section 19) |
| Automatic updates | None, by design: `heartwood update` runs only when you run it |
| A command that registers or updates a validator's keys on the chain | Not built in the node: the wallet or SDK sends the transactions |
| `network generate` without `--chain-only` | Not built ("not yet built"); `config publish` and `config node-key` make the instance files |
| `service install` with a systemd credential | Not built: `--passphrase-file` takes an absolute path; for `%d/...` and `LoadCredentialEncrypted=`, edit the unit by hand |
| Confirmation before forging with a missing or old signing record | Not built; a missing record is created empty |
| Service units for anything but systemd | None: nodes run on Linux only |
| Measured hardware minimums | Planning estimates (section 2); updated from public testnet telemetry |
| Public testnet network facts (ports, seeds, release, announcements) | Published at [Run a testnet node](https://docs.iceroot.com/network/run-a-testnet-node/) and `https://iceroot.com/seeds.json` |
