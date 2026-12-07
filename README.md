![IceRoot Heartwood Core](banner.png)

# Heartwood Core

The Rust node implementation for **IceRoot**, a post-quantum Layer 1 blockchain designed for digital asset continuity (ML-DSA-65 / FIPS 204 signatures, hybrid X25519 + ML-KEM-768 transport, QDPoS consensus, and Seedbed fixed-supply native assets).

[Website](https://iceroot.com) · [Docs](https://docs.iceroot.com) · [Explorer](https://scan.iceroot.com) · [Downloads](https://iceroot.com/downloads) · [Whitepaper](https://docs.iceroot.com/reference/whitepaper/) · [Support](https://iceroot.com/support)

**Guides:** [Core overview](https://docs.iceroot.com/core/overview/) · [Build from source](https://docs.iceroot.com/core/installation/) · [Architecture](https://docs.iceroot.com/core/architecture/) · [Protocol design](https://docs.iceroot.com/core/protocol-design/) · [Operating a node](docs/operating.md) · [Compatibility and testing](docs/compatibility.md)

> **Status:** Development builds only. The lab devnet has no value; no public testnet or mainnet has launched. This public mirror currently implements the retained reference cryptography and transaction formats; proposed post-quantum mainnet features in the [draft whitepaper](https://docs.iceroot.com/reference/whitepaper/) describe a separate target and are not all implemented here. The reference node is [iceroot-network/solar-core-ref](https://github.com/iceroot-network/solar-core-ref). This repository is published as a read-only mirror of the development repository: issues are welcome here, and pull requests are reviewed upstream.

---

## What This Repository Provides

- **Protocol & state engine:** Cryptography, transaction and block codecs, network configuration, and the headless state machine (wallets, delegates, rounds, transaction handlers, block application and reversal).
- **Networking & storage:** Peer-to-peer wire codec, client and server, SQLite chain/state store, transaction pool, block processor, and the public API (38 routes plus its OpenAPI document).
- **Node & operator CLI (`heartwood`):** Relay role, separated forger role, optional combined `core` role, built-in process supervisor, recovery commands (`snapshot rollback`, `pool clear`, `state clear`), operator tooling (`top`, `env`, `config`, `service`, `network generate`), one-host local `devnet`, and read-only `doctor` diagnostics (with its SSH protocol server).
- **Verification & fuzzing:** Committed compatibility vectors, differential-testing harness (`tools/difftest/`), lockstep and scenario runners, and fuzz targets (`fuzz/`).

---

## Quickstart: Build & Test

Install **Rust 1.98 or later** with `rustfmt` and `clippy`.

| Command | Purpose |
| --- | --- |
| `make check` | Build workspace, check formatting and lints, run tests against committed vectors (including integration-tagged tests), build docs with warnings as errors, and verify release features and crate line ceilings |
| `make help` | List all individual `Makefile` targets |
| `make test-p2p` | Lint and test `heartwood-p2p` without and with its test feature |
| `make test-forger` | Lint and test `heartwood-forger` without and with its features |
| `make test-cli` | Lint and test `heartwood-cli` without and with its features |
| `make forger-crash` | Kill a forger at random points against a mock relay and verify no slot gets two different blocks |
| `make forge-replay` | Rebuild a corpus's blocks through the forger |
| `make ops-doc-check` | Build the release binary and run every Linux flow in [docs/operating.md](docs/operating.md) in isolated namespaces |

Run per-crate tests directly:

```sh
cargo test -p heartwood-crypto --locked
cargo test -p heartwood-crypto --locked --all-features
cargo test -p heartwood-database --locked
cargo test -p heartwood-pool --locked
cargo test -p heartwood-blockchain --locked
cargo test -p heartwood-api --locked
cargo test -p heartwood-core --locked
```

> **Release builds:** Always select one package at a time (for example `cargo build --release --locked -p heartwood-crypto` or `-p heartwood-core`). Do not use `--workspace` for release builds: the test harness enables test-only features that must not enter production packages.

See [Compatibility and testing](docs/compatibility.md) for detailed test boundaries across `heartwood-p2p`, `heartwood-forger`, and `heartwood-core`.

---

## Node Roles & Operations

Nodes run on Linux only. See [Operating Heartwood Core](docs/operating.md) for full requirements, file layouts, key permissions, ports, logs, upgrades, and recovery procedures.

### Run a relay

```sh
cargo build --release --locked -p heartwood-core
target/release/heartwood relay run --network <name>
```

`heartwood relay run` (or `relay:run`) accepts the reference flags and reads the network configuration (`app.json`, `peers.json`, `.env`, and the four `crypto/*.json` files) from `~/.config/<token>-core/<network>` (default token `solar` unless `--token` or `config.json` names another; letters, digits, `-`, and `_` only; `CORE_PATH_*` overrides each directory). It stores chain data in SQLite, serves the public API on `CORE_API_PORT` (4003), serves peer-to-peer traffic and its forger on `CORE_P2P_PORT` (4002), bounds resources against hostile peers/clients, and shuts down gracefully on `SIGINT` or `SIGTERM`.

### Run a forger

```sh
target/release/heartwood forger run --network <name>
```

`heartwood forger run` (or `forger:run`) holds delegate keys (`delegates.json`, mode `600`; group/world-readable or writable files are refused), opens no listening socket, and forges through relays configured in `hosts` (each relay must allow the forger's address in `remoteAccess`). Status attestations are signed only over loopback, and a persisted signing record prevents signing two different blocks for the same slot across restarts.

### Operate under supervisor or systemd

```sh
# Relay on its own host (no keys on disk)
target/release/heartwood config publish --network <name>
target/release/heartwood relay start --network <name>

# Relay and forger on one host
target/release/heartwood relay start --network <name>
target/release/heartwood forger start --network <name>
target/release/heartwood top

# Forger on a second host driving a relay
#   On the relay host: add the forger's IP to p2p remoteAccess in app.json and restart the relay
#   On the forger host: copy delegates.json (mode 600) and signing record, list relay in hosts, then:
target/release/heartwood forger start --network <name>

# Optional combined core role (relay + forger in one process)
target/release/heartwood core start --network <name>
```

- `heartwood relay start` / `forger start` run under the built-in supervisor (daemonized unless `--daemon false`), managed with `stop`, `restart`, `status`, and `log`.
- `heartwood network generate --network <name> --seed <text> --out <dir>` generates a new network's crypto files, keys, and node config.
- `heartwood config forger private-key --privateKey <64 hex digits>` writes a key into `delegates.json` at mode `600`.
- `heartwood env get|list|set|paths` inspects and updates `.env` and prints the five instance directories.
- `heartwood service install --role <relay|forger|core> --network <name>` writes a systemd unit with resolved `CORE_PATH_*` paths (`service uninstall` refuses to remove an enabled or running unit). Logs go to `~/.local/state/<token>-core/<network>` (or journald under systemd). Note that a remote forger is not attested by its relay in this stage; see [docs/operating.md](docs/operating.md).

### Recover a relay

```sh
target/release/heartwood snapshot rollback --network <name> --height <h>
target/release/heartwood pool clear --network <name>
target/release/heartwood state clear --network <name>
```

`snapshot rollback` (or `snapshot:rollback`) holds the relay lock and rolls a stopped store back to the last block of the round before height `h` (or `--number n` blocks from tip), rebuilding state and syncing on next start. `pool clear` and `state clear` prompt unless `--force` is passed and write the marker file read on next start (including under systemd; units do not use private `/tmp`).

### Diagnose an instance

```sh
target/release/heartwood doctor --network <name>
target/release/heartwood doctor --network <name> --json
```

`heartwood doctor` is strictly read-only: it writes no files, sends no signals, never reads key files, and only queries its own relay API on loopback. Reports are redacted by default; `heartwood doctor mcp` serves the same read-only checks over SSH without a listener. See [The doctor](docs/doctor.md) and [its protocol server](docs/doctor-mcp.md).

### Run a local devnet

```sh
target/release/heartwood devnet --dir <dir> init --validators 5
target/release/heartwood devnet --dir <dir> start
target/release/heartwood devnet --dir <dir> status
target/release/heartwood devnet --dir <dir> stop
```

Runs a multi-node devnet on one Linux host without root (node `k` on `127.0.0.(10 + k)`, P2P `6002`, API `6003`, customizable via `--address-prefix`). Supports `--core`, `--failover 1:1,6,7`, `--relays N`, `stop-node`, `start-node`, `restart-node`, `reset`, `wait`, `logs`, `env`, and `heartwood devnet run <scenario>`. Refuses non-loopback addresses and network names outside `devnet` / `devnet-*`.

---

## Workspace & Crate Layout

| Path | Responsibility |
| --- | --- |
| `packages/crypto/` | Keys, signatures, addresses, codecs, transaction rules, milestones, and dynamic fee floor |
| `packages/kernel/` | Round and slot arithmetic, block chaining, clock seam, events, log levels, directories, `.env`, and strict crypto config loader |
| `packages/logger/` | Reference-compatible console and daily-rotating file logs with control-character escaping |
| `packages/state/` | Wallets, delegates, rounds, block apply/revert, genesis, supply check, state digest, and restart records |
| `packages/transactions/` | The six transaction handlers, fee checks, and pool-entry validation |
| `packages/p2p-wire/` | Peer-to-peer wire codec: nes frames, protobuf messages, list framing, and signed peer status |
| `packages/database/` | Per-node SQLite store with chain/state tables, startup integrity checks, and read-only opener for `doctor` |
| `packages/pool/` | Transaction pool: reference-compatible admission checks, storage, queries, collation, and online record |
| `packages/blockchain/` | Block processor, store-committed jobs, node thread, job queue, fork recovery, and start/replay paths |
| `packages/p2p/` | P2P client (nes over WebSocket, discovery, downloads, broadcasts) and server (bans, limits, routes, forger attestation) |
| `packages/forger/` | Slot loop, relay client with failover and deadlines, block assembly/signing with persisted signing record, key file, and status attester |
| `packages/cli/` | Command library: colon aliases, process supervisor, role commands, `top`, `env`, `config`, `service`, recovery markers, `network generate`, `devnet`, and `doctor` |
| `packages/api/` | Public relay API (blocks, blockchain, delegates, node, peers, rounds, transactions, votes, wallets, OpenAPI), query grammar, pagination, rate limits |
| `packages/core/` | The `heartwood` binary wiring all roles, recovery, operator commands, `devnet`, `doctor`, locks, and signal handling |
| `tools/difftest/` | Compatibility harness: vector comparisons, lockstep producer, scenario runner, and live-run checks |
| `tools/oracle/` | Reference execution, container builds, and vector generation |
| `packages/*/tests/vectors/` | Committed per-crate compatibility vectors with checksums and source metadata |
| `fuzz/` | Fuzz targets for decoders, state apply/revert, pool, P2P client/server, forger, API query grammar, and address/transaction JSON |
| `docs/operating.md` | Operator guide verified by `make ops-doc-check` (`tools/ops-doc-check.sh`) |

---

## Compatibility & Differential Testing

The reference implementation is [solar-core-ref](https://github.com/iceroot-network/solar-core-ref), based on Solar Core 4.3.1 with a documented patch series:

- **L0 vectors:** Baseline gate recorded 11,641 equal comparisons and 315 documented differences across 11,956 records in 35 files (zero skipped). The committed tree holds 35 classes in 39 files (17,348 raw records, 12,026 after deduplicating four copied classes, plus 70 appended records across kernel V16: 16, logger V20: 40, CLI V35: 8, wire V13: 6 not covered by the original baseline totals).
- **L1 to L4 suites:** Random single-call comparisons (L1), block-by-block replay with per-height state digests and cross-forger block rebuilds (L2), scenario comparisons with faults and failover (L3), and mixed reference/Heartwood devnets testing restarts, empty sync, partition/heal, and rollback replay (L4).
- **Lockstep & fuzzing:** Run `make lockstep`, `make lockstep-batch`, `make l2-batch`, `make scenario`, `make suites`, `make fuzz-api`, `make fuzz-codec`, `make replay-api`, and `make replay-codec`.

Standard Rust checks run offline against committed vectors without the reference checkout or Docker. See [docs/compatibility.md](docs/compatibility.md) for exact boundaries, oracle prerequisites, and vector regeneration instructions.

---

## IceRoot Ecosystem

| Repository | Description |
| --- | --- |
| [heartwood-core](https://github.com/iceroot-network/heartwood-core) | Rust node implementation for IceRoot (this repository) |
| [desktop-wallet](https://github.com/iceroot-network/desktop-wallet) | Non-custodial post-quantum desktop wallet with native Rust ML-DSA-65 signing |
| [sdk-rust](https://github.com/iceroot-network/sdk-rust) | Rust SDK core: ML-DSA-65 keys, Bech32m addresses, transactions, keystores, and API client |
| [sdk-typescript](https://github.com/iceroot-network/sdk-typescript) | TypeScript / JavaScript WebAssembly SDK for browsers, Node, and Tauri |
| [sdk-go](https://github.com/iceroot-network/sdk-go) | Pure-Go SDK with embedded WebAssembly core (no cgo or Rust required) |
| [programs](https://github.com/iceroot-network/programs) | Public community programs, security bounty record, monthly statements, and payout bindings |

---

## Security, Contributing & License

- **Security:** Report vulnerabilities privately through [SECURITY.md](https://github.com/iceroot-network/.github/blob/prod/SECURITY.md). Do not open public issues for security bugs.
- **Contributing:** See [CONTRIBUTING.md](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md). Issues are welcome in this mirror; pull requests are reviewed in the upstream development repository.
- **License:** [Apache License, Version 2.0](LICENSE). [NOTICE](NOTICE) preserves ARK Core and Solar Core attribution; external vector sources and checksums remain alongside the vector files.
