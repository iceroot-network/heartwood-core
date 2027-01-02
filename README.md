<div align="center">

![Heartwood Core](banner.png)

# Heartwood Core

**Post-quantum Rust node for the IceRoot Layer 1 blockchain: ML-DSA-65 (FIPS 204) signatures, hybrid X25519 + ML-KEM-768 peer transport, QDPoS + BFT finality, and native Seedbed digital assets.**

[Website](https://iceroot.com) · [Docs](https://docs.iceroot.com) · [Run a Testnet Node](https://docs.iceroot.com/network/run-a-testnet-node/) · [Explorer](https://scan.iceroot.com) · [Releases](https://github.com/iceroot-network/heartwood-core/releases/latest) · [Whitepaper](https://docs.iceroot.com/reference/whitepaper/) · [Telegram](https://t.me/monolabs_org)

[Operator Guide](docs/operating.md) · [Hardening](docs/hardening.md) · [Specification](docs/spec/README.md) · [Compatibility & Testing](docs/compatibility.md) · [Doctor](docs/doctor.md)

</div>

---

> The public testnet (`chain_id: 17668`) is live. Check the [network explorer](https://scan.iceroot.com) for the current height. See the [latest node release](https://github.com/iceroot-network/heartwood-core/releases/latest) and [Run a testnet node](https://docs.iceroot.com/network/run-a-testnet-node/) for installation and verification. Heartwood Core also runs the public IceRoot development network, which you can open in the explorer at [`scan.iceroot.com/network?net=devnet`](https://scan.iceroot.com/network?net=devnet). Mainnet follows after independent security audits.

## Highlights

- **Post-quantum from genesis:** `ML-DSA-65` (NIST FIPS 204, NIST security category 3, hedged signing) is the sole protocol signature scheme for accounts, validator blocks, attestations, and node identity authentication. Addresses use Bech32m (`ice` on mainnet, `tice` on non-mainnet networks).
- **Hybrid post-quantum P2P transport:** Peer connections use TLS 1.3 with hybrid `X25519 + ML-KEM-768` (`X25519MLKEM768`) key establishment and `ML-DSA-65` mutual node authentication.
- **QDPoS with deterministic BFT finality:** 53 active validator seats elected by ROOT holder votes, with Byzantine fault-tolerant finality settling blocks once 36 of the 53 validators have attested.
- **Non-programmable native assets (Seedbed):** Fixed-supply native digital assets, batch transfers, time locks, hash time locks, atomic swaps, multisignature accounts, key rotation, names, and recorded exits are implemented directly in the protocol without smart contracts.
- **Process separation:** Separate `relay`, `forger`, and `indexer` roles keep block-signing keys isolated from public network traffic.

## Quickstart

Requires Rust `1.98` (edition `2024`, pinned in `Cargo.toml`).

Running `heartwood-crypto` differential tests with `--all-features` (`genesis_distribution`) also requires `python3` on `PATH`.

```sh
cargo build --locked
```

Run the core verification suites:

| Command | Purpose |
| --- | --- |
| `make check` | Main workspace gate (`build`, `clippy`, `fmt-check`, `test`, `test-integration`, `release-check`, `layers`, `licences`, `stubs`, `test-targets`, `fuzz-manifest`, tool tests, `doc`, `lines-if-tokei`, `check-vendor`, `test-memlock`, `test-keystore`, `test-update`) |
| `make test-cli test-operator` | CLI tests, operator commands, API contracts and devnet helpers |
| `make ops-doc-check` | Run the operator guide's shell blocks in isolated Linux namespaces |
| `make selftest` | `ML-DSA-65` start-up self-test |
| `make check-vendor-test` | Verify vendored cryptographic verifier crates against `vendor/LOCKED.txt` and `vendor/MANIFEST.sha256` |
| `make deny` | Audit dependency advisories, licenses, bans, and sources (`deny.toml` and `deny-tools.toml`) |
| `make mldsa-diff CASES=20000` | Differential verification of `ML-DSA-65` against independent implementations |
| `sh governance/check-governance.sh` | Verify repository governance, security, and contributor policy invariants |

## Node Roles & Configuration

Heartwood Core ships a single `heartwood` binary (`packages/core`) that runs separated operational roles:

| Role | Responsibility |
| --- | --- |
| **Relay** | Validates and relays blocks and transactions over hybrid TLS 1.3 and serves the Mesh-like node REST API. |
| **Forger** | Holds consensus keys in locked memory (`heartwood-memlock`), connects only to trusted relays, and signs blocks and attestations. |
| **Indexer** | Maintains searchable account/asset history, received credits, validator measurements, and a server-sent event feed as its own process. |
| **Doctor (`heartwood doctor`)** | Checks node configuration, permissions, files, logs, and process isolation (see [docs/doctor.md](docs/doctor.md)). |

Runtime settings use `HEARTWOOD_*` environment variables and network configuration files (including `validators.json` for validator key configuration). See [docs/operating.md](docs/operating.md), [docs/hardening.md](docs/hardening.md), and [docs/keystore-format.md](docs/keystore-format.md) for deployment and key-management details.

## Workspace Layout

| Path | Crate / Role |
| --- | --- |
| `packages/primitives` | `ML-DSA-65` signing/verification, SHA-256/Keccak hashes, Bech32m addresses, key IDs, and start-up self-test |
| `packages/crypto` | Transaction and block codecs, milestones, fee floor, and genesis builder |
| `packages/state` | Accounts, validators, votes, names, native assets, locks, swaps, supply counters, and conservation digest |
| `packages/finality` | Deterministic BFT finality state machine and proof verification |
| `packages/transactions` | Protocol transaction handlers and staged validation |
| `packages/blockchain` | Block processor, rollback, commit, and node runtime |
| `packages/pool` | Transaction pool and admission checks |
| `packages/database` | SQLite chain store |
| `packages/p2p-wire` & `packages/p2p` | Wire framing, protobuf codecs, hybrid TLS 1.3 sessions, peer management, and server |
| `packages/forger` | Forger service, relay links, signing record, and attestations |
| `packages/api` | Relay REST API |
| `packages/indexer` | Indexer process and history database |
| `packages/keystore` & `packages/memlock` | Encrypted keystore (`Argon2id` + `XChaCha20-Poly1305`) and locked secret memory |
| `packages/cli` & `packages/core` | CLI supervisor, role commands, diagnostics, and `heartwood` binary |
| `vendor/` | Hash-locked cryptographic verifier crates |
| `docs/spec/` | Protocol specification (source of truth for formats and rules) |

## Governance, Security & Contributing

- [Security Policy](SECURITY.md) - private vulnerability reporting channels and responsible disclosure rules.
- [Contributing](CONTRIBUTING.md) - workflow, coding standards, and pull request requirements. Outside pull requests are welcome once you have signed the [CLA](CONTRIBUTING.md#contributor-license-agreement). Issues and private security reports are welcome.
- [Validator Policy](VALIDATOR_POLICY.md) - validator operator expectations and one-validator-per-operator policy.
- [Repository Policy](AGENTS.md) - engineering invariants and review rules (see also [governance/README.md](governance/README.md)).
- [Code of Conduct](CODE_OF_CONDUCT.md) - community participation standards.

## IceRoot Ecosystem

| Resource | Link |
| --- | --- |
| Website & Downloads | [iceroot.com](https://iceroot.com) · [iceroot.com/downloads](https://iceroot.com/downloads) |
| Documentation & Whitepaper | [docs.iceroot.com](https://docs.iceroot.com) · [Draft Whitepaper](https://docs.iceroot.com/reference/whitepaper/) |
| Network Explorer & Validators | [scan.iceroot.com](https://scan.iceroot.com) · [validators.iceroot.com](https://validators.iceroot.com) |
| Testnet Release & Announcements | [Latest node release](https://github.com/iceroot-network/heartwood-core/releases/latest) · [Run a Testnet Node](https://docs.iceroot.com/network/run-a-testnet-node/) · [Telegram](https://t.me/monolabs_org) |
| Public Repositories | [desktop-wallet](https://github.com/iceroot-network/desktop-wallet) · [sdk-rust](https://github.com/iceroot-network/sdk-rust) · [sdk-typescript](https://github.com/iceroot-network/sdk-typescript) · [sdk-go](https://github.com/iceroot-network/sdk-go) · [programs](https://github.com/iceroot-network/programs) |

## License

From this version on, Heartwood Core is licensed under the
[GNU Affero General Public License, version 3 only](LICENSE) (AGPL-3.0-only),
with the additional terms in [ADDITIONAL_TERMS.md](ADDITIONAL_TERMS.md). The
additional terms are allowed by section 7 of the AGPL. They ask you to keep the
attribution to Heartwood Core and Mono Labs R&D LLC, to mark modified versions as
modified, and not to suggest that Mono Labs endorses them. Forks may use their
own name.

Some parts have a different licence. [REUSE.toml](REUSE.toml) lists every path.

| Material | Licence |
| --- | --- |
| The node: consensus, validator software, peer-to-peer networking, API, indexer, tools | AGPL-3.0-only |
| Standalone cryptographic crates: `heartwood-primitives`, `heartwood-crypto`, `heartwood-keystore`, `heartwood-memlock`, and the tools that use only them | Apache-2.0 |
| Test vectors, devnet fixtures and the banned-words list | Apache-2.0 |
| Documentation and governance text | CC-BY-4.0 |
| Third-party code under `vendor/` | Its own licence |
| Names, logos and other brand assets | All rights reserved |

Releases up to and including `v0.1.0-testnet.1` were published under
Apache-2.0. They stay under Apache-2.0 for everyone who received them.

The names IceRoot, Heartwood, Heartwood Core, ROOT and Seedbed are trademarks of
Mono Labs R&D LLC. See [TRADEMARK.md](TRADEMARK.md). Copyright notices are in
[COPYRIGHT.md](COPYRIGHT.md). Third-party notices and credits are in
[NOTICE](NOTICE).

`make licences` checks that every crate's licence agrees with REUSE.toml and that
no Apache-2.0 crate depends on an AGPL-3.0-only crate.
