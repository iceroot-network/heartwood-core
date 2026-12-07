# Consensus and protocol integrity

Every honest node must reach the same answer for the same bytes. A change that makes two builds
disagree can split the chain. This file lists the paths and rules that need the most care.

The specification is a draft ([docs/spec/README.md](../docs/spec/README.md)). It defers to the IceRoot
whitepaper for the numbers it shares with it, and the whitepaper is not in this repository. Dozens of
statements are marked `PROVISIONAL`. Do not turn one of those into a settled fact in code or docs.

## Consensus-critical paths

A change in any of these needs a flag in the pull request and a maintainer's review.

| Path | What it decides |
| --- | --- |
| `packages/state/` | Block application, rounds, forging order, rewards, supply, vote weights |
| `packages/finality/` | Tally, quorum, fork choice, evidence, penalties, stall, recovery (`params.rs` holds hard-coded constants) |
| `packages/transactions/` | Every transaction handler, nonce, fee and witness checks |
| `packages/blockchain/` | Block processor, conservation stop, fork choice and rewind, commit, genesis and milestones at start |
| `packages/crypto/` | Block and transaction codecs, the milestone loader and its fingerprint, genesis, checkpoint, recovery |
| `packages/primitives/` | Hashes, domain tags, signing messages, the ML-DSA-65 verdict, amounts, addresses |
| `packages/kernel/src/config/`, `packages/kernel/networks/` | Embedded network data, version floor |
| `packages/forger/` | Signing record and double-sign protection |
| `packages/p2p-wire/`, `packages/p2p/` | Wire protocol version, the version gate, limits |
| `packages/database/` | Schema version, undo records, store integrity |
| `docs/spec/`, `docs/finality.md` | The specification itself |
| `vendor/`, `Cargo.toml`, `Cargo.lock` | The verifier's code and pins (a consensus change by the file's own words) |
| `vectors/`, `tools/idref/`, `tools/finality-ref/`, `tools/oracle-n1/` | The conformance references |

## Invariants to keep

These are stated in the specification and checked by code. Read the page before you touch the code.

- **Hashes and signatures.** Consensus hashes are tagged; signatures cover chain id and genesis hash.
  The forging-order stream is the one hash without a tag, kept so the order does not change; its
  algorithm must stay byte-identical ([docs/spec/blocks.md](../docs/spec/blocks.md)).
- **Block validity is an ordered list.** The first failing check names the refusal, and the order is part
  of the specification and the vectors. Do not reorder checks.
- **Header v1 is exactly 249 bytes.** The three finality fields must be zero until the milestone key
  `finality.fieldsFrom` lifts them.
- **Slot and producer.** A slot is strictly above the parent's. The producer is the validator at
  `slot mod activeValidators` of the round's forging order. A missed slot stays empty.
- **Arithmetic.** Amounts are checked `u128`; overflow is the typed refusal `amount_overflow`, never a
  wrap or a panic. Products with basis points widen to 256 bits before dividing
  ([docs/spec/economics.md](../docs/spec/economics.md)).
- **Replay.** A transaction's nonce is the sender's current nonce plus one. The transaction bytes carry
  no chain byte, so replay protection rests entirely on the signing message.
- **Supply.** ROOT starts at exactly 10^26 base units at genesis (`ROOT_GENESIS_SUPPLY`). After every
  block, for every asset, `hosted = issued - burned - migrated_out`. A violation stops the node and
  commits nothing (`ConservationStop`).
- **Fees and rewards.** The fee floor cannot be switched off. The header's reward and economics hash
  must equal the recomputed values.
- **Votes.** Entries, basis points and the 5 percent weight threshold are fixed by the spec
  ([docs/spec/votes.md](../docs/spec/votes.md)).
- **Finality.** The threshold is `floor(2N/3)+1`. Fork choice never accepts a branch without the local
  finalized block, and switching is bounded to 5,000 blocks. The finality switches in milestones are
  one-way and may be turned on only by the first entry ([docs/finality.md](../docs/finality.md),
  [docs/spec/config.md](../docs/spec/config.md)).
- **Genesis.** Valid by its pinned hash, with exactly four transaction groups in order and every fee
  zero. A node never fetches genesis from peers
  ([docs/spec/genesis.md](../docs/spec/genesis.md)).
- **Milestones.** A milestone never changes an applied block. Consensus-scope keys are in the
  fingerprint; network-scope keys (`p2p.minimumVersions`, `protocolVersion`) are not.
- **Double signing.** A forger writes and syncs its signing record before a signed block leaves it, and
  never signs a different block for a slot it has signed
  ([docs/finality.md](../docs/finality.md), section on the signing record).
- **Purity.** The consensus crates take no async, SQLite or HTTP crates, and `heartwood-finality` has no
  clock and no I/O. `tools/check-layers.sh` enforces the edges.

## Rules

1. **Never silently change protocol behaviour.** That includes genesis, token economics, fees, rewards,
   supply, validator requirements, milestone parameters, activation, wire versions, the version floor
   and any constant in the list above. If you think one is wrong, say so and ask. Do not "fix" it.
2. **Flag it.** A change that can alter a block, a hash, a validity verdict, a stored record or a wire
   byte is consensus-critical even when it looks like a refactor. Say so in the pull request, and tick
   the consensus box in the template.
3. **Change the text first.** The specification names the rule, the reference implementation in
   `tools/idref/` and the vectors check it. A code change that the spec does not describe is a bug
   or a spec change; settle which with a maintainer.
4. **Do not copy a constant into a second place.** Several constants exist more than once (for example
   the finality parameters in `packages/finality/src/params.rs`, in `docs/finality.md` and as
   milestone keys; block limits in `packages/p2p-wire/src/limits.rs` and as milestone values). Change
   all or none, and say which you found.
5. **Do not edit network data.** Genesis, `network.json`, `milestones.json`, `checkpoint.json`,
   `peers.json` and the genesis manifest are changed only by the launch data change that a maintainer
   makes.
6. **Do not rely on mutation testing here.** `mutants.toml` covers names, validator, vote and share
   rules and the key index, not block validity, rewards, fork choice, finality or conservation.
7. **Name the limits of your verification.** Many conformance targets need a reference node, Docker, a
   second machine or a long run. [testing.md](testing.md) says which. State what you did not run.
