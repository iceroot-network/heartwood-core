# Post-quantum scenarios

One JSON file per scenario, named by content (never by a checklist id), in the format of the other
scenario suites (`scenario::format`). The runner loads every `.json` file under `tools/difftest/scenarios`
and `tests/scenario_devnet.rs` lists the suite (the ids, the levels and the height the suite stops at).

## The chain these files assume

Every file assumes a devnet of its own (they share no funding and no sender) with the ladder of the
corpus plans `pq4-a` to `pq4-c`: the version 4 formats from block 54, the validator and block scheme
milestones at 160, the multisig milestone at 160 and the sunset at 213, with the delegates' consensus
keys registered by a delegate update. The heights the files name (the last block with an account key's
witness at 159, the first with a consensus key's at 160, the sunset's edge at 205 and 216) are those
of that ladder. **The scenario format's `ladder` field only says which ladder a file was compiled for**
(it starts nothing): the devnet that carries it has to be started by whoever runs the suite
(see "Runnable now, and not yet"). The files list the devnet level (L3) only; a mixed run (L4)
is added to a file when the reference implementation carries the same ladder. The genesis delegates
(`genesis_1` to `genesis_53`) have used nonces 1 (registration) and 2 (vote), so the first nonce the
files give them is 3.

## What the files check

Each step says what is accepted, what is refused as invalid, what is forged and what is absent, and
the final steps compare the nodes' projections and digests and the invariants (supply, one tip, the
schedule). A file therefore shows that the nodes agree with each other and with the accept, invalid,
forged and absent lists. The keys in force, the balances against a baseline and the schemes of the
witnesses are shown by the unit tests (`packages/transactions/tests/sunset_v4.rs`,
`packages/pool/tests/sunset_v4.rs`) and by the corpus plans, not by these files.

## Runnable now, and not yet

`multisig-three-of-five.json` is the one file the compiler builds today. It carries a `ladder` field
(`hPq`, `hPq3`, `hMs`, `hSun`): the heights of the chain it was compiled for. The signatures of the
version 4 formats are bound to the chain id and the genesis block, so the compiler needs the chain's
milestones and chain id, and `scenario run` refuses (by name, with both ids) a devnet that is not that
chain. A devnet that runs it is created with the same heights (`heartwood devnet init --pq-ladder 54,160,213
--multisig-from 160 --delegate-keys update`, or `pq-ladder.sh setup` with the same options) and the chain
name `devnet` (chain id 1090), and its genesis delegates update their consensus keys before height 160
(the file does not do that itself: a corpus plan's `delegate-keys` step does, and its `scenario` step runs
this file beside it).

What the compiler builds:

- `multisigRegister`: asset `threshold` and `members` (two to five distinct actors, `1 <= threshold <=
  members`). The sender signs it with its own key (and carries the key when it is the address's first
  transaction); a sender that is a multisig account already names `signers`, members of its current record.
  Each member's ML-DSA-65 key is the one of the secret its actor's passphrase gives.
- A `transfer` of a multisig account names `signers` (members of its current record, at least one): the
  compiler gives each its member index, in order. A payment below the threshold is built (a normal
  refusal on both implementations).

What it does not build, by design: every case with a missing, repeated, wrong or out-of-record signature, a
key carried out of turn or an unmeetable threshold (an empty `signers`, a member twice, a non-member, a
dropped member, `signedWith`, `generation`, `carryKey`, a threshold above the members). Such a step is a compile
error naming the list of security tests that are run by hand, and the files that still carry those steps
(`multisig-one-of-many.json`, the key files below) stay unrunnable until those cases are run by hand.

Still not runnable, the compiler and the oracle's `lib/ops/scenario.js` build only `transfer`,
`secondSignature`, `vote`, `delegateRegistration`, `delegateResignation`, `burn`, `ipfs` and
`multisigRegister`; the other files send `keyRotate` (five files) and `delegateUpdate` too, and read asset
fields (`scheme`, `target`, `signedWith`, `carryKey`, `generation`, `kind`, `attestation`, `nodeScheme`) that no
builder reads; `carryKey` and `signedWith` in particular make the first-use and rotation steps wrong on purpose.

## The files

| File | What it shows | Types it sends |
|---|---|---|
| `account-key-rotation-keeps-the-address.json` | An account rotates its key to ML-DSA-65 and keeps its address; the new key signs what follows and the old one signs nothing | `keyRotate`, `transfer` |
| `second-key-in-version-4.json` | A second key is registered with a proof of possession of the account key's scheme or higher; both keys sign, one alone does not, a lower scheme is refused | `secondSignature`, `keyRotate`, `transfer` |
| `first-use-carries-its-key.json` | The first transaction of an address carries its key; a later carry, a carry for another address and no key at the first use are refused | `transfer` |
| `delegate-consensus-key-update.json` | A delegate replaces its consensus key; the new key waits for the start of a round, a second update while it waits is refused | `delegateUpdate`, `transfer` |
| `delegate-key-in-the-last-block.json` | An update in the last block of a round is in force a full round later | `delegateUpdate`, `transfer` |
| `block-scheme-switch.json` | Blocks signed with account keys before the switch and with consensus keys from it | `transfer` |
| `delegate-never-registers.json` | A delegate that registers no consensus key misses its slots from the switch, identically on both implementations | `delegateUpdate`, `transfer` |
| `delegate-account-rotation-after-the-switch.json` | A delegate rotates its account key only after the switch, keeps its address and goes on forging | `delegateUpdate`, `keyRotate`, `transfer` |
| `multisig-three-of-five.json` | A 3-of-5 that signs in parallel from five signers, then with four, then with two (refused); runnable (see above) | `multisigRegister`, `transfer` |
| `multisig-one-of-many.json` | A 1-of-3 paid by each member alone, an unsigned payment refused, member replacement by re-registration | `multisigRegister`, `transfer` |
| `sunset-freezes-unrotated-accounts.json` | The edge of the sunset: the accounts it freezes (never rotated, never used, a classical second key), the wallets agreed on every node, payments into them, and no way out by rotation | `secondSignature`, `keyRotate`, `transfer` |
| `sunset-leaves-the-attestation-key-valid.json` | A delegate's classical attestation key is registered before the sunset and replaced after it, a registration after it is valid, a classical node key is refused after it | `delegateRegistration`, `delegateUpdate`, `keyRotate`, `transfer` |

The corpus plans of the same milestones are in `tools/difftest/corpus/pq3-*` and `pq4-*`.
