# Sealed transaction history v1 · PROVISIONAL

No network selects a sealing height. With the switch absent the node uses the existing
v4 primary, v8 index, live block codec, API responses and peer protocol. A future network
build would have to select a separate milestone. No runtime flag, message, schema number,
wall clock, tip or election can select that milestone.

A configured node retains the complete genesis package and every signed header. The
primary may advance one height at a time through the lesser of independently proved
history and verified durable finality minus 32,400 blocks, floored at zero. The switch
itself must have finalized on the same branch. A stalled or disputed proof keeps bytes.
The index follows a matching primary commit. Deletion affects storage and historical
availability only. Live transactions, forging, gossip and fork validation require full bytes.

Post-genesis full rows are either inline or split. Keep second-key and validator registration,
validator resignation, key rotation, validator updates and multisig changes signed forever.
Other rows keep the exact unsigned bytes, the 32-byte witness leaf and any first key.
A bounded vector keeps the original outer witnesses in order until sealing. Its little-endian
layout is a version byte (1), a u32 count, then u32 position, u32 length and witness bytes
for each eligible row. Omit the vector for zero rows. Reject missing, surplus or mismatched
witnesses. The Merkle tree consumes each stored leaf exactly once.

A historical digest cannot prove a discarded signature. Checking history requires a trusted
genesis, an honest finalizing quorum, independently counted coverage and local rules.
Historical projections never become signed messages. Unknown original sizes are omitted.

## Reading historical transactions

A configured API advertises `history_versions: [1]` in network options. Request
`history_version: 1` when reading a block or a transaction. In a sealed block the
authority rows still have their original signed form. A sealed payment instead carries
`unsigned`, `witness_digest` and, when applicable, `carried_key`. Original sizes appear
only when known. The historical form cannot be submitted or used for a retry.
A request that needs unavailable bytes without negotiating history gets
`history_version_required`. Credits, transaction ids, the signed header and its original
aggregate payload length remain available. An index reader masks discarded witnesses
even while the index writer is catching up. In-place maintenance produces no events.
A fresh index has a new stream epoch and clients must reset their event cursors.

Full block requests keep their existing framing. A separate request prefixes the canonical
serialized block request with `32 05 48 49 53 54 01` in hex. A history response begins with
`HIST` and version 1. Each page is bounded by the existing byte limit and 400 blocks and
stops at the cursor. The envelope binds chain, preset, cursor, finality, tip and ordered
records with SHA-256. The receiver needs its own pinned genesis and expected tip.
It checks continuity, producer signatures, roots, key changes, execution, independent votes
and the full finalizing tail. A moving boundary can require a retry. A page digest or a
peer's reported finality alone grants no trust. The client stages history in isolation.
Automatic replacement of the live store is outside this version.

If the last block of a validator has been sealed, signer recovery checks that header
against the held key and a stable chain tip. A header can establish conservative signing
bounds. It cannot supply a resendable block. Keep the newest private signing records.

## Stopped migration

Ordinary starts never step a primary from v4 to v5 or an index from v8 to v9.
A future configured updater requires an explicit confirmed update to a compatible
schema. An unconfigured updater cannot perform this migration. Use the configured
reader for the stopped upgrade before its first start. Stop the roles
using the profile, including their supervisors. A pending state clear or outstanding
anchor write must be resolved on the existing network first.

The upgrade holds the process locks, checks both stores and available space and saves
checkpointed files under a new private `before-history-N` directory. It rehearses the
schema changes and primary restore on copies, including the chain identity, applied
milestones, recovery decisions and external anchor. It checks the index pin, epoch
and tip. Only after all selected profiles pass does it commit each primary, then each
index. A v5/v8 interruption can resume while the primary cursor is zero. A v4/v9
pair is refused before startup can honor a state clear. An index of an earlier version (v6,
or v7 for a v6 index with sealed history) is not converted: the indexer and the upgrade both
refuse it, whatever the primary's version, and say to rebuild it (operating.md section 12). A failed transition leaves
incompatible binaries stopped. Retain the original backup, current external trust and
private signing records independently. Restore in isolation and check against current
trust before serving. An executable downgrade cannot recover removed witnesses.

## Idle work and diagnostics

The writer takes at most one unit between inbox checks. It yields to chain, pool and
signing work, leaves two seconds of slot slack and pauses on anchor debt, unknown or low
free space, busy readers or slow storage. Each height is prepared before the immediate
transaction. Commit checks the previous cursor, canonical inputs, applied milestone,
durable finality and proof again. A change of tally parameters or application of a
recovery stops the independent count until a trusted refresh is available.

New configured files use incremental vacuum. Existing unmapped files reuse free pages.
After two sustained surplus samples a mapped file can release up to 32 pages per turn,
leaving 8 MiB for reuse. Checkpoint and trim run on separate turns with zero busy wait.
A synchronous write already in progress can still take longer than the available slack.

On configured nodes the logs report finality, coverage, target, cursors, lag, idle queue
delay, elapsed work, lock and commit times, checkpoint debt, WAL and page counts and disk
capacity. The index status reports both cursors. Persistent lag, a pinned checkpoint or
low free space calls for investigation while retaining the full history still needed.
