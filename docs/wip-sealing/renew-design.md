# Renewing coverage with two ordinary nodes

**Design only.** V1 requires both custodians to replay every original signature. V2 would attest to continuous validation by two ordinary nodes. No archive is required. A receipt cannot reproduce an erased signature. A keeper that downloaded only compact history cannot attest to the missed interval. Provision two dedicated, ordered ML-DSA-65 keys with separate operators, storage, signing registers and failure domains. Pin the starting version and head. Never reinterpret v1 or fall back.

## Evidence each keeper keeps

Start from pinned genesis. Validate transactions with full signatures as they arrive. Advance an authenticated local record only for consecutive finalized canonical blocks verified in full. Before removing a witness, require that record to cover its height.

For each block hash the fixed domain `heartwood/history/validated/v2/`, previous link, little-endian u32 height, canonical id, transaction and witness roots and post-block CSD2 using SHA-256. Seed the interval with the previous receipt body digest, initially zero. Protect height, id and link against rollback outside replaceable store generations. At renewal recompute links from retained rows and compare with this record. After acceptance re-fold any newer verified tail under the new seed. Keep the old head until publication completes. This stores a running commitment and receipts, without per-block copies of signatures.

## When a new proof point is needed

At a proof cut such as recovery, a rule change or an indefinitely held voting set, freeze both cleanup cursors. Keep the affected suffix full. Record the first affected height, reason and last covered point. Continue ordinary validation if the accepted prefix is sound. No timeout or disk pressure releases this hold.

1. Independently check chain pins, register continuity, anchors, recovery decisions and absence of unresolved debt under a consistent snapshot. Replay from genesis, verifying ancestry, historical rules at actual openers, signed headers, roots, remaining authorizations, embedded proofs, execution and both tallies. Check all compact rows against earlier coverage and the protected validation record. Verify every signature in the retained tail.
2. Choose the first finalized block at or after the cut, above the previous point, with the changed rules and roster installed. Require the same canonical id under durable and replayed finality. Process cuts in order. Stop if another cut prevents verifying this one. Derive the actual validator sequence and CSD2 at that block. The digest compares executions and grants no authority.
3. Use the 321-byte v1 field order with version 2, exact chain and file pins, next number, predecessor point and body digest, successor point and context. Number one follows genesis with zero predecessor digest. Append the first affected point, highest contiguous independently proved point before the cut and SHA-256 of the two ordered raw pinned keys. Each point is u32 height and 32-byte id. All integers are little-endian. Compare the 425-byte proposals byte for byte. Each keeper signs the chain-scoped `offchain_message` over ASCII `heartwood/history/renew/v2/` followed by lowercase body hex. Append both 3,309-byte signatures in pin order for exactly 7,043 bytes.

## Acceptance and failure

Each keeper durably reserves the next number and body hash in an independent append-only register before signing. Sync body and signature before release. Retry only the identical pending body. Retain every completed pair. Compare both registers before distribution.

Under stopped locks, recipients check framing, both signatures, predecessor, pins, cut, ancestry, execution and finalization locally. Store numbered receipts outside ordinary backups and generations. Create without overwrite, sync file and directory, then replace and sync the protected head. Re-anchor with zero imported votes. Check register continuity before each deletion batch. Advance only at cursor + 1 through `min(C, F.saturating_sub(32_400))` with sufficient current votes. Never lower signing or anchor bounds.

One missing or dishonest keeper cannot advance the cut. Disagreement, uncertain writes, key loss, gaps or rollback stop removal. Preserve conflicts and stop service or signing if their basis is uncertain. Recover only from matching authenticated records. Without them, re-establish trust separately. Offline nodes discover remote loss at the next required exchange. An accepted pair has no instant remote revocation. Two colluding keepers can falsely attest to erased authorizations or a plausible alternate history. Local verification still rejects invalid retained proof, ancestry and execution.

## Tests

Advance two isolated nodes to different tips with the same finalized successor. Remove covered witnesses on both, rotate a roster, cross recovery and a second cut, restart and cold-import. Compare state, undo and coverage to a full test control. Change each field, swap keys, duplicate numbers, lose either register, restore stale backups and crash at every sync. Exercise one liar and two colluding signers. Check frozen cursors on refusal, exact retry and zero inherited votes.
