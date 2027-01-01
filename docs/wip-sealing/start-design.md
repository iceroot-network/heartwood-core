# Starting a node with sealed history

**Status** Proposed replacement for the restart rule in sealed-history.md, step 5 at lines 280–284, and the corresponding index reconciliation rule. Applies only after activation. The current implementation still verifies from genesis. The commit "hand the verified sealed store to the node once" moves the checked writer, rules and state once under role locks. It rechecks file identity and the same connection’s data version before launch. The plain path still reopens. This removes the duplicate sealed restore only. There is no persistent checkpoint yet.

## Trust and failure model

Protect against a stale backup, a torn write, a corrupt database, substituted files or records, replay of a valid old checkpoint and untrusted peer or index data. Assume the verifier and host at the last complete check were sound. A host that can use the local authentication key or roll back both data and the independent counter defeats this assumption. A peer cannot choose or supply a checkpoint. A local checkpoint never signs blocks, increases proof reach or authorizes removal.

Choose a protected, persisted checkpoint plus synchronous suffix verification. A background scan alone lets an undetected old error inform answers or signatures before a later stop. Optional scrubbing can detect latent damage earlier. A normal start cannot certify that all unread old bytes still exist. Authenticate old reads before use and take affected services offline on any mismatch.

## Record and publication

1. At a fully checked, finalized canonical boundary B, save a bounded, versioned replay snapshot. B must be covered by independent proof, at or below durable finality, and have no unsettled proof cut or debt. Retain enough context to resume both execution and independent verification, including validator and key histories, tally, holds, pending changes, recovery and undo dependencies. Store their canonical digests. CSD2 alone does not authenticate all this context.
2. Bind a dedicated local authentication tag to the format, instance, release and verifier versions, chain and ceremony, genesis, applied milestones and recovery decisions, sealing height, receipt head, schemas, selected generation, B and its id, anchor, F, C and cursor pairs, snapshot digest, index epoch and authenticated roots of both prefixes. Cover physical tags, vector presence, lengths, ordered rows and derived facts. Maintain authenticated paths on changes including later conversions below B. Independently check index lag against the primary. Keep the key outside the store and backups, in protected host storage.
3. Keep a durable high-water record outside the replaceable store with a monotonic sequence, generation and authenticated head. Under exclusive locks, mark the next change pending there before publishing changes. Sync changed stores, write a new snapshot or authenticated delta and manifest, sync files and directories, then publish the matching protected head. Retain the old complete pair until publication. A pending change or nonmatching pair forces full verification. Never choose an older valid slot to evade the fence. Measure per-commit durability costs before enabling this scheme.

## Proposed normative text

> Before service, hold the role and generation locks and check both store identities, schemas, markers, anchors, signing bounds and the protected head. On a normal start authenticate the checkpoint, snapshot, boundary links and applicable rules. From B + 1 through the committed tip replay all history, checking ordering, tags, ids, vector presence, witnesses, execution, recovery, undo and proof continuity. Check the resulting state, cursor, durable finality and coverage against the committed records. Reconcile the index to that primary or isolate and rebuild it. Authenticate each older record against the protected root before using or serving it.
>
> On an update, rollback of software, restore, import, explicit full check, incompatible verifier or uncertain checkpoint, require the complete genesis-to-tip check, including integrity and foreign keys of both stores, before service. Never lower an external anchor, receipt head, signing bound or trusted sequence to recover. Missing local key material requires explicit reprovisioning after full verification. An unverifiable anti-rollback history or inconsistent chain keeps affected services and removal stopped pending trusted recovery. Publish a new checkpoint only after successful verification.

## Acceptance tests

Compare every resumed state, undo, proof and API response with full replay. Tamper with each field, an old page and a tail block. Replay an earlier complete backup, swap generations, lose a key, interrupt every sync and fail a rebuild. Verify no premature signing or serving. Count block visits on clean starts at growing heights with fixed suffix length. Require full visits after every forced trigger. Measure recovery time and write overhead separately.
