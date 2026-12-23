# Heartwood Core release notes template

Use this outline for a release with a `node-update/1` file. Replace the bracketed text with verified
release details. Keep the commands and their order identical to the attached file. Read
[section 19 of the operator guide](operating.md#19-upgrades-and-the-version-floor) for verification.

# Heartwood Core [tag]

**[Required, Recommended or Optional]** for [network, affected roles and versions].
[State whether consensus changes. For a required update give the deadline height, estimated UTC
window, minimum version and consequences of missing the height. The height sets the deadline.]

## Before you update

[Read the stop conditions first. For each prerequisite give the role, directory, action, exact
command if applicable and what each result means. Distinguish when to continue, skip or stop and
ask for help. If no preparation is needed, say so.]

## Update

[Give the check command and expected target. Explain how to update one validator at a time,
preserve signing records and recover a forger left stopped after relay sync. Include the exact
update command for this network.]

## After you update

[Give the status and version checks. Explain how to confirm sync and finality before continuing.]

## Stop and ask if

[List the conditions that require help and any restrictions on restarting or rolling back.]

## What changed

[Describe each change and its effect on operators. Include activation heights where relevant.]

## Verify

- `[archive filename]` SHA-256 `[digest]`
- `join-bundle.tar.gz` SHA-256 `[digest of the whole archive]`
- `node-update.json` SHA-256 `[digest of the exact attached bytes]`
- Release key fingerprint `[full fingerprint]`

`node-update.json.asc` is a detached GPG signature over `node-update.json` by the same release key
that signed `SHA256SUMS`. Verify the instructions separately from the archive and join bundle.

## Links

[Release page] · [Upgrade guide] · [Compare with the previous release]
