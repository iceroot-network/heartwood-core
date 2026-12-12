# Changelog

## Unreleased

- The updater reports stopped forgers and gives the command to start an affected forger once its relay is synced.
- An update that needs to wait for a relay with no API refuses before stopping any role and points to `--no-restart`.
- `service install --dry-run` prints the unit. Forger signing-record warnings appear before installation writes the unit.
- `doctor` checks per-validator signing records on chains that use them.

## v0.1.0-testnet.5

- Forger units accept `--never-signed ADDRESS` for validators signing for the first time.
- The first signature waits for a synced relay and writes the validator's signing record.
- Service installation warns when a configured validator has no signing record.

## v0.1.0-testnet.4

- Relays without a hosted validator list admit forgers for registered validators waiting for a seat.
- Relay pools accept votes for waiting validators without requiring an attestation.
- Relay status replies carry up to 16 waiting validators’ attestations.
