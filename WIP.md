# WORK IN PROGRESS: sealed history. Do not merge, release or run.

This branch is unfinished and paused. It is in no release and has no date. Do not run a node from it
on any network: use a [release](https://github.com/iceroot-network/heartwood-core/releases).

**What it is.** Nodes remove the signatures of old, final transactions and keep the transactions.
Sealing is switched off on every network here: the loaded configuration cannot set a height, and
the activated commands need an isolated development build.

**State.** 18 commits on top of `dev` at v0.2.4-testnet.1. With sealing off, a base build and this
branch wrote the same store, index, peer blocks and API answers in a small comparison.

**Not done**
- Two keepers who renew the proof: designed only ([renew design](docs/wip-sealing/renew-design.md)).
- A start that does not replay the whole sealed chain: designed only
  ([start design](docs/wip-sealing/start-design.md)).
- The line limits of `tools/check-lines.sh` fail in several packages.
- Not tested: live peers, TLS, supervisor restarts, release files, crashes of a machine, the long
  hardware runs and the whole CI.
- No audit.

**Before going on.** Bring the branch onto the newest `dev`. Then the open points above, the long
test runs, and an audit of its own before any network switches it on.
