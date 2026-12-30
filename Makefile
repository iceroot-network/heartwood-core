# Heartwood Core: Rust checks and the differential-test workflow. `make help` lists the targets.
#
#   make check          build, clippy (warnings are errors), fmt check, tests (the integration-tagged
#                       ones too), the release check, the crate layers, the crate licences, rustdoc (warnings are
#                       errors), and the review ceilings where tokei is installed
#   make deny           advisories, licences, sources and bans of every dependency (cargo-deny;
#                       needs the network, so it is not part of make check)
#   make l1             the L1 properties against the oracle
#   make corpus-import corpus-judge l2 l2-synthetic   the L2 chains: import, judge, replay
#   make l2-restart crash-test   the L2 chains restarted at planned heights, and killed mid-commit
#   make pool-bench     the cost of the forger's sign-and-record step and of the ML-DSA-65 primitives
#   make l2-processor   the L2 chains through the processor and the job, as a relay imports them
#   make relay-image live live-check api-compare   the relay on a devnet, and its comparisons
#   make p2p-compare await-report   a mixed run's reference-client probe and its AwaitBlock report
#   make rollback-replay   the L2 chains rolled back, started again and re-synced
#   make binary-tests devnet-smoke   the binary's tests and a forging devnet's smoke test
#   make lockstep       a chain forged by Heartwood while the reference applies every block beside it
#   make scenario suites   the scenarios through the runner, and the scenario suites on devnets
#   make live-resources api-compare   the forging runs' resource series, and their route answers
#   make l1-long fuzz-long ledger-merge gate-baseline   the long runs, the cumulative ledger and the
#                       baseline record; with GATE_RECORDS set, every gate target writes its record
#   make lockstep-batch l2-batch   lockstep chains made in batches with drawn recipes, and judged
#   make ops-doc-check  the operator guide's command blocks, run as written
#   make id-check      the offline conformance checks (idref-test, id-vectors-check)
#
# Settings for this machine (TOOLCHAIN_ENV, ...) go in local.mk, which is git-ignored.

SHELL := /bin/bash
.DEFAULT_GOAL := help

-include local.mk

# Optional shell file that puts the toolchain (Node 18.20.8, Rust) on PATH. When it is set, every
# recipe that runs cargo or node sources it first; when it is empty, the tools come from PATH.
TOOLCHAIN_ENV ?=
TOOLCHAIN     := $(if $(TOOLCHAIN_ENV),source '$(TOOLCHAIN_ENV)',true)
VECTORS       ?= target/vectors
# L1: cases per property, the generator's seed, the properties (P1 to P32 or their names, comma
# separated; all when empty); L1_MIN_REACH, how often P13 must reach each reachable result of the
# processor and each unchained status (when empty: 20 from 1,000 cases per property, else none);
# L1_DECISION_REACH, how often P19 must reach each action and refusal of the reference (when
# empty: 20 from 10,000 cases, else none; its rarest classes come about once in fifty cases);
# L1_SERVED_REACH, how often P20 must reach each public route, and a tenth as often the getBlocks
# cut (when empty: 200 from 10,000 cases, else none).
L1_CASES      ?= 256
L1_SEED       ?= 1
L1_PROPERTY   ?=
L1_MIN_REACH  ?=
L1_DECISION_REACH ?=
L1_SERVED_REACH ?=
# L2: the corpus directory CORPUS/NAME; ARCHIVE the devnet archives to import (in chain order);
# CORPUS_SEED the chain's public key-derivation seed (difftest's default when empty); DUMP heights
# whose records the judge writes.
CORPUS        ?= target/corpus
NAME          ?=
ARCHIVE       ?=
CORPUS_SEED   ?=
DUMP          ?=
# L2 restarts and the store: TO cuts the corpus at a height (the judge and the replays must use
# the same cut); RESTARTS is `every` (a restart at every height) or `rounds` (the round ends, the
# first blocks of rounds, 20 seeded heights and the node's live restarts), which corpus-judge writes
# into the corpus's restart-plan.json before it judges; KILLS is the crash test's number of kills,
# KILL_SEED the seed of its delays. PROCESSOR (any value) makes corpus-judge also record each
# block's result through the reference's job; RUNTIME (any value) makes crash-test kill a relay
# that imports the corpus from a mock peer.
TO            ?=
RESTARTS      ?=
KILLS         ?= 200
KILL_SEED     ?=
PROCESSOR     ?=
RUNTIME       ?=
# Where the oracle of l1, corpus-judge and l2-synthetic runs: the image by default, or
# ORACLE_ARGS='--solar-dir $(LOCAL_SOLAR)' for a local reference.
ORACLE_ARGS   ?= --image $(IMAGE)
# The harness binary: under CARGO_TARGET_DIR when the build was made with it set, else in ./target.
DIFFTEST      := $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR)/debug/difftest,target/debug/difftest)
# The comparing targets (l1, the L2 replays, the kill test, live-check, api-compare) are gates:
# `--strict` fails a run in which a case was skipped or had no subject, as a failed case does.
# STRICT= runs them leniently, for a look at a partial tree.
STRICT        ?= --strict
# The packages whose builds are release artefacts, each built on its own (cargo build -p). None of
# them may enable a test seam (SEAMS, crate:feature); `make release-check` checks it.
RELEASE_PACKAGES ?= heartwood-primitives heartwood-crypto heartwood-kernel heartwood-logger
SEAMS         := heartwood-primitives:mldsa-deterministic heartwood-primitives:difftest \
                 heartwood-crypto:difftest heartwood-crypto:mldsa-deterministic \
                 heartwood-kernel:difftest
# The node's crates besides heartwood-primitives and heartwood-crypto, tested and linted each on its own.
NODE_CRATES   := heartwood-kernel heartwood-logger

EXCLUDED_UNTIL :=
empty         :=
space         := $(empty) $(empty)
# The cargo-fuzz targets, a package of their own outside the workspace.
FUZZ_MANIFEST := fuzz/Cargo.toml

# Stops a corpus recipe without NAME.
need-name = $(if $(NAME),,$(error set NAME, the corpus under CORPUS=$(CORPUS)))

# The gate records. With GATE_RECORDS naming the records' directory (in local.mk, for the gates;
# empty in development, where nothing is written), `$(gate)` before a gate target's command runs it
# through tools/gate-record.sh, which then writes the target's record with `difftest gate record`:
# the target and its variables, the head, the tested paths (GATE_TESTED; the criteria file
# BASELINE_CRITERIA narrows them where it names the command), the oracle image, the machine, the
# command's exit status and its UTC start and end. It exits with the command's status, or 1 when
# the record cannot be written. A long run (l1-long, fuzz-long) also writes its ledger entry into
# LEDGER_DIR. The ledger and the baseline record read them (ledger-merge, gate-baseline). A record names the
# oracle image only for a target that reads the oracle or its vectors (GATE_ORACLE_TARGETS; the
# forge replay only with DIRECTION=oracle) with ORACLE_ARGS
# naming the image, and for a mixed or
# forging run's live check, which reads IMAGE itself. A record of a live run's check (live-check,
# api-compare, live-resources, p2p-compare, await-report, suites) also names the devnet tooling
# each run was made with, from its run directory's tooling.sha256. The default tested paths hold the code, the workspace's
# manifest and lockfile, this file and the check scripts the gate targets run.
GATE_RECORDS  ?=
LEDGER_DIR    ?=
BASELINE_CRITERIA ?=
GATE_TESTED   ?= packages tools/txgen tools/difftest fuzz Cargo.toml Cargo.lock Makefile \
                 tools/check-layers.sh tools/check-lines.sh tools/test-integration.sh tools/gate-record.sh \
                 tools/fuzz-run.sh
GATE_LEDGER   ?=
GATE_ORACLE_TARGETS := l1 corpus-judge l2-synthetic rollback-replay lockstep scenario suites \
                       lockstep-batch l2-batch produce long-replay
gate-reads-oracle = $(or $(filter $(1),$(GATE_ORACLE_TARGETS)),$(and $(filter forge-replay,$(1)),$(filter oracle,$(DIRECTION))))
gate-image-of = $(if $(filter live-check,$(1)),$(if $(or $(is-mixed),$(is-forging),$(filter suites,$(RUN))),$(IMAGE)),$(if $(and $(call gate-reads-oracle,$(1)),$(filter --image%,$(ORACLE_ARGS))),$(IMAGE)))
# The run directories whose tooling.sha256 a live run's record names, each run apart (a run
# directory without one is named with none).
gate-tooling-of = $(if $(filter suites,$(1)),$(suite-dir),$(if $(filter live-check api-compare live-resources p2p-compare await-report,$(1)),$(if $(filter suites,$(RUN)),$(FORGING_RESULTS)/suites/$(SEED)$(if $(SUITE),/$(SUITE)-reference $(FORGING_RESULTS)/suites/$(SEED)/$(SUITE)-heartwood),$(if $(and $(RUN),$(results-of-run)),$(run-dir)))))
gate-for = GATE_RECORDS='$(GATE_RECORDS)' GATE_TARGET=$(1) GATE_VARIABLES='$(filter-out GATE_% GATED=% $(GATED) $(addsuffix \,$(GATED)),$(MAKEOVERRIDES))' \
       GATE_IMAGE='$(call gate-image-of,$(2))' GATE_TESTED='$(GATE_TESTED)' GATE_CRITERIA='$(BASELINE_CRITERIA)' \
       GATE_TOOLING='$(call gate-tooling-of,$(2))' \
       GATE_LEDGER="$${GATE_LEDGER:-$(GATE_LEDGER)}" LEDGER_DIR='$(LEDGER_DIR)' GATE_DIFFTEST='$(DIFFTEST)' tools/gate-record.sh
gate = $(call gate-for,'$@',$@)
need-records = $(if $(GATE_RECORDS),,$(error set GATE_RECORDS, the gate records' directory, in local.mk))
# A recorded fuzz run uses libFuzzer's fork mode: there its exit status fails on every crash,
# timeout or out-of-memory stop, and tools/fuzz-run.sh checks its last status line too.
need-fork = @jobs='$(FUZZ_FORK)'; case "$$jobs" in ''|*[!0-9]*) jobs=0 ;; esac; [ "$$jobs" -ge 1 ] || { \
	    echo "$@: FUZZ_FORK=$(FUZZ_FORK) is not a number of jobs from 1 (a recorded run uses libFuzzer's fork mode)" >&2; \
	    exit 2; }
need-ledger = $(if $(LEDGER_DIR),,$(error set LEDGER_DIR, the cumulative ledger's directory, in local.mk))
need-criteria = $(if $(BASELINE_CRITERIA),,$(error set BASELINE_CRITERIA, the baseline gate's criteria file, in local.mk))

.PHONY: help check check-prereqs build clippy fmt fmt-check test release-check \
        l1 corpus-import corpus-judge corpus-verify l2 l2-synthetic l2-restart crash-test pool-bench \
        layers licences lines lines-compiled lines-if-tokei l2-processor relay-binary relay-image live live-check api-compare doc \
        test-integration rollback-replay p2p-compare await-report scenario suites live-resources \
        stubs test-targets fuzz-manifest partition-tool-test testpeer-tool-test release-tool-test l1-long fuzz-long fuzz-pq2 ledger-merge gate-baseline gated

help: ## this list
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/' | awk -F'\t' '{ printf "  make %-15s %s\n", $$1, $$2 }'
	@echo "Variables: VECTORS=$(VECTORS) TOOLCHAIN_ENV=$(TOOLCHAIN_ENV) CORPUS=$(CORPUS)"

# Keep the gates visible as direct prerequisites for CI. Only a check run needs the tools
# before any gate starts. Standalone targets such as build remain independent.
CHECK_GATES := build clippy fmt-check test test-integration release-check layers \
               licences stubs test-targets fuzz-manifest partition-tool-test testpeer-tool-test release-tool-test \
               doc lines-if-tokei check-vendor test-memlock test-keystore test-update
check: check-prereqs $(CHECK_GATES) ## build, clippy, fmt check, tests, release check, layers, licences, stubs, rustdoc, ceilings, vendored copies, fuzz manifest
ifneq ($(filter check,$(MAKECMDGOALS)),)
$(CHECK_GATES) ops-doc-check ops-doc-check-paths test-cli test-operator: | check-prereqs
endif

check-prereqs: ## the programs make check needs besides Rust (check-vendor, its last step, needs curl and jq)
	@for tool in curl jq; do command -v $$tool >/dev/null 2>&1 || { echo "check: $$tool not found; install it and rerun (make check-vendor needs it)" >&2; exit 1; }; done

build: ## cargo build (the workspace members)
	$(TOOLCHAIN) && cargo build --locked

clippy: ## cargo clippy, warnings are errors: the workspace, each library crate alone, the fuzz targets
	$(TOOLCHAIN) && cargo clippy --workspace --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-primitives --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-primitives --all-targets --all-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-crypto --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && for package in $(NODE_CRATES); do \
	    cargo clippy -p "$$package" --all-targets --locked -- -D warnings && \
	    cargo clippy -p "$$package" --all-targets --all-features --locked -- -D warnings || exit 1; \
	done
	$(TOOLCHAIN) && cargo clippy -p heartwood-blockchain --all-targets --all-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy --manifest-path $(FUZZ_MANIFEST) --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-crypto -p heartwood-state -p heartwood-difftest --all-targets --features heartwood-crypto/migration-drill,heartwood-state/migration-drill,heartwood-difftest/migration-drill --locked -- -D warnings

fmt: ## cargo fmt, the workspace and the fuzz targets
	$(TOOLCHAIN) && cargo fmt --all && cargo fmt --manifest-path $(FUZZ_MANIFEST)

fmt-check: ## cargo fmt --check, the workspace and the fuzz targets
	$(TOOLCHAIN) && cargo fmt --all -- --check && cargo fmt --manifest-path $(FUZZ_MANIFEST) -- --check

# Each library crate is tested on its own, so that Cargo does not unify its features with those
# that another crate turns on: heartwood-primitives and heartwood-crypto with no features (unit
# tests and doctests) and with every feature (the test seams); the kernel with and without its
# test seam. A run with no features compiles some tests out without a word (the test files of
# heartwood-primitives that need the deterministic ML-DSA signer or the differential paths);
# only the second, all-features pass of each crate runs them; a plain `cargo test` of either
# crate is not the check.
test: ## cargo test: each library crate alone, with no features and with all
	$(TOOLCHAIN) && cargo test --locked -p heartwood-primitives
	$(TOOLCHAIN) && cargo test --locked -p heartwood-primitives --all-features
	$(TOOLCHAIN) && cargo test --locked -p heartwood-crypto
	$(TOOLCHAIN) && cargo test --locked -p heartwood-crypto --all-features
	$(TOOLCHAIN) && cargo test --locked -p heartwood-difftest
	$(TOOLCHAIN) && cargo test --locked -p heartwood-api --test history_v1
	$(TOOLCHAIN) && cargo test --locked -p heartwood-indexer --lib history_v1_vectors
	cd vectors/sealed-v1 && sha256sum -c SHA256SUMS
	$(TOOLCHAIN) && cargo test --locked -p heartwood-blockchain --features recorder-switch --test fin25_recorder_identity
	$(TOOLCHAIN) && cargo test --locked -p heartwood-blockchain --features list-override --test start_name_lists
	$(TOOLCHAIN) && for package in $(NODE_CRATES); do \
	    cargo test --locked -p "$$package" && cargo test --locked -p "$$package" --all-features || exit 1; \
	done
	$(MAKE) migration-drill

# The tests marked `#[ignore = "integration"]` (the served API over a store, a relay importing from
# a mock peer, the kill test through the runtime, ...): each by its exact name, with its crate's
# features; a marked test that its target does not list fails.
test-integration: build ## the integration-tagged tests of every crate
	$(TOOLCHAIN) && tools/test-integration.sh

# Every crate's documentation, with every feature: a warning (a link to a private item, a broken
# link) fails.
doc: ## rustdoc of the workspace with every feature, warnings are errors
	$(TOOLCHAIN) && RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked --workspace --all-features

release-check: ## each release package builds without the test seams (SEAMS); a seam crate that is not in the lock fails the check
	@$(TOOLCHAIN) && for seam in $(SEAMS); do \
	    crate=$${seam%%:*}; \
	    grep -q "^name = \"$$crate\"$$" Cargo.lock || { echo "seam crate not found: $$crate" >&2; exit 1; }; \
	done && for package in $(RELEASE_PACKAGES); do \
	    for seam in $(SEAMS); do \
	        crate=$${seam%%:*}; feature=$${seam#*:}; \
	        tree=$$(cargo tree --locked -p "$$package" -e normal,build,features -i "$$crate" --prefix none 2>/dev/null) || continue; \
	        if grep -q "^$$crate feature \"$$feature\"$$" <<<"$$tree"; then \
	            echo "release-check: $$package enables the $$feature seam of $$crate" >&2; exit 1; \
	        fi; \
	    done; \
	    echo "release-check: $$package builds without $(SEAMS)"; \
	done
	@if [ -x target/release/heartwood-attack ]; then \
	    echo "release-check: the attack tool (target/release/heartwood-attack) is in the release artefact directory" >&2; exit 1; \
	fi
	@echo "release-check: no heartwood-attack binary in target/release"
	@if [ -x target/release/heartwood-txgen ]; then \
	    echo "release-check: the transaction generator (target/release/heartwood-txgen) is in the release artefact directory" >&2; exit 1; \
	fi
	@echo "release-check: no heartwood-txgen binary in target/release"

l1: build ## L1 properties against the oracle (ORACLE_ARGS): L1_CASES, L1_SEED, L1_PROPERTY, L1_MIN_REACH, L1_DECISION_REACH, L1_SERVED_REACH
	$(need-image)
	$(TOOLCHAIN) && reach='$(L1_MIN_REACH)'; decisions='$(L1_DECISION_REACH)'; served='$(L1_SERVED_REACH)'; \
	if [ -z "$$reach" ]; then if [ $(L1_CASES) -ge 1000 ]; then reach=20; else reach=0; fi; fi; \
	if [ -z "$$decisions" ]; then if [ $(L1_CASES) -ge 10000 ]; then decisions=20; else decisions=0; fi; fi; \
	if [ -z "$$served" ]; then if [ $(L1_CASES) -ge 10000 ]; then served=200; else served=0; fi; fi; \
	$(gate) $(DIFFTEST) run l1 $(if $(L1_PROPERTY),--property $(L1_PROPERTY)) --min-reach $$reach \
	    --decision-reach $$decisions --served-reach $$served \
	    --cases $(L1_CASES) --seed $(L1_SEED) --regressions target/l1-regressions $(STRICT) $(ORACLE_ARGS)

corpus-import: build ## devnet archives (ARCHIVE='dir ...', in chain order) to the corpus CORPUS/NAME
	$(need-name)
	$(if $(ARCHIVE),,$(error set ARCHIVE, the devnet archives of the chain in order))
	$(DIFFTEST) corpus import $(ARCHIVE) --out $(CORPUS)/$(NAME) $(if $(CORPUS_SEED),--seed '$(CORPUS_SEED)')

corpus-judge: build ## the oracle's judge of CORPUS/NAME: digest lines, anchors, restart lines (DUMP, RESTARTS, TO, PROCESSOR)
	$(need-name)
	$(need-image)
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) corpus judge $(CORPUS)/$(NAME) $(if $(DUMP),--dump $(DUMP)) \
	    $(if $(RESTARTS),--restarts $(RESTARTS)) $(if $(TO),--to $(TO)) $(if $(PROCESSOR),--processor) \
	    $(ORACLE_ARGS)

corpus-verify: build ## the manifest of CORPUS/NAME
	$(need-name)
	$(DIFFTEST) corpus verify $(CORPUS)/$(NAME)

l2: build ## replay CORPUS/NAME in Heartwood through its store against the judge's lines (TO=H)
	$(need-name)
	$(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) $(if $(TO),--to $(TO)) $(STRICT)

l2-synthetic: build ## L2 of CORPUS/NAME with the synthetic restart, pool and processor cases on top (needs the oracle)
	$(need-name)
	$(need-image)
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --synthetic $(if $(TO),--to $(TO)) $(STRICT) $(ORACLE_ARGS)
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --processor --synthetic $(if $(TO),--to $(TO)) $(STRICT) \
	    $(ORACLE_ARGS)

l2-restart: build ## L2 of CORPUS/NAME with the restarts of its restart plan, by both of Heartwood's paths (TO=H)
	$(need-name)
	$(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --restart $(if $(TO),--to $(TO)) $(STRICT)

# The rollback replay compares with the oracle's rollback and restart on the same corpus, so it
# needs the oracle (ORACLE_ARGS), as l2-synthetic does.
rollback-replay: build ## CORPUS/NAME rolled back to each target it reaches, started and re-synced, against the oracle (TO=H)
	$(need-name)
	$(need-image)
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --rollback $(if $(TO),--to $(TO)) $(STRICT) $(ORACLE_ARGS)

crash-test: build ## CORPUS/NAME replayed through the store (or a relay, RUNTIME=1) in a child process killed KILLS times
	$(need-name)
	$(gate) $(DIFFTEST) store crash $(CORPUS)/$(NAME) --kills $(KILLS) $(if $(KILL_SEED),--seed $(KILL_SEED)) \
	    $(if $(RUNTIME),--runtime) $(STRICT)

# The benches of the forging path that exist in the tree: the forger's sign-and-record step (the
# block's signature checked under the signer's key and the write of the validator's record, 50 ms at
# the 99th percentile for a block of 150 transfers and of 4 MiB) and the ML-DSA-65 primitives
# (verification from bytes and with a cached key, hedged signing: the cost a pool admission and a
# block check are made of). MLDSA_BENCH_ROUNDS and SIGN_AND_RECORD_ROUNDS set the rounds;
# SIGN_AND_RECORD_DIR points the record's disk. No bench of the pool's views, of the store's commit
# or of a re-index is in the tree. Both benches run whatever the first one says; the target fails
# when either bench does (the sign-and-record bench fails a step over its 50 ms limit).
# WALLETS is the wallet count of a trial chain made by produce.
WALLETS ?=
pool-bench: ## the cost of the forger's sign-and-record step and of the ML-DSA-65 primitives (release build)
	@$(TOOLCHAIN); rc=0; \
	  cargo bench --locked -p heartwood-forger --bench sign_and_record || rc=1; \
	  cargo bench --locked -p heartwood-primitives --bench mldsa || rc=1; \
	  exit $$rc

layers: ## crate edges follow the layers; no async, storage or HTTP crate in the consensus crates
	$(TOOLCHAIN) && tools/check-layers.sh

# Each crate's licence agrees with REUSE.toml, an Apache-2.0 crate carries its own LICENSE, and no
# Apache-2.0 crate depends (in any table, dev included) on an AGPL-3.0-only crate. Reads manifests
# only: no cargo command, no network.
licences: ## every crate's licence agrees with REUSE.toml; no Apache-2.0 crate depends on an AGPL-3.0-only crate
	tools/check-licences.sh
	tools/check-licences-test.sh

.PHONY: excluded
excluded: ## the crates and tools that are not workspace members yet, with the milestone that brings each back
	@printf '%s\n' $(EXCLUDED_UNTIL) | tr '=' ' ' | awk '{ printf "  %-18s returns at %s\n", $$1, $$2 }'

lines: ## code lines per crate against the review ceilings (tokei, test code excluded)
	$(TOOLCHAIN) && tools/check-lines.sh
	tools/check-lines-test.sh

# The authority on which files `make lines` has to count: it builds (cargo check, no test target,
# with the default features, with every feature and in release) and fails when the compiler read a
# file for a counted crate that the counter does not count for that crate and that is no listed data
# file, when no build reads a counted file, when a crate of the repository has no line in the table,
# when any crate of the repository has a build script or is a procedural macro, unless the case is
# listed in the script; and when a listed crate's kind does not hold (cargo metadata, no build): a
# crate outside the artefact that a crate of the table depends on, or a vendored crate that differs
# from its record in vendor/; when a package of the graph or a path in any Cargo.toml of the
# repository comes neither from crates.io nor from a path inside the repository (git, another
# registry, a path outside), unless it is listed; and when a procedural macro from outside the
# repository is not pinned by name and version in the script.
# It runs on the head of every integration line and before a gate is signed. `make lines` reads
# the text only and stays the fast check; its limits are named in docs/compatibility.md.
lines-compiled: ## the files the compiler reads outside the tests against the files `make lines` counts (cargo check)
	$(TOOLCHAIN) && tools/check-lines-compiled-test.sh
	$(TOOLCHAIN) && tools/check-lines-compiled.sh --locked

# The validator milestone's unbuilt code is `todo!()` in a short list of files, and nothing outside
# them names those files' entry points.
stubs: ## the todo!() bodies are in the stub files, and no production path names a stub
	tools/check-stubs.sh
	tools/check-stubs-test.sh

# Every integration test file is built by a test target or named with its reason in tools/test-targets-excluded.txt
# (a crate with autotests = false builds only its [[test]] entries; a file without one never runs).
test-targets: ## every tests/*.rs is built by a target or excluded with a reason
	tools/check-test-targets.sh
	tools/check-test-targets-test.sh

# Every fuzz target file has exactly one [[bin]] entry in fuzz/Cargo.toml and every entry has its file
# (a file without an entry is never built or run). No build and no fuzzer.
fuzz-manifest: ## every fuzz/fuzz_targets/*.rs has one [[bin]] entry and every entry has its file
	tools/check-fuzz-manifest.sh
	tools/check-fuzz-manifest-test.sh

# The devnet partition tool's own tests (plain Python, no build).
partition-tool-test: ## the tests of tools/devnet_partition.py
	python3 -W error -B tools/devnet_partition_test.py

# The devnet test peer's own tests (plain Python, no build; loopback servers and a `sleep` child).
testpeer-tool-test: ## the tests of tools/devnet_testpeer.py
	python3 -W error -B tools/devnet_testpeer_test.py

# The release tools' own tests (plain Python, no build; the sync check uses loopback servers):
# the recovery check, the genesis transaction-rules check and the relay sync check.
release-tool-test: ## the tests of tools/release/*.py
	python3 -W error -B tools/release/recovery_check_test.py
	python3 -W error -B tools/release/genesis_check_test.py
	python3 -W error -B tools/release/sync_check_test.py
	python3 -W error -B tools/release/rebuild_linux_test.py

# make check runs the ceilings only where tokei is installed; `make lines` needs it.
lines-if-tokei:
	@$(TOOLCHAIN) && if command -v tokei >/dev/null 2>&1; then tools/check-lines.sh && tools/check-lines-test.sh; \
	else echo "lines: tokei is not installed, so the review ceilings are not checked (make lines)"; fi

# ---- dependencies: advisories, licences, sources and bans (deny.toml) ----
# Not a prerequisite of make check, which works offline: cargo-deny fetches the RustSec advisory
# database. The fuzz targets are a package of their own, checked against the same deny.toml; the
# wrapper rules for crates outside their graph (the API's, the binary's) do not apply there. The
# differential tool and its WebAssembly check have lockfiles of their own and are checked against
# deny-tools.toml (the same advisory, licence and source rules, with its own bans and a dated
# advisory ignore).
.PHONY: deny

deny: build ## advisories, licences, sources and bans of every dependency, the tool lockfiles included (cargo-deny; needs the network)
	@$(TOOLCHAIN) && command -v cargo-deny >/dev/null 2>&1 || \
	    { echo "deny: cargo-deny is not installed (cargo install --locked cargo-deny)" >&2; exit 1; }
	$(TOOLCHAIN) && $(gate) cargo deny --locked --config deny.toml check
	$(TOOLCHAIN) && $(gate) cargo deny --locked --config deny.toml --manifest-path $(FUZZ_MANIFEST) check \
	    --allow unused-wrapper
	$(TOOLCHAIN) && $(gate) cargo deny --locked --config deny-tools.toml --manifest-path tools/mldsa-diff/Cargo.toml check
	$(TOOLCHAIN) && $(gate) cargo deny --locked --config deny-tools.toml --manifest-path tools/mldsa-diff/wasm-check/Cargo.toml check

# ---- heartwood-p2p-wire: the peer-to-peer wire codec ----
# Its golden vectors (class WIRE_CLASS) live beside the crate, with their own manifest.
WIRE_VECTORS  ?= packages/p2p-wire/tests/vectors
WIRE_CLASS    := V13-p2p-wire
FUZZ_SECONDS  ?= 600
FUZZ_FORK     ?= 8
# The corpora of the fuzz targets (git-ignored).
FUZZ_CORPUS   := fuzz/corpus
# libFuzzer's options for every wire target: in fork mode a timeout or an out-of-memory stop ends
# the run and fails it, as a crash does.
WIRE_LIBFUZZER = -fork=$(FUZZ_FORK) -max_total_time=$(FUZZ_SECONDS) -rss_limit_mb=4096 -timeout=30 \
                 -ignore_timeouts=0 -ignore_ooms=0
.PHONY: test-wire

test-wire: ## heartwood-p2p-wire alone: clippy (warnings are errors) and cargo test; it has no features
	$(TOOLCHAIN) && cargo clippy -p heartwood-p2p-wire --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p-wire
# ---- end of heartwood-p2p-wire ----

# ---- heartwood-p2p: the client side of the peer protocol ----
# Its vector classes, and the wire's, are stored in each crate's tests/vectors, which must hold
# them: a class test fails when its class is not there. P2P_VECTORS (heartwood-p2p and difftest's
# network_vectors test) or WIRE_VECTORS (heartwood-p2p-wire) name another vector directory instead,
# relative to the workspace root; a class that directory lacks is reported and its test passes.

.PHONY: test-p2p

test-p2p: ## heartwood-p2p alone: clippy (warnings are errors) and cargo test, without and with its features
	$(TOOLCHAIN) && cargo clippy -p heartwood-p2p --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-p2p --all-targets --all-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p --all-features

# ---- end of heartwood-p2p ----

# ---- the relay: the processor, the runtime, the API and the node process ----
# The live runs are orchestrated by the maintainers' devnet tooling, a separate tool that is not
# published: LIVE_RECIPE (run, steps, archives and the API corpus at the pause, for RUN=r, h, m1 or
# m2), DEVNET_RECIPE (the runs of a forging devnet: t, a reference devnet, and m and f, devnets of
# this tree's release binary on loopback addresses), MIXED_RECIPE (the mixed runs: w0, reference
# nodes only, the baseline; w and p, reference nodes beside Heartwood relays; s, Heartwood relays
# and forgers with a reference observer), RELAY_IMAGE_RECIPE (the relay's container image from a
# binary), LIVE_RESULTS (the run directories), MIXED_RESULTS (the mixed runs' directories) and
# OBSERVER_RECIPE (the observer run's recipe, below) are set in local.mk. The comparisons of a run
# are the harness's (live check, api compare, p2p compare, live await). CHUNKS names one job cut of
# l2-processor (reference or 1; both when empty); LEFT and RIGHT are two nodes' API URLs for a
# direct api-compare; COMPARE names the run a run is compared with (m for t and t for m; w0 for w, p
# and s). MIXED_SPREAD, set in local.mk, lists other runs of w0's recipe with reference nodes only
# (the recipe's dry runs): the log counts of runs w, p and s are then compared with the most any of
# w0 and those runs gave, as the reference's own counts spread from run to run.
LIVE_RECIPE        ?=
DEVNET_RECIPE      ?=
MIXED_RECIPE       ?=
RELAY_IMAGE_RECIPE ?=
LIVE_RESULTS       ?=
MIXED_RESULTS      ?=
MIXED_SPREAD       ?=
COMPARE            ?=
RUN                ?=
CHUNKS             ?=
LEFT               ?=
RIGHT              ?=
API_COMPARE_OUT    ?= target/api-compare
# The runs of a forging devnet, which DEVNET_RECIPE runs, and the mixed runs, which MIXED_RECIPE
# runs into MIXED_RESULTS.
DEVNET_RUNS        := t m f
MIXED_RUNS         := w0 w p s
is-mixed = $(filter $(MIXED_RUNS),$(RUN))
# The observer run: OBSERVER_RECIPE's run h (a reference devnet with a Heartwood observer relay;
# LIVE_RECIPE unless local.mk names another recipe of the same runs for it) under OBSERVER_ENV, the
# recipe's environment (its network's name and subnet, its host ports, its stop height and its
# RESULTS directory), whose run directory is OBSERVER_RESULTS/h. They are set in local.mk.
OBSERVER_RECIPE    ?= $(LIVE_RECIPE)
OBSERVER_ENV       ?=
OBSERVER_RESULTS   ?=
OBSERVER_RUNS      := observer
is-observer = $(filter $(OBSERVER_RUNS),$(RUN))
need-observer = $(if $(is-observer),$(if $(OBSERVER_ENV),,$(error set OBSERVER_ENV, the observer run's environment (NAME, SUBNET, HOST_PORT_BASE, STOP_HEIGHT, RESULTS), in local.mk)))
# The forging runs, rootless (mixed-short, mixed, mixed-split: reference and Heartwood nodes forging
# side by side; churn: every churn event on Heartwood nodes) or in mode B (core: Heartwood nodes
# of the combined role), each run into a directory of its own, FORGING_RESULTS/RUN/SEED (SEED the
# run's network seed), by MIXED_FORGING_RECIPE, CHURN_RECIPE and CORE_RECIPE (set in local.mk).
FORGING_RUNS       := mixed-short mixed mixed-split churn core
is-forging = $(filter $(FORGING_RUNS),$(RUN))
forging-recipe-name = $(if $(filter churn,$(RUN)),CHURN_RECIPE,$(if $(filter core,$(RUN)),CORE_RECIPE,MIXED_FORGING_RECIPE))
recipe-name-of-run = $(if $(is-forging),$(forging-recipe-name),$(if $(filter $(DEVNET_RUNS),$(RUN)),DEVNET_RECIPE,$(if $(is-mixed),MIXED_RECIPE,$(if $(is-observer),OBSERVER_RECIPE,LIVE_RECIPE))))
recipe-of-run = $($(recipe-name-of-run))
results-name-of-run = $(if $(is-forging),FORGING_RESULTS,$(if $(is-mixed),MIXED_RESULTS,$(if $(is-observer),OBSERVER_RESULTS,LIVE_RESULTS)))
results-of-run = $($(results-name-of-run))
run-dir = $(results-of-run)/$(if $(is-observer),h,$(RUN)$(if $(is-forging),/$(SEED)))
need-live = $(if $(recipe-of-run),,$(error set $(recipe-name-of-run), the devnet tooling's recipe, in local.mk))
need-run = $(if $(RUN),,$(error set RUN, the live run: r, h, m1, m2, t, m, f, w0, w, p, s, observer, mixed-short, mixed, mixed-split, churn or core))
need-seed = $(if $(is-forging),$(if $(SEED),,$(error set SEED, the forging run's network seed and directory under FORGING_RESULTS/$(RUN))))
need-results = $(if $(results-of-run),,$(error set $(results-name-of-run), the live runs' directory, in local.mk))
need-mixed = $(if $(is-mixed),,$(error set RUN to a mixed run: w0, w, p or s))
# The two relays a mixed run's probe compares: the Heartwood relay against a reference relay (node
# 4 against node 1; in run s node 1, a Heartwood relay, against node 4, the reference observer),
# and the two reference relays of run w0 in the same places.
probe-pair = $(if $(filter s,$(RUN)),--left node1 --right node4,--left node4 --right node1)

l2-processor: build ## replay CORPUS/NAME through the processor and the job against the judge's lines (TO, CHUNKS)
	$(need-name)
	$(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --processor $(if $(CHUNKS),--chunks $(CHUNKS)) $(if $(TO),--to $(TO)) \
	    $(STRICT)

relay-binary: ## the relay's release binary with the harness's flags (target/release/heartwood)
	$(TOOLCHAIN) && cargo build --release --locked -p heartwood-core --features difftest

# The image recipe runs without IMAGE in its environment: make passes a variable of its command line
# to its recipes, and IMAGE there names the oracle's image, not the relay's.
relay-image: relay-binary ## the relay's release binary and its devnet image (RELAY_IMAGE_RECIPE)
	$(if $(RELAY_IMAGE_RECIPE),,$(error set RELAY_IMAGE_RECIPE, the devnet tooling's image recipe, in local.mk))
	env -u IMAGE $(RELAY_IMAGE_RECIPE) $(CURDIR)/target/release/heartwood

# A run with a Heartwood relay (every run but r, t and w0) tests this tree's release binary: live
# builds it (and, for a run in Docker, its image) first, and live-check and api-compare build it
# again (nothing to do when the tree is unchanged), so that a run of another build fails their
# check that it is this tree's relay. The mixed runs start at once and share one relay image, so
# their live target builds the binary only: `make relay-image` runs once before them, and
# MIXED_RECIPE checks that the image holds this tree's binary.
relay-of-run = $(if $(filter-out r t w0 suites,$(RUN)),$(1))
live-prerequisite = $(if $(is-observer),build relay-image,$(if $(filter m f $(FORGING_RUNS),$(RUN)),relay-binary,$(if $(is-mixed),$(call relay-of-run,relay-binary),$(call relay-of-run,relay-image))))

# The planned stop height of each forging run, scenario suite and the observer run: 2 rounds
# (106), the lifecycle suite and the observer run 3 (159: a temporary resignation's revoke is
# valid no earlier than 107 blocks after it), the faulted mixed runs and the churn run 5 (265,
# every fault or churn event in one run). A run never passes its planned height or round 5, and
# never starts within 40 minutes of 00:00 UTC, when the nodes' logs rotate; the recipes refuse the
# same.
planned-mixed-short := 106
planned-mixed := 265
planned-mixed-split := 265
planned-churn := 265
planned-core := 106
planned-transactions := 106
planned-lifecycle := 159
planned-network := 106
planned-network-split := 106
planned-observer := 159
STOP_HEIGHT ?=
define live-guard
@planned='$(1)'; stop='$(STOP_HEIGHT)'; seed='$(SEED)'; \
	if [ -z "$$planned" ]; then echo "$@: no planned stop height for $(2)" >&2; exit 2; fi; \
	if [ -n "$$stop" ] && ! { [ "$$stop" -ge 1 ] && [ "$$stop" -le "$$planned" ] && [ "$$stop" -le 265 ]; } 2>/dev/null; then \
	    echo "$@: STOP_HEIGHT=$$stop is not a height from 1 to $(2)'s planned stop height $$planned (round 5 ends at 265)" >&2; exit 2; \
	fi; \
	case "$$seed" in ''|*..*|*[!A-Za-z0-9._-]*) \
	    echo "$@: SEED=$$seed is not a name of letters, digits, '.', '_' and '-' (it names the run's directory)" >&2; exit 2 ;; \
	esac; \
	now=$$(( 10#$$(date -u +%H) * 60 + 10#$$(date -u +%M) )); \
	if [ $$now -ge 1400 ] || [ $$now -lt 40 ]; then \
	    echo "$@: $$(date -u +%H:%M) UTC is within 40 minutes of 00:00 UTC, when the nodes' logs rotate" >&2; exit 2; \
	fi
endef

# The observer run's guard: the stop height its recipe reads, OBSERVER_ENV's STOP_HEIGHT (env sets
# it over any other), must be set and at most the run's planned 159 (3 rounds), and the run never
# starts within 40 minutes of 00:00 UTC.
define observer-guard
@planned='$(planned-observer)'; stop=''; \
	for word in $(OBSERVER_ENV); do case "$$word" in STOP_HEIGHT=*) stop=$${word#STOP_HEIGHT=} ;; esac; done; \
	if ! { [ -n "$$stop" ] && [ "$$stop" -ge 1 ] && [ "$$stop" -le "$$planned" ]; } 2>/dev/null; then \
	    echo "$@: OBSERVER_ENV's STOP_HEIGHT ($${stop:-not set}) is not a height from 1 to the observer run's planned stop height $$planned" >&2; exit 2; \
	fi; \
	now=$$(( 10#$$(date -u +%H) * 60 + 10#$$(date -u +%M) )); \
	if [ $$now -ge 1400 ] || [ $$now -lt 40 ]; then \
	    echo "$@: $$(date -u +%H:%M) UTC is within 40 minutes of 00:00 UTC, when the nodes' logs rotate" >&2; exit 2; \
	fi
endef

# A forging run's recipe, run once; when it fails after its network started (a run.json the
# attempt wrote) and GATE_RECORDS names the records, the run's live check records it, failed: a
# failed run is a failing record, which only an explained repeat of the same run supersedes.
define forging-live
stamp=$$(mktemp) || exit 2; status=0; \
	STOP_HEIGHT=$(or $(STOP_HEIGHT),$(planned-$(RUN))) $(recipe-of-run) $(RUN) '$(SEED)' $(run-dir) $(CURDIR) || status=$$?; \
	if [ "$$status" != 0 ] && [ -n '$(GATE_RECORDS)' ] && [ '$(run-dir)/run.json' -nt "$$stamp" ]; then \
	    echo "$@: the run $(RUN) $(SEED) failed after its network started (exit $$status): its live check records it" >&2; \
	    $(MAKE) --no-print-directory live-check RUN='$(RUN)' SEED='$(SEED)' || true; \
	fi; \
	rm -f "$$stamp"; exit $$status
endef

live: $(live-prerequisite) ## one live run of at most 5 rounds on a devnet (RUN=r|h|m1|m2 with LIVE_RECIPE, t|m|f with DEVNET_RECIPE, w0|w|p|s with MIXED_RECIPE, observer with OBSERVER_RECIPE and OBSERVER_ENV, mixed-short|mixed|mixed-split|churn|core with SEED)
	$(need-run)
	$(need-live)
	$(need-observer)
	$(need-seed)
	$(if $(is-forging),$(call live-guard,$(planned-$(RUN)),run $(RUN)))
	$(if $(is-observer),$(observer-guard))
	$(if $(is-forging),$(forging-live),$(if $(is-observer),env $(OBSERVER_ENV) $(recipe-of-run) h,$(recipe-of-run) $(RUN)) $(CURDIR))

# A mixed run's check reads the oracle's image (its rollback's prediction), and its baseline run
# from --compare, not from COMPARE in difftest's environment. The baseline of runs w, p and s is
# w0 unless COMPARE names it.
mixed-compare = $(if $(COMPARE),$(COMPARE),$(if $(filter-out w0,$(is-mixed)),w0))
mixed-spread = $(if $(and $(is-mixed),$(mixed-compare)),$(foreach d,$(MIXED_SPREAD),--spread $(d)))
# The suites' check compares each suite's reference and Heartwood runs of a seed
# (FORGING_RESULTS/suites/SEED/SUITE-IMPL), every suite or SUITE alone, and judges each run's chain
# against the reference through the oracle's IMAGE (its corpora under CORPUS).
live-check: build $(call relay-of-run,relay-binary) ## the comparisons of a live run (RUN, LIVE_RESULTS, MIXED_RESULTS, OBSERVER_RESULTS or FORGING_RESULTS with SEED; COMPARE, for w, p and s w0 by default; RUN=suites with SEED and SUITE)
	$(need-run)
	$(if $(filter suites,$(RUN)),,$(need-results))
	$(need-seed)
	$(if $(or $(is-mixed),$(is-forging),$(filter suites,$(RUN))),$(need-image))
	$(TOOLCHAIN) && if [ '$(RUN)' = suites ]; then \
	    [ -n '$(SEED)' ] && [ -n '$(FORGING_RESULTS)' ] || { echo "live-check: set SEED and FORGING_RESULTS for RUN=suites" >&2; exit 2; }; \
	    $(gate) env DIFFTEST_IMAGE='$(IMAGE)' $(DIFFTEST) scenario compare $(FORGING_RESULTS)/suites/$(SEED) \
	        $(if $(SUITE),--suite $(SUITE)) $(STRICT); \
	else \
	    $(gate) $(if $(or $(is-mixed),$(is-forging)),env -u COMPARE DIFFTEST_IMAGE='$(IMAGE)') $(DIFFTEST) live check \
	        $(run-dir) $(if $(and $(is-mixed),$(mixed-compare)),--compare $(results-of-run)/$(mixed-compare)) $(mixed-spread) $(STRICT); \
	fi

# A forging run records the route corpus of each pair it compares (the first in its run
# directory's api/, the others in directories of their own), each named in its run.json by its two
# nodes; PAIR=5,3 judges the pair of node 5 against node 3 alone.
PAIR               ?=
pair-arg = $(if $(PAIR),--pair node$(word 1,$(subst $(comma), ,$(PAIR)))$(comma)node$(word 2,$(subst $(comma), ,$(PAIR))))
comma := ,
api-compare: build $(if $(LEFT),,$(call relay-of-run,relay-binary)) ## judge the API answers a live run recorded (RUN, LIVE_RESULTS, MIXED_RESULTS, OBSERVER_RESULTS, or FORGING_RESULTS with SEED and PAIR=5,3|4,2), or two nodes' (LEFT, RIGHT)
	$(need-seed)
	$(TOOLCHAIN) && if [ -n '$(LEFT)' ] && [ -n '$(RIGHT)' ]; then \
	    $(gate) $(DIFFTEST) api compare --left '$(LEFT)' --right '$(RIGHT)' --out $(API_COMPARE_OUT) $(STRICT); \
	else \
	    [ -n '$(RUN)' ] && [ -n '$(results-of-run)' ] || { echo "api-compare: set RUN and $(results-name-of-run), or LEFT and RIGHT" >&2; exit 2; }; \
	    $(if $(is-forging),[ -n '$(PAIR)' ] || { echo "api-compare: set PAIR for RUN=$(RUN) (such as PAIR=5$(comma)3)" >&2; exit 2; };) \
	    $(gate) $(DIFFTEST) api compare --run $(run-dir) $(pair-arg) $(STRICT); \
	fi

p2p-compare: build $(call relay-of-run,relay-binary) ## the reference-client probe's records of a mixed run's two relays (RUN=w0|w|s, MIXED_RESULTS)
	$(need-run)
	$(need-mixed)
	$(need-results)
	$(gate) $(DIFFTEST) p2p compare $(results-of-run)/$(RUN) $(probe-pair) $(STRICT)

await-report: build ## the AwaitBlock report of a mixed run's Heartwood relays (RUN=w|p|s, MIXED_RESULTS)
	$(need-run)
	$(need-mixed)
	$(need-results)
	$(gate) $(DIFFTEST) live await $(results-of-run)/$(RUN) $(STRICT)

# RESOURCE_BASELINE names the resource figures a person accepted after a missed budget (a file
# outside the tree, with the decision's reference): a figure within 25 % of it passes.
RESOURCE_BASELINE ?=
live-resources: build ## the resource report of a forging run's series (RUN=mixed-short|mixed|mixed-split|churn|core, SEED, FORGING_RESULTS; RESOURCE_BASELINE)
	$(need-run)
	$(need-seed)
	$(if $(is-forging),,$(error set RUN to a forging run: $(FORGING_RUNS)))
	$(need-results)
	$(gate) $(DIFFTEST) live resources $(run-dir) $(if $(RESOURCE_BASELINE),--baseline $(RESOURCE_BASELINE)) $(STRICT)
# ---- end of the relay ----

# ---- heartwood-forger and heartwood-cli: the forger, the commands and the devnet ----
# The forger's vector class (V29) is stored beside the wire crate, where the crate tests read it;
# FORGER_VECTORS and WIRE_VECTORS name another vector directory for them. DIRECTION=oracle makes
# forge-replay rebuild a chain Heartwood forged with the reference; otherwise Heartwood rebuilds a
# chain the reference forged.
DIRECTION     ?=
RELEASE_PACKAGES += heartwood-memlock heartwood-keystore
RELEASE_PACKAGES += heartwood-state heartwood-transactions
RELEASE_PACKAGES += heartwood-core heartwood-cli heartwood-p2p heartwood-forger
RELEASE_PACKAGES += heartwood-indexer
SEAMS         += heartwood-forger:difftest heartwood-cli:test-child \
                 heartwood-forger:malicious heartwood-core:malicious \
                 heartwood-p2p:difftest
# The binary's own seams (heartwood-core is a release package above), and the devnet features of the
# crates it builds on.
SEAMS         += heartwood-core:devnet heartwood-core:difftest heartwood-cli:devnet heartwood-p2p:devnet
# The binary's stub node for its command tests (tests/cli_matrix.rs).
SEAMS         += heartwood-core:test-program
# The supervisor's exit hold, which heartwood-core's test-program turns on (tests/cli_matrix.rs).
SEAMS         += heartwood-cli:test-exit-hold
SEAMS         += heartwood-crypto:migration-drill heartwood-state:migration-drill
SEAMS         += heartwood-blockchain:recorder-switch
SEAMS         += heartwood-crypto:list-override heartwood-blockchain:list-override

# The migration drill: the state half and the node half, in process, with the test-only feature that
# makes header version 2 and the milestone key `drill.migration` exist. The feature is a release seam
# (SEAMS above), so a release build never holds it. No devnet, no socket.
.PHONY: migration-drill
migration-drill: ## the migration drill in process: the state half and the node half with the test feature (no devnet, no socket)
	$(TOOLCHAIN) && cargo test --locked -p heartwood-crypto --features migration-drill
	$(TOOLCHAIN) && cargo test --locked -p heartwood-state --features migration-drill
	$(TOOLCHAIN) && cargo test --locked -p heartwood-difftest --features migration-drill --test id_drill

.PHONY: test-memlock test-keystore test-forger test-cli forge-replay

test-memlock: ## heartwood-memlock alone: clippy (warnings are errors) and cargo test
	$(TOOLCHAIN) && cargo clippy -p heartwood-memlock --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-memlock

test-keystore: ## heartwood-keystore alone: clippy (warnings are errors) and cargo test
	$(TOOLCHAIN) && cargo clippy -p heartwood-keystore --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-keystore

# The offline half of `heartwood update` (packages/update): its tests build fake releases in temporary
# directories, signed with a key made in the test, and touch no network.
.PHONY: test-update
test-update: ## heartwood-update alone: clippy (warnings are errors) and cargo test
	$(TOOLCHAIN) && cargo clippy -p heartwood-update --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-update

test-forger: ## heartwood-forger alone, and heartwood-p2p without node: clippy (warnings are errors) and cargo test, without and with features
	$(TOOLCHAIN) && cargo clippy -p heartwood-forger --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-forger --all-targets --all-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-forger
	$(TOOLCHAIN) && cargo test --locked -p heartwood-forger --all-features
	$(TOOLCHAIN) && cargo clippy -p heartwood-p2p --no-default-features --features difftest --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p --no-default-features --features difftest

test-cli: ## heartwood-cli alone: clippy (warnings are errors) and cargo test, with no feature, the default ones and all
	$(TOOLCHAIN) && cargo clippy -p heartwood-cli --all-targets --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-cli --all-targets --no-default-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo clippy -p heartwood-cli --all-targets --all-features --locked -- -D warnings
	$(TOOLCHAIN) && cargo test --locked -p heartwood-cli
	$(TOOLCHAIN) && cargo test --locked -p heartwood-cli --all-features
	$(TOOLCHAIN) && python3 -W error -B tools/test_update_plan.py

# The production workflow runs doc and test-integration in separate jobs. Run the
# guide on the Linux runner with network namespaces, and the independent command
# suites in the integration job. Keep local rustdoc usable without namespaces.
ifeq ($(GITHUB_ACTIONS),true)
doc: ops-doc-check-paths
test-integration: test-cli test-operator
endif

# Exercise the default binary before enabling any command test seams. The default build
# compares every help page with its checked-in text.
.PHONY: test-operator
test-operator: ## operator commands, API contracts and local devnet helpers
	$(TOOLCHAIN) && cargo test --locked -p heartwood-core --test colon --test config_service --test doctor_run_files --test fin4_checkpoint_cmd --test options_doc --test recovery_commands --test top_env --test openapi --test ac_served_chain --test fin39_indexer --test fin38_anchor_hold --test key_command --test help_snapshots
	$(TOOLCHAIN) && cargo test --locked -p heartwood-core --features test-program --test cli_matrix --test update_cmd
	$(TOOLCHAIN) && cargo test --locked -p heartwood-api --lib --test chain_routes
	$(TOOLCHAIN) && cargo test --locked -p heartwood-indexer --test routes --test options_fees_routes --test network_routes --test schema_version
	$(TOOLCHAIN) && cargo test --locked -p heartwood-blockchain --test rollback_entry_points --test finality_anchor -p heartwood-database --test reader --test restart
	$(TOOLCHAIN) && cargo test --locked -p heartwood-core --lib app::loopback::indexer::
	$(TOOLCHAIN) && cargo test --locked -p heartwood-txgen --lib --test edges
	python3 -W error -B tools/fin_indexer_test.py

forge-replay: build ## the forge replay of CORPUS/NAME (TO=H); DIRECTION=oracle has the reference rebuild a chain Heartwood forged
	$(need-name)
	$(if $(filter oracle,$(DIRECTION)),$(need-image))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) run l2 $(CORPUS)/$(NAME) --forge $(if $(TO),--to $(TO)) \
	    $(if $(filter oracle,$(DIRECTION)),--oracle $(ORACLE_ARGS)) $(STRICT)
# ---- end of heartwood-forger and heartwood-cli ----

# ---- the peer-to-peer server, the node's wiring and the forging devnet ----
# The binary's tests start relays, forgers and supervisors as processes; the
# devnet smoke test (marked `devnet`) runs a 1-node devnet for 20 blocks, then a 5-node one for a
# round, and a 3-node one halted past its freshness limit restarts with `start all --forger`, on
# the loopback addresses of DEVNET_PREFIX.
DEVNET_PREFIX ?= 127.10.0

.PHONY: binary-tests devnet-smoke devnet-halted-by-slot devnet-next-step frozen-audit

# The node binary's known gaps (tools/test-integration.sh): five ignored tests whose setup does not
# exist yet, which binary-tests leaves out.
BINARY_TEST_GAPS := a_relay_imports_the_corpus_from_a_mock_peer_and_serves_its_tip \
                    a_relay_whose_api_cannot_listen_stops_with_an_error \
                    a_relay_starts_when_its_temp_directory_cannot_be_made \
                    a_relay_serves_without_the_key_file_and_with_one_it_cannot_read_and_is_alone \
                    a_forger_forges_through_its_relays_server_and_both_stop_on_sigint

binary-tests: build ## the heartwood binary's tests, the slow ones too, but for its known gaps
	$(TOOLCHAIN) && $(gate) cargo test --locked -p heartwood-core --all-features --tests -- --include-ignored \
	    $(foreach test,$(BINARY_TEST_GAPS),--skip $(test)) --skip $(HALTED_BY_SLOT) --skip $(NEXT_STEP_PEERS)

devnet-smoke: build ## a forging devnet of this tree's binary: 1 node for 20 blocks, then 5 nodes for a round, then a halted network's restart
	$(TOOLCHAIN) && HEARTWOOD_DEVNET_PREFIX=$(DEVNET_PREFIX) cargo test --locked -p heartwood-core --all-features \
	    --test devnet_smoke --test halted_restart -- --ignored --skip $(HALTED_BY_SLOT)

# The restarts of a network by slot that stood still for over two rounds (tests/halted_restart.rs): about
# twenty minutes each, so binary-tests and devnet-smoke leave them out.
HALTED_BY_SLOT := over_two_rounds
devnet-halted-by-slot: build ## a devnet by slot halted for over two rounds: all stopped and started, and only its forgers
	$(TOOLCHAIN) && HEARTWOOD_DEVNET_PREFIX=$(DEVNET_PREFIX) cargo test --locked -p heartwood-core --all-features \
	    --test halted_restart -- --ignored $(HALTED_BY_SLOT)

# A node whose release knows only the first of two scheduled protocol steps, started while its peers
# are past that step, syncs from them (tests/next_step_peers.rs): about twelve minutes, so binary-tests
# leaves it out.
NEXT_STEP_PEERS := a_node_that_knows_only_the_first_of_two_steps_syncs_from_peers_past_it
devnet-next-step: build ## a node that knows only the first of two protocol steps syncs from four peers past it
	$(TOOLCHAIN) && HEARTWOOD_DEVNET_PREFIX=$(DEVNET_PREFIX) cargo test --locked -p heartwood-core --all-features \
	    --test next_step_peers -- --ignored

# The byte audit of a frozen devnet relay that serves (a two-node devnet of this tree's binary built with
# `devnet`, and the transaction generator): the chain store is byte-identical and every other file it
# writes is named. On the loopback addresses of FROZEN_AUDIT_PREFIX.
FROZEN_AUDIT_PREFIX ?= 127.19.31
frozen-audit: ## the byte audit of a frozen devnet relay: its store unchanged while it serves, every file it writes named
	$(TOOLCHAIN) && cargo build --locked -p heartwood-txgen && HEARTWOOD_DEVNET_PREFIX=$(FROZEN_AUDIT_PREFIX) \
	    cargo test --locked -p heartwood-core --features devnet --test devnet_frozen_audit -- --ignored --nocapture
# ---- end of the peer-to-peer server, the node's wiring and the forging devnet ----

# ---- the API's listings: the lockstep producer and the query fuzz target ----
# lockstep makes a chain forged by Heartwood's forger from SEED and the genesis profile PROFILE as
# the recipe RECIPE says, with the reference (ORACLE_ARGS) building every transaction and applying
# every block beside it, into the corpus CORPUS/NAME. A chain has ROUNDS rounds: 5 at most, more
# only with LONG=1 (and 50 at most).
SEED          ?=
PROFILE       ?=
RECIPE        ?=
ROUNDS        ?= 5
LONG          ?=
.PHONY: lockstep

lockstep: build ## a lockstep chain CORPUS/NAME from SEED, PROFILE and RECIPE, ROUNDS rounds (5; more only with LONG=1)
	$(need-name)
	$(need-image)
	$(if $(SEED),,$(error set SEED, the chain's seed))
	$(if $(PROFILE),,$(error set PROFILE, the genesis profile))
	$(if $(RECIPE),,$(error set RECIPE, the recipe file))
	@if [ '$(ROUNDS)' -gt 5 ] 2>/dev/null && [ -z '$(LONG)' ]; then \
	    echo "lockstep: ROUNDS=$(ROUNDS) is a long chain; set LONG=1 for more than 5 rounds" >&2; exit 2; \
	fi
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) lockstep make --seed '$(SEED)' --profile '$(PROFILE)' --rounds $(ROUNDS) \
	    --recipe '$(RECIPE)' --out $(CORPUS)/$(NAME) $(if $(LONG),--long) $(ORACLE_ARGS)

# ---- end of the API's listings ----

# ---- the scenarios, the suites and the baseline record ----
# scenario runs the scenario files (SCENARIO, a file or a directory; every scenario of
# SCENARIOS by default) at LEVEL (l2, l3 or l4) through the runner's BACKEND (lockstep for l2,
# heartwood for a devnet of this tree, external for the tooling's backend, DIFFTEST_SCENARIO_BACKEND
# in local.mk), with the oracle of ORACLE_ARGS compiling their transactions; a level the backend
# cannot run is named in its record as left to a live run. At l3 and l4 the runner drives the
# devnet in DEVNET_ROOT, which must already run (the suites recipe starts its own): the target
# refuses those levels without it, and within 40 minutes of 00:00 UTC.
# suites runs one scenario suite (SUITE: transactions, lifecycle, network or network-split) on one
# implementation (IMPL: reference, on the tooling's Docker devnet; heartwood, on a devnet of this
# tree in mode B) with the network seed SEED, by SUITES_RECIPE, into FORGING_RESULTS/suites/SEED/
# SUITE-IMPL; `live-check RUN=suites SEED=...` compares the two implementations' runs.
# l1-long runs L1_PROPERTY (one property) L1_CASES cases for each seed of L1_SEEDS (such as 1-7, or
# a list) and fuzz-long runs every target of FUZZ_TARGETS for FUZZ_SECONDS with FUZZ_FORK jobs, each
# run a gate record and a ledger entry. ledger-merge adds another machine's records (FROM, a
# directory, and MACHINE, its name) to the ledger; gate-baseline prints the baseline record's table
# from the records, the ledger and the criteria file (PART, one part of it, or all).
ID_LIVE_SCENARIOS  := $(if $(filter command line environment,$(origin SCENARIOS)),$(SCENARIOS))
SCENARIOS          := tools/difftest/scenarios
SCENARIO           ?=
DEVNET_ROOT        ?=
LEVEL              ?= l2
BACKEND            ?= $(if $(filter l2,$(LEVEL)),lockstep,heartwood)
DIFFTEST_SCENARIO_BACKEND ?=
SUITES_RECIPE      ?=
MIXED_FORGING_RECIPE ?=
CHURN_RECIPE       ?=
CORE_RECIPE        ?=
FORGING_RESULTS    ?=
SUITE              ?=
IMPL               ?=
SUITES             := transactions lifecycle network network-split
IMPLS              := reference heartwood
L1_SEEDS           ?=
FUZZ_TARGETS       ?=
FROM               ?=
MACHINE            ?=
PART               ?=
suite-dir = $(FORGING_RESULTS)/suites/$(SEED)/$(SUITE)-$(IMPL)
# The seeds of L1_SEEDS: a range A-B (A no greater than B) or a list of numbers.
l1-seeds = $(if $(findstring -,$(L1_SEEDS)),$$(seq $(word 1,$(subst -, ,$(L1_SEEDS))) $(word 2,$(subst -, ,$(L1_SEEDS)))),$(subst $(comma), ,$(L1_SEEDS)))

scenario: build ## the scenarios at LEVEL through the runner's BACKEND (SCENARIO, LEVEL, BACKEND, DEVNET_ROOT at l3 and l4; ORACLE_ARGS compiles)
	$(need-image)
	$(if $(filter external,$(BACKEND)),$(if $(DIFFTEST_SCENARIO_BACKEND),,$(error set DIFFTEST_SCENARIO_BACKEND, the tooling's scenario backend, in local.mk)))
	$(if $(filter-out lockstep,$(BACKEND)),$(if $(DEVNET_ROOT),,$(error set DEVNET_ROOT, the running devnet the $(BACKEND) backend drives at LEVEL=$(LEVEL))))
	@if [ '$(BACKEND)' != lockstep ]; then \
	    now=$$(( 10#$$(date -u +%H) * 60 + 10#$$(date -u +%M) )); \
	    if [ $$now -ge 1400 ] || [ $$now -lt 40 ]; then \
	        echo "scenario: $$(date -u +%H:%M) UTC is within 40 minutes of 00:00 UTC, when the nodes' logs rotate" >&2; exit 2; \
	    fi; \
	fi
	$(TOOLCHAIN) && DIFFTEST_SCENARIO_BACKEND='$(DIFFTEST_SCENARIO_BACKEND)' $(gate) $(DIFFTEST) scenario run \
	    --backend $(BACKEND) --level $(LEVEL) $(if $(DEVNET_ROOT),--devnet-root $(DEVNET_ROOT)) \
	    $(or $(SCENARIO),$(SCENARIOS)) $(STRICT) $(ORACLE_ARGS)

suites: build relay-binary ## one scenario suite on one implementation (SUITE, IMPL=reference|heartwood, SEED; SUITES_RECIPE)
	$(if $(filter $(SUITES),$(SUITE)),,$(error set SUITE to one of $(SUITES)))
	$(if $(filter $(IMPLS),$(IMPL)),,$(error set IMPL to one of $(IMPLS)))
	$(if $(SEED),,$(error set SEED, the suite run's network seed))
	$(if $(SUITES_RECIPE),,$(error set SUITES_RECIPE, the devnet tooling's suites recipe, in local.mk))
	$(if $(FORGING_RESULTS),,$(error set FORGING_RESULTS, the forging runs' directory, in local.mk))
	$(call live-guard,$(planned-$(SUITE)),suite $(SUITE))
	STOP_HEIGHT=$(or $(STOP_HEIGHT),$(planned-$(SUITE))) DIFFTEST_SCENARIO_BACKEND='$(DIFFTEST_SCENARIO_BACKEND)' \
	    $(gate) $(SUITES_RECIPE) $(SUITE) $(IMPL) '$(SEED)' $(suite-dir) $(CURDIR)

l1-long: build ## one L1 property over many seeds, each a gate record and a ledger entry (L1_PROPERTY, L1_CASES, L1_SEEDS)
	$(need-image)
	$(if $(filter-out ,$(word 2,$(subst $(comma), ,$(L1_PROPERTY)))),$(error set L1_PROPERTY to one property))
	$(if $(L1_PROPERTY),,$(error set L1_PROPERTY, the property))
	$(if $(L1_SEEDS),,$(error set L1_SEEDS, the seeds: A-B or a list))
	$(need-records)
	$(need-ledger)
	@case '$(L1_SEEDS)' in \
	    *-*-*|-*|*-) echo "l1-long: L1_SEEDS=$(L1_SEEDS) is not a range A-B or a list" >&2; exit 2 ;; \
	    *-*) a='$(word 1,$(subst -, ,$(L1_SEEDS)))'; b='$(word 2,$(subst -, ,$(L1_SEEDS)))'; \
	         if ! [ "$$a" -le "$$b" ] 2>/dev/null; then echo "l1-long: L1_SEEDS=$(L1_SEEDS): $$a is not a number at most $$b" >&2; exit 2; fi ;; \
	    *) for seed in $(subst $(comma), ,$(L1_SEEDS)); do [ "$$seed" -ge 0 ] 2>/dev/null || \
	         { echo "l1-long: L1_SEEDS=$(L1_SEEDS): $$seed is not a number" >&2; exit 2; }; done ;; \
	esac
	@$(TOOLCHAIN) && fail=0; seeds=0; for seed in $(l1-seeds); do seeds=$$((seeds + 1)); \
	    GATE_LEDGER="kind=property id=$(L1_PROPERTY) cases=$(L1_CASES) seed=$$seed" \
	    $(MAKE) --no-print-directory l1 L1_PROPERTY=$(L1_PROPERTY) L1_CASES=$(L1_CASES) L1_SEED=$$seed || fail=1; \
	done; [ "$$seeds" -gt 0 ] || { echo "l1-long: L1_SEEDS=$(L1_SEEDS) names no seed" >&2; exit 2; }; exit $$fail

fuzz-long: build ## every target of FUZZ_TARGETS for FUZZ_SECONDS with FUZZ_FORK jobs, each a gate record and a ledger entry
	$(if $(FUZZ_TARGETS),,$(error set FUZZ_TARGETS, targets of fuzz/fuzz_targets))
	$(need-records)
	$(need-ledger)
	$(need-fork)
	$(TOOLCHAIN) && for target in $(FUZZ_TARGETS); do cargo +nightly fuzz build $$target || exit 1; done
	@$(TOOLCHAIN) && mkdir -p target/fuzz-long && fail=0; for target in $(FUZZ_TARGETS); do \
	    mkdir -p $(FUZZ_CORPUS)/$$target; log=target/fuzz-long/$$target.log; \
	    export GATE_LEDGER="kind=target id=$$target seconds=$(FUZZ_SECONDS) forks=$(FUZZ_FORK)"; \
	    echo "fuzz-long: $$target for $(FUZZ_SECONDS) s, $(FUZZ_FORK) jobs; log in $$log"; \
	    $(gate) tools/fuzz-run.sh $$log cargo +nightly fuzz run $$target -- $(WIRE_LIBFUZZER) || fail=1; \
	done; exit $$fail

# The transaction and block decoders, which the fuzz gate of the formats runs together: fuzz-long
# over exactly these two targets (the earlier targets of the version 4 transactions, the witness
# section and the proof bodies are now read by tx_decode and block_decode).
PQ2_FUZZ           := tx_decode block_decode

fuzz-pq2: build ## the transaction and block decoder targets (PQ2_FUZZ), FUZZ_SECONDS each, as fuzz-long
	$(MAKE) --no-print-directory -o build fuzz-long FUZZ_TARGETS="$(PQ2_FUZZ)"

ledger-merge: build ## another machine's gate records (FROM) into the ledger, as MACHINE's
	$(need-ledger)
	$(if $(FROM),,$(error set FROM, the directory of the other machine's records))
	$(if $(MACHINE),,$(error set MACHINE, the other machine's name))
	$(DIFFTEST) gate ledger merge --from '$(FROM)' --machine '$(MACHINE)' --ledger '$(LEDGER_DIR)'

# The targets whose recipe is not one command (a composite target such as check, or several
# commands) run whole through the recorder, one gate record per target named by it, GATED left out
# of its variables (make keeps a value with spaces as escaped words). The inner make is named
# through GATED_MAKE, so that `make -n gated` prints the commands and records nothing.
GATED ?=
GATED_MAKE = $(MAKE)
# The targets whose recipe writes its own record: run through gated, one run would be two records.
GATE_SELF_RECORDING := l1 corpus-judge l2 l2-synthetic l2-restart rollback-replay crash-test \
                       l2-processor live-check api-compare p2p-compare await-report live-resources \
                       forge-replay binary-tests lockstep scenario \
                       suites deny l1-long fuzz-long lockstep-batch l2-batch \
                       ops-doc-check
gated: build ## each target of GATED run through the recorder, a gate record named by it per target (GATED)
	$(if $(GATED),,$(error set GATED, the targets to run through the recorder))
	$(if $(filter $(GATE_SELF_RECORDING),$(GATED)),$(error $(filter $(GATE_SELF_RECORDING),$(GATED)) write their own records; run them without gated))
	$(need-records)
	@fail=0; $(foreach t,$(GATED),$(call gate-for,'$(t)',$(t)) $(GATED_MAKE) --no-print-directory $(t) || fail=1;) exit $$fail

gate-baseline: build ## the baseline record's table from the gate records, the ledger and the criteria file (PART; FINAL=1 for the final reading, where missing evidence fails its row)
	$(need-records)
	$(need-ledger)
	$(need-criteria)
	$(DIFFTEST) gate baseline --criteria '$(BASELINE_CRITERIA)' --records '$(GATE_RECORDS)' --ledger '$(LEDGER_DIR)' \
	    $(if $(PART),--part $(PART)) $(if $(FINAL),--final) $(STRICT)
# ---- end of the scenarios, the suites and the baseline record ----

# ---- the lockstep batch and the operator guide ----
# lockstep-batch makes COUNT lockstep chains of ROUNDS rounds (5 at most; more only with LONG=1,
# the long chains, and 50 at most), BATCH_JOBS at once (the machine's parallelism when empty), each
# with a recipe drawn from SEED and the genesis profile PROFILE (devnet when empty), into CORPUS as
# batch-SEED-1 to batch-SEED-COUNT, listed in CORPUS/batch-SEED.json: one gate record per batch.
# PQ_LADDER, a round start after the first (54 or 107 on the devnet profile), makes the chains of
# lockstep-batch cross the activation of transaction version 4 and block version 1 (at least two
# rounds after it).
# l2-batch judges and replays every chain of the batches in CORPUS (BATCH, seeds separated by
# commas; every batch file when empty), with the reference of ORACLE_ARGS: one gate record.
# ops-doc-check runs the operator guide's Linux command blocks (OPS_GUIDE) as written, with this
# tree's release binary built without the harness's feature into a target directory of its own
# (OPS_DOC_TARGET, so that it never replaces target/release/heartwood, the relay the live runs
# execute), in a scratch data root under OPS_DOC_ROOT (outside target/, which CI caches without the
# run's marker file), its devnets on the loopback block
# OPS_DOC_PREFIX (the first three octets; when it is not given, HEARTWOOD_DEVNET_PREFIX from the
# environment, and the two given apart are refused before the build); it refuses to start within
# 40 minutes of 00:00 UTC,
# when the nodes' logs rotate. The check prints the binary's SHA-256 and features.
COUNT         ?=
PQ_LADDER     ?=
# MIX (ac-1 to ac-4) makes the chains of the asset mix of that milestone instead (the generator of
# l2-batch-ac, the chains written as stored chains CORPUS/batch-SEED-1 to batch-SEED-COUNT, five
# rounds, no reference image; PROFILE, PQ_LADDER, BATCH_JOBS and LONG do not apply to it).
MIX           ?=
BATCH         ?=
BATCH_JOBS    ?=
OPS_GUIDE     ?= docs/operating.md
OPS_DOC_PREFIX ?= $(or $(HEARTWOOD_DEVNET_PREFIX),127.49.0)
OPS_DOC_ROOT  ?= .ops-doc-check
OPS_DOC_TARGET ?= target/plain

.PHONY: lockstep-batch l2-batch ops-doc-check

lockstep-batch: build ## COUNT lockstep chains of ROUNDS rounds from SEED, BATCH_JOBS at once (5 rounds; more only with LONG=1, 50 at most); MIX=ac-n: the asset mix of the milestone
	$(if $(MIX),,$(need-image))
	$(if $(COUNT),,$(error set COUNT, the number of chains))
	$(if $(SEED),,$(error set SEED, the batch's seed))
	@if ! [ '$(ROUNDS)' -ge 1 ] 2>/dev/null || [ '$(ROUNDS)' -gt 50 ]; then \
	    echo "lockstep-batch: ROUNDS=$(ROUNDS) is not a number of rounds from 1 to 50" >&2; exit 2; \
	fi; \
	if [ '$(ROUNDS)' -gt 5 ] && [ -z '$(LONG)' ]; then \
	    echo "lockstep-batch: ROUNDS=$(ROUNDS) makes long chains; set LONG=1 for more than 5 rounds" >&2; exit 2; \
	fi
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) lockstep batch --count '$(COUNT)' --rounds $(ROUNDS) --seed '$(SEED)' \
	    $(if $(LONG),--long) $(if $(PROFILE),--profile '$(PROFILE)') --out $(CORPUS) \
	    $(if $(BATCH_JOBS),--jobs '$(BATCH_JOBS)') $(if $(PQ_LADDER),--pq-ladder '$(PQ_LADDER)') \
	    $(if $(MIX),--mix '$(MIX)',$(ORACLE_ARGS))

l2-batch: build ## judge and replay every chain of the lockstep batches in CORPUS (BATCH: seeds, every batch when empty)
	$(need-image)
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) run l2-batch $(CORPUS) \
	    $(foreach batch,$(subst $(comma), ,$(BATCH)),--batch '$(batch)') $(STRICT) $(ORACLE_ARGS)

.PHONY: ops-doc-check-paths
ops-doc-check-paths: ops-doc-check ## exercise the same guide under a scratch path with spaces (the same OPS_DOC_PREFIX or HEARTWOOD_DEVNET_PREFIX)
	$(MAKE) ops-doc-check OPS_DOC_ROOT='$(OPS_DOC_ROOT) with spaces'

ops-doc-check: ## the operator guide's Linux command blocks run as written (OPS_GUIDE, OPS_DOC_ROOT, OPS_DOC_PREFIX or else HEARTWOOD_DEVNET_PREFIX)
	$(if $(and $(HEARTWOOD_DEVNET_PREFIX),$(filter-out $(HEARTWOOD_DEVNET_PREFIX),$(OPS_DOC_PREFIX))),$(error ops-doc-check: HEARTWOOD_DEVNET_PREFIX=$(HEARTWOOD_DEVNET_PREFIX) is not OPS_DOC_PREFIX=$(OPS_DOC_PREFIX): the guide's devnets take OPS_DOC_PREFIX; give one of them, or both alike))
	@now=$$(( 10#$$(date -u +%H) * 60 + 10#$$(date -u +%M) )); \
	if [ $$now -ge 1400 ] || [ $$now -lt 40 ]; then \
	    echo "ops-doc-check: $$(date -u +%H:%M) UTC is within 40 minutes of 00:00 UTC, when the nodes' logs rotate" >&2; exit 2; \
	fi
	$(TOOLCHAIN) && CARGO_TARGET_DIR='$(abspath $(OPS_DOC_TARGET))' cargo build --release --locked -p heartwood-core
	$(TOOLCHAIN) && HEARTWOOD_DEVNET_PREFIX='$(OPS_DOC_PREFIX)' OPS_DOC_BINARY='$(abspath $(OPS_DOC_TARGET))/release/heartwood' \
	    OPS_DOC_ROOT='$(OPS_DOC_ROOT)' $(gate) tools/ops-doc-check.sh '$(OPS_GUIDE)'
# ---- end of the lockstep batch and the operator guide ----

# ---- Hardening and stress test tools ----
.PHONY: harden-run harden-suite harden-gate harden-logs-check \
        bench produce long-replay load-chain malicious-binary fuzz replay

HARDEN_RESULTS    ?=
HARDEN_CRITERIA   ?=
HARDEN_RECORDS    ?=
HARDEN_TOPOLOGY   ?=
HARDEN_FAULTS     ?=
# The signed-transfer generator a load step drives (tools/txload.js beside HARDEN_TOPOLOGY's scripts/
# when empty).
HARDEN_TXLOAD     ?=
LOAD_CHAIN_RECIPE ?=
BENCH_RESULTS     ?=
CHAINS            ?=
LIBFAKETIME       ?=
# The malicious test binary's own target directory (never target/release).
MALICIOUS_TARGET  ?= target/malicious
# Scenario files and topology inputs.
TOPOLOGY          ?= mixed-3-2
RUN_BLOCK         ?=
ATTACKER_BLOCK    ?=
V6_BLOCK          ?=
HOSTS             ?=
# The benchmark harness inputs.
BENCH             ?=
HOST              ?=
RUNS              ?= 1
BENCH_BINARY      ?=
BENCH_IMPL        ?= heartwood
# The producer and loader inputs. TRIAL=1 asks for a trial of USE=long-sync at BLOCKS blocks (and
# WALLETS wallets), written to CHAINS/long-sync-trial-BLOCKS; long-replay and load-chain take a trial
# chain only with TRIAL=1.
USE               ?=
CHAIN             ?=
TRIAL             ?=
# Suite inputs.
FAMILY            ?=

harden-run: build ## one HARDEN scenario (SCENARIO=<file name>, SEED, HARDEN_RESULTS/TOPOLOGY/FAULTS and the address blocks from local.mk or the environment)
	$(if $(SCENARIO),,$(error set SCENARIO, a scenario file name under $(SCENARIOS)/harden))
	$(if $(HARDEN_RESULTS),,$(error set HARDEN_RESULTS, the results root, in local.mk or the environment))
	$(if $(HARDEN_TOPOLOGY),,$(error set HARDEN_TOPOLOGY, the topology script, in local.mk or the environment))
	$(if $(HARDEN_FAULTS),,$(error set HARDEN_FAULTS, the faults script, in local.mk or the environment))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) harden run $(SCENARIOS)/harden/$(SCENARIO).json --seed $(or $(SEED),1) \
	  --results $(HARDEN_RESULTS) --topology-script $(HARDEN_TOPOLOGY) --faults-script $(HARDEN_FAULTS) \
	  $(if $(HARDEN_RUN_BLOCK),--run-block $(HARDEN_RUN_BLOCK)) \
	  $(if $(HARDEN_V6_BLOCK),--v6-block $(HARDEN_V6_BLOCK)) \
	  $(if $(HARDEN_HW_BINARY),--heartwood-binary $(HARDEN_HW_BINARY)) $(if $(HARDEN_MALICIOUS_BINARY),--malicious-binary $(HARDEN_MALICIOUS_BINARY)) \
	  $(if $(HARDEN_TXLOAD),--txload $(HARDEN_TXLOAD)) $(STRICT)

harden-suite: build ## one HARDEN family (FAMILY=<name>, SEEDS=1|3 [HOSTS=servers])
	$(if $(FAMILY),,$(error set FAMILY, a test family: transactions, forging, blocks, network, api, operator, drills or load))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) harden suite $(FAMILY) --seeds $(or $(SEEDS),1) $(if $(HOSTS),--hosts $(HOSTS)) $(STRICT)

harden-gate: build ## the checklist's verdict table (HARDEN_CRITERIA, HARDEN_RESULTS; SCOPE to count a named milestone scope's rows, ROWS to count a row list under the whole checklist's rules, SEEDS to judge the declared seeds among 1..=N, CARRY (with SCOPE only) to carry named unevaluated checks; a reading that judges no row exits 2)
	$(if $(HARDEN_CRITERIA),,$(error set HARDEN_CRITERIA, the criteria file, in local.mk))
	$(if $(HARDEN_RESULTS),,$(error set HARDEN_RESULTS, the results root, in local.mk))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) gate harden --criteria $(HARDEN_CRITERIA) --results $(HARDEN_RESULTS) $(if $(FAMILY),--family $(FAMILY)) $(if $(ROWS),--rows $(ROWS)) $(if $(SCOPE),--scope $(SCOPE)) $(if $(SEEDS),--seeds $(SEEDS)) $(if $(CARRY),--carry $(CARRY)) $(STRICT)

harden-logs-check: build ## the log readers against forged markers inside outside text
	$(TOOLCHAIN) && cargo test --locked -p heartwood-difftest scenario::harden::logs:: -- --include-ignored
	$(TOOLCHAIN) && cargo test --locked -p heartwood-difftest --test log_readers -- --include-ignored

bench: build ## a benchmark workload against one implementation (BENCH, HOST, RUNS, BENCH_SESSION [BENCH_BINARY])
	$(if $(BENCH),,$(error set BENCH, a benchmark: pool-admission, block-apply, sync, api-latency or footprint))
	$(if $(HOST),,$(error set HOST, the host the run is recorded under))
	$(if $(BENCH_RESULTS),,$(error set BENCH_RESULTS, the benchmark results root, in local.mk))
	$(if $(BENCH_SESSION),,$(error set BENCH_SESSION, the session plan file the benchmark run needs))
	$(TOOLCHAIN) && BENCH_SESSION='$(BENCH_SESSION)' $(gate) $(DIFFTEST) bench --bench $(BENCH) --impl $(BENCH_IMPL) --host $(HOST) --runs $(RUNS) --out $(BENCH_RESULTS) $(if $(BENCH_BINARY),--node-binary $(BENCH_BINARY))

produce: build ## a produced chain within 5 rounds, or USE=long-fork|long-sync, or USE=long-sync TRIAL=1 BLOCKS=n [WALLETS=w] (CHAINS the archive root)
	$(if $(CHAINS),,$(error set CHAINS, the produced-chains root, in local.mk))
	$(if $(TRIAL),$(if $(BLOCKS),,$(error a trial states its size: set BLOCKS)))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) produce $(if $(USE),--use $(USE),--blocks $(or $(BLOCKS),53))$(if $(TRIAL), --trial$(if $(USE), --blocks $(BLOCKS))$(if $(WALLETS), --wallets $(WALLETS))) --out $(CHAINS)/$(or $(USE),chain)$(if $(TRIAL),-trial-$(BLOCKS)) $(if $(SEED),--seed $(SEED)) $(ORACLE_ARGS)

long-replay: build ## replay a produced chain in one process (CHAIN=<dir>; TRIAL=1 to take a trial chain)
	$(if $(CHAIN),,$(error set CHAIN, a produced chain directory))
	$(TOOLCHAIN) && $(gate) $(DIFFTEST) long-replay --chain $(CHAIN)$(if $(TRIAL), --trial) $(ORACLE_ARGS)

load-chain: build ## load a produced chain into a relay, sync one reference node from it, restore its dump (CHAIN=<dir>; LOAD_CHAIN_RECIPE, HARDEN_RESULTS; TRIAL=1 to take a trial chain)
	$(if $(CHAIN),,$(error set CHAIN, a produced chain directory))
	$(if $(LOAD_CHAIN_RECIPE),,$(error set LOAD_CHAIN_RECIPE, the devnet tooling's loader, in local.mk))
	$(if $(HARDEN_RESULTS),,$(error set HARDEN_RESULTS, the results root, in local.mk))
	$(TOOLCHAIN) && cargo build --release --locked -p heartwood-core && \
	  $(if $(TRIAL),LOAD_CHAIN_TRIAL=1 )DIFFTEST_BINARY=$(abspath $(DIFFTEST)) HEARTWOOD_BINARY=$(CURDIR)/target/release/heartwood $(LOAD_CHAIN_RECIPE) $(CHAIN) $(HARDEN_RESULTS)/load-chain-$(or $(RUN_NAME),run) $(CURDIR)

malicious-binary: ## build heartwood with the malicious feature into its own target directory (the runner starts $(MALICIOUS_TARGET)/heartwood)
	$(TOOLCHAIN) && CARGO_TARGET_DIR='$(abspath $(MALICIOUS_TARGET))' \
	    cargo build --release --locked -p heartwood-core --features malicious
	@commit=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown); \
	    dirty=$$(git status --porcelain 2>/dev/null | head -1); \
	    [ -z "$$dirty" ] || commit=$$commit-dirty; \
	    rm -f '$(abspath $(MALICIOUS_TARGET))/heartwood-'$$commit '$(abspath $(MALICIOUS_TARGET))/heartwood'; \
	    cp '$(abspath $(MALICIOUS_TARGET))/release/heartwood' '$(abspath $(MALICIOUS_TARGET))/heartwood-'$$commit; \
	    cp '$(abspath $(MALICIOUS_TARGET))/release/heartwood' '$(abspath $(MALICIOUS_TARGET))/heartwood'; \
	    echo "malicious-binary: $(MALICIOUS_TARGET)/heartwood (and heartwood-$$commit)"

# The umbrella: fuzz runs fuzz-long over every target of fuzz/fuzz_targets. FUZZ_TARGETS defaults to
# every target found.
# The targets whose decoders are not written yet are left out until they are: they stop at their first
# input. A target is not written yet while a doc line of it begins "Not built yet", which the group that
# writes its decoder removes (tools/check-stubs.sh fails when the line and the body's BUILT constant
# disagree; no target is marked today).
UNBUILT_FUZZ     = $(foreach f,$(wildcard fuzz/fuzz_targets/*.rs),$(if $(shell grep -l '^//! Not built yet' $(f)),$(basename $(notdir $(f)))))
ALL_FUZZ_TARGETS = $(filter-out $(UNBUILT_FUZZ),$(patsubst fuzz/fuzz_targets/%.rs,%,$(wildcard fuzz/fuzz_targets/*.rs)))

fuzz: ## every fuzz target of fuzz/fuzz_targets (fuzz-long), FUZZ_SECONDS each
	$(MAKE) --no-print-directory fuzz-long FUZZ_TARGETS="$(or $(FUZZ_TARGETS),$(ALL_FUZZ_TARGETS))"

# ---- the post-quantum signature scheme (heartwood-primitives' ML-DSA-65) ----
# selftest runs the start-up self-test's tests; mldsa-diff the differential harness over CASES
# cases (tools/mldsa-diff, a workspace of its own); fuzz-mldsa the mldsa_verify fuzz target for
# FUZZ_SECONDS; wasm-check the WebAssembly cross-path check; sdk-check the JavaScript library's;
# check-vendor the vendored copies of the
# verifier's crates.
CASES         ?= 1000000
.PHONY: selftest mldsa-diff fuzz-mldsa wasm-check sdk-check check-vendor check-vendor-test

# The start-up self-test and the panic hook: the primitives' tests of the embedded vector set, then
# the binary's tests in each role in the debug profile, in the release profile (which unwinds for the
# dispatch's guard, with the hook ending the process on every other panic) and, with no test seam,
# the build that ignores the self-test's variables.
selftest: ## the start-up self-test: the primitives' embedded vector tests, debug and release profiles
	$(TOOLCHAIN) && cargo test --locked -p heartwood-primitives --features difftest --test selftest
	$(TOOLCHAIN) && cargo test --locked --release -p heartwood-primitives --features difftest --test selftest

# The differential harness is a workspace of its own with its own lockfile. An input on which the
# authoritative verifier and the cross-check disagree, or on which the authoritative one accepts a
# mutation, is kept in MLDSA_CORPUS in the fuzz target's layout.
MLDSA_CORPUS  ?= $(CURDIR)/target/mldsa-diff-corpus
mldsa-diff: ## the ML-DSA-65 differential harness over CASES cases; crashing inputs in MLDSA_CORPUS
	$(TOOLCHAIN) && cd tools/mldsa-diff && cargo run --release --locked -- --cases $(CASES) --corpus '$(MLDSA_CORPUS)'

# The fuzz target is seeded with the Wycheproof verification vectors, then runs for FUZZ_SECONDS.
fuzz-mldsa: ## the mldsa_verify fuzz target for FUZZ_SECONDS (nightly and cargo-fuzz), seeded from the vectors
	$(TOOLCHAIN) && mkdir -p $(FUZZ_CORPUS)/mldsa_verify && cd tools/mldsa-diff && cargo run --release --locked -- --cases 0 --seeds '$(CURDIR)/$(FUZZ_CORPUS)/mldsa_verify'
	$(TOOLCHAIN) && cargo +nightly fuzz build mldsa_verify
	$(TOOLCHAIN) && cargo +nightly fuzz run mldsa_verify -- $(WIRE_LIBFUZZER)

# The WebAssembly check builds the module for wasm32-unknown-unknown (the C code of the crates it
# links needs clang-16 and llvm-ar-16), turns it into a Node module with wasm-bindgen (the CLI of
# the same version as the crate, 0.2.129, on the PATH or named by WASM_BINDGEN), and has Node run
# the self-test and WASM_CASES seeds in it against the native code: keys and signatures both ways.
WASM_BINDGEN ?= wasm-bindgen
WASM_CASES   ?= 1000
wasm-check: ## the WebAssembly cross-path check of ML-DSA-65: the self-test and WASM_CASES seeds in Node, both ways
	@command -v '$(WASM_BINDGEN)' >/dev/null || { echo "wasm-check: $(WASM_BINDGEN) not found; install wasm-bindgen-cli 0.2.129 or set WASM_BINDGEN" >&2; exit 1; }
	@'$(WASM_BINDGEN)' --version | grep -q ' 0\.2\.129$$' || { echo "wasm-check: $(WASM_BINDGEN) is not version 0.2.129" >&2; exit 1; }
	$(TOOLCHAIN) && cd tools/mldsa-diff/wasm-check && \
	    CC_wasm32_unknown_unknown=clang-16 AR_wasm32_unknown_unknown=llvm-ar-16 \
	    cargo build --release --locked --lib --target wasm32-unknown-unknown && \
	    cargo build --release --locked --bin mldsa-wasm-check && \
	    '$(WASM_BINDGEN)' --target nodejs --out-dir target/node target/wasm32-unknown-unknown/release/mldsa_wasm_check.wasm && \
	    target/release/mldsa-wasm-check target/node $(WASM_CASES)

# The SDK's ML-DSA library (@noble/post-quantum, the exact version in sdk-check/package.json and
# its lockfile) runs the self-test vectors and the Wycheproof signing vectors, and SDK_CASES keys and
# signatures are checked against the native crate both ways. `npm ci` fetches the packages named
# by the lockfile, scripts off, into sdk-check/node_modules (git-ignored); it needs the network once.
SDK_CASES    ?= 1000
sdk-check: ## the JavaScript library against the native ML-DSA-65: the vectors, and SDK_CASES keys and signatures both ways
	@command -v npm >/dev/null || { echo "sdk-check: npm not found" >&2; exit 1; }
	$(TOOLCHAIN) && cd tools/mldsa-diff/sdk-check && npm ci --ignore-scripts --no-audit --no-fund
	$(TOOLCHAIN) && cd tools/mldsa-diff/wasm-check && \
	    cargo run --release --locked --bin mldsa-sdk-check -- ../sdk-check ../../../packages/primitives/vectors $(SDK_CASES)

# check-vendor downloads the twelve published .crate files itself (CHECK_VENDOR_OFFLINE=1 reads
# them from the local registry cache instead) and fails when one cannot be had; check-vendor-test
# plants each defect it is meant to catch in a scratch copy of the repository and expects red. It
# also runs the Makefile's own tests: the prerequisites of a check, and the loopback block of the
# operator guide's check (dry runs).
check-vendor: ## the vendored copies of the verifier's crates against the published ones, the four [patch] blocks, cargo configuration, the pins and the aarch64 setting
	tools/check-vendor.sh

check-vendor-test: ## tests of check-vendor: each planted defect must make it fail for the intended reason
	bash tools/check-prereqs-test.sh
	bash tools/ops-doc-prefix-test.sh
	tools/check-vendor-test.sh

# ---- the ID checks: the specification, its reference, the vectors and the later commands ----
# Offline conformance checks (idref-test, id-vectors-check, id-fuzz). id-check runs the offline checks together.
PYTHON          ?= python3
IDREF_DIR       := tools/idref
ID_VECTORS_DIR  := vectors/id
ID_SPEC_DOCS    := docs/spec/README.md docs/spec/primitives.md docs/spec/transactions.md docs/spec/config.md

# What a placeholder prints. $(1): the work that writes the command.
define id-pending
echo "$@: no implementation yet ($(1)); this command fails until that work is done" >&2; exit 1
endef

.PHONY: idref-test id-vectors id-vectors-check id-check \
        id-fuzz id-lines id-vec id-negative id-clean-check id-props id-model \
        id-explore id-mutants l2-id id-wire-matrix id-wire-interop id-wire-sessions \
        id-wire-loopback id-wire-codec id-devnet-live id-devnet-down id-sync-measure id-conservation-drill \
        genesis-repro api-v2-corpus indexer-check sse-reorg measure-check \
        model-escrow model-escrow-search model-escrow-verify model-escrow-verify-h8 model-escrow-verify-h8b8 model-escrow-mutations \
        model-escrow-progress

idref-test: ## the Python reference's unit tests (BIP-350 vectors, the vectors read back) and the specification's worked examples
	cd $(IDREF_DIR) && $(PYTHON) -B -m unittest discover -s tests -p 'test_*.py'
	cd $(IDREF_DIR) && $(PYTHON) -B examples/spec_examples.py check $(addprefix ../../,$(ID_SPEC_DOCS))

# Signs with tools/sign-fixtures (a build of its own, outside the workspace), so it needs a build
# directory: CARGO_TARGET_DIR (outside the repository) or SIGN_FIXTURES (a built binary).
id-vectors: ## regenerate vectors/id (classes I01 to I20, the fixtures, the manifest) from the specification; needs CARGO_TARGET_DIR or SIGN_FIXTURES
	$(TOOLCHAIN) && $(IDREF_DIR)/make-vectors.sh

id-vectors-check: ## the stored vectors against the generator and the manifest, offline, no signing
	$(IDREF_DIR)/make-vectors.sh check

id-check: idref-test id-vectors-check ## offline conformance checks: idref-test, id-vectors-check

# The fuzz targets of the formats, written with the code they exercise. TARGETS names them by
# the file's name in fuzz/fuzz_targets; one that does not exist, or whose doc line begins "Not built
# yet", stops the run. The run is fuzz-long's, with FUZZ_SECONDS = CPU_HOURS x 3600 / FUZZ_FORK.
# Before it starts, the recorder's preflight checks that the harness binary which writes the
# records exists (under CARGO_TARGET_DIR when that is set), so a long run is never made that
# cannot be recorded.
CPU_HOURS ?= 1
id-fuzz: ## the named fuzz targets of the ID formats (TARGETS=a,b,c) for CPU_HOURS each, as fuzz-long
	@[ -n '$(TARGETS)' ] || { echo "id-fuzz: set TARGETS, a comma-separated list of fuzz/fuzz_targets names" >&2; exit 2; }
	@for t in $(subst $(comma), ,$(TARGETS)); do \
	    f=fuzz/fuzz_targets/$$t.rs; \
	    [ -f "$$f" ] || { echo "id-fuzz: no implementation yet: $$f does not exist (written with the format's decoder)" >&2; exit 1; }; \
	    ! grep -q '^//! Not built yet' "$$f" || { echo "id-fuzz: no implementation yet: $$f is marked \"Not built yet\"" >&2; exit 1; }; \
	done
	@jobs='$(FUZZ_FORK)'; case "$$jobs" in ''|*[!0-9]*|0) echo "id-fuzz: FUZZ_FORK=$(FUZZ_FORK) is not a number of jobs from 1" >&2; exit 2 ;; esac; \
	    case '$(CPU_HOURS)' in ''|*[!0-9]*|0) echo "id-fuzz: CPU_HOURS=$(CPU_HOURS) is not a whole number of hours from 1" >&2; exit 2 ;; esac
	@$(TOOLCHAIN) && GATE_RECORDS='$(GATE_RECORDS)' GATE_TARGET=fuzz-long GATE_DIFFTEST='$(DIFFTEST)' tools/gate-record.sh --preflight
	$(MAKE) --no-print-directory -o build fuzz-long FUZZ_TARGETS='$(subst $(comma), ,$(TARGETS))' FUZZ_SECONDS=$$(( $(CPU_HOURS) * 3600 / $(FUZZ_FORK) ))

id-lines: ## the code lines of every crate against its ceiling, with the sub-parts (tokei)
	tools/check-lines.sh

# The commands after the codecs. GATE names the set of vector operations that run; SUITE the
# negative suites; SEED, CASES, SEQS and the rest are their parameters.
# The runner is tools/difftest (`difftest id-vec`). GATE takes the rows the manifest assigns to that
# gate (G-VEC by default; `all` takes every row) and CLASS=I01,I02 narrows to classes. Like the other
# runners it is strict unless STRICT= is empty: strict also fails when a selected record is only a
# partial pass, has no code yet, or is held back (the condition of a recorded gate), and
# `make id-vec STRICT=` says only whether a record failed (the fast check while the build goes on).
GATE ?= G-VEC
id-vec: ## the operations of the specification vectors that the manifest assigns to GATE=<name> (G-VEC, all), against the production code; CLASS=, STRICT=
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- id-vec --gate '$(GATE)' $(if $(CLASS),--class '$(CLASS)') $(STRICT)

id-negative: ## the negative suites SUITE=n-fmt,n-sig-primitive,n-sig-state (normal negative tests only)
	@$(call id-pending,the negative suites; written with the codecs and the state rules)

id-clean-check: ## the removed names and the classical-signature crates absent from CRATES=primitives,crypto|all (tools/id-clean-allow.txt lists the files that may name them, each with its reason)
	$(TOOLCHAIN) && sh tools/id-clean-check.sh . tools/id-clean-allow.txt '$(or $(CRATES),all)'

# The reference model (tools/idref) runs as a python3 oracle process; the strategies are proptest's,
# drawn from SEED, so a run repeats exactly. id-props judges five properties of the rules (fee floor,
# vote body, names, forging order, amount text) against the model; id-model has the model run SEQS
# scenarios of blocks, signed with a fixed pool of keys, reads what it wrote with the production codecs,
# applies the same blocks with the production state machine and compares the digest (CSD-2) after the
# genesis block and every block, and checks that the transactions the model refused are refused by the
# production handlers with the same code.
# CASES defaults to 1,000,000 for the signature harness above; here the default is 500 unless given.
ID_CASES = $(if $(filter command line environment,$(origin CASES)),$(CASES),500)
ID_SEED = $(or $(SEED),1)
SEQS ?= 50
id-props: ## the properties of the rules against the reference model, CASES cases each, with SEED=<S>
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- id-props --cases '$(ID_CASES)' --seed '$(ID_SEED)'

id-model: ## production code against idref.model on SEQS random scenarios of blocks, with SEED=<S>
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- id-model --seqs '$(SEQS)' --seed '$(ID_SEED)'

# The escrow model (tools/models/escrow). The Python search runs anywhere; the Quint targets need the pinned
# tools (the tool environment of the build server: Quint 0.33.1, Apalache 0.61.0, Node 24).
# Quint is never allowed to fetch anything: --apalache-version=0.61.0 and --backend=typescript on every call.
# escrow.qnt holds two modules (escrow, escrowProgress): files with another name need --main.
MODEL_ESCROW_DIR = tools/models/escrow
MODEL_ESCROW_V = timeout 5400 quint verify --apalache-version=0.61.0
MODEL_ESCROW_TESTS = pendingValidClaimIsIncluded|claimAndRefundAreAdmittedInAPause|omittedClaimExpiresAndSenderRefunds|claimAboveExpiryOnTheLosingBranch|unauthorizedRefundIsRefused
MODEL_ESCROW_PTESTS = pendingValidClaimStaysEnabledUntilIncluded|pendingValidClaimOmittedThenRefunded|claimRefusedOnceTheExpiryIsFinal
MODEL_ESCROW_INVARIANTS = lockEndsOnce refundOnlyAfterExpiryFinal claimOnlyBeforeExpiryFinal refundBySender escrowTotalMatchesOpenEntries admissibleActionsAreIncludable safeDeadline
MODEL_ESCROW_MUTANTS = refund_by_height:refundOnlyAfterExpiryFinal claim_by_height:admissibleActionsAreIncludable fin_including_self:refundOnlyAfterExpiryFinal claim_refused_in_pause:admissibleActionsAreIncludable lock_not_removed:lockEndsOnce lock_not_removed:escrowTotalMatchesOpenEntries refund_by_any_account:refundBySender
# must be violated, as name:kind:file (kind inv or tmp), all at 22 steps on the progress module
MODEL_ESCROW_MUST_FAIL = noInclusionAfterPendingValid:inv:escrow.qnt noOmissionThenRefund:inv:escrow.qnt \
  conditionalProgress:tmp:escrow.qnt fairnessNotVacuous:tmp:escrow.qnt \
  progressUnderFairness:tmp:mutations/claim_by_height.qnt progressUnderFairness:tmp:mutations/claim_refused_in_pause.qnt \
  progressUnderFairness:tmp:mutations/fin_including_self.qnt

model-escrow: ## the escrow model: mutation and bound files current, parse, typecheck, the eight runs, simulation (Quint, no Apalache)
	cd $(MODEL_ESCROW_DIR) && python3 -B make_mutations.py --check && python3 -B make_bounds.py --check
	cd $(MODEL_ESCROW_DIR) && for f in escrow.qnt escrow_test.qnt mutations/*.qnt bounds/*.qnt; do quint parse $$f >/dev/null && quint typecheck $$f >/dev/null || exit 1; done
	cd $(MODEL_ESCROW_DIR) && quint test --backend=typescript --match '$(MODEL_ESCROW_TESTS)' escrow_test.qnt | tee /dev/stderr | grep -q '5 passing'
	cd $(MODEL_ESCROW_DIR) && quint test --backend=typescript --main=escrowProgress_test --match '$(MODEL_ESCROW_PTESTS)' escrow_test.qnt | tee /dev/stderr | grep -q '3 passing'
	cd $(MODEL_ESCROW_DIR) && for i in $(MODEL_ESCROW_INVARIANTS); do quint run --backend=typescript --max-samples=1000 --max-steps=12 --seed=7 --invariant=$$i escrow.qnt || exit 1; done

model-escrow-search: ## the bounded explicit-state search of the Python model (one lock, 4 heights, 5 blocks) and the single-branch progress check; tests.test_escrow, which reads tools/seedbed-model (present in this tree), is not part of this target and is run on its own
	cd $(MODEL_ESCROW_DIR) && python3 -B -W ignore -m unittest tests.test_pause_list && python3 -B explore.py --locks 1 --max-height 4 --max-blocks 5 && python3 -B progress.py

model-escrow-verify: ## Apalache on safety (the seven invariants) at 4 heights, 5 blocks, 9 steps, one lock (about 15 min)
	cd $(MODEL_ESCROW_DIR) && $(MODEL_ESCROW_V) --max-steps=9 --invariant=safety escrow.qnt

model-escrow-verify-h8: ## Apalache on safety with MAX_HEIGHT 8 at 5 blocks (heights of at most 5 reached), 10 steps; LOCKS=2 for two locks
	cd $(MODEL_ESCROW_DIR) && $(MODEL_ESCROW_V) --main=escrow --max-steps=10 --invariant=safety bounds/h8_l$(or $(LOCKS),1).qnt

model-escrow-verify-h8b8: ## Apalache on safety at eight heights, 8 blocks on at most two branches, 16 steps, one lock (time-boxed at 90 minutes)
	cd $(MODEL_ESCROW_DIR) && $(MODEL_ESCROW_V) --main=escrow --max-steps=16 --invariant=safety bounds/h8_b8_two_l1.qnt

model-escrow-mutations: ## Apalache must find the mapped assertion violated in every mutation (7 pairs; a compile error or a deadlock is not a catch)
	cd $(MODEL_ESCROW_DIR) && for p in $(MODEL_ESCROW_MUTANTS); do m=$${p%%:*}; i=$${p##*:}; \
	  out=$$($(MODEL_ESCROW_V) --main=escrow --max-steps=9 --invariant=$$i mutations/$$m.qnt 2>&1); \
	  if echo "$$out" | grep -q 'state invariant 0 violated'; then echo "caught: $$m ($$i)"; else echo "NOT CAUGHT: $$m ($$i)"; echo "$$out" | tail -5; exit 1; fi; done

model-escrow-progress: ## section 7.6's conditional progress: the property under weak fairness and the enabling invariant hold at 22 steps; the witnesses, the no-fairness check and the progress mutants are violated (a deadlock or a compile error is not a violation)
	cd $(MODEL_ESCROW_DIR) && echo y | $(MODEL_ESCROW_V) --main=escrowProgress --max-steps=22 --temporal=progressUnderFairness escrow.qnt 2>&1 | grep -q 'No violation found'
	cd $(MODEL_ESCROW_DIR) && $(MODEL_ESCROW_V) --main=escrowProgress --max-steps=22 --invariant=requestStaysEnabled escrow.qnt 2>&1 | grep -q 'No violation found'
	cd $(MODEL_ESCROW_DIR) && $(MODEL_ESCROW_V) --max-steps=7 --invariant=noLostClaimWithFinalRefund escrow.qnt 2>&1 | grep -q 'state invariant 0 violated'
	cd $(MODEL_ESCROW_DIR) && for p in $(MODEL_ESCROW_MUST_FAIL); do n=$${p%%:*}; r=$${p#*:}; k=$${r%%:*}; f=$${r#*:}; \
	  if [ $$k = tmp ]; then out=$$(echo y | $(MODEL_ESCROW_V) --main=escrowProgress --max-steps=22 --temporal=$$n $$f 2>&1); \
	  else out=$$($(MODEL_ESCROW_V) --main=escrowProgress --max-steps=22 --invariant=$$n $$f 2>&1); fi; \
	  if echo "$$out" | grep -q 'state invariant 0 violated'; then echo "violated as required: $$n ($$f)"; else echo "NOT VIOLATED: $$n ($$f)"; echo "$$out" | tail -5; exit 1; fi; done

# The bounded explorer of the state rules (plan 6.4): the real handlers and the state machine over a
# universe of four accounts, two names and two validators beside the genesis validators, under both
# test milestones (rounds4: rounds of 4 blocks; seats1: a round start at every block). The small
# action set at depth 2 is searched whole (the pass fails if it is not); depth 4 and the full action
# set with two transactions per block run for EXPLORE_SECONDS each and report how far they got.
# A broken invariant fails the pass with the path to it.
EXPLORE_SECONDS ?= 150
EXPLORE_TEST = cargo test --locked -p heartwood-difftest --test id_explore --release a_bounded -- --nocapture
id-explore: ## the bounded state explorer under both profiles (EXPLORE_SECONDS caps the deeper passes)
	$(TOOLCHAIN) && set -e && for profile in rounds4 seats1; do \
	  echo "== $$profile: small set, one transaction per block, depth 2 (searched whole)"; \
	  HW_EXPLORE_PROFILE=$$profile HW_EXPLORE_SET=small HW_EXPLORE_BLOCK_ACTIONS=1 HW_EXPLORE_DEPTH=2 \
	    HW_EXPLORE_REQUIRE_EXHAUSTED=1 $(EXPLORE_TEST); \
	  echo "== $$profile: small set, one transaction per block, depth 4 (capped at $(EXPLORE_SECONDS) s)"; \
	  HW_EXPLORE_PROFILE=$$profile HW_EXPLORE_SET=small HW_EXPLORE_BLOCK_ACTIONS=1 HW_EXPLORE_DEPTH=4 \
	    HW_EXPLORE_SECONDS=$(EXPLORE_SECONDS) $(EXPLORE_TEST); \
	  echo "== $$profile: full set, two transactions per block, depth 2 (capped at $(EXPLORE_SECONDS) s)"; \
	  HW_EXPLORE_PROFILE=$$profile HW_EXPLORE_SET=full HW_EXPLORE_BLOCK_ACTIONS=2 HW_EXPLORE_DEPTH=2 \
	    HW_EXPLORE_SECONDS=$(EXPLORE_SECONDS) $(EXPLORE_TEST); \
	done

# The mutants of the state rules and of the ledger's mutators: tools/difftest/explore-mutants.py edits
# one source file of MUTANT_TREE (a scratch checkout nobody else uses, with no uncommitted change in
# the files it lists) for each mutant, runs the explorer's pass, and restores the file. Each mutant
# must be KILLED by the invariant it names. cargo-mutants (mutants.toml) runs as well when installed.
MUTANT_TREE ?=
id-mutants: ## the mutants of the rules against the explorer, each killed (MUTANT_TREE=<scratch checkout>)
	@test -n '$(MUTANT_TREE)' || { echo "id-mutants: set MUTANT_TREE to a scratch checkout of this repository" >&2; exit 1; }
	$(TOOLCHAIN) && python3 tools/difftest/explore-mutants.py '$(MUTANT_TREE)'
	$(TOOLCHAIN) && if command -v cargo-mutants >/dev/null; then cargo mutants --config mutants.toml; else echo "cargo-mutants is not installed: only the hand-made list ran"; fi

# The version differential: COUNT drawn scenarios (SEED=<S>), plus FILE=<scenario.json> if given, each
# through the previous release (the wrapper of tools/oracle-n1, a host process, no container; it needs
# N1_DIFFTEST, N1_SOLAR_DIR, N1_SCRIPTS, N1_PROFILE_DIR and N1_WORK in the environment, see
# tools/oracle-n1/lib/difftest.js) and through this release's rules model, compared as plan 6.5 says.
N1_COUNT ?= 10
N1_SEED  ?= 1
n1-batch: ## COUNT scenario pairs (COUNT=10, SEED=<S>, FILE=<scenario.json>, OUT=<report.json>, STATE=1 for the Rust state machine beside the model) through the previous release and this one
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- n1-batch --count '$(or $(COUNT),$(N1_COUNT))' --seed '$(or $(SEED),$(N1_SEED))' $(if $(FILE),--file '$(FILE)') $(if $(OUT),--out '$(OUT)') $(if $(STATE),--state)

l2-id: ## revert symmetry and restart from records on every ID chain
	@$(call id-pending,the state rules)

id-wire-matrix: ## the TLS cell matrix as client and as server
	@$(call id-pending,the wire tests)

id-wire-interop: ## the matrix's key, signature, group and pinning rows against OpenSSL 3.5 in a container
	@$(call id-pending,the wire tests)

id-wire-sessions: ## CYCLES connect cycles over TLS (default 60; long run 4000): no memory leak at the allocator (wire_leak); the one-session-per-node-id tests; wire_cycles runs apart, informational
	$(TOOLCHAIN) && CYCLES=$(or $(CYCLES),60) cargo test --locked -p heartwood-p2p --features difftest --test wire_leak --test sessions
	-$(TOOLCHAIN) && WIRE_CYCLES=$(or $(CYCLES),60) cargo test --locked -p heartwood-p2p --features difftest --test wire_cycles

id-wire-loopback: ## five relays (all dial all) and a sentry layout of two sentries around one private relay, over real TLS on loopback; the counts are fixed in the tests
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p --features difftest --test mesh --test wire_loopback

id-wire-codec: ## framing at the byte limits over an in-memory TLS pair; a synthetic 400-block catch-up
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p-wire --lib limits
	$(TOOLCHAIN) && cargo test --locked -p heartwood-p2p --features difftest --test wire_codec

# The live runs of the ID devnet (tools/difftest/src/live/id*.rs): built, NOT RUN in the build. The
# command starts the processes of a devnet, so it refuses unless ID_DEVNET_GO=yes, which is set only
# on the word to bring up the one ID devnet (`difftest live-id plan --run ...` checks a run and its
# scenario files and starts nothing). ID_LIVE_RESULTS names the run directories; HEARTWOOD and TXGEN the
# node binary (built with the devnet and difftest features) and the transaction generator; they are
# found under CARGO_TARGET_DIR when that is set (as on the build server), else in ./target.
ID_LIVE_RESULTS ?= target/id-live
ID_HEARTWOOD    ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)/debug/heartwood
ID_TXGEN        ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)/debug/heartwood-txgen
# GENESIS=distribution runs the distribution rehearsal (S-ID-L15) on the run id-dist, which RUN may leave out.
ID_RUN = $(or $(RUN),$(if $(filter distribution,$(GENESIS)),id-dist))
id-devnet-live: ## RUN=id-a|id-b|id-c|id-d|id-e|id-dist on NODES nodes, VALIDATORS validators, ROUNDS rounds, GENESIS=development|distribution (distribution is the id-dist run's own; id-e takes either), SCENARIOS=..., RESOURCES=1 to sample the nodes' resources through any run (the flood arms id-c and id-d always do), SCENARIO_DIR=DIR for the three-round flood files (built, NOT RUN: needs ID_DEVNET_GO=yes, given only with the word to run the one ID devnet)
	@[ -n '$(ID_RUN)' ] || { echo "id-devnet-live: set RUN=id-a, id-b, id-c, id-d, id-e or id-dist (or GENESIS=distribution)" >&2; exit 2; }
	@[ "$(ID_DEVNET_GO)" = yes ] || { echo "id-devnet-live: this brings up the ID devnet, which is not done in the build; it needs ID_DEVNET_GO=yes, set only on the word to run it" >&2; exit 2; }
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- live-id run --run '$(ID_RUN)' --nodes '$(or $(NODES),5)' --validators '$(or $(VALIDATORS),53)' $(if $(GENESIS),--genesis '$(GENESIS)') $(if $(filter command line environment,$(origin ROUNDS)),--rounds '$(ROUNDS)') $(if $(ID_LIVE_SCENARIOS),--scenarios '$(ID_LIVE_SCENARIOS)') --results '$(ID_LIVE_RESULTS)' --heartwood '$(ID_HEARTWOOD)' --txgen '$(ID_TXGEN)' $(if $(ALLOW_MISSING_STAGES),--allow-missing-stages) $(if $(RESOURCES),--resources) $(if $(SCENARIO_DIR),--scenario-dir '$(SCENARIO_DIR)')

id-devnet-down: ## RUN=id-a|id-b|id-c|id-d|id-e|id-dist: stops the devnet a live run left up (needs ID_DEVNET_GO=yes); the binaries are the ones the run recorded in its run.json, else ID_HEARTWOOD and ID_TXGEN
	@[ -n '$(ID_RUN)' ] || { echo "id-devnet-down: set RUN=id-a, id-b, id-c, id-d, id-e or id-dist (or GENESIS=distribution)" >&2; exit 2; }
	@[ "$(ID_DEVNET_GO)" = yes ] || { echo "id-devnet-down: this stops the ID devnet's processes; it needs ID_DEVNET_GO=yes, set only on the word to run it" >&2; exit 2; }
	$(TOOLCHAIN) && ID_HEARTWOOD='$(ID_HEARTWOOD)' ID_TXGEN='$(ID_TXGEN)' cargo run --locked -q -p heartwood-difftest --bin difftest -- live-id down --run '$(ID_RUN)' --results '$(ID_LIVE_RESULTS)'

id-sync-measure: ## a fresh node syncs run NAME's chain from genesis
	@$(call id-pending,the devnet runs)

id-conservation-drill: ## the forced conservation fault stops the replay at the injected block
	@$(call id-pending,the devnet runs)

genesis-repro: ## two builds of PROFILE=devnet|distribution give equal bytes, and idref rebuilds the block; the distribution profile adds the policy and ceremony refusals (G-GEN-2's reproducibility and refusal parts)
	$(TOOLCHAIN) && case '$(or $(PROFILE),distribution)' in \
	  distribution) cargo test --locked -p heartwood-crypto --test genesis_distribution && cargo test --locked -p heartwood-cli --test genesis_ceremony ;; \
	  devnet) cargo test --locked -p heartwood-crypto --test genesis_build the_development_genesis_equals_the_stored_vector ;; \
	  *) echo 'genesis-repro: PROFILE=devnet|distribution' >&2; exit 2 ;; \
	esac

# One cargo test command of api-v2-corpus. $(1): how many test targets it names; $(2): its cargo arguments. It fails
# when cargo fails, and when fewer than $(1) targets print a `test result: ok. N passed` line with N of 1 or more, or
# any target prints `ok. 0 passed`: a command that runs no test is not a pass.
define api-corpus-cargo
mkdir -p '$(or $(CARGO_TARGET_DIR),target)' && out=$$(mktemp -p '$(or $(CARGO_TARGET_DIR),target)') && trap 'rm -f "$$out"' EXIT && \
  { $(TOOLCHAIN) && cargo test --locked $(2) > "$$out" 2>&1; rc=$$?; cat "$$out"; [ $$rc -eq 0 ] || exit $$rc; \
    n=$$(grep -c '^test result: ok\. [1-9]' "$$out"); z=$$(grep -c '^test result: ok\. 0 passed' "$$out"); \
    [ "$$n" -eq '$(1)' ] && [ "$$z" -eq 0 ] || { echo "api-v2-corpus: $$n of $(1) test targets ran tests, $$z ran none ($(2))" >&2; exit 1; }; }
endef

API_CORPUS_MIN ?= 1000
api-v2-corpus: ## every relay and indexer route's stored cases against idref's expected answers: the relay's API over the harness views and over a real node, the indexer over its own index; at least API_CORPUS_MIN cases are read
	@n=$$(cat tools/difftest/api-corpus-v2/*.jsonl packages/indexer/tests/corpus/*.jsonl | grep -vc '^{"meta"'); [ "$$n" -ge '$(API_CORPUS_MIN)' ] || { echo "api-v2-corpus: $$n cases in the corpus files, need $(API_CORPUS_MIN)" >&2; exit 1; }; echo "api-v2-corpus: $$n stored cases"
	cd $(IDREF_DIR) && $(PYTHON) -B -m idref.apicorpus check
	$(call api-corpus-cargo,3,-p heartwood-difftest --test api_v2_corpus --test api_v2_slot_round --test api_v2_core)
	$(call api-corpus-cargo,1,-p heartwood-indexer --test corpus)

indexer-check: ## the indexer's history against the relay's state at every height of run RUN
	@$(call id-pending,the node API and the indexer)

sse-reorg: ## a forced reorg of 1 to 3 blocks: the stream carries reverted and re-applied events in order, with ids that have no gap
	$(TOOLCHAIN) && cargo test --locked -p heartwood-indexer --test sse a_reorganisation_sends_the_reverted_blocks_newest_first_then_the_replacing_blocks

MEASURE_MIN_CHAINS ?= 20
measure-check: ## scripted chains (at least MEASURE_MIN_CHAINS): every measurement equals idref.measure's to the base unit
	@n=$$(ls packages/indexer/tests/measure/*.jsonl | wc -l); [ "$$n" -ge '$(MEASURE_MIN_CHAINS)' ] || { echo "measure-check: $$n chains, need $(MEASURE_MIN_CHAINS)" >&2; exit 1; }
	cd $(IDREF_DIR) && $(PYTHON) -B -m idref.measurecorpus check
	$(TOOLCHAIN) && cargo test --locked -p heartwood-indexer --test measure_corpus --test measure_vectors --test measure_reorg

# ---- the asset layer (Seedbed): the model, the vectors and the commands of the asset gates ----
# The model (tools/seedbed-model) is Python and runs anywhere. The commands that need the asset code of the
# node are placeholders, as the placeholders above: they fail with a message until that code is built. AC
# names the milestone, 1 to 4 (assets, time locks, hash locks, swaps).
SEEDBED_MODEL_DIR := tools/seedbed-model
AC ?=
# The fuzz targets each milestone adds (format-only); a milestone that adds none is left empty.
AC_FUZZ_1 := asset_fields ac_body_decode
AC_FUZZ_2 :=
AC_FUZZ_3 :=
AC_FUZZ_4 := swap_offer_decode

.PHONY: seedbed-model-test ac-vectors-model ac-signed-vectors ac-signed-vectors-check ac-bounds-audit ac-vectors l1-ac fuzz-ac replay-ac-model l2-batch-ac \
        test-negative-ac api-compare-ac

seedbed-model-test: ## the model's unit tests, vectors check, signed vectors check, coverage map, audit of the decode bounds (strict reading), worked examples, readings and campaign table (AC_VECTORS_NO_STANDIN=1 leaves out the stand-in signature records)
	cd $(SEEDBED_MODEL_DIR) && bash run-tests.sh

ac-vectors-model: ## the model's vector classes against the stored files, byte for byte (AC_WRITE=1 writes vectors/ac from the model)
	cd $(SEEDBED_MODEL_DIR) && $(PYTHON) -B -m seedbed vectors $(if $(AC_WRITE),--out ../../vectors/ac,--check)

# Signs with tools/sign-fixtures (a build of its own, outside the workspace), so it needs a build directory:
# CARGO_TARGET_DIR (outside the repository) or SIGN_FIXTURES (a built binary).
ac-signed-vectors: ## regenerate vectors/ac-signed (the twin of vectors/ac with real ML-DSA-65 keys, its fixtures and manifest); needs CARGO_TARGET_DIR or SIGN_FIXTURES
	$(TOOLCHAIN) && $(SEEDBED_MODEL_DIR)/make-signed-vectors.sh

ac-signed-vectors-check: ## vectors/ac-signed against the generator, its committed fixture and its twin vectors/ac, offline, no signing
	$(SEEDBED_MODEL_DIR)/make-signed-vectors.sh check

ac-bounds-audit: ## every decode bound of the model's list has a stored record at it, one step inside it and one step outside it; the coverage map is compared (AC_VECTORS_DIR reads another set)
	cd $(SEEDBED_MODEL_DIR) && $(PYTHON) -B -m seedbed bounds-audit

ac-vectors: ## ACn-L0 (AC=n; CLASS=, VECTORS_DIR=, STRICT=--strict): the vector classes of the milestones 1 to n against the production code; without STRICT=--strict (the gate form) a record that waits for unbuilt code is NOT RUNNABLE and the run still exits 0; with it that fails
	@case '$(AC)' in 1|2|3|4) ;; *) echo "ac-vectors: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-vectors --ac '$(AC)' $(if $(CLASS),--class '$(CLASS)') $(if $(VECTORS_DIR),--dir '$(VECTORS_DIR)') $(STRICT)

# l1-ac, l2-batch-ac and test-negative-ac are written in the `# ac-harness:` block at the end of this file.

fuzz-ac: ## ACn-FUZZ (AC=n): the fuzz targets the milestone adds, FUZZ_SECONDS each, as fuzz-long
	@case '$(AC)' in 1|2|3|4) ;; *) echo "fuzz-ac: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	@[ -n '$(AC_FUZZ_$(AC))' ] || { echo "fuzz-ac: milestone $(AC) adds no fuzz target" >&2; exit 2; }
	$(MAKE) --no-print-directory fuzz-long FUZZ_TARGETS='$(AC_FUZZ_$(AC))'

replay-ac-model: ## the fuzz corpus of the asset decode targets (FUZZ_CORPUS) read by the production readers and by the model's decoder: accept or refuse and the code must agree, and an accepted body is written back to its bytes; STRICT= lets a target without corpus pass
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-replay-model --corpus '$(FUZZ_CORPUS)' $(STRICT)

api-compare-ac: ## ACn-API (AC=n, AC_API_CORPUS=DIR or RUN=DIR of a live run, AC_SIGNATURES=verified|recorded, default recorded): the route corpus of the milestone, judged against the model's views of the chain; fails on a difference and on a corpus that asks nothing
	@case '$(AC)' in 1|2|3|4) ;; *) echo "api-compare-ac: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	@corpus='$(AC_API_CORPUS)'; \
	  if [ -z "$$corpus" ] && [ -n '$(RUN)' ]; then \
	    if [ -f '$(RUN)/corpus/corpus.json' ]; then corpus='$(RUN)/corpus'; \
	    elif [ -f '$(RUN)/corpus.json' ]; then corpus='$(RUN)'; \
	    else echo "api-compare-ac: RUN=$(RUN) holds no corpus (corpus/corpus.json or corpus.json): the run's executor writes it" >&2; exit 2; fi; \
	  fi; \
	  [ -n "$$corpus" ] || { echo "api-compare-ac: set AC_API_CORPUS to the corpus directory of the gate chain (corpus.json and answers/), or RUN to the directory of a live run that holds it" >&2; exit 2; }; \
	  $(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-api --ac '$(AC)' --corpus "$$corpus" $(if $(AC_MODEL_DIR),--model '$(AC_MODEL_DIR)') $(if $(AC_SIGNATURES),--signatures '$(AC_SIGNATURES)')

# Asset release verification harness targets.
.PHONY: ac-mutants
AC_CLASSES_1 := assets
AC_CLASSES_2 := assets time_lock
AC_CLASSES_3 := assets time_lock htlc
AC_CLASSES_4 := assets time_lock htlc swap
HW_RUNNER ?=
MUTANT_TREE ?=

l1-ac: ## ACn-L1 (AC=n, L1_CASES, L1_SEED): the differential against the model for each class of the milestones 1 to n, then the properties inside the crates and the count check of their lines
	@case '$(AC)' in 1|2|3|4) ;; *) echo "l1-ac: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	@rc=0; for class in $(AC_CLASSES_$(AC)); do \
	  $(TOOLCHAIN) && cargo run --release --locked -q -p heartwood-difftest --bin difftest -- ac-l1 --class $$class --seqs '$(L1_CASES)' --seed '$(L1_SEED)' || rc=1; \
	done; \
	HW_RUNNER='$(HW_RUNNER)' $(PYTHON) -B tools/difftest/ac-targets.py l1p --ac '$(AC)' --cases '$(L1_CASES)' --seed '$(L1_SEED)' || rc=1; \
	exit $$rc

l2-batch-ac: ## ACn-L2H (AC=n, L2_SEED, L2_CHAINS): the lockstep chains of the milestone judged against the model's asset digest, with at least 5 applied and 1 refused operation of every type the milestones add on each chain
	@case '$(AC)' in 1|2|3|4) ;; *) echo "l2-batch-ac: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	$(TOOLCHAIN) && cargo run --release --locked -q -p heartwood-difftest --bin difftest -- ac-l2 --ac '$(AC)' --seed '$(or $(L2_SEED),1)' --chains '$(or $(L2_CHAINS),20)'

test-negative-ac: ## ACn-NEG (AC=n): the negative suites of the milestone, each count read from the per-test lines and held to its floor in tools/difftest/ac-negative.list
	@case '$(AC)' in 1|2|3|4) ;; *) echo "test-negative-ac: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	@HW_RUNNER='$(HW_RUNNER)' $(PYTHON) -B tools/difftest/ac-targets.py negative --ac '$(AC)'

ac-mutants: ## ACn mutation checks (AC=n, MUTANT_TREE=<a scratch worktree nobody else uses>, CARGO_TARGET_DIR): every mutant of the milestone must be KILLED
	@case '$(AC)' in 1|2|3|4) ;; *) echo "ac-mutants: set AC to 1, 2, 3 or 4" >&2; exit 2 ;; esac
	@[ -n '$(MUTANT_TREE)' ] || { echo "ac-mutants: set MUTANT_TREE to a scratch worktree nobody else uses" >&2; exit 2; }
	@HW_RUNNER='$(HW_RUNNER)' $(PYTHON) -B tools/difftest/ac-mutants.py '$(MUTANT_TREE)' --ac '$(AC)'

# ac-trace: the escrow model's traces replayed through the production handlers, the 900-bound chains and the twins of the pause and fork drills (tools/difftest/src/levels/trace*.rs)
.PHONY: ac-trace ac-l2h-900 ac-twins

ac-trace: ## AC3-TRACE (TRACES=<directory or file of the model's ITF traces>; TRACE_MIN=<fewest traces, 1000>, TRACE_MODEL=<escrow.qnt>): every trace's blocks replayed through the production hash-lock handlers, every verdict compared with the specification's
	@[ -n '$(TRACES)' ] || { echo "ac-trace: set TRACES to the directory (or file) of the model's traces" >&2; exit 2; }
	$(TOOLCHAIN) && cargo run --release --locked -q -p heartwood-difftest --bin difftest -- ac-trace --traces '$(TRACES)' $(if $(TRACE_MIN),--min '$(TRACE_MIN)') $(if $(TRACE_MODEL),--model '$(TRACE_MODEL)')

ac-l2h-900: ## AC-L2H-900 (L2_CHAINS=<chains, 20>, L2H_CASES=<abstract cases, 10000>, L2_SEED): chains of 5 rounds at htlc.minLockBlocks 900 (scenarios/lockstep/htlc-900.json) and the abstract chains over the 900-block window
	$(TOOLCHAIN) && cargo run --release --locked -q -p heartwood-difftest --bin difftest -- ac-l2h-900 --chains '$(or $(L2_CHAINS),20)' --cases '$(or $(L2H_CASES),10000)' --seed '$(or $(L2_SEED),1)'

ac-twins: ## AC3-PAUSE and AC3-FORK headless twins (scenarios/lockstep/pause-twin.json, fork-twin.json; TWIN=<one file>)
	$(TOOLCHAIN) && cargo run --release --locked -q -p heartwood-difftest --bin difftest -- ac-twin $(if $(TWIN),--plan '$(TWIN)')

# Asset release live plan helpers (read-only; start nothing).
.PHONY: ac-live-list ac-live-plan ac-live-needs

ac-live-list: ## the runs of the asset release: gate row, rounds, scenarios and needs; starts nothing
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-live list

ac-live-plan: ## RUN=ac-1|ac-2|ac-3|ac-3-pause|ac-4: every command and step of the run in the order it fires; starts nothing
	@[ -n '$(RUN)' ] || { echo "ac-live-plan: set RUN to ac-1, ac-2, ac-3, ac-3-pause or ac-4" >&2; exit 2; }
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-live plan --run '$(RUN)'

ac-live-needs: ## RUN=...: what the run still needs, given AC_HAVE; starts nothing
	@[ -n '$(RUN)' ] || { echo "ac-live-needs: set RUN to ac-1, ac-2, ac-3, ac-3-pause or ac-4" >&2; exit 2; }
	$(TOOLCHAIN) && cargo run --locked -q -p heartwood-difftest --bin difftest -- ac-live needs --run '$(RUN)' --have '$(AC_HAVE)'
