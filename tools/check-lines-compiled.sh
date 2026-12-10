#!/usr/bin/env bash
# check-lines-compiled.sh: the files the compiler reads against the files tools/check-lines.sh counts.
#
#   tools/check-lines-compiled.sh [arguments of cargo check, e.g. --locked]
#
# tools/check-lines.sh reads the module tree from the text. This check asks the compiler instead:
# `cargo check --workspace` (the libraries and the binaries, no test target, so `cfg(test)` is off)
# writes for every crate the list of the files it read (the dependency file of each target). This
# check is the authority on which files are code; the text check is the fast one.
#
# Which files are judged. Every file that the dependency list of a target names is judged when
#   - the target belongs to a crate of the counter's table (a crate whose src/ a line of the table
#     names): wherever the file lies and whatever its ending, or
#   - the file lies in the directory of a crate of the table, whoever compiles it.
# The boundary is the target, not the place of the file: only the targets of the packages whose
# manifest lies in this repository are read, so the files of the registry's crates and of the
# toolchain are never in a list that is read; a file of this repository's crates outside the table
# (tools/, vendor/) is not judged unless it lies in a table crate's directory.
#
# How a file is judged. It passes when a line of the table that belongs to the crate that compiles
# it counts it, or leaves it out by a `!path` (for a file that a crate outside the table compiles:
# a line of the crate in whose directory it lies). A file that is counted only for another crate
# does not pass. Failing that, it passes when it stands in DATA below: the dependency list names
# the targets of `include_str!` and `include_bytes!` exactly as it names the targets of `include!`,
# so the data files of the tree are listed by hand, each with its reason. A file in a table
# crate's directory that only a crate outside the table compiles passes when it stands in OUTSIDE
# below, with its reason. Every other file fails the check and is named (exit 1): it is compiled
# outside the tests and no ceiling sees it. This catches what the text cannot show, such as a `mod`
# or an `include!` written by a macro of another crate, an included file with another ending than
# .rs, and a file pulled in from elsewhere in the repository. A name in a dependency list that is
# no file fails too (exit 2).
#
# The other direction and the crates. The check also fails (exit 1), each time naming what it found:
#   - a file that the table counts or leaves out and that no configuration reads, unless it stands
#     in UNREAD below with its reason (code under a `cfg` that none of the builds turns on);
#   - a crate of the table that no configuration builds;
#   - a crate of this repository (any Cargo.toml with a [package] below the root, a package of the
#     repository in `cargo metadata`, or one that a build compiles) that has no line in the table,
#     unless it stands in UNJUDGED below with its kind and the reason it is outside the ceilings;
#   - a crate of UNJUDGED whose kind does not hold: one "outside the artefact" that is a normal or
#     build dependency of a crate of the table, directly or through other crates, on any target
#     and with every feature (read from one `cargo metadata --locked --all-features`, no build;
#     a dev-dependency is allowed: it is built only for the tests, benchmarks and examples of the
#     crate that names it and is linked into none of its libraries or binaries); one "vendored"
#     that is not the published crate its record names, as far as the record in vendor/ shows;
#   - a package in the normal and build dependencies of the crates of the table (the same walk)
#     that comes neither from the crates.io registry nor from a path inside this repository (a git
#     source, of this repository or another; another registry; a path outside the repository), unless
#     it stands in SOURCES below with its reason: the check reads no file of such a package, so code
#     of this repository could reach a release artefact through it unseen;
#   - a package anywhere in the dependency graph of this repository's crates (every kind of
#     dependency, from `cargo metadata`), and a dependency given by a path in the Cargo.toml of any
#     crate of this repository (also of a workspace of its own, whose graph that call does not
#     hold), that comes neither from the crates.io registry nor from a path inside this repository,
#     unless it stands in SOURCES below;
#   - a procedural-macro crate of this repository (from `cargo metadata` and from each Cargo.toml),
#     unless it stands in PROC_MACRO_CRATES below with its reason, and a procedural macro from
#     outside this repository anywhere in the dependency graph that is not pinned by name and
#     version in PROC_MACROS below with its reason: a procedural macro can read a file by itself,
#     and the compiler then does not list that file;
#   - a build script of any crate of this repository (from the builds, from `cargo metadata` and
#     from each Cargo.toml, as cargo decides: `build` names one, or build.rs lies beside the
#     manifest and `build` is not false), unless it stands in BUILD_SCRIPTS below with its reason:
#     a build script runs at build time, can compile or link other code and can set a `cfg`, and
#     the check does not judge any of that.
# These come from the one `cargo metadata` call and the manifests: no further build.
# An entry of any list that no run uses fails too, so the lists cannot outlive their files.
#
# Configurations. The comparison runs once for each entry of CONFIGURATIONS: the default features,
# every feature of every workspace member (--all-features), and the release profile with the
# default features (no debug assertions). Each one must pass. What no run shows: code under a
# `cfg` that holds in none of the builds on this host (another `target_os`, `target_arch` or other
# target `cfg`; `not(feature = ..)` of a feature that workspace unification turns on in all of
# them; a feature combination other than the default and all; a `--cfg` given by hand; a `cfg`
# that a listed build script sets), a file that a pinned or listed procedural macro reads by
# itself, and the files of a crate outside this repository. Such a file is still failed when the table counts it and no build
# reads it (UNREAD above); it is unseen only when the text check does not count it either.
# The build goes to CARGO_TARGET_DIR when that is set, else to ./target.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v tokei >/dev/null || { echo "check-lines-compiled: tokei is not installed (cargo install tokei)" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# name:arguments of cargo check
CONFIGURATIONS=(
    "default features:"
    "all features:--all-features"
    "release:--release"
)

CHECK_LINES_LIST="$work/list" tools/check-lines.sh >"$work/lines.out" 2>&1 || { cat "$work/lines.out" >&2; exit 3; }
runs=()
for i in "${!CONFIGURATIONS[@]}"; do
    IFS=: read -r name flags <<<"${CONFIGURATIONS[$i]}"
    # shellcheck disable=SC2086  # flags is a list
    cargo check --workspace --message-format=json $flags "$@" >"$work/cargo.$i.json" 2>"$work/cargo.err" || {
        tail -n 40 "$work/cargo.err" >&2; echo "check-lines-compiled: $name: cargo check failed" >&2; exit 2; }
    runs+=("$name" "$work/cargo.$i.json")
done
# The packages and the whole dependency graph, every feature on and every target: one call, after
# the builds (which write the lockfile where there is none), offline when the builds were.
metadata_flags=(--locked)
for a in "$@"; do case $a in --offline|--frozen) metadata_flags+=("$a") ;; esac; done
cargo metadata --format-version 1 --all-features "${metadata_flags[@]}" >"$work/metadata.json" 2>"$work/cargo.err" || {
    tail -n 40 "$work/cargo.err" >&2; echo "check-lines-compiled: cargo metadata failed" >&2; exit 2; }

python3 - "$work/list" "$work/metadata.json" "${runs[@]}" <<'PY'
import glob, hashlib, json, os, sys, tomllib

# The data files: read as text or bytes by `include_str!` / `include_bytes!` in code outside the
# tests, never compiled. Path from the repository's root, then the reason. A file that is not
# here and that no line of the table counts fails the check; an entry that no configuration
# reads fails it too, so the list cannot outlive its files.
DATA = {
    # data-files-begin
    "docs/spec/banned-words-v1.txt": "the banned words of names, read as text by heartwood-crypto",
    "packages/api/assets/api.json": "the description of the API that the node serves",
    "packages/cli/src/doctor/docs/clock.json": "the doctor's check documentation, one JSON file per area",
    "packages/cli/src/doctor/docs/common.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/config.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/disk.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/forger.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/host.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/net.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/onboarding.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/peers.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/planning.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/process.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/quorum.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/slots.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/sync.json": "the doctor's check documentation",
    "packages/cli/src/doctor/docs/version.json": "the doctor's check documentation",
    "packages/cli/src/doctor/mcp.json": "the names, descriptions and schemas of the doctor's tools",
    "packages/cli/src/doctor/report.schema.json": "the schema of the doctor's report",
    "packages/cli/src/templates/app.json": "a template of a configuration file that `config` writes",
    "packages/cli/src/templates/env": "a template of a configuration file that `config` writes",
    "packages/cli/src/templates/peers.json": "a template of a configuration file that `config` writes",
    "packages/database/src/schema.sql": "the schema of the store, run as SQL",
    "packages/logger/src/emoji.tsv": "the emoji table of the log format",
    "packages/primitives/vectors/mldsa-selftest.bin": "the vector of the start-up self-test, read as bytes",
    "packages/update/keys/primary.spki.der": "the pinned primary node release key (DER), read as bytes",
    "packages/update/keys/standby.spki.der": "the pinned standby node release key (DER), read as bytes",
    "tools/devnet-fixtures/devnet-seeds.json": "the seeds of the devnet, read as text by heartwood-cli",
    # data-files-end
}
# The data files that a tree may or may not hold: the public test network's, which a release is
# built with once they are added (packages/kernel/build.rs sets the cfg that includes them). Read
# like DATA when the compiler reads them; unlike DATA, no run has to find them.
DATA_OPTIONAL = {
    # optional-data-begin
    "packages/kernel/networks/testnet/network.json": "the public test network's network file, built in when present (see packages/kernel/build.rs)",
    "packages/kernel/networks/testnet/milestones.json": "the public test network's milestones, built in when present",
    "packages/kernel/networks/testnet/checkpoint.json": "the public test network's release checkpoint, built in when present",
    "packages/kernel/networks/testnet/peers.json": "the public test network's seeds, built in when present",
    # optional-data-end
}
# The files in a table crate's directory that only a crate outside the table compiles: code of
# that crate, not of the table's. An entry never excuses a file that a crate of the table compiles.
OUTSIDE = {
    # outside-files-begin
    "packages/blockchain/tests/common/mod.rs": "the test support of heartwood-blockchain's tests, which the migration drill of tools/difftest builds on (feature migration-drill)",
    "packages/blockchain/tests/common/lifted.rs": "a module of that test support",
    # outside-files-end
}
# The files that the table counts or leaves out and that no configuration reads: code under a
# `cfg` that none of the builds turns on (another target, a feature combination). Empty: every
# file the table knows is read by one of the builds.
UNREAD = {
    # unread-files-begin
    # unread-files-end
}
# The crates of this repository that have no line in the table: directory, then its kind and why
# its code is outside the review ceilings. A new crate fails until it is here or has a line in the
# table. The kind is held, not taken on trust:
#   - "outside the artefact": a crate that no crate of the table depends on through normal or
#     build dependencies, directly or through other crates (test tools, fuzz targets, workspaces
#     of their own). Code moved into it and used by a crate of the table fails.
#   - "vendored": a published crate committed as it is: the directory vendor/<name>-<version> of
#     its Cargo.toml, a line of vendor/CRATES.txt, a Cargo.toml.orig (which every published crate
#     holds), and every file of the directory, no more and no less, with the SHA-256 that
#     vendor/MANIFEST.sha256 records. Code moved into it fails unless the record is rewritten too;
#     that the record equals the published crate is what tools/check-vendor.sh compares.
UNJUDGED = {
    # unjudged-crates-begin
    "fuzz": ("outside the artefact", "the fuzz targets: a package of its own, excluded from the workspace, built only by cargo fuzz; no release artefact"),
    "tools/attack": ("outside the artefact", "the adversarial test tool, excluded from the workspace; never part of a release artefact"),
    "tools/difftest": ("outside the artefact", "the test harness that runs the specification vectors against the production code; never part of a release artefact"),
    "tools/mldsa-diff": ("outside the artefact", "the differential harness of the signature scheme: a workspace of its own; no release artefact"),
    "tools/mldsa-diff/wasm-check": ("outside the artefact", "the WebAssembly cross-path check of that harness: a workspace of its own; no release artefact"),
    "tools/sign-fixtures": ("outside the artefact", "the tool that signs the specification vectors' fixtures: a workspace of its own; no release artefact"),
    "tools/txgen": ("outside the artefact", "the test-only transaction generator for devnets; never part of a release artefact"),
    "vendor/cmov-0.5.4": ("vendored", "a crate of the signature verifier, committed byte for byte as published (tools/check-vendor.sh); not code of this repository"),
    "vendor/cpufeatures-0.3.1": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/crypto-common-0.2.2": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/ctutils-0.4.7": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/digest-0.11.3": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/hybrid-array-0.4.15": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/keccak-0.2.2": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/ml-dsa-0.1.1": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/module-lattice-0.2.3": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/shake-0.1.0": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/signature-3.0.0": ("vendored", "as vendor/cmov-0.5.4"),
    "vendor/sponge-cursor-0.1.0": ("vendored", "as vendor/cmov-0.5.4"),
    # unjudged-crates-end
}
# The crates of this repository that have a build script (of the table or not, vendored ones
# too): directory, then the reason.
BUILD_SCRIPTS = {
    # build-scripts-begin
    "packages/kernel": "names the cfgs that include the public test network's data files when they are in networks/testnet/; reads and writes no file",
    # build-scripts-end
}
# The packages of the dependency graph, and the dependencies given by a path in a Cargo.toml of
# this repository, that come neither from the crates.io registry nor from a path inside this
# repository: "name version source" as the failure prints it (the source is the one of cargo
# metadata, or "path" and the directory), then the reason. Empty: every package comes from
# crates.io or from this repository.
SOURCES = {
    # other-sources-begin
    # other-sources-end
}
# The procedural-macro crates of this repository: directory, then the reason. Empty: no crate of
# this repository is a procedural macro.
PROC_MACRO_CRATES = {
    # proc-macro-crates-begin
    # proc-macro-crates-end
}
# The procedural macros from outside this repository in the dependency graph (every feature, every
# target, every kind of dependency), pinned: "name version" for one from the crates.io registry
# ("name version source" for another source, as the failure prints it), then why it reads no file
# of the crate that uses it by itself. A new macro, or a new version of one, fails until it is
# read and listed.
PROC_MACROS = {
    # proc-macros-begin
    "clap_derive 4.6.7": "derives the argument parsers of clap from the item's tokens; reads only environment variables that cargo sets (CARGO_PKG_*), no file",
    "rustversion 1.0.23": "compares the compiler's version, which its build script writes into its own OUT_DIR, with the attribute's tokens; reads no file of the crate that uses it; used only by the build script of wasm-bindgen",
    "serde_derive 1.0.229": "derives Serialize and Deserialize from the item's tokens; reads no file",
    "thiserror-impl 2.0.21": "derives Error and Display from the item's tokens; reads no file",
    "time-macros 0.2.32": "parses date, time and format-description literals from its tokens; reads no file",
    "tokio-macros 2.7.2": "writes the runtime set-up of #[tokio::main] and #[tokio::test] around the item; reads no file",
    "wasm-bindgen-macro 0.2.129": "the bindings of WebAssembly, reached only under a wasm32 target cfg (getrandom), not built on this host; it reads a JavaScript file named by `module = ..` and then also writes `include_str!` of it, so that file is in the compiler's list",
    "zerocopy-derive 0.8.59": "derives the byte-layout traits of zerocopy from the item's tokens; reads no file (its file writes are in its own cfg(test) output tests)",
    # proc-macros-end
}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

here = os.path.realpath(os.getcwd())

def inside(f, d):
    return f == d or f.startswith(d + os.sep)

def name_of(f):
    return os.path.relpath(f, here) if inside(f, here) else f

# What each line of the table makes of each file, and the crates each line belongs to: the
# directory above the src/ of each of its paths. The crates of the table are the ones that a path
# of a line names that is not a `!path` (a line of a crate that is not in the tree is listed with
# its `!path` only).
made, lines_of, crates = {}, {}, set()
line = None
for entry in open(sys.argv[1], encoding="utf-8"):
    what, rest = entry.rstrip("\n").split("\t", 1)
    if what == "line of the table":
        line, paths = rest.split("\t", 1)
        for p in paths.split():
            parts = os.path.realpath(p.lstrip("!")).split(os.sep)
            if "src" in parts:
                crate = os.sep.join(parts[: len(parts) - parts[::-1].index("src") - 1])
                lines_of.setdefault(crate, set()).add(line)
                if not p.startswith("!"):
                    crates.add(crate)
        continue
    made.setdefault(os.path.realpath(rest), set()).add((what, line))
KNOWN = {"counted", "left out by the table"}

def crate_of(f):
    return max((c for c in crates if inside(f, c)), key=len, default=None)

def sources(dep_file):
    """The files a dependency file lists for its first target."""
    text = open(dep_file, encoding="utf-8").read().replace("\\\n", " ")
    for line in text.split("\n"):
        if ": " in line and not line.startswith("#"):
            names = line.split(": ", 1)[1].replace("\\ ", "\0").split()
            return [n.replace("\0", " ") for n in names]
    return []

def read_by(messages):
    """One run: {file: the crates of the table that answer for it}, the targets read, the files
    not judged, the crates whose targets were built, the crates whose build script was built."""
    read, units, others, built, scripts = {}, 0, set(), set(), set()
    for line in open(messages, encoding="utf-8"):
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact" or message["profile"]["test"]:
            continue
        if not inside(message["manifest_path"], here):
            continue
        root = os.path.realpath(os.path.dirname(message["manifest_path"]))
        if "custom-build" in message["target"]["kind"]:
            scripts.add(root)
            continue
        built.add(root)
        for name in message["filenames"]:
            stem = os.path.basename(name)
            if not stem.endswith(".rmeta"):
                continue
            stem = stem[len("lib"):-len(".rmeta")] if stem.startswith("lib") else stem[:-len(".rmeta")]
            found = glob.glob(os.path.join(glob.escape(os.path.dirname(name)), glob.escape(stem) + ".d"))
            if not found:
                print(f"check-lines-compiled: no dependency file for {name}", file=sys.stderr)
                sys.exit(2)
            units += 1
            for source in sources(found[0]):
                for base in (here, root):
                    if os.path.isfile(os.path.join(base, source)):
                        break
                else:
                    print(f"check-lines-compiled: {found[0]} names {source}, which is no file", file=sys.stderr)
                    sys.exit(2)
                written = os.path.normpath(os.path.join(base, source))
                f = os.path.realpath(written)
                # The crate that answers for the file: the one that compiles it when the table has
                # it, else the table's crate in whose directory the file lies (as written or as
                # the links resolve).
                crate = root if root in crates else crate_of(f) or crate_of(written)
                if crate:
                    read.setdefault(f, set()).add((crate, root in crates))
                else:
                    others.add(f)
    return read, units, others, built, scripts

bad, seen, used, built, scripts = [], {}, set(), set(), set()
for at in range(3, len(sys.argv), 2):
    label, messages = sys.argv[at], sys.argv[at + 1]
    read, units, others, built_here, scripts_here = read_by(messages)
    built |= built_here
    scripts |= scripts_here
    if not units or not read:
        print(f"check-lines-compiled: {label}: the compiler's lists name no file of the table's crates", file=sys.stderr)
        sys.exit(2)
    counted = left = data = outside = 0
    for f in sorted(read):
        whats = set()
        for crate, compiles in sorted(read[f]):
            mine = {what for what, line in made.get(f, ()) if line in lines_of[crate]} & KNOWN
            if mine:
                whats |= mine
            elif name_of(f) in DATA or name_of(f) in DATA_OPTIONAL:
                whats.add("data")
                used.add(("data", name_of(f)))
            elif name_of(f) in OUTSIDE and not compiles:
                whats.add("outside")
                used.add(("outside", name_of(f)))
            else:
                elsewhere = {what for what, _ in made.get(f, ())}
                why = ("the counter counts it for another crate only" if elsewhere & KNOWN
                       else "the counter takes it for test code" if elsewhere
                       else "the counter does not read it" if f.endswith(".rs")
                       else "the counter does not read it and it is not in the list of data files")
                where = f"into {os.path.relpath(crate, here)}" if compiles else "by a crate outside the table"
                bad.append(f"check-lines-compiled: {label}: {name_of(f)}: compiled outside the tests {where}, and {why}")
        counted += "counted" in whats
        left += whats == {"left out by the table"}
        data += whats == {"data"}
        outside += whats == {"outside"}
        seen.setdefault(f, set()).update(crate for crate, _ in read[f])
    print(f"check-lines-compiled: {label}: {len(read)} files read by the compiler in {units} targets: {counted} counted, "
          f"{left} left out by the table, {data} data files, {outside} listed as code of a crate outside the table; "
          f"{len(others)} more files of crates outside the table not judged")

# The other direction: the files the counter counts (or the table leaves out) that the compiler
# read in no configuration.
known = sorted(f for f, whats in made.items() if {w for w, _ in whats} & KNOWN and crate_of(f))
unread = [f for f in known if f not in seen]
for f in unread:
    whats = {w for w, _ in made[f]}
    what = ("left out of one line of the table and listed by another" if KNOWN <= whats
            else "counted" if "counted" in whats else "left out by the table")
    if name_of(f) in UNREAD:
        used.add(("unread", name_of(f)))
        print(f"check-lines-compiled: {name_of(f)}: {what}, read by the compiler in no configuration, and listed as such")
    else:
        bad.append(f"check-lines-compiled: {name_of(f)}: {what}, and read by the compiler in no configuration")

# The crates: every crate of the table is built; every crate of this repository has a line in the
# table or a reason not to; a crate of the table has no build script without a reason.
for c in sorted(crates - built):
    bad.append(f"check-lines-compiled: {name_of(c)}: a crate of the table that no configuration builds")
packages = set(built)
metadata = json.load(open(sys.argv[2], encoding="utf-8"))
root_of, package_of = {}, {}
for package in metadata["packages"]:
    root = os.path.realpath(os.path.dirname(package["manifest_path"]))
    root_of[package["id"]] = root
    package_of[package["id"]] = package
    if not inside(root, here):
        continue
    packages.add(root)
    if any("custom-build" in target["kind"] for target in package["targets"]):
        scripts.add(root)
target_dir = os.path.realpath(os.environ.get("CARGO_TARGET_DIR") or "target")
manifests = {}  # directory: its Cargo.toml, read (the root's too)
for d, dirs, files in os.walk(here):
    dirs[:] = [x for x in dirs if x not in (".git", "target", "node_modules")
               and os.path.realpath(os.path.join(d, x)) != target_dir]
    if "Cargo.toml" in files:
        try:
            manifest = tomllib.load(open(os.path.join(d, "Cargo.toml"), "rb"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            print(f"check-lines-compiled: {name_of(os.path.join(d, 'Cargo.toml'))}: cannot be read: {error}", file=sys.stderr)
            sys.exit(2)
        manifests[os.path.realpath(d)] = manifest
        if "package" in manifest and os.path.realpath(d) != here:
            packages.add(os.path.realpath(d))
for p in sorted(packages):
    if p in crates:
        continue
    if name_of(p) in UNJUDGED:
        used.add(("unjudged", name_of(p)))
    else:
        bad.append(f"check-lines-compiled: {name_of(p)}: a crate of this repository with no line in the table, "
                   f"and not in the list of crates outside the table")

# The kinds of the crates outside the table. "outside the artefact": no crate of the table reaches
# it through normal or build dependencies (all targets, every feature, through any crate).
OUTSIDE_THE_ARTEFACT, VENDORED = "outside the artefact", "vendored"
nodes = {node["id"]: node for node in (metadata.get("resolve") or {}).get("nodes", [])}
if not nodes:
    print("check-lines-compiled: cargo metadata gives no dependency graph", file=sys.stderr)
    sys.exit(2)
def label(i):
    """A package in a chain: its directory when it lies in this repository, else its name and version."""
    if inside(root_of[i], here):
        return name_of(root_of[i])
    return f"{package_of[i]['name']} {package_of[i]['version']}"

reached = {}  # package id: the chain from a crate of the table to it
todo = sorted(i for i, r in root_of.items() if r in crates)
for i in todo:
    reached[i] = [label(i)]
while todo:
    i = todo.pop()
    for dep in nodes[i]["deps"]:
        if dep["pkg"] in reached or not any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
            continue
        reached[dep["pkg"]] = reached[i] + [label(dep["pkg"])]
        todo.append(dep["pkg"])
chain_to = {}
for i, chain in reached.items():
    chain_to.setdefault(root_of[i], chain)

# The sources of those packages: the crates.io registry, or a path inside this repository. Any
# other source (git, another registry, a path outside the repository) holds files the check never
# reads, so it fails unless it is listed.
from_registry = from_path = from_listed = 0
for i, chain in sorted(reached.items(), key=lambda item: item[1]):
    source = package_of[i].get("source")
    if source == CRATES_IO:
        from_registry += 1
        continue
    if source is None and inside(root_of[i], here):
        from_path += 1
        continue
    key = f"{package_of[i]['name']} {package_of[i]['version']} {source or 'path ' + root_of[i]}"
    if key in SOURCES:
        used.add(("source", key))
        from_listed += 1
        continue
    bad.append(f"check-lines-compiled: {key}: neither from the crates.io registry nor from a path inside this "
               f"repository, and a normal or build dependency of the crate of the table {chain[0]} "
               f"({' -> '.join(chain)}), and not in the list of other sources")

def vendored_record(name):
    """None when the directory is the crate its record in vendor/ names, else what is wrong."""
    d = os.path.join(here, name)
    if os.path.dirname(name) != "vendor":
        return "it does not lie directly in vendor/"
    try:
        package = tomllib.load(open(os.path.join(d, "Cargo.toml"), "rb")).get("package", {})
    except (OSError, tomllib.TOMLDecodeError) as error:
        return f"its Cargo.toml cannot be read: {error}"
    crate, version = package.get("name"), package.get("version")
    if os.path.basename(name) != f"{crate}-{version}":
        return f"its directory is not named after the name and version of its Cargo.toml ({crate} {version})"
    try:
        listed = {tuple(l.split()[:2]) for l in open(os.path.join(here, "vendor/CRATES.txt"), encoding="utf-8")
                  if l.strip() and not l.lstrip().startswith("#")}
        record = {}
        for l in open(os.path.join(here, "vendor/MANIFEST.sha256"), encoding="utf-8"):
            digest, _, path = l.rstrip("\n").partition("  ")
            record[path] = digest
    except OSError as error:
        return f"the record in vendor/ cannot be read: {error}"
    if (crate, version) not in listed:
        return "no line of vendor/CRATES.txt names it"
    if not os.path.isfile(os.path.join(d, "Cargo.toml.orig")):
        return "it holds no Cargo.toml.orig, which every published crate holds"
    prefix = os.path.basename(name) + "/"
    present = {}
    for top, dirs, files in os.walk(d):
        for x in dirs + files:
            if os.path.islink(os.path.join(top, x)):
                return f"{name_of(os.path.join(top, x))} is a symbolic link"
        for x in files:
            path = os.path.join(top, x)
            present[prefix + os.path.relpath(path, d)] = hashlib.sha256(open(path, "rb").read()).hexdigest()
    recorded = {p: h for p, h in record.items() if p.startswith(prefix)}
    for p in sorted(set(present) | set(recorded)):
        if p not in recorded:
            return f"vendor/{p} is not in vendor/MANIFEST.sha256"
        if p not in present:
            return f"vendor/{p} is in vendor/MANIFEST.sha256 and is missing"
        if present[p] != recorded[p]:
            return f"vendor/{p} differs from vendor/MANIFEST.sha256"
    return None

kinds = {}
for name, value in sorted(UNJUDGED.items()):
    kind = value[0] if isinstance(value, tuple) and len(value) == 2 else None
    if kind not in (OUTSIDE_THE_ARTEFACT, VENDORED):
        bad.append(f"check-lines-compiled: {name}: in the list of crates outside the table without the kind "
                   f"\"{OUTSIDE_THE_ARTEFACT}\" or \"{VENDORED}\"")
        continue
    kinds[kind] = kinds.get(kind, 0) + 1
    if kind == OUTSIDE_THE_ARTEFACT:
        chain = chain_to.get(os.path.realpath(os.path.join(here, name)))
        if chain:
            bad.append(f"check-lines-compiled: {name}: listed as {OUTSIDE_THE_ARTEFACT}, and a normal or build "
                       f"dependency of the crate of the table {chain[0]} ({' -> '.join(chain)})")
    else:
        wrong = vendored_record(name)
        if wrong:
            bad.append(f"check-lines-compiled: {name}: listed as {VENDORED}, and {wrong}")
# The manifests, as cargo reads them: a build script and a procedural-macro library of each
# package of this repository, also of the workspaces of their own that `cargo metadata` does not
# hold.
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")

def has_build_script(d, manifest):
    """Whether the package of this manifest has a build script: `build` names one (or is true), or
    `build` is not given and build.rs lies beside the manifest."""
    build = manifest["package"].get("build") if isinstance(manifest.get("package"), dict) else None
    if build is None:
        return os.path.isfile(os.path.join(d, "build.rs"))
    return bool(build) if isinstance(build, list) else build is not False

def is_proc_macro(manifest):
    lib = manifest.get("lib")
    return isinstance(lib, dict) and (lib.get("proc-macro") is True or lib.get("proc_macro") is True)

def path_dependencies(manifest):
    """(table, name, path) for each dependency, patch or replacement of a manifest given by a path."""
    tables = [(t, manifest.get(t)) for t in DEPENDENCY_TABLES]
    for target, value in (manifest.get("target") or {}).items():
        if isinstance(value, dict):
            tables += [(f"target.{target}.{t}", value.get(t)) for t in DEPENDENCY_TABLES]
    tables.append(("workspace.dependencies", (manifest.get("workspace") or {}).get("dependencies")))
    tables += [(f"patch.{r}", value) for r, value in (manifest.get("patch") or {}).items()]
    tables.append(("replace", manifest.get("replace")))
    for table, entries in tables:
        if isinstance(entries, dict):
            for name, spec in entries.items():
                if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                    yield table, name, spec["path"]

repo_macros = set()
for d, manifest in manifests.items():
    if "package" not in manifest:
        continue
    if has_build_script(d, manifest):
        scripts.add(d)
    if is_proc_macro(manifest):
        repo_macros.add(d)

# Build scripts: in any crate of this repository, of the table or not.
for c in sorted(scripts):
    if name_of(c) in BUILD_SCRIPTS:
        used.add(("build script", name_of(c)))
    elif c in crates:
        bad.append(f"check-lines-compiled: {name_of(c)}: a crate of the table with a build script, "
                   f"and not in the list of build scripts")
    else:
        bad.append(f"check-lines-compiled: {name_of(c)}: a crate of this repository with a build script, "
                   f"and not in the list of build scripts")

# The whole dependency graph: every package that a crate of this repository reaches through any
# kind of dependency, with the chain from it.
anywhere = {}
todo = sorted(i for i, r in root_of.items() if inside(r, here))
for i in todo:
    anywhere[i] = [label(i)]
while todo:
    i = todo.pop()
    for dep in nodes.get(i, {"deps": []})["deps"]:
        if dep["pkg"] not in anywhere:
            anywhere[dep["pkg"]] = anywhere[i] + [label(dep["pkg"])]
            todo.append(dep["pkg"])

def source_key(i):
    source = package_of[i].get("source")
    return f"{package_of[i]['name']} {package_of[i]['version']} {source or 'path ' + root_of[i]}"

# The sources of the whole graph: the rule above, for every kind of dependency of every crate of
# this repository. A package of the table's closure has failed above already, with its chain.
graph_registry = graph_path = graph_listed = 0
for i in sorted(package_of, key=lambda i: anywhere.get(i, [label(i)])):
    source = package_of[i].get("source")
    if source == CRATES_IO:
        graph_registry += 1
    elif source is None and inside(root_of[i], here):
        graph_path += 1
    elif source_key(i) in SOURCES:
        used.add(("source", source_key(i)))
        graph_listed += 1
    elif i not in reached:
        chain = anywhere.get(i, [label(i)])
        bad.append(f"check-lines-compiled: {source_key(i)}: neither from the crates.io registry nor from a path inside "
                   f"this repository, and a dependency of the crate of this repository {chain[0]} "
                   f"({' -> '.join(chain)}), and not in the list of other sources")

# A dependency given by a path outside this repository in any Cargo.toml of it, also of a
# workspace of its own. One that cargo metadata holds is judged by the rule above.
known_roots = set(root_of.values())
manifest_outside = manifest_listed = 0
for d, manifest in sorted(manifests.items()):
    for table, dep, path in path_dependencies(manifest):
        target = os.path.realpath(os.path.join(d, path))
        if inside(target, here) or target in known_roots:
            continue
        try:
            package = tomllib.load(open(os.path.join(target, "Cargo.toml"), "rb")).get("package", {})
        except (OSError, tomllib.TOMLDecodeError):
            package = {}
        name, version = package.get("name"), package.get("version")
        key = (f"{name if isinstance(name, str) else '?'} {version if isinstance(version, str) else '?'} "
               f"path {target}")
        manifest_outside += 1
        if key in SOURCES:
            used.add(("source", key))
            manifest_listed += 1
            continue
        bad.append(f"check-lines-compiled: {key}: a path dependency outside this repository ([{table}] {dep} "
                   f"in {name_of(os.path.join(d, 'Cargo.toml'))}), and not in the list of other sources")

# Procedural macros: none of this repository unless listed; the ones from outside it pinned.
outside_macros = pinned = 0
for i, package in sorted(package_of.items(), key=lambda item: anywhere.get(item[0], [label(item[0])])):
    if not any("proc-macro" in target["kind"] for target in package["targets"]):
        continue
    if inside(root_of[i], here):
        repo_macros.add(root_of[i])
        continue
    outside_macros += 1
    registry = package.get("source") == CRATES_IO
    key = f"{package['name']} {package['version']}" if registry else source_key(i)
    if key in PROC_MACROS:
        used.add(("proc macro", key))
        pinned += 1
        continue
    chain = anywhere.get(i, [label(i)])
    where = "from the crates.io registry" if registry else "from outside the crates.io registry"
    bad.append(f"check-lines-compiled: {key}: a procedural macro {where} in the dependency graph of this "
               f"repository ({' -> '.join(chain)}), and not in the pinned list of procedural macros")
for c in sorted(repo_macros):
    if name_of(c) in PROC_MACRO_CRATES:
        used.add(("proc-macro crate", name_of(c)))
    else:
        bad.append(f"check-lines-compiled: {name_of(c)}: a procedural-macro crate of this repository, "
                   f"and not in the list of procedural-macro crates")

LISTS = (("data", DATA, "data files"), ("outside", OUTSIDE, "files of crates outside the table"),
         ("unread", UNREAD, "files that no configuration reads"),
         ("unjudged", UNJUDGED, "crates outside the table"), ("build script", BUILD_SCRIPTS, "build scripts"),
         ("source", SOURCES, "other sources"),
         ("proc-macro crate", PROC_MACRO_CRATES, "procedural-macro crates of this repository"),
         ("proc macro", PROC_MACROS, "pinned procedural macros"))
for kind, entries, which in LISTS:
    for name in sorted(set(entries) - {n for k, n in used if k == kind}):
        bad.append(f"check-lines-compiled: {name}: in the list of {which}, and no run finds it as one")

for c in sorted(crates):
    r = sum(1 for f in seen if c in seen[f])
    k = sum(1 for f in known if crate_of(f) == c)
    u = sum(1 for f in unread if crate_of(f) == c)
    print(f"check-lines-compiled: {name_of(c)}: {r} read by the compiler, {k} counted or left out "
          f"by the table, {u} of those read in no configuration")
print(f"check-lines-compiled: {len(crates)} crates of the table, {len(packages - crates)} crates of this repository "
      f"outside it, {len(scripts & crates)} build scripts in crates of the table")
print(f"check-lines-compiled: listed outside the table: {kinds.get(OUTSIDE_THE_ARTEFACT, 0)} {OUTSIDE_THE_ARTEFACT}, "
      f"{kinds.get(VENDORED, 0)} {VENDORED}; {len(reached)} packages in the normal and build dependencies of "
      f"the crates of the table")
print(f"check-lines-compiled: the sources of those packages: {from_registry} the crates.io registry, {from_path} "
      f"paths inside this repository, {from_listed} listed as other sources")
print(f"check-lines-compiled: the whole dependency graph of this repository's crates: {len(package_of)} packages, "
      f"{graph_registry} the crates.io registry, {graph_path} paths inside this repository, {graph_listed} listed as "
      f"other sources; path dependencies outside this repository in its manifests beyond that graph: "
      f"{manifest_outside}, {manifest_listed} listed")
print(f"check-lines-compiled: build scripts in crates of this repository: {len(scripts)}; procedural-macro crates of "
      f"this repository: {len(repo_macros)}; procedural macros from outside it: {outside_macros}, {pinned} pinned")
for text in bad:
    print(text, file=sys.stderr)
if bad:
    sys.exit(1)
print("check-lines-compiled: none taken for test code, none unknown to the counter, none unread, "
      "every crate judged or listed, in every configuration")
PY
