#!/usr/bin/env bash
# check-layers.sh: the dependency edges between the workspace's crates follow the layer map, no
# async runtime, storage or HTTP crate is in the dependency tree of the consensus crates, only the
# store and the pool use SQLite directly, and the forger's tree holds no node crate and builds the
# peer-to-peer crate without its `node` feature; heartwood-api's in-memory listings (its `search`
# module) read no store connection.
#
#   tools/check-layers.sh
#
# Each workspace crate may depend (normal and build dependencies) only on the crates its rule
# lists; development dependencies are not checked. A crate without a rule fails the check, so a new
# crate needs a rule here first. Some external crates may be a direct dependency of named crates
# only (ONLY_UNDER). Needs cargo on PATH; reads the lockfile only (--locked --offline).
set -euo pipefail
cd "$(dirname "$0")/.."

# crate: the workspace crates it may depend on
declare -A ALLOWED=(
    [heartwood-primitives]=""
    [heartwood-crypto]="heartwood-primitives"
    [heartwood-kernel]="heartwood-crypto"
    [heartwood-logger]="heartwood-kernel"
    # The finality rules (the tally, the predicates, the comparison of branches): pure functions of headers and sets, no clock, no I/O and no node crate.
    [heartwood-finality]="heartwood-crypto heartwood-primitives"
    [heartwood-state]="heartwood-crypto heartwood-kernel heartwood-primitives heartwood-finality"
    [heartwood-transactions]="heartwood-crypto heartwood-kernel heartwood-state heartwood-primitives"
    [heartwood-p2p-wire]="heartwood-crypto heartwood-kernel heartwood-primitives"
    [heartwood-database]="heartwood-crypto heartwood-kernel"
    [heartwood-pool]="heartwood-crypto heartwood-kernel heartwood-state heartwood-transactions"
    [heartwood-blockchain]="heartwood-crypto heartwood-kernel heartwood-state heartwood-transactions heartwood-database heartwood-pool heartwood-p2p heartwood-finality"
    [heartwood-p2p]="heartwood-crypto heartwood-kernel heartwood-p2p-wire heartwood-primitives"
    [heartwood-api]="heartwood-crypto heartwood-kernel heartwood-state heartwood-transactions heartwood-database heartwood-pool heartwood-p2p heartwood-primitives"
    # The indexer: its own SQLite, a validating non-forging follower of one relay (the processor and the follower of the
    # blockchain crate, the peer client of p2p), the search routes and the event stream. No database crate, no api crate.
    [heartwood-indexer]="heartwood-crypto heartwood-kernel heartwood-primitives heartwood-state heartwood-transactions heartwood-blockchain heartwood-p2p-wire heartwood-p2p"
    [heartwood-core]="heartwood-crypto heartwood-kernel heartwood-logger heartwood-state heartwood-transactions heartwood-database heartwood-pool heartwood-p2p-wire heartwood-p2p heartwood-blockchain heartwood-api heartwood-forger heartwood-cli heartwood-primitives heartwood-indexer heartwood-update"
    # The encrypted key file: the seeds' public keys and ids come from the primitives crate, nothing else.
    [heartwood-keystore]="heartwood-primitives heartwood-memlock"
    # The memory of the secrets: pages locked out of swap, wiped on drop. It depends on no
    # workspace crate, and it holds the one unsafe module (mmap, mlock) the secret handling needs.
    [heartwood-memlock]=""
    [heartwood-forger]="heartwood-crypto heartwood-kernel heartwood-keystore heartwood-memlock heartwood-p2p-wire heartwood-p2p heartwood-primitives heartwood-finality"
    [heartwood-cli]="heartwood-crypto heartwood-kernel heartwood-keystore heartwood-memlock heartwood-primitives"
    [heartwood-difftest]="heartwood-primitives heartwood-crypto heartwood-kernel heartwood-logger heartwood-p2p heartwood-p2p-wire heartwood-state heartwood-transactions heartwood-database heartwood-pool heartwood-blockchain heartwood-api heartwood-core heartwood-forger heartwood-cli heartwood-finality"
    # The attack tool builds against the product's codecs; no product crate depends on it.
    [heartwood-attack]="heartwood-crypto heartwood-kernel heartwood-p2p heartwood-p2p-wire"
    # The offline half of `heartwood update` (the signed channel file and checksums, the archive reader,
    # the swap and the rollback): the ML-DSA-65 verifier of the primitives crate, nothing else.
    [heartwood-update]="heartwood-primitives"
    # The transaction generator builds with the client's crate alone.
    [heartwood-txgen]="heartwood-crypto heartwood-primitives"
)
# external crate: the only workspace crates that may depend on it directly
declare -A ONLY_UNDER=(
    [tokio-tungstenite]="heartwood-p2p"
    [rustls]="heartwood-p2p heartwood-core"
    [tokio-rustls]="heartwood-p2p heartwood-core"
    [axum]="heartwood-api heartwood-indexer"
    [hyper]="heartwood-api"
    [hyper-util]="heartwood-api"
    [clap]="heartwood-cli heartwood-core heartwood-attack heartwood-txgen"
    [nix]="heartwood-cli heartwood-memlock"
    [argon2]="heartwood-keystore"
    [chacha20poly1305]="heartwood-keystore"
)
# The forger links only the session and the transport of heartwood-p2p: none of these crates may
# be in its normal dependency tree, and heartwood-p2p is built there without `node`.
FORGER_FORBIDDEN="heartwood-state heartwood-transactions heartwood-pool heartwood-database heartwood-blockchain heartwood-api"
# The consensus crates, and the crates none of them may pull in.
CONSENSUS="heartwood-primitives heartwood-kernel heartwood-state heartwood-transactions heartwood-finality"
FORBIDDEN="tokio rusqlite axum hyper"
# The only workspace crates that may depend on SQLite directly (normal dependencies).
SQLITE_USERS="heartwood-database heartwood-pool heartwood-indexer"

fail=0
metadata=$(mktemp)
trap 'rm -f "$metadata"' EXIT
cargo metadata --locked --offline --format-version 1 --no-deps >"$metadata"
members=$(python3 -c 'import json,sys; print(" ".join(p["name"] for p in json.load(open(sys.argv[1]))["packages"]))' "$metadata")
for crate in $members; do
    if [ -z "${ALLOWED[$crate]+set}" ]; then
        echo "check-layers: $crate has no layer rule" >&2
        fail=1
        continue
    fi
    deps=$(python3 - "$metadata" "$crate" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
pkg = next(p for p in meta["packages"] if p["name"] == sys.argv[2])
names = {p["name"] for p in meta["packages"]}
print(" ".join(sorted({d["name"] for d in pkg["dependencies"] if d["name"] in names and d.get("kind") != "dev"})))
PY
)
    for dep in $deps; do
        case " ${ALLOWED[$crate]} " in
            *" $dep "*) ;;
            *) echo "check-layers: $crate depends on $dep, which its layer does not allow" >&2; fail=1 ;;
        esac
    done
    external=$(python3 - "$metadata" "$crate" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
pkg = next(p for p in meta["packages"] if p["name"] == sys.argv[2])
print(" ".join(sorted({d["name"] for d in pkg["dependencies"] if d.get("kind") != "dev"})))
PY
)
    for dep in $external; do
        if [ -n "${ONLY_UNDER[$dep]+set}" ]; then
            case " ${ONLY_UNDER[$dep]} " in
                *" $crate "*) ;;
                *) echo "check-layers: $crate depends on $dep, which only ${ONLY_UNDER[$dep]} may" >&2; fail=1 ;;
            esac
        fi
    done
    echo "check-layers: $crate -> ${deps:-(no workspace crate)}"
done

# Crates that are out of the workspace until their milestone (the Makefile's EXCLUDED_UNTIL). The
# list is exact names and nothing else: a crate on it is reported on a SKIPPED line and its checks
# do not run; a crate that has a layer rule, is not a member and is not on it fails the check
# (closed on any other crate); a member on it fails too (remove the entry when the crate returns).
# Remove each entry as its crate returns. The list must be empty before the battery.
EXCLUDED_CRATES=(
    heartwood-attack
)
is_member() { local c; for c in $members; do [ "$c" = "$1" ] && return 0; done; return 1; }
is_excluded() { local c; for c in "${EXCLUDED_CRATES[@]}"; do [ "$c" = "$1" ] && return 0; done; return 1; }
# checked CRATE: 0 when the crate is a member (its checks run); 1 when it is on the excluded list
# (its SKIPPED line is printed once, below); otherwise it fails the check and returns 1.
checked() {
    if is_member "$1"; then
        return 0
    elif is_excluded "$1"; then
        return 1
    fi
    echo "check-layers: $1 is not a workspace member and is not on the excluded list" >&2
    fail=1
    return 1
}
for crate in "${EXCLUDED_CRATES[@]}"; do
    if is_member "$crate"; then
        echo "check-layers: $crate is a workspace member but is still on the excluded list; remove the entry" >&2
        fail=1
    else
        echo "check-layers: SKIPPED $crate (excluded until its milestone: its layer, dependency-tree and forger checks do not run)"
    fi
done
for crate in "${!ALLOWED[@]}"; do
    is_member "$crate" || is_excluded "$crate" ||
        { echo "check-layers: $crate has a layer rule, is not a workspace member and is not on the excluded list" >&2; fail=1; }
done

for crate in $CONSENSUS; do
    checked "$crate" || continue
    tree=$(cargo tree --locked --offline -p "$crate" -e normal,build --prefix none --format '{p}' | awk '{print $1}' | sort -u)
    for bad in $FORBIDDEN; do
        if grep -qx "$bad" <<<"$tree"; then
            echo "check-layers: $bad is in the dependency tree of $crate" >&2
            fail=1
        fi
    done
done
# The crates that depend on rusqlite directly: the lines of depth 1 of its inverted tree.
direct=$({ cargo tree --locked --offline --workspace -i rusqlite -e normal --depth 1 \
    --prefix depth --format '{p}' 2>/dev/null || true; } |
    awk '/^1/ { sub(/^1/, ""); print $1 }' | sort -u)
for crate in $direct; do
    case " $SQLITE_USERS " in
        *" $crate "*) ;;
        *) echo "check-layers: $crate depends on rusqlite directly; only $SQLITE_USERS may" >&2; fail=1 ;;
    esac
done
# shellcheck disable=SC2086,SC2116  # the list on one line
users=$(echo $direct)
echo "check-layers: rusqlite is used directly by ${users:-no crate}"

if checked heartwood-forger; then
    forger_tree=$(cargo tree --locked --offline -p heartwood-forger -e normal,build --prefix none --format '{p}' |
        awk '{print $1}' | sort -u)
    for bad in $FORGER_FORBIDDEN; do
        if grep -qx "$bad" <<<"$forger_tree"; then
            echo "check-layers: $bad is in the dependency tree of heartwood-forger" >&2
            fail=1
        fi
    done
    if cargo tree --locked --offline -p heartwood-forger -e features,normal -i heartwood-p2p --prefix none |
        grep -q 'heartwood-p2p feature "node"'; then
        echo "check-layers: heartwood-forger builds heartwood-p2p with its node feature" >&2
        fail=1
    fi
    echo "check-layers: heartwood-forger links no node crate and heartwood-p2p without node"

    # The `malicious` feature must reach no workspace crate the forger does not reach without it.
    forger_malicious=$(cargo tree --locked --offline -p heartwood-forger --features malicious \
        -e normal,build --prefix none --format '{p}' | awk '{print $1}' | sort -u)
    new_crates=$(comm -13 <(echo "$forger_tree") <(echo "$forger_malicious") | grep '^heartwood-' || true)
    if [ -n "$new_crates" ]; then
        echo "check-layers: the malicious feature adds workspace crates to heartwood-forger: $new_crates" >&2
        fail=1
    fi
    echo "check-layers: the malicious feature adds no workspace crate to heartwood-forger"
fi

# heartwood-api's `search` module serves the listings over the state: it reads the published
# state and the productivity seam only, never the store's connections, so it never waits on them.
SEARCH=packages/api/src/search
if [ -d "$SEARCH" ]; then
    if grep -rnwE 'heartwood_database|Readers|Reader|history' "$SEARCH"; then
        echo "check-layers: heartwood-api's search module reads the store (above)" >&2
        fail=1
    else
        echo "check-layers: heartwood-api's search module reads no store connection"
    fi
fi

# The secret memory crate holds all its unsafe code in one file, map.rs. A lint level alone would
# let a later edit add an `allow` to another module of the crate; this check does not. The unit
# tests (tests.rs, compiled only for tests) may read a freed-looking vector's bytes and nothing else.
MEMLOCK_SRC=packages/memlock/src
if [ -d "$MEMLOCK_SRC" ]; then
    stray=$(grep -rnE '(allow|expect)\(unsafe_code\)|unsafe[[:space:]]*(\{|impl|fn|trait|extern)' \
        "$MEMLOCK_SRC" --include='*.rs' |
        grep -vE "^$MEMLOCK_SRC/(map|tests)\.rs:" || true)
    if [ -n "$stray" ]; then
        echo "check-layers: unsafe code outside packages/memlock/src/map.rs:" >&2
        echo "$stray" >&2
        fail=1
    else
        echo "check-layers: the unsafe code of heartwood-memlock is in map.rs alone"
    fi
fi

[ "$fail" = 0 ] && echo "check-layers: every edge follows the layers; no $FORBIDDEN in $CONSENSUS"
exit "$fail"
