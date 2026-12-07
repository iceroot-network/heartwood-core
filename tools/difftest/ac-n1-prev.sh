#!/bin/bash
# The PREV build step of `make nminus1`: the previous release's replayer, built in a scratch checkout of its
# commit (never this worktree), and its pool probe (ac-n1-pool, beside the replayer). Usage: ac-n1-prev.sh REPO PREV TREE TARGET_DIR
# The build goes through the caller's runner (HW_RUNNER, for example the build lock and `heavy`). The binary's
# path is the last line printed. Nothing is fetched: the commit must be in REPO already.
set -eu
repo=$1; prev=$2; tree=$3; target=$4
here=$(cd "$(dirname "$0")" && pwd)
git -C "$repo" cat-file -e "$prev^{commit}" 2>/dev/null || { echo "ac-n1-prev: $prev is not a commit of $repo" >&2; exit 2; }
full=$(git -C "$repo" rev-parse "$prev^{commit}")
if [ ! -e "$tree/.git" ]; then
    mkdir -p "$(dirname "$tree")"
    git -C "$repo" worktree add --detach "$tree" "$full" >&2
fi
# The scratch tree is this tool's alone: put it at the commit with nothing of an earlier overlay in it.
git -C "$tree" checkout -q -- tools/difftest/Cargo.toml
rm -f "$tree/tools/difftest/src/bin/ac_n1_replay.rs" "$tree/tools/difftest/src/bin/ac_n1_pool.rs"
git -C "$tree" checkout -q --detach "$full"
mkdir -p "$tree/tools/difftest/src/bin"
cp "$here/overlay/ac_n1_replay.rs" "$tree/tools/difftest/src/bin/ac_n1_replay.rs"
# The pool's probe is the same source with the lines of this release's pool context that the previous one does not
# have (they end in the words "current release only") taken out.
grep -v '// current release only$' "$here/overlay/ac_n1_pool.rs" > "$tree/tools/difftest/src/bin/ac_n1_pool.rs"
printf '\n[[bin]]\nname = "ac-n1-replay"\npath = "src/bin/ac_n1_replay.rs"\n\n[[bin]]\nname = "ac-n1-pool"\npath = "src/bin/ac_n1_pool.rs"\n' >> "$tree/tools/difftest/Cargo.toml"
cd "$tree"
export CARGO_TARGET_DIR="$target"
# shellcheck disable=SC2086
${HW_RUNNER:-} cargo build --release --locked -q -p heartwood-difftest --bin ac-n1-replay --bin ac-n1-pool >&2
echo "$target/release/ac-n1-replay"
