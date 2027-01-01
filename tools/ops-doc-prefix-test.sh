#!/usr/bin/env bash
# The loopback block of `make ops-doc-check` and `make ops-doc-check-paths`: OPS_DOC_PREFIX when it
# is given, else HEARTWOOD_DEVNET_PREFIX from the environment, else 127.49.0; the two given apart
# are refused, naming OPS_DOC_PREFIX, before anything is built. Dry runs only (`make -n`): nothing
# is built or run, at any hour.
set -euo pipefail
cd "$(dirname "$0")/.."
# The recipe lines `make -n <target>` prints with `env` and the variables given in front.
dry() {
    local target=$1
    shift
    env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS -u OPS_DOC_PREFIX -u HEARTWOOD_DEVNET_PREFIX "$@" \
        make -n --no-print-directory "$target" 2>&1
}
# The blocks the dry run of `target` hands the guide's check, one line each.
blocks() {
    grep -o "HEARTWOOD_DEVNET_PREFIX='[^']*' OPS_DOC_BINARY" <<<"$1" | sed "s/^[^']*'//; s/'.*//"
}
want() {
    local what=$1 wanted=$2 out=$3
    local got
    got=$(blocks "$out" | tr '\n' ' ')
    if [[ $got != "$wanted" ]]; then
        echo "ops-doc-prefix-test: $what: wanted the blocks '$wanted', got '$got'" >&2
        echo "$out" >&2
        exit 1
    fi
}
want "no prefix" "127.49.0 " "$(dry ops-doc-check)"
want "the environment's" "127.49.67 " "$(dry ops-doc-check HEARTWOOD_DEVNET_PREFIX=127.49.67)"
want "the make variable" "127.49.68 " "$(dry ops-doc-check OPS_DOC_PREFIX=127.49.68)"
want "both alike" "127.49.67 " \
    "$(dry ops-doc-check HEARTWOOD_DEVNET_PREFIX=127.49.67 OPS_DOC_PREFIX=127.49.67)"
want "paths, the environment's" "127.49.67 127.49.67 " \
    "$(dry ops-doc-check-paths HEARTWOOD_DEVNET_PREFIX=127.49.67)"
for target in ops-doc-check ops-doc-check-paths; do
    if out=$(dry "$target" HEARTWOOD_DEVNET_PREFIX=127.49.67 OPS_DOC_PREFIX=127.49.68); then
        echo "ops-doc-prefix-test: $target: two blocks given apart were not refused" >&2
        echo "$out" >&2
        exit 1
    fi
    grep -q "HEARTWOOD_DEVNET_PREFIX=127.49.67 is not OPS_DOC_PREFIX=127.49.68" <<<"$out" || {
        echo "ops-doc-prefix-test: $target: the refusal does not name both: $out" >&2
        exit 1
    }
    if [[ $out == *"cargo build"* ]]; then
        echo "ops-doc-prefix-test: $target: refused only after the build: $out" >&2
        exit 1
    fi
done
echo "ops-doc-prefix-test: ok"
