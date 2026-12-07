#!/usr/bin/env bash
# make-signed-vectors.sh: the signed set (vectors/ac-signed) from the model and public seeds.
#
#   tools/seedbed-model/make-signed-vectors.sh            plan, sign, repeat until no key or signature is missing,
#                                                         then write the set and check it
#   tools/seedbed-model/make-signed-vectors.sh check      check the committed files only (no signing tool, no build)
#   tools/seedbed-model/make-signed-vectors.sh verify     check every signature of the committed fixture with both verifiers,
#                                                         and sign the committed requests again: the result is the fixture
#
# The model has no ML-DSA. It plans the keys and the messages it needs (`vectors --signed plan`), tools/sign-fixtures
# signs them from the public seeds and checks every signature with both verifiers, and the next plan reads the result:
# an address follows from a key, a transaction id covers the addresses, and the id of a swap covers the maker's
# signature, so the plan takes a few rounds. When no request is missing, `plan` has written exactly the requests that
# are used, `sign-fixtures` signs those, and `vectors --signed` writes the set.
#
# SIGN_FIXTURES names a built tools/sign-fixtures binary. Without it the script builds one under CARGO_TARGET_DIR (set it
# to a directory on the build volume; nothing is built inside the repository). AC_SIGNED_DIR names another directory
# than vectors/ac-signed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
cd "$here"
out=${AC_SIGNED_DIR:-$repo/vectors/ac-signed}
fix="$out/fixtures"

if [ "${1:-}" = check ]; then
    python3 -B -m seedbed vectors --signed --check "$out"
    exit $?
fi

sf=${SIGN_FIXTURES:-}
if [ -z "$sf" ]; then
    : "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to a build directory outside the repository, or set SIGN_FIXTURES}"
    (cd "$repo/tools/sign-fixtures" && cargo build --release --locked)
    sf="$CARGO_TARGET_DIR/release/sign-fixtures"
fi

if [ "${1:-}" = verify ]; then
    "$sf" verify "$fix/signatures.json"
    again=$(mktemp "${TMPDIR:-/tmp}/ac-signed-fixture.XXXXXX")
    trap 'rm -f "$again"' EXIT
    "$sf" sign "$fix/sign-requests.json" "$again"
    cmp "$again" "$fix/signatures.json"
    echo "make-signed-vectors: signing the committed requests again gives the committed fixture"
    exit 0
fi
[ -z "${1:-}" ] || { echo "usage: make-signed-vectors.sh [check|verify]" >&2; exit 2; }

mkdir -p "$fix"
rc=1
for round in 1 2 3 4 5 6 7 8; do
    rc=0
    python3 -B -m seedbed vectors --signed plan --out "$out" || rc=$?
    if [ "$rc" = 0 ]; then
        break
    fi
    [ "$rc" = 3 ] || exit "$rc"
    "$sf" sign "$fix/sign-requests.json" "$fix/signatures.json"
done
[ "$rc" = 0 ] || { echo "make-signed-vectors: the plan did not settle in 8 rounds" >&2; exit 1; }
# the settled plan lists exactly the requests that are used: sign those alone
"$sf" sign "$fix/sign-requests.json" "$fix/signatures.json"
"$sf" verify "$fix/signatures.json"
python3 -B -m seedbed vectors --signed --out "$out"
python3 -B -m seedbed vectors --signed --check "$out"
