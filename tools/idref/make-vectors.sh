#!/usr/bin/env bash
# make-vectors.sh: the specification vectors from the specification.
#
#   tools/idref/make-vectors.sh            plan, sign, repeat until no key or signature is missing,
#                                          then generate and check
#   tools/idref/make-vectors.sh check      check the committed files only (no signing)
#
# The Python side has no ML-DSA. It plans the keys and the messages it needs (`plan`), tools/sign-fixtures
# signs them from the public seeds and checks every signature with both verifiers, and the next plan reads
# the result; messages that depend on earlier signatures (a transaction id covers its proofs; a block id
# covers its transactions) take one more round each. When no request is missing, `plan` writes exactly the
# requests that are used, `sign-fixtures` signs those, and `generate` writes vectors/id/.
#
# SIGN_FIXTURES names a built tools/sign-fixtures binary. Without it the script builds one under
# CARGO_TARGET_DIR (set it to a directory on the build volume; nothing is built inside the repository).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
cd "$here"
fix="$repo/vectors/id/fixtures"

if [ "${1:-}" = check ]; then
    python3 -m idref.vectors check
    exit $?
fi

sf=${SIGN_FIXTURES:-}
if [ -z "$sf" ]; then
    : "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to a build directory outside the repository, or set SIGN_FIXTURES}"
    (cd "$repo/tools/sign-fixtures" && cargo build --release --locked)
    sf="$CARGO_TARGET_DIR/release/sign-fixtures"
fi

mkdir -p "$fix"
for round in 1 2 3 4 5 6 7 8; do
    rc=0
    python3 -m idref.vectors plan || rc=$?
    if [ "$rc" = 0 ]; then
        break
    fi
    [ "$rc" = 3 ] || exit "$rc"
    "$sf" sign "$fix/sign-requests.json" "$fix/signatures.json"
done
[ "$rc" = 0 ] || { echo "make-vectors: the plan did not settle in 8 rounds" >&2; exit 1; }
# the settled plan lists exactly the requests that are used: sign those alone
"$sf" sign "$fix/sign-requests.json" "$fix/signatures.json"
"$sf" verify "$fix/signatures.json"
python3 -m idref.vectors generate
python3 -m idref.vectors check
