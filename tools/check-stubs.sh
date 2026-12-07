#!/usr/bin/env bash
# check-stubs.sh: the `todo!()` bodies of the packages are the unbuilt code of the validator and
# multisig milestones, and no production path reaches them.
#
#   tools/check-stubs.sh
#
# Three checks over packages/*/src and the traffic generator's sources (tools/txgen/src, which holds
# the stubs of the delegates' and multisig accounts' transactions):
#   1. a `todo!` or `unimplemented!` call (any of the macro's delimiters, with or without a space
#      before it) is only in a file of STUB_FILES, the files that hold stubs (a comment that names
#      the macro is not a call);
#   2. nothing outside those files names a stub's entry point (ENTRY_POINTS), except a `mod` or
#      `use` line that exports it: a call is a production path to a stub;
#   3. a transaction body whose codec is a stub (GATED_FILES) is not carried: its `BUILT` constant
#      is false, so the type registry returns no type for its wire numbers and no byte string
#      decodes to it. The dispatch arms that name such a body in the registry, the codec and the
#      handlers are reached only through a decoded value, so they are dead until the constant is
#      turned on, in the commit that builds the codec. The fuzz target of such a body says "Not
#      built yet" in its documentation exactly while the constant is false (the Makefile leaves the
#      target out of the umbrella run by that line).
# When a stub is built, its file leaves STUB_FILES and its names leave ENTRY_POINTS. STUBS_ROOT names
# another tree to check (the test of this script plants defects in a copy of one).
set -euo pipefail
cd "${STUBS_ROOT:-$(dirname "$0")/..}"

STUB_FILES=(
    # the asset milestones' skeleton: bodies of `todo!()` until the group that owns each file builds it
)

# Where the checks look.
SOURCES=(packages/*/src tools/txgen/src)

# Transaction bodies whose type is carried only once the codec is built.
GATED_FILES=(
    # none for the asset milestones: their body codecs are built, so no body has a stub codec to gate
)

# Names that only a stub's caller would write. Words: matched as whole words. A stub that sits in a
# file that also holds production code (devnet/ladder.rs) is named here or in ENTRY_PATTERNS below;
# a stub added to such a file is added to one of the two lists.
ENTRY_POINTS=(
)

# Calls that are written with a path, as a regular expression. The builders are matched by their
# names after any path, so that a type alias or a renamed import does not hide a call.
ENTRY_PATTERNS=(
)

# A macro call of a stub: `todo!(`, `todo! (`, `todo!{`, `unimplemented![`.
STUB_CALL='\b(todo|unimplemented)!\s*[][({]'

# Stubs that sit in files that also hold production code, as `file~expression~names`: the
# expression that a call of them in the same file would match, and the names of the stub functions.
# The file is exempt from check 2 (it holds the stubs), so a production function of the file that
# calls a stub is looked for here: any line that matches and is neither a comment nor the stub's
# own definition.
MIXED_STUBS=(
)

# The fuzz target of each body with a stub codec, and the body's file.
FUZZ_OF_GATED=(
)

# The test of this script (check-stubs-test.sh) names a file of arrays that replaces the lists above,
# so that its planted defects reach every mechanism whatever stubs the tree holds.
if [[ -n ${STUBS_LISTS:-} ]]; then
    # shellcheck disable=SC1090
    source "$STUBS_LISTS"
fi

fail=0
in_stub() {
    local file=$1 stub
    for stub in "${STUB_FILES[@]}"; do [[ $file == "$stub" ]] && return 0; done
    return 1
}

# 1. Every todo! call is in a stub file.
while IFS=: read -r file line text; do
    in_stub "$file" && continue
    [[ $text =~ ^[[:space:]]*// ]] && continue
    echo "check-stubs: $file:$line has a stub outside the stub files: $text" >&2
    fail=1
done < <(grep -rnE "$STUB_CALL" --include='*.rs' "${SOURCES[@]}" || true)

# 2. No caller of an entry point outside the stub files.
for name in "${ENTRY_POINTS[@]}"; do
    while IFS=: read -r file line text; do
        in_stub "$file" && continue
        # The line that exports it, or a comment that names it.
        if [[ $text =~ ^[[:space:]]*(pub\ )?(mod|use)\  ]] || [[ $text =~ ^[[:space:]]*//[/!]? ]]; then
            continue
        fi
        # The tail of a multi-line `pub use` list is a line of names.
        if [[ $text =~ ^[[:space:]]*[A-Za-z_,\ ]+,?[[:space:]]*$ ]] && [[ $text == *,* ]]; then
            continue
        fi
        echo "check-stubs: $file:$line names the stub $name: $text" >&2
        fail=1
    done < <(grep -rnw "$name" --include='*.rs' "${SOURCES[@]}" || true)
done

for pattern in "${ENTRY_PATTERNS[@]}"; do
    while IFS=: read -r file line text; do
        in_stub "$file" && continue
        [[ $text =~ ^[[:space:]]*// ]] && continue
        echo "check-stubs: $file:$line calls the stub $pattern: $text" >&2
        fail=1
    done < <(grep -rnE "$pattern" --include='*.rs' "${SOURCES[@]}" || true)
done

# 2b. No production function of a file that holds stubs beside production code calls one.
for entry in "${MIXED_STUBS[@]}"; do
    IFS='~' read -r file expression names <<<"$entry"
    [[ -f $file ]] || continue
    while IFS=: read -r line text; do
        [[ $text =~ ^[[:space:]]*// ]] && continue
        [[ $text =~ fn[[:space:]]+($names)([^A-Za-z0-9_]|$) ]] && continue
        echo "check-stubs: $file:$line calls a stub of its own: $text" >&2
        fail=1
    done < <(grep -nE "$expression" "$file" || true)
done

# 3. A body with a stub codec is not carried.
has_stub() { [[ -n $(grep -E "$STUB_CALL" "$1" | grep -vE '^[[:space:]]*//' || true) ]]; }
for file in "${GATED_FILES[@]}"; do
    [[ -f $file ]] || continue
    if has_stub "$file" && ! grep -qE '^[[:space:]]*pub const BUILT: bool = false;' "$file"; then
        echo "check-stubs: $file has a stub codec and its BUILT constant is not false" >&2
        fail=1
    fi
done

# 3b. The fuzz target of such a body says "Not built yet" while the constant is false, and not after.
for entry in "${FUZZ_OF_GATED[@]}"; do
    target=${entry%%|*}
    body=${entry#*|}
    [[ -f $target && -f $body ]] || continue
    marked=0
    grep -qE '^//! Not built yet' "$target" && marked=1
    unbuilt=0
    grep -qE '^[[:space:]]*pub const BUILT: bool = false;' "$body" && unbuilt=1
    if [[ $marked -ne $unbuilt ]]; then
        echo "check-stubs: $target says \"Not built yet\" only while $body has BUILT false (marked $marked, unbuilt $unbuilt)" >&2
        fail=1
    fi
done

if [[ $fail -ne 0 ]]; then
    exit 1
fi
count=$(grep -rhE "$STUB_CALL" --include='*.rs' "${SOURCES[@]}" | grep -vcE '^[[:space:]]*//' || true)
echo "check-stubs: $count stubs in ${#STUB_FILES[@]} files; none reached from outside them"
