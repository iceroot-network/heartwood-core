#!/usr/bin/env bash
# check-stubs-test.sh: each planted defect must make tools/check-stubs.sh fail, and a tree without
# defects must pass.
#
#   tools/check-stubs-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The lists the planted defects need: stubs of each kind (a stub file, an entry point, a builder, a
# transaction body with a stub codec and its fuzz target, a stub in a production file) whatever the
# tree being checked holds. check-stubs.sh takes them in place of its own.
cat >"$work/lists.sh" <<'LISTS'
STUB_FILES=(
    packages/cli/src/devnet/ladder.rs
    packages/crypto/src/transactions/builders_validators.rs
    packages/crypto/src/transactions/types/multisig_register.rs
    packages/state/src/wallets/multisig.rs
    packages/transactions/src/handlers/group2/multisig_register.rs
    packages/transactions/src/handlers/witness/ladder.rs
    packages/transactions/src/handlers/witness/multisig.rs
    tools/txgen/src/multisig.rs
)
GATED_FILES=(
    packages/crypto/src/transactions/types/multisig_register.rs
)
ENTRY_POINTS=(
    MultisigError verify_multisig scheme_is_valid can_sign
)
ENTRY_PATTERNS=(
    '::multisig_register\('
    '\bmultisig::(register|pay)\b'
    'TransactionBuilderV4::multisig_register\b'
    '[Ll]adder(::|\.)extend\('
)
MIXED_STUBS=(
    'packages/cli/src/devnet/ladder.rs~\b(self|Self|ladder)(\.|::)extend\(~extend'
)
FUZZ_OF_GATED=(
    'fuzz/fuzz_targets/multisig_register_decode.rs|packages/crypto/src/transactions/types/multisig_register.rs'
)
LISTS
export STUBS_LISTS="$work/lists.sh"

fresh() {
    rm -rf "$work/tree"
    mkdir -p "$work/tree/packages/demo/src" "$work/tree/packages/transactions/src/handlers/witness"
    printf 'pub fn fine() -> u8 { 1 }\n' >"$work/tree/packages/demo/src/lib.rs"
    # A stub file of the list: its own stubs are allowed.
    printf 'pub fn verify_multisig() { todo!("the witnesses") }\n' \
        >"$work/tree/packages/transactions/src/handlers/witness/multisig.rs"
}

expect() {
    local want=$1 what=$2
    if STUBS_ROOT="$work/tree" "$here/check-stubs.sh" >"$work/out" 2>&1; then
        got=0
    else
        got=1
    fi
    if [[ $got -ne $want ]]; then
        echo "check-stubs-test: $what: expected exit $want, got $got" >&2
        cat "$work/out" >&2
        exit 1
    fi
    echo "check-stubs-test: $what: ok"
}

fresh
expect 0 "a tree whose stubs are in the stub files"

fresh
printf 'pub fn bad() { todo!("elsewhere") }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a todo!() outside the stub files"

fresh
printf 'pub fn bad() { unimplemented!() }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "an unimplemented!() outside the stub files"

fresh
printf 'pub fn call() { let _ = verify_multisig(); }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub's entry point from outside"

fresh
printf 'pub use heartwood_transactions::handlers::witness::multisig::MultisigError;\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 0 "a line that only exports a stub's name"

# A call of a stub's entry point through an import of it, or through an alias of its module.
fresh
printf '%s\n' 'use heartwood_transactions::handlers::witness::multisig::verify_multisig;' \
    'pub fn call() { verify_multisig(); }' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub's entry point through an import"

fresh
printf '%s\n' 'use heartwood_transactions::handlers::witness::multisig as m;' \
    'pub fn call() { m::verify_multisig(); }' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub's entry point through a module alias"

fresh
printf '%s\n' 'use heartwood_transactions::handlers::witness::multisig::verify_multisig;' \
    'pub fn fine() -> u8 { 1 }' >>"$work/tree/packages/demo/src/lib.rs"
expect 0 "an import of a stub's entry point that no line calls"

fresh
printf '//! every function is todo!() until the milestone builds it\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 0 "a comment that names the macro"

# A transaction body with a stub codec is carried only when its constant says so.
gated() {
    fresh
    mkdir -p "$work/tree/packages/crypto/src/transactions/types"
    printf '%s\n' "$1" 'pub fn read() { todo!("the reader") }' \
        >"$work/tree/packages/crypto/src/transactions/types/multisig_register.rs"
}
gated 'pub const BUILT: bool = false;'
expect 0 "a stub codec whose type is not carried"

gated 'pub const BUILT: bool = true;'
expect 1 "a stub codec whose type is carried"

fresh
printf 'pub fn call() { let _ = TransactionBuilderV4::multisig_register(1, Vec::new()); }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub builder from outside"

fresh
printf 'pub fn call() { let _ = multisig::pay(1, 2); }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub function by its path"

# Other spellings of the macros.
fresh
printf 'pub fn bad() { todo! ("spaced") }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a todo! with a space before its parenthesis"

fresh
printf 'pub fn bad() { todo!{} }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a todo! with braces"

fresh
printf 'pub fn bad() { unimplemented![] }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "an unimplemented! with brackets"

# A gated body: the other macro, and a constant that is only a comment.
gated 'pub const BUILT: bool = false;'
printf '// pub const BUILT: bool = false;\npub const BUILT: bool = true;\n' \
    >"$work/tree/packages/crypto/src/transactions/types/multisig_register.rs"
printf 'pub fn read() { unimplemented!() }\n' \
    >>"$work/tree/packages/crypto/src/transactions/types/multisig_register.rs"
expect 1 "a constant that is false only in a comment, over an unimplemented! codec"

# A call of a stub builder by an alias of its type.
fresh
printf 'pub fn call() { let _ = B::multisig_register(1, keys); }\n' >>"$work/tree/packages/demo/src/lib.rs"
expect 1 "a call of a stub builder through an alias"

# A stub that sits in a file with production code is called by that file's own function.
mixed() {
    fresh
    mkdir -p "$work/tree/packages/cli/src/devnet"
    printf '%s\n' 'pub fn extend() { todo!("the ladder") }' "$1" \
        >"$work/tree/packages/cli/src/devnet/ladder.rs"
}
mixed 'pub fn resume() { let _ = self.extend(1); }'
expect 1 "a production function of a stub's own file that calls the stub"

mixed '// the extend call is built by the milestone'
expect 0 "a stub's own file that only defines it and names it in a comment"

# The fuzz target of a body with a stub codec says so while the constant is false.
fuzz_pair() {
    fresh
    mkdir -p "$work/tree/packages/crypto/src/transactions/types" "$work/tree/fuzz/fuzz_targets"
    printf '%s\n' "$1" >"$work/tree/packages/crypto/src/transactions/types/multisig_register.rs"
    printf '%s\n' "$2" >"$work/tree/fuzz/fuzz_targets/multisig_register_decode.rs"
}
fuzz_pair 'pub const BUILT: bool = false;' '//! Not built yet: the decoder is a stub.'
expect 0 "a fuzz target marked unbuilt while its body is"

fuzz_pair 'pub const BUILT: bool = true;' '//! Not built yet: the decoder is a stub.'
expect 1 "a fuzz target still marked unbuilt after its body is built"

fuzz_pair 'pub const BUILT: bool = false;' '//! Fuzz the decoder.'
expect 1 "a fuzz target that runs while its body is unbuilt"

# The traffic generator's sources are looked at too.
fresh
mkdir -p "$work/tree/tools/txgen/src"
printf 'pub fn bad() { todo!("a stub in the generator") }\n' >"$work/tree/tools/txgen/src/lib.rs"
expect 1 "a todo!() in the generator outside its stub files"

fresh
mkdir -p "$work/tree/tools/txgen/src"
printf 'pub fn call() { let _ = multisig::register(run, r); }\n' >"$work/tree/tools/txgen/src/lib.rs"
expect 1 "a call of the generator's stub from outside its stub files"
