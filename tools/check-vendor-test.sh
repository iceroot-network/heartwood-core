#!/usr/bin/env bash
# check-vendor-test.sh: tests of tools/check-vendor.sh. Each defect it is meant to catch is
# planted in a scratch copy of the repository and the check must fail for the intended reason;
# the unchanged copy must pass.
#
#   tools/check-vendor-test.sh                    the checker in this repository
#   CHECKER=/path/to/check-vendor.sh tools/check-vendor-test.sh    another version of it
#
# The scratch copy is made from the tracked files, so the check runs against a registry that the
# test itself serves (the published .crate files, as a directory of files); the cargo home it runs
# with holds the real index and downloaded packages but none of the vendored crates, as a fresh
# CI runner would. Needs curl, jq, cargo, rsync and network access to the registry once.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd -P)
checker=${CHECKER:-$root/tools/check-vendor.sh}
base=$(mktemp -d)
trap 'rm -rf "$base"' EXIT

# --- fixtures -------------------------------------------------------------------------------
mkdir -p "$base/src" "$base/registry"
git ls-files -z | rsync -a --from0 --files-from=- ./ "$base/src/"
cp "$checker" "$base/src/tools/check-vendor.sh"

real_home=${CARGO_HOME:-$HOME/.cargo}
while read -r name version sum; do
    mkdir -p "$base/registry/$name"
    file="$base/registry/$name/$name-$version.crate"
    cached=$(ls "$real_home"/registry/cache/*/"$name-$version.crate" 2>/dev/null | head -n 1 || true)
    if [ -n "$cached" ]; then
        cp "$cached" "$file"
    else
        curl --fail --silent --show-error --location --retry 3 --output "$file" \
            "https://static.crates.io/crates/$name/$name-$version.crate"
    fi
    [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$sum" ] || { echo "fixture: $name-$version has another SHA-256 than vendor/CRATES.txt" >&2; exit 2; }
done < <(grep -Ev '^[[:space:]]*(#|$)' vendor/CRATES.txt)

# A cargo home as a fresh runner has it after its first build of other crates: the index and the
# downloaded packages, without the vendored ones.
home=$base/cargohome
mkdir -p "$home/registry/cache"
cp "$real_home"/config.toml "$home"/ 2>/dev/null || true
[ -d "$real_home/registry/index" ] && ln -s "$real_home/registry/index" "$home/registry/index"
[ -d "$real_home/registry/src" ] && ln -s "$real_home/registry/src" "$home/registry/src"
for dir in "$real_home"/registry/cache/*/; do
    mkdir -p "$home/registry/cache/$(basename "$dir")"
    for crate in "$dir"*.crate; do
        n=$(basename "$crate" .crate)
        grep -qE "^${n%-*} ${n##*-} " vendor/CRATES.txt || ln -s "$crate" "$home/registry/cache/$(basename "$dir")/"
    done
done

passed=0
failed=0
count=0

# scenario NAME EXPECT PATTERN
#   EXPECT is "pass" or "fail"; for "fail", PATTERN must appear in the checker's output.
# The function `plant` (defined by the caller) changes the scratch copy `$repo` (and may use
# `$tree`, the directory above it, and `$home`).
scenario() {
    local name=$1 expect=$2 pattern=${3:-}
    count=$((count + 1))
    tree=$base/t/$count
    repo=$tree/repo
    mkdir -p "$tree"
    rsync -a "$base/src/" "$repo/"
    plant
    local out rc=0
    out=$(cd "$repo" && env CARGO_HOME="${HOME_FOR_RUN:-$home}" CHECK_VENDOR_REGISTRY="file://${REGISTRY_FOR_RUN:-$base/registry}" \
        bash tools/check-vendor.sh 2>&1) || rc=$?
    local verdict=ok
    if [ "$expect" = pass ]; then
        [ "$rc" = 0 ] || verdict="FAILED (exit $rc)"
    else
        if [ "$rc" = 0 ]; then
            verdict="FAILED (the check passed)"
        elif ! grep -qF -- "$pattern" <<<"$out"; then
            verdict="FAILED (it failed, but not with: $pattern)"
        fi
    fi
    if [ "$verdict" = ok ]; then
        passed=$((passed + 1))
        echo "ok      $name"
    else
        failed=$((failed + 1))
        echo "$verdict   $name"
        sed 's/^/        | /' <<<"$out" | head -n 12
    fi
    rm -rf "$tree"
    unset HOME_FOR_RUN REGISTRY_FOR_RUN
}

regenerate_manifest() {
    (cd "$repo/vendor" && find $(grep -Ev '^[[:space:]]*(#|$)' CRATES.txt | cut -d' ' -f1,2 | tr ' ' '-') -type f |
        LC_ALL=C sort | xargs sha256sum >MANIFEST.sha256)
}

evil_crate() {
    mkdir -p "$tree/evil"
    cp -R "$repo/vendor/ml-dsa-0.1.1" "$tree/evil/ml-dsa-0.1.1"
    echo '// planted' >>"$tree/evil/ml-dsa-0.1.1/src/lib.rs"
}

# --- scenarios ------------------------------------------------------------------------------
plant() { :; }
scenario "the unchanged copy passes" pass

plant() {
    echo '// planted' >>"$repo/vendor/ml-dsa-0.1.1/src/lib.rs"
    regenerate_manifest
}
scenario "a vendored source edited together with the manifest is caught by the published crate" fail "differs from the published crate"

plant() {
    echo '// planted' >>"$repo/vendor/ml-dsa-0.1.1/src/lib.rs"
    regenerate_manifest
    local sum
    sum=$(tar -czf - -C "$repo/vendor" ml-dsa-0.1.1 | sha256sum | cut -d' ' -f1)
    sed -i "s/^\(ml-dsa 0.1.1 \).*/\1$sum/" "$repo/vendor/CRATES.txt"
}
scenario "the recorded checksum edited to fit the edited source is caught by the published crate" fail "the published .crate has SHA-256"

plant() {
    cp -R "$base/registry" "$tree/registry"
    rm "$tree/registry/cmov/cmov-0.5.4.crate"
    REGISTRY_FOR_RUN=$tree/registry
}
scenario "a published crate that cannot be downloaded fails the check" fail "cannot be downloaded"

plant() {
    echo '// planted' >>"$repo/vendor/cmov-0.5.4/src/lib.rs"
    # one hex digit less: the line is malformed, so a non-strict check skips the file
    sed -i -E 's#^([0-9a-f]{63})[0-9a-f](  cmov-0.5.4/src/lib.rs)$#\1\2#' "$repo/vendor/MANIFEST.sha256"
}
scenario "a malformed manifest line does not excuse its file" fail "malformed"

plant() { ln -s /etc/passwd "$repo/vendor/cmov-0.5.4/link"; }
scenario "a symbolic link in vendor/ is refused" fail "neither a plain file nor a directory"

plant() {
    evil_crate
    printf '\n[patch.crates-io]\nml-dsa = { path = "%s" }\n' "$tree/evil/ml-dsa-0.1.1" >>"$repo/.cargo/config.toml"
}
scenario "a [patch] in the repository's cargo config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    evil_crate
    mkdir -p "$tree/.cargo"
    printf '[patch.crates-io]\nml-dsa = { path = "%s" }\n' "$tree/evil/ml-dsa-0.1.1" >"$tree/.cargo/config.toml"
}
scenario "a [patch] in a parent directory's cargo config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    evil_crate
    mkdir -p "$tree/.cargo"
    printf 'patch.crates-io.ml-dsa.path = "%s"\n' "$tree/evil/ml-dsa-0.1.1" >"$tree/.cargo/config"
}
scenario "a dotted-key patch in a legacy parent config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    mkdir -p "$tree/.cargo"
    printf 'paths = ["%s"]\n' "$tree/evil" >"$tree/.cargo/config.toml"
}
scenario "a paths override in a parent directory's cargo config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    mkdir -p "$tree/.cargo"
    printf '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\ndirectory = "%s"\n' "$tree/evil" >"$tree/.cargo/config.toml"
}
scenario "a source replacement in a parent directory's cargo config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    evil_crate
    mkdir -p "$tree/cargohome"
    cp -R "$home/." "$tree/cargohome/"
    printf '\n[patch.crates-io]\nml-dsa = { path = "%s" }\n' "$tree/evil/ml-dsa-0.1.1" >>"$tree/cargohome/config.toml"
    HOME_FOR_RUN=$tree/cargohome
}
scenario "a [patch] in the cargo home's config is refused" fail "holds a [patch], [replace] or [source] table"

plant() {
    printf '\n[patch.crates-io]\nml-dsa = { path = "vendor/ml-dsa-0.1.1" }\n' >>"$repo/packages/primitives/Cargo.toml"
}
scenario "a [patch] in a member manifest is refused" fail "only the four manifests"

plant() {
    mkdir -p "$tree/.cargo"
    evil_crate
    printf '[patch.crates-io]\nml-dsa = { path = "%s" }\n' "$tree/evil/ml-dsa-0.1.1" >"$tree/.cargo/config.toml"
    # the configuration scan is switched off: what cargo resolves must still be caught
    sed -i 's#^done < <(printf .%s\\n. "${config_files\[@\]}".*#done </dev/null#' "$repo/tools/check-vendor.sh"
    grep -q '^done </dev/null$' "$repo/tools/check-vendor.sh" || { echo "test: the configuration scan was not found to switch off" >&2; exit 2; }
}
if grep -q 'config_files' "$checker"; then
    scenario "what cargo resolves is checked even when the configuration scan misses" fail "cargo resolves ml-dsa 0.1.1 to"
fi

plant() { sed -i '/^spki /d' "$repo/vendor/LOCKED.txt"; }
scenario "a registry crate of the verifier's tree missing from the record is caught" fail "is in the verifier's tree but not in vendor/LOCKED.txt"

plant() { sed -i 's/^\(zeroize 1.9.0 \)./\1f/' "$repo/vendor/LOCKED.txt"; }
scenario "a recorded checksum that Cargo.lock does not hold is caught" fail "which Cargo.lock does not hold"

plant() { rm "$repo/vendor/LOCKED.txt"; }
scenario "a missing record of the verifier's tree is caught" fail "vendor/LOCKED.txt is missing"

plant() {
    # a tool workspace locked to the release before the verifier's own typenum: cargo accepts it
    # (no manifest pins typenum), the cross-lock comparison does not
    local d=$repo/fuzz
    awk '/^name = "typenum"$/ {z = 1} z && /^version = / {$0 = "version = \"1.20.0\""} z && /^checksum = / {$0 = "checksum = \"40ce102ab67701b8526c123c1bab5cbe42d7040ccfd0f64af1a385808d2f43de\""; z = 0} {print}' \
        "$d/Cargo.lock" >"$d/Cargo.lock.new" && mv "$d/Cargo.lock.new" "$d/Cargo.lock"
}
scenario "a tool workspace holding another version of a crate of the verifier's tree is caught" fail "differs from vendor/LOCKED.txt"

echo
echo "check-vendor-test: $passed of $count scenarios as expected, $failed not"
[ "$failed" = 0 ]
