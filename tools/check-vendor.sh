#!/usr/bin/env bash
# check-vendor.sh: the vendored copies of the ML-DSA-65 verifier's crates, and everything that
# selects them.
#
#   tools/check-vendor.sh
#   CHECK_VENDOR_OFFLINE=1 tools/check-vendor.sh      read the published crates from the local
#                                                     registry cache instead of downloading them
#                                                     (a crate the cache lacks still fails)
#   CHECK_VENDOR_REGISTRY=URL tools/check-vendor.sh   the download base
#                                                     [https://static.crates.io/crates]; a file://
#                                                     URL names a directory laid out the same way
#
# Needs curl, jq and cargo. The crates that decide whether a signature is valid are committed under
# vendor/<name>-<version>/, byte for byte as published, and selected by [patch.crates-io] path
# entries (no [source] replacement, no `cargo vendor` of the whole tree). This checks:
#
#   1. vendor/CRATES.txt (name, version and the SHA-256 of the published .crate, one crate a
#      line) against the directories: each exists, its Cargo.toml names that crate and version,
#      and nothing else is in vendor/;
#   2. vendor/MANIFEST.sha256 (every vendored file's SHA-256) against the files: no file added,
#      removed or changed, no malformed line, and nothing in vendor/ that is not a plain file or
#      directory (a symbolic link is refused);
#   3. each crate against the published one, downloaded here and never taken from the repository:
#      the .crate's SHA-256 is the recorded one and its contents equal the vendored directory. A
#      crate that cannot be obtained fails the check; it is never skipped;
#   4. the root manifest holds every crate at its exact `=version`, and keeps vendor/ out of the
#      workspace members;
#   5. the [patch.crates-io] block of the four manifests (the root, fuzz/, tools/mldsa-diff and
#      its wasm-check) is exactly the vendored set, with a path that reaches vendor/;
#   6. each of the four lockfiles lists every vendored crate at its version without a registry
#      source, which is how a lockfile shows that the path entry is the one in use;
#   7. .cargo/config.toml forces the portable Keccak code on aarch64 and replaces no source;
#   8. no cargo configuration that applies to one of the four workspaces (its own, every parent
#      directory's, the cargo home's) holds a [patch], [replace] or [source] table or a `paths`
#      key, and no manifest outside the four holds a [patch] or [replace] section;
#   9. `cargo metadata --locked` of each of the four workspaces resolves every vendored crate to
#      its directory under vendor/ and to no registry, whatever put it there;
#  10. the rest of the verifier's tree: every registry crate that the ML-DSA crate reaches through
#      normal (not build, dev or procedural-macro) dependencies is listed in vendor/LOCKED.txt
#      with the checksum Cargo.lock holds, and every lockfile that has such a crate holds that
#      version and checksum. These crates are not vendored; the lockfiles, `--locked` and this
#      list are what hold them. `tools/check-vendor.sh --print-locked` writes the list.
#
# To vendor another version: unpack the .crate into vendor/<name>-<version>/, add its line to
# vendor/CRATES.txt, regenerate the manifest with
#   (cd vendor && find $(grep -Ev '^[[:space:]]*(#|$)' CRATES.txt | cut -d' ' -f1,2 | tr ' ' '-') -type f |
#     LC_ALL=C sort | xargs sha256sum > MANIFEST.sha256)
# and change the pin and the four patch blocks; a change to any of these crates is a consensus
# change.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in curl jq cargo; do
    command -v "$tool" >/dev/null 2>&1 || { echo "check-vendor: $tool not found; install it and rerun" >&2; exit 1; }
done
root=$(pwd -P)

# The registry crates in the ML-DSA crate's normal-dependency closure in the workspace whose
# `cargo metadata` JSON is on stdin: "name version" lines. Procedural-macro crates are not entered:
# they run at build time and put no code of their own into the verifier.
closure() {
    jq -r '. as $m | ($m.resolve.nodes | map({(.id): .}) | add) as $n
        | ([$m.packages[] | select(.targets | any(.kind | index("proc-macro"))) | .id]) as $macros
        | [$m.packages[] | select(.name == "ml-dsa") | .id] as $roots
        | def walk($ids; $seen):
            if ($ids | length) == 0 then $seen
            else ($ids | map($n[.].deps[]? | select(.dep_kinds | any(.kind == null)) | .pkg)
                  | unique - $seen - $macros) as $new
                | walk($new; $seen + $new) end;
        walk($roots; $roots)
        | map(. as $id | $m.packages[] | select(.id == $id and .source != null) | "\(.name) \(.version)")
        | sort | .[]'
}

# "name version checksum" of every registry package in a Cargo.lock.
lock_sums() {
    awk '/^\[\[package\]\]/ {n = v = c = ""; next}
         /^name = / {gsub(/"/, "", $3); n = $3}
         /^version = / {gsub(/"/, "", $3); v = $3}
         /^checksum = / {gsub(/"/, "", $3); c = $3; print n, v, c}' "$1"
}

if [ "${1:-}" = --print-locked ]; then
    meta=$(cargo metadata --format-version 1 --locked --offline)
    closure <<<"$meta" | while read -r name version; do
        lock_sums Cargo.lock | awk -v n="$name" -v v="$version" '$1 == n && $2 == v'
    done
    exit 0
fi

fail=0
bad() {
    echo "check-vendor: $*" >&2
    fail=1
}

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

[ -f vendor/CRATES.txt ] || { echo "check-vendor: vendor/CRATES.txt is missing" >&2; exit 1; }
[ -f vendor/LOCKED.txt ] || { echo "check-vendor: vendor/LOCKED.txt is missing" >&2; exit 1; }
[ -f vendor/MANIFEST.sha256 ] || { echo "check-vendor: vendor/MANIFEST.sha256 is missing" >&2; exit 1; }

# name version sum, from CRATES.txt (comments and blank lines left out)
mapfile -t CRATES < <(grep -Ev '^[[:space:]]*(#|$)' vendor/CRATES.txt)
[ "${#CRATES[@]}" -gt 0 ] || { echo "check-vendor: vendor/CRATES.txt lists no crate" >&2; exit 1; }

# The four manifests (and their lockfiles) that select the vendored crates.
MANIFESTS=(Cargo.toml fuzz/Cargo.toml tools/mldsa-diff/Cargo.toml tools/mldsa-diff/wasm-check/Cargo.toml)

# 1. the directories
expected_dirs=()
for line in "${CRATES[@]}"; do
    read -r name version sum extra <<<"$line"
    if [ -z "${name:-}" ] || [ -z "${version:-}" ] || [ -z "${sum:-}" ] || [ -n "${extra:-}" ] ||
        ! [[ "$sum" =~ ^[0-9a-f]{64}$ ]]; then
        bad "vendor/CRATES.txt: malformed line: $line"
        continue
    fi
    dir="vendor/$name-$version"
    expected_dirs+=("$name-$version")
    if [ ! -d "$dir" ]; then
        bad "$dir is missing"
        continue
    fi
    got=$(awk '/^\[package\]/ {p = 1; next} /^\[/ {p = 0} p && /^name = / {gsub(/"/, "", $3); n = $3} p && /^version = / {gsub(/"/, "", $3); v = $3} END {print n " " v}' "$dir/Cargo.toml")
    [ "$got" = "$name $version" ] || bad "$dir/Cargo.toml names '$got', not '$name $version'"
done
while IFS= read -r entry; do
    case "$entry" in
        CRATES.txt | LOCKED.txt | MANIFEST.sha256) ;;
        *)
            found=0
            for d in "${expected_dirs[@]}"; do [ "$d" = "$entry" ] && found=1; done
            [ "$found" = 1 ] || bad "vendor/$entry is not listed in vendor/CRATES.txt"
            ;;
    esac
done < <(ls -A vendor)

# 2. every file
# Only plain files and directories belong in vendor/: a symbolic link (or anything else) would be
# invisible to the listing below.
while IFS= read -r odd; do
    bad "$odd is neither a plain file nor a directory"
done < <(find vendor ! -type f ! -type d)
actual=$(cd vendor && for d in "${expected_dirs[@]}"; do [ -d "$d" ] && find "$d" -type f; done | LC_ALL=C sort)
listed=$(awk '{print $2}' vendor/MANIFEST.sha256 | LC_ALL=C sort)
if [ "$actual" != "$listed" ]; then
    bad "the files in vendor/ differ from vendor/MANIFEST.sha256:"
    diff <(echo "$listed") <(echo "$actual") | sed 's/^/    /' >&2 || true
fi
(cd vendor && sha256sum --strict --check --quiet MANIFEST.sha256) >/dev/null 2>"$scratch/manifest.err" ||
    { bad "a vendored file differs from its recorded SHA-256, or the manifest is malformed:"; sed 's/^/    /' "$scratch/manifest.err" >&2; }

# 3. the published crates. Each .crate is downloaded here (or, offline, read from the local
# registry cache); the recorded SHA-256 in CRATES.txt is checked against it, so the repository's
# own record is never the only witness.
registry=${CHECK_VENDOR_REGISTRY:-https://static.crates.io/crates}
cache_dirs=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/)
checked=0
for line in "${CRATES[@]}"; do
    read -r name version sum _ <<<"$line"
    crate="$scratch/$name-$version.crate"
    if [ "${CHECK_VENDOR_OFFLINE:-0}" = 1 ]; then
        for c in "${cache_dirs[@]}"; do
            [ -f "$c$name-$version.crate" ] && cp "$c$name-$version.crate" "$crate"
        done
        [ -f "$crate" ] || { bad "$name-$version.crate is not in the local registry cache"; continue; }
    elif ! curl --fail --silent --show-error --location --retry 3 --max-time 120 \
        --output "$crate" "$registry/$name/$name-$version.crate" 2>"$scratch/curl.err"; then
        bad "$name-$version.crate cannot be downloaded from $registry: $(tr '\n' ' ' <"$scratch/curl.err")"
        continue
    fi
    checked=$((checked + 1))
    got=$(sha256sum "$crate" | cut -d' ' -f1)
    if [ "$got" != "$sum" ]; then
        bad "$name-$version: the published .crate has SHA-256 $got, recorded $sum"
        continue
    fi
    mkdir -p "$scratch/$name-$version"
    tar -xzf "$crate" -C "$scratch/$name-$version" --strip-components=1
    diff -r "$scratch/$name-$version" "vendor/$name-$version" >/dev/null ||
        bad "vendor/$name-$version differs from the published crate"
done

# 4. the pins and the workspace
for line in "${CRATES[@]}"; do
    read -r name version _ <<<"$line"
    awk -v n="$name" -v v="$version" '
        /^\[/ {s = $0}
        s == "[workspace.dependencies]" && $1 == n && index($0, "\"=" v "\"") {found = 1}
        END {exit !found}' Cargo.toml || bad "Cargo.toml [workspace.dependencies] does not pin $name at \"=$version\""
done
grep -E '^exclude = \[.*"vendor"' Cargo.toml >/dev/null || bad 'Cargo.toml: workspace exclude must name "vendor"'

# 5. the [patch.crates-io] blocks
for manifest in "${MANIFESTS[@]}"; do
    dir=$(dirname "$manifest")
    prefix=""
    if [ "$dir" != "." ]; then
        prefix=$(echo "$dir" | sed -E 's#[^/]+#..#g')/
    fi
    want=$(for line in "${CRATES[@]}"; do
        read -r name version _ <<<"$line"
        echo "$name = { path = \"${prefix}vendor/$name-$version\" }"
    done | LC_ALL=C sort)
    have=$(awk '/^\[/ {p = ($0 == "[patch.crates-io]"); next} p && NF && $1 !~ /^#/' "$manifest" | LC_ALL=C sort)
    if [ "$want" != "$have" ]; then
        bad "$manifest: [patch.crates-io] is not the vendored set:"
        diff <(echo "$want") <(echo "$have") | sed 's/^/    /' >&2 || true
    fi
    grep -E '^\[patch\.' "$manifest" | grep -vxF '[patch.crates-io]' >/dev/null && bad "$manifest: a [patch] section other than crates-io"
done

# 6. the lockfiles
for lock in Cargo.lock fuzz/Cargo.lock tools/mldsa-diff/Cargo.lock tools/mldsa-diff/wasm-check/Cargo.lock; do
    if [ ! -f "$lock" ]; then
        bad "$lock is missing"
        continue
    fi
    for line in "${CRATES[@]}"; do
        read -r name version _ <<<"$line"
        state=$(awk -v n="$name" -v v="$version" '
            function flush() { if (nm == n && ve == v) {seen = 1; if (src != "") withsrc = 1} }
            /^\[\[package\]\]/ {flush(); nm = ve = src = ""; next}
            /^name = / {gsub(/"/, "", $3); nm = $3}
            /^version = / {gsub(/"/, "", $3); ve = $3}
            /^source = / {src = $3}
            END {flush(); print (seen ? (withsrc ? "registry" : "path") : "absent")}' "$lock")
        case "$state" in
            path) ;;
            registry) bad "$lock: $name $version still comes from the registry" ;;
            absent) bad "$lock: $name $version is not in the lockfile" ;;
        esac
    done
done

# 7. the cargo settings
if [ -f .cargo/config.toml ]; then
    grep -E '^\[source' .cargo/config.toml >/dev/null && bad '.cargo/config.toml replaces a source'
    grep -F 'rustflags = ["--cfg", '"'"'keccak_backend="soft"'"'"']' .cargo/config.toml >/dev/null ||
        bad '.cargo/config.toml does not force keccak_backend="soft" on aarch64'
    grep -F "[target.'cfg(target_arch = \"aarch64\")']" .cargo/config.toml >/dev/null ||
        bad '.cargo/config.toml: the aarch64 target section is missing'
else
    bad '.cargo/config.toml is missing (it forces the portable Keccak code on aarch64)'
fi

# 8. overrides that live outside the four manifests
# Cargo reads a configuration file from the directory it runs in and from every parent directory,
# then the cargo home's. A [patch], [replace] or [source] table, or a `paths` key, in any of them
# can swap a vendored crate for another without a line of the repository changing.
config_files=()
for manifest in "${MANIFESTS[@]}"; do
    dir=$root/$(dirname "$manifest")
    while :; do
        for name in config.toml config; do
            [ -f "$dir/.cargo/$name" ] && config_files+=("$dir/.cargo/$name")
        done
        [ "$dir" = / ] && break
        dir=$(dirname "$dir")
    done
done
for name in config.toml config; do
    [ -f "${CARGO_HOME:-$HOME/.cargo}/$name" ] && config_files+=("${CARGO_HOME:-$HOME/.cargo}/$name")
done
while IFS= read -r file; do
    [ -n "$file" ] || continue
    awk '
        /^[[:space:]]*\[/ {top = 0}
        BEGIN {top = 1}
        /^[[:space:]]*\[?[[:space:]]*(patch|replace|source)([[:space:]]|\.|=|\]|$)/ {hit = 1}
        top && /^[[:space:]]*paths[[:space:]]*=/ {hit = 1}
        END {exit !hit}' "$file" && bad "$file holds a [patch], [replace] or [source] table or a \`paths\` key"
done < <(printf '%s\n' "${config_files[@]}" | LC_ALL=C sort -u)
while IFS= read -r manifest; do
    case " ${MANIFESTS[*]} " in
        *" ${manifest#./} "*) continue ;;
    esac
    grep -E '^[[:space:]]*\[(patch|replace)(\.|\]|$)' "$manifest" >/dev/null &&
        bad "$manifest holds a [patch] or [replace] section; only the four manifests that select the vendored crates may"
done < <(find . \( -path ./vendor -o -path ./target -o -name node_modules -o -name .git \) -prune -o -name Cargo.toml -print)

# 9. what cargo resolves
offline_flag=()
[ "${CHECK_VENDOR_OFFLINE:-0}" = 1 ] && offline_flag=(--offline)
for manifest in "${MANIFESTS[@]}"; do
    meta=$(cd "$(dirname "$manifest")" && cargo metadata --format-version 1 --locked \
        "${offline_flag[@]}" 2>"$scratch/cargo.err") || {
        bad "$manifest: cargo metadata --locked failed: $(tr '\n' ' ' <"$scratch/cargo.err")"
        continue
    }
    for line in "${CRATES[@]}"; do
        read -r name version _ <<<"$line"
        resolved=$(jq -r --arg n "$name" --arg v "$version" \
            '[.packages[] | select(.name == $n and .version == $v) | "\(.manifest_path) \(.source // "")"] | join("\n")' <<<"$meta")
        [ "$resolved" = "$root/vendor/$name-$version/Cargo.toml " ] ||
            bad "$manifest: cargo resolves $name $version to '${resolved:-nothing}', not to vendor/$name-$version"
    done
    # 10. the rest of the verifier's tree, against vendor/LOCKED.txt and the lockfile
    lock="$(dirname "$manifest")/Cargo.lock"
    while read -r name version; do
        [ -n "$name" ] || continue
        sum=$(lock_sums "$lock" | awk -v n="$name" -v v="$version" '$1 == n && $2 == v {print $3}')
        if grep -qxF "$name $version $sum" vendor/LOCKED.txt; then
            continue
        elif [ "$manifest" = Cargo.toml ]; then
            bad "$lock: $name $version ($sum) is in the verifier's tree but not in vendor/LOCKED.txt"
        elif grep -qE "^$name " vendor/LOCKED.txt; then
            bad "$lock holds $name $version ($sum), which differs from vendor/LOCKED.txt"
        fi
    done < <(closure <<<"$meta")
done
root_sums=$(lock_sums Cargo.lock)
while read -r name version sum; do
    [ -n "$name" ] || continue
    grep -qxF "$name $version $sum" <<<"$root_sums" ||
        bad "vendor/LOCKED.txt lists $name $version $sum, which Cargo.lock does not hold"
done < <(grep -Ev '^[[:space:]]*(#|$)' vendor/LOCKED.txt)

if [ "$fail" = 0 ]; then
    echo "check-vendor: ${#CRATES[@]} crates vendored, files, patch blocks, cargo configuration and resolution match ($checked compared with the published crates)"
else
    exit 1
fi
