#!/usr/bin/env bash
# With either required tool absent, a parallel check must fail before Cargo starts. A standalone build is independent.
set -euo pipefail
cd "$(dirname "$0")/.."
make_path=$(command -v make)
bin=$(mktemp -d)
trap 'rm -r -- "$bin"' EXIT
for tool in grep cut tr; do ln -s "$(command -v "$tool")" "$bin/$tool"; done
printf '%s\n' '#!/bin/bash' 'echo "$@" >> "$0.log"' > "$bin/cargo"
chmod +x "$bin/cargo"
ln -s /bin/true "$bin/jq"
for missing in curl jq; do
    if PATH="$bin" "$make_path" -j2 check > "$bin/log" 2>&1; then
        echo "check unexpectedly passed without $missing" >&2
        exit 1
    fi
    grep -q "check: $missing not found" "$bin/log"
    test ! -e "$bin/cargo.log"
    if [[ $missing == curl ]]; then mv "$bin/jq" "$bin/curl"; fi
done
unlink "$bin/curl"
PATH="$bin" "$make_path" -j2 build
grep -qx 'build --locked' "$bin/cargo.log"
