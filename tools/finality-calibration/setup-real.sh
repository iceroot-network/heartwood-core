#!/bin/sh
# Installs the packages that the vendored lisk-bft files need, exactly as real-deps/package-lock.json pins them
# (versions and sha512 integrity of every tarball), without running any install script.
#   sh setup-real.sh DIR       then:  LISK_DEPS=DIR node run_chains.js ...
set -eu
dir=${1:?usage: setup-real.sh DIR}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dir"
cp "$here/real-deps/package.json" "$here/real-deps/package-lock.json" "$dir/"
cd "$dir"
npm ci --ignore-scripts --no-audit --no-fund
