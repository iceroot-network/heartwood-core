#!/usr/bin/env bash
# check-fuzz-manifest.sh: the fuzz targets and the manifest's [[bin]] entries agree (no build, no fuzzer).
#
#   tools/check-fuzz-manifest.sh [WORKSPACE_ROOT]
#
# Every fuzz/fuzz_targets/*.rs has exactly one [[bin]] entry in fuzz/Cargo.toml with that path
# (fuzz_targets/NAME.rs), and every [[bin]] entry has a path that names an existing file. A target
# file without an entry is never built or run; an entry without a file does not build. Exit 0 when
# the two agree, 1 otherwise, naming each target or entry that does not.
set -euo pipefail
ROOT=${1:-$(cd "$(dirname "$0")/.." && pwd)}
exec python3 -B - "$ROOT" <<'PY'
import glob, os, sys, tomllib
root = sys.argv[1]
fuzz = os.path.join(root, "fuzz")
manifest = tomllib.load(open(os.path.join(fuzz, "Cargo.toml"), "rb"))
entries = {}  # normalised path -> names of the [[bin]] entries that give it
bad = []
for b in manifest.get("bin", []):
    name = b.get("name", "(no name)")
    if "path" not in b:
        bad.append(f"[[bin]] {name}: has no path, so it is not tied to a file in fuzz_targets/")
        continue
    entries.setdefault(os.path.normpath(b["path"]), []).append(name)
    if not os.path.isfile(os.path.join(fuzz, b["path"])):
        bad.append(f"[[bin]] {name}: path {b['path']} does not exist: remove the entry or add the file")
files = sorted(os.path.relpath(f, fuzz) for f in glob.glob(os.path.join(fuzz, "fuzz_targets", "*.rs")))
for f in files:
    names = entries.get(os.path.normpath(f), [])
    if not names:
        bad.append(f"fuzz/{f}: no [[bin]] entry in fuzz/Cargo.toml has this path: add the entry, or remove the file")
    elif len(names) > 1:
        bad.append(f"fuzz/{f}: {len(names)} [[bin]] entries have this path ({', '.join(names)}): exactly one is allowed")
for b in bad:
    print("check-fuzz-manifest: " + b)
if bad:
    sys.exit(1)
print(f"check-fuzz-manifest: {len(files)} fuzz targets, each with one [[bin]] entry, and every entry has its file")
PY
