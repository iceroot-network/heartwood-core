#!/usr/bin/env bash
# check-test-targets.sh: every integration test file is built by a test target, or named with its reason in
# tools/test-targets-excluded.txt.
#
#   tools/check-test-targets.sh [WORKSPACE_ROOT]
#
# For each workspace member: with autotests on (cargo's default), every tests/*.rs is its own target unless a
# [[test]] entry or autotests = false says otherwise; with autotests = false, only the [[test]] entries are built.
# A tests/*.rs file that no target builds and that no other test file of the crate includes as a module
# (`mod name;` or a #[path] attribute) must be on the exclusion list, with a reason. A listed file that is built,
# or that does not exist, fails too. Exit 0 when the tree and the list agree, 1 otherwise.
set -euo pipefail
ROOT=${1:-$(cd "$(dirname "$0")/.." && pwd)}
exec python3 -B - "$ROOT" <<'PY'
import glob, os, re, sys, tomllib
root = sys.argv[1]
excl_path = os.path.join(root, "tools", "test-targets-excluded.txt")
excluded = {}
for n, line in enumerate(open(excl_path, encoding="utf-8"), 1):
    line = line.rstrip("\n")
    if not line or line.startswith("#"):
        continue
    if "\t" not in line or not line.split("\t", 1)[1].strip():
        print(f"check-test-targets: {excl_path}:{n}: a line needs a path, a tab and a reason")
        sys.exit(1)
    path, reason = line.split("\t", 1)
    excluded[os.path.normpath(path)] = reason.strip()
ws = tomllib.load(open(os.path.join(root, "Cargo.toml"), "rb"))["workspace"]["members"]
bad, seen_excluded = [], set()
for member in ws:
    manifest = os.path.join(root, member, "Cargo.toml")
    if not os.path.exists(manifest):
        continue
    pkg = tomllib.load(open(manifest, "rb"))
    auto = pkg.get("package", {}).get("autotests", True)
    targets = {os.path.normpath(os.path.join(member, t.get("path", "tests/%s.rs" % t["name"]))) for t in pkg.get("test", [])}
    files = sorted(glob.glob(os.path.join(root, member, "tests", "*.rs")))
    texts = {f: open(f, encoding="utf-8", errors="replace").read() for f in files}
    for f in files:
        rel = os.path.normpath(os.path.relpath(f, root))
        built = auto or rel in targets
        name = os.path.splitext(os.path.basename(f))[0]
        as_module = any(re.search(r"(^|\n)\s*(pub\s+)?mod\s+%s\s*;|#\[path\s*=\s*\"[^\"]*\b%s\.rs\"" % (name, name), t)
                        for g, t in texts.items() if g != f)
        if rel in excluded:
            seen_excluded.add(rel)
            if built:
                bad.append(f"{rel}: listed as excluded ({excluded[rel]}) but a test target builds it: remove it from the list")
        elif not built and not as_module:
            bad.append(f"{rel}: no test target builds it (autotests = false and no [[test]] entry): add the entry, or name it with a reason in tools/test-targets-excluded.txt")
for rel in sorted(set(excluded) - seen_excluded):
    bad.append(f"{rel}: listed as excluded but no such test file exists: remove it from the list")
for b in bad:
    print("check-test-targets: " + b)
if bad:
    sys.exit(1)
print(f"check-test-targets: every test file is built or excluded with a reason ({len(excluded)} excluded)")
PY
