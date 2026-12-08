#!/usr/bin/env bash
# check-licences.sh: the licence of every crate agrees with REUSE.toml, and no Apache-2.0 crate
# depends on an AGPL-3.0-only crate.
#
#   tools/check-licences.sh [ROOT]
#
# Checks, for every Cargo.toml under ROOT outside vendor/ and target directories (the workspace
# members, the separate workspaces fuzz/ and tools/mldsa-diff, and the crates that are excluded):
#   1. the crate declares a licence (its own `license`, or `license.workspace = true` that the root
#      [workspace.package] answers), and it is AGPL-3.0-only or Apache-2.0;
#   2. REUSE.toml gives the crate's Cargo.toml the same licence (the last matching block applies);
#   3. an Apache-2.0 crate carries its own LICENSE file, the Apache-2.0 text, so that a copy of
#      the crate alone still carries its licence;
#   4. an Apache-2.0 crate does not depend on an AGPL-3.0-only crate of this repository in any
#      dependency table: normal, build, dev or target-specific. Apache code may be used by AGPL
#      code, never the other way round.
# A third-party dependency under AGPL is not this script's business: cargo-deny refuses it
# (deny.toml, deny-tools.toml).
#
# Reads the manifests, REUSE.toml and the LICENSE files only. It needs python3 (3.11 or later) and
# runs no cargo command, so it works offline. ROOT defaults to the repository root.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd -P)
root=${1:-$here}
exec python3 -I -B - "$root" <<'PY'
import os
import re
import sys
import tomllib

root = os.path.abspath(sys.argv[1])
OWN = {"AGPL-3.0-only", "Apache-2.0"}
failures = []


def fail(message):
    failures.append(message)
    print("check-licences: " + message, file=sys.stderr)


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


# ---- REUSE.toml: the last block that matches a path gives its licence ----
reuse_path = os.path.join(root, "REUSE.toml")
if not os.path.isfile(reuse_path):
    print("check-licences: REUSE.toml is missing", file=sys.stderr)
    sys.exit(1)
reuse = load(reuse_path)
if reuse.get("version") != 1:
    fail("REUSE.toml must say version = 1")


def glob_regex(pattern):
    # REUSE: ** matches anything, slashes included; * matches anything except a slash.
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


annotations = []
for block in reuse.get("annotations", []):
    paths = block["path"] if isinstance(block["path"], list) else [block["path"]]
    annotations.append(([glob_regex(p) for p in paths], block["SPDX-License-Identifier"]))


def reuse_licence(relpath):
    found = None
    for patterns, licence in annotations:
        if any(p.match(relpath) for p in patterns):
            found = licence
    return found


# ---- the manifests ----
root_manifest = load(os.path.join(root, "Cargo.toml"))
workspace_licence = root_manifest.get("workspace", {}).get("package", {}).get("license")

manifests = []
for directory, subdirs, files in os.walk(root):
    subdirs[:] = sorted(d for d in subdirs if d not in {".git", "target", "vendor", "node_modules"})
    if "Cargo.toml" in files:
        manifests.append(os.path.join(directory, "Cargo.toml"))
manifests.sort()

crates = {}
for manifest in manifests:
    data = load(manifest)
    package = data.get("package")
    if package is None:
        continue
    rel = os.path.relpath(manifest, root)
    licence = package.get("license")
    if isinstance(licence, dict) and licence.get("workspace") is True:
        if workspace_licence is None:
            fail(f"{rel}: license.workspace = true, but the root [workspace.package] has no license")
        licence = workspace_licence
    if not isinstance(licence, str):
        fail(f"{rel}: the crate declares no licence")
        licence = None
    crates[package["name"]] = {"rel": rel, "dir": os.path.dirname(manifest), "licence": licence, "data": data}

DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def dependency_names(data):
    names = {}
    tables = [(kind, data.get(kind, {})) for kind in DEP_TABLES]
    for target in data.get("target", {}).values():
        tables.extend((kind, target.get(kind, {})) for kind in DEP_TABLES)
    for kind, table in tables:
        for key, spec in table.items():
            name = spec.get("package", key) if isinstance(spec, dict) else key
            names.setdefault(name, kind)
    return names


for name, crate in sorted(crates.items()):
    licence = crate["licence"]
    rel = crate["rel"]
    print(f"check-licences: {name:<24} {licence or '(none)':<14} {rel}")
    if licence is None:
        continue
    if licence not in OWN:
        fail(f"{rel}: licence {licence} is neither AGPL-3.0-only nor Apache-2.0")
    mapped = reuse_licence(rel.replace(os.sep, "/"))
    if mapped != licence:
        fail(f"{rel}: the crate says {licence}, REUSE.toml says {mapped}")
    if licence == "Apache-2.0":
        licence_file = os.path.join(crate["dir"], "LICENSE")
        if not os.path.isfile(licence_file):
            fail(f"{rel}: an Apache-2.0 crate needs its own LICENSE file in {os.path.relpath(crate['dir'], root)}")
        else:
            head = open(licence_file, encoding="utf-8").read(400)
            if "Apache License" not in head or "Version 2.0" not in head:
                fail(f"{os.path.relpath(licence_file, root)}: not the Apache License, Version 2.0 text")
        for dep, kind in sorted(dependency_names(crate["data"]).items()):
            other = crates.get(dep)
            if other is not None and dep != name and other["licence"] == "AGPL-3.0-only":
                fail(f"{rel}: the Apache-2.0 crate {name} depends on the AGPL-3.0-only crate {dep} ({kind})")

if failures:
    print(f"check-licences: {len(failures)} problem(s)", file=sys.stderr)
    sys.exit(1)
apache = sorted(n for n, c in crates.items() if c["licence"] == "Apache-2.0")
print(f"check-licences: {len(crates)} crates; Apache-2.0: {', '.join(apache)}; none depends on an AGPL-3.0-only crate")
PY
