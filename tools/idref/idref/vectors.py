"""The specification-vector generator: format heartwood-vectors/2, classes I01 to I20.  Standard
library only.  Written from docs/spec and the other idref modules; it reads no Rust.

Commands (run from tools/idref, or with the package on the path):

    python3 -m idref.vectors plan       run every generator with the signatures that exist; write the
                                        signature requests (vectors/id/fixtures/sign-requests.json);
                                        exit 3 while a key or signature is still missing, 0 when none is
    python3 -m idref.vectors generate   write vectors/id/ (the JSON Lines files, the manifest, the
                                        genesis files, the genesis-devnet-signatures fixture and the
                                        README); refuses to run while a signature is missing
    python3 -m idref.vectors check      re-read vectors/id/: hashes against the manifest, minimum
                                        counts, the operation partition, the fixture cross-checks and a
                                        regeneration in memory that must equal the files byte for byte

`tools/idref/make-vectors.sh` runs the loop plan -> sign-fixtures -> plan ... -> generate.

A record is {"class", "op", "input", "output", "note"}; the first line of each file is a meta record
{"meta": {...}}.  The manifest (vectors/id/manifest.json) carries the SHA-256 of every file and a
table that maps every (class, op) to its production subject, delivery milestone and mandatory gate.
That table is a partition (every operation has one producing subject): every operation that occurs
in a record has exactly one row, and every row has records.

Real signatures only: every public key and signature in a vector comes from the fixture that
tools/sign-fixtures writes (and that both ML-DSA backends verify).  No tampered, invalid or missing
signature is made here; the cases that would need one are listed in SECURITY_TEST_LIST.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import vecworld as W
from .vecworld import Seeds, Signer, dumps

FORMAT = "heartwood-vectors/2"
MINIMUM = 20  # records per class (plan 7.2, G-SPEC)
MINIMUM_TOTAL = 1500

# ---- the operation table: (class, op) -> production subject, milestone, gate ---------------------------

G_VEC, G_RULES, G_WIRE, G_GEN1, G_GEN2, G_API, G_MEASURE = (
    "G-VEC", "G-RULES", "G-WIRE", "G-GEN-1", "G-GEN-2", "G-API", "G-MEASURE")
MILESTONE = {G_VEC: "ID-1", G_RULES: "ID-2", G_WIRE: "ID-3", G_GEN1: "ID-4", G_GEN2: "ID-7",
             G_API: "ID-5", G_MEASURE: "ID-6"}


@dataclass
class Op:
    cls: str
    op: str
    subject: str
    gate: str
    doc: str
    judged_in: Optional[str] = None  # the test that judges the operation when the difftest subject table does not

    @property
    def milestone(self) -> str:
        return MILESTONE[self.gate]


OPS: Dict[Tuple[str, str], Op] = {}


# The only operations whose records a named test judges (the manifest's judged_in), each with the one test file
# that may judge it.  Another operation, or one of these with another file, does not get the outcome without a
# decision: the check below and the tests of the manifest refuse it.  The runner keeps the same list.
JUDGED_ELSEWHERE = (
    ("I19", "declaration_memo", "packages/indexer/tests/measure_vectors.rs"),
    ("I19", "reliability", "packages/indexer/tests/measure_vectors.rs"),
    ("I19", "terms_effective", "packages/indexer/tests/measure_vectors.rs"),
    ("I20", "received_rows", "packages/indexer/tests/received_vectors.rs"),
)


def op(cls: str, name: str, subject: str, gate: str, doc: str, judged_in: Optional[str] = None) -> None:
    assert judged_in is None or (cls, name, judged_in) in JUDGED_ELSEWHERE, ("judged_in is not allowed here", cls, name)
    assert (cls, name) not in OPS, (cls, name)
    OPS[(cls, name)] = Op(cls, name, subject, gate, doc, judged_in)


# ---- the generation context ----------------------------------------------------------------------------


class Ctx:
    def __init__(self, signer: Signer, final: bool):
        self.signer = signer
        self.final = final
        self.records: Dict[str, List[dict]] = {}
        self.files: Dict[str, bytes] = {}  # extra files under vectors/id/ (genesis files, fixtures)
        self.worlds: Dict[str, "W.World"] = {}
        self.counts: Dict[Tuple[str, str], int] = {}
        self.mismatches: List[str] = []  # expectations a generator set that the model did not meet
        self.seen_inputs: Dict[tuple, str] = {}

    def add(self, cls: str, opname: str, input_, output, note: str) -> None:
        if (cls, opname) not in OPS:
            raise KeyError("operation %s/%s is not in the table" % (cls, opname))
        record = {"class": cls, "op": opname, "input": input_, "output": output, "note": note}
        # a second record with the same input says nothing more: it is dropped, and must not disagree
        key = (cls, opname, dumps(input_))
        if key in self.seen_inputs:
            if self.seen_inputs[key] != dumps(output):
                raise AssertionError("the same input has two outputs: %s/%s: %s" % (cls, opname, note))
            return
        self.seen_inputs[key] = dumps(output)
        self.records.setdefault(cls, []).append(record)
        self.counts[(cls, opname)] = self.counts.get((cls, opname), 0) + 1

    def world(self, name: str) -> "W.World":
        return self.worlds[name]


def render(ctx: Ctx) -> Dict[str, bytes]:
    """The files under vectors/id/ as {relative path: bytes}."""
    out: Dict[str, bytes] = {}
    for cls in sorted(ctx.records):
        recs = ctx.records[cls]
        meta = {"meta": {"format": FORMAT, "class": cls, "records": len(recs), "minimum": MINIMUM}}
        lines = [dumps(meta)] + [dumps(r) for r in recs]
        out["%s.jsonl" % cls] = ("\n".join(lines) + "\n").encode("ascii")
    out.update(ctx.files)
    return out


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fixture_hashes() -> dict:
    out = {}
    for name in ("signatures.json", "sign-requests.json"):
        path = os.path.join(W.FIX_DIR, name)
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = f.read()
            out["fixtures/" + name] = {"sha256": sha256_hex(data), "bytes": len(data)}
    return out


def devnet_fixture_files() -> Dict[str, bytes]:
    """tools/devnet-fixtures: the public development phrase and the seed fixture derived from it."""
    from . import derive as D
    fx = D.devnet_fixture(W.DEVNET_PHRASE)
    readme = (
        "# Development seed fixture\n\n"
        "`devnet-seeds.json` holds the 32-byte seeds of the keys of every development network: three allocation accounts and,\n"
        "for each of 53 validators, an account key, a consensus key and a node key. They are derived from the public phrase in\n"
        "`devnet-phrase.txt` by the derivation of `tools/idref/idref/derive.py` (BIP-39, then HMAC-SHA-512 hardened steps).\n\n"
        "These keys are public. No network that holds value may use them: `genesis assemble` refuses a distribution genesis that\n"
        "contains one. The layout of the fixture and the paths are the generator's and are not consensus.\n").encode("ascii")
    return {"devnet-seeds.json": D.fixture_json(fx).encode("ascii"), "devnet-phrase.txt": (W.DEVNET_PHRASE + "\n").encode("ascii"),
            "README.md": readme}


# the provisional statements of docs/spec/README.md and the operations whose records depend on each
PROVISIONAL_KEYS = ["banned-words", "milestone-effect", "registry-first", "csd2-layout", "declaration-unicode", "api-shape",
                    "hello-layout"]


def provisional_keys(cls: str, name: str) -> List[str]:
    """The provisional keys (README.md of the specification) that the records of an operation depend on: when
    one is answered differently, these operations are regenerated and their records reviewed."""
    keys = set()
    if (cls, name) in {("I12", "chain_replay"), ("I12", "csd2_sections")} or name == "block_apply" or (cls, name) == ("I10", "genesis_build"):
        keys.add("csd2-layout")
    if (cls, name) in {("I07", "block_apply"), ("I12", "chain_replay"), ("I12", "csd2_sections")}:
        keys.add("banned-words")
    if (cls, name) == ("I19", "declaration_memo"):
        keys.add("declaration-unicode")
    if cls == "I11":
        keys.add("hello-layout")
    if cls in ("I15", "I20"):
        keys.add("api-shape")
    return [k for k in PROVISIONAL_KEYS if k in keys]


def manifest(ctx: Ctx, files: Dict[str, bytes]) -> dict:
    ops = []
    for (cls, name), o in sorted(OPS.items()):
        n = ctx.counts.get((cls, name), 0)
        row = {"class": cls, "op": name, "records": n, "subject": o.subject,
               "milestone": o.milestone, "gate": o.gate, "provisional": provisional_keys(cls, name)}
        if o.judged_in:
            row["judged_in"] = o.judged_in
        ops.append(row)
    per_class = {cls: len(r) for cls, r in sorted(ctx.records.items())}
    return {
        "format": FORMAT,
        "generator": "tools/idref (idref.vectors)",
        "minimumPerClass": MINIMUM,
        "minimumTotal": MINIMUM_TOTAL,
        "records": {"total": sum(per_class.values()), "perClass": per_class},
        "operations": ops,
        "files": {name: {"sha256": sha256_hex(b), "bytes": len(b)} for name, b in sorted(files.items())},
        "fixtures": fixture_hashes(),
        "status": {
            "signatures": "real ML-DSA-65 fixtures (deterministic), checked by both backends",
            "provisional": PROVISIONAL_KEYS,
            "unicodeVersions": ["15.0.0", "15.1.0"],
        },
    }


# ---- building everything -------------------------------------------------------------------------------


def build(signer: Signer, final: bool) -> Ctx:
    from . import vecclasses
    ctx = Ctx(signer, final)
    vecclasses.generate_all(ctx)
    if ctx.mismatches:
        for m in ctx.mismatches:
            print("expectation not met: " + m, file=sys.stderr)
        raise SystemExit("generation stopped: %d expectation(s) not met" % len(ctx.mismatches))
    return ctx


def write_tree(files: Dict[str, bytes], root: str) -> None:
    for rel, data in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)


def read_tree(root: str) -> Dict[str, bytes]:
    out = {}
    for dirpath, _dirs, names in os.walk(root):
        for n in names:
            path = os.path.join(dirpath, n)
            rel = os.path.relpath(path, root)
            if rel.startswith("fixtures" + os.sep):
                continue
            with open(path, "rb") as f:
                out[rel.replace(os.sep, "/")] = f.read()
    return out


def load_signer() -> Signer:
    return Signer(Seeds(), W.load_signatures())


def cmd_plan() -> int:
    signer = load_signer()
    ctx = build(signer, final=False)
    doc = signer.request_document()
    os.makedirs(W.FIX_DIR, exist_ok=True)
    path = os.path.join(W.FIX_DIR, "sign-requests.json")
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    with open(path, "w", encoding="ascii") as f:
        f.write(text)
    total = sum(len(r) for r in ctx.records.values())
    print("plan: %d records, %d requests, %d keys, %d missing keys, %d missing signatures"
          % (total, len(doc["requests"]), len(doc["seeds"]), len(signer.missing_keys), len(signer.missing_sigs)))
    return 0 if signer.complete else 3


def unicode_ok() -> bool:
    """The declaration memo's categories (indexer.md, section 5) are those of Unicode 15.1; the memo vectors use
    only code points whose general category is the same in 15.0 and 15.1, so either version gives the same bytes.
    Any other version is refused rather than trusted."""
    return unicodedata.unidata_version in ("15.0.0", "15.1.0")


def cmd_generate(out_dir: str) -> int:
    if not unicode_ok():
        print("generate: Python carries Unicode %s; the declaration vectors need 15.0 or 15.1" % unicodedata.unidata_version,
              file=sys.stderr)
        return 4
    signer = load_signer()
    ctx = build(signer, final=True)
    if not signer.complete:
        print("generate: %d keys and %d signatures are missing: run make-vectors.sh"
              % (len(signer.missing_keys), len(signer.missing_sigs)), file=sys.stderr)
        return 3
    files = render(ctx)
    from . import vecclasses
    files["README.md"] = vecclasses.readme().encode("ascii")
    files["manifest.json"] = (json.dumps(manifest(ctx, {k: v for k, v in files.items()}), indent=1,
                                         sort_keys=True) + "\n").encode("ascii")
    write_tree(files, out_dir)
    write_tree(devnet_fixture_files(), W.DEVNET_DIR)
    total = sum(len(r) for r in ctx.records.values())
    print("generate: %d records in %d classes, %d files, manifest %s"
          % (total, len(ctx.records), len(files), sha256_hex(files["manifest.json"])))
    return 0


def cmd_check(out_dir: str) -> int:
    problems: List[str] = []
    if not unicode_ok():
        print("check: Python carries Unicode %s; the declaration vectors need 15.0 or 15.1" % unicodedata.unidata_version)
        return 4
    signer = load_signer()
    ctx = build(signer, final=True)
    if not signer.complete:
        print("check: the fixture lacks %d keys and %d signatures" % (len(signer.missing_keys), len(signer.missing_sigs)))
        return 3
    files = render(ctx)
    from . import vecclasses
    files["README.md"] = vecclasses.readme().encode("ascii")
    files["manifest.json"] = (json.dumps(manifest(ctx, {k: v for k, v in files.items()}), indent=1,
                                         sort_keys=True) + "\n").encode("ascii")
    disk = read_tree(out_dir)
    for name in sorted(set(files) | set(disk)):
        if name not in disk:
            problems.append("missing file " + name)
        elif name not in files:
            problems.append("unexpected file " + name)
        elif files[name] != disk[name]:
            problems.append("file differs from a regeneration: " + name)
    # the manifest against the files on disk
    try:
        man = json.loads(disk["manifest.json"])
        for name, meta in man["files"].items():
            if name not in disk or sha256_hex(disk[name]) != meta["sha256"]:
                problems.append("manifest hash wrong for " + name)
        classes = ["I%02d" % i for i in range(1, 21)]
        for cls in classes:
            n = man["records"]["perClass"].get(cls, 0)
            if n < MINIMUM:
                problems.append("%s has %d records, minimum %d" % (cls, n, MINIMUM))
        if man["records"]["total"] < MINIMUM_TOTAL:
            problems.append("total %d below %d" % (man["records"]["total"], MINIMUM_TOTAL))
        for row in man["operations"]:
            if row["records"] == 0:
                problems.append("operation %s/%s has no records" % (row["class"], row["op"]))
            if not row["subject"] or not row["gate"] or not row["milestone"]:
                problems.append("operation %s/%s lacks a gate" % (row["class"], row["op"]))
    except (KeyError, ValueError) as e:
        problems.append("manifest unreadable: %r" % e)
    # every record on disk uses a table operation and has exactly the five fields
    seen = set()
    for name, data in disk.items():
        if name.endswith(".jsonl"):
            lines = data.decode("ascii").splitlines()
            if not lines or "meta" not in json.loads(lines[0]):
                problems.append(name + ": no meta record first")
            for ln in lines[1:]:
                rec = json.loads(ln)
                if sorted(rec) != ["class", "input", "note", "op", "output"]:
                    problems.append(name + ": a record has the wrong fields")
                    break
                seen.add((rec["class"], rec["op"]))
    for key in sorted(seen - set(OPS)):
        problems.append("operation outside the table: %s/%s" % key)
    from . import vecclasses
    problems += vecclasses.cross_checks(ctx, disk)
    for name, data in devnet_fixture_files().items():
        path = os.path.join(W.DEVNET_DIR, name)
        if not os.path.exists(path) or open(path, "rb").read() != data:
            problems.append("tools/devnet-fixtures/%s differs from a regeneration" % name)
    for p in problems:
        print("check: " + p)
    print("check: %d problems" % len(problems))
    return 1 if problems else 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    out_dir = W.VEC_DIR
    if "--out" in argv:
        i = argv.index("--out")
        out_dir = argv[i + 1]
        del argv[i:i + 2]
    if argv and argv[0] == "plan":
        return cmd_plan()
    if argv and argv[0] == "generate":
        return cmd_generate(out_dir)
    if argv and argv[0] == "check":
        return cmd_check(out_dir)
    print(__doc__)
    return 2


if __name__ == "__main__":
    # run the package copy of this module, so that the operation table the generators fill is the one used here
    import importlib
    raise SystemExit(importlib.import_module("idref.vectors").main())
