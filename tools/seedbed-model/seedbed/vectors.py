"""Generate, write and check the candidate vectors (vectors/ac/).

    python3 -B -m seedbed vectors [--out DIR]     write the files, the manifest and the coverage map
    python3 -B -m seedbed vectors --check [DIR]   regenerate in memory and compare byte for byte
    python3 -B -m seedbed vectors --signed ...    the signed set, vectors/ac-signed (`signed.py`)

The files are candidates: they freeze at the milestone gate of the node that agrees with them record by record.
"""

import hashlib
import json
import pathlib

from . import vectors_added as VA, vectors_checks as VK, vectors_core as VC, vectors_docs as VD, vectors_rules as VR

FORMAT = "heartwood-vectors/2"
ROOT = pathlib.Path(__file__).resolve().parents[3]
OUT = ROOT / "vectors" / "ac"
SPEC = ROOT / "docs" / "spec" / "assets.md"

# class -> (file stem, generator, minimum record count)
MINIMUMS = {"ac-fields": 300, "ac-bodies": 400, "ac-ids": 200, "ac-fees": 150, "ac-rules": 600, "ac-swap": 120, "ac-docs": 70}


def build():
    """Return {class: [record, ...]} with every record numbered in file order."""
    classes = {
        "ac-fields": VC.class_fields(),
        "ac-bodies": VC.class_bodies(),
        "ac-ids": VC.class_ids(),
        "ac-fees": VC.class_fees(),
    }
    VR.FAILURES.clear()
    VR.SETUPS.clear()
    VR.OMITTED.clear()
    VA.bounds_fields(classes["ac-fields"])    # appended after every earlier record of the class
    VA.bounds_bodies(classes["ac-bodies"])
    rules, swap = rules_and_swap()
    classes["ac-rules"], classes["ac-swap"] = rules.recs, swap.recs
    classes["ac-docs"] = VD.class_docs()
    VA.bounds_loader(classes["ac-fields"])    # appended later still: after every earlier record of the class
    VA.bounds_entry_height(classes["ac-fields"])
    if VR.FAILURES:
        raise SystemExit("generator expectations failed:\n" + "\n".join(VR.FAILURES))
    for cls, recs in classes.items():
        if len(recs) < MINIMUMS[cls]:
            raise SystemExit(f"{cls}: {len(recs)} records, the minimum is {MINIMUMS[cls]}")
    return classes


def rules_and_swap():
    """The collectors of the classes ac-rules and ac-swap, every appended record included. The signed set (`signed.py`) makes
    the same calls in the same order under its own key provider."""
    rules, swap = VR.class_rules(), VR.class_swap()
    VK.appended_rules(rules)       # appended after every earlier record of the two classes: no record number moves
    VK.appended_swap(swap)
    VK.appended_empty_sections(rules)   # last of all, so that its setup is numbered after every other setup
    VK.appended_cover_shortage(rules)   # after it: its setup is an earlier one, so no setup number moves
    VA.appended_activation(rules)       # appended later still: a replay under a round schedule (its setup is an earlier one)
    VA.appended_activation_file(rules)  # after it: the same replay under a complete milestone file
    VA.appended_activation_default_count(rules)   # after it: from the genesis block, with no validator count named
    VA.bounds_swap(swap.recs)
    return rules, swap


def omitted():
    """The stand-in records the last `build` left out (empty unless AC_VECTORS_NO_STANDIN is 1)."""
    return list(VR.OMITTED)


def dumps(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def render(classes):
    """{filename: bytes} for every class and the manifest."""
    files = {}
    manifest = {"format": FORMAT, "generator": "tools/seedbed-model (python3 -B -m seedbed vectors)",
                "status": "candidates: frozen only when the node agrees record by record",
                "synthetic_fixtures": "Public keys and signatures are the synthetic stand-ins defined in vectors/ac/README.md (not those of docs/spec/primitives.md, which defines the example keys of the worked examples); every other byte is exact.",
                "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest() if SPEC.exists() else None,
                "files": []}
    total = 0
    for cls, recs in classes.items():
        lines = [dumps({"class": cls, "format": FORMAT, "generator": "tools/seedbed-model", "op": "meta", "records": len(recs),
                        "synthetic_fixtures": True})]
        for i, r in enumerate(recs):
            lines.append(dumps({"class": cls, "id": f"{cls}:{i}", **r}))
        data = ("\n".join(lines) + "\n").encode()
        name = cls + ".jsonl"
        files[name] = data
        total += len(recs)
        ops = {}
        for r in recs:
            ops[r["op"]] = ops.get(r["op"], 0) + 1
        manifest["files"].append({"class": cls, "file": name, "records": len(recs), "minimum": MINIMUMS[cls], "bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest(), "operations": dict(sorted(ops.items()))})
    manifest["total_records"] = total
    if VR.no_standin():
        counts = {}
        for o in VR.OMITTED:
            counts[o["class"]] = counts.get(o["class"], 0) + 1
        manifest["standin_records_left_out"] = dict(sorted(counts.items()))
    setups = sorted(VR.SETUPS.values(), key=lambda x: x["id"])
    sdata = ("\n".join(dumps(x) for x in [{"class": "ac-setups", "format": FORMAT, "op": "meta", "records": len(setups)}] + setups) + "\n").encode()
    files["ac-setups.jsonl"] = sdata
    manifest["setups"] = {"file": "ac-setups.jsonl", "records": len(setups), "bytes": len(sdata), "sha256": hashlib.sha256(sdata).hexdigest()}
    files["manifest.json"] = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    return files


def write(out=OUT):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    classes = build()
    files = render(classes)
    for name, data in files.items():
        (out / name).write_bytes(data)
    from . import coverage
    cov = coverage.compute(classes)
    (out / "coverage.json").write_text(json.dumps(cov, indent=1, sort_keys=True) + "\n")
    return files


def check(out=OUT):
    out = pathlib.Path(out)
    classes = build()
    files = render(classes)
    from . import coverage
    cov = (json.dumps(coverage.compute(classes), indent=1, sort_keys=True) + "\n").encode()
    bad = []
    for name, data in {**files, "coverage.json": cov}.items():
        p = out / name
        if not p.exists() or p.read_bytes() != data:
            bad.append(name)
    extra = sorted(p.name for p in out.glob("*") if p.name not in files and p.name not in ("coverage.json", "README.md"))
    return bad, extra


def main(argv):
    if argv and argv[0] == "--signed":
        from . import signed
        return signed.main(argv[1:])
    if argv and argv[0] == "--check":
        out = pathlib.Path(argv[1]) if len(argv) > 1 else OUT
        bad, extra = check(out)
        if VR.no_standin():
            print(f"{VR.STANDIN_SWITCH}=1: compared with a set generated without the {len(VR.OMITTED)} stand-in records")
        if bad or extra:
            print("vectors differ:", bad, "unexpected files:", extra)
            return 1
        print("vectors current")
        return 0
    out = OUT
    if "--out" in argv:
        out = pathlib.Path(argv[argv.index("--out") + 1])
    files = write(out)
    print("wrote", ", ".join(sorted(files)), "to", out)
    if VR.no_standin():
        print(f"{VR.STANDIN_SWITCH}=1: {len(VR.OMITTED)} stand-in records left out of the files (the manifest says how many per class)")
    return 0
