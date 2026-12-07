"""The signed set (vectors/ac-signed/): the `apply` and `replay` records of the classes ac-rules and ac-swap with real
ML-DSA-65 keys and signatures, each under the id of its twin in vectors/ac.

    python3 -B -m seedbed vectors --signed plan  [--out DIR]    write the signature requests; exit 3 while a key or a
                                                                signature is missing, 0 when none is
    python3 -B -m seedbed vectors --signed       [--out DIR]    write the set; refuses while anything is missing
    python3 -B -m seedbed vectors --signed --check [DIR]        regenerate in memory from the committed fixture and compare byte
                                                                for byte; the requests are exactly the fixture's; the twin check

`vectors/ac` stays the rule set: it is written with the stand-in provider and does not change. The signed set is its twin
with real keys. Every address derives from a key, so every address differs, and with it every id and digest hashed over
one; the verdicts, the refusal codes, the lengths, the fees and the amounts are those of the twin, and `twin_problems`
compares them record by record.

This model has no ML-DSA. `plan` writes the keys and messages it needs (`fixtures/sign-requests.json`),
`tools/sign-fixtures` signs them from the public seeds and checks every signature with both verifiers
(`fixtures/signatures.json`), and the next plan reads the result: a transaction id covers the addresses, and the id of a
swap covers the maker's signature, so the plan takes a few rounds to settle (`tools/seedbed-model/make-signed-vectors.sh`).

The records the automated tooling does not write with real keys are left out, with their places kept: a description entry
marked `valid: false` (a signature over another message) and the records that expect `offer_invalid_signature`.
"""

import copy
import hashlib
import json
import pathlib

from . import keys as K, vectors as V, vectors_rules as VR

FORMAT = V.FORMAT
ROOT = V.ROOT
OUT = ROOT / "vectors" / "ac-signed"
STORED = ROOT / "vectors" / "ac"
CLASSES = ("ac-rules", "ac-swap")
OPS = ("apply", "replay")
TWIN_FILES = ("ac-rules.jsonl", "ac-swap.jsonl", "ac-setups.jsonl")
FIXTURE_FILES = ("signatures.json", "sign-requests.json")
CLASSES_WITHOUT_TWIN = ("ac-bodies", "ac-docs", "ac-fees", "ac-fields", "ac-ids")
LEFT_OUT_REASON = ("model-level records of vectors/ac: a description entry marked `valid: false` (a signature made over another "
                   "message) or the refusal `offer_invalid_signature`; the automated tooling writes no such record with real keys")
REAL = "real ML-DSA-65, deterministic (FIPS 204, rnd = 0), made by tools/sign-fixtures and accepted by both verifiers"


class Built:
    """One run of the two classes under a provider: per class the (stored number, record) pairs that are kept, the setups,
    and the records left out."""

    def __init__(self, classes, setups, left_out):
        self.classes, self.setups, self.left_out = classes, setups, left_out


def build(provider):
    """Run the classes ac-rules and ac-swap under `provider`, as `vectors.build` runs them, and keep the operations
    `apply` and `replay`."""
    VR.SIGNED[0] = True
    try:
        with K.use(provider):
            VR.FAILURES.clear()
            VR.SETUPS.clear()
            VR.OMITTED.clear()
            rules, swap = V.rules_and_swap()
            failures = list(VR.FAILURES)
            setups = copy.deepcopy(sorted(VR.SETUPS.values(), key=lambda x: x["id"]))
            left_out = list(VR.OMITTED)
    finally:
        VR.SIGNED[0] = False
        VR.FAILURES.clear()
        VR.SETUPS.clear()
        VR.OMITTED.clear()
    if failures:
        raise SystemExit("generator expectations failed:\n" + "\n".join(failures))
    classes = {cls: [(i, r) for i, r in enumerate(c.recs) if r is not None and r["op"] in OPS]
               for cls, c in (("ac-rules", rules), ("ac-swap", swap))}
    return Built(classes, setups, left_out)


def dumps(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def pretty(obj):
    return (json.dumps(obj, indent=1, sort_keys=True) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_files(directory, names):
    directory = pathlib.Path(directory)
    return {n: (directory / n).read_bytes() for n in names if (directory / n).exists()}


def render(built, key_table, stored, fixtures, signatures=REAL):
    """{filename: bytes} of the set: the two classes, the setups, the key table and the manifest. `key_table` is
    {key label: key}; `stored` holds the three files of vectors/ac that the set is the twin of; `fixtures` the fixture
    files, when the provider reads one."""
    from . import base
    files = {}
    manifest = {"format": FORMAT, "generator": "tools/seedbed-model (python3 -B -m seedbed vectors --signed)",
                "status": "the twin of vectors/ac with real keys: vectors/ac is the rule set; candidates as it is",
                "signatures": signatures,
                "spec_sha256": sha(V.SPEC.read_bytes()) if V.SPEC.exists() else None,
                "twin_of": {"directory": "vectors/ac", "files": {n: sha(stored[n]) for n in TWIN_FILES if n in stored}},
                "classes_without_twin": list(CLASSES_WITHOUT_TWIN),
                "operations_without_twin": {"ac-swap": ["offer.file", "offer.file_parse"]},
                "files": []}
    total = 0
    for cls in CLASSES:
        recs = built.classes[cls]
        lines = [dumps({"class": cls, "format": FORMAT, "generator": "tools/seedbed-model", "op": "meta", "records": len(recs),
                        "synthetic_fixtures": False, "twin_of": f"vectors/ac/{cls}.jsonl"})]
        lines += [dumps({"class": cls, "id": f"{cls}:{i}", **r}) for i, r in recs]
        data = ("\n".join(lines) + "\n").encode()
        files[cls + ".jsonl"] = data
        total += len(recs)
        ops = {}
        for _, r in recs:
            ops[r["op"]] = ops.get(r["op"], 0) + 1
        manifest["files"].append({"class": cls, "file": cls + ".jsonl", "records": len(recs), "bytes": len(data), "sha256": sha(data),
                                  "operations": dict(sorted(ops.items()))})
    manifest["total_records"] = total
    manifest["left_out"] = {"reason": LEFT_OUT_REASON, "records": len(built.left_out),
                            "ids": {cls: [o["id"] for o in built.left_out if o["class"] == cls] for cls in CLASSES}}
    sdata = ("\n".join(dumps(x) for x in [{"class": "ac-setups", "format": FORMAT, "op": "meta", "records": len(built.setups),
                                           "synthetic_fixtures": False, "twin_of": "vectors/ac/ac-setups.jsonl"}] + built.setups) + "\n").encode()
    files["ac-setups.jsonl"] = sdata
    manifest["setups"] = {"file": "ac-setups.jsonl", "records": len(built.setups), "bytes": len(sdata), "sha256": sha(sdata)}
    table = {"format": "heartwood-ac-keys/1", "scheme": "ML-DSA-65",
             "labels": "an account label `x` of a record reads as the key label `account/x`; the key of the label is `keys` of "
                       "fixtures/signatures.json under the seed label",
             "seed": "SHA-256(\"" + K.SEED_PREFIX.decode() + "\" || key label), 32 bytes; public",
             "keys": {label: {"seed_label": K.SEED_LABEL_PREFIX + label, "address": base.address_of(key).hex(),
                              "key_id": base.key_id_of(key).hex(), "key_sha256": sha(key)} for label, key in sorted(key_table.items())}}
    files["ac-keys.json"] = pretty(table)
    manifest["keys"] = {"file": "ac-keys.json", "keys": len(key_table), "bytes": len(files["ac-keys.json"]), "sha256": sha(files["ac-keys.json"])}
    manifest["fixtures"] = {"fixtures/" + n: {"bytes": len(fixtures[n]), "sha256": sha(fixtures[n])} for n in FIXTURE_FILES if n in (fixtures or {})}
    files["manifest.json"] = pretty(manifest)
    return files


# ---- the twin check -------------------------------------------------------------------------------------------------------

def _is_id(x):
    return isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def _description(tx):
    """A transaction description without what follows from the keys: the ids the generator wrote as hex after computing
    them (`body.escrow_id`, `body.ids`) and the order and the labels of a `distribution` list, which the generator sorts by
    address."""
    tx = copy.deepcopy(tx)
    body = tx.get("body") or {}
    if _is_id(body.get("escrow_id")):
        body["escrow_id"] = "<id>"
    if isinstance(body.get("ids"), list):
        body["ids"] = ["<id>" if _is_id(i) else i for i in body["ids"]]
    if isinstance(body.get("distribution"), list):
        # the list is in the order of the recipients' addresses, and a case that names "the first" or "the second" entry of
        # that order names another label under other keys: what is equal is the amounts, the number of entries and the
        # number of distinct recipients
        entries = body["distribution"]
        body["distribution"] = {"amounts": sorted(str(e.get("amount")) for e in entries), "entries": len(entries),
                                "recipients": len({str(e.get("recipient")) for e in entries})}
    return tx


def _steps(steps):
    out = copy.deepcopy(steps)
    for s in out:
        if "block" in s:
            s["block"]["txs"] = [_description(t) for t in s["block"]["txs"]]
    return out


def _sections(digest):
    return sorted(digest.get("sections", {})) if isinstance(digest, dict) else None


def _verdict(result):
    return "ok" if result.get("ok") else result["error"]


def _changes(changes):
    """The labels and the signed amounts of `balance_changes`: an account without a label is written as its address, which
    follows from a key, and the asset ids inside follow from the creator's address."""
    return sorted((label if not _is_id(label) else "<address>", sorted(delta.values())) for label, delta in changes.items())


def _input(inp):
    out = {k: v for k, v in inp.items() if k not in ("transaction", "blocks")}
    if "transaction" in inp:
        out["transaction"] = _description(inp["transaction"])
    if "blocks" in inp:
        out["blocks"] = [{**b, "txs": [_description(t) for t in b["txs"]]} for b in inp["blocks"]]
    return out


def _output(op, out):
    if op == "apply":
        got = {"verdict": _verdict(out["result"]), "tx_length": out["tx_length"], "unsigned_given": out["unsigned_hex"] is not None,
               "sections": _sections(out["digest"])}
        if out["result"].get("ok"):
            got.update(fee=out["fee"], balance_changes=_changes(out["balance_changes"]),
                       counts=[len(out[k]) for k in ("escrow_opened", "escrow_closed", "assets_created")])
        return got
    return [{"height": b["height"], "sections": _sections(b["digest"]),
             "results": [("ok", len(r["escrow_opened"]), len(r["escrow_closed"]), len(r["tx_hex"])) if r.get("ok") else (r["error"], len(r["tx_hex"]))
                         for r in b["results"]]} for b in out["blocks"]]


def _records(data):
    lines = [json.loads(x) for x in data.decode().splitlines()]
    return lines[0], lines[1:]


def model_level(record):
    """Whether a stored record is one the signed set leaves out: a `valid: false` entry in its transaction, offer or blocks,
    or the refusal `offer_invalid_signature`."""
    inp = record["input"]
    if VR.has_standin(inp.get("transaction")) or VR.has_standin(inp.get("blocks")):
        return True
    return record["op"] == "apply" and record["output"]["result"].get("error") == VR.MODEL_ONLY_CODE


def twin_problems(files, stored):
    """Compare a signed set (`files`: {name: bytes}, with its manifest) with the stored set it is the twin of (`stored`:
    {name: bytes} of the three files). Returns a list of problems, empty when the sets pair:

    - the stored files are the ones the manifest names (`twin_of`): a changed stored set means the signed set is stale;
    - every signed record has the id of a stored record of the same class, operation and note; the stored `apply` and
      `replay` records without a twin are exactly the ids the manifest lists as left out, and exactly the model-level ones;
    - the input of a twin is equal but for the ids and the order that follow from the keys, and its output has the same
      verdict and code, length, fee, labels and signed amounts of the balance changes, counts of ids and digest sections
      (for a replay: per block and per transaction);
    - the setups pair by id: equal steps, and as many transactions of the same lengths."""
    problems = []
    manifest = json.loads(files["manifest.json"])
    for name in TWIN_FILES:
        if name not in stored:
            problems.append(f"{name}: the stored set has no such file")
        elif manifest["twin_of"]["files"].get(name) != sha(stored[name]):
            problems.append(f"{name}: the stored file is not the one this set is the twin of (the signed set is stale)")
    if problems:
        return problems
    listed = manifest["left_out"]["ids"]
    for cls in CLASSES:
        _, srecs = _records(stored[cls + ".jsonl"])
        _, trecs = _records(files[cls + ".jsonl"])
        by_id = {r["id"]: r for r in srecs}
        seen = set()
        for t in trecs:
            s = by_id.get(t["id"])
            if s is None:
                problems.append(f"{t['id']}: no stored record has this id")
                continue
            if t["id"] in seen:
                problems.append(f"{t['id']}: twice in the signed set")
            seen.add(t["id"])
            for member in ("class", "op", "note"):
                if s[member] != t[member]:
                    problems.append(f"{t['id']}: {member} differs from the stored twin")
            if s["op"] != t["op"]:
                continue
            if _input(s["input"]) != _input(t["input"]):
                problems.append(f"{t['id']}: the input differs from the stored twin in more than the ids that follow from the keys")
            if _output(s["op"], s["output"]) != _output(t["op"], t["output"]):
                problems.append(f"{t['id']}: the verdict, a length, a fee, an amount or a count differs from the stored twin")
        missing = [r["id"] for r in srecs if r["op"] in OPS and r["id"] not in seen]
        if missing != listed.get(cls, []):
            problems.append(f"{cls}: the stored records without a twin are not the ones the manifest lists as left out")
        want = [r["id"] for r in srecs if r["op"] in OPS and model_level(r)]
        if missing != want:
            problems.append(f"{cls}: the stored records without a twin are not exactly the model-level ones")
    _, ssetups = _records(stored["ac-setups.jsonl"])
    _, tsetups = _records(files["ac-setups.jsonl"])
    if [x["id"] for x in ssetups] != [x["id"] for x in tsetups]:
        problems.append("ac-setups: the ids differ from the stored setups")
    else:
        for s, t in zip(ssetups, tsetups):
            if _steps(s["steps"]) != _steps(t["steps"]):
                problems.append(f"{t['id']}: the steps differ from the stored setup")
            if [len(x) for x in s["transactions_hex"]] != [len(x) for x in t["transactions_hex"]]:
                problems.append(f"{t['id']}: the transactions differ in number or length from the stored setup")
            if _sections(s["digest"]) != _sections(t["digest"]):
                problems.append(f"{t['id']}: the digest sections differ from the stored setup")
    return problems


# ---- the commands ---------------------------------------------------------------------------------------------------------

def load_fixture(out):
    path = pathlib.Path(out) / "fixtures" / "signatures.json"
    return json.loads(path.read_text(encoding="ascii")) if path.exists() else None


def request_bytes(provider):
    return (json.dumps(provider.request_document(), indent=1, sort_keys=True) + "\n").encode("ascii")


def plan(out=OUT):
    out = pathlib.Path(out)
    provider = K.Fixture(load_fixture(out))
    built = build(provider)
    (out / "fixtures").mkdir(parents=True, exist_ok=True)
    (out / "fixtures" / "sign-requests.json").write_bytes(request_bytes(provider))
    doc = provider.request_document()
    print("plan: %d records, %d requests, %d keys, %d missing keys, %d missing signatures"
          % (sum(len(v) for v in built.classes.values()), len(doc["requests"]), len(doc["seeds"]), len(provider.missing_keys),
             len(provider.missing_sigs)))
    return 0 if provider.complete else 3


def _final(out):
    """(provider, built, problems) of a final run from the fixture of `out`: nothing missing, and the requests and the
    fixture exactly those of the run."""
    out = pathlib.Path(out)
    fixture = load_fixture(out)
    if fixture is None:
        return None, None, ["no fixture: " + str(out / "fixtures" / "signatures.json")]
    provider = K.Fixture(fixture)
    built = build(provider)
    if not provider.complete:
        return provider, built, [f"the fixture lacks {len(provider.missing_keys)} keys and {len(provider.missing_sigs)} signatures"]
    problems = []
    requests = out / "fixtures" / "sign-requests.json"
    if not requests.exists() or requests.read_bytes() != request_bytes(provider):
        problems.append("fixtures/sign-requests.json is not the requests of this run")
    keys, sigs = provider.unused()
    if keys or sigs:
        problems.append(f"the fixture holds {len(keys)} keys and {len(sigs)} signatures that the set does not use")
    return provider, built, problems


def write(out=OUT, stored=STORED):
    out = pathlib.Path(out)
    provider, built, problems = _final(out)
    if problems:
        print("not written:", "; ".join(problems))
        return 3
    files = render(built, provider.handed_out(), read_files(stored, TWIN_FILES), read_files(out / "fixtures", FIXTURE_FILES))
    problems = twin_problems(files, read_files(stored, TWIN_FILES))
    if problems:
        print("not written: the set does not pair with vectors/ac:")
        print("\n".join(problems[:40]))
        return 1
    for name, data in files.items():
        (out / name).write_bytes(data)
    print("wrote", ", ".join(sorted(files)), "to", out)
    print(f"{sum(len(v) for v in built.classes.values())} records, {len(built.setups)} setups, {len(built.left_out)} records left out, "
          f"{len(provider.handed_out())} keys, {len(provider.requests)} signatures")
    return 0


def check(out=OUT, stored=STORED):
    out = pathlib.Path(out)
    provider, built, problems = _final(out)
    if provider is None or (built is not None and not provider.complete):
        print("signed vectors: " + "; ".join(problems))
        return 3
    files = render(built, provider.handed_out(), read_files(stored, TWIN_FILES), read_files(out / "fixtures", FIXTURE_FILES))
    bad = [name for name, data in files.items() if not (out / name).exists() or (out / name).read_bytes() != data]
    extra = sorted(p.name for p in out.glob("*") if p.name not in files and p.name not in ("README.md", "fixtures"))
    extra += sorted("fixtures/" + p.name for p in (out / "fixtures").glob("*") if p.name not in FIXTURE_FILES)
    if bad or extra:
        problems.append(f"files differ: {bad}, unexpected files: {extra}")
    problems += twin_problems(read_files(out, list(files)), read_files(stored, TWIN_FILES)) if not bad else []
    if problems:
        print("signed vectors differ:")
        print("\n".join(problems[:40]))
        return 1
    print(f"signed vectors current: {sum(len(v) for v in built.classes.values())} records, {len(built.setups)} setups, "
          f"{len(built.left_out)} left out, {len(provider.handed_out())} keys, {len(provider.requests)} signatures; every record pairs with its twin")
    return 0


def main(argv):
    argv = list(argv)
    out = OUT
    if "--out" in argv:
        i = argv.index("--out")
        out = pathlib.Path(argv[i + 1])
        del argv[i:i + 2]
    if argv[:1] == ["plan"] and len(argv) == 1:
        return plan(out)
    if argv[:1] == ["--check"] and len(argv) <= 2:
        return check(pathlib.Path(argv[1]) if len(argv) == 2 else out)
    if not argv:
        return write(out)
    print(__doc__)
    return 2
