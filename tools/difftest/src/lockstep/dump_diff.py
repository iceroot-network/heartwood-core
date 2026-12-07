"""Compare the two dumps of a lockstep chain by slot (`difftest fin-lockstep dump`) section by section.

    python3 -B dump_diff.py MODEL.jsonl STATE.jsonl [--all]

Each line of a dump is the state of one engine after one block (the genesis state, the block before a block
that opens a round, the block that opens it, the block whose digest differs): the payload of every section of
the digest in the layout of docs/spec/state.md, and what a round start made on that state reads (S, the
threshold, the active validators ranked with their weights, the pending consensus keys).  The payloads are
decoded here, once, for both sides, so that a difference is named as a field of a record: the section, the
record (an account, a validator, a key id, a name) and the field, with both values.  The first height at which
anything differs is printed, with every difference at that height; --all prints every height.  Standard
library only; it reads the files and writes nothing.
"""

import json
import sys

ROOT = bytes(32)


class Cut(Exception):
    pass


class R:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise Cut("payload cut at %d of %d" % (self.i, len(self.b)))
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u(self, n):
        return int.from_bytes(self.take(n), "little")

    def h(self, n=32):
        return self.take(n).hex()

    def end(self):
        if self.i != len(self.b):
            raise Cut("%d bytes left over" % (len(self.b) - self.i))


def name_field(r):
    n = r.u(1)
    return None if n == 0 else r.take(n).decode("ascii", "replace")


def auth_field(r):
    tag = r.u(1)
    if tag == 0:
        return None
    if tag == 1:
        return ["key", r.h()]
    if tag == 2:
        return ["key2", r.h(), r.h()]
    if tag == 3:
        threshold, n = r.u(1), r.u(1)
        return ["multi", threshold, [r.h() for _ in range(n)]]
    raise Cut("auth tag %d" % tag)


def vote_field(r):
    n = r.u(1)
    return None if n == 0 else [[name_field(r), r.u(2)] for _ in range(n)]


def decode(name, payload):
    """A section's payload as a dict of records keyed by what names them, each record a dict of fields."""
    r = R(payload)
    out = {}
    if name == "blocks":
        out["tip"] = {"height": r.u(4), "id": r.h(), "timestamp": r.u(4)}
    elif name == "supply":
        for _ in range(r.u(4)):
            asset = r.h()
            rec = {k: r.u(16) for k in ("issued", "burned", "migrated_out", "hosted")}
            if bytes.fromhex(asset) == ROOT:
                rec.update({k: r.u(16) for k in ("block_rewards", "burned_fees", "donations")})
            out[asset] = rec
    elif name == "rounds":
        number = r.u(4)
        seated = [r.h() for _ in range(r.u(4))]
        order = [r.h() for _ in range(r.u(4))]
        produced = {}
        for _ in range(r.u(4)):
            a = r.h()
            produced[a] = r.u(4)
        out["round"] = {"number": number, "seated": seated, "order": order, "produced": produced}
    elif name == "missed":
        out["missed"] = {"slots": [[r.u(4), r.h()] for _ in range(r.u(4))]}
    elif name == "accounts":
        for _ in range(r.u(4)):
            a = r.h()
            rec = {"nonce": r.u(8)}
            rec["balances"] = {}
            for _ in range(r.u(4)):
                asset = r.h()
                rec["balances"][asset] = r.u(16)
            rec["auth"], rec["name"], rec["vote"] = auth_field(r), name_field(r), vote_field(r)
            rec["ever_validator"] = r.u(1)
            out[a] = rec
    elif name == "validators":
        for _ in range(r.u(4)):
            a = r.h()
            rec = {"name": name_field(r), "consensus": [r.h(), r.u(4)], "node": [r.h(), r.u(4)]}
            rec["pending"] = None if r.u(1) == 0 else [r.h(), r.u(4), r.u(4)]
            rec["status"], rec["resigned_at"] = r.u(1), r.u(4)
            rec["terms"] = None if r.u(1) == 0 else [r.u(2), r.u(1), r.h(), r.u(4)]
            rec["registered"], rec["produced"] = r.u(4), r.u(4)
            for k in ("forged_fees", "burned_fees", "forged_rewards", "donations"):
                rec[k] = r.u(16)
            rec["last_block"] = None if r.u(1) == 0 else r.h()
            out[a] = rec
    elif name == "key_index":
        for _ in range(r.u(4)):
            kid = r.h()
            out[kid] = {"members": [[r.u(1), r.h()] for _ in range(r.u(4))]}
    elif name == "names":
        for _ in range(r.u(4)):
            n = name_field(r)
            out[n] = {"holder": r.h(), "registered": r.u(4), "transfers": r.u(4), "last_claim": r.u(4)}
    else:
        out["payload"] = {"bytes": payload.hex()}
        return out
    r.end()
    return out


def field_differences(a, b, path):
    """Every leaf where a and b differ, as (path, a, b); lists of the same length are compared entry by entry."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b:
                out.append((path + [k], a.get(k, "<absent>"), b.get(k, "<absent>")))
            else:
                out.extend(field_differences(a[k], b[k], path + [k]))
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out.extend(field_differences(x, y, path + [i]))
        return out
    return [] if a == b else [(path, a, b)]


def line_differences(m, s):
    """What differs between the model's line m and the state machine's line s of one height."""
    out = []
    ms, ss = dict(m["sections"]), dict(s["sections"])
    names = [n for n, _ in m["sections"]] + [n for n, _ in s["sections"] if n not in ms]
    for name in names:
        if ms.get(name) == ss.get(name):
            continue
        if name not in ms or name not in ss:
            out.append((["section", name], "present" if name in ms else "<absent>",
                        "present" if name in ss else "<absent>"))
            continue
        try:
            da, db = decode(name, bytes.fromhex(ms[name])), decode(name, bytes.fromhex(ss[name]))
        except Cut as e:
            out.append((["section", name, "decode"], str(e), ""))
            continue
        out.extend((["section", name] + p, x, y) for p, x, y in field_differences(da, db, []))
    for key in ("round", "supply", "threshold", "pending"):
        if m.get(key) != s.get(key):
            out.append(([key], m.get(key), s.get(key)))
    if m.get("ranking") != s.get("ranking"):
        mr, sr = m.get("ranking") or [], s.get("ranking") or []
        first = next((i for i, (x, y) in enumerate(zip(mr, sr)) if x != y), min(len(mr), len(sr)))
        out.append((["ranking", "first different place %d (rank %d)" % (first, first + 1)],
                    mr[first] if first < len(mr) else "<absent>", sr[first] if first < len(sr) else "<absent>"))
        if len(mr) != len(sr):
            out.append((["ranking", "length"], len(mr), len(sr)))
    return out


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[2].strip())
        return 2
    model, state = load(argv[0]), load(argv[1])
    every = "--all" in argv[2:]
    by_height = {}
    for line in model:
        by_height.setdefault(line["height"], {})["model"] = line
    for line in state:
        by_height.setdefault(line["height"], {})["state"] = line
    found = False
    for height in sorted(by_height):
        pair = by_height[height]
        m, s = pair.get("model"), pair.get("state")
        tags = "/".join(sorted({x["why"] for x in (m, s) if x}))
        if m is None or s is None:
            print("height %d (%s): only the %s wrote a line" % (height, tags, "model" if m else "state machine"))
            continue
        diffs = line_differences(m, s)
        if not diffs:
            if every:
                print("height %d (%s), round %s: equal" % (height, tags, m["round"]))
            continue
        print("height %d (%s), round model %s / state %s: %d differences (model, then state machine)"
              % (height, tags, m["round"], s["round"], len(diffs)))
        for path, x, y in diffs:
            print("  %s: %s | %s" % (".".join(str(p) for p in path), json.dumps(x), json.dumps(y)))
        found = True
        if not every:
            break
    if not found:
        print("no difference at the %d heights written" % len(by_height))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
