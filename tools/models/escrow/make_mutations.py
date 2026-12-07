"""Write mutations/*.qnt from escrow.qnt by replacing one predicate each.

    python3 -B make_mutations.py [--check]

Every mutation is the text of escrow.qnt with exactly one replacement (a mutation that needs two predicates,
fin_including_self, replaces both); the generator refuses a replacement whose old text does not occur exactly
once. `--check` regenerates in memory and compares with the files. The mutations and the assertion each one must
violate are in MUTATIONS.md.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

CLAIM_OK = "    open and secretOk and fin < expiry\n\n  pure def refundValid"
REFUND_OK = "    open and submitter == sender and fin >= expiry\n\n  // The specification's reading"
LOCK_OPEN = "  def lockOpen(chain: List[int], lock: int): bool = endings(chain, lock).length() == 0\n"

MUTATIONS = {
    "refund_by_height": [(REFUND_OK, "    open and submitter == sender and height >= expiry\n\n  // The specification's reading")],
    "claim_by_height": [(CLAIM_OK, "    open and secretOk and height < expiry\n\n  pure def refundValid")],
    "fin_including_self": [(CLAIM_OK, "    open and secretOk and fin + 1 < expiry\n\n  pure def refundValid"),
                           (REFUND_OK, "    open and submitter == sender and fin + 1 >= expiry\n\n  // The specification's reading")],
    "claim_refused_in_pause": [(CLAIM_OK, "    open and secretOk and fin < expiry and not(paused)\n\n  pure def refundValid")],
    "lock_not_removed": [(LOCK_OPEN, "  def lockOpen(chain: List[int], lock: int): bool =\n"
                                      "    endings(chain, lock).select(i => isRefund(blocks.get(i).act)).length() == 0\n")],
    "refund_by_any_account": [(REFUND_OK, "    open and fin >= expiry\n\n  // The specification's reading")],
}

HEADER = "// MUTATION {name}: escrow.qnt with one predicate replaced; the checker must reject it (see MUTATIONS.md).\n"


def render(name):
    text = open(os.path.join(HERE, "escrow.qnt")).read()
    for old, new in MUTATIONS[name]:
        if text.count(old) != 1:
            raise SystemExit(f"{name}: the text to replace occurs {text.count(old)} times")
        text = text.replace(old, new)
    return HEADER.format(name=name) + text


def main(argv):
    check = "--check" in argv
    os.makedirs(os.path.join(HERE, "mutations"), exist_ok=True)
    bad = []
    for name in MUTATIONS:
        path = os.path.join(HERE, "mutations", name + ".qnt")
        data = render(name)
        if check:
            if not os.path.exists(path) or open(path).read() != data:
                bad.append(name)
        else:
            open(path, "w").write(data)
    if check:
        print("mutations current" if not bad else f"stale: {bad}")
        return 1 if bad else 0
    print("wrote", len(MUTATIONS), "mutations")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
