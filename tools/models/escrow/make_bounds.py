"""Write bounds/*.qnt from escrow.qnt by replacing the bound constants of the main module.

    python3 -B make_bounds.py [--check]

escrow.qnt ships with 4 heights, 5 blocks and one lock. Each file here is that text with the height bound and,
for the two-lock files, the list of locks replaced. The h8_* files keep 5 blocks, so their chains are at most 5 blocks
tall. The h8_b8_two_* files also raise the block bound to 8 and add one guard to addBlock: the tree keeps at most two
branches (leaves), so one chain reaches height 8. Nothing else changes. The generator refuses a replacement whose
old text does not occur exactly once. `--check` regenerates in memory and compares with the files. Run a file
with `--main=escrow` (the file holds two modules). The runs are recorded in runs/.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

HEIGHT = "  pure val MAX_HEIGHT: int = 4\n"
ONE_LOCK = '  pure val LOCKS: List[Lock] = [{ sender: "A", recipient: "B", expiry: 2 }]\n'
TWO_LOCKS = ('  pure val LOCKS: List[Lock] = [{ sender: "A", recipient: "B", expiry: 2 }, '
             '{ sender: "B", recipient: "A", expiry: 3 }]\n')

BLOCKS = "  pure val MAX_BLOCKS: int = 5\n"
BLOCK_GUARD = "    blocks.keys().size() < MAX_BLOCKS,\n"
# At most two branches: a block may be added anywhere while the tree is one chain (its block count equals its
# greatest height), and otherwise only on a leaf (a block that no block has as its parent).
TWO_BRANCHES = (BLOCK_GUARD +
                "    or {\n"
                "      blocks.keys().size() == 0,\n"
                "      blocks.keys().exists(b => blocks.get(b).height == blocks.keys().size()),\n"
                "      parent != 0 and blocks.keys().forall(c => blocks.get(c).height != heightOf(parent) + 1\n"
                "        or blocks.get(c).chain.nth(heightOf(parent) - 1) != parent)\n"
                "    },\n")

BOUNDS = {
    "h8_l1": [(HEIGHT, "  pure val MAX_HEIGHT: int = 8\n")],
    "h8_l2": [(HEIGHT, "  pure val MAX_HEIGHT: int = 8\n"), (ONE_LOCK, TWO_LOCKS)],
    "h8_b8_two_l1": [(HEIGHT, "  pure val MAX_HEIGHT: int = 8\n"), (BLOCKS, "  pure val MAX_BLOCKS: int = 8\n"),
                     (BLOCK_GUARD, TWO_BRANCHES)],
}

HEADER = "// BOUND {name}: escrow.qnt with its bound constants replaced (see make_bounds.py and README.md).\n"
HEADERS = {
    "h8_b8_two_l1": "// BOUND {name}: escrow.qnt with its bound constants replaced and at most two branches (see make_bounds.py\n"
                    "// and README.md).\n",
}


def render(name):
    text = open(os.path.join(HERE, "escrow.qnt")).read()
    for old, new in BOUNDS[name]:
        if text.count(old) != 1:
            raise SystemExit(f"{name}: the text to replace occurs {text.count(old)} times")
        text = text.replace(old, new)
    return HEADERS.get(name, HEADER).format(name=name) + text


def main(argv):
    check = "--check" in argv
    os.makedirs(os.path.join(HERE, "bounds"), exist_ok=True)
    bad = []
    for name in BOUNDS:
        path = os.path.join(HERE, "bounds", name + ".qnt")
        data = render(name)
        if check:
            if not os.path.exists(path) or open(path).read() != data:
                bad.append(name)
        else:
            open(path, "w").write(data)
    if check:
        print("bounds current" if not bad else f"stale: {bad}")
        return 1 if bad else 0
    print("wrote", len(BOUNDS), "bound files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
