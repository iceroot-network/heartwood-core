"""Writes name_verdicts.txt: random NAME_REGISTER bodies against small states, judged by the
reference model (tools/idref). Run from anywhere:  python3 -B gen_name_verdicts.py [SEED [COUNT]] > name_verdicts.txt

One case per line, fields separated by single spaces:

    h=<height>         the block's height (1 is the genesis block)
    held=<name>,... | -  names held by accounts other than the sender
    own=<name> | -     the name the sender holds
    body=<hex>         the NAME_REGISTER body bytes (names.md, section 1: u8 len, then the name)
    verdict=<code> | ok

The Rust decoder reads the body and the transactions crate's rule judges the result (names.md
section 2: substring, reserved, banned, taken; operations.md 7.11: already_has_name first). Valid
signatures are not involved. Every name in a body is a well-formed name: no case carries a name that
could only exist as hand-written bytes.
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "idref"))

from idref import banned as BANNED  # noqa: E402
from idref.model import Account, Config, Model, NameRec, Reader, Refusal, State, Tx, _read_name  # noqa: E402

RESERVED = ["admin", "support", "official", "team", "moderator", "security", "root", "validator", "system", "help", "staff"]
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def letters(rng, n, alphabet=LETTERS):
    return "".join(rng.choice(alphabet) for _ in range(n))


def random_name(rng, roots, held):
    r = rng.random()
    if r < 0.22:
        return letters(rng, rng.randint(1, 20))
    if r < 0.30:
        return letters(rng, rng.randint(1, 6), "abc")
    if r < 0.38:
        return rng.choice(RESERVED)
    if r < 0.44:
        return rng.choice(RESERVED) + letters(rng, rng.randint(1, 8))
    if r < 0.48:
        return letters(rng, rng.randint(1, 8)) + rng.choice(RESERVED)
    if r < 0.60:
        root = rng.choice(roots)
        return (letters(rng, rng.randint(0, max(0, 20 - len(root)) // 2)) + root +
                letters(rng, rng.randint(0, max(0, 20 - len(root)) // 2)))[:20]
    if r < 0.67:
        word = rng.choice(["iceroot", "heartwood"])
        pad = 20 - len(word)
        a = letters(rng, rng.randint(0, pad // 2))
        b = letters(rng, rng.randint(0, pad // 2))
        return a + word + b
    if r < 0.72:
        return rng.choice(["iceroo", "heartwoo", "iceroo", "eartwood", "ceroot", "icero", "heartwod", "root", "rootbeer", "administrator"])
    if r < 0.80 and held:
        return rng.choice(held)
    return letters(rng, rng.randint(1, 20))


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 9
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    rng = random.Random(seed)
    roots = BANNED.load_list()
    model = Model(Config(banned_roots=tuple(roots)))
    print(f"# name verdicts of tools/idref, seed {seed}, {count} cases")
    for _ in range(count):
        height = rng.choice([1, 1, 2, 3, 50, 1000, 4_294_967_295])
        held = []
        for _ in range(rng.randint(0, 3)):
            cand = rng.choice([letters(rng, rng.randint(1, 8)), letters(rng, rng.randint(1, 4), "abc"),
                               rng.choice(RESERVED) + "x", rng.choice(roots)[:-1] + "q"])
            if cand not in held:
                held.append(cand)
        own = rng.choice([None, None, letters(rng, rng.randint(1, 8))])
        if own in held:
            own = None
        raw = random_name(rng, roots, held).encode("utf-8")
        body = bytes([len(raw)]) + raw
        st = State()
        sender = b"\x01" * 32
        for i, name in enumerate(held):
            holder = bytes([10 + i]) * 32
            st.names[name.encode()] = NameRec(holder=holder, registered=1)
            st.accounts[holder] = Account(name=name.encode())
        if own is not None:
            st.names[own.encode()] = NameRec(holder=sender, registered=1)
            st.accounts[sender] = Account(name=own.encode(), nonce=1)
        try:
            name = _read_name(Reader(body))
            tx = Tx(4, 0, 2, sender, 0, {"name": name})
            model._stage3(st, tx, height, None, st.accounts.get(sender))
            verdict = "ok"
        except Refusal as refusal:
            verdict = refusal.code
        print(f"h={height} held={','.join(held) or '-'} own={own or '-'} body={body.hex()} verdict={verdict}")


if __name__ == "__main__":
    main()
