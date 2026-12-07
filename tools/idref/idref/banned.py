"""The banned-words list of docs/spec/names.md and the check of a list against a dictionary.

    python3 -m idref.banned [--list FILE] --dict FILE [--dict FILE ...]

The list is docs/spec/banned-words-v1.txt unless --list names another. A dictionary file is any text
file (plain or gzip) of words, one or more per line; the reader supplies it, none ships with the
repository. The check reports the roots that sit inside some word (the aim of the list is that no
word of a standard dictionary of about 100,000 words contains a root by accident) and the list's own
problems. The exit status is 1 when either is found.
"""

from __future__ import annotations

import gzip
import os
import re
import sys
from typing import Dict, Iterable, List

HERE = os.path.dirname(os.path.abspath(__file__))
LIST_FILE = os.path.join(HERE, "..", "..", "..", "docs", "spec", "banned-words-v1.txt")
WORD = re.compile(r"[A-Za-z]{3,}")
MIN_ROOT, MAX_ROOT = 4, 20


def parse_list(text: str) -> List[str]:
    """One root per line; empty lines and lines that begin with # are comments."""
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def load_list(path: str = LIST_FILE) -> List[str]:
    with open(path, encoding="ascii") as fh:
        return parse_list(fh.read())


def list_problems(roots: Iterable[str]) -> List[str]:
    """The static rules of a list: 50 to 150 roots, lowercase letters, 4 to 20 long, no repeats, no
    root inside another (the shorter one already covers it)."""
    roots = list(roots)
    problems: List[str] = []
    if len(set(roots)) != len(roots):
        problems.append("a root is repeated")
    for r in roots:
        if not re.fullmatch(r"[a-z]{%d,%d}" % (MIN_ROOT, MAX_ROOT), r):
            problems.append("%s: lowercase letters, %d to %d long" % (r, MIN_ROOT, MAX_ROOT))
    for r in roots:
        for s in roots:
            if r != s and r in s:
                problems.append("%s contains %s" % (s, r))
    if not 50 <= len(roots) <= 150:
        problems.append("%d roots: expected 50 to 150" % len(roots))
    return problems


def banned_root(name: bytes, roots: Iterable[str]):
    """The first root of the list (in list order) that is a substring of the name, or None."""
    for r in roots:
        if r.encode("ascii") in name:
            return r
    return None


def read_dictionary(path: str) -> set:
    words = set()
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="ignore") as fh:
        for line in fh:
            words.update(w.lower() for w in WORD.findall(line))
    return words


def hits(roots: Iterable[str], words: Iterable[str]) -> Dict[str, List[str]]:
    words = sorted(words)
    out: Dict[str, List[str]] = {}
    for r in roots:
        found = [w for w in words if r in w]
        if found:
            out[r] = found
    return out


def main(argv) -> int:
    path = argv[argv.index("--list") + 1] if "--list" in argv else LIST_FILE
    roots = load_list(path)
    words: set = set()
    for i, a in enumerate(argv):
        if a == "--dict":
            words |= read_dictionary(argv[i + 1])
    problems = list_problems(roots)
    for p in problems:
        print("list:", p)
    found = hits(roots, words) if words else {}
    for r, ws in sorted(found.items()):
        print("hit: %r is inside %d words, for example %s" % (r, len(ws), ", ".join(ws[:6])))
    if not words:
        print("no dictionary given: only the list itself was checked")
    print("%d roots, %d dictionary words, %d roots with hits, %d list problems" % (len(roots), len(words), len(found), len(problems)))
    return 1 if (problems or found) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
