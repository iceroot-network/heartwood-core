#!/usr/bin/env python3
"""genesis_check.py: the check of a network's milestones.json before its genesis is built or published. Run by the
people who prepare a launch, never by a node; Python 3, standard library only.

    tools/release/genesis_check.py [--explicit] MILESTONES.json | INPUTS_DIR

The first milestone entry of a public network keeps the default transaction rules: the first transaction format
only (`transaction.formats` is [1]) and `block.maxTransactionBytes` at most 32,768. The loader guards the later
entries only (`docs/spec/config.md`, Transaction rules of a network that enforces finality), so a first entry with
other rules loads and starts a chain whose finality proofs cannot read its transactions; this check judges the
first entry.

A key the first entry leaves out has its default (formats [1], 32,768 bytes) and passes; `--explicit` refuses a
first entry that does not state both keys. The argument is the file, or a directory that holds `milestones.json`
(the inputs directory of the genesis builder). The tool reads that one file and writes nothing.

Exit 0: the first entry keeps the default rules (one line on the standard output). Exit 2: it does not, or the file is
not the file of `config.md` (`{"milestones": [ ... ]}` with a first entry, no key twice): one line on the standard
error naming the key and the value. Exit 1: the file could not be read, is not JSON, or the arguments are wrong.
"""

import json
import os
import sys

FORMAT_V1 = 1
MAX_TRANSACTION_BYTES = 32768
FORMATS_KEY = "transaction.formats"
LIMIT_KEY = "block.maxTransactionBytes"
USAGE = "usage: genesis_check.py [--explicit] MILESTONES.json | INPUTS_DIR"


class Unreadable(Exception):
    pass


class Refused(Exception):
    pass


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise Refused("duplicate key %s in the file (the later value would hide the earlier one)" % json.dumps(key))
        seen[key] = value
    return seen


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def read_first_entry(path):
    if os.path.isdir(path):
        path = os.path.join(path, "milestones.json")
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as failure:
        raise Unreadable("cannot read %s: %s" % (path, failure))
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except Refused:
        raise
    except ValueError:
        raise Unreadable("%s is not valid JSON" % path)
    if not isinstance(doc, dict) or set(doc) != {"milestones"} or not isinstance(doc["milestones"], list):
        raise Refused("%s is not {\"milestones\": [ ... ]}" % path)
    if not doc["milestones"] or not isinstance(doc["milestones"][0], dict):
        raise Refused("%s has no first milestone entry (an object)" % path)
    return path, doc["milestones"][0]


def judge(entry, explicit=False):
    """Return the one-line reason when the first entry breaks the default transaction rules, else None."""
    if FORMATS_KEY in entry:
        formats = entry[FORMATS_KEY]
        if not (isinstance(formats, list) and len(formats) == 1 and _is_int(formats[0]) and formats[0] == FORMAT_V1):
            return "first milestone entry: %s is %s, it must be [%d]" % (
                FORMATS_KEY, json.dumps(formats), FORMAT_V1)
    elif explicit:
        return "first milestone entry: %s is not stated (--explicit)" % FORMATS_KEY
    if LIMIT_KEY in entry:
        limit = entry[LIMIT_KEY]
        if not _is_int(limit) or not 1 <= limit <= MAX_TRANSACTION_BYTES:
            return "first milestone entry: %s is %s, it must be an integer from 1 to %d" % (
                LIMIT_KEY, json.dumps(limit), MAX_TRANSACTION_BYTES)
    elif explicit:
        return "first milestone entry: %s is not stated (--explicit)" % LIMIT_KEY
    return None


def main(argv):
    args = list(argv)
    explicit = False
    if args and args[0] == "--explicit":
        explicit = True
        args = args[1:]
    if len(args) != 1 or args[0].startswith("-"):
        print(USAGE, file=sys.stderr)
        return 1
    try:
        path, entry = read_first_entry(args[0])
        reason = judge(entry, explicit)
    except Unreadable as failure:
        print("genesis_check: %s" % failure, file=sys.stderr)
        return 1
    except Refused as failure:
        print("genesis_check: REFUSED: %s" % failure, file=sys.stderr)
        return 2
    if reason:
        print("genesis_check: REFUSED: %s: %s" % (path, reason), file=sys.stderr)
        return 2
    stated = []
    for key, default in ((FORMATS_KEY, "[1]"), (LIMIT_KEY, str(MAX_TRANSACTION_BYTES))):
        stated.append("%s %s" % (key, json.dumps(entry[key]) if key in entry else default + " (default)"))
    print("genesis_check: ok: %s: first milestone entry keeps the default transaction rules (%s)" % (
        path, ", ".join(stated)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
