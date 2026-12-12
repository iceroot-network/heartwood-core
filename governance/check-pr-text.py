"""Check added lines for decision and attribution markers."""

import re
import subprocess
import sys
from pathlib import Path


MARKERS = re.compile(
    r"\bthe[ ]owner\b|\bowner['’]s\b|\bmaintainer[ ]decision\b|"
    r"\bchief[ ]of[ ]staff\b|\b[C]oS\b|\blane[ ][0-9]|"
    r"\(D[0-9]+\)|\bdecision[ ]D[0-9]+\b|\bL-[0-9]{2,4}\b",
    re.IGNORECASE,
)
HUNK = re.compile(r"^@@ -[0-9,]+ \+([0-9]+)(?:,[0-9]+)? @@")


def main(base, head):
    allowlist = Path(__file__).with_name("pr-text-allowlist.txt")
    allowed = set(allowlist.read_bytes().decode("utf-8").split("\n"))
    patch = subprocess.check_output(
        ["git", "diff", "--unified=0", "--no-color", "--no-ext-diff",
         "--no-textconv", "--no-renames", base, head, "--"],
    ).decode("utf-8", errors="surrogateescape")
    failed = False
    in_hunk = False
    path = ""
    line_number = 0
    for line in patch.split("\n"):
        if line.startswith("diff --git "):
            in_hunk = False
        elif match := HUNK.match(line):
            in_hunk = True
            line_number = int(match[1])
        elif not in_hunk and line.startswith("+++ "):
            path = line[4:]
        elif in_hunk and line.startswith("+"):
            added = line[1:]
            if MARKERS.search(added) and added not in allowed:
                print(f"{path}:{line_number}: remove decision or attribution text", file=sys.stderr)
                failed = True
            line_number += 1
        elif in_hunk and line.startswith(" "):
            line_number += 1
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
