"""Command line: python3 -B -m seedbed <command>.

    vectors [--check] [--out DIR]   write or check the candidate vectors
    coverage                        fail when a rule or a refusal class has no accepting or refusing record
    bounds-audit [--list] [--loose] [DIR]   fail when a decode bound has no record at it, just inside it or just outside it (status 3: only bounds declared open)
                                    (--loose: when it has no accepted record inside it or no refusal with its code outside it)
    examples [check|fill]           the worked examples of docs/spec/assets.md
    driver                          the JSON-lines subject on stdin and stdout
"""

import sys


def main():
    argv = sys.argv[1:]
    if not argv:
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "vectors":
        from . import vectors
        return vectors.main(rest)
    if cmd == "coverage":
        from . import coverage
        return coverage.main(rest)
    if cmd == "bounds-audit":
        from . import bounds
        return bounds.main(rest)
    if cmd == "examples":
        from . import examples
        return examples.main(rest)
    if cmd == "driver":
        from . import driver
        return driver.main(rest)
    print("unknown command", cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
