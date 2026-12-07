#!/usr/bin/env python3
"""The two targets of the asset gates that run other groups' tests and check their counts.

    ac-targets.py l1p      --ac N --cases C --seed S [--list FILE] [--output FILE]
    ac-targets.py negative --ac N [--list FILE] [--output FILE]

`l1p` is the L1-P half of `make l1-ac`: for each crate of `ac-l1p.list`, one release test run with L1_CASES and
L1_SEED exported and `--nocapture`, then the count check over the printed lines
`L1-P <id> cases=<n> seed=<s> failures=<f>` (and `L1-P <id> states=<n> exhaustive` for the exhaustive rows). It
fails on a listed property of the milestone with no line, with fewer cases than L1_CASES, with another seed, with
failures other than 0, on an exhaustive row that prints no state count, on a line whose id is not in the list, on a
property that prints two lines, and on a crate whose tests did not build. With no row on for the milestone it is NOT
RUNNABLE and fails: it never passes on nothing.

`negative` is `make test-negative-ac`: each row of `ac-negative.list` of the milestone is run, its tests are
counted from the per-test lines, and the target fails on a failing test, on a count under the row's floor, and on
no test at all (a filter that matches nothing is a failure). The exit status of a cargo run is never taken as a
pass: only the per-test lines count.

`--output FILE` checks a captured output instead of running anything (the python test and a replay of a log).
The runner of the cargo commands is HW_RUNNER (for example the build lock and `heavy`), empty by default. Nothing
here writes an input of any kind: it runs tests and reads what they print.
"""

import os
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

CASES_LINE = re.compile(r"L1-P (\S+) cases=(\d+) seed=(\d+) failures=(\d+)(?:\s.*)?$")
STATES_LINE = re.compile(r"L1-P (\S+) states=(\d+) exhaustive(?:\s.*)?$")
ANY_LINE = re.compile(r"L1-P (\S+)")
TEST_LINE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b", re.M)
NO_TARGET = re.compile(r"no test target named|could not compile|error\[E\d+\]|error: no matching package")


def read_rows(path, width, names):
    """The rows of a list file: `|`-separated columns, `#` comments and blank lines left out."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip() if line.lstrip().startswith("#") else line.strip()
            if not line:
                continue
            cells = [c.strip() for c in line.split("|")]
            if len(cells) != width:
                raise SystemExit(f"{path}:{number}: {len(cells)} columns, expected {width}")
            row = dict(zip(names, cells))
            row["milestone"] = int(row["milestone"])
            rows.append(row)
    return rows


def l1p_rows(path):
    return read_rows(path, 6, ["id", "crate", "args", "milestone", "kind", "status"])


def negative_rows(path):
    rows = read_rows(path, 6, ["crate", "args", "milestone", "floor", "owner", "status"])
    for row in rows:
        row["floor"] = int(row["floor"])
    return rows


def selected(rows, ac):
    """The rows of the milestones 1 to `ac` that are on."""
    return [r for r in rows if r["milestone"] <= ac and r["status"] == "on"]


def check_l1p(rows, ac, cases, seed, text):
    """The table and the failures of the L1-P check over `text`, the output of the crates' runs."""
    on = selected(rows, ac)
    table, failures = [], []
    if not on:
        return table, ["NOT RUNNABLE: no property of the list is on for milestone %d" % ac]
    found = {}
    for line in text.splitlines():
        m = ANY_LINE.search(line)
        if not m:
            continue
        found.setdefault(m.group(1), []).append(line)
    listed = {r["id"] for r in rows}
    for pid, lines in sorted(found.items()):
        if pid not in listed:
            failures.append(f"L1-P {pid}: a line whose id is not in the list")
    for row in on:
        pid = row["id"]
        lines = found.get(pid, [])
        if not lines:
            failures.append(f"L1-P {pid}: no line")
            table.append(f"{pid:<28} milestone {row['milestone']}  NO LINE")
            continue
        if len(lines) > 1:
            failures.append(f"L1-P {pid}: {len(lines)} lines, one expected")
        cases_m, states_m = CASES_LINE.search(lines[0]), STATES_LINE.search(lines[0])
        if row["kind"] == "exhaustive":
            if not states_m:
                failures.append(f"L1-P {pid}: an exhaustive row printed no state count: {lines[0].strip()}")
                table.append(f"{pid:<28} milestone {row['milestone']}  NO STATE COUNT")
            else:
                table.append(f"{pid:<28} milestone {row['milestone']}  states={states_m.group(2)} exhaustive")
        elif not cases_m:
            failures.append(f"L1-P {pid}: not a line of the form cases/seed/failures: {lines[0].strip()}")
            table.append(f"{pid:<28} milestone {row['milestone']}  BAD LINE")
        else:
            n, s, f = int(cases_m.group(2)), int(cases_m.group(3)), int(cases_m.group(4))
            verdict = "ok"
            if n < cases:
                failures.append(f"L1-P {pid}: {n} cases, fewer than L1_CASES={cases}")
                verdict = "SHORT"
            if s != seed:
                failures.append(f"L1-P {pid}: seed {s}, L1_SEED={seed}")
                verdict = "SEED"
            if f != 0:
                failures.append(f"L1-P {pid}: {f} failures")
                verdict = "FAILED"
            table.append(f"{pid:<28} milestone {row['milestone']}  cases={n} seed={s} failures={f}  {verdict}")
    return table, failures


def check_negative(row, text):
    """The count of one row from the per-test lines of its run: (ok, failed, ignored, failures)."""
    ok = failed = ignored = 0
    for _, verdict in TEST_LINE.findall(text):
        if verdict == "ok":
            ok += 1
        elif verdict == "FAILED":
            failed += 1
        else:
            ignored += 1
    failures = []
    if NO_TARGET.search(text) and ok + failed == 0:
        failures.append(f"{row['crate']} {row['args']}: the tests did not build or the target is missing")
    if failed:
        failures.append(f"{row['crate']} {row['args']}: {failed} failing tests")
    if ok + failed == 0:
        failures.append(f"{row['crate']} {row['args']}: no test ran (a filter that matches nothing is a failure)")
    elif ok < row["floor"]:
        failures.append(f"{row['crate']} {row['args']}: {ok} tests ran, the floor is {row['floor']}")
    return ok, failed, ignored, failures


def cargo_args(row, release, trailing):
    args = shlex.split(row["args"])
    if "--" not in args:
        args.append("--")
    return ["cargo", "test", "--locked", "-p", row["crate"]] + (["--release"] if release else []) + args + trailing


def run(row, release, trailing, env):
    runner = shlex.split(os.environ.get("HW_RUNNER", ""))
    cmd = runner + cargo_args(row, release, trailing)
    done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, check=False)
    return done.returncode, done.stdout


def l1p(argv):
    ac, cases, seed, path, output = 0, 0, 0, os.path.join(HERE, "ac-l1p.list"), None
    it = iter(argv)
    for arg in it:
        value = next(it, None)
        if arg == "--ac":
            ac = int(value)
        elif arg == "--cases":
            cases = int(value)
        elif arg == "--seed":
            seed = int(value)
        elif arg == "--list":
            path = value
        elif arg == "--output":
            output = value
        else:
            raise SystemExit("usage: ac-targets.py l1p --ac N --cases C --seed S [--list FILE] [--output FILE]")
    if ac not in (1, 2, 3, 4) or cases < 1:
        raise SystemExit("usage: ac-targets.py l1p --ac N --cases C --seed S [--list FILE] [--output FILE]")
    rows = l1p_rows(path)
    on = selected(rows, ac)
    text, failures = "", []
    if output:
        with open(output, encoding="utf-8") as f:
            text = f.read()
    else:
        env = dict(os.environ, L1_CASES=str(cases), L1_SEED=str(seed))
        for crate, args in sorted({(r["crate"], r["args"]) for r in on}):
            row = {"crate": crate, "args": args}
            code, out = run(row, True, ["--nocapture"], env)
            text += out
            if code != 0:
                failures.append(f"{crate} {args}: cargo exited {code}")
    table, more = check_l1p(rows, ac, cases, seed, text)
    failures += more
    print(f"ac-l1p: milestone {ac}, L1_CASES={cases}, L1_SEED={seed}")
    for line in table:
        print("  " + line)
    for line in failures:
        print("FAIL " + line)
    if not failures:
        print(f"ac-l1p: {len(table)} properties, every line present and in order")
    return 1 if failures else 0


def negative(argv):
    ac, path, output = 0, os.path.join(HERE, "ac-negative.list"), None
    it = iter(argv)
    for arg in it:
        value = next(it, None)
        if arg == "--ac":
            ac = int(value)
        elif arg == "--list":
            path = value
        elif arg == "--output":
            output = value
        else:
            raise SystemExit("usage: ac-targets.py negative --ac N [--list FILE] [--output FILE]")
    if ac not in (1, 2, 3, 4):
        raise SystemExit("usage: ac-targets.py negative --ac N [--list FILE] [--output FILE]")
    rows = negative_rows(path)
    on = selected(rows, ac)
    if not on:
        print(f"NOT RUNNABLE: no negative suite of the list is on for milestone {ac}")
        return 1
    captured = None
    if output:
        with open(output, encoding="utf-8") as f:
            captured = f.read()
    failures = []
    print(f"ac-negative: milestone {ac}")
    for row in on:
        if captured is None:
            code, text = run(row, False, [], dict(os.environ))
        else:
            code, text = 0, captured
        ok, failed, ignored, more = check_negative(row, text)
        failures += more
        print(f"  {row['crate']:<24} {row['args']:<34} owner {row['owner']:<3} ran {ok:>4} floor {row['floor']:>4}"
              f" failed {failed} ignored {ignored}")
        if captured is None and code != 0 and not more:
            failures.append(f"{row['crate']} {row['args']}: cargo exited {code}")
    for line in failures:
        print("FAIL " + line)
    if not failures:
        print(f"ac-negative: {len(on)} suites, every count at or above its floor")
    return 1 if failures else 0


def main(argv):
    if argv and argv[0] == "l1p":
        return l1p(argv[1:])
    if argv and argv[0] == "negative":
        return negative(argv[1:])
    raise SystemExit(__doc__.split("\n\n")[0])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
