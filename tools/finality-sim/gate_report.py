"""Read the campaign records under runs/ and check the published figures of the simulation gate.

Usage: python3 gate_report.py [runs-directory]

Prints one line per configuration (runs, measured blocks, mean, p99, p99.9, minimum, maximum,
never-final fraction), one line per Byzantine-forker row, and then each clause of the gate with its
verdict. Exit status 1 when a clause that the records can decide is not met, 2 when a latency record
is missing, 3 when every clause the records can decide is met but a configuration of the plan has no
schedules yet (the gate is PARTIAL, not passed).
"""
import glob
import json
import os
import sys

PUBLISHED_MEAN, PUBLISHED_P99, TOLERANCE = 81.1, 97, 0.03
EXPECTED = ['online', 'offline5', 'offline10', 'offline17', 'offline18', 'miss2pct', 'miss10pct',
            'split26_27', 'split35_18', 'split36_17',
            'offline17_miss0.5pct', 'offline17_miss2pct', 'offline17_miss10pct']
SCHEDULES = 100000
# Configurations of the plan (section 6.5) that this simulator does not have, with where they are covered.
SEATS, THRESHOLD = 53, 36
ACCOUNTABLE = 2*THRESHOLD - SEATS      # 19: validators provably contradicted when two conflicting blocks are final
BOUND = ACCOUNTABLE - 1                # 18: largest number of forkers that cannot cause conflicting finality
# Byzantine-forker rows (finality_sim/byzantine.py, run_byzantine.py). Rows up to the bound are judged on
# agreement; rows beyond it are judged on accountability. One row per number of forkers 1 to 16 is the
# literal reading of "per configuration"; a missing one keeps the gate PARTIAL.
BYZ_BOUNDED = [f'byzantine_f{k}' for k in range(1, 17)] + ['byzantine_f18', 'byzantine_mixed']
BYZ_BEYOND = ['byzantine_f19', 'byzantine_f26']
BYZ_TIE = 'byzantine_tie'      # forkers pad the lower branch toward equal fork-choice keys; its tie heals must occur
BYZ_EACH = [f'byzantine_f{k}' for k in range(1, 17)]
BYZ_SEED, BYZ_REACH = 20261019, 158      # every Byzantine record must come from this seed and this reach
COVERED_ELSEWHERE = {'set changes at the gate': 'model M2', 'restarts with record loss': 'model M3'}


def within(value, published):
    return abs(value-published)/published <= TOLERANCE


def load(directory):
    rows = {}
    for path in sorted(glob.glob(os.path.join(directory, '*.json'))):
        report = json.load(open(path))
        for row in report['results']:
            if row['runs'] >= SCHEDULES:
                rows[row['configuration']] = dict(row, seed=report['seed'], reach=report.get('reach'),
                                                  file=os.path.basename(path))
    return rows


def main():
    directory = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'runs')
    rows = load(directory)
    print('configuration runs measured mean p99 p99.9 min max never_fraction seconds file')
    for name in EXPECTED:
        r = rows.get(name)
        if r is None:
            print(name, 'MISSING')
            continue
        print(name, r['runs'], r['measured'], r['mean'] if r['mean'] is None else f"{r['mean']:.4f}", r['p99'],
              r['p999'], r['minimum'], r['maximum'], f"{r['never_fraction']:.4f}", f"{r['seconds']:.0f}", r['file'])
    missing = [n for n in EXPECTED if n not in rows]
    if missing:
        print('missing records:', ', '.join(missing))
        return 2
    return evaluate(rows)


def evaluate(rows):
    """Print the clause lines for the loaded rows and return the exit status (0, 1 or 3)."""
    online, off17, off18 = rows['online'], rows['offline17'], rows['offline18']
    verdicts = []
    verdicts.append(('mean 81.1 within 3 %', within(online['mean'], PUBLISHED_MEAN),
                     f"{online['mean']:.4f}, difference {abs(online['mean']-PUBLISHED_MEAN)/PUBLISHED_MEAN*100:.3f} %"))
    verdicts.append(('p99 97 within 3 %', within(online['p99'], PUBLISHED_P99),
                     f"{online['p99']}, difference {abs(online['p99']-PUBLISHED_P99)/PUBLISHED_P99*100:.3f} %"))
    lowest = min(rows[n]['minimum'] for n in EXPECTED if rows[n]['minimum'] is not None)
    verdicts.append(('no sample below 71', lowest >= 71, f'lowest sample over all configurations {lowest}'))
    verdicts.append(('no finality with 18 offline', off18['never_fraction'] == 1.0 and off18['minimum'] is None,
                     f"never fraction {off18['never_fraction']}"))
    rounds36 = off17['maximum']/36
    verdicts.append(('worst lag below 3 rounds with 17 offline (36 blocks per round)', rounds36 < 3 and off17['never_fraction'] == 0,
                     f"maximum {off17['maximum']} blocks = {rounds36:.4f} rounds of 36 blocks, {off17['maximum']/53:.4f} rounds of 53 slots"))
    verdicts.append(('99.9th percentile recorded for gate A2', online['p999'] is not None, f"online p99.9 {online['p999']}"))
    all_ran = all(rows[n]['runs'] >= SCHEDULES for n in EXPECTED)
    verdicts.append((f'10^5 schedules on the {len(EXPECTED)} implemented configurations, no assertion failed (a failure aborts the run)',
                     all_ran, f'{len(EXPECTED)} configurations with at least {SCHEDULES} schedules'))
    failed = False
    for name, ok, detail in verdicts:
        print('MET    ' if ok else 'NOT MET', name, '-', detail)
        failed |= not ok
    byz_failed, byz_partial = byzantine(rows)
    failed |= byz_failed
    for name, model in COVERED_ELSEWHERE.items():
        print('COVERED ELSEWHERE', name, '-', model, '(gate MODEL), not a simulator configuration')
    status = 1 if failed else 3 if byz_partial else 0
    print('GATE SIM:', {0: 'PASS', 1: 'NOT MET', 3: 'PARTIAL'}[status])
    return status


def expected_forkers(name):
    """The number of forkers a row name stands for: 0 for the mixed row, -1 for the padded-tie row."""
    if name == 'byzantine_mixed':
        return 0
    if name == BYZ_TIE:
        return -1
    return int(name[len('byzantine_f'):])


def provenance(name, r):
    """A Byzantine record is accepted only if its forkers value matches its name and it comes from the stated seed and reach."""
    return (r.get('forkers') == expected_forkers(name) and r.get('seed') == BYZ_SEED and r.get('reach') == BYZ_REACH
            and r['runs'] >= SCHEDULES)


def byzantine(rows):
    """Judge the Byzantine-forker rows. Returns (failed, partial)."""
    failed = partial = False
    seen = []
    print('byzantine configuration runs conflicts min_guilty max_guilty forks releases tie presign_checks presign_refusals double_forgers padded_ties')
    for name in BYZ_BOUNDED + BYZ_BEYOND + [BYZ_TIE] + [n for n in BYZ_EACH if n not in BYZ_BOUNDED]:
        r = rows.get(name)
        if r is None or 'forkers' not in r:
            if name in BYZ_BOUNDED + BYZ_BEYOND + [BYZ_TIE]:
                print(name, 'MISSING')
            continue
        seen.append(name)
        print(name, r['runs'], r['schedules_with_conflict'], r['min_guilty'], r['max_guilty'], r['forks'], r['releases'],
              r['tie'], r['presign_checks'], r['presign_refusals'], r['double_forgers'], r.get('padded_ties', 0))
    for name in BYZ_BOUNDED:
        r = rows.get(name)
        if r is None or 'forkers' not in r:
            print('NOT MET', f'{name}: no record at {SCHEDULES} schedules')
            partial = True
            continue
        attack = r['forks'] > 0 and r['releases'] > 0 and r['private_blocks'] > 0 and r['byz_blocks'] > 0
        ok = (r['i1_violations'] == 0 and r['schedules_with_conflict'] == 0 and r['min_guilty'] is None
              and r['bound'] == BOUND and attack and provenance(name, r))
        print('MET    ' if ok else 'NOT MET',
              f'{name}: {r["runs"]} schedules, agreement (I-1) held, no conflicting finality, honest non-contradiction (I-3), '
              f'monotonic finality (I-4) and finalized block kept on adoption (I-5) asserted; {r["forks"]} forks, {r["releases"]} releases, '
              f'{r["private_blocks"]} private blocks, {r["tie"]} ties')
        failed |= not ok
    r = rows.get(BYZ_TIE)
    if r is None or 'forkers' not in r:
        print('NOT MET', f'{BYZ_TIE}: no record at {SCHEDULES} schedules')
        partial = True
    else:
        ok = (r['i1_violations'] == 0 and r['schedules_with_conflict'] == 0 and r['padded_ties'] >= 1 and r['pad_blocks'] > 0
              and r['releases'] > 0 and provenance(BYZ_TIE, r))
        print('MET    ' if ok else 'NOT MET',
              f'{BYZ_TIE}: {r["runs"]} schedules, agreement (I-1) held, honest non-contradiction (I-3), monotonic finality (I-4) '
              f'and finalized block kept on adoption (I-5) asserted; the forkers added {r["pad_blocks"]} padding blocks and '
              f'{r["padded_ties"]} of {r["releases"]} releases ended in an exact tie of the fork-choice keys (tie path exercised)')
        failed |= not ok
    for name in BYZ_BEYOND:
        r = rows.get(name)
        if r is None or 'forkers' not in r:
            print('NOT MET', f'{name}: no record at {SCHEDULES} schedules')
            partial = True
            continue
        f = r['forkers']
        ok = (r['schedules_with_conflict'] > 0 and r['min_guilty'] is not None and r['min_guilty'] >= ACCOUNTABLE
              and r['max_guilty'] <= f and provenance(name, r))
        print('MET    ' if ok else 'NOT MET',
              f'{name}: {r["runs"]} schedules, {r["schedules_with_conflict"]} with conflicting finality, accountable set '
              f'{r["min_guilty"]} to {r["max_guilty"]} (needed at least {ACCOUNTABLE} and at most {f}, all of them forkers) (I-2)')
        failed |= not ok
    mixed = rows.get('byzantine_mixed')
    if mixed is not None and 'forkers' in mixed:
        counts = mixed['schedules_by_forkers']
        ok = (sorted(int(k) for k in counts) == list(range(1, 17)) and sum(counts.values()) == mixed['runs']
              and provenance('byzantine_mixed', mixed))
        print('MET    ' if ok else 'NOT MET',
              f'byzantine_mixed draws every number of forkers 1 to 16 ({min(counts.values())} to {max(counts.values())} schedules each)')
        failed |= not ok
    missing = [n for n in BYZ_EACH if n not in rows or 'forkers' not in rows[n]]
    if missing:
        print('NOT MET', 'one row of its own for every number of forkers 1 to 16 (literal reading of "per configuration"): '
              + ', '.join(missing) + ' have no row of their own; they run only inside byzantine_mixed (about 6,250 schedules each)')
        partial = True
    else:
        print('MET    ', 'one row of its own for every number of forkers 1 to 16')
    return failed, partial


if __name__ == '__main__':
    sys.exit(main())
