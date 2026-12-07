"""Run the Byzantine-forker configuration at 10^5 schedules per number of forkers.

Usage: python3 run_byzantine.py --forkers 1,4,8 --runs 100000 --workers 3 --output name.json

A forker count of 0 runs the mixed row (f drawn from 1 to 16 per schedule); -1 runs the padded-tie row (the
same draw, and before each release the forkers pad the lower branch toward equal fork-choice keys). Schedule i of the row
for f uses the seed `seed + (100 + f) * 10^7 + i` (the mixed row uses configuration 200). A failed
assertion aborts the run with the configuration and the seed and writes no record."""
import argparse
import json
import multiprocessing as mp
import time
from collections import Counter
from finality_sim.byzantine import run, row_name, config_number, MIXED, PADDED, BOUND, ACCOUNTABLE

SUMS = ('forks', 'forks_skipped', 'releases', 'public_takes_private', 'private_takes_public', 'tie', 'refused',
        'merged_later', 'presign_checks', 'presign_refusals', 'honest_blocks', 'byz_blocks', 'private_blocks',
        'double_forgers', 'conflicts', 'pad_blocks', 'padded_ties')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--forkers', required=True, help='comma separated numbers of Byzantine forkers (0 = mixed 1 to 16, -1 = mixed with padded branches)')
    p.add_argument('--runs', type=int, default=100000)
    p.add_argument('--reach', type=int, default=158)
    p.add_argument('--workers', type=int, choices=range(1, 5), default=2)
    p.add_argument('--seed', type=int, default=20261019)
    p.add_argument('--output', required=True)
    args = p.parse_args()
    if args.runs < 1:
        p.error('run count must be positive')
    start = time.perf_counter()
    results = []
    print('configuration runs conflicts min_guilty max_guilty', flush=True)
    with mp.Pool(args.workers) as pool:
        for f in (int(x) for x in args.forkers.split(',')):
            began = time.perf_counter()
            jobs = ((f, args.seed + config_number(f)*10000000 + i, args.reach) for i in range(args.runs))
            total, guilty, by_f = Counter(), [], Counter()
            for stats in pool.imap_unordered(run, jobs, chunksize=5):
                for key in SUMS:
                    total[key] += stats.get(key, 0)
                by_f[stats['f']] += 1
                if stats.get('conflicts'):
                    guilty.append(stats['guilty'])
                total['max_finalized'] = max(total['max_finalized'], stats['max_finalized'])
            row = dict(configuration=row_name(f), runs=args.runs, forkers=f, bound=BOUND, accountable_needed=ACCOUNTABLE,
                       i1_violations=0 if f in (MIXED, PADDED) or f <= BOUND else None,
                       schedules_with_conflict=len(guilty), min_guilty=min(guilty) if guilty else None,
                       max_guilty=max(guilty) if guilty else None, max_finalized=total.pop('max_finalized'),
                       schedules_by_forkers=dict(sorted(by_f.items())),
                       **{key: total[key] for key in SUMS}, seconds=time.perf_counter()-began)
            results.append(row)
            print(row['configuration'], args.runs, len(guilty), row['min_guilty'], row['max_guilty'], flush=True)
    report = dict(workers=args.workers, seed=args.seed, reach=args.reach, seconds=time.perf_counter()-start, results=results)
    print(f"elapsed_seconds={report['seconds']:.3f}", flush=True)
    with open(args.output, 'w') as out:
        json.dump(report, out, indent=2)
        out.write('\n')


if __name__ == '__main__':
    main()
