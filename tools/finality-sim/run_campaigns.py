"""Run campaigns in up to four worker processes."""
import argparse
import json
import math
import multiprocessing as mp
import time
from collections import Counter
from finality_sim.sim import NAMES, run


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--runs', type=int, default=100000, help='runs per single-chain configuration')
    p.add_argument('--branch-runs', type=int, default=2000)
    p.add_argument('--tail-runs', type=int, default=1500, help='runs per 17-offline row with missed slots')
    p.add_argument('--reach', type=int, default=158, help='implied-vote reach W in heights (default 158)')
    p.add_argument('--configs', help='comma separated names to run (default: every configuration)')
    p.add_argument('--workers', type=int, choices=range(1, 5), default=4)
    p.add_argument('--seed', type=int, default=20261019)
    p.add_argument('--output', help='optional JSON report path')
    args = p.parse_args()
    if min(args.runs, args.branch_runs) < 1:
        p.error('run counts must be positive')
    start = time.perf_counter()
    results = []
    print('configuration runs measured mean median p99 p99.9 min max never_fraction over_reach_fraction', flush=True)
    with mp.Pool(args.workers) as pool:
        chosen = set(args.configs.split(',')) if args.configs else set(NAMES)
        for config, name in enumerate(NAMES):
            if name not in chosen:
                continue
            count = args.runs if config < 7 else args.branch_runs if config < 10 else args.tail_runs
            jobs = ((config, args.seed + config*10000000 + i, args.reach) for i in range(count))
            hist, never, blocks = Counter(), 0, 0   # lag -> count, so memory does not grow with the run count
            began = time.perf_counter()
            for _, values, missing, produced in pool.imap_unordered(run, jobs, chunksize=5):
                hist.update(values)
                never += missing
                blocks += produced
            total = sum(hist.values())
            keys = sorted(hist)
            def kth(k):                      # the k-th smallest lag, 0-based
                seen = 0
                for key in keys:
                    seen += hist[key]
                    if seen > k:
                        return key
            def percentile(q):
                return kth(max(0, math.ceil(q*total)-1)) if total else None
            median = ((kth((total-1)//2) + kth(total//2))/2) if total else None
            measured = total+never
            row = dict(configuration=name, runs=count, measured=measured,
                       mean=sum(k*c for k, c in hist.items())/total if total else None, median=median,
                       p99=percentile(.99), p999=percentile(.999),
                       minimum=keys[0] if keys else None, maximum=keys[-1] if keys else None,
                       never_fraction=never/measured if measured else 0,
                       over_reach_fraction=sum(c for k, c in hist.items() if k > args.reach)/total if total else 0,
                       over_105=sum(c for k, c in hist.items() if k > 105)/total if total else 0,
                       over_158=sum(c for k, c in hist.items() if k > 158)/total if total else 0,
                       over_211=sum(c for k, c in hist.items() if k > 211)/total if total else 0,
                       over_264=sum(c for k, c in hist.items() if k > 264)/total if total else 0,
                       produced=blocks, seconds=time.perf_counter()-began)
            row['blocks_per_second_per_process'] = blocks/row['seconds']/args.workers
            results.append(row)
            print(name, count, measured, *(f'{row[k]:.4f}' if isinstance(row[k], float) else row[k]
                  for k in ('mean','median','p99','p999','minimum','maximum','never_fraction','over_reach_fraction')), flush=True)
    report = dict(workers=args.workers, seed=args.seed, reach=args.reach, seconds=time.perf_counter()-start, results=results)
    print(f"elapsed_seconds={report['seconds']:.3f}", flush=True)
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2)
            f.write('\n')


if __name__ == '__main__':
    main()
