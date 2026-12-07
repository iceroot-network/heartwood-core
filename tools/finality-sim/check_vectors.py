"""Compare only the requested operations in the committed JSON lines."""
import json
import sys
from pathlib import Path
from collections import defaultdict
from finality_sim.tally import Tally, best_case, decode, contradicting, fork_choice, demotion, demotion_reselect, floor_walk


def check_tally(i, out):
    p = i['params']
    t = Tally(p['seats'], p['reach'], i['anchor'], i['members'], p['round_slots'])
    finalized, expected, invalid = [], [], []
    digests = {'-1': t.digest()}
    windows = {}
    undos = []
    reverted = []
    for index, (v, m, mhp) in enumerate(i['headers']):
        if mhp != t.expected:
            invalid.append(index)
        undos.append(t.apply(v, m))
        finalized.append(t.finalized)
        expected.append(t.expected)
        digests[str(index)] = t.digest()
        windows[str(index)] = {name: sorted([list(x) for x in getattr(t, name).items()])
                               for name in ('prevotes', 'precommits')}
        for at, k in i['reverts']:
            if at != index:
                continue
            for j in range(index, index-k, -1):
                t.revert(undos[j])
            after_revert = t.digest()
            assert after_revert == digests[str(index-k)], 'revert digest'
            for j in range(index-k+1, index+1):
                v2, m2, _ = i['headers'][j]
                undos[j] = t.apply(v2, m2)
            assert t.digest() == digests[str(index)], 'reapply digest'
            reverted.append([index, k, after_revert, t.digest()])
    return dict(finalized=finalized, expected=expected, mhp_invalid=invalid, revert_digests=reverted,
                digests={k: digests[k] for k in out['digests']},
                windows={k: windows[k] for k in out['windows']})


def check_apply_bounds(i):
    applied, result, digest, tip, fin = 0, 'ok', None, None, None
    p = i['params']
    try:
        t = Tally(p['seats'], p['reach'], i['anchor'], i['members'], p['round_slots'])
        for v, m in i['headers']:
            t.apply(v, m)
            applied += 1
        digest, tip, fin = t.digest(), t.tip, t.finalized
    except OverflowError:
        result = 'overflow'
    except ValueError:
        result = 'refused'
    return dict(result=result, applied=applied, tip=tip, finalized=fin, digest=digest)


def main(directory):
    groups = defaultdict(list)
    for filename in ('vf3.jsonl', 'vf4.jsonl'):
        for line in (Path(directory) / filename).open():
            r = json.loads(line)
            if r['op'] in ('tally', 'best_case', 'fork_choice', 'demotion', 'demotion_reselect', 'contradicting', 'apply_bounds',
                           'precommit_floor'):
                groups[r['op']].append(r)
    for op, rows in groups.items():
        failures = []
        for index, r in enumerate(rows):
            i, out = r['input'], r['output']
            try:
                if op == 'tally':
                    actual = check_tally(i, out)
                elif op == 'best_case':
                    lag = best_case(i['seats'])
                    actual = dict(lag=lag, expected_lag=2*i['threshold']-1,
                                  first_block_final_at_height=lag+1)
                elif op == 'fork_choice':
                    actual = dict(verdict=fork_choice(**i))
                elif op == 'demotion':
                    actual = dict(action=demotion(**i))
                elif op == 'demotion_reselect':
                    actual = demotion_reselect(**i)
                elif op == 'apply_bounds':
                    actual = check_apply_bounds(i)
                elif op == 'precommit_floor':
                    actual = dict(floor=floor_walk({h: m for h, m in i['own_blocks']}, i['mhpf'], i['finalized'],
                                                   i['lo_reach']))
                else:
                    a, b = decode(i['a']), decode(i['b'])
                    kind = contradicting(a, b)
                    actual = dict(kind=kind, symmetric=kind == contradicting(b, a))
                if actual != out:
                    # Report the first differing field and its first differing entry.
                    for key in out:
                        if actual.get(key) != out[key]:
                            av, ov = actual.get(key), out[key]
                            if isinstance(ov, dict) and isinstance(av, dict):
                                sub = next(k for k in sorted(ov, key=lambda x: int(x)) if av.get(k) != ov[k])
                                av, ov = (sub, av.get(sub)), (sub, ov[sub])
                            if isinstance(ov, list) and isinstance(av, list):
                                mismatch = next((j for j, pair in enumerate(zip(av, ov)) if pair[0] != pair[1]), None)
                                if mismatch is not None:
                                    av, ov = (mismatch, av[mismatch]), (mismatch, ov[mismatch])
                            failures.append((index, key, str(av)[:350], str(ov)[:350]))
                            break
            except Exception as error:
                failures.append((index, type(error).__name__, str(error)))
        print(f'{op}: {len(rows)} checked, {len(failures)} differences')
        if failures:
            for example in failures[:5]:
                print(example)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
