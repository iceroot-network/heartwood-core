"""Compare the stateless vector classes and offer files with the independent implementation."""
import json
import os
from pathlib import Path
import sys
from collections import defaultdict
from impl_a import compute, Refusal, Unsupported


def main():
    root = Path(__file__).resolve().parents[3]
    vectors = Path(os.environ['AC_VECTORS_DIR']) if os.environ.get('AC_VECTORS_DIR') else root/'vectors'/'ac'
    stats = defaultdict(lambda: [0,0,0])
    classes = defaultdict(lambda: [0,0,0])
    differences = defaultdict(list)
    skipped = defaultdict(list)
    for name in ('fields','bodies','ids','fees','swap'):
        path = vectors/('ac-'+name+'.jsonl')
        with path.open() as source:
            meta = json.loads(next(source))
            if meta.get('op') != 'meta': raise ValueError('Missing meta record: '+str(path))
            for line in source:
                record = json.loads(line)
                op, cls = record['op'], record['class']
                if name == 'swap' and op not in ('offer.file','offer.file_parse'):
                    continue
                try:
                    try: actual = compute(op,record['input'])
                    except Refusal as e: actual = {'error':str(e)}
                except Unsupported as e:
                    index = 2
                    skipped[op].append({'id':record['id'],'reason':str(e)})
                else:
                    index = 0 if actual == record['output'] else 1
                    if index == 1: differences[op].append({'record':record,'computed':actual})
                stats[op][index] += 1
                classes[cls][index] += 1
    for scope, groups in [('class',classes),('op',stats)]:
        for key,(agree,differ,skip) in sorted(groups.items()):
            print(f'{scope} {key}: compared={agree+differ} agree={agree} differ={differ} skipped={skip}')
    for op,records in sorted(differences.items()):
        for item in records: print('DIFFERENCE '+op+' '+json.dumps(item,sort_keys=True))
    for op,records in sorted(skipped.items()):
        for item in records: print('SKIPPED '+op+' '+json.dumps(item,sort_keys=True))
    return 1 if differences else 0

if __name__ == '__main__':
    sys.exit(main())
