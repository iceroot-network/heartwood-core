"""Compare document records with the independent document reading."""
import json
import os
from pathlib import Path
import sys
from impl_c import compute, Refusal

def main():
    agree=differ=0
    differences=[]
    vectors=Path(os.environ['AC_VECTORS_DIR']) if os.environ.get('AC_VECTORS_DIR') else Path(__file__).resolve().parents[3]/'vectors'/'ac'
    path=vectors/'ac-docs.jsonl'
    for line in path.read_text().splitlines():
        r=json.loads(line)
        if r['op']=='meta': continue
        try: actual=compute(r['op'],r['input'])
        except Refusal as exc: actual={'error':str(exc)}
        if actual==r['output']: agree+=1
        else:
            differ+=1
            differences.append(dict(id=r['id'],expected=r['output'],computed=actual))
    print(f'class ac-docs: compared={agree+differ} agree={agree} differ={differ} skipped=0')
    for d in differences: print('DIFFERENCE '+json.dumps(d,sort_keys=True))
    return int(differ != 0)

if __name__=='__main__': sys.exit(main())
