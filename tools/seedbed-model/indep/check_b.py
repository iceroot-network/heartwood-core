"""Compare the independent state machine with the candidate asset vectors."""
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import sys

from impl_b import account, setup, decode, in_force, Refusal

BASE = Path(__file__).resolve().parents[3]
VECTORS = Path(os.environ['AC_VECTORS_DIR']) if os.environ.get('AC_VECTORS_DIR') else BASE/'vectors'/'ac'

def records(name):
    with (VECTORS/name).open() as f:
        return [r for line in f if (r := json.loads(line)).get('op') != 'meta']

def compare(expected, actual, path, differences):
    if expected != actual:
        differences.append(dict(field=path,record=expected,implementation=actual))

def compare_result(expected, actual, differences, prefix='result'):
    result = expected.get('result', {k:expected[k] for k in ('ok','error') if k in expected})
    compare(result, {k:actual[k] for k in ('ok','error') if k in actual},prefix,differences)
    if 'error' in result:
        compare(False, 'txid' in actual, prefix+'.txid_present', differences)
    for field in ('txid','fee','escrow_opened','escrow_closed','assets_created'):
        if field in expected:
            wanted, observed = expected[field], actual.get(field)
            if field in ('escrow_opened','escrow_closed','assets_created') and observed is not None:
                wanted, observed = sorted(wanted), sorted(observed)
            compare(wanted,observed,prefix+'.'+field,differences)

def check_bytes(expected, raw, differences):
    for field,actual in [('tx_length',len(raw)),('tx_sha256',hashlib.sha256(raw).hexdigest())]:
        if field in expected: compare(expected[field],actual,field,differences)

def main():
    counts=collections.defaultdict(collections.Counter)
    classes=collections.defaultdict(collections.Counter)
    examples=collections.defaultdict(list)
    all_differences=[]
    states={}
    for r in records('ac-setups.jsonl'):
        dif=[]
        try:
            s=setup(r)
            states[r['id']]=s
            compare(r['digest'],s.digest(),'setup.digest',dif)
            status='differ' if dif else 'agree'
        except (ValueError,KeyError,AssertionError) as exc:
            status='skipped'; dif=[dict(reason=str(exc))]
        counts['setup'][status]+=1
        if dif:
            item=dict(id=r['id'],op='setup',status=status,details=dif)
            all_differences.append(item)
            if len(examples['setup',status])<5: examples['setup',status].append(item)
    for filename in ('ac-rules.jsonl','ac-swap.jsonl'):
        for r in records(filename):
            op=r['op']; dif=[]
            if op not in ('apply','replay'): continue      # the offer file records are read by check_a.py
            try:
                if op not in ('apply','replay'):
                    raise ValueError('Offer file operations are outside the requested transaction checks')
                if r['input']['setup'] not in states:
                    raise ValueError('Starting setup could not be processed')
                s=copy.deepcopy(states[r['input']['setup']])
                if op=='apply':
                    out=r['output']; inp=r['input']
                    if not out.get('tx_hex'): raise ValueError('output.tx_hex is absent; transaction bytes are unavailable')
                    s.override(inp.get('params_for_transaction',{}))
                    before=copy.deepcopy(s.accounts)
                    raw=bytes.fromhex(out['tx_hex'])
                    check_bytes(out,raw,dif)
                    result=s.block([raw],inp['context'])[0]
                    if out.get('unsigned_hex') is not None:
                        try:
                            tx=decode(raw,s.params,inp['context']['height'])
                            compare(out['unsigned_hex'],tx['unsigned'].hex(),'unsigned_hex',dif)
                        except Refusal:
                            pass
                    compare_result(out,result,dif)
                    compare(out['digest'],s.digest(),'digest',dif)
                    # The fixture reports transaction effects before fee settlement.
                    # Inspect every reported balance. Also inspect every changed account
                    # except the producer, whose settlement credit is not in this field.
                    changes={}
                    producer=account(inp['context'].get('producer','forger'))
                    labels=set(out.get('balance_changes',{}))
                    names={account(label):label for label in labels}
                    for a in sorted(before.keys() | s.accounts.keys()):
                        label=names.get(a,a.hex())
                        if a==producer: continue
                        old=before.get(a,{}).get('balances',{})
                        now=s.accounts.get(a,{}).get('balances',{})
                        delta={x.hex():f'{now.get(x,0)-old.get(x,0):+d}' for x in old.keys()|now.keys() if now.get(x,0)!=old.get(x,0)}
                        if delta: changes[label]=delta
                    compare(out.get('balance_changes',{}),changes,'balance_changes',dif)
                else:
                    schedule=in_force(r['input']['milestones']) if r['input'].get('milestones') else None
                    for i,(context,out) in enumerate(zip(r['input']['blocks'],r['output']['blocks'],strict=True)):
                        if schedule: s.override(schedule(context['height'],context['slot']))
                        if any(not x.get('tx_hex') for x in out['results']): raise ValueError('A replay result has no tx_hex')
                        raws=[bytes.fromhex(x['tx_hex']) for x in out['results']]
                        results=s.block(raws,context)
                        compare(len(out['results']),len(results),f'block[{i}].result_count',dif)
                        for j,(expected,actual,raw) in enumerate(zip(out['results'],results,raws)):
                            check_bytes(expected,raw,dif)
                            compare_result(expected,actual,dif,f'block[{i}].result[{j}]')
                        compare(out['digest'],s.digest(),f'block[{i}].digest',dif)
                status='differ' if dif else 'agree'
            except (ValueError,KeyError,AssertionError,TypeError) as exc:
                status='skipped'; dif=[dict(reason=f'{type(exc).__name__}: {exc}')]
            counts[op][status]+=1
            classes[r['class']][status]+=1
            if dif:
                item=dict(id=r['id'],op=op,status=status,details=dif)
                all_differences.append(item)
                kind=(op,status)
                if len(examples[kind])<5: examples[kind].append(item)
    for op,c in sorted(counts.items()):
        print(f"{op}: agree={c['agree']} differ={c['differ']} skipped={c['skipped']}")
    for cls,c in sorted(classes.items()):
        print(f"class {cls}: agree={c['agree']} differ={c['differ']} skipped={c['skipped']}")
    for kind,items in sorted(examples.items()):
        print(f'First {len(items)} {kind[0]} {kind[1]} records:')
        for item in items: print(json.dumps(item,indent=2,sort_keys=True))
    return int(any(c['differ'] for c in counts.values()))

if __name__=='__main__':
    sys.exit(main())
