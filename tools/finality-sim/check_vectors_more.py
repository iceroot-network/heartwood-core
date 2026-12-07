"""Stream the round, codec, evidence, set and recovery vectors."""
import json
import sys
from collections import defaultdict
from pathlib import Path
from finality_sim import rounds, codec, evidence, sets, recovery

OPERATIONS = {
    'vf1.jsonl': (rounds, 'round_of_slot block_round opens_round activation_effective attestation_valid'),
    'vf2.jsonl': (codec, 'header_encode header_decode validator_set_hash fields_zero header_validity set_hash_trace'),
    'vf4.jsonl': (evidence, 'evidence_decode evidence_structure forge_decision'),
    'vf5.jsonl': (sets, 'set_world election_check takes_effect penalty_rounds stall_level pause_filter withheld_split block_withheld one_seat penalty_overflow sequence_next'),
    'vf7.jsonl': (recovery, 'recovery_hash recovery_shape install_refusals due_records checkpoint confirm_record anchor_bound application_decision reanchor'),
}


def differences(actual, expected, path=''):
    """Keep examples short while locating differences within long traces."""
    if isinstance(actual,dict) and isinstance(expected,dict):
        if actual.keys()!=expected.keys():
            return dict(field=path,actual=actual,expected=expected)
        for key in sorted(actual.keys() | expected.keys()):
            if actual.get(key)!=expected.get(key):
                return differences(actual.get(key),expected.get(key),path+'.'+key)
    if isinstance(actual,list) and isinstance(expected,list) and len(actual)==len(expected):
        for n,(a,b) in enumerate(zip(actual,expected)):
            if a!=b:return differences(a,b,f'{path}[{n}]')
    return dict(field=path,actual=actual,expected=expected)


def main(directory):
    counts=defaultdict(lambda:[0,0,[]])
    for filename,(module,names) in OPERATIONS.items():
        selected=set(names.split())
        with (Path(directory)/filename).open() as stream:
            for line_number,line in enumerate(stream,1):
                r=json.loads(line);op=r['op']
                if op not in selected:continue
                stats=counts[op];stats[0]+=1
                try:
                    actual=(module.replay(op,r['input'],r['note']) if module is codec else module.replay(op,r['input']))
                    diff=differences(actual,r['output']) if actual!=r['output'] else None
                except Exception as error:
                    diff=dict(error=type(error).__name__,detail=str(error))
                if diff:
                    stats[1]+=1
                    if len(stats[2])<5:stats[2].append(dict(file=filename,line=line_number,**diff))
    for op,(checked,failed,examples) in counts.items():
        print(f'{op}: {checked} checked, {failed} differences')
        for example in examples:print('  '+json.dumps(example,sort_keys=True))
    return int(any(s[1] for s in counts.values()))


if __name__=='__main__':
    sys.exit(main(sys.argv[1] if len(sys.argv)>1 else '../finality-ref/vectors'))
