"""Checkpoint and recovery checks from section 14."""
import struct
from .codec import th, binding
from .tally import Tally


def shape(validators, anchor_id=None):
    try:
        vs = [bytes.fromhex(v) for v in validators]
        return (len(vs)==53 and all(len(v)==32 for v in vs) and
                all(a<b for a,b in zip(vs,vs[1:])) and
                (anchor_id is None or len(bytes.fromhex(anchor_id))==32))
    except ValueError:
        return False


def replay(op,i):
    if op=='recovery_shape':return dict(shape_ok=shape(i['validators']))
    if op=='recovery_hash':
        data = binding(i['chain_id'],i['genesis_hash'])+struct.pack('<III',i['round'],i['set_id'],i['anchor_height'])
        data += bytes.fromhex(i['anchor_id'])+b''.join(bytes.fromhex(v) for v in i['validators'])
        return dict(hash=th('heartwood/recovery/v1',data).hex(),shape_ok=shape(i['validators'],i['anchor_id']))
    if op=='install_refusals':
        reasons=[]
        if not shape(i['validators'],i['anchor_id']):reasons.append('shape')
        if i['conflicting_finalized']:reasons.append('conflicting_finalized_block')
        # The installing paragraph scopes the current-sequence check to synced nodes.
        if i['synced'] and i['set_id']<=i['current_sequence']:reasons.append('set_id_not_above_current_sequence')
        if i['round']<max(i['release_round'],i['finalized_round']):reasons.append('round_not_future')
        if i['anchor_height']<max(i['release_finalized_height'],i['local_finalized_height']):reasons.append('anchor_below_finality')
        if i['synced']:
            if i['anchor_id_at_height'] is None:reasons.append('anchor_missing')
            elif i['anchor_id_at_height']!=i['anchor_id']:reasons.append('anchor_mismatch')
        return dict(refusals=reasons)
    if op=='due_records':return dict(due=sorted([r for r in i['records'] if r[0]<=i['block_round'] and r not in i['applied']]))
    if op=='checkpoint':
        # An unavailable height cannot yet confirm or contradict the checkpoint.
        return dict(result=None if i['chain_block_id'] is None else i['block_id']==i['chain_block_id'])
    if op=='confirm_record':return dict(height=max(i['own_latest'],i['tip'],i['operator_height'] or 0),mhp=max(i['expected_mhp'],i['operator_mhp'] or 0))
    if op=='anchor_bound':return dict(ok=i['anchor_height']>=max(i['survivor_mhps'],default=0))
    if op=='application_decision':
        decision = ('void' if i['parent_finalized']>i['anchor_height'] else
                    'reject' if i['set_id']<=i['parent_sequence'] or not i['anchor_is_ancestor'] else 'apply')
        return dict(decision=decision)
    if op=='reanchor':
        a=i['anchor_height']
        # An ancestor of the transition parent cannot be above that parent's tip.
        if a<i['old_finalized'] or a>i['old_tip']:return dict(result='refused')
        p=i['params'];t=Tally(p['seats'],p['reach'],a,i['new_members'])
        t.tip=i['old_tip']
        return dict(result='ok',tip=t.tip,finalized=t.finalized,expected=t.expected,digest=t.digest())
    raise ValueError('unknown operation')
