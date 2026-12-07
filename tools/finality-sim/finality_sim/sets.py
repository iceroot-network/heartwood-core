"""Set transitions, penalties and stall rules from sections 9, 11 and 13."""
from .tally import Tally, U32


def penalty(r,p):
    c = p['election_check_rounds']
    if c<1:raise ValueError('invalid cadence')
    jail = (r//c+1+p['jail_election_checks'])*c
    withheld = r+p['withheld_rounds']
    if max(jail,withheld)>U32:raise OverflowError('penalty overflow')
    return jail, withheld


def election(seated, ranking, eligible, jailed):
    """The recorded change (leaving, entering) of an election check, or None.

    A jailed seated validator leaves first: the lowest-ranked of them. Only without one does a seated validator
    that is not eligible for another reason (resigned or not registered) leave: the last of them in the
    ranking, a validator outside the ranking counting as last. The best-ranked eligible validator outside the
    set enters; with none, nothing is recorded and nobody leaves in the place of a jailed validator. When every
    seated validator is eligible, the lowest-ranked seated validator outside the top eligible leaves."""
    seated, jailed = set(seated), set(jailed)
    eligible = set(eligible) - jailed
    incoming = [v for v in ranking if v in eligible and v not in seated]
    unfit = [v for v in ranking if v in seated and v not in eligible]
    unfit += sorted(v for v in seated if v not in set(ranking))
    leavers = [v for v in unfit if v in jailed] or unfit
    if leavers:return [leavers[-1],incoming[0]] if incoming else None
    top = set([v for v in ranking if v in eligible][:len(seated)])
    outgoing = [v for v in ranking if v in seated and v not in top]
    incoming = [v for v in incoming if v in top]
    return [outgoing[-1],incoming[0]] if outgoing and incoming else None


def one_seat(old,new,bound=1):
    return len(set(new)-set(old))<=bound


ORIGIN = 1    # the round the genesis block opens: world round r is round ORIGIN + r


def world(i):
    """A fresh chain. Cadence, jail end and withheld bound are in round numbers (the round of world round r is
    ORIGIN + r); the log and the rounds list are in world rounds. No check runs in the genesis round."""
    p = i['params']
    ranking = i['initial_ranking'][:]
    seated = set(ranking[:p['seats']])
    t = Tally(p['seats'],p['reach'],members=seated)
    pending, sequence = None,0
    resigned, penalties = set(),{}
    log, rounds = [],[]
    last_signed = {}
    final_sets, invariant = seated.copy(),True
    for r, changes in enumerate(i['rounds']):
        # Round inputs describe the completed parent state used by the opening block.
        ranking = changes.get('ranking',ranking)
        resigned.update(changes.get('resign',[]))
        resigned.difference_update(changes.get('revoke',[]))
        # Evidence is recorded in blocks of this round, after the check that opens it: it is logged here, in the
        # order of the inputs, held in `fresh` and joins `penalties` only when the round is over, so the
        # round's check reads the penalties of the parent block.
        fresh = {}
        for v in changes.get('jail',[]):
            known = fresh.get(v,penalties.get(v))
            if known and r < max(known):
                log.append(['evidence_refused',r,v])
                continue
            fresh[v] = tuple(x-ORIGIN for x in penalty(ORIGIN+r,p))
            log.append(['jailed',r,v,*fresh[v]])
        offline = set(changes.get('offline',[]))
        if seated-offline:
            if pending and t.finalized>=pending[0]:
                _,leave,enter = pending
                t.change_seat(leave,enter,t.tip+1)
                seated.remove(leave);seated.add(enter)
                sequence += 1
                log.append(['effect',r,leave,enter,sequence]);pending=None
            if pending is None and r>0 and (ORIGIN+r)%p['election_check_rounds']==0:
                jailed = {v for v,(j,w) in penalties.items() if r<j}
                eligible = set(ranking)-resigned-jailed
                change = election(seated,ranking,eligible,jailed)
                if change:
                    pending = [t.tip+1,*change]
                    log.append(['election',r,*pending])
            producers = sorted(seated)
            shift = r%p['seats']
            producers = producers[shift:]+producers[:shift]
            for v in producers:
                if v in offline:continue
                prev = last_signed.get(v,0)
                before = t.finalized
                t.apply(v,prev,save_undo=False)
                last_signed[v] = t.tip
                if t.finalized>before:
                    invariant &= one_seat(final_sets,seated)
                    final_sets = seated.copy()
        penalties.update(fresh)
        rounds.append([r,t.tip,t.finalized,sequence])
    return dict(digest=t.digest(),final_seated=sorted(seated),log=log,one_seat=invariant,rounds=rounds)


def replay(op,i):
    p = i.get('params',{})
    if op=='set_world':return world(i)
    if op=='election_check':
        change = None
        if not i['pending'] and i['round']%p['election_check_rounds']==0:
            change=election(i['seated'],i['ranking'],i['eligible'],i['jailed'])
        return dict(change=change)
    if op=='takes_effect':return dict(effect=i['at_round_start'] and i['finalized_at_parent']>=i['election_height'])
    if op in ('penalty_rounds','penalty_overflow'):
        try:j,w=penalty(i['evidence_round'],p)
        except OverflowError:return dict(result='overflow')
        if op=='penalty_overflow':return dict(result='ok',jail_end=j,withheld_until=w)
        return dict(jail_end=j,withheld_until=w,admissible=not i['pair_recorded'] and i['probe_round']>=max(j,w))
    if op=='stall_level':
        r=i['rounds_since_progress']
        return dict(level='paused' if r>=p['stall_pause_rounds'] else 'stalled' if r>=p['stall_alert_rounds'] else 'ok')
    if op=='pause_filter':
        allowed={'evidence','validator_registration','validator_resignation','validator_resignation_revoke','validator_update','htlc_claim','htlc_refund'}
        return dict(valid=i['rounds_since_progress']<p['stall_pause_rounds'] or all(k in allowed for k in i['kinds']))
    if op=='withheld_split':
        paid=sum(int(x) for x in i['donations'])
        return dict(donations_paid=str(paid),burned_share=str(int(i['reward'])-paid))
    if op=='block_withheld':return dict(withheld=i['height']>i['evidence_height'] and i['round']<i['withheld_until'])
    if op=='one_seat':return dict(ok=one_seat(i['old'],i['new'],i['seats_per_change']))
    if op=='sequence_next':return dict(result='overflow') if i['sequence']==U32 else dict(result='ok',next=i['sequence']+1)
    raise ValueError('unknown operation')
