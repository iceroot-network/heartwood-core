"""Round arithmetic from section 3."""
U32 = 2**32 - 1


def slot_round(slot, origin, first_round, n):
    if n < 1 or slot < origin:
        raise ValueError('invalid slot origin')
    r, index = divmod(slot - origin, n)
    r += first_round
    if not 0 <= r <= U32 or not 0 <= slot <= U32:
        raise OverflowError('round or slot overflow')
    return r, index


def block_round(height, slot, n, a1_height=None, a1_slot=None):
    if a1_height is None or height < a1_height:
        return (height - 1) // n + 1
    return slot_round(slot, a1_slot, (a1_height - 1)//n + 1, n)[0]


def replay(op, i):
    if op == 'round_of_slot':
        r, p = slot_round(i['slot'], i['origin'], i['first_round'], i['n'])
        return dict(round=r, producer_index=p)
    if op == 'block_round':
        return dict(round=block_round(**i))
    if op == 'attestation_valid':
        return dict(valid=0 <= i['current_round']-i['attested_round'] <= 1)
    parent = i['parent_round']
    opens = []
    effective = None
    for h, s in i['chain']:
        if op == 'activation_effective' and i.get('fresh_genesis'):
            r = slot_round(s, 0, i['origin_round'], i['n'])[0]    # the field is required: a default hid a mismatch once
        else:
            r = block_round(h, s, i['n'], i.get('a1_height'), i.get('a1_slot'))
        opening = r > parent
        opens.append(int(opening))
        if op == 'activation_effective' and opening and h >= i['activation'] and effective is None:
            effective = h
        parent = r
    return dict(opens=opens) if op == 'opens_round' else dict(effective_height=effective)
