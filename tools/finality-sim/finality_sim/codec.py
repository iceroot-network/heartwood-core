"""Header bytes and commitments from sections 4 and 5."""
import hashlib
import struct


def th(tag, data):
    tag = tag.encode('ascii')
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def binding(chain_id, genesis_hash):
    return struct.pack('<Q', chain_id) + bytes.fromhex(genesis_hash)


def fields_zero(mhpf, mhp, set_hash):
    return mhpf == mhp == 0 and (set_hash is None or not any(bytes.fromhex(set_hash)))


LAYOUT = [('timestamp',4), ('height',4), ('previous_block',32),
          ('number_of_transactions',4), ('total_fee',16), ('reward',16),
          ('payload_length',4), ('payload_root',32), ('witness_root',32),
          ('economics_hash',32), ('producer',32), ('mhpf',4), ('mhp',4)]


def encode(fields, kept=True):
    raw = b'\x01'
    for name, size in LAYOUT:
        value = fields[name]
        raw += bytes.fromhex(value) if size == 32 else int(value).to_bytes(size, 'little')
    if kept:
        raw += bytes.fromhex(fields['set_hash'])
    return raw


def decode(raw):
    if len(raw) not in (217,249) or raw[0] != 1:
        raise ValueError('invalid header')
    fields, offset = {}, 1
    for name, size in LAYOUT:
        value = raw[offset:offset+size]
        fields[name] = value.hex() if size == 32 else int.from_bytes(value,'little')
        offset += size
    fields['set_hash'] = raw[217:].hex() if len(raw)==249 else None
    return fields


def set_hash(chain_id, genesis_hash, sequence, seats):
    data = binding(chain_id, genesis_hash) + struct.pack('<I',sequence)
    data += b''.join(bytes.fromhex(v)+bytes.fromhex(k) for v,k in sorted(seats))
    return th('heartwood/validator-set/v1',data).hex()


def replay(op, i, note=''):
    if op == 'fields_zero':
        return dict(fields_zero=fields_zero(**i))
    if op == 'validator_set_hash':
        return dict(hash=set_hash(**i))
    if op == 'header_encode':
        raw = encode(i['fields'],i['set_hash_in_header'])
        f = decode(raw)
        bid = th('heartwood/block-id/v1',raw)
        settings = dict(part.split('=',1) for part in note.split())
        tag = b'heartwood/sign/block/v1'
        sm = bytes([len(tag)])+tag+binding(int(settings['chain_id']),settings['genesis'])+bid
        return dict(bytes=raw.hex(),length=len(raw),block_id=bid.hex(),signing_message=sm.hex(),
                    fields_zero=fields_zero(f['mhpf'],f['mhp'],f['set_hash']),rule1_mhpf_below_height=f['mhpf']<f['height'])
    if op == 'header_decode':
        try:
            decode(bytes.fromhex(i['bytes']))
            return dict(result='ok')
        except ValueError:
            return dict(result='refused')
    if op == 'set_hash_trace':
        sequences = [s['gated_sequence'] if s['phase']=='enforced' else 0 for s in i['steps']]
        return dict(sequences=sequences,hashes=[set_hash(i['chain_id'],i['genesis_hash'],seq,s['seats']) for seq,s in zip(sequences,i['steps'])])
    latest = max((h for h,v in i['chain'] if v==i['producer']),default=0)
    invalid, counted = [], []
    if i['phase']=='pre_lift':
        if not fields_zero(i['mhpf'],i['mhp'],i['set_hash']):invalid.append(0)
    else:
        if i['mhpf']>=i['height']:invalid.append(1)
        if i['mhp']!=i['expected_mhp']:
            (invalid if i['phase']=='enforced' else counted).append(2)
        if latest > 0 and latest >= max(0,i['height']-i['reach']) and i['mhpf']<latest:(invalid if i['phase']=='enforced' else counted).append(3)
        if i['set_hash_kept'] and i['set_hash']!=i['expected_set_hash']:invalid.append(4)
    return dict(chain_latest_own=latest,invalid=invalid,counted_only=counted)
