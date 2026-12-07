"""Canonical evidence and the signing decision, sections 8, 9 and 12."""
import struct
from .codec import decode, th, binding
from .tally import Header, contradicting


def header(raw):
    f = decode(raw)
    return Header(f['height'], f['producer'], f['mhpf'], f['mhp'], th('heartwood/block-id/v1',raw))


def order(h):
    return h.previous,h.prevoted,h.height,h.block_id


def evidence(raw, length=None):
    if not raw or raw[0]!=1:
        raise ValueError('wrong evidence kind')
    pos, headers = 1, []
    for _ in range(2):
        if pos+2>len(raw):raise ValueError('truncated length')
        size = struct.unpack_from('<H',raw,pos)[0]
        pos += 2
        if size not in (217,249) or (length is not None and size!=length):raise ValueError('wrong header length')
        h = header(raw[pos:pos+size])
        pos += size+3312
        if pos>len(raw):raise ValueError('truncated witness')
        headers.append(h)
    if pos!=len(raw) or order(headers[0])>=order(headers[1]) or headers[0].block_id==headers[1].block_id:
        raise ValueError('noncanonical evidence')
    return headers


def structure(headers, first):
    a,b = headers
    if a.height<first or b.height<first:return 'refused: height below the first evidence height'
    if a.producer!=b.producer:return 'refused: different producers'
    return contradicting(a,b) or 'refused: headers do not contradict'


def replay(op, i):
    if op=='forge_decision':
        r = i['record']
        prev = max(i['own_latest'],max(r['height'],r.get('mhpf',0)) if r else 0)  # docs/finality.md section 12: the height bound of a confirmed record
        if prev>=i['height']:return dict(decision='skip',detail='previous_forged_height_not_below_height')
        if r and i['view_mhp']<r['mhp']:return dict(decision='skip',detail='would_contradict_PrevotedDecreased')
        return dict(decision='sign',detail=[prev,i['view_mhp']])
    raw = bytes.fromhex(i['bytes'])
    try:
        hs = evidence(raw,i.get('header_len'))
    except ValueError:
        return dict(result='refused')
    if op=='evidence_structure':return dict(result=structure(hs,i['first_evidence_height']))
    return dict(result='ok',length=len(raw),id=th('heartwood/evidence/v1',binding(i['chain_id'],i['genesis_hash'])+raw).hex(),structure=structure(hs,0))
