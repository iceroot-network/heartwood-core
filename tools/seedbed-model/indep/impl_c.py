"""Independent document reading. Numbers remain syntax tokens throughout."""
import datetime
import hashlib
import json
import re

REFUSED = [(0,31),(127,159),(173,173),(847,847),(1564,1564),
 (4447,4448),(6068,6069),(6155,6159),(8203,8207),(8234,8238),
 (8232,8233),(8288,8303),(10240,10240),(12644,12644),(65024,65039),
 (65279,65279),(65440,65440),(65520,65528),(65529,65531),
 (113824,113827),(119155,119162),(917504,921599)]
KNOWN = ('website','description','logo','contact','links')
class Refusal(ValueError): pass
class Number:
    def __init__(self, token): self.token = token

def need(ok, code):
    if not ok: raise Refusal(code)

def match(pattern, value):
    return isinstance(value,str) and re.fullmatch(pattern,value) is not None

def text(value, low, high, newline=False):
    if not isinstance(value,str): return False
    try: size = len(value.encode('utf-8'))
    except UnicodeEncodeError: return False
    return low <= size <= high and not any(
        a <= ord(c) <= b and not (newline and c == '\n')
        for c in value for a,b in REFUSED)

def all_text(v, newline=False):
    if isinstance(v,str): return text(v,0,1 << 63,newline)
    if isinstance(v,dict): return all(text(k,0,1 << 63) and all_text(x,newline) for k,x in v.items())
    if isinstance(v,list): return all(all_text(x,newline) for x in v)
    return True

def url(v):
    return text(v,9,256) and match(r'https://[^/?#][!-~]*',v)

def hex64(v): return match(r'[0-9a-f]{64}',v)
def member(v): return match(r'[a-z][A-Za-z0-9]{0,31}',v)

def parse(data, limit):
    need(len(data) <= limit,'document_too_large')
    try: source = data.decode('utf-8')
    except UnicodeDecodeError: raise Refusal('not_utf8') from None
    need(not source.startswith('\ufeff'),'bom')
    def pairs(items):
        obj = {}
        for k,v in items:
            need(k not in obj,'duplicate_key')          # when the object that holds the name ends
            obj[k] = v
        return obj
    def number(token):
        need(len(token) <= 64,'bad_number')             # as soon as the token is read
        return Number(token)
    def constant(token):
        raise Refusal('not_json')
    try: obj = json.loads(source,object_pairs_hook=pairs,parse_int=number,parse_float=number,parse_constant=constant)
    except RecursionError: raise Refusal('too_deep') from None
    except Refusal: raise
    except ValueError: raise Refusal('not_json') from None
    need(isinstance(obj,dict),'not_an_object')
    stack=[(obj,1)]
    while stack:
        v,level=stack.pop()
        if isinstance(v,(dict,list)):
            need(level <= 4,'too_deep')
            stack.extend((x,level+1) for x in (v.values() if isinstance(v,dict) else v))
    return obj

def schema(obj, name):
    need('schema' in obj,'missing_schema')
    need(obj['schema'] == 'iceroot-'+name+'/1','unknown_schema')

def metadata(data):
    obj = parse(data,65536)
    schema(obj,'asset-metadata')
    need(all(k in ('schema',)+KNOWN or member(k) for k in obj),'bad_member_name')
    for k in KNOWN:
        if k not in obj: continue
        v = obj[k]
        code = 'bad_'+k
        need(all_text(v,k == 'description'),code)
        if k == 'website': ok = url(v)
        elif k == 'description': ok = text(v,1,1000,True)
        elif k == 'logo': ok = isinstance(v,dict) and set(v)=={'uri','sha256'} and url(v['uri']) and hex64(v['sha256'])
        elif k == 'contact': ok = isinstance(v,dict) and 1 <= len(v) <= 4 and set(v) <= {'email','web','x','chat'} and all(text(x,1,128) for x in v.values())
        elif k == 'links': ok = isinstance(v,list) and len(v) <= 16 and all(isinstance(x,dict) and set(x)=={'label','uri'} and text(x['label'],1,64) and url(x['uri']) for x in v)
        else: ok = False
        need(ok,code)
    for k,v in obj.items():
        if k not in ('schema',)+KNOWN: need(isinstance(v,dict) and all_text(v),'bad_extension')
    return obj

def calendar(v, timestamp=False):
    pattern = r'[0-9]{4}-[0-9]{2}-[0-9]{2}' + (r'T[0-9]{2}:[0-9]{2}:[0-9]{2}Z' if timestamp else '')
    if not match(pattern,v): return False
    try:
        datetime.date.fromisoformat(v[:10])
        if timestamp: datetime.time.fromisoformat(v[11:-1])
    except ValueError: return False
    return True

def name(v):
    return text(v,1,32) and not v.startswith(' ') and not v.endswith(' ') and '  ' not in v and not any(ord(c) in {160,5760,8239,8287,12288} or 8192 <= ord(c) <= 8202 for c in v)

def verified_list(data):
    obj = parse(data,4*1024*1024)
    schema(obj,'verified-assets')
    need(set(obj) <= {'schema','name','publisher','updated','entries'} and 'name' in obj,'bad_list')
    need(text(obj.get('name'),1,64),'bad_list')
    if 'publisher' in obj: need(text(obj['publisher'],1,64),'bad_list')
    if 'updated' in obj: need(calendar(obj['updated'],True),'bad_list')
    entries = obj.get('entries')
    need(isinstance(entries,list) and len(entries) <= 10000,'bad_entries')
    previous = None
    for e in entries:
        need(isinstance(e,dict) and {'assetId','name','symbol'} <= set(e) <= {'assetId','name','symbol','reason','date'},'bad_entry')
        need(isinstance(e['assetId'],str) and hex64(e['assetId']),'bad_entry')
        ident=e['assetId']
        if previous is not None:
            need(ident != previous,'duplicate_entry')
            need(previous < ident,'entries_not_sorted')
        previous=ident
        need(all_text(e) and name(e['name']) and match(r'[A-Z0-9]{1,12}',e['symbol']),'bad_entry')
        if 'reason' in e: need(text(e['reason'],1,200),'bad_entry')
        if 'date' in e: need(calendar(e['date']),'bad_entry')
    return obj

def compute(op, inp):
    if op == 'list.badge':
        obj=verified_list(json.dumps(inp['list'],ensure_ascii=True,separators=(',',':')).encode())
        e=next((e for e in obj['entries'] if e['assetId']==inp['asset_id']),None)
        if e is None: return dict(verified=False)
        return dict(verified=True,name_matches=e['name']==inp['onchain_name'],symbol_matches=e['symbol']==inp['onchain_symbol'],reason=e.get('reason'))
    data = bytes.fromhex(inp['hex']) if 'hex' in inp else (inp['text']+' '*inp.get('trailing_spaces',0)).encode('utf-8')
    if op == 'metadata.fetch':
        same = hashlib.sha256(data).hexdigest()==inp['onchain_content_hash']
        if not same: return dict(hash_matches=False,claims=None,reason='hash_mismatch')
        try: obj=metadata(data)
        except Refusal as exc: return dict(hash_matches=True,claims=None,reason=str(exc))
        return dict(hash_matches=True,claims={k:v for k,v in obj.items() if k in KNOWN},reason=None)
    if op == 'metadata.check': return dict(ok=True,members=sorted(metadata(data)))
    if op == 'list.check': return dict(ok=True,entries=len(verified_list(data)['entries']))
    raise ValueError('Unknown operation: '+op)
