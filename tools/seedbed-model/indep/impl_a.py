"""Stateless asset rules derived from docs/spec. Standard library only."""
import hashlib
import json
import re

MAX = (1 << 128) - 1
ROOT = '00' * 32
BASE_RATE = 31250000000000
KINDS = ['asset_create', 'asset_metadata_update', 'authority_propose', 'authority_accept',
         'authority_cancel', 'authority_renounce', 'time_lock_transfer', 'time_lock_claim',
         'htlc_lock', 'htlc_claim', 'htlc_refund', 'swap', 'asset_exit']
KEYS = ['assetCreate', 'assetMetadataUpdate', 'authorityPropose', 'authorityAccept',
        'authorityCancel', 'authorityRenounce', 'timeLockTransfer', 'timeLockClaim',
        'htlcLock', 'htlcClaim', 'htlcRefund', 'swap', 'assetExit']
ADDONS = dict(zip(KINDS, [2400000, 32000, 32000, 32000, 32000, 32000, 32000, 0, 32000, 0, 0, 0, 0]))
ADDONS.update(transfer=85, burn=0)
REFUSED = [(0,31),(127,159),(0xad,0xad),(0x34f,0x34f),(0x61c,0x61c),
 (0x115f,0x1160),(0x17b4,0x17b5),(0x180b,0x180f),(0x200b,0x200f),
 (0x202a,0x202e),(0x2028,0x2029),(0x2060,0x206f),(0x2800,0x2800),
 (0x3164,0x3164),(0xfe00,0xfe0f),(0xfeff,0xfeff),(0xffa0,0xffa0),
 (0xfff0,0xfff8),(0xfff9,0xfffb),(0x1bca0,0x1bca3),(0x1d173,0x1d17a),(0xe0000,0xe0fff)]

class Refusal(ValueError):
    pass

class Unsupported(ValueError):
    pass

def require(ok, code):
    if not ok:
        raise Refusal(code)

def uint(value, width):
    require(type(value) is int and 0 <= value < 1 << (8 * width), 'amount_overflow')
    return value.to_bytes(width, 'little')

def raw(text, width=None):
    value = bytes.fromhex(text)
    if width is not None:
        require(len(value) == width, 'truncated')
    return value

def th(tag, data):
    t = tag.encode('ascii')
    return hashlib.sha256(bytes([len(t)]) + t + data).digest()

def sm(tag, chain_id, context, digest):
    t = tag.encode('ascii')
    return bytes([len(t)]) + t + uint(chain_id, 8) + context + digest

def field(name, value):
    if name == 'name':
        require(1 <= len(value) <= 32, 'invalid_asset_name')
        try:
            text = value.decode('utf-8')
        except UnicodeDecodeError:
            raise Refusal('invalid_asset_name') from None
        require(not any(a <= ord(c) <= b for c in text for a,b in REFUSED), 'invalid_asset_name')
        require(not text.startswith(' ') and not text.endswith(' ') and '  ' not in text, 'invalid_asset_name')
        require(not any(ord(c) in {0xa0, 0x1680, 0x202f, 0x205f, 0x3000} or 0x2000 <= ord(c) <= 0x200a for c in text), 'invalid_asset_name')
    elif name == 'symbol':
        require(1 <= len(value) <= 12 and all(65 <= c <= 90 or 48 <= c <= 57 for c in value), 'invalid_asset_symbol')
    elif name == 'uri':
        require(8 <= len(value) <= 256 and all(33 <= c <= 126 for c in value)
                and any(value.startswith(p) and len(value) > len(p) for p in (b'https://', b'ipfs://')), 'invalid_metadata_uri')
    else:
        lo, hi, code = {'decimals':(0,18,'invalid_decimals'), 'supply':(1,MAX,'invalid_supply'),
          'flag':(0,1,'bad_flag'), 'role':(0,0,'invalid_role'),
          'distribution_count':(0,256,'count_out_of_range'), 'exit_amount':(1,MAX,'invalid_exit_amount'),
          'unlock_slot':(0,536870911,'invalid_unlock_slot'), 'amount':(1,MAX,'amount_zero'),
          'version':(1,1,'invalid_offer_version')}[name]
        require(type(value) is int and lo <= value <= hi, code)
    return value

def amount_text(text):
    require(isinstance(text,str) and re.fullmatch(r'(0|[1-9][0-9]*)', text) is not None, 'bad_amount_text')
    require(len(text) <= 39, 'amount_overflow')
    n = int(text)
    require(n <= MAX, 'amount_overflow')
    return n

class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0
    def take(self, n):
        require(self.pos + n <= len(self.data), 'truncated')
        result = self.data[self.pos:self.pos+n]
        self.pos += n
        return result
    def num(self, n):
        return int.from_bytes(self.take(n), 'little')
    def hex(self, n=32):
        return self.take(n).hex()
    def end(self):
        require(self.pos == len(self.data), 'trailing_bytes')
    def checked(self, name, n):
        return field(name, self.num(n))
    def text(self, name, width, low, high, code):
        n = self.num(width)
        require(low <= n <= high, code)
        b = self.take(n)
        field(name, b)
        return b.hex()

def metadata_decode(r):
    if not r.checked('flag',1):
        return None
    return {'uri_hex':r.text('uri',2,8,256,'invalid_metadata_uri'), 'content_hash':r.hex()}

def metadata_encode(m):
    if m is None:
        return b'\0'
    b = raw(m['uri_hex']) if 'uri_hex' in m else m['uri'].encode()
    field('uri', b)
    return b'\1' + uint(len(b),2) + b + raw(m['content_hash'],32)

def witness_encode(entries, validate=True):
    b = uint(len(entries),1)
    for e in entries:
        k, s = raw(e['key_hex']), raw(e['signature_hex'])
        b += uint(e['scheme'],1) + uint(e['member'],1) + uint(len(k),2) + k + uint(len(s),2) + s
    if validate:
        r = Reader(b)
        witness_decode(r)
        r.end()
    return b

def witness_decode(r, nonce=None, sender=None):
    n = r.num(1)
    require(n != 0, 'witness_count_zero')
    require(n <= 5, 'witness_count_high')
    entries, previous = [], -1
    for _ in range(n):
        scheme = r.num(1)
        require(scheme == 2, 'bad_scheme')
        member = r.num(1)
        require(member < 5, 'member_out_of_range')
        require(member > previous, 'member_order')
        previous = member
        size = r.num(2)
        require(size in (0,1952), 'bad_key_length')
        key = r.take(size)
        size = r.num(2)
        require(size == 3309, 'bad_signature_length')
        sig = r.take(size)
        entries.append(dict(scheme=scheme,member=member,key_hex=key.hex(),signature_hex=sig.hex()))
    if nonce == 1:
        first = entries[0]
        require(first['member'] == 0 and first['key_hex'], 'key_missing')
        key = raw(first['key_hex'])
        require(any(key[32:]), 'key_t1_zero')
        require(th('heartwood/address/v1',b'\2'+key) == sender, 'key_address_mismatch')
    for i,e in enumerate(entries):
        if e['key_hex']:
            require(i == 0 and e['member'] == 0 and nonce in (None,1), 'key_not_allowed')
            require(any(raw(e['key_hex'])[32:]), 'key_t1_zero')
    return entries

def offer_unsigned(o, validate=True):
    if validate:
        field('version',o['version'])
        field('amount',int(o['give_amount']))
        require(o['give_asset'] != o['want_asset'], 'swap_same_asset')
        field('amount',int(o['want_amount']))
    return (uint(o['version'],1)+raw(o['maker'],32)+raw(o['give_asset'],32)+uint(int(o['give_amount']),16)
            +raw(o['want_asset'],32)+uint(int(o['want_amount']),16)+uint(o['expiry_height'],4)+uint(o['maker_nonce'],8))

def offer_decode(r):
    o = {'version':r.checked('version',1), 'maker':r.hex(), 'give_asset':r.hex(),
         'give_amount':str(r.checked('amount',16)), 'want_asset':r.hex()}
    require(o['give_asset'] != o['want_asset'], 'swap_same_asset')
    o.update(want_amount=str(r.checked('amount',16)), expiry_height=r.num(4), maker_nonce=r.num(8))
    o['witness'] = witness_decode(r)
    return o

def distribution_decode(r, supply=None):
    count = r.checked('distribution_count',2)
    entries, previous, total = [], None, 0
    for _ in range(count):
        recipient = r.hex()
        amount = r.num(16)
        require(previous is None or bytes.fromhex(recipient) > bytes.fromhex(previous), 'invalid_distribution')
        require(amount >= 1, 'invalid_distribution')
        total += amount
        require(supply is None or total <= supply, 'distribution_exceeds_supply')
        entries.append(dict(recipient=recipient,amount=str(amount)))
        previous = recipient
    return entries

def body_read(kind, r, max_entries=256, assets=True):
    if kind == 'asset_create':
        a = dict(name_hex=r.text('name',1,1,32,'invalid_asset_name'), symbol_hex=r.text('symbol',1,1,12,'invalid_asset_symbol'),
                 decimals=r.checked('decimals',1))
        supply = r.checked('supply',16)
        a.update(supply=str(supply), metadata=metadata_decode(r))
        a['distribution'] = distribution_decode(r, supply)
        return a
    if kind == 'swap':
        return {'offer':offer_decode(r)}
    b = {'asset':r.hex()}
    if kind in ('transfer','burn'):
        require(assets or b['asset'] == ROOT, 'asset_not_accepted')
    if kind == 'asset_metadata_update':
        b['metadata'] = metadata_decode(r)
    elif kind.startswith('authority_'):
        b['role'] = r.checked('role',1)
        if kind == 'authority_propose':
            b['holder'] = r.hex()
    elif kind in ('time_lock_transfer','time_lock_claim','transfer'):
        count = r.num(2)
        require(1 <= count <= (max_entries if kind == 'time_lock_transfer' else 256), 'count_out_of_range')
        if kind == 'time_lock_claim':
            ids = []
            for _ in range(count):
                value = r.hex()
                require(value not in ids, 'duplicate_entry')
                ids.append(value)
            b['ids'] = ids
        else:
            entries = []
            for _ in range(count):
                e = dict(amount=str(r.checked('amount',16)),recipient=r.hex())
                if kind == 'time_lock_transfer':
                    e['unlock_slot'] = r.checked('unlock_slot',4)
                entries.append(e)
            b['entries' if kind == 'time_lock_transfer' else 'items'] = entries
    elif kind == 'htlc_lock':
        b.update(recipient=r.hex(), amount=str(r.checked('amount',16)), hash_lock=r.hex(), expiry_height=r.num(4))
    elif kind in ('htlc_claim','htlc_refund'):
        b['escrow_id'] = r.hex()
        if kind == 'htlc_claim':
            b['secret'] = r.hex()
    elif kind == 'burn':
        b['amount'] = str(r.checked('amount',16))
    elif kind == 'asset_exit':
        b['amount'] = str(r.checked('exit_amount',16))
    else:
        raise Unsupported('body kind '+kind)
    return b

def body_decode(kind, data, **kwargs):
    r = Reader(data)
    b = body_read(kind,r,**kwargs)
    r.end()
    return b

def body_encode(kind, b, **kwargs):
    if kind == 'asset_create':
        name = raw(b['name_hex']) if 'name_hex' in b else b['name'].encode()
        symbol = raw(b['symbol_hex']) if 'symbol_hex' in b else b['symbol'].encode()
        field('name',name); field('symbol',symbol); field('decimals',b['decimals']); field('supply',int(b['supply']))
        result = uint(len(name),1)+name+uint(len(symbol),1)+symbol+uint(b['decimals'],1)+uint(int(b['supply']),16)+metadata_encode(b['metadata'])
        result += uint(len(b.get('distribution',[])),2)+b''.join(raw(e['recipient'],32)+uint(int(e['amount']),16) for e in b.get('distribution',[]))
    elif kind == 'swap':
        result = offer_unsigned(b['offer'])+witness_encode(b['offer']['witness'])
    else:
        result = raw(b['asset'],32)
        if kind == 'asset_metadata_update': result += metadata_encode(b['metadata'])
        elif kind.startswith('authority_'):
            field('role',b['role'])
            result += uint(b['role'],1)
            if kind == 'authority_propose': result += raw(b['holder'],32)
        elif kind in ('time_lock_transfer','transfer'):
            es = b['entries' if kind == 'time_lock_transfer' else 'items']
            result += uint(len(es),2)
            for e in es:
                result += uint(int(e['amount']),16)+raw(e['recipient'],32)
                if kind == 'time_lock_transfer': result += uint(e['unlock_slot'],4)
        elif kind == 'time_lock_claim': result += uint(len(b['ids']),2)+b''.join(raw(i,32) for i in b['ids'])
        elif kind == 'htlc_lock': result += raw(b['recipient'],32)+uint(int(b['amount']),16)+raw(b['hash_lock'],32)+uint(b['expiry_height'],4)
        elif kind in ('htlc_claim','htlc_refund'):
            result += raw(b['escrow_id'],32)
            if kind == 'htlc_claim': result += raw(b['secret'],32)
        elif kind in ('burn','asset_exit'): result += uint(int(b['amount']),16)
        else: raise Unsupported('body kind '+kind)
    body_decode(kind,result,**kwargs)
    return result

def tx_decode(data, features=None, height=None):
    require(len(data) <= 32768, 'tx_too_large')
    r = Reader(data)
    require(r.num(1) == 1, 'format_unlisted')
    group, typ = r.num(4), r.num(2)
    require((group,typ) != (0,1) and group < 5, 'reserved_type')
    if group == 3 and typ < len(KINDS):
        kind = KINDS[typ]
        f = 'assets' if typ < 6 or typ == 12 else 'timeLocks' if typ < 8 else 'htlc' if typ < 11 else 'swaps'
        require(features is None or features.get(f,False), 'reserved_type')
    elif (group,typ) in ((1,6),(2,0)):
        kind = 'transfer' if group == 1 else 'burn'
    else:
        raise Refusal('unknown_type')
    require(height != 1, 'genesis_type_not_allowed')
    nonce = r.num(8)
    require(nonce != 0, 'nonce_zero')
    sender = r.take(32)
    fee = r.num(16)
    memo = r.take(r.num(1))
    try: memo.decode('utf-8')
    except UnicodeDecodeError: raise Refusal('bad_utf8') from None
    body = body_read(kind,r, assets=features is None or features.get('assets',False))
    if kind == 'transfer' and body['asset'] == ROOT:
        require(sum(int(x['amount']) for x in body['items'])+fee <= MAX, 'amount_overflow')
    unsigned = data[:r.pos]
    witnesses = witness_decode(r,nonce,sender)
    r.end()
    return dict(kind=kind, nonce=nonce, sender=sender.hex(), fee=str(fee), memo_hex=memo.hex(),
                body=body, witness=witnesses, unsigned_hex=unsigned.hex(), txid=th('heartwood/tx-id/v1',unsigned).hex())

def tx_encode(kind, nonce, sender, fee, memo, body, witness, features=None):
    group, typ = (3,KINDS.index(kind)) if kind in KINDS else (1,6) if kind == 'transfer' else (2,0)
    data = b'\1'+uint(group,4)+uint(typ,2)+uint(nonce,8)+raw(sender,32)+uint(int(fee),16)+uint(len(memo),1)+memo+body_encode(kind,body)+witness_encode(witness,validate=False)
    tx_decode(data,features)
    return data

def fee_floor(length, signatures, addon_bytes=0, units=1, min_fee=BASE_RATE, witness_allowance=3000):
    surcharge = int(addon_bytes)*units
    require(0 <= surcharge <= MAX, 'amount_overflow')
    total = surcharge+(max(length-witness_allowance*signatures,0)+1)//2
    require(total <= MAX, 'amount_overflow')
    floor = total*int(min_fee)
    require(0 <= floor <= MAX, 'amount_overflow')
    return {'fee_units':str(total),'floor':str(floor)}

def addon_bytes(surcharge_root, min_fee):
    numerator = surcharge_root*10**18
    require(int(min_fee) > 0 and numerator % int(min_fee) == 0, 'addon_not_exact')
    return numerator//int(min_fee)

def milestone_check(entries, chain_id):
    require(isinstance(entries,list) and entries, 'bad_json')
    features = ['assets', 'timeLocks', 'htlc', 'swaps']
    parameters = {'timeLocks.maxEntries':'timeLocks',
                  'timeLocks.minEntryWholeUnits':'timeLocks',
                  'htlc.minLockBlocks':'htlc'}
    prefix = 'dynamicFees.addonBytes.'
    required = {
        'assets':[prefix+k for k in KEYS[:6]+['assetExit']],
        'timeLocks':['timeLocks.maxEntries', 'timeLocks.minEntryWholeUnits']+
                    [prefix+k for k in KEYS[6:8]],
        'htlc':['htlc.minLockBlocks']+[prefix+k for k in KEYS[8:11]],
        'swaps':[prefix+'swap'],
    }
    dependencies = {'timeLocks':'assets', 'htlc':'timeLocks', 'swaps':'assets'}
    # the ten names of config.md's table come first, then the keys of this layer
    ten = ['transfer','secondKeyRegister','keyRotate','multiSignature','vote','validatorUpdate','validatorRegistration',
           'nameRegister','nameClaim','shareDeclare']
    old_names = ('activeDelegates','delegates','username','vendorField','nethash','delegateRegistration',
                 'delegateResignation','delegateUpdate','secondSignature','totalAmount')
    legal = set(prefix+k for k in KEYS+ten)|{'seedbed.'+f for f in features}|set(parameters)
    namespaces = ('seedbed.','timeLocks.','htlc.',prefix)
    # config.md order within an entry: (1) key names in file order (renamed_key, unknown_key), (2) the
    # height, (3) the values in the order of config.md's key table (addonBytes, switches, parameters) with
    # type and range, then (4) config.md's bound on the fee floor for the values in force from the entry, where config.md's
    # loader makes it, then (5) this layer's value rules: switches, then the ranges of rules 6 and 5.
    table = [prefix+k for k in ten+KEYS]+['seedbed.'+f for f in features]+list(parameters)
    bounded = {}
    for entry in entries:
        values = entry['set']
        for k in values:
            if k in old_names or (k.startswith(prefix) and k[len(prefix):] in old_names): raise Refusal('renamed_key')
            if k.startswith(namespaces) and k not in legal: raise Refusal('unknown_key')
        require(type(entry['height']) is int and 1 <= entry['height'] < 1 << 32, 'bad_value')
        for k in table:
            if k not in values: continue
            v = values[k]
            if k.startswith('seedbed.'):
                require(type(v) is bool, 'bad_value')
            elif k in parameters:
                require(type(v) is int and -(1 << 63) <= v < 1 << 64, 'bad_value')
            else:
                require(type(v) is int and 0 <= v <= 1 << 40, 'bad_value')
        bounded.update(values)
        floor_bound(bounded)
        for f in features:
            if 'seedbed.'+f in values: require(values['seedbed.'+f] is True, 'feature_switched_off')
        if 'timeLocks.maxEntries' in values: require(1 <= values['timeLocks.maxEntries'] <= 256, 'max_entries_out_of_range')
        if 'timeLocks.minEntryWholeUnits' in values: require(1 <= values['timeLocks.minEntryWholeUnits'] < 1 << 64, 'min_entry_out_of_range')
        if 'htlc.minLockBlocks' in values:
            v = values['htlc.minLockBlocks']
            require(v < 1 << 32 , 'bad_value')
            require(v >= (900 if chain_id in (7668,17668) else 1), 'min_lock_blocks_too_low')
    require(entries[0]['height'] == 1, 'bad_value')
    require(all(a['height'] < b['height'] for a,b in zip(entries,entries[1:])), 'not_increasing')
    params = {}
    for entry in entries:
        values = entry['set']
        previous = params.copy()
        params.update(values)
        for key,feature in parameters.items():
            if key in values:
                require(params.get('seedbed.'+feature) is True, 'key_before_feature')
        for feature in features:
            key = 'seedbed.'+feature
            if params.get(key) is True and previous.get(key) is not True:
                dependency = dependencies.get(feature)
                if dependency:
                    require(params.get('seedbed.'+dependency) is True, 'feature_dependency')
                if feature == 'htlc':           # a hash lock needs enforced finality in force (rule 2)
                    require(params.get('finality.rulesFrom') is True, 'feature_dependency')
                require(all(k in params for k in required[feature]), 'feature_missing_key')
    return params

def floor_bound(params):
    """The bound on the fee floor of config.md, with the units of a time-locked transfer, for the values in force from an
    entry (a count below 1 counts the surcharge once, as config.md's loader does)."""
    prefix = 'dynamicFees.addonBytes.'
    rate = params.get('dynamicFees.minFee', BASE_RATE)
    size = params.get('block.maxTransactionBytes', 32768)
    if isinstance(rate, str):
        if not rate.isdigit():
            return
        rate = int(rate)
    if type(rate) is not int or type(size) is not int:
        return
    units = max(params.get('timeLocks.maxEntries', 1), 1) if params.get('seedbed.timeLocks') is True else 1
    others = [v for k,v in params.items() if k.startswith(prefix) and k != prefix+'timeLockTransfer']
    worst = max(others+[params.get(prefix+'timeLockTransfer', 0)*units, 0])
    require((worst+(size+1)//2)*rate <= MAX, 'amount_overflow')

ALPHABET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

def polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i,g in enumerate((0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3)):
            if top >> i & 1: chk ^= g
    return chk

def hrp_expand(hrp):
    return [ord(c)>>5 for c in hrp]+[0]+[ord(c)&31 for c in hrp]

def address_encode(address, chain_id):
    require(len(address) == 32, 'bad_length')
    hrp = 'ice' if chain_id == 7668 else 'tice'
    n = int.from_bytes(address,'big') << 4
    data = [(n >> (5*i)) & 31 for i in reversed(range(52))]
    check = polymod(hrp_expand(hrp)+data+[0]*6)^0x2bc830a3
    return hrp+'1'+''.join(ALPHABET[x] for x in data+[(check >> (5*i))&31 for i in reversed(range(6))])

def address_decode(text, chain_id):
    require(not (any('a' <= c <= 'z' for c in text) and any('A' <= c <= 'Z' for c in text)), 'mixed_case')
    require(len(text) <= 90 and all(33 <= ord(c) <= 126 for c in text) and '1' in text, 'bad_format')
    hrp, data = text.lower().rsplit('1',1)
    require(hrp and len(data) >= 6 and all(c in ALPHABET for c in data), 'bad_format')
    values = [ALPHABET.index(c) for c in data]
    require(polymod(hrp_expand(hrp)+values) == 0x2bc830a3, 'bad_checksum')
    require(hrp in ('ice','tice'), 'bad_format')
    require(hrp == ('ice' if chain_id == 7668 else 'tice'), 'wrong_network')
    values = values[:-6]
    require(len(values) == 52, 'bad_length')
    require(values[-1]&15 == 0, 'bad_padding')
    n = 0
    for v in values: n = (n<<5)|v
    return (n>>4).to_bytes(32,'big')

def offer_file_write(offer, chain_id):
    unsigned = offer_unsigned(offer)
    witness = witness_encode(offer['witness'])
    body_decode('swap', unsigned+witness)
    obj = dict(version=offer['version'], maker=address_encode(raw(offer['maker'],32),chain_id),
               give=dict(assetId=offer['give_asset'],amount=offer['give_amount']),
               want=dict(assetId=offer['want_asset'],amount=offer['want_amount']),
               expiryHeight=offer['expiry_height'],makerNonce=offer['maker_nonce'],
               witness=witness.hex(),offerId=th('heartwood/offer-id/v1',unsigned).hex())
    return json.dumps(obj,sort_keys=True,separators=(',',':'))

def offer_file_read(text, chain_id):
    try:
        obj = json.loads(text) if isinstance(text,str) else text
        require(isinstance(obj,dict), 'offer_file_malformed')
        def typed(value, kind):
            require(type(value) is kind, 'offer_file_malformed')
            return value
        def integer(value, width):
            typed(value,int)
            require(0 <= value < 1 << (8*width), 'offer_file_malformed')
            return value
        def hexfield(value, size=None):
            typed(value,str)
            require(re.fullmatch(r'[0-9a-f]*',value) is not None, 'bad_hex')
            if size is None:
                require(len(value) % 2 == 0, 'bad_hex')
            else:
                require(len(value) == size*2, 'bad_length')
            return value
        version = typed(obj['version'],int)         # any integer other than 1 is refused by the field rule
        field('version',version)
        maker = address_decode(typed(obj['maker'],str),chain_id).hex()
        sides = []
        for key in ('give','want'):
            side = typed(obj[key],dict)
            asset = hexfield(side['assetId'],32)
            amount = str(amount_text(typed(side['amount'],str)))
            sides.append((asset,amount))
        expiry = integer(obj['expiryHeight'],4)
        nonce = integer(obj['makerNonce'],8)
        r = Reader(raw(hexfield(obj['witness'])))
        witness = witness_decode(r)
        r.end()
        require(sides[0][0] != sides[1][0], 'swap_same_asset')
        for asset,amount in sides:
            field('amount',int(amount))
        o = dict(version=version,maker=maker,give_asset=sides[0][0],give_amount=sides[0][1],
                 want_asset=sides[1][0],want_amount=sides[1][1],expiry_height=expiry,
                 maker_nonce=nonce,witness=witness)
        if 'offerId' in obj:
            require(obj['offerId'] == offer_id(o).hex(), 'offer_id_mismatch')   # any other value, of any type or length
        return o
    except Refusal:
        raise
    except (KeyError,TypeError,ValueError,OverflowError):
        raise Refusal('offer_file_malformed') from None

def distribution_entry(i):
    recipient = bytes.fromhex(i['recipient_hex'])
    previous = None if i['previous_hex'] is None else bytes.fromhex(i['previous_hex'])
    amount, running, supply = int(i['amount']), int(i['running_sum']), int(i['supply'])
    require(previous is None or recipient > previous, 'invalid_distribution')
    require(amount >= 1, 'invalid_distribution')
    require(running+amount <= supply, 'distribution_exceeds_supply')
    return {'running_sum':str(running+amount)}

def compute(op, i):
    """Adapter for the JSON record operations. Never reads expected results."""
    if op.startswith('field.'):
        name = op[6:]
        if name in ('name','symbol','uri'):
            field(name, raw(i['hex']))
            return {'ok':True}
        if name == 'amount_text': return {'ok':str(amount_text(i['text']))}
        if name == 'unlock_time': return {'seconds_after_epoch':field('unlock_slot',i['slot'])*i['block_time']}
        if name == 'entry_minimum':
            n = i['min_entry_whole_units']*10**i['decimals']
            return {'base_units':str(n),'fits_u128':n <= MAX}
        if name == 'distribution_entry': return distribution_entry(i)
        value = field(name,int(i['value']) if name in ('supply','exit_amount') else i['value'])
        return {'ok':str(value) if name in ('supply','exit_amount') else value}
    if op == 'body.encode':
        b = body_encode(i['kind'],i['body'])
        return {'hex':b.hex(),'length':len(b)}
    if op == 'body.decode':
        options = dict(max_entries=i.get('max_entries',256),assets=i.get('assets_active',True))
        b = body_decode(i['kind'],raw(i['hex']),**options)
        require(body_encode(i['kind'],b,**options) == raw(i['hex']), 'noncanonical')
        return {'body':b}
    if op == 'tx.decode':
        data = bytes(i['zero_filled_length']) if 'zero_filled_length' in i else raw(i['hex'])
        t = tx_decode(data,i.get('features'),i.get('height'))
        count = len(t['witness'])+(len(t['body']['offer']['witness']) if t['kind'] == 'swap' else 0)
        return {'kind':t['kind'],'length':len(data),'signatures':count,'txid':t['txid']}
    if op == 'exit.read':
        t = tx_decode(raw(i['hex']))
        if t['kind'] != 'asset_exit': return {'exit':False,'kind':t['kind']}
        memo = raw(t['memo_hex'])
        return {'exit':True,'transaction_id':t['txid'],'sender':t['sender'],'asset':t['body']['asset'],'amount':t['body']['amount'],
                'memo':{'text':memo.decode('utf-8'),'hex':t['memo_hex']},'memo_empty':not memo,'asset_is_root':t['body']['asset'] == ROOT,
                'counted_as':None if t['body']['asset'] == ROOT else 'migrated_out'}
    if op == 'id.asset':
        b = uint(i['chain_id'],8)+raw(i['genesis_hash'],32)+raw(i['creator'],32)+uint(i['nonce'],8)
        return {'asset_id':th('heartwood/asset-id/native/v1',b).hex()}
    if op == 'id.entry': return {'escrow_id':th('heartwood/escrow/time-lock/v1',raw(i['txid'],32)+uint(i['index'],2)).hex()}
    if op == 'id.htlc': return {'escrow_id':i['txid']}
    if op == 'hash_lock':
        digest = hashlib.sha256(raw(i['secret'],32)).hexdigest()
        return {'hash_lock':digest,'plain_sha256':digest}
    if op == 'id.offer':
        b = offer_unsigned(i['offer'])
        return {'offer_id':th('heartwood/offer-id/v1',b).hex(),'unsigned_hex':b.hex(),'unsigned_length':len(b)}
    if op == 'sm.offer':
        b = sm('heartwood/sign/offer/v1',i['chain_id'],raw(i['genesis_hash'],32),raw(i['offer_id'],32))
        return {'length':len(b),'message_hex':b.hex()}
    if op == 'id.tx':
        b = raw(i['unsigned_hex'])
        return {'txid':th('heartwood/tx-id/v1',b).hex(),'unsigned_length':len(b)}
    if op == 'id.offer_change':
        a,b = [th('heartwood/offer-id/v1',offer_unsigned(i[key],validate=False)).hex() for key in ('base','changed')]
        return dict(base_offer_id=a,changed_offer_id=b,differs=a != b)
    if op == 'id.tx_fee_change':
        a,b = [transaction_id(raw(i[key])).hex() for key in ('unsigned_hex_a','unsigned_hex_b')]
        return dict(txid_a=a,txid_b=b,differs=a != b)
    if op == 'offer.file':
        text = offer_file_write(i['offer'],i['chain_id'])
        obj = json.loads(text)
        return dict(file=obj,json=text,offer_id=obj['offerId'])
    if op == 'offer.file_parse':
        offer = offer_file_read(i['file'],i['chain_id'])
        rebuilt = offer_file_read(offer_file_write(offer,i['chain_id']),i['chain_id'])
        return dict(offer=offer,round_trip=rebuilt == offer)
    if op == 'tags.registry':
        tags = i['tags']
        lengths = {t:len(t.encode('ascii')) for t in tags}
        return dict(ascii=all(t.isascii() for t in tags),distinct=len(set(tags)) == len(tags),lengths=lengths,
                    max_length=max(lengths.values()),none_a_prefix_of_another=not any(a != b and b.startswith(a) for a in tags for b in tags))
    if op == 'tags.signing_prefix':
        b = bytes([len(i['tag'])])+i['tag'].encode()
        return dict(can_equal_tls_input=b[:2] == b'  ',first_two_bytes=b[:2].hex(),
                    starts_with_heartwood_sign=i['tag'].startswith('heartwood/sign/'),tls_input_starts_with=(b' '*64).hex())
    if op in ('fee.addon_bytes','fee.surcharge'):
        return {'addon_bytes':str(addon_bytes(i['surcharge_root'],i['min_fee']))}
    if op == 'fee.floor': return fee_floor(**i)
    if op == 'fee.tx':
        f = fee_floor(i['length'],i['signatures'],ADDONS[i['kind']],i['units_of_surcharge'])
        f['burned_part'] = str(int(f['floor'])*9000//10000)
        return f
    if op == 'fee.units':
        f = fee_floor(i['length'],1,32000,i['entries'])
        return {'fee_units':f['fee_units'],'surcharge_units':str(32000*i['entries'])}
    if op == 'fee.swap':
        count = i['maker_signatures']+i['taker_signatures']
        length = 64+141+2+3315*count
        return dict(fee_floor(length,count),length=length,within_limit=length <= 32768)
    if op == 'fee.allowance': return {'fee_units':fee_floor(**i)['fee_units']}
    if op in ('milestone.check','milestone.params_at'):
        params = milestone_check(i['entries'],i['chain_id'])
        if op == 'milestone.check': return {'ok':True}
        params = milestone_check([e for e in i['entries'] if e['height'] <= i['height']],i['chain_id'])
        return dict(addon={k:str(params.get('dynamicFees.addonBytes.'+k,0)) for k in KEYS},
                    features={k:params.get('seedbed.'+k,False) for k in ('assets','htlc','swaps','timeLocks')},
                    max_entries=params.get('timeLocks.maxEntries'))     # a parameter has no default: unset is absent
    raise Unsupported('Unknown operation '+op)

def native_asset_id(chain_id, genesis_hash, creator, nonce):
    return th('heartwood/asset-id/native/v1',uint(chain_id,8)+genesis_hash+creator+uint(nonce,8))

def time_locked_entry_id(transaction_id, index):
    return th('heartwood/escrow/time-lock/v1',transaction_id+uint(index,2))

def hash_locked_entry_id(transaction_id):
    return transaction_id

def offer_id(offer):
    return th('heartwood/offer-id/v1',offer_unsigned(offer))

def offer_signing_message(chain_id, genesis_hash, offer):
    return sm('heartwood/sign/offer/v1',chain_id,genesis_hash,offer_id(offer))

def transaction_id(unsigned):
    return th('heartwood/tx-id/v1',unsigned)

def hash_lock(secret):
    require(len(secret) == 32, 'truncated')
    return hashlib.sha256(secret).digest()

def entry_minimum(decimals, min_entry_whole_units=1):
    field('decimals',decimals)
    require(type(min_entry_whole_units) is int and 1 <= min_entry_whole_units < 1 << 64, 'min_entry_out_of_range')
    return min_entry_whole_units*10**decimals

def transaction_fee(kind, length, signatures, asset=ROOT, entries=1,
                    min_fee=BASE_RATE, witness_allowance=3000, addon=None):
    if kind == 'burn' and asset == ROOT:
        return dict(fee_units='0',floor='0',burned_part='0')
    f = fee_floor(length,signatures,ADDONS[kind] if addon is None else addon,
                  entries if kind == 'time_lock_transfer' else 1,min_fee,witness_allowance)
    return dict(f,burned_part=str(int(f['floor'])*9000//10000))
