"""Independent asset state machine. All wire values use little endian integers."""
import copy
import hashlib
from functools import lru_cache

ROOT = bytes(32)
MAX = (1 << 128) - 1
KINDS = ['asset_create', 'asset_metadata_update', 'authority_propose', 'authority_accept', 'authority_cancel', 'authority_renounce', 'time_lock_transfer', 'time_lock_claim', 'htlc_lock', 'htlc_claim', 'htlc_refund', 'swap', 'asset_exit']

def u(n, size=1):
    return int(n).to_bytes(size, 'little')

def th(tag, data):
    t = tag.encode('ascii')
    return hashlib.sha256(u(len(t)) + t + data).digest()

def stream(seed, n):
    return b''.join(hashlib.sha256(seed + u(i, 4)).digest() for i in range((n + 31)//32))[:n]

@lru_cache(None)
def key(label):
    return stream(b'idref/synthetic-key/account/' + label.encode(), 1952)

def signature(k, message):
    return stream(b'idref/synthetic-signature/' + hashlib.sha256(k).digest() + message, 3309)

def kid(k):
    return th('heartwood/key-id/v1', b'\x02' + k)

def address(k):
    return th('heartwood/address/v1', b'\x02' + k)

def account(label):
    return bytes.fromhex(label) if len(label) == 64 else address(key(label))

class Refusal(Exception):
    pass

def require(test, code):
    if not test:
        raise Refusal(code)

def checked(n):
    require(0 <= n <= MAX, 'amount_overflow')
    return n

class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0
    def read(self, n):
        require(self.pos + n <= len(self.data), 'truncated')
        b = self.data[self.pos:self.pos+n]
        self.pos += n
        return b
    def num(self, n=1):
        return int.from_bytes(self.read(n), 'little')
    def count(self, size, maximum=256, code='count_out_of_range'):
        n = self.num(size)
        require(1 <= n <= maximum, code)
        return n
    def amount(self, code='amount_zero'):
        n = self.num(16)
        require(n > 0, code)
        return n
    def metadata(self):
        f = self.num()
        require(f in (0, 1), 'bad_flag')
        if not f:
            return None
        n = self.num(2)
        require(8 <= n <= 256, 'invalid_metadata_uri')
        uri = self.read(n)
        prefix = next((p for p in (b'https://', b'ipfs://') if uri.startswith(p)), None)
        require(prefix is not None and len(uri) > len(prefix) and all(33 <= c <= 126 for c in uri), 'invalid_metadata_uri')
        return (uri, self.read(32))
    def witness(self, nonce=None, sender=None):
        n = self.num()
        require(n != 0, 'witness_count_zero')
        require(n <= 5, 'witness_count_high')
        entries = []
        for i in range(n):
            require(self.num() == 2, 'bad_scheme')
            m = self.num()
            require(m < 5, 'member_out_of_range')
            require(not entries or m > entries[-1][0], 'member_order')
            kl = self.num(2)
            require(kl in (0, 1952), 'bad_key_length')
            k = self.read(kl)
            require(self.num(2) == 3309, 'bad_signature_length')
            entries.append((m, k, self.read(3309)))
        if nonce is not None and nonce == 1:
            require(entries[0][0] == 0 and entries[0][1], 'key_missing')
            require(any(entries[0][1][32:]), 'key_t1_zero')
            require(address(entries[0][1]) == sender, 'key_address_mismatch')
        for i, (m, k, _) in enumerate(entries):
            if k:
                require(i == 0 and m == 0 and (nonce is None or nonce == 1), 'key_not_allowed')
                if nonce is None:
                    require(any(k[32:]), 'key_t1_zero')
        return entries

RANGES = [(0,31),(127,159),(173,173),(847,847),(1564,1564),(4447,4448),(6068,6069),(6155,6159),(8203,8207),(8234,8238),(8232,8233),(8288,8303),(10240,10240),(12644,12644),(65024,65039),(65279,65279),(65440,65440),(65520,65528),(65529,65531),(113824,113827),(119155,119162),(917504,921599)]

def decode(data, params, height=None):
    r = Reader(data)
    require(len(data) <= params['max_transaction_bytes'], 'tx_too_large')
    require(r.num() in params['formats'], 'format_unlisted')
    g, t = r.num(4), r.num(2)
    require((g,t) != (0,1) and g < 5, 'reserved_type')
    if g == 3 and t < 13:
        kind = KINDS[t]
        feature = 'assets' if t < 6 or t == 12 else 'timeLocks' if t < 8 else 'htlc' if t < 11 else 'swaps'
        require(params['features'][feature], 'reserved_type')
    else:
        require((g,t) in ((1,6),(2,0)), 'unknown_type')
        kind = 'transfer' if g == 1 else 'burn'
    require(height != 1, 'genesis_type_not_allowed')
    nonce = r.num(8)
    require(nonce != 0, 'nonce_zero')
    sender, fee = r.read(32), r.num(16)
    try:
        r.read(r.num()).decode('utf-8')
    except UnicodeDecodeError:
        raise Refusal('bad_utf8')
    b = {}
    if kind == 'asset_create':
        n = r.num()
        require(1 <= n <= 32, 'invalid_asset_name')
        name = r.read(n)
        try:
            s = name.decode('utf-8')
        except UnicodeDecodeError:
            raise Refusal('invalid_asset_name')
        require(not any(lo <= ord(c) <= hi for c in s for lo,hi in RANGES), 'invalid_asset_name')
        n = r.num()
        require(1 <= n <= 12, 'invalid_asset_symbol')
        symbol = r.read(n)
        require(all(65 <= c <= 90 or 48 <= c <= 57 for c in symbol), 'invalid_asset_symbol')
        decimals = r.num()
        require(decimals <= 18, 'invalid_decimals')
        b = dict(name=name, symbol=symbol, decimals=decimals, supply=r.amount('invalid_supply'), metadata=r.metadata())
        count = r.num(2)
        require(count <= 256, 'count_out_of_range')
        b['dist'], previous, total = [], None, 0
        for _ in range(count):
            rec = r.read(32)
            amt = r.num(16)
            require(previous is None or rec > previous, 'invalid_distribution')
            require(amt >= 1, 'invalid_distribution')
            total += amt
            require(total <= b['supply'], 'distribution_exceeds_supply')
            b['dist'].append((rec, amt))
            previous = rec
    elif kind == 'swap':
        start = r.pos
        require(r.num() == 1, 'invalid_offer_version')
        b['maker'] = r.read(32)
        b['give_asset'], b['give_amount'] = r.read(32), r.amount()
        b['want_asset'] = r.read(32)
        require(b['want_asset'] != b['give_asset'], 'swap_same_asset')
        b['want_amount'], b['expiry'], b['nonce'] = r.amount(), r.num(4), r.num(8)
        b['id'] = th('heartwood/offer-id/v1', data[start:r.pos])
        b['witness'] = r.witness()
    else:
        b['asset'] = r.read(32)
        if kind in ('transfer','burn'):
            require(params['features']['assets'] or b['asset'] == ROOT, 'asset_not_accepted')
        if kind == 'asset_metadata_update':
            b['metadata'] = r.metadata()
        elif kind.startswith('authority_'):
            b['role'] = r.num()
            require(b['role'] == 0, 'invalid_role')
            if kind == 'authority_propose': b['holder'] = r.read(32)
        elif kind in ('transfer','time_lock_transfer'):
            n = r.count(2, params['max_entries'] if kind == 'time_lock_transfer' else 256, 'count_out_of_range')
            b['entries'] = []
            for _ in range(n):
                a, rec = r.amount(), r.read(32)
                slot = r.num(4) if kind == 'time_lock_transfer' else 0
                require(slot <= 536870911, 'invalid_unlock_slot')
                b['entries'].append((a,rec,slot))
            if kind == 'transfer' and b['asset'] == ROOT:
                require(sum(v for v,_,_ in b['entries'])+fee <= MAX, 'amount_overflow')
        elif kind == 'time_lock_claim':
            b['ids'] = []
            for _ in range(r.count(2)):
                ident = r.read(32)
                require(ident not in b['ids'], 'duplicate_entry')
                b['ids'].append(ident)
        elif kind == 'htlc_lock':
            b.update(recipient=r.read(32), amount=r.amount(), hash_lock=r.read(32), expiry=r.num(4))
        elif kind in ('htlc_claim','htlc_refund'):
            b['id'] = r.read(32)
            if kind == 'htlc_claim': b['secret'] = r.read(32)
        elif kind == 'burn': b['amount'] = r.amount()
        elif kind == 'asset_exit': b['amount'] = r.amount('invalid_exit_amount')
    unsigned = data[:r.pos]
    witness = r.witness(nonce, sender)
    require(r.pos == len(data), 'trailing_bytes')
    return dict(kind=kind, sender=sender, nonce=nonce, fee=fee, body=b, witness=witness, unsigned=unsigned, txid=th('heartwood/tx-id/v1', unsigned), length=len(data))

DEFAULTS = dict(chain_id=27668, genesis_hash=bytes(range(32)), min_fee=31250000000000, witness_allowance=3000, fee_basis_points=9000, min_lock_blocks=10, max_entries=256, min_entry_whole_units=1, max_transaction_bytes=32768, formats=[1], features=dict(assets=True,timeLocks=True,htlc=True,swaps=True), reward=0)

def new_asset(name, symbol, decimals, supply=0, holder=None, metadata=None):
    return dict(origin=0,name=name,symbol=symbol,decimals=decimals,metadata=metadata,slots=[None if holder is None else [holder,None]],issued=supply,burned=0,migrated_out=0,hosted=supply)

def in_force(ms):
    """A milestone file against a chain (docs/finality.md 3.1 to 3.3; docs/spec/config.md): an entry takes effect at the first block
    at or after its height that opens a round; a block opens a round when its round is above its parent's. Returns a function
    of (height, slot) that gives the parameter overrides for that block; it is called once per block, in chain order."""
    if 'file' in ms:
        # A complete milestone file as a node reads it: the validator count and the kind of rounds are its first entry's, and the
        # surcharges are names of the one object dynamicFees.addonBytes.
        raw=ms['file']['milestones']
        flat=lambda e: {**{k:v for k,v in e.items() if k not in ('height','dynamicFees.addonBytes')},**{'dynamicFees.addonBytes.'+k:v for k,v in e.get('dynamicFees.addonBytes',{}).items()}}
        ms=dict(active_validators=raw[0]['activeValidators'],rounds='slot' if raw[0].get('finality.roundsBySlot') is True else 'height',
                entries=[dict(height=e['height'],set=flat(e)) for e in raw],parent=ms['parent'])
    n=ms.get('active_validators',1)   # config.md: the round length is the first entry's activeValidators, 1 when it sets none
    rnd=(lambda h,s: 1+s//n) if ms['rounds']=='slot' else (lambda h,s: (h-1)//n+1)
    at=dict(count=ms['parent']['entries_in_force'],round=rnd(ms['parent']['height'],ms['parent']['slot']))
    names=dict(zip(['assetCreate','assetMetadataUpdate','authorityPropose','authorityAccept','authorityCancel','authorityRenounce','timeLockTransfer','timeLockClaim','htlcLock','htlcClaim','htlcRefund','swap','assetExit'],KINDS))
    def block(h,s):
        r=rnd(h,s)
        if r>at['round']:
            at['count']=sum(1 for e in ms['entries'] if e['height']<=h)
        at['round']=r
        p=dict(features=dict(assets=False,timeLocks=False,htlc=False,swaps=False),addon_bytes={k:0 for k in names.values()})
        for e in ms['entries'][:at['count']]:
            for k,v in e['set'].items():
                if k.startswith('seedbed.'): p['features'][k[8:]]=v
                elif k=='timeLocks.maxEntries': p['max_entries']=v
                elif k=='timeLocks.minEntryWholeUnits': p['min_entry_whole_units']=v
                elif k=='htlc.minLockBlocks': p['min_lock_blocks']=v
                elif k.startswith('dynamicFees.addonBytes.') and k[23:] in names: p['addon_bytes'][names[k[23:]]]=v
        return p
    return block

class State:
    def __init__(self):
        self.params = copy.deepcopy(DEFAULTS)
        self.accounts, self.index, self.escrow, self.totals = {}, {}, {}, {}
        self.assets = {ROOT:new_asset(b'Root',b'ROOT',18)}
        self.assets[ROOT].update(block_rewards=0,burned_fees=0,donations=0)
        self.height = 0
    def override(self, p):
        for k,v in p.items():
            self.params[k] = bytes.fromhex(v) if k == 'genesis_hash' and isinstance(v,str) else copy.deepcopy(v)
    def acct(self, a):
        return self.accounts.setdefault(a,dict(nonce=0,keys=[],threshold=0,auth=0,balances={ROOT:0}))
    def balance(self,a,x):
        return self.accounts.get(a,{}).get('balances',{}).get(x,0)
    def credit(self,a,x,n):
        b = self.acct(a)['balances']
        b[x] = checked(b.get(x,0)+n)
        if not b[x] and x != ROOT: del b[x]
    def index_key(self,k,role,a):
        self.index.setdefault(kid(k),set()).add((role,a))
    def validator_key(self,k):
        return any(role in (2,3) for role,_ in self.index.get(kid(k),set()))
    def check_key(self,k):
        # operations.md section 6, the account key of a first transaction: server memberships, then account-side ones
        if not k: return
        held = self.index.get(kid(k),set())
        require(not any(role in (2,3) for role,_ in held),'key_is_validator_key')
        require(not any(role in (0,1,7) for role,_ in held),'key_in_use')
    def message(self,tag,ident):
        t = tag.encode()
        return u(len(t))+t+u(self.params['chain_id'],8)+self.params['genesis_hash']+ident
    def asset_id(self,a,nonce):
        return th('heartwood/asset-id/native/v1',u(self.params['chain_id'],8)+self.params['genesis_hash']+a+u(nonce,8))
    def resolve_asset(self,s):
        if s == 'ROOT': return ROOT
        if s.startswith('native:'):
            _,a,n = s.split(':')
            return self.asset_id(account(a),int(n))
        return bytes.fromhex(s)
    def authenticate(self,a,w,message,code_members='witness_members',code_sig='bad_signature'):
        rec = self.accounts.get(a,dict(keys=[],auth=0,threshold=0))
        keys = rec['keys'] or [w[0][1]]
        members = [m for m,_,_ in w]
        if rec['auth'] == 3:
            valid = len(members) >= rec['threshold'] and all(m < len(keys) for m in members)
        else: valid = members == list(range(len(keys)))
        require(valid,code_members)
        for m,_,sig in w:
            require(sig == signature(keys[m], message),code_sig)
    def floor(self,t):
        k,b,p = t['kind'],t['body'],self.params
        if k == 'burn' and b['asset'] == ROOT: return 0
        surcharge = 75 if k == 'asset_create' else 1 if k in KINDS[:7]+['htlc_lock'] else 0
        addon = (surcharge*10**18)//p['min_fee'] if surcharge else 85 if k == 'transfer' else 0
        addon = p.get('addon_bytes',{}).get(k,addon)
        units = len(b['entries']) if k == 'time_lock_transfer' else 1
        w = len(t['witness']) + (len(b['witness']) if k == 'swap' else 0)
        return checked(checked(checked(addon*units)+(max(t['length']-p['witness_allowance']*w,0)+1)//2)*p['min_fee'])
    def apply(self,t,c):
        k,b,a,fee = t['kind'],t['body'],t['sender'],t['fee']
        require(c['height'] != 1, 'genesis_type_not_allowed')
        rec = self.accounts.get(a,dict(nonce=0,keys=[],threshold=0,auth=0,balances={ROOT:0}))
        # stage 2: an account without a key sends nonce 1 only; the members; the signatures
        require(rec['keys'] or t['nonce'] == 1,'bad_nonce')
        msg = self.message('heartwood/sign/tx/v1',t['txid'])
        keys = rec['keys'] or [t['witness'][0][1]]
        members = [m for m,_,_ in t['witness']]
        require((len(members)>=rec['threshold'] and all(m<len(keys) for m in members)) if rec['auth']==3 else members==list(range(len(keys))), 'witness_members')
        carried = t['witness'][0][1]
        self.authenticate(a,t['witness'],msg)
        # the pause filter: first in stage 3, after the witness of stage 2 (assets.md section 11, steps 1 and 2)
        require(not c.get('paused',False) or k in ('htlc_claim','htlc_refund'),'paused')
        # stage 3: the operation's rules
        x = b.get('asset')
        if k == 'asset_exit':
            require(x != ROOT,'root_cannot_exit')
        registered = ('asset_metadata_update','transfer','burn','time_lock_transfer','htlc_lock','asset_exit')
        if k in registered or k.startswith('authority_'):
            require(x in self.assets,'asset_not_found')
        amount = 0
        closing=[]
        if k == 'asset_create':
            x = self.asset_id(a,t['nonce'])
            require(x not in self.assets,'asset_already_exists')
        elif k == 'asset_metadata_update' or k.startswith('authority_'):
            role = b.get('role',0)
            slot = self.assets[x]['slots'][role]
            require(slot is not None,'asset_has_no_authority')
            require(slot != 'renounced','authority_renounced')
            require(slot[1] == a if k == 'authority_accept' else slot[0] == a,'not_pending_holder' if k == 'authority_accept' else 'not_authority_holder')
            if k == 'asset_metadata_update': require(b['metadata'] != self.assets[x]['metadata'],'metadata_unchanged')
            if k == 'authority_propose': require(b['holder'] != slot[0],'proposal_to_holder')
            if k == 'authority_cancel': require(slot[1] is not None,'no_pending_proposal')
        elif k in ('transfer','time_lock_transfer','burn','htlc_lock','asset_exit'):
            if k == 'time_lock_transfer':
                require(all(v >= self.params['min_entry_whole_units']*10**self.assets[x]['decimals'] for v,_,_ in b['entries']),'entry_below_minimum')
                require(all(s > c['slot'] for _,_,s in b['entries']),'unlock_not_in_future')
            if k == 'htlc_lock': require(b['expiry'] >= c['height']+self.params['min_lock_blocks'],'htlc_expiry_too_soon')
            amount = checked(sum(v for v,_,_ in b['entries'])) if 'entries' in b else b['amount']
            if k in ('time_lock_transfer','htlc_lock'): checked(self.totals.get(x,0)+amount)
            if k == 'burn' and x == ROOT: require(amount >= 20000000000000000,'burn_below_minimum')
            require(x == ROOT or self.balance(a,x)>=amount,'insufficient_balance')
        elif k in ('time_lock_claim','htlc_claim','htlc_refund'):
            closing = b['ids'] if k == 'time_lock_claim' else [b['id']]
            for ident in closing:
                require(ident in self.escrow,'escrow_entry_not_found')
                e = self.escrow[ident]
                require(e['kind'] == (0 if k == 'time_lock_claim' else 1),'escrow_kind_mismatch')
                require(e['asset'] == x,'escrow_asset_mismatch')
            if k == 'time_lock_claim': require(all(self.escrow[i]['slot'] <= c['slot'] for i in closing),'time_lock_not_unlocked')
            elif k == 'htlc_claim':
                require(hashlib.sha256(b['secret']).digest() == e['hash_lock'],'htlc_secret_mismatch')
                require(c.get('finalized_height',0)<e['expiry'],'htlc_expired')
            else:
                require(e['sender'] == a,'not_lock_sender')
                require(c.get('finalized_height',0)>=e['expiry'],'htlc_not_expired')
        elif k == 'swap':
            maker = b['maker']
            require(maker != a,'swap_self_trade')
            require(b['give_asset'] in self.assets and b['want_asset'] in self.assets,'asset_not_found')
            require(c['height'] < b['expiry'],'offer_expired')
            mr = self.accounts.get(maker,dict(nonce=0,keys=[]))
            require(mr['nonce'] == b['nonce'] and mr['nonce'] < (1 << 64) - 1,'offer_nonce_mismatch')
            mw = b['witness']; mk = mw[0][1]
            require(not any(kk for _,kk,_ in mw) if mr['keys'] else mw[0][0] == 0 and bool(mk) and address(mk) == maker,'offer_key_mismatch')
            self.check_key(mk)
            require(self.balance(maker,b['give_asset'])>=b['give_amount'],'maker_insufficient_balance')
            require(b['want_asset'] == ROOT or self.balance(a,b['want_asset'])>=b['want_amount'],'insufficient_balance')
        # stage 4: the roles of a carried key, the fee floor, the nonce, the ROOT balance
        self.check_key(carried)
        require(fee >= self.floor(t),'fee_too_low')
        require(t['nonce'] == rec['nonce']+1,'bad_nonce')
        moved = amount if x == ROOT else b['want_amount'] if k == 'swap' and b['want_asset'] == ROOT else 0
        require(self.balance(a,ROOT)>=checked(fee+moved),'insufficient_balance')
        # stage 5: the signatures the body carries
        if k == 'swap':
            self.authenticate(maker,mw,self.message('heartwood/sign/offer/v1',b['id']),'offer_invalid_signature','offer_invalid_signature')
        self.credit(a,ROOT,-fee)
        rec = self.acct(a)
        rec['nonce'] += 1
        if carried:
            rec.update(keys=[carried],auth=1)
            self.index_key(carried,0,a)
        opened=[]
        if k == 'asset_create':
            self.assets[x] = new_asset(b['name'],b['symbol'],b['decimals'],b['supply'],a,b['metadata'])
            credits = dict(b['dist'])
            if b['supply'] > sum(credits.values()): credits[a] = credits.get(a,0)+b['supply']-sum(credits.values())
            for who,amt in credits.items(): self.credit(who,x,amt)
        elif k == 'asset_metadata_update': self.assets[x]['metadata'] = b['metadata']
        elif k.startswith('authority_'):
            if k == 'authority_propose': slot[1] = b['holder']
            elif k == 'authority_accept': slot[:] = [a,None]
            elif k == 'authority_cancel': slot[1] = None
            else: self.assets[x]['slots'][role] = 'renounced'
        elif k in ('transfer','burn','time_lock_transfer','htlc_lock','asset_exit'):
            self.credit(a,x,-amount)
            if k == 'transfer':
                for v,recipient,_ in b['entries']: self.credit(recipient,x,v)
            elif k in ('burn','asset_exit'):
                self.assets[x]['burned' if k == 'burn' else 'migrated_out'] += amount
                self.assets[x]['hosted'] -= amount
            else:
                entries = b['entries'] if k == 'time_lock_transfer' else [(amount,b['recipient'],0)]
                for i,(v,recipient,s) in enumerate(entries):
                    ident = th('heartwood/escrow/time-lock/v1',t['txid']+u(i,2)) if k == 'time_lock_transfer' else t['txid']
                    self.escrow[ident] = dict(kind=0 if k == 'time_lock_transfer' else 1,asset=x,amount=v,sender=a,recipient=recipient,slot=s,hash_lock=b.get('hash_lock'),expiry=b.get('expiry'))
                    opened.append(ident)
                self.totals[x] = self.totals.get(x,0)+amount
        elif closing:
            for ident in closing:
                e = self.escrow.pop(ident)
                self.credit(e['sender'] if k == 'htlc_refund' else e['recipient'],x,e['amount'])
                self.totals[x] -= e['amount']
                if not self.totals[x]: del self.totals[x]
        elif k == 'swap':
            for who,asset,delta in [(maker,b['give_asset'],-b['give_amount']),(a,b['want_asset'],-b['want_amount']),(a,b['give_asset'],b['give_amount']),(maker,b['want_asset'],b['want_amount'])]: self.credit(who,asset,delta)
            self.acct(maker)['nonce'] = b['nonce']+1
            if mk:
                self.acct(maker).update(keys=[mk],auth=1)
                self.index_key(mk,0,maker)
        return dict(ok=True,txid=t['txid'].hex(),fee=str(fee),escrow_opened=[i.hex() for i in opened],escrow_closed=[i.hex() for i in closing],assets_created=[x.hex()] if k == 'asset_create' else [])
    def block(self,raws,c):
        snapshot = copy.deepcopy(self.__dict__)
        results=[]; fees=[]
        for raw in raws:
            t=None
            try:
                t=decode(raw,self.params,c['height'])
                result=self.apply(t,c)
                fees.append(t['fee'])
            except Refusal as exc:
                result=dict(error=str(exc))
                if t: result['fee']=str(t['fee'])
                results.append(result)
                self.__dict__ = snapshot
                return results
            results.append(result)
        burned=sum(f*self.params['fee_basis_points']//10000 for f in fees)
        reward=int(c.get('reward',self.params['reward']))
        self.assets[ROOT]['burned'] += burned
        self.assets[ROOT]['burned_fees'] += burned
        self.assets[ROOT]['block_rewards'] += reward
        self.assets[ROOT]['hosted'] -= burned
        self.assets[ROOT]['issued'] += reward
        self.assets[ROOT]['hosted'] += reward
        self.credit(account(c.get('producer','forger')),ROOT,sum(fees)-burned+reward)
        self.height=c['height']
        self.invariant()
        return results
    def invariant(self):
        for x,a in self.assets.items():
            total=checked(sum(e['amount'] for e in self.escrow.values() if e['asset']==x))
            assert total == self.totals.get(x,0), 'escrow total'
            assert checked(sum(self.balance(w,x) for w in self.accounts)+total) == a['hosted'], 'hosted'
            assert a['hosted'] == a['issued']-a['burned']-a['migrated_out'], 'supply'
    def digest(self):
        live = {addr:a for addr,a in self.accounts.items() if a['nonce'] or a['auth'] or any(a['balances'].values())}
        p=u(len(live),4)
        for addr,a in sorted(live.items()):
            p+=addr+u(a['nonce'],8)+u(len([1 for v in a['balances'].values() if v]),4)
            p+=b''.join(x+u(v,16) for x,v in sorted(a['balances'].items()) if v)
            p+=u(a['auth'])
            if a['auth']==3: p+=u(a['threshold'])+u(len(a['keys']))
            p+=b''.join(kid(k) for k in a['keys'])+bytes(3)
        payloads={}
        p0=u(len(self.assets),4)
        for x,a in sorted(self.assets.items()):
            p0+=x+b''.join(u(a[n],16) for n in ('issued','burned','migrated_out','hosted'))
            if x==ROOT: p0+=b''.join(u(a[n],16) for n in ('block_rewards','burned_fees','donations'))
        payloads['supply']=p0
        payloads['accounts']=p
        payloads['key_index']=u(len(self.index),4)+b''.join(k+u(len(ms),4)+b''.join(u(role)+a for role,a in sorted(ms)) for k,ms in sorted(self.index.items()))
        if self.params['features']['assets']:
            p=u(len(self.assets)-1,4)
            for x,a in sorted(self.assets.items()):
                if x==ROOT: continue
                p+=x+u(a['origin'])+u(len(a['name']))+a['name']+u(len(a['symbol']))+a['symbol']+u(a['decimals'])+encode_metadata(a['metadata'])
                for slot in a['slots']:
                    p+=b'\0' if slot is None else b'\2' if slot=='renounced' else b'\1'+slot[0]+(b'\0' if slot[1] is None else b'\1'+slot[1])
            payloads['assets']=p
        if self.params['features']['timeLocks']:
            p=u(len(self.escrow),4)
            for ident,e in sorted(self.escrow.items()):
                p+=ident+u(e['kind'])+e['asset']+u(e['amount'],16)+e['sender']+e['recipient']
                p+=u(e['slot'],4) if e['kind']==0 else e['hash_lock']+u(e['expiry'],4)
            p+=u(len(self.totals),4)+b''.join(x+u(v,16) for x,v in sorted(self.totals.items()))
            payloads['escrow']=p
        sections={n:th('heartwood/csd2/section/v1',u(len(n))+n.encode()+p) for n,p in payloads.items()}
        return dict(sections={n:v.hex() for n,v in sections.items()},combined=th('heartwood/csd2/height/v1',u(self.height,4)+b''.join(sections[n] for n in ('supply','accounts','key_index','assets','escrow') if n in sections)).hex())

def encode_metadata(m):
    return b'\0' if m is None else b'\1'+u(len(m[0]),2)+m[0]+m[1]

def setup(record):
    s=State(); txs=iter(record['transactions_hex'])
    for step in record['steps']:
        kind,v=next(iter(step.items()))
        if kind=='params': s.override(v)
        elif kind=='fund':
            a=account(v['account']); x=s.resolve_asset(v.get('asset','ROOT')); n=int(v['amount'])
            s.credit(a,x,n)
            s.assets[x]['issued']+=n; s.assets[x]['hosted']+=n
        elif kind=='auth':
            a=account(v['account']); r=s.acct(a)
            keys=[key(k) for k in v.get('keys',[v['account']])]
            auth={'none':0,'key':1,'key2':2,'multisig':3}[v['kind']]
            r.update(nonce=v['nonce'],keys=keys if auth else [],auth=auth,threshold=v.get('threshold',0))
            for i,k in enumerate(r['keys']):
                s.index_key(k,6 if auth==3 else i,a)
                if auth==2 and i==1: s.index_key(k,7,a)
        elif kind=='reserve_key': s.index_key(key(v['key']),{'consensus':2,'node':3}[v['role']],account(v['holder']))
        elif kind=='membership': s.index_key(key(v['key']),{'account':0,'second':1,'consensus':2,'node':3,'member':6,'proven':7}[v['role']],account(v['holder']))
        elif kind=='block':
            results=s.block([bytes.fromhex(next(txs)) for _ in v['txs']],v)
            if not all(r.get('ok') for r in results): raise ValueError(('setup refused',record['id'],results))
        else: raise ValueError('unknown setup step '+kind)
    if next(txs,None) is not None: raise ValueError('unused setup transactions')
    return s

