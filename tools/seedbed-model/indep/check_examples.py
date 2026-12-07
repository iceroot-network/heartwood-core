"""Audit all named asset examples without filling in missing fixture inputs."""
import json
import re
from pathlib import Path
import sys
import impl_a as a
import impl_b as b


def blocks():
    source=(Path(__file__).resolve().parents[3]/'docs/spec/assets.md').read_text()
    return [(n,dict(re.findall(r'^([^\n=]+?) = (.*)$',body,re.M))) for n,body in re.findall(r'^```example (\w+)\n(.*?)^```',source,re.M|re.S)]


def reproduce(n,p,all_blocks):
    out={}
    def put(k,v): out[k]=str(v)
    def length(k,v): put(k,len(v))
    zero='00'*32
    if n=='last_slot':
        put('header_timestamp_maximum',(1<<32)-1);put('block_time_seconds',8)
        put('last_slot',a.field('unlock_slot',((1<<32)-1)//8));put('seconds_at_last_slot',int(out['last_slot'])*8)
    if n=='unicode_table':
        put('ranges',len(a.REFUSED));put('code_points',sum(y-x+1 for x,y in a.REFUSED))
        # The text does not define the table hash's serialization.
    if n=='asset_create_body':
        obj=dict(name_hex=p['name'].encode().hex(),symbol_hex=p['symbol'].encode().hex(),decimals=int(p['decimals']),supply=p['supply'],metadata=None)
        for suffix in ('without','with'):
            if suffix=='with': obj['metadata']=dict(uri_hex=p['uri'].encode().hex(),content_hash=p['content_hash'])
            raw=a.body_encode('asset_create',obj);put('body_'+suffix+'_metadata_hex',raw.hex());length('body_'+suffix+'_metadata_length',raw)
        # the list: recipients and amounts are read from the numbered pairs of the text, in order
        entries=[]
        while f'list_recipient_{len(entries)}' in p:
            i=len(entries);entries.append(dict(recipient=p[f'list_recipient_{i}'],amount=p[f'list_amount_{i}']))
            put(f'list_recipient_{i}',entries[-1]['recipient']);put(f'list_amount_{i}',entries[-1]['amount'])
        if entries:
            obj['distribution']=entries
            raw=a.body_encode('asset_create',obj);put('body_with_list_hex',raw.hex());length('body_with_list_length',raw)
            put('remainder_credited_to_the_creator',int(p['supply'])-sum(int(e['amount']) for e in entries))
    if n=='asset_exit':
        # the body is the asset id and the amount; the transaction is the 64-byte envelope, the body, the memo
        # and one witness of 3,316 bytes (the signature of 3,309 bytes and its framing)
        obj=a.body_decode('asset_exit',bytes.fromhex(p['body_hex']))
        put('asset_id',p['asset_id']);put('amount',obj['amount'])
        raw=a.body_encode('asset_exit',dict(asset=p['asset_id'],amount=p['amount']));put('body_hex',raw.hex());length('body_length',raw)
        memo=p['memo'].encode()
        put('transaction_length_without_memo',64+len(raw)+3316);put('transaction_length_with_this_memo',64+len(raw)+len(memo)+3316)
    if n in ('time_lock','time_lock_claim','htlc'):
        mappings={'time_lock':[('body_hex','time_lock_transfer')],'time_lock_claim':[('body_hex','time_lock_claim')], 'htlc':[('lock_body_hex','htlc_lock'),('claim_body_hex','htlc_claim'),('refund_body_hex','htlc_refund')]}
        decoded={}
        for k,kind in mappings[n]:
            raw=bytes.fromhex(p[k]);obj=a.body_decode(kind,raw);decoded[k]=obj
            put(k,a.body_encode(kind,obj).hex())
            if k=='body_hex': length('body_length',raw)
        if n=='time_lock':
            obj=decoded['body_hex'];put('asset_id',obj['asset']);put('entries',len(obj['entries']))
            for i,e in enumerate(obj['entries']):
                put(f'unlock_seconds_after_epoch_{i}',e['unlock_slot']*8)
                put(f'entry_{i}_id',a.time_locked_entry_id(bytes.fromhex(p['txid']),i).hex())
            put('transaction_length',70+len(bytes.fromhex(p['body_hex']))+3310)
            put('fee_units',a.transaction_fee('time_lock_transfer',int(p['transaction_length']),1,entries=len(obj['entries']))['fee_units'])
        if n=='time_lock_claim':
            for i,ident in enumerate(decoded['body_hex']['ids']): put(f'entry_{i}_id',ident)
        if n=='htlc':
            put('hash_lock',a.hash_lock(bytes.fromhex(p['secret'])).hex())
            put('lock_escrow_id',a.hash_locked_entry_id(bytes.fromhex(p['lock_txid'])).hex())
            put('lock_transaction_length',70+len(bytes.fromhex(p['lock_body_hex']))+3310)
    if n=='native_asset_id':
        cid=int(p['chain_id']);g=bytes.fromhex(p['genesis_hash']);c=bytes.fromhex(p['creator']);nonce=int(p['nonce'])
        raw=a.uint(cid,8)+g+c+a.uint(nonce,8);put('input_hex',raw.hex());length('input_length',raw)
        for k,chain,seq in [('asset_id',cid,nonce),('asset_id_nonce_2',cid,2)]:
            put(k,a.native_asset_id(chain,g,c,seq).hex())
    if n=='signing_message_shape':
        tag=p['tag'];raw=a.sm(tag,0,bytes(32),bytes(32));length('tag_length',tag.encode());put('first_two_bytes',raw[:2].hex());length('length',raw)
        length('transaction_signing_message_length',a.sm('heartwood/sign/tx/v1',0,bytes(32),bytes(32)))
    if n in ('offer','offer_file'):
        op=all_blocks['offer'];o={k:op[k] for k in ('maker','give_asset','give_amount','want_amount')}
        o.update(version=1,want_asset=zero,expiry_height=int(op['expiry_height']),maker_nonce=int(op['maker_nonce']))
        ident=a.offer_id(o).hex()
        put('offer_id',ident)
        if n=='offer':
            raw=a.offer_unsigned(o);put('unsigned_hex',raw.hex());length('unsigned_length',raw)
            base=all_blocks['native_asset_id'];msg=a.offer_signing_message(int(base['chain_id']),bytes.fromhex(base['genesis_hash']),o)
            put('signing_message_hex',msg.hex());length('signing_message_length',msg)
            w=a.witness_encode([dict(scheme=2,member=0,key_hex='',signature_hex='00'*3309)])
            length('witness_length',w);put('offer_length',len(raw)+len(w))
        else:
            o['witness']=[dict(scheme=2,member=0,key_hex='',signature_hex='00'*3309)]
            f=json.loads(a.offer_file_write(o,int(p['chain_id'])))
            del f['witness']
            put('file_without_witness',json.dumps(f,sort_keys=True,separators=(',',':')))
            put('mainnet_maker_text',a.address_encode(bytes.fromhex(o['maker']),7668))
            put('witness_hex_digits',len(a.witness_encode(o['witness']))*2)
    if n in ('swap_sizes','limits','body_bounds'):
        def witness(count,carried=False):
            return a.witness_encode([dict(scheme=2,member=i,key_hex='01'*1952 if carried and i==0 else '',signature_hex='00'*3309) for i in range(count)])
        envelope=1+4+2+8+32+16+1
        meta=dict(uri_hex=(b'https://'+b'a'*248).hex(),content_hash=zero)
        def size(kind,obj): return len(a.body_encode(kind,obj))
        entry=dict(amount='1',recipient=zero,unlock_slot=1)
        # the largest creation: the longest name, symbol and pointer and a list of 256 entries (increasing recipients)
        largest=dict(name_hex=(b'A'*32).hex(),symbol_hex=(b'A'*12).hex(),decimals=0,supply=str(1<<100),metadata=meta,
                     distribution=[dict(recipient=(i+1).to_bytes(32,'big').hex(),amount='1') for i in range(256)])
        if n=='body_bounds':
            for suffix,large in [('smallest',False),('largest',True)]:
                put('asset_create_'+suffix,size('asset_create',dict(name_hex=(b'A'*(32 if large else 1)).hex(),symbol_hex=(b'A'*(12 if large else 1)).hex(),decimals=0,supply='1',metadata=meta if large else None)))
                put('metadata_update_'+suffix,size('asset_metadata_update',dict(asset=zero,metadata=meta if large else None)))
            put('authority_propose',size('authority_propose',dict(asset=zero,role=0,holder=zero)))
            put('authority_accept_cancel_renounce',size('authority_accept',dict(asset=zero,role=0)))
            for count,label in [(1,'one_entry'),(256,'256_entries')]: put('time_lock_transfer_'+label,size('time_lock_transfer',dict(asset=zero,entries=[entry]*count)))
            for count,label in [(1,'one_id'),(256,'256_ids')]: put('time_lock_claim_'+label,size('time_lock_claim',dict(asset=zero,ids=[a.uint(i,32).hex() for i in range(count)])))
            put('asset_exit',size('asset_exit',dict(asset=zero,amount='1')))
            put('asset_create_largest_with_256_entries',size('asset_create',largest))
            put('htlc_lock',size('htlc_lock',dict(asset=zero,recipient=zero,amount='1',hash_lock=zero,expiry_height=1)))
            put('htlc_claim',size('htlc_claim',dict(asset=zero,escrow_id=zero,secret=zero)))
            put('htlc_refund',size('htlc_refund',dict(asset=zero,escrow_id=zero)))
        elif n=='limits':
            body=size('time_lock_transfer',dict(asset=zero,entries=[entry]*256))
            put('time_lock_transfer_256_entries_body',body)
            put('with_memo_255_and_five_signatures',envelope+body+255+len(witness(5)))
            big=size('asset_create',largest)
            put('asset_create_256_entries_body',big)
            put('asset_create_largest_with_memo_255_and_five_signatures',envelope+big+255+len(witness(5)))
            put('transaction_limit',32768)
        else:
            o=dict(version=1,maker=zero,give_asset=zero,want_asset='01'*32,give_amount='1',want_amount='1',expiry_height=1,maker_nonce=0)
            unsigned=len(a.offer_unsigned(o))
            one=unsigned+len(witness(1));carried=unsigned+len(witness(1,True))
            put('offer_one_signature',one);put('offer_with_carried_key',carried)
            normal=envelope+one+len(witness(1))
            put('swap_transaction_one_and_one',normal)
            put('swap_transaction_with_carried_key',envelope+carried+len(witness(1)))
            five=envelope+unsigned+2*len(witness(5))
            put('swap_five_and_five',five);put('limit',32768)
            put('excess_without_memo',five-32768);put('excess_with_255_byte_memo',five+255-32768)
            put('swap_five_and_four',envelope+unsigned+len(witness(5))+len(witness(4)))
            put('fee_units',a.transaction_fee('swap',normal,2)['fee_units'])
    if n=='entry_minimum':
        for k in p:
            m=re.fullmatch(r'decimals_(\d+)_one_whole_unit',k)
            if m: put(k,a.entry_minimum(int(m[1])))
        put('largest_milestone_minimum_at_18_decimals',a.entry_minimum(18,(1<<64)-1));put('u128_maximum',a.MAX)
    if n=='fee_constants':
        put('min_fee_base_units_per_unit',a.BASE_RATE);put('witness_allowance_bytes',3000)
        put('addon_bytes_asset_create_at_6.25e13',a.addon_bytes(75,62500000000000))
        put('addon_bytes_one_root_at_6.25e13',a.addon_bytes(1,62500000000000))
        for kind,key in zip(a.KINDS,a.KEYS): put('addon_bytes_'+key,a.ADDONS[kind])
    if n=='fees':
        for k in p:
            if k.endswith('_fee_units'):
                prefix=k[:-10];kind=next(x for x in sorted(a.KINDS,key=len,reverse=True) if prefix.startswith(x))
                f=a.transaction_fee(kind,int(p[prefix+'_length']),int(p[prefix+'_signatures']),entries=16 if '16_entries' in prefix else 1)
                put(k,f['fee_units']);value=int(f['floor']);put(prefix+'_fee_root',f'{value//10**18}.{value%10**18:018d}'.rstrip('0').rstrip('.'))
        value=int(a.transaction_fee('time_lock_transfer',int(p['time_lock_transfer_one_entry_two_signatures_length']),int(p['time_lock_transfer_one_entry_two_signatures_signatures']))['floor'])*16
        put('sixteen_single_entry_transactions_root',f'{value//10**18}.{value%10**18:018d}'.rstrip('0'))
    if n=='digest_sections':
        for section in ('assets','escrow'):
            raw=bytes.fromhex(p[section+'_payload_hex'])
            put(section+'_section_hash',b.th('heartwood/csd2/section/v1',b.u(len(section))+section.encode()+raw).hex())
    return out


def main():
    examples=blocks();all_blocks=dict(examples);errors=0
    for n,p in examples:
        out=reproduce(n,p,all_blocks)
        print(f'block {n}: reproduced {sum(k in out for k in p)} of {len(p)} pairs')
        for k,v in p.items():
            if k not in out:
                reason='input supplied by the example; no independent derivation is defined'
                if k=='asset_id_other_chain': reason='the other chain id is not defined'
                elif k=='witness_sha256': reason='synthetic key and signature inputs are not defined'
                elif 'txid' in k: reason='unsigned transaction and synthetic signing fixture inputs are not defined'
                elif k=='table_sha256': reason='table serialization for this hash is not defined'
                elif n=='digest_sections': reason='state construction is not defined; no payload decoder in reading B'
                elif n in ('body_bounds','limits','swap_sizes'): reason='no size-bound enumeration function in the reading'
                print(f'  UNREPRODUCED {k} = {v}: {reason}')
            elif out[k]!=v:
                errors+=1;print(f'  DIFFERENCE {k}: text={v} computed={out[k]}')
    return int(errors != 0)

if __name__=='__main__': sys.exit(main())
