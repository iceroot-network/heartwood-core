"""Records of the order of the checks and of the keys a transaction or a swap introduces.

They are ordinary rule records: every key is a synthetic key, every signature is the valid synthetic signature
and no record tests a signature. The expectation of a case is the refusal the specification gives; the
generator fails when the model answers otherwise.
"""

from .vectors_rules import CTX, GOLD, ROOT, T, base_setup, blk_

MS23 = {"auth": {"account": "bob", "kind": "multisig", "threshold": 2, "keys": ["m1", "m2", "m3"], "nonce": 5}}
KEY2 = {"auth": {"account": "bob", "kind": "key2", "keys": ["bob", "bob2"], "nonce": 5}}


def fund(label, amount=200 * ROOT):
    return {"fund": {"account": label, "amount": str(amount)}}


def unit(sender, nonce, **kw):
    """The smallest transaction of an account: one base unit of ROOT to carol."""
    return T("transfer", sender, nonce, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]}, **kw)


def keys_of_transactions(C):
    """The account key a first transaction carries meets the rows of the key table (nonce 1, no proof)."""
    case = C.case
    held = lambda role, holder="bob": {"membership": {"key": "kay", "role": role, "holder": holder}}
    sk = lambda *extra: base_setup(extra=[fund("kay"), *extra])
    case("apply", sk(), CTX, unit("kay", 1), "ok", "KEY: the first transaction carries a key that nobody holds")
    case("apply", base_setup(extra=[fund("bob2"), KEY2]), CTX, unit("bob2", 1), "key_in_use",
         "KEY: the carried key is the second key of another account")
    case("apply", sk(held("second")), CTX, unit("kay", 1), "key_in_use", "KEY: the carried key is another account's second key")
    case("apply", sk(held("proven")), CTX, unit("kay", 1), "key_in_use", "KEY: the carried key is a key another account proved (proven only)")
    case("apply", sk(held("account")), CTX, unit("kay", 1), "key_in_use", "KEY: the carried key is another account's account key")
    case("apply", base_setup(extra=[fund("m1"), MS23]), CTX, unit("m1", 1), "ok",
         "KEY: the carried key is only a member of a multisig account: it passes (a member membership does not count)")
    case("apply", sk(held("member")), CTX, unit("kay", 1), "ok", "KEY: the carried key is only a multisig member (stand-in membership): it passes")
    for role in ("consensus", "node"):
        case("apply", sk(held(role, "val1")), CTX, unit("kay", 1), "key_is_validator_key",
             f"KEY: the carried key is a {role} key of a validator" + (" (a pending key is already reserved)" if role == "consensus" else ""))
    case("apply", sk(held("second"), held("consensus", "val1")), CTX, unit("kay", 1), "key_is_validator_key",
         "KEY: a validator role is judged before an account-side membership")
    # the roles of the key come before the fee floor, the fee floor before the nonce, the nonce before the balance
    case("apply", sk(held("second")), CTX, unit("kay", 1, fee="1"), "key_in_use", "KEY ORDER: the roles of the carried key before the fee floor")
    case("apply", sk(), CTX, unit("kay", 2, fee="1"), "bad_nonce", "KEY ORDER: an account without a key can only send nonce 1 (before the fee floor)")
    case("apply", sk(), CTX, unit("kay", 1, fee="1"), "fee_too_low", "KEY ORDER: the fee floor of a first transaction")


def order_of_checks(C):
    """Stage by stage: the witness, the operation's rules, then the key roles, the fee floor, the nonce and the balance."""
    case = C.case
    s = base_setup()
    upd = lambda nonce=8, sender="alice", asset="native:alice:99", **kw: T(
        "asset_metadata_update", sender, nonce, {"asset": asset, "metadata": None}, **kw)
    tr = lambda nonce, asset, amount, **kw: T("transfer", "bob", nonce, {"asset": asset, "items": [{"amount": str(amount), "recipient": "carol"}]}, **kw)
    # stage 3 (the operation) before stage 4 (fee floor, nonce)
    case("apply", s, CTX, upd(nonce=9), "asset_not_found", "ORDER: a metadata update for an unknown asset with a wrong nonce is asset_not_found")
    case("apply", s, CTX, upd(fee="1"), "asset_not_found", "ORDER: a metadata update for an unknown asset with a fee below the floor is asset_not_found")
    case("apply", s, CTX, upd(nonce=9, fee="1"), "asset_not_found", "ORDER: the operation's rules before the fee floor and the nonce")
    case("apply", s, CTX, upd(asset=GOLD, nonce=9), "bad_nonce", "ORDER: a wrong nonce when the operation's own rules hold")
    case("apply", s, CTX, upd(nonce=9, fee="1", asset=GOLD), "fee_too_low", "ORDER: the fee floor before the nonce")
    case("apply", s, CTX, upd(nonce=9, fee=str(2 ** 128 - 1), asset=GOLD), "bad_nonce", "ORDER: the nonce before the ROOT balance")
    case("apply", s, CTX, upd(signers=[{"member": 1}]), "witness_members", "ORDER: the witness members before the operation's rules")
    # the balance: ROOT with the fee at stage 4 (after the nonce), another asset at stage 3 (before the nonce)
    case("apply", s, CTX, tr(7, "ROOT", 1000 * ROOT), "bad_nonce", "ORDER: a ROOT transfer beyond the balance with a wrong nonce is bad_nonce (the ROOT balance is judged after the nonce)")
    case("apply", s, CTX, tr(6, "ROOT", 1000 * ROOT), "insufficient_balance", "ORDER: a ROOT transfer beyond the balance")
    case("apply", s, CTX, tr(7, GOLD, 1000001), "insufficient_balance",
         "ORDER: a transfer of another asset beyond the holding with a wrong nonce is insufficient_balance (the holding is an operation rule)")
    case("apply", s, CTX, tr(7, GOLD, 5, fee="1"), "fee_too_low", "ORDER: a fee below the floor before a wrong nonce")
    case("apply", s, CTX, tr(6, GOLD, 1000001, fee="1"), "insufficient_balance", "ORDER: the holding of another asset before the fee floor")
    # the burn split and the block reward
    case("apply", s, CTX, tr(6, "ROOT", 1, fee_extra=1), "ok", "FEE: a fee one base unit above the floor: the burned part is rounded down")
    case("apply", s, CTX, tr(6, "ROOT", 1, fee_extra=9999), "ok", "FEE: an odd fee above the floor: the burned part is rounded down")
    case("apply", s, {**CTX, "reward": str(5 * ROOT)}, tr(6, "ROOT", 1), "ok", "BLOCK: a reward of 5 ROOT is issued, and paid to the producer with the unburned part of the fee")
    case("apply", s, {**CTX, "reward": "1"}, tr(6, "ROOT", 1, fee_extra=3), "ok", "BLOCK: a reward of one base unit and an odd fee")
    # nonces at the top of the range
    top = base_setup(extra=[{"auth": {"account": "bob", "kind": "key", "nonce": 2 ** 64 - 1}}])
    near = base_setup(extra=[{"auth": {"account": "bob", "kind": "key", "nonce": 2 ** 64 - 2}}])
    case("apply", near, CTX, unit("bob", 2 ** 64 - 1), "ok", "NONCE: 2^64 - 1 follows 2^64 - 2")
    case("apply", top, CTX, unit("bob", 2 ** 64 - 1), "bad_nonce", "NONCE: an account at 2^64 - 1 has no successor to send")
    case("apply", top, CTX, unit("bob", 2 ** 64 - 2), "bad_nonce", "NONCE: an account at 2^64 - 1 cannot repeat an earlier nonce")
    # transfers whose sum plus fee overflows: ROOT at decode, another asset by the rule
    big = base_setup(extra=[blk_(8, T("asset_create", "dave", 6, {"name": "Big", "symbol": "BIG", "decimals": 0, "supply": str(2 ** 128 - 1), "metadata": None}))])
    dtr = lambda nonce, asset, amounts, sender="dave", **kw: T(
        "transfer", sender, nonce, {"asset": asset, "items": [{"amount": str(a), "recipient": "carol"} for a in amounts]}, **kw)
    case("apply", s, CTX, tr(6, "ROOT", 2 ** 128 - 1, fee="1"), "amount_overflow", "TRANSFER: ROOT, the sum plus the fee overflows u128 (decode, before the fee floor)")
    case("apply", s, CTX, tr(6, "ROOT", 2 ** 128 - 1, fee_extra=0), "amount_overflow", "TRANSFER: ROOT, the largest amount and the fee floor overflow u128 (decode)")
    case("apply", s, CTX, tr(6, "ROOT", 2 ** 128 - 1, fee="0"), "fee_too_low", "TRANSFER: ROOT, the sum alone is 2^128 - 1 with a fee of 0: nothing overflows at decode, the fee floor refuses")
    case("apply", s, CTX, T("transfer", "bob", 6, {"asset": "ROOT", "items": [{"amount": str(2 ** 127), "recipient": "carol"}, {"amount": str(2 ** 127), "recipient": "dave"}]}),
         "amount_overflow", "TRANSFER: ROOT, two halves of 2^128 overflow (decode)")
    case("apply", big, CTX, dtr(7, "native:dave:6", [2 ** 128 - 1]), "ok",
         "TRANSFER: another asset, a sum of 2^128 - 1 and a fee: the fee is in ROOT and does not join the sum")
    case("apply", big, CTX, dtr(7, "native:dave:6", [2 ** 128 - 1], fee=str(2 ** 128 - 1)), "insufficient_balance",
         "TRANSFER: another asset, the largest amount and the largest fee: the balance refuses, nothing overflows")
    case("apply", s, CTX, tr(6, "native:alice:99", 2 ** 127, fee="1"), "asset_not_found", "TRANSFER: an unregistered asset with a sum that fits is asset_not_found")
    case("apply", s, CTX, T("transfer", "bob", 6, {"asset": "native:alice:99", "items": [{"amount": str(2 ** 127), "recipient": "carol"}, {"amount": str(2 ** 127), "recipient": "dave"}]}),
         "asset_not_found", "TRANSFER: an unregistered asset with a sum that overflows is asset_not_found (the registry is judged first)")
    # the common checks on the swap's taker and on the maker's account
    sw = lambda nonce, taker, offer, **kw: T("swap", taker, nonce, {"offer": offer}, **kw)
    off = {"maker": "bob", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT", "want_amount": str(7 * ROOT),
           "expiry_height": 100, "maker_nonce": 5}
    case("apply", s, CTX, sw(7, "carol", off), "bad_nonce", "ORDER: a swap by a taker with a wrong nonce")
    case("apply", s, CTX, sw(7, "carol", {**off, "expiry_height": 1}), "offer_expired", "ORDER: the swap's rules before the taker's nonce")
    case("apply", s, CTX, sw(6, "carol", {**off, "want_amount": str(5000 * ROOT)}, fee="1"), "fee_too_low",
         "ORDER: the taker's fee floor before the taker's ROOT balance")


def keys_of_swaps(C):
    """The key a swap binds to a keyless maker meets the same rows as a carried first key, and gets the single
    membership (account, maker)."""
    case = C.case
    off = lambda **kw: {"maker": "kay", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT", "want_amount": str(ROOT),
                        "expiry_height": 100, "maker_nonce": 0, "signers": [{"member": 0, "carry": True}], **kw}
    sw = lambda offer, **kw: T("swap", "carol", 6, {"offer": offer}, **kw)
    keyless = [{"fund": {"account": "kay", "amount": str(5 * ROOT)}},
               blk_(8, T("transfer", "alice", 8, {"asset": GOLD, "items": [{"amount": "9000", "recipient": "kay"}]}))]
    held = lambda role, holder="dave": {"membership": {"key": "kay", "role": role, "holder": holder}}
    sk = lambda *extra: base_setup(extra=keyless + list(extra))
    case("apply", sk(), CTX, sw(off()), "ok", "SWAP KEY: a key nobody holds is bound to the maker")
    case("apply", sk({"auth": {"account": "dave", "kind": "key2", "keys": ["dave", "kay"], "nonce": 5}}), CTX, sw(off()), "key_in_use",
         "SWAP KEY: the key the maker carries is the second key of another account")
    case("apply", sk(held("second")), CTX, sw(off()), "key_in_use", "SWAP KEY: the key the maker carries is another account's second key")
    case("apply", sk(held("proven")), CTX, sw(off()), "key_in_use", "SWAP KEY: the key the maker carries is a key another account proved (proven only)")
    case("apply", sk(held("account")), CTX, sw(off()), "key_in_use", "SWAP KEY: the key the maker carries is another account's account key")
    case("apply", sk({"auth": {"account": "dave", "kind": "multisig", "threshold": 1, "keys": ["kay", "m2"], "nonce": 5}}), CTX, sw(off()), "ok",
         "SWAP KEY: the key the maker carries is only a member of a multisig account: it passes")
    case("apply", sk(held("member")), CTX, sw(off()), "ok", "SWAP KEY: the key the maker carries is only a multisig member (stand-in membership): it passes")
    case("apply", sk(held("consensus", "val1")), CTX, sw(off()), "key_is_validator_key", "SWAP KEY: the key is a validator's consensus key (a pending key is already reserved)")
    case("apply", sk(held("second"), held("node", "val1")), CTX, sw(off()), "key_is_validator_key", "SWAP KEY: a validator role is judged before an account-side membership")
    case("apply", sk(held("second")), CTX, sw(off(give_amount="9999999")), "key_in_use",
         "SWAP KEY ORDER: a key in use and a maker without the balance is key_in_use (the key rows come before the maker's balance)")
    case("apply", sk(held("second")), CTX, sw(off(), fee="1"), "key_in_use",
         "SWAP KEY ORDER: a key in use and a fee below the floor is key_in_use (the swap's rules come before the taker's fee floor)")
    # the chain: after the swap the maker holds the key as its account key, and only that membership
    C.chain(sk(), [{"height": 20, "slot": 20, "finalized_height": 0, "txs": [sw(off())]}],
            "a keyless maker is bound by a swap: the key index gains (account, maker) and nothing else")
    C.chain(sk({"auth": {"account": "dave", "kind": "multisig", "threshold": 1, "keys": ["kay", "m2"], "nonce": 5}}),
            [{"height": 20, "slot": 20, "finalized_height": 0, "txs": [sw(off())]}],
            "a keyless maker whose key is a member of another account is bound: the key index holds both memberships")


# ---------------------------------------------------------------------------------------------------------
# Records appended after every earlier record of their class, so that no record number moves. No record tests a signature:
# every signer is the valid synthetic one, and none answers a signature code.

def appended_rules(C):
    """Order and arithmetic records of the rules class: the keyless nonce stage, the pause filter after it, the ROOT balance
    cover as a checked sum, a zero ROOT balance after a move, and the per-id order of a time-locked claim."""
    from .scenario import World
    from .vectors_rules import lock_ids, lock_setup
    case = C.case
    kay = lambda *extra: base_setup(extra=[fund("kay"), *extra])
    ex = lambda nonce, sender, amount, **kw: T("asset_exit", sender, nonce, {"asset": "ROOT", "amount": str(amount)}, **kw)
    # a sender without a key sends only nonce 1: the nonce answers first, whatever the operation says
    case("apply", kay(), CTX, ex(2, "kay", 1), "bad_nonce", "ORDER: a ROOT exit by an account without a key at nonce 2 is bad_nonce (stage 2, before the operation's rules)")
    case("apply", kay(), CTX, ex(1, "kay", 1), "root_cannot_exit", "ORDER: a ROOT exit by an account without a key at nonce 1 reaches the operation's rule")
    case("apply", kay(), {**CTX, "paused": True}, unit("kay", 2), "bad_nonce",
         "ORDER: during a pause the nonce of a sender without a key answers before the filter (stage 2, then the filter first in stage 3)")
    # a multisig membership never blocks the first use of a key; another membership of the same key still does
    mem = lambda role, holder: {"membership": {"key": "kay", "role": role, "holder": holder}}
    case("apply", kay(mem("member", "bob"), mem("member", "dave")), CTX, unit("kay", 1), "ok",
         "KEY: the carried key is a member of two multisig accounts: it passes")
    case("apply", kay(mem("member", "bob"), mem("second", "dave")), CTX, unit("kay", 1), "key_in_use",
         "KEY: the carried key is a multisig member and also another account's second key: the second key counts")
    case("apply", kay(mem("member", "bob"), mem("proven", "dave")), CTX, unit("kay", 1), "key_in_use",
         "KEY: the carried key is a multisig member and also a key another account proved: the proven key counts")
    case("apply", kay(mem("member", "bob"), mem("consensus", "val1")), CTX, unit("kay", 1), "key_is_validator_key",
         "KEY: the carried key is a multisig member and also a validator's key: the validator key counts")
    # the ROOT balance cover is a checked sum: the fee plus the ROOT amount must fit u128 (stage 4, before the balance)
    s = base_setup()
    big = 2 ** 128 - 1
    case("apply", s, CTX, T("burn", "bob", 6, {"asset": "ROOT", "amount": str(big)}, fee="1"), "amount_overflow",
         "BURN: ROOT, the amount alone fits u128 and the amount plus the fee does not: the checked sum overflows")
    case("apply", s, CTX, T("htlc_lock", "bob", 6, {"asset": "ROOT", "recipient": "carol", "amount": str(big), "secret": "11" * 32, "expiry_height": 100}),
         "amount_overflow", "HTLC_LOCK: ROOT, the amount alone fits u128 and the amount plus the fee does not")
    case("apply", s, CTX, T("time_lock_transfer", "bob", 6, {"asset": "ROOT", "entries": [{"amount": str(big), "recipient": "carol", "unlock_slot": 40}]}),
         "amount_overflow", "TIME_LOCK_TRANSFER: ROOT, the sum alone fits u128 and the sum plus the fee does not")
    # a move that leaves a ROOT balance of zero: the sender keeps its account (nonce and key) and no ROOT row is listed
    probe = World().setup(s).run_tx(unit("bob", 6), CTX)
    fee = int(probe["fee"])
    balance = 1000 * ROOT
    case("apply", s, CTX, T("transfer", "bob", 6, {"asset": "ROOT", "items": [{"amount": str(balance - fee), "recipient": "carol"}]}), "ok",
         "TRANSFER: ROOT, the amount and the fee are the whole balance: the sender's ROOT balance reaches zero and has no row")
    case("apply", s, CTX, T("transfer", "bob", 6, {"asset": "ROOT", "items": [{"amount": str(balance - fee + 1), "recipient": "carol"}]}), "insufficient_balance",
         "TRANSFER: ROOT, one base unit more than the whole balance")
    # TIME_LOCK_CLAIM: the three tests of one id before the next id
    sh = base_setup(extra=lock_setup("htlc"))
    _, hids = lock_ids(sh)
    at = {"height": 300, "slot": 300, "finalized_height": 0}
    cl = lambda ids_: T("time_lock_claim", "bob", 6, {"asset": GOLD, "ids": ids_})
    case("apply", sh, at, cl([hids[0].hex(), "77" * 32]), "escrow_kind_mismatch",
         "TIME_LOCK_CLAIM: the first id is the hash-locked entry of the setup (its transaction id), the second matches nothing: the three tests of the first id come before the second id")
    case("apply", sh, at, cl(["77" * 32, hids[0].hex()]), "escrow_entry_not_found",
         "TIME_LOCK_CLAIM: the first id matches nothing, the second is the hash-locked entry of the setup: the first id fails first")
    case("apply", kay(), {**CTX, "paused": True}, unit("kay", 1), "paused",
         "ORDER: during a pause a sender without a key at nonce 1 reaches the filter")
    case("apply", kay(), {**CTX, "paused": True}, ex(1, "kay", 1), "paused",
         "ORDER: during a pause a ROOT exit is paused, not root_cannot_exit (the filter is the first check of stage 3)")


def appended_empty_sections(C):
    """One record of the rules class whose digest has the `assets` section while no asset besides ROOT is registered:
    the section is part of the digest from the milestone height, empty or not (section 14)."""
    C.case("apply", base_setup(gold=False), CTX, T("transfer", "bob", 6, {"asset": "ROOT", "items": [{"amount": "1", "recipient": "carol"}]}), "ok",
           "TRANSFER: ROOT, no asset has been created: the digest still has an assets section, empty")


def appended_cover_shortage(C):
    """One record of the rules class, appended after every other: a SWAP whose fee is above the sender's balance while the
    fee plus the ROOT want amount fits u128, so the checked sum of stage 4 is formed and the balance answers."""
    C.case("apply", base_setup(), CTX, T("swap", "carol", 6, {"offer": {"maker": "bob", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT",
                                                                     "want_amount": "5", "expiry_height": 100, "maker_nonce": 5}}, fee=str(2 ** 128 - 6)),
           "insufficient_balance", "SWAP: a fee of 2^128 - 6 and a want amount of 5 ROOT: the sum fits u128 and is above the balance")


def appended_swap(C):
    """Records of the swap class: the order of the maker's key and the taker's key, the ROOT cover of the want side,
    and the offer files whose reading order and typed fields the text now states."""
    case = C.case
    off = lambda **kw: {"maker": "kay", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT", "want_amount": str(ROOT),
                        "expiry_height": 100, "maker_nonce": 0, "signers": [{"member": 0, "carry": True}], **kw}
    keyless = [fund("kay", 5 * ROOT), fund("tess"),
               blk_(8, T("transfer", "alice", 8, {"asset": GOLD, "items": [{"amount": "9000", "recipient": "kay"}]}))]
    held = lambda key, role, holder: {"membership": {"key": key, "role": role, "holder": holder}}
    sk = lambda *extra: base_setup(extra=keyless + list(extra))
    fresh = lambda offer, **kw: T("swap", "tess", 1, {"offer": offer}, **kw)
    case("apply", sk(), CTX, fresh(off()), "ok", "SWAP KEY: a taker at its first transaction carries a key nobody holds, and the maker's key is bound too")
    case("apply", sk(held("tess", "consensus", "val1")), CTX, fresh(off()), "key_is_validator_key",
         "SWAP KEY: the taker's carried key is a validator's consensus key")
    case("apply", sk(held("tess", "second", "dave")), CTX, fresh(off()), "key_in_use",
         "SWAP KEY: the taker's carried key is another account's second key")
    case("apply", sk(held("kay", "second", "dave"), held("tess", "consensus", "val1")), CTX, fresh(off()), "key_in_use",
         "SWAP KEY ORDER: the maker's key (a second key of another account) is introduced before the taker's (a validator key)")
    case("apply", sk(held("kay", "consensus", "val1"), held("tess", "second", "dave")), CTX, fresh(off()), "key_is_validator_key",
         "SWAP KEY ORDER: the maker's key (a validator key) is introduced before the taker's (a second key of another account)")
    case("apply", sk(held("kay", "member", "dave"), held("kay", "member", "erin")), CTX, fresh(off()), "ok",
         "SWAP KEY: the maker's key is a member of two multisig accounts: it passes")
    case("apply", sk(held("kay", "member", "dave"), held("kay", "second", "erin")), CTX, fresh(off()), "key_in_use",
         "SWAP KEY: the maker's key is a multisig member and also another account's second key: the second key counts")
    # the ROOT cover of the want side is a checked sum with the fee
    s = base_setup()
    case("apply", s, CTX, T("swap", "carol", 6, {"offer": {"maker": "bob", "give_asset": GOLD, "give_amount": "500", "want_asset": "ROOT",
                                                        "want_amount": str(2 ** 128 - 1), "expiry_height": 100, "maker_nonce": 5}}),
         "amount_overflow", "SWAP: a want amount of 2^128 - 1 ROOT: the amount alone fits u128 and the amount plus the fee does not")
    # offer files (appended; the earlier file records keep their numbers)
    import copy
    from . import base as _b, codec as _c
    from .base import Refusal
    from .jsonform import offer_to_json
    from .offerfile import from_file, to_file
    off_obj = {"version": 1, "maker": _b.account_address("bob"), "give_asset": bytes.fromhex("aa" * 32), "give_amount": 500,
               "want_asset": bytes(32), "want_amount": 7 * ROOT, "expiry_height": 100, "maker_nonce": 5,
               "witness": [_c.WitnessEntry(0, b"", _b.filler_sig(_b.account_key("bob"), b"x"))]}
    f = to_file(off_obj, 27668)

    def bad(mut, why, chain=27668):
        g = copy.deepcopy(f)
        mut(g)
        try:
            o = from_file(g, chain)
            r = {"offer": offer_to_json(o), "round_trip": True}
        except Refusal as e:
            r = {"error": e.code}
        C.recs.append({"op": "offer.file_parse", "input": {"file": g, "chain_id": chain}, "output": r, "note": why})

    bad(lambda g: g.update(version=256), "version 256: an integer other than 1 is invalid_offer_version")
    bad(lambda g: g.update(version=-1), "version -1: an integer other than 1 is invalid_offer_version")
    bad(lambda g: g.update(version=True), "version true: a flag is not an integer")
    bad(lambda g: g.update(version="1"), "version as text")
    bad(lambda g: g.update(offerId=f["offerId"].upper()), "an offer id in upper case")
    bad(lambda g: g.update(offerId=f["offerId"][:-2]), "an offer id that is too short")
    bad(lambda g: g.update(offerId=7), "an offer id that is a number")
    bad(lambda g: (g["give"].update(amount="05"), g["want"].update(assetId="zz")), "a bad amount in give and bad hexadecimal in want: give is read first")
    bad(lambda g: (g["give"].update(assetId="zz"), g["want"].update(amount="05")), "bad hexadecimal in give and a bad amount in want: give is read first")
    bad(lambda g: (g["want"].update(assetId="zz"), g["want"].update(amount="05")), "bad hexadecimal and a bad amount in want: the asset is read first")
    bad(lambda g: (g["give"].update(amount="05"), g.update(expiryHeight=2 ** 32)), "a bad amount in give and an expiry above u32: the amount is read first")
    bad(lambda g: (g.update(expiryHeight=2 ** 32), g.update(witness="zz")), "an expiry above u32 and a witness that is not hex: the expiry is read before the witness, so the answer is offer_file_malformed, not bad_hex")
    bad(lambda g: g["give"].update(assetId="aa" * 31), "an asset id of 31 bytes in lowercase hex: bad_length, as primitives.md answers a hexadecimal text of the wrong length")
    bad(lambda g: g["want"].update(assetId="a" * 63), "an asset id of an odd length: bad_length for a field of fixed size")
    bad(lambda g: g["give"].update(assetId=f["give"]["assetId"].upper()), "an asset id in upper case: a character outside 0-9a-f is bad_hex")
    bad(lambda g: g.update(witness=f["witness"] + "a"), "a witness of an odd length: bad_hex for a field of no fixed size")
