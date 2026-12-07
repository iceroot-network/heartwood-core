"""The JSON form of a decoded body, as the vectors and the driver print it.

Every byte field is lowercase hexadecimal (`*_hex` for text fields), every amount a decimal string of base
units, every other number a JSON number. `body_from_json` is the inverse and is what the driver reads.
"""

from .codec import WitnessEntry


def witness_to_json(entries):
    return [{"member": e.member, "key_hex": e.key.hex(), "signature_hex": e.sig.hex(), "scheme": e.scheme}
            for e in entries]


def witness_from_json(entries):
    return [WitnessEntry(e["member"], bytes.fromhex(e["key_hex"]), bytes.fromhex(e["signature_hex"]), e.get("scheme", 2))
            for e in entries]


def _md(m):
    return None if m is None else {"uri_hex": m["uri"].hex(), "content_hash": m["content_hash"].hex()}


def _md_from(m):
    return None if m is None else {"uri": bytes.fromhex(m["uri_hex"]), "content_hash": bytes.fromhex(m["content_hash"])}


def offer_to_json(o):
    return {"version": o["version"], "maker": o["maker"].hex(), "give_asset": o["give_asset"].hex(),
            "give_amount": str(o["give_amount"]), "want_asset": o["want_asset"].hex(), "want_amount": str(o["want_amount"]),
            "expiry_height": o["expiry_height"], "maker_nonce": o["maker_nonce"],
            "witness": witness_to_json(o["witness"])}


def offer_from_json(j):
    return {"version": j["version"], "maker": bytes.fromhex(j["maker"]), "give_asset": bytes.fromhex(j["give_asset"]),
            "give_amount": int(j["give_amount"]), "want_asset": bytes.fromhex(j["want_asset"]),
            "want_amount": int(j["want_amount"]), "expiry_height": j["expiry_height"], "maker_nonce": j["maker_nonce"],
            "witness": witness_from_json(j["witness"])}


def body_to_json(kind, b):
    h = lambda x: x.hex()
    if kind == "asset_create":
        return {"name_hex": h(b["name"]), "symbol_hex": h(b["symbol"]), "decimals": b["decimals"],
                "supply": str(b["supply"]), "metadata": _md(b["metadata"]),
                "distribution": [{"recipient": h(e["recipient"]), "amount": str(e["amount"])} for e in b.get("distribution", [])]}
    if kind == "asset_metadata_update":
        return {"asset": h(b["asset"]), "metadata": _md(b["metadata"])}
    if kind == "authority_propose":
        return {"asset": h(b["asset"]), "role": b["role"], "holder": h(b["holder"])}
    if kind in ("authority_accept", "authority_cancel", "authority_renounce"):
        return {"asset": h(b["asset"]), "role": b["role"]}
    if kind == "time_lock_transfer":
        return {"asset": h(b["asset"]), "entries": [{"amount": str(e["amount"]), "recipient": h(e["recipient"]),
                                                      "unlock_slot": e["unlock_slot"]} for e in b["entries"]]}
    if kind == "time_lock_claim":
        return {"asset": h(b["asset"]), "ids": [h(i) for i in b["ids"]]}
    if kind == "htlc_lock":
        return {"asset": h(b["asset"]), "recipient": h(b["recipient"]), "amount": str(b["amount"]),
                "hash_lock": h(b["hash_lock"]), "expiry_height": b["expiry_height"]}
    if kind == "htlc_claim":
        return {"asset": h(b["asset"]), "escrow_id": h(b["escrow_id"]), "secret": h(b["secret"])}
    if kind == "htlc_refund":
        return {"asset": h(b["asset"]), "escrow_id": h(b["escrow_id"])}
    if kind == "swap":
        return {"offer": offer_to_json(b["offer"])}
    if kind == "transfer":
        return {"asset": h(b["asset"]), "items": [{"amount": str(i["amount"]), "recipient": h(i["recipient"])}
                                                   for i in b["items"]]}
    if kind in ("burn", "asset_exit"):
        return {"asset": h(b["asset"]), "amount": str(b["amount"])}
    raise ValueError(kind)


def body_from_json(kind, j):
    """Inverse of body_to_json (hex fields only)."""
    f = bytes.fromhex
    if kind == "asset_create":
        return {"name": f(j["name_hex"]), "symbol": f(j["symbol_hex"]), "decimals": j["decimals"],
                "supply": int(j["supply"]), "metadata": _md_from(j["metadata"]),
                "distribution": [{"recipient": f(e["recipient"]), "amount": int(e["amount"])} for e in j.get("distribution", [])]}
    if kind == "asset_metadata_update":
        return {"asset": f(j["asset"]), "metadata": _md_from(j["metadata"])}
    if kind == "authority_propose":
        return {"asset": f(j["asset"]), "role": j["role"], "holder": f(j["holder"])}
    if kind in ("authority_accept", "authority_cancel", "authority_renounce"):
        return {"asset": f(j["asset"]), "role": j["role"]}
    if kind == "time_lock_transfer":
        return {"asset": f(j["asset"]), "entries": [{"amount": int(e["amount"]), "recipient": f(e["recipient"]),
                                                      "unlock_slot": e["unlock_slot"]} for e in j["entries"]]}
    if kind == "time_lock_claim":
        return {"asset": f(j["asset"]), "ids": [f(i) for i in j["ids"]]}
    if kind == "htlc_lock":
        return {"asset": f(j["asset"]), "recipient": f(j["recipient"]), "amount": int(j["amount"]),
                "hash_lock": f(j["hash_lock"]), "expiry_height": j["expiry_height"]}
    if kind == "htlc_claim":
        return {"asset": f(j["asset"]), "escrow_id": f(j["escrow_id"]), "secret": f(j["secret"])}
    if kind == "htlc_refund":
        return {"asset": f(j["asset"]), "escrow_id": f(j["escrow_id"])}
    if kind == "swap":
        return {"offer": offer_from_json(j["offer"])}
    if kind == "transfer":
        return {"asset": f(j["asset"]), "items": [{"amount": int(i["amount"]), "recipient": f(i["recipient"])}
                                                   for i in j["items"]]}
    if kind in ("burn", "asset_exit"):
        return {"asset": f(j["asset"]), "amount": int(j["amount"])}
    raise ValueError(kind)
