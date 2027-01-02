"""The strict schema of network.json and milestones.json, and the fingerprint of a milestone entry
(docs/spec/config.md).  Standard library and the modules of this package only.

A loader refuses with Refusal(code); the code is the stable lowercase code of config.md.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from . import address as A
from . import tags
from .enc import Refusal, U128_MAX, parse_amount_text

RENAMED = {  # old name -> the name to use, refused at start with this hint
    "activeDelegates": "activeValidators", "delegates": "validators", "username": "name",
    "vendorField": "memo", "nethash": "chainId", "delegateRegistration": "validatorRegistration",
    "delegateResignation": "(removed: a resignation has no surcharge key)",
    "delegateUpdate": "validatorUpdate", "secondSignature": "secondKeyRegister",
    "totalAmount": "(removed: totals are computed by the API)",
}
NETWORK_OLD = ("networkByte", "wif", "pubKeyHash")
ADDON_KEYS = ("transfer", "secondKeyRegister", "keyRotate", "multiSignature", "vote", "validatorUpdate",
              "validatorRegistration", "nameRegister", "nameClaim", "shareDeclare",
              # the thirteen names of the asset release (their operations are specified by that release)
              "assetCreate", "assetMetadataUpdate", "authorityPropose", "authorityAccept", "authorityCancel",
              "authorityRenounce", "timeLockTransfer", "timeLockClaim", "htlcLock", "htlcClaim", "htlcRefund",
              "swap", "assetExit")
FEATURE_KEYS = ("seedbed.assets", "seedbed.timeLocks", "seedbed.htlc", "seedbed.swaps")  # booleans
SWITCH_KEYS = ("finality.roundsBySlot", "finality.fieldsFrom", "finality.rulesFrom")  # booleans, consensus scope (the finality release)
# The five parameters with defaults. Inactivity is disabled until the election milestone.
FINALITY_DEFAULTS = {"finality.electionCheckRounds": 24, "finality.stallAlertRounds": 4,
                     "finality.stallPauseRounds": 24, "finality.jailElectionChecks": 8, "finality.withheldRounds": 128}
INACTIVITY = "finality.inactivityRounds"
ELECTION = {"finality.electionCheckRounds": 3, "finality.jailElectionChecks": 68, INACTIVITY: 24}
FINALITY_PARAMETERS = tuple(FINALITY_DEFAULTS) + (INACTIVITY,)
FEATURE_PARAMETERS = ("timeLocks.maxEntries", "timeLocks.minEntryWholeUnits", "htlc.minLockBlocks")  # integers
KEYS = ("height", "block.headerVersions", "transaction.formats", "activeValidators", "blockTime", "reward.tiers",
        "reward.secondary", "donations", "feeBasisPoints", "dynamicFees.minFee", "dynamicFees.witnessAllowance",
        "dynamicFees.addonBytes", "burn.minimumAmount", "validator.revokeDelay", "vote",
        "voteWeight.supplyThresholdBasisPoints", "names.listVersion", "block.maxTransactions", "block.maxPayload",
        "block.maxTransactionBytes", "multisig.maxKeys") + FEATURE_KEYS + FEATURE_PARAMETERS + (
            "p2p.minimumVersions", "protocolVersion", "finality.roundsBySlot",
            "finality.fieldsFrom", "finality.rulesFrom") + FINALITY_PARAMETERS
# The keys a genesis needs in force at height 1, in the order the first one missing is named
# (config.md and genesis.md, `missing_key`); `donations`, the asset release and the network keys are not among them.
REQUIRED_AT_START = (
    "block.headerVersions", "transaction.formats", "activeValidators", "blockTime", "reward.tiers",
    "reward.secondary", "feeBasisPoints", "dynamicFees.minFee", "dynamicFees.witnessAllowance",
    "dynamicFees.addonBytes", "burn.minimumAmount", "validator.revokeDelay", "vote",
    "voteWeight.supplyThresholdBasisPoints", "names.listVersion", "block.maxTransactions", "block.maxPayload",
    "block.maxTransactionBytes", "multisig.maxKeys")
NETWORK_SCOPE = ("p2p.minimumVersions", "protocolVersion")  # validated, never fingerprinted
KNOWN_VERSIONS = {"block.headerVersions": (1,), "transaction.formats": (1,)}
VOTE_KEYS = ("minEntries", "maxEntries", "maxBasisPointsPerValidator", "maxContentBytes")
NETWORK_KEYS = ("name", "chainId", "hrp", "genesisHash", "epoch", "token", "slip44", "ports")
U32 = 2 ** 32 - 1
U64 = 2 ** 64 - 1


def _unique_object(pairs):
    """Build a JSON object, refusing names repeated after JSON escape decoding."""
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate object key: %s" % key)
        out[key] = value
    return out


def _int(v: Any, lo: int, hi: int, key: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise Refusal("bad_value", "%s: %r" % (key, v))
    return v


def _amount(v: Any, key: str) -> int:
    if not isinstance(v, str):
        raise Refusal("bad_value", "%s: amounts are decimal strings" % key)
    return parse_amount_text(v)


def _versions(v: Any, key: str) -> List[int]:
    if not isinstance(v, list) or not v:
        raise Refusal("bad_value", "%s: a non-empty list" % key)
    out = [_int(x, 0, 255, key) for x in v]
    if out != sorted(set(out)):
        raise Refusal("not_increasing", key)
    for x in out:
        if x not in KNOWN_VERSIONS[key]:
            raise Refusal("unknown_version", "%s: %d" % (key, x))
    return out


def merge_entry(values: Dict[str, Any], entry: Dict[str, Any]) -> None:
    """Apply an entry to the values in force (config.md): a key applies until a later entry sets it
    again, except `dynamicFees.addonBytes`, an object that merges name by name and is never replaced
    whole."""
    for k, v in entry.items():
        if k == "dynamicFees.addonBytes":
            values[k] = {**values.get(k, {}), **v}
        else:
            values[k] = v


def _floor_bound(out: Dict[str, Any], inherited: Dict[str, Any]) -> None:
    """The loader bound: ( A + ceil(L / 2) ) * minFee fits u128 (config.md, Loader bounds)."""
    pool = dict(inherited)
    merge_entry(pool, out)
    if "dynamicFees.minFee" not in pool:
        return
    per_entry = 1
    if pool.get("seedbed.timeLocks") is True:
        per_entry = max(pool.get("timeLocks.maxEntries", 1), 1)
    a = max((v * per_entry if k == "timeLockTransfer" else v
             for k, v in pool.get("dynamicFees.addonBytes", {"transfer": 0}).items()), default=0)
    length = pool.get("block.maxTransactionBytes", 32768)
    if (a + (length + 1) // 2) * pool["dynamicFees.minFee"] > U128_MAX:
        raise Refusal("amount_overflow", "the fee floor does not fit u128")


def check_entry(entry: Any, hrp: str = "tice", inherited: Dict[str, Any] = None) -> Dict[str, Any]:
    """Validate one milestone entry; returns it normalised (amounts as integers, donations as
    (address bytes, basis points)). `inherited` are the values in force before the entry (the stall
    thresholds are judged against those in force at the entry)."""
    if not isinstance(entry, dict):
        raise Refusal("bad_json", "a milestone entry is an object")
    for k in entry:
        if k in RENAMED:
            raise Refusal("renamed_key", "%s: use %s" % (k, RENAMED[k]))
        if k not in KEYS:
            raise Refusal("unknown_key", k)
    if "height" not in entry:
        raise Refusal("missing_key", "height")
    out: Dict[str, Any] = {"height": _int(entry["height"], 1, U32, "height")}
    for key in ("block.headerVersions", "transaction.formats"):
        if key in entry:
            out[key] = _versions(entry[key], key)
    if "activeValidators" in entry:
        out["activeValidators"] = _int(entry["activeValidators"], 1, 53, "activeValidators")
    if "blockTime" in entry:
        out["blockTime"] = _int(entry["blockTime"], 1, 3600, "blockTime")
    if "reward.tiers" in entry:
        t = entry["reward.tiers"]
        if not isinstance(t, list) or len(t) != 5:
            raise Refusal("bad_value", "reward.tiers: five amounts")
        out["reward.tiers"] = [_amount(x, "reward.tiers") for x in t]
    if "reward.secondary" in entry:
        out["reward.secondary"] = _amount(entry["reward.secondary"], "reward.secondary")
    if "donations" in entry:
        d = entry["donations"]
        if not isinstance(d, list):
            raise Refusal("bad_value", "donations: a list")
        parsed, total, prev = [], 0, None
        for item in d:
            if not isinstance(item, dict) or set(item) != {"address", "basisPoints"}:
                raise Refusal("bad_value", "donations: {address, basisPoints}")
            if not isinstance(item["address"], str):
                raise Refusal("bad_value", "donations: address text")
            try:
                addr = A.parse_address_text(item["address"], hrp)
            except A.AddressError as exc:
                raise Refusal(exc.code) from None
            bp = _int(item["basisPoints"], 0, U64, "donations.basisPoints")
            if prev is not None:
                if addr == prev:
                    raise Refusal("donations_duplicate")
                if addr < prev:
                    raise Refusal("donations_unsorted")
            prev = addr
            total += bp
            parsed.append((addr, bp))
        if total > 10000:
            raise Refusal("donations_total", str(total))
        if len(parsed) > 255:
            raise Refusal("donations_too_many")
        out["donations"] = parsed
    if "feeBasisPoints" in entry:
        out["feeBasisPoints"] = _int(entry["feeBasisPoints"], 0, 10000, "feeBasisPoints")
    if "dynamicFees.minFee" in entry:
        out["dynamicFees.minFee"] = _amount(entry["dynamicFees.minFee"], "dynamicFees.minFee")
        if out["dynamicFees.minFee"] == 0:
            raise Refusal("bad_value", "dynamicFees.minFee: an amount above 0")
    if "dynamicFees.witnessAllowance" in entry:
        w = entry["dynamicFees.witnessAllowance"]
        if not isinstance(w, dict) or set(w) != {"ml-dsa-65"}:
            raise Refusal("bad_value", 'dynamicFees.witnessAllowance: {"ml-dsa-65": n}')
        out["dynamicFees.witnessAllowance"] = _int(w["ml-dsa-65"], 0, 32768, "witnessAllowance")
    if "dynamicFees.addonBytes" in entry:
        a = entry["dynamicFees.addonBytes"]
        if not isinstance(a, dict):
            raise Refusal("bad_value", "dynamicFees.addonBytes: an object")
        for k in a:
            if k in RENAMED:
                raise Refusal("renamed_key", "%s: use %s" % (k, RENAMED[k]))
            if k not in ADDON_KEYS:
                raise Refusal("unknown_key", "addonBytes." + k)
        out["dynamicFees.addonBytes"] = {k: _int(v, 0, 2 ** 40, k) for k, v in a.items()}
    if "burn.minimumAmount" in entry:
        out["burn.minimumAmount"] = _amount(entry["burn.minimumAmount"], "burn.minimumAmount")
    if "validator.revokeDelay" in entry:
        out["validator.revokeDelay"] = _int(entry["validator.revokeDelay"], 1, U32, "validator.revokeDelay")
    if "vote" in entry:
        v = entry["vote"]
        if not isinstance(v, dict) or set(v) != set(VOTE_KEYS):
            raise Refusal("bad_value", "vote: " + ", ".join(VOTE_KEYS))
        vv = {k: _int(v[k], 0, 65535, k) for k in VOTE_KEYS}
        if vv["minEntries"] > vv["maxEntries"]:
            raise Refusal("bad_value", "vote.minEntries above vote.maxEntries")
        out["vote"] = vv
    for key, lo, hi in (("voteWeight.supplyThresholdBasisPoints", 0, 10000), ("names.listVersion", 1, 65535),
                        ("block.maxTransactions", 1, U32), ("block.maxPayload", 1, U32),
                        ("block.maxTransactionBytes", 1, U32), ("multisig.maxKeys", 2, 5)):
        if key in entry:
            out[key] = _int(entry[key], lo, hi, key)
    # the asset release's switches and parameters: accepted by type here; their ranges, dependencies and the
    # keys each one requires are the rules of that release (config.md)
    for key in FEATURE_KEYS:
        if key in entry:
            if not isinstance(entry[key], bool):
                raise Refusal("bad_value", "%s: a boolean" % key)
            out[key] = entry[key]
    for key in FEATURE_PARAMETERS:
        if key in entry:
            if (isinstance(entry[key], bool) or not isinstance(entry[key], int)
                    or not -(2 ** 63) <= entry[key] <= U64):
                raise Refusal("bad_value", "%s: an integer from -2^63 to 2^64 - 1" % key)
            out[key] = entry[key]
    if "p2p.minimumVersions" in entry:
        v = entry["p2p.minimumVersions"]
        if not isinstance(v, list) or not 1 <= len(v) <= 8:
            raise Refusal("bad_value", "p2p.minimumVersions: one to eight floors")
        for x in v:
            m = isinstance(x, str) and re.fullmatch(r">=(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})", x)
            if not m or any(int(g) > 65535 for g in m.groups()):
                raise Refusal("bad_value", "p2p.minimumVersions: >=MAJOR.MINOR.PATCH")
        out["p2p.minimumVersions"] = list(v)
    if "protocolVersion" in entry:
        out["protocolVersion"] = _int(entry["protocolVersion"], 1, 65535, "protocolVersion")
    # the finality release's three switches, then its parameters, in the order of the key table
    for key in SWITCH_KEYS:
        if key in entry:
            if not isinstance(entry[key], bool):
                raise Refusal("bad_value", "%s: a boolean" % key)
            out[key] = entry[key]
    # the parameters of enforced finality, in the order of the key table; the stall alert below the pause, each
    # threshold the one in force at the entry (its own, else the last earlier entry's, else the default);
    # config.md says so: each threshold is the one in force at the entry.
    for key in FINALITY_PARAMETERS[:3]:
        if key in entry:
            out[key] = _int(entry[key], 1, U32, key)
    stall = ("finality.stallAlertRounds", "finality.stallPauseRounds")
    if any(k in out for k in stall):
        pool = dict(inherited or {})
        merge_entry(pool, out)
        alert, pause = (pool.get(k, FINALITY_DEFAULTS[k]) for k in stall)
        if alert >= pause:
            raise Refusal("bad_value", "finality.stallAlertRounds: below finality.stallPauseRounds")
    for key in FINALITY_PARAMETERS[3:]:
        if key in entry:
            out[key] = _int(entry[key], 1, U32, key)
    return out


def parse_milestones(text: str, hrp: str = "tice") -> List[Dict[str, Any]]:
    """milestones.json: {"milestones": [entry, ...]} with strictly increasing heights from 1."""
    try:
        doc = json.loads(text, object_pairs_hook=_unique_object)
    except ValueError as exc:
        raise Refusal("bad_json", str(exc)) from None
    if not isinstance(doc, dict) or set(doc) != {"milestones"} or not isinstance(doc["milestones"], list) \
            or not doc["milestones"]:
        raise Refusal("bad_json", 'expected {"milestones": [...]}')
    entries: List[Dict[str, Any]] = []
    inherited: Dict[str, Any] = {}
    for raw in doc["milestones"]:
        e = check_entry(raw, hrp, inherited)
        _floor_bound(e, inherited)
        merge_entry(inherited, e)
        entries.append(e)
    if entries[0]["height"] != 1:
        raise Refusal("bad_value", "the first entry is at height 1")
    heights = [e["height"] for e in entries]
    if heights != sorted(set(heights)):
        raise Refusal("not_increasing", "milestone heights")
    _check_slot_rounds(entries)
    _check_fields_from(entries)
    _check_rules_from(entries)
    _check_finality_parameters(entries)
    return entries


def _check_slot_rounds(entries: List[Dict[str, Any]]) -> None:
    """The three file rules of rounds by slot: the switch is one way (rounds_by_slot_reverted), in every file
    the round length is the first entry's activeValidators, 1 when it sets none (active_validators_changed),
    and in every file no entry sets a blockTime other than the first entry's
    (block_time_changed; none at all when the first sets none)."""
    by_slot = False
    for e in entries:
        value = e.get("finality.roundsBySlot")
        if value is True:
            by_slot = True
        elif value is False and by_slot:
            raise Refusal("rounds_by_slot_reverted", "finality.roundsBySlot at height %d" % e["height"])
    seats = entries[0].get("activeValidators", 1)
    for e in entries:
        if "activeValidators" in e and e["activeValidators"] != seats:
            raise Refusal("active_validators_changed", "activeValidators at height %d" % e["height"])
    block_time = entries[0].get("blockTime")
    for e in entries:
        if "blockTime" in e and e["blockTime"] != block_time:
            raise Refusal("block_time_changed", "blockTime at height %d is %d, but the first entry sets %s, which "
                          "holds for the whole chain: take the key out of an entry the chain has not reached; a chain "
                          "that has blocks from this entry on cannot run on this release"
                          % (e["height"], e["blockTime"], "none" if block_time is None else block_time))


def _check_fields_from(entries: List[Dict[str, Any]]) -> None:
    """The three file rules of finality.fieldsFrom, after the rules of rounds by slot and in this order: the
    switch is one way (fields_from_reverted); in a file whose rounds are by slot only the first entry turns it
    on (fields_from_not_at_start); an entry that sets it to true needs finality.roundsBySlot true in force at
    that entry (fields_from_without_slot_rounds). A file that never sets the key to true is judged as before."""
    def refuse(code: str, e: Dict[str, Any]) -> None:
        raise Refusal(code, "finality.fieldsFrom at height %d" % e["height"])
    on = False
    for e in entries:
        value = e.get("finality.fieldsFrom")
        if value is True:
            on = True
        elif value is False and on:
            refuse("fields_from_reverted", e)
    by_slot = any(e.get("finality.roundsBySlot") is True for e in entries)
    turned_on = [i for i, e in enumerate(entries) if e.get("finality.fieldsFrom") is True]
    if by_slot and turned_on and turned_on[0] > 0:
        refuse("fields_from_not_at_start", entries[turned_on[0]])
    slot_rounds = False
    for e in entries:
        if "finality.roundsBySlot" in e:
            slot_rounds = e["finality.roundsBySlot"] is True
        if e.get("finality.fieldsFrom") is True and not slot_rounds:
            refuse("fields_from_without_slot_rounds", e)


def _check_rules_from(entries: List[Dict[str, Any]]) -> None:
    """The three file rules of finality.rulesFrom, after the rules of finality.fieldsFrom and in this order:
    the switch is one way (rules_from_reverted); in a file whose finality fields are lifted only the first
    entry turns it on (rules_from_not_at_start); an entry that sets it to true needs finality.fieldsFrom true
    in force at that entry (rules_from_without_fields_from). A file that never sets the key to true is judged
    as before."""
    def refuse(code: str, e: Dict[str, Any]) -> None:
        raise Refusal(code, "finality.rulesFrom at height %d" % e["height"])
    on = False
    for e in entries:
        value = e.get("finality.rulesFrom")
        if value is True:
            on = True
        elif value is False and on:
            refuse("rules_from_reverted", e)
    lifted = any(e.get("finality.fieldsFrom") is True for e in entries)
    turned_on = [i for i, e in enumerate(entries) if e.get("finality.rulesFrom") is True]
    if lifted and turned_on and turned_on[0] > 0:
        refuse("rules_from_not_at_start", entries[turned_on[0]])
    fields = False
    for e in entries:
        if "finality.fieldsFrom" in e:
            fields = e["finality.fieldsFrom"] is True
        if e.get("finality.rulesFrom") is True and not fields:
            refuse("rules_from_without_fields_from", e)


def _check_finality_parameters(entries: List[Dict[str, Any]]) -> None:
    """Only one coordinated election milestone can override finality parameters."""
    def first_key(e: Dict[str, Any]):
        return next((k for k in FINALITY_PARAMETERS if k in e), None)

    first = entries[0]
    enforced = first.get("finality.rulesFrom") is True
    activated = INACTIVITY in first
    for e in entries[1:]:
        key = first_key(e)
        if key is None:
            continue
        settings = {k: v for k, v in e.items() if k not in NETWORK_SCOPE and k != "height"}
        if activated or settings != ELECTION:
            raise Refusal("finality_parameter_not_at_start", "%s at height %d" % (key, e["height"]))
        if not enforced:
            raise Refusal("finality_parameter_without_rules", "%s at height %d" % (key, e["height"]))
        activated = True
    key = first_key(first)
    if key is not None and not enforced:
        raise Refusal("finality_parameter_without_rules", "%s at height %d" % (key, first["height"]))
    if INACTIVITY in first and any(first.get(k) != v for k, v in ELECTION.items()):
        raise Refusal("bad_value", "finality.inactivityRounds: expected the complete election milestone")


def finality_parameters(entries: List[Dict[str, Any]], opened: int = 1) -> Dict[str, int]:
    """Merged parameters at the actual opening height, or genesis when omitted."""
    params = dict(FINALITY_DEFAULTS)
    for entry in entries:
        if entry["height"] > opened:
            break
        params.update((key, entry[key]) for key in FINALITY_PARAMETERS if key in entry)
    return params


def canonical(raw_entry: Dict[str, Any], hrp: str = "tice") -> bytes:
    """The canonical JSON of a validated entry as written in the file (config.md, Fingerprint)."""
    doc = json.loads(json.dumps(raw_entry))
    for k in NETWORK_SCOPE:
        doc.pop(k, None)
    if "donations" in doc:
        for d in doc["donations"]:
            d["address"] = A.parse_address_text(d["address"], hrp).hex()
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def fingerprint(raw_entry: Dict[str, Any], hrp: str = "tice") -> bytes:
    check_entry(raw_entry, hrp)
    return tags.th(tags.MILESTONE_ENTRY, canonical(raw_entry, hrp))


# ---- network.json ----------------------------------------------------------------------------------------

_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def epoch_seconds(text: str):
    """Seconds since 1970-01-01T00:00:00Z of `YYYY-MM-DDTHH:MM:SSZ`, or None when the text is not
    one, is not a real calendar time, or lies outside 0 to 2^32 - 1."""
    m = re.fullmatch(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z", text)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(x) for x in m.groups())
    leap = lambda y: y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)  # noqa: E731
    if not 1 <= month <= 12 or year < 1970:
        return None
    dim = _DAYS[month - 1] + (1 if month == 2 and leap(year) else 0)
    if not (1 <= day <= dim and hour < 24 and minute < 60 and second < 60):
        return None
    days = sum(366 if leap(y) else 365 for y in range(1970, year))
    days += sum(_DAYS[i] + (1 if i == 1 and leap(year) else 0) for i in range(month - 1)) + day - 1
    value = days * 86400 + hour * 3600 + minute * 60 + second
    return value if value <= U32 else None


def parse_network(text: str) -> Dict[str, Any]:
    try:
        doc = json.loads(text, object_pairs_hook=_unique_object)
    except ValueError as exc:
        raise Refusal("bad_json", str(exc)) from None
    if not isinstance(doc, dict):
        raise Refusal("bad_json", "an object")
    for k in doc:
        if k in RENAMED:
            raise Refusal("renamed_key", "%s: use %s" % (k, RENAMED[k]))
        if k in NETWORK_OLD:
            raise Refusal("renamed_key", "%s: (removed: there is no network byte)" % k)
        if k not in NETWORK_KEYS:
            raise Refusal("unknown_key", k)
    for k in ("name", "chainId", "hrp", "epoch"):
        if k not in doc:
            raise Refusal("missing_key", k)
    out: Dict[str, Any] = {}
    if not isinstance(doc["name"], str) or not re.fullmatch(r"[a-z0-9-]{1,64}", doc["name"]):
        raise Refusal("bad_value", "name")
    out["name"] = doc["name"]
    out["chainId"] = _int(doc["chainId"], 1, 2 ** 64 - 1, "chainId")
    if doc["hrp"] not in ("ice", "tice"):
        raise Refusal("bad_value", "hrp")
    out["hrp"] = doc["hrp"]
    gh = doc.get("genesisHash")
    if gh is not None and not (isinstance(gh, str) and re.fullmatch(r"[0-9a-f]{64}", gh)):
        raise Refusal("bad_value", "genesisHash")
    out["genesisHash"] = gh
    if not isinstance(doc["epoch"], str) or epoch_seconds(doc["epoch"]) is None:
        raise Refusal("bad_value", "epoch")
    out["epoch"] = doc["epoch"]
    if "token" in doc:
        token = doc["token"]
        if (not isinstance(token, dict) or set(token) != {"symbol", "decimals"}
                or token["symbol"] != "ROOT" or isinstance(token["decimals"], bool)
                or not isinstance(token["decimals"], int) or token["decimals"] != 18):
            raise Refusal("bad_value", "token")
        out["token"] = {"symbol": "ROOT", "decimals": 18}
    if "slip44" in doc:
        out["slip44"] = _int(doc["slip44"], 0, 2 ** 31 - 1, "slip44")
    if "ports" in doc:
        p = doc["ports"]
        if not isinstance(p, dict) or set(p) != {"p2p", "api", "indexer"}:
            raise Refusal("bad_value", "ports: p2p, api, indexer")
        out["ports"] = {k: _int(p[k], 1, 65535, "ports." + k) for k in ("p2p", "api", "indexer")}
    return out
