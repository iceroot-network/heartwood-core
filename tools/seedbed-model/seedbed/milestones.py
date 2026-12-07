"""The milestone keys of the asset layer and the loader's floors (docs/spec/assets.md, "Milestone keys").

`load(identity_chain_id, entries)` takes the entries of a milestone file as a list of
`{"height": h, "set": {key: value, ...}}` in file order, checks the rules of the asset layer's keys and returns
the `Params` values of the entries at or below a height through `params_at` (the block at which an entry takes
effect is the round schedule's: `rounds.py`). It models only the keys of the asset
layer and the ten names of `dynamicFees.addonBytes` that docs/spec/config.md lists; the other keys of a milestone
file are the loader's of docs/spec/config.md.
"""

from .base import Refusal
from .params import OPS, SURCHARGE_ROOT, Params, addon_bytes

PUBLIC_CHAIN_IDS = (7668, 17668)      # mainnet and the public test network
FEATURE_KEYS = ("seedbed.assets", "seedbed.timeLocks", "seedbed.htlc", "seedbed.swaps")
PARAM_KEYS = {"seedbed.timeLocks": ("timeLocks.maxEntries", "timeLocks.minEntryWholeUnits"),
              "seedbed.htlc": ("htlc.minLockBlocks",)}
ADDON_PREFIX = "dynamicFees.addonBytes."
ADDON_KEYS = tuple(ADDON_PREFIX + v[2] for v in OPS.values())
# The ten names of the same object that docs/spec/config.md lists (PROVISIONAL (ID format: config.md)): a file may set them, and
# the loader examines them with config.md's table, before this layer's keys. This model only checks their range.
CONFIG_ADDON_NAMES = ("transfer", "secondKeyRegister", "keyRotate", "multiSignature", "vote", "validatorUpdate",
                      "validatorRegistration", "nameRegister", "nameClaim", "shareDeclare")
CONFIG_ADDON_KEYS = tuple(ADDON_PREFIX + n for n in CONFIG_ADDON_NAMES)
ADDON_MAX = 2 ** 40
PUBLIC_MIN_LOCK = 900


# A hash lock reads the enforced finalized height (assets.md section 10): `seedbed.htlc` needs `finality.rulesFrom` true in force
# (rule 2), beside the escrow of the time locks. `config.md` lets only the file's first entry turn `finality.rulesFrom` on.
RULES_FROM = "finality.rulesFrom"
FEATURE_NEEDS = {"seedbed.timeLocks": ("seedbed.assets",), "seedbed.htlc": ("seedbed.timeLocks", RULES_FROM), "seedbed.swaps": ("seedbed.assets",)}
# The finality keys of a first entry that enforces finality (config.md: rounds by slot, the lift, enforcement), as a network
# that runs hash locks writes them.
ENFORCING = {"finality.roundsBySlot": True, "finality.fieldsFrom": True, RULES_FROM: True}
_ADDON = {name: ADDON_PREFIX + v[2] for name, v in OPS.items()}
FEATURE_REQUIRES = {
    "seedbed.assets": [_ADDON[n] for n in ("asset_create", "asset_metadata_update", "authority_propose", "authority_accept",
                                           "authority_cancel", "authority_renounce", "asset_exit")],
    "seedbed.timeLocks": ["timeLocks.maxEntries", "timeLocks.minEntryWholeUnits", _ADDON["time_lock_transfer"], _ADDON["time_lock_claim"]],
    "seedbed.htlc": ["htlc.minLockBlocks", _ADDON["htlc_lock"], _ADDON["htlc_claim"], _ADDON["htlc_refund"]],
    "seedbed.swaps": [_ADDON["swap"]],
}
PARAM_KEYS_ORDER = ("timeLocks.maxEntries", "timeLocks.minEntryWholeUnits", "htlc.minLockBlocks")
# The keys of this layer in the order of config.md's key table: the object `dynamicFees.addonBytes` (the ten names and the
# thirteen), then the four switches, then the three parameters.
VALUE_ORDER = CONFIG_ADDON_KEYS + ADDON_KEYS + FEATURE_KEYS + PARAM_KEYS_ORDER
NAMESPACES = ("seedbed.", "timeLocks.", "htlc.")
INT64_MIN, UINT64_MAX = -2 ** 63, 2 ** 64 - 1


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _config_check(key, value):
    """`config.md`'s judgement of the type and the range of a key of this layer (`bad_value`)."""
    if key in FEATURE_KEYS:
        if not isinstance(value, bool):
            raise Refusal("bad_value", key)
    elif key in PARAM_KEYS_ORDER:                              # integers in the range a 64-bit signed or unsigned reader holds
        if not _is_int(value) or not INT64_MIN <= value <= UINT64_MAX:
            raise Refusal("bad_value", key)
    elif not _is_int(value) or not 0 <= value <= ADDON_MAX:    # an addonBytes name, of config.md or of this layer
        raise Refusal("bad_value", key)


def _layer_check(chain_id, kv):
    """This layer's value rules of one entry: rule 1 for each switch, in the order of FEATURE_KEYS, then the ranges of
    rules 6 and 5 in the order of the parameters."""
    for key in FEATURE_KEYS:
        if key in kv and kv[key] is not True:
            raise Refusal("feature_switched_off", key)
    if "timeLocks.maxEntries" in kv and not 1 <= kv["timeLocks.maxEntries"] <= 256:
        raise Refusal("max_entries_out_of_range")
    if "timeLocks.minEntryWholeUnits" in kv and not 1 <= kv["timeLocks.minEntryWholeUnits"] <= 2 ** 64 - 1:
        raise Refusal("min_entry_out_of_range")
    if "htlc.minLockBlocks" in kv:
        value = kv["htlc.minLockBlocks"]
        if value > 2 ** 32 - 1:
            raise Refusal("bad_value", "htlc.minLockBlocks is a u32")
        if value < 1 or (chain_id in PUBLIC_CHAIN_IDS and value < PUBLIC_MIN_LOCK):
            raise Refusal("min_lock_blocks_too_low")


def check(chain_id, entries):
    """The loader's checks of the asset layer's keys (docs/spec/assets.md, section 7, "Order of the checks"), then the
    bound on the fee floor (`floor_bound`):
    (a) for each entry in file order, `config.md`'s checks first: a key of this layer's namespaces that no table names
        (`unknown_key`, in file order), the height is 1 to 2^32 - 1 (`bad_value`), then the values in the order of its key
        table: the names inside `dynamicFees.addonBytes` (an unknown name `unknown_key`, in file order, before any value, as
        the identity reference reads the object; then each value, a value that is not an integer from 0 to 2^40 `bad_value`;
        the legal names are the ten of config.md and the thirteen of this layer), the
        four switches (a boolean), the three parameters (an integer from -2^63 to 2^64 - 1). Then `config.md`'s bound on the
        fee floor for the values in force from the entry (`floor_bound`, where `config.md`'s loader makes it, entry by entry),
        and then this layer's value rules of the same entry (`_layer_check`);
    (b) after all entries: the first entry is at height 1 (`bad_value`), heights strictly increase (`not_increasing`);
        config.md's rules of the finality keys are not modelled (the model's files carry those keys only as `ENFORCING`, in
        the first entry, where config.md accepts them);
    (c) entry by entry on the effective values (an omitted key keeps its inherited value): a parameter set before its
        feature is true (`key_before_feature`); for each feature that becomes true in the entry, in the order of
        FEATURE_KEYS: its dependencies are true (`feature_dependency`; for `seedbed.htlc` also `finality.rulesFrom`) and
        its required keys are effective (`feature_missing_key`).
    Returns None for an accepted file or raises the first Refusal."""
    for index, e in enumerate(entries):
        h, kv = e["height"], e["set"]
        for key in kv:
            if key.startswith(NAMESPACES) and key not in FEATURE_KEYS and key not in PARAM_KEYS_ORDER:
                raise Refusal("unknown_key", key)
        if not _is_int(h) or not 1 <= h <= 2 ** 32 - 1:
            raise Refusal("bad_value", "height")
        for key in kv:                                        # the object `dynamicFees.addonBytes`: its names in file order,
            if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:
                raise Refusal("unknown_key", key)             # then the value of each name
        for key in kv:
            if key.startswith(ADDON_PREFIX):
                _config_check(key, kv[key])
        for key in FEATURE_KEYS + PARAM_KEYS_ORDER:
            if key in kv:
                _config_check(key, kv[key])
        floor_bound(entries[:index + 1])                      # the earlier entries passed it: this checks the entry's values
        _layer_check(chain_id, kv)
    if entries and entries[0]["height"] != 1:
        raise Refusal("bad_value", "the first entry is at height 1")
    for prev, cur in zip(entries, entries[1:]):
        if cur["height"] <= prev["height"]:
            raise Refusal("not_increasing")
    eff = {}
    for e in entries:
        kv = e["set"]
        before = {f: eff.get(f) is True for f in FEATURE_KEYS}
        eff.update({k: v for k, v in kv.items() if k in VALUE_ORDER or k == RULES_FROM})
        for key in PARAM_KEYS_ORDER:
            if key in kv:
                for feature, params in PARAM_KEYS.items():
                    if key in params and eff.get(feature) is not True:
                        raise Refusal("key_before_feature", key)
        for f in FEATURE_KEYS:
            if eff.get(f) is True and not before[f]:
                for need in FEATURE_NEEDS.get(f, ()):
                    if eff.get(need) is not True:
                        raise Refusal("feature_dependency", f)
                for req in FEATURE_REQUIRES[f]:
                    if req not in eff:
                        raise Refusal("feature_missing_key", req)
    return None


def floor_bound(entries):
    """The loader's bound on the fee floor (docs/spec/config.md, "Loader bounds") with the fee units of a time-locked
    transfer: for the values in force from an entry, `(A + ceil(L / 2)) x minFee` must fit u128, where `A` is the largest
    surcharge of any operation in `addonBytes` (the time-locked transfer's multiplied by `timeLocks.maxEntries`, since
    it pays its surcharge for every entry) and `L` is `block.maxTransactionBytes`. `check` makes it for each entry right
    after `config.md`'s checks of the entry, before this layer's value rules of the entry (assets.md section 7, rule 8 and
    (a)), so it may read a `timeLocks.maxEntries` that rule 6 refuses afterwards: as `config.md`'s loader does, a value
    below 1 counts the surcharge once. The two inputs that belong to
    `config.md` are `dynamicFees.minFee` (a decimal string) and `block.maxTransactionBytes`, read from the entries when
    they are given; the check is made only once a `minFee` is in force, and an entry that sets none of the three keys is
    checked with the values it inherits. A `block.maxTransactionBytes` that no entry sets is read as 32,768, the value of every
    network of this release (the specification states no other default); a `minFee` that is not a whole amount is left to
    `config.md`. Raises `amount_overflow`."""
    eff = {}
    for e in entries:
        eff.update(e["set"])
        value = floor_value(eff)
        if value is not None and value > 2 ** 128 - 1:
            raise Refusal("amount_overflow", "the fee floor overflows u128")


def floor_value(eff):
    """`(A + ceil(L / 2)) x minFee` for the values `eff` in force at an entry, as `floor_bound` reads them; None where the
    bound is not checked (no `minFee` in force, or a `minFee` or a block limit that is `config.md`'s to refuse)."""
    if "dynamicFees.minFee" not in eff:                        # config.md: the check is made only once a minFee is in force
        return None
    min_fee, limit = eff["dynamicFees.minFee"], eff.get("block.maxTransactionBytes", Params().max_tx_bytes)
    if isinstance(min_fee, str):
        if not (min_fee.isascii() and min_fee.isdigit()):
            return None
        min_fee = int(min_fee)
    if not (_is_int(min_fee) and _is_int(limit)):
        return None
    units = max(eff.get("timeLocks.maxEntries", 1), 1) if eff.get("seedbed.timeLocks") is True and _is_int(eff.get("timeLocks.maxEntries", 1)) else 1
    largest = max([v for k, v in eff.items() if k.startswith(ADDON_PREFIX) and _is_int(v) and k != ADDON_PREFIX + "timeLockTransfer"] + [0])
    tlt = eff.get(ADDON_PREFIX + "timeLockTransfer", 0)
    if _is_int(tlt):
        largest = max(largest, tlt * units)
    return (largest + -(-limit // 2)) * min_fee


def params_at(height, chain_id, entries):
    """The Params of the entries at or below `height` after `check` accepted the file: a selection by height alone, which is the
    block's answer wherever the entry's height opens a round (the first entry at height 1 always does). At which block an entry
    at a height inside a round takes effect is `rounds.Schedule`'s to say. A parameter has no default: `timeLocks.maxEntries`,
    `timeLocks.minEntryWholeUnits` and `htlc.minLockBlocks` that no entry in force sets are `None` (written as absent), and an unset
    surcharge is 0."""
    return params_of(chain_id, [e for e in entries if e["height"] <= height])


def params_of(chain_id, in_force):
    """The Params that the entries `in_force` give, in file order (a later entry replaces a value of an earlier one)."""
    p = Params(chain_id=chain_id, features={"assets": False, "timeLocks": False, "htlc": False, "swaps": False})
    p.max_entries = p.min_entry_whole_units = p.min_lock_blocks = None
    p.addon = {k: 0 for k in SURCHARGE_ROOT}
    for e in in_force:
        for key, value in e["set"].items():
            if key in FEATURE_KEYS:
                p.features[key.split(".", 1)[1]] = True
            elif key == "timeLocks.maxEntries":
                p.max_entries = value
            elif key == "timeLocks.minEntryWholeUnits":
                p.min_entry_whole_units = value
            elif key == "htlc.minLockBlocks":
                p.min_lock_blocks = value
            elif key in ADDON_KEYS:                          # config.md's ten names are not parameters of this layer
                p.addon[key[len(ADDON_PREFIX):]] = value
    return p


def devnet_entry(height, features, min_lock_blocks=10, min_fee=Params().min_fee):
    """A milestone entry as the devnet generator writes it for the asset layer (first entry at height 1)."""
    # the surcharges are converted to exact `addonBytes`; a quotient that is not whole fails generation
    kv = {"seedbed." + f: True for f in features}
    if "timeLocks" in features:
        kv["timeLocks.maxEntries"] = 256
        kv["timeLocks.minEntryWholeUnits"] = 1
    if "htlc" in features:
        kv["htlc.minLockBlocks"] = min_lock_blocks
    for name, (_, _, key) in OPS.items():
        from .params import FEATURE_OF
        if FEATURE_OF[name] in features:
            kv[ADDON_PREFIX + key] = addon_bytes(SURCHARGE_ROOT[key], min_fee)
    return {"height": height, "set": kv}


# ---- the file form: a milestone file as a node reads it (docs/spec/config.md, milestones.json) ----------------------------

# The keys of a first entry that this model computes with, and where its `Params` hold them: a file whose value differs
# from the model's would give other fees than a record states, so `from_file` refuses it.
FILE_VALUES = (
    ("dynamicFees.minFee", lambda p: str(p.min_fee)),
    ("dynamicFees.witnessAllowance", lambda p: {"ml-dsa-65": p.witness_allowance}),
    ("feeBasisPoints", lambda p: p.fee_basis_points),
    ("block.maxTransactionBytes", lambda p: p.max_tx_bytes),
    ("multisig.maxKeys", lambda p: p.max_witness_entries),
    ("burn.minimumAmount", lambda p: str(p.burn_minimum)),
)
ADDON_OBJECT = ADDON_PREFIX[:-1]
BASE_TRANSFER_ADDON = 85                     # `addonBytes.transfer` of the base layer (params.BASE_ADDON)


def first_entry(seats):
    """The first entry of a complete milestone file: every key a node needs before it starts (config.md), with the values the
    development generator writes, `seats` validators and the three finality switches of a network that enforces finality.
    It names no donation recipient."""
    p = Params()
    return {
        "height": 1,
        "block.headerVersions": [1],
        "transaction.formats": [1],
        "activeValidators": seats,
        "blockTime": p.block_time,
        "reward.tiers": ["1800000000000000000", "1900000000000000000", "2000000000000000000", "2100000000000000000",
                         "2200000000000000000"],
        "reward.secondary": "1800000000000000000",
        "feeBasisPoints": p.fee_basis_points,
        "dynamicFees.minFee": str(p.min_fee),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": p.witness_allowance},
        ADDON_OBJECT: {"transfer": BASE_TRANSFER_ADDON, "secondKeyRegister": 99, "keyRotate": 99, "multiSignature": 16, "vote": 98,
                       "validatorUpdate": 0, "validatorRegistration": 8_000_000, "nameRegister": 4_000_000,
                       "nameClaim": 4_000_000, "shareDeclare": 800_000},
        "burn.minimumAmount": str(p.burn_minimum),
        "validator.revokeDelay": 106,
        "vote": {"minEntries": 20, "maxEntries": 53, "maxBasisPointsPerValidator": 500, "maxContentBytes": 1280},
        "voteWeight.supplyThresholdBasisPoints": 500,
        "names.listVersion": 1,
        "block.maxTransactions": 150,
        "block.maxPayload": 4_194_304,
        "block.maxTransactionBytes": p.max_tx_bytes,
        "multisig.maxKeys": p.max_witness_entries,
        "protocolVersion": 1,
        **ENFORCING,
    }


def file_entry(entry):
    """An entry `{"height", "set"}` of this model in the form of a file: the keys beside the height, and the surcharges as
    names of the one object `dynamicFees.addonBytes`."""
    out, names = {"height": entry["height"]}, {}
    for key, value in entry["set"].items():
        if key.startswith(ADDON_PREFIX):
            names[key[len(ADDON_PREFIX):]] = value
        else:
            out[key] = value
    if names:
        out[ADDON_OBJECT] = names
    return out


def from_file(file):
    """Read a milestone file `{"milestones": [entry, ...]}` as a replay needs it: the validator count and the kind of
    rounds, which are the first entry's (`activeValidators`, `finality.roundsBySlot`), and the entries in this model's form
    (`{"height", "set"}`, the surcharges as flat keys). The model replays a file only where it can state the answer of a
    node that loads the same text: the first entry must name its validator count and set `finality.roundsBySlot` to true, and
    hold the values this model computes fees with. Raises ValueError otherwise."""
    if not isinstance(file, dict) or set(file) != {"milestones"} or not isinstance(file["milestones"], list) or not file["milestones"]:
        raise ValueError("a milestone file is an object with the one member `milestones`, a list of entries")
    entries = []
    for e in file["milestones"]:
        if not isinstance(e, dict) or "height" not in e or "set" in e:
            raise ValueError("an entry of a milestone file is an object of `height` and keys")
        kv = {}
        for key, value in e.items():
            if key == "height":
                continue
            if key == ADDON_OBJECT:
                if not isinstance(value, dict):
                    raise ValueError("dynamicFees.addonBytes is one object")
                kv.update({ADDON_PREFIX + name: v for name, v in value.items()})
            elif key.startswith(ADDON_PREFIX):
                raise ValueError("a surcharge is a name of the object dynamicFees.addonBytes, not a key of its own")
            else:
                kv[key] = value
        entries.append({"height": e["height"], "set": kv})
    first = entries[0]["set"]
    seats = first.get("activeValidators")
    if not _is_int(seats) or not 1 <= seats <= 53:
        raise ValueError("the first entry names activeValidators, 1 to 53")
    if first.get("finality.roundsBySlot") is not True:
        raise ValueError("the first entry sets finality.roundsBySlot to true")
    p = Params()
    for key, want in FILE_VALUES:
        if first.get(key) != want(p):
            raise ValueError(f"the first entry's {key} is not the value this model computes with")
    if first.get(ADDON_PREFIX + "transfer") != BASE_TRANSFER_ADDON:
        raise ValueError("the first entry's surcharge of a transfer is not the value this model computes with")
    for e in entries[1:]:
        if "activeValidators" in e["set"] or "blockTime" in e["set"] or "finality.roundsBySlot" in e["set"]:
            raise ValueError("a later entry changes the validator count, the block time or the kind of rounds")
    return seats, "slot", entries
