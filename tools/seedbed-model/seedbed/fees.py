"""The fee floor with fee units (docs/spec/assets.md, "Fees"; the base formula is in docs/spec/fees.md).

    floor = ( addonBytes[type] x units + ceil( max( len(T) - witnessAllowance x w, 0 ) / 2 ) ) x minFee

All sums and products are checked in 128 bits; an overflow is `amount_overflow`.
"""

from .base import U128, Refusal
from .codec import KIND_PAIRS, signature_count
from .params import BASE_ADDON, OPS


def units_of(tx):
    """The number of entries of a time-locked transfer, 1 for every other operation."""
    return len(tx.body["entries"]) if tx.kind == "time_lock_transfer" else 1


def addon_of(tx, params):
    if tx.kind in OPS:
        return params.addon[OPS[tx.kind][2]]
    return BASE_ADDON[KIND_PAIRS[tx.kind]]


def checked(x):
    if x > U128:
        raise Refusal("amount_overflow")
    return x


def size_term(length, w, allowance):
    return -(-max(length - allowance * w, 0) // 2)


def fee_floor_parts(kind, addon, units, length, w, params):
    """The floor from its parts, for tests and vectors that name no transaction."""
    surcharge_units = checked(addon * units)
    total_units = checked(surcharge_units + size_term(length, w, params.witness_allowance))
    return total_units, checked(total_units * params.min_fee)


def fee_floor(tx, params):
    """Returns (fee units, floor in base units). A ROOT burn pays no fee."""
    if tx.kind == "burn" and tx.body["asset"] == bytes(32):
        return 0, 0
    length = len(tx.encode(validate=False))
    return fee_floor_parts(tx.kind, addon_of(tx, params), units_of(tx), length, signature_count(tx), params)


def burned_part(fee, params):
    """floor(fee x feeBasisPoints / 10,000), with a product wider than 128 bits."""
    return fee * params.fee_basis_points // 10_000
