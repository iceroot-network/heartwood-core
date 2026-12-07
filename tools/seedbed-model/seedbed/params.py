"""The network parameters the asset rules read, as the milestone files give them at a height.

Defaults are the development-network values with the base rate of docs/spec/fees.md. The surcharges are
written in ROOT and converted to `addonBytes` exactly (a quotient that is not whole fails).
"""

from dataclasses import dataclass, field

ROOT_UNIT = 10 ** 18

# type name -> (group, type, addon-bytes key, fee units rule)
OPS = {
    "asset_create": (3, 0, "assetCreate"),
    "asset_metadata_update": (3, 1, "assetMetadataUpdate"),
    "authority_propose": (3, 2, "authorityPropose"),
    "authority_accept": (3, 3, "authorityAccept"),
    "authority_cancel": (3, 4, "authorityCancel"),
    "authority_renounce": (3, 5, "authorityRenounce"),
    "time_lock_transfer": (3, 6, "timeLockTransfer"),
    "time_lock_claim": (3, 7, "timeLockClaim"),
    "htlc_lock": (3, 8, "htlcLock"),
    "htlc_claim": (3, 9, "htlcClaim"),
    "htlc_refund": (3, 10, "htlcRefund"),
    "swap": (3, 11, "swap"),
    "asset_exit": (3, 12, "assetExit"),
}
# Operations of the base chain that the asset layer touches.
TRANSFER = (1, 6)
BURN = (2, 0)
TYPE_BY_PAIR = {(g, t): n for n, (g, t, _) in OPS.items()}
FEATURE_OF = {
    "asset_create": "assets", "asset_metadata_update": "assets", "authority_propose": "assets",
    "authority_accept": "assets", "authority_cancel": "assets", "authority_renounce": "assets",
    "time_lock_transfer": "timeLocks", "time_lock_claim": "timeLocks",
    "htlc_lock": "htlc", "htlc_claim": "htlc", "htlc_refund": "htlc", "swap": "swaps",
    "asset_exit": "assets",
}
# During a finality pause only these kinds of the asset layer are admitted.
PAUSE_ADMITTED = ("htlc_claim", "htlc_refund")

# Surcharges in ROOT (whole ROOT, per fee unit of the operation) for devnets and the early testnet.
SURCHARGE_ROOT = {
    "assetCreate": 75, "assetMetadataUpdate": 1, "authorityPropose": 1, "authorityAccept": 1,
    "authorityCancel": 1, "authorityRenounce": 1, "timeLockTransfer": 1, "timeLockClaim": 0,
    "htlcLock": 1, "htlcClaim": 0, "htlcRefund": 0, "swap": 0, "assetExit": 0,
}
# addonBytes of the base operations at the provisional base rate (docs/spec/fees.md).
BASE_ADDON = {(1, 6): 85, (2, 0): 0}


def addon_bytes(surcharge_root, min_fee):
    """A surcharge in ROOT as an exact `addonBytes` at the base rate `min_fee`; a fraction fails."""
    q, r = divmod(surcharge_root * ROOT_UNIT, min_fee)
    if r:
        raise ValueError("surcharge is not a whole number of bytes at this base rate")
    return q


@dataclass
class Params:
    chain_id: int = 27668
    genesis_hash: bytes = bytes(range(32))
    min_fee: int = 31_250_000_000_000          # 3.125 x 10^13 base units per fee unit
    witness_allowance: int = 3000
    fee_basis_points: int = 9000
    max_tx_bytes: int = 32768
    max_witness_entries: int = 5
    block_time: int = 8
    features: dict = field(default_factory=lambda: {"assets": True, "timeLocks": True, "htlc": True, "swaps": True})
    max_entries: int = 256
    min_entry_whole_units: int = 1
    min_lock_blocks: int = 10
    burn_minimum: int = 20_000_000_000_000_000
    addon: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.addon:
            self.addon = {k: addon_bytes(v, self.min_fee) for k, v in SURCHARGE_ROOT.items()}

    def active(self, name):
        return bool(self.features.get(FEATURE_OF[name]))

    def min_entry_base_units(self, decimals):
        """minEntryWholeUnits x 10^decimals, computed once per decimals value at load."""
        return self.min_entry_whole_units * 10 ** decimals
