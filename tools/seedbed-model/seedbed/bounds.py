"""The audit of the decode bounds: every limit the decoder enforces on a length, a count or a number has, among the
stored vector records, one record at the bound that is accepted and one record one step to each side of it, accepted
on the inside and refused with the bound's code on the outside.

One bound is held another way: the transaction length limit. No accepted transaction of this layer is as long as the limit
or one byte shorter (the longest is `LONGEST_TX`, the next shape is `NEXT_TX`), so the list states that these two records
cannot exist and asks for the longest accepted transaction and for the refusal one byte above the limit, which pins the
bound from above. The audit prints the reason for it on every run.

Some bounds lie between two refusals: the range a 64-bit reader holds, for the three parameters of the milestone loader.
A value at such a bound or inside it is still outside the layer's own range of the parameter and is refused by that range
with its code; a value outside is refused before, by the table of types (`bad_value`). The list names both codes, and the
three records asked for are all refusals: at the bound and one step inside with the range's code, one step outside with
`bad_value`. For `htlc.minLockBlocks` above its range the two codes are the same word, `bad_value`: the records pin the answer
on both sides of 2^64 - 1, and which check gives it is stated in the list and held by the unit tests.

A bound may be declared open (`Bound.open`, with the reason): a bound of the list whose records do not exist yet. While it
lacks a record it is printed as OPEN with its reason, it is counted in the line `open: N`, and the command ends with status
3: not 0, which is kept for a list with every bound covered, and not 1, which says that a bound nobody declared open lacks
a record. A unit test holds the exact set of open bounds, so a new one fails the tests.

    python3 -B -m seedbed bounds-audit [--loose] [DIR]   one line per bound with both readings; status 0 when every bound is
                                                         covered, 3 when the only gaps are bounds declared open, 1 otherwise
    python3 -B -m seedbed bounds-audit --list            the declared bounds: where each value lives and where it is stated

Two readings are printed for every bound. The strict reading is the sentence above: the value at the bound and the
value one step to each side. The loose reading asks less: any accepted value inside the bound, and any refusal with
the bound's code outside it, however far (no refusal where no value outside can be written). The exit status follows
the strict reading; with `--loose` it follows the loose one. A bound covered under the strict reading is covered
under the loose one.

`BOUNDS` is the one list. A bound's value is read from the model's constant where the model names one; where the
decoder compares with a literal, the entry repeats it and names the function (the unit tests hold every entry
against the decoder). A row of the field table of docs/spec/assets.md that neither a bound nor `FIELD_ROWS` accounts
for is printed as MISSING IN THE MODEL.

The audit reads the inputs of the records. It walks the bytes of a `body.decode` or `tx.decode` record, the values of
a `field.*` record, and the bytes that the transaction description of an `apply` or `replay` record encodes to, in
decoding order, and notes each bounded quantity. A record that is accepted counts for every bound whose value, or
whose accepted neighbour, it holds. A record that is refused counts for one bound only: that of the first quantity
outside its range, when that quantity is one step outside and the refusal is the bound's code. The stored outcome of
every stateless record used is compared with the model's answer for the same input (`vectors --check` compares the
stateful ones). A record made under other network parameters than this release's is not read. `coverage.json` is
read last and only compared: a bound whose operations and refusal the map lists as shown, and that lacks a record
here, is printed as a DISAGREEMENT.

The ranges of the milestone loader (section 7 of the specification) are read from the `milestone.check` records: the
values of every entry of the file, in the order the loader judges them: each parameter against the range of a 64-bit reader,
the value of the fee floor for the values in force from the entry (rule 8: `milestones.floor_value`, the number that
`milestones.floor_bound` compares with 2^128 - 1), then the layer's own ranges. The limits of the offer file (section 6) are
read from the `offer.file_parse` records, in the order the reader takes the fields, and the limit of an amount written
as text from those and from the `field.amount_text` records.

Not in the list: identifiers (format, type pair, signature scheme), fields of a fixed width (a short one is
`truncated`), the limits of a state rule (section 11 of the specification), the address text of `primitives.md`,
the documents of a metadata URI and of an asset list.
"""

import json
import os
import pathlib
from dataclasses import dataclass, field as dc_field

from . import base, codec, fields, milestones, offerfile
from .base import PUBLIC_KEY_LEN, ROOT_ASSET, SIGNATURE_LEN, U8, U32, U64, U128, Reader, Refusal
from .params import Params

ROOT = pathlib.Path(__file__).resolve().parents[3]
SPEC = ROOT / "docs" / "spec" / "assets.md"
VECTORS = ROOT / "vectors" / "ac"
P = Params()
FIELD_TABLE = "## 3. Field rules"


@dataclass(frozen=True)
class Bound:
    name: str
    quantity: str            # the name the walk gives the bounded quantity
    kind: str                # max, min, or exact (the only accepted value besides other exact values of the quantity)
    value: int
    code: str                # the refusal of a value outside
    constant: str            # where the value lives in the model
    spec: tuple              # (heading of docs/spec/assets.md, text found under it), or ()
    spec_note: str = ""      # where the value is stated when assets.md does not state it
    map_kinds: tuple = ()    # the operations under which the coverage map lists the code
    no_below: str = ""       # why no input holds value - 1
    no_above: str = ""       # why no input holds value + 1
    reach: int = None        # where no accepted input holds the bound's value, the value nearest it that one holds;
                             # the accepted record asked for is then the one at `reach`, and `no_at` says why
    no_at: str = ""          # why no accepted input holds the bound's own value
    at_code: str = ""        # for a bound between two refusals: the refusal of the value at the bound and inside it,
    inner: str = ""          # and the quantity whose range gives that refusal
    open: str = ""           # for a bound whose records do not exist yet: the reason; it is printed as OPEN while it lacks one

    @property
    def at(self):
        return f"refused with {self.at_code}" if self.at_code else "accepted"

    @property
    def below(self):
        return None if self.no_below else (self.at if self.kind == "max" else "refused")

    @property
    def above(self):
        return None if self.no_above else (self.at if self.kind == "min" else "refused")


def _row(name, text):
    return (FIELD_TABLE, f"| {name} | {text}")


_AMOUNT = _row("Amount", "at least 1 base unit")
_WITNESS = "the witness framing of primitives.md (Witness); assets.md names the refusal in section 15"
_AUTH = ("authority_propose", "authority_accept", "authority_cancel", "authority_renounce")
_FLOOR = "the field is unsigned"
_LOADER = "## 7. Milestone keys and parameters"
_FILE = "### The offer file"
_READER = "range a 64-bit reader holds"
_READER_NOTE = "the two ends of the range are in the key table of config.md: integers from -2^63 to 2^64 - 1"
# The longest transaction of this layer that the decoder accepts: a swap with nine signatures (four in the offer's witness and
# five in the transaction's, or five and four), one carried key and a memo of 255 bytes. The next shapes (a tenth signature, a
# second carried key) are above the limit, the shortest of them a swap of ten signatures with no carried key and no memo
# (`NEXT_TX`), and a memo adds at most 255 bytes, so no accepted transaction is 32,250 to 32,768 bytes long
# (`tests/test_bounds_audit.py` recomputes both numbers from the model's constants and layouts).
LONGEST_TX = 32249
NEXT_TX = 33357
_NO_TX_AT_LIMIT = (f"no accepted transaction of {P.max_tx_bytes:,} or {P.max_tx_bytes - 1:,} bytes exists in this layer: "
                   f"the longest is {LONGEST_TX:,} and the next shape is {NEXT_TX:,}")
HTTPS = fields.URI_SCHEMES[0]
assert HTTPS == b"https://"

BOUNDS = [
    Bound("name length, minimum", "name_len", "min", 1, "invalid_asset_name", "literal in codec.decode_body and fields.parse_name",
          _row("Name", "1 to 32 bytes"), map_kinds=("asset_create",)),
    Bound("name length, maximum", "name_len", "max", fields.NAME_MAX, "invalid_asset_name", "fields.NAME_MAX",
          _row("Name", "1 to 32 bytes"), map_kinds=("asset_create",)),
    Bound("symbol length, minimum", "symbol_len", "min", 1, "invalid_asset_symbol", "literal in codec.decode_body and fields.parse_symbol",
          _row("Symbol", "1 to 12 bytes"), map_kinds=("asset_create",)),
    Bound("symbol length, maximum", "symbol_len", "max", fields.SYMBOL_MAX, "invalid_asset_symbol", "fields.SYMBOL_MAX",
          _row("Symbol", "1 to 12 bytes"), map_kinds=("asset_create",)),
    Bound("decimals, minimum", "decimals", "min", 0, "invalid_decimals", "literal in fields.check_decimals",
          _row("Decimals", "0 to 18"), map_kinds=("asset_create",), no_below=_FLOOR),
    Bound("decimals, maximum", "decimals", "max", fields.DECIMALS_MAX, "invalid_decimals", "fields.DECIMALS_MAX",
          _row("Decimals", "0 to 18"), map_kinds=("asset_create",)),
    Bound("supply, minimum", "supply", "min", 1, "invalid_supply", "literal in fields.check_supply",
          _row("Supply", "1 to 2^128 - 1"), map_kinds=("asset_create",)),
    Bound("supply, maximum", "supply", "max", U128, "invalid_supply", "base.U128 in fields.check_supply",
          _row("Supply", "1 to 2^128 - 1"), map_kinds=("asset_create",), no_above="the field is a u128"),
    Bound("metadata flag, maximum", "metadata_flag", "max", 1, "bad_flag", "literal in fields.check_flag",
          _row("Metadata", "absent, or a URI and a content hash together | `bad_flag` for a flag above 1"),
          map_kinds=("asset_create", "asset_metadata_update")),
    Bound("metadata URI length, minimum", "uri_len", "min", fields.URI_MIN, "invalid_metadata_uri", "fields.URI_MIN",
          _row("Metadata URI", "8 to 256 bytes"), map_kinds=("asset_create", "asset_metadata_update")),
    Bound("metadata URI length, maximum", "uri_len", "max", fields.URI_MAX, "invalid_metadata_uri", "fields.URI_MAX",
          _row("Metadata URI", "8 to 256 bytes"), map_kinds=("asset_create", "asset_metadata_update")),
    Bound("metadata URI length with the https:// prefix, minimum", "uri_len.https", "min", len(HTTPS) + 1, "invalid_metadata_uri",
          "the length of fields.URI_SCHEMES[0] plus one: the comparison with the prefix in fields.parse_uri",
          _row("Metadata URI", "8 to 256 bytes, each 0x21 to 0x7E (printable ASCII without space), beginning with `https://` or `ipfs://` "
               "and longer than its prefix"), map_kinds=("asset_create", "asset_metadata_update")),
    Bound("role, maximum", "role", "max", 0, "invalid_role", "literal in fields.check_role",
          _row("Role", "0, the asset authority"), map_kinds=_AUTH, no_below=_FLOOR),
    Bound("distribution list count, minimum", "dist_count", "min", 0, "count_out_of_range", "fields.check_distribution_count (no lower check)",
          _row("Distribution list", "0 to 256 entries"), map_kinds=("asset_create",), no_below=_FLOOR),
    Bound("distribution list count, maximum", "dist_count", "max", fields.DIST_MAX, "count_out_of_range", "fields.DIST_MAX",
          _row("Distribution list", "0 to 256 entries"), map_kinds=("asset_create",)),
    Bound("distribution amount, minimum", "dist_amount", "min", 1, "invalid_distribution", "literal in fields.check_distribution_entry",
          _row("Distribution list", "0 to 256 entries (`dist_count`, a `u16`); recipients strictly increasing as 32-byte strings; each amount at least 1"),
          map_kinds=("asset_create",)),
    Bound("distribution sum above the supply, maximum", "dist_sum_over_supply", "max", 0, "distribution_exceeds_supply",
          "the comparison with the supply in fields.check_distribution_entry", _row("Distribution list", "0 to 256 entries (`dist_count`, a `u16`); "
          "recipients strictly increasing as 32-byte strings; each amount at least 1; the sum at most the supply"), map_kinds=("asset_create",)),
    Bound("exit amount, minimum", "exit_amount", "min", 1, "invalid_exit_amount", "literal in fields.check_exit_amount",
          _row("Exit amount", "at least 1 base unit"), map_kinds=("asset_exit",)),
    Bound("unlock slot, maximum", "unlock_slot", "max", fields.LAST_SLOT, "invalid_unlock_slot", "fields.LAST_SLOT",
          _row("Unlock slot", "`u32` slot number"), map_kinds=("time_lock_transfer",)),
    Bound("time-locked transfer entry count, minimum", "time_lock_transfer.count", "min", 1, "count_out_of_range", "literal in codec.decode_body",
          _row("Entries of a time-locked transfer", "1 to `timeLocks.maxEntries` (256"), map_kinds=("time_lock_transfer",)),
    Bound("time-locked transfer entry count, maximum", "time_lock_transfer.count", "max", P.max_entries, "count_out_of_range", "params.Params.max_entries",
          _row("Entries of a time-locked transfer", "1 to `timeLocks.maxEntries` (256"), map_kinds=("time_lock_transfer",)),
    Bound("time-locked transfer amount, minimum", "time_lock_transfer.amount", "min", 1, "amount_zero", "literal in codec.decode_body",
          _AMOUNT, map_kinds=("time_lock_transfer",)),
    Bound("time-locked claim id count, minimum", "time_lock_claim.count", "min", 1, "count_out_of_range", "literal in codec.decode_body",
          _row("Ids of a time-locked claim", "1 to 256"), map_kinds=("time_lock_claim",)),
    Bound("time-locked claim id count, maximum", "time_lock_claim.count", "max", codec.MAX_CLAIM_ENTRIES, "count_out_of_range", "codec.MAX_CLAIM_ENTRIES",
          _row("Ids of a time-locked claim", "1 to 256"), map_kinds=("time_lock_claim",)),
    Bound("hash-lock amount, minimum", "htlc_lock.amount", "min", 1, "amount_zero", "literal in codec.decode_body", _AMOUNT, map_kinds=("htlc_lock",)),
    Bound("offer version", "offer.version", "exact", codec.OFFER_VERSION, "invalid_offer_version", "codec.OFFER_VERSION",
          _row("Offer version", "1"), map_kinds=("swap",)),
    Bound("offer give amount, minimum", "offer.give_amount", "min", 1, "amount_zero", "literal in codec.decode_offer", _AMOUNT, map_kinds=("swap",)),
    Bound("offer want amount, minimum", "offer.want_amount", "min", 1, "amount_zero", "literal in codec.decode_offer", _AMOUNT, map_kinds=("swap",)),
    Bound("transfer item count, minimum", "transfer.count", "min", 1, "count_out_of_range", "literal in codec.decode_body",
          (), "the TRANSFER body of operations.md", map_kinds=("transfer",)),
    Bound("transfer item count, maximum", "transfer.count", "max", 256, "count_out_of_range", "literal in codec.decode_body",
          (), "the TRANSFER body of operations.md", map_kinds=("transfer",)),
    Bound("transfer amount, minimum", "transfer.amount", "min", 1, "amount_zero", "literal in codec.decode_body", _AMOUNT, map_kinds=("transfer",)),
    Bound("burn amount, minimum", "burn.amount", "min", 1, "amount_zero", "literal in codec.decode_body", _AMOUNT, map_kinds=("burn",)),
    Bound("witness entry count, minimum", "witness.count", "min", 1, "witness_count_zero", "literal in codec.decode_witness",
          (), _WITNESS, map_kinds=("swap",)),
    Bound("witness entry count, maximum", "witness.count", "max", P.max_witness_entries, "witness_count_high", "params.Params.max_witness_entries",
          ("### 4.1 ASSET_CREATE", "`multisig.maxKeys` 5"), map_kinds=("swap",)),
    Bound("witness member index, maximum", "witness.member", "max", P.max_witness_entries - 1, "member_out_of_range",
          "params.Params.max_witness_entries less one, in codec.decode_witness", (), _WITNESS, map_kinds=("swap",)),
    Bound("witness key length, no key", "witness.key_len", "exact", 0, "bad_key_length", "literal in codec.decode_witness",
          ("### 4.9 SWAP", "every other entry has `key_len` 0"), map_kinds=("swap",), no_below=_FLOOR),
    Bound("witness key length, carried key", "witness.key_len", "exact", PUBLIC_KEY_LEN, "bad_key_length", "base.PUBLIC_KEY_LEN",
          ("### 4.9 SWAP", "`key_len` 1,952"), map_kinds=("swap",)),
    Bound("witness signature length", "witness.sig_len", "exact", SIGNATURE_LEN, "bad_signature_length", "base.SIGNATURE_LEN",
          (), _WITNESS, map_kinds=("swap",)),
    Bound("transaction nonce, minimum", "tx.nonce", "min", 1, "nonce_zero", "literal in codec.decode_transaction",
          ("## 15. Refusal codes", "`nonce_zero`"), "the envelope of transactions.md; assets.md names the refusal in section 15",
          map_kinds=tuple(codec.KIND_PAIRS)),
    Bound("transaction length, maximum", "tx.length", "max", P.max_tx_bytes, "tx_too_large", "params.Params.max_tx_bytes",
          ("### 4.1 ASSET_CREATE", "`block.maxTransactionBytes` 32,768"), reach=LONGEST_TX, no_at=_NO_TX_AT_LIMIT, no_below=_NO_TX_AT_LIMIT),
    Bound("memo length, maximum", "tx.memo_len", "max", U8, "", "the u8 length in codec.Transaction.unsigned and codec.decode_transaction",
          _row("Exit memo", "the envelope's memo: at most 255 bytes"), no_above="the length is a u8"),
    Bound("ROOT transfer, sum of the amounts and the fee, maximum", "tx.root_transfer_total", "max", U128, "amount_overflow",
          "base.U128 in codec.decode_transaction", ("## 2. The operations", "the sum of the amounts plus the fee overflows `u128`"),
          map_kinds=("transfer",)),
    # The ranges of the milestone loader (section 7). The coverage map lists refusals by operation and is silent on these.
    Bound("loader: timeLocks.maxEntries, minimum", "loader.max_entries", "min", 1, "max_entries_out_of_range", "literal in milestones._layer_check",
          (_LOADER, "`timeLocks.maxEntries` is an integer from 1 to 256")),
    Bound("loader: timeLocks.maxEntries, maximum", "loader.max_entries", "max", 256, "max_entries_out_of_range", "literal in milestones._layer_check",
          (_LOADER, "`timeLocks.maxEntries` is an integer from 1 to 256")),
    Bound("loader: timeLocks.minEntryWholeUnits, minimum", "loader.min_entry_whole_units", "min", 1, "min_entry_out_of_range",
          "literal in milestones._layer_check", (_LOADER, "`timeLocks.minEntryWholeUnits` is an integer from 1 to 2^64 - 1")),
    Bound("loader: timeLocks.minEntryWholeUnits, maximum", "loader.min_entry_whole_units", "max", milestones.UINT64_MAX, "bad_value",
          "milestones.UINT64_MAX in milestones._config_check, which answers before the same value in milestones._layer_check",
          (_LOADER, "`timeLocks.minEntryWholeUnits` is an integer from 1 to 2^64 - 1")),
    Bound("loader: htlc.minLockBlocks, minimum", "loader.min_lock_blocks", "min", 1, "min_lock_blocks_too_low", "literal in milestones._layer_check",
          (_LOADER, "`htlc.minLockBlocks` is an integer from 1 to 2^32 - 1")),
    Bound("loader: htlc.minLockBlocks, maximum", "loader.min_lock_blocks", "max", U32, "bad_value", "literal 2 ** 32 - 1 in milestones._layer_check",
          (_LOADER, "`htlc.minLockBlocks` is an integer from 1 to 2^32 - 1")),
    Bound("loader: htlc.minLockBlocks on a public network, minimum", "loader.min_lock_blocks.public", "min", milestones.PUBLIC_MIN_LOCK,
          "min_lock_blocks_too_low", "milestones.PUBLIC_MIN_LOCK, for the chain ids of milestones.PUBLIC_CHAIN_IDS",
          (_LOADER, "at least 900 on the public test network and on mainnet")),
    Bound("loader: dynamicFees.addonBytes value, minimum", "loader.addon_bytes", "min", 0, "bad_value", "literal in milestones._config_check",
          (_LOADER, "`addonBytes` value is an integer from 0 to 2^40")),
    Bound("loader: dynamicFees.addonBytes value, maximum", "loader.addon_bytes", "max", milestones.ADDON_MAX, "bad_value", "milestones.ADDON_MAX",
          (_LOADER, "`addonBytes` value is an integer from 0 to 2^40")),
    # The height of an entry of a milestone file (config.md, Order of refusals for `milestones.json`: `height` first, 1 to 2^32 - 1).
    Bound("loader: entry height, minimum", "loader.entry_height", "min", 1, "bad_value", "literal in milestones.check",
          (), "docs/spec/config.md, Order of refusals for `milestones.json`: the values are checked in the order of the key table, `height` first (1 to 2^32 - 1)"),
    Bound("loader: entry height, maximum", "loader.entry_height", "max", U32, "bad_value", "literal 2 ** 32 - 1 in milestones.check",
          (), "docs/spec/config.md, Order of refusals for `milestones.json`: the values are checked in the order of the key table, `height` first (1 to 2^32 - 1)"),
    # The range a 64-bit reader holds, for the three parameters: a bound between two refusals. The largest value of
    # `timeLocks.minEntryWholeUnits` is the entry above: there the reader's range and the layer's end at the same number.
    Bound("loader: timeLocks.maxEntries, 64-bit reader minimum", "loader.max_entries.reader", "min", milestones.INT64_MIN, "bad_value",
          "milestones.INT64_MIN in milestones._config_check; at it and inside, the range of milestones._layer_check answers",
          (_LOADER, _READER), _READER_NOTE, at_code="max_entries_out_of_range", inner="loader.max_entries"),
    Bound("loader: timeLocks.maxEntries, 64-bit reader maximum", "loader.max_entries.reader", "max", milestones.UINT64_MAX, "bad_value",
          "milestones.UINT64_MAX in milestones._config_check; at it and inside, the range of milestones._layer_check answers",
          (_LOADER, _READER), _READER_NOTE, at_code="max_entries_out_of_range", inner="loader.max_entries"),
    Bound("loader: timeLocks.minEntryWholeUnits, 64-bit reader minimum", "loader.min_entry_whole_units.reader", "min", milestones.INT64_MIN,
          "bad_value", "milestones.INT64_MIN in milestones._config_check; at it and inside, the range of milestones._layer_check answers",
          (_LOADER, _READER), _READER_NOTE, at_code="min_entry_out_of_range", inner="loader.min_entry_whole_units"),
    Bound("loader: htlc.minLockBlocks, 64-bit reader minimum", "loader.min_lock_blocks.reader", "min", milestones.INT64_MIN, "bad_value",
          "milestones.INT64_MIN in milestones._config_check; at it and inside, the lower range of milestones._layer_check answers",
          (_LOADER, _READER), _READER_NOTE, at_code="min_lock_blocks_too_low", inner="loader.min_lock_blocks"),
    Bound("loader: htlc.minLockBlocks, 64-bit reader maximum", "loader.min_lock_blocks.reader", "max", milestones.UINT64_MAX, "bad_value",
          "milestones.UINT64_MAX in milestones._config_check; at it and inside, the comparison with 2 ** 32 - 1 in milestones._layer_check "
          "answers, with the same code", (_LOADER, _READER), _READER_NOTE, at_code="bad_value", inner="loader.min_lock_blocks"),
    # The bound on the fee floor (rule 8): the value is `( A + ceil(L / 2) ) x minFee` for the values in force from an entry.
    Bound("loader: fee floor of the values in force, maximum", "loader.fee_floor", "max", U128, "amount_overflow",
          "the comparison with 2 ** 128 - 1 in milestones.floor_bound, of the value of milestones.floor_value",
          (_LOADER, "overflow `u128` (`amount_overflow`)"), "the formula is that of config.md, Loader bounds"),
    # The limits of the offer file (section 6) and of an amount written as text. The coverage map is silent on these.
    Bound("offer file version", "offer_file.version", "exact", 1, "invalid_offer_version", "literal in offerfile.from_file",
          (_FILE, "other than 1, a value outside `u8` included, is `invalid_offer_version`")),
    Bound("offer file AssetID text length", "offer_file.asset_id_len", "exact", 64, "bad_length",
          "the 32 bytes that offerfile.from_file asks of offerfile._hex, two characters a byte",
          (_FILE, "a text of an AssetID whose length is not 64 characters")),
    Bound("amount text, maximum", "amount_text", "max", U128, "amount_overflow", "base.U128 in base.parse_amount",
          (_FILE, "`amount_overflow` above 2^128 - 1")),
    Bound("offer file expiryHeight, minimum", "offer_file.expiry_height", "min", 0, "offer_file_malformed", "literal in offerfile.from_file",
          (_FILE, "`expiryHeight` (an integer in `u32`)")),
    Bound("offer file expiryHeight, maximum", "offer_file.expiry_height", "max", U32, "offer_file_malformed", "base.U32 in offerfile.from_file",
          (_FILE, "`expiryHeight` (an integer in `u32`)")),
    Bound("offer file makerNonce, minimum", "offer_file.maker_nonce", "min", 0, "offer_file_malformed", "literal in offerfile.from_file",
          (_FILE, "(an integer in `u64`)")),
    Bound("offer file makerNonce, maximum", "offer_file.maker_nonce", "max", U64, "offer_file_malformed", "base.U64 in offerfile.from_file",
          (_FILE, "(an integer in `u64`)")),
    Bound("offer file give amount, minimum", "offer_file.give_amount", "min", 1, "amount_zero", "literal in offerfile.from_file",
          (_FILE, "both amounts are at least 1 (`amount_zero`)")),
    Bound("offer file want amount, minimum", "offer_file.want_amount", "min", 1, "amount_zero", "literal in offerfile.from_file",
          (_FILE, "both amounts are at least 1 (`amount_zero`)")),
]

# The rows of the field table of the specification, each with the quantities that bound it or the reason it has none.
FIELD_ROWS = {
    "Name": ("name_len",), "Symbol": ("symbol_len",), "Decimals": ("decimals",), "Supply": ("supply",),
    "Metadata": ("metadata_flag",), "Metadata URI": ("uri_len", "uri_len.https"),
    "Content hash": "a fixed width of 32 bytes",
    "Role": ("role",),
    "Distribution list": ("dist_count", "dist_amount", "dist_sum_over_supply"),
    "Exit amount": ("exit_amount",), "Exit memo": ("tx.memo_len",),
    "Hash lock": "a fixed width of 32 bytes", "Secret": "a fixed width of 32 bytes",
    "Expiry height of a lock": "the whole range of the u32; its lower limit is a state rule",
    "Unlock slot": ("unlock_slot",),
    "Entries of a time-locked transfer": ("time_lock_transfer.count",),
    "Ids of a time-locked claim": ("time_lock_claim.count",),
    "Amount": ("time_lock_transfer.amount", "htlc_lock.amount", "offer.give_amount", "offer.want_amount", "transfer.amount", "burn.amount"),
    "Offer version": ("offer.version",),
    "Offer assets": "a comparison of two fields, not a limit",
    "Offer expiry height and maker nonce": "the whole range of the u32 and the u64",
}


# ---- the specification ------------------------------------------------------------------------------

def _section(text, heading):
    text = "\n" + text
    start = text.find("\n" + heading)
    if start < 0:
        return ""
    level = heading.split(" ")[0]
    ends = [e for e in (text.find("\n" + "#" * n + " ", start + 1) for n in range(2, len(level) + 1)) if e > 0]
    return text[start:min(ends) if ends else len(text)]


def field_rows(text):
    """The first cell of every row of the field table."""
    out, seen = [], False
    for line in _section(text, FIELD_TABLE).splitlines():
        if line.startswith("|"):
            if set(line.replace("|", "").strip()) <= set("-: "):
                seen = True
            elif seen:
                out.append(line.strip().strip("|").split("|")[0].strip())
        elif seen and out:
            break
    return out


def missing_in_model(text, bounds=None):
    """The rows of the field table that no bound of the list and no stated reason accounts for."""
    have = {b.quantity for b in (BOUNDS if bounds is None else bounds)}
    out = []
    for row in field_rows(text):
        acc = FIELD_ROWS.get(row)
        if acc is None or (not isinstance(acc, str) and not all(q in have for q in acc)):
            out.append(row)
    return out


def unstated(text, bounds=None):
    """The bounds whose reference into the specification is not found there."""
    return [b.name for b in (BOUNDS if bounds is None else bounds) if b.spec and b.spec[1] not in _section(text, b.spec[0])]


# ---- the walk ---------------------------------------------------------------------------------------

def _metadata(r):
    flag = r.u8()
    yield "metadata_flag", flag
    if flag == 1:
        n = r.u16()
        yield "uri_len", n
        if r.take(n).startswith(HTTPS):
            yield "uri_len.https", n
        r.take(32)
    elif flag:
        raise Refusal("stop")


def _witness(r):
    count = r.u8()
    yield "witness.count", count
    for _ in range(count):
        if r.u8() != codec.SCHEME_MLDSA65:
            raise Refusal("stop")
        yield "witness.member", r.u8()
        n = r.u16()
        yield "witness.key_len", n
        r.take(n)
        n = r.u16()
        yield "witness.sig_len", n
        r.take(n)


def _body(kind, r):
    """The bounded quantities of a body in decoding order. A refusal that is not a bound's and shares a bound's code
    (the order of a distribution list) ends the walk."""
    if kind == "asset_create":
        n = r.u8()
        yield "name_len", n
        r.take(n)
        n = r.u8()
        yield "symbol_len", n
        r.take(n)
        yield "decimals", r.u8()
        supply = r.u128()
        yield "supply", supply
        yield from _metadata(r)
        count = r.u16()
        yield "dist_count", count
        previous, running = None, 0
        for i in range(count):
            recipient, amount = r.take(32), r.u128()
            if previous is not None and recipient <= previous:
                raise Refusal("stop")
            previous = recipient
            yield "dist_amount", amount
            running += amount
            if running > supply or i == count - 1:
                yield "dist_sum_over_supply", running - supply
    elif kind == "asset_metadata_update":
        r.take(32)
        yield from _metadata(r)
    elif kind in ("authority_propose", "authority_accept", "authority_cancel", "authority_renounce"):
        r.take(32)
        yield "role", r.u8()
        if kind == "authority_propose":
            r.take(32)
    elif kind == "time_lock_transfer":
        r.take(32)
        count = r.u16()
        yield "time_lock_transfer.count", count
        for _ in range(count):
            yield "time_lock_transfer.amount", r.u128()
            r.take(32)
            yield "unlock_slot", r.u32()
    elif kind == "time_lock_claim":
        r.take(32)
        count = r.u16()
        yield "time_lock_claim.count", count
        r.take(32 * count)
    elif kind == "htlc_lock":
        r.take(64)
        yield "htlc_lock.amount", r.u128()
        r.take(36)
    elif kind == "htlc_claim":
        r.take(96)
    elif kind == "htlc_refund":
        r.take(64)
    elif kind == "swap":
        yield "offer.version", r.u8()
        r.take(64)
        yield "offer.give_amount", r.u128()
        r.take(32)
        yield "offer.want_amount", r.u128()
        r.take(12)
        yield from _witness(r)
    elif kind == "asset_exit":
        r.take(32)
        yield "exit_amount", r.u128()
    elif kind == "transfer":
        r.take(32)
        count = r.u16()
        yield "transfer.count", count
        for _ in range(count):
            yield "transfer.amount", r.u128()
            r.take(32)
    elif kind == "burn":
        r.take(32)
        yield "burn.amount", r.u128()
    else:
        raise Refusal("stop")


def _transaction(data):
    yield "tx.length", len(data)
    r = Reader(data)
    r.u8()
    kind = codec.PAIR_KINDS.get((r.u32(), r.u16()))
    if kind is None:
        raise Refusal("stop")
    yield "tx.nonce", r.u64()
    r.take(32)
    fee = r.u128()
    n = r.u8()
    yield "tx.memo_len", n
    r.take(n)
    start = r.pos
    yield from _body(kind, r)
    if kind == "transfer" and data[start:start + 32] == ROOT_ASSET:
        end, total = r.pos, fee
        r.pos = start + 32
        for _ in range(r.u16()):
            total += r.u128()
            r.take(32)
        r.pos = end
        yield "tx.root_transfer_total", total
    yield from _witness(r)


def _tx_bytes(inp):
    return bytes(inp["zero_filled_length"]) if "zero_filled_length" in inp else bytes.fromhex(inp["hex"])


_FIELD_VALUE = {"field.decimals": "decimals", "field.supply": "supply", "field.flag": "metadata_flag", "field.role": "role",
                "field.distribution_count": "dist_count", "field.exit_amount": "exit_amount", "field.unlock_slot": "unlock_slot"}
_FIELD_BYTES = {"field.name": "name_len", "field.symbol": "symbol_len", "field.uri": "uri_len"}
_FIELD_CHECK = {"field.decimals": fields.check_decimals, "field.supply": fields.check_supply, "field.flag": fields.check_flag,
                "field.role": fields.check_role, "field.distribution_count": fields.check_distribution_count,
                "field.exit_amount": fields.check_exit_amount, "field.unlock_slot": fields.check_unlock_slot,
                "field.name": fields.parse_name, "field.symbol": fields.parse_symbol, "field.uri": fields.parse_uri}


def _described(tdesc):
    """The bounded quantities of the bytes a transaction description encodes to."""
    from . import desc
    try:
        data = desc.build_tx(tdesc, P).encode(validate=False)
    except (ValueError, KeyError, OverflowError):
        return                               # a description the encoders cannot write holds no bytes to read
    yield from _transaction(data)


def _quantities(rec):
    op, inp = rec["op"], rec["input"]
    if op == "apply":
        yield from _described(inp["transaction"])
    elif op == "body.decode":
        if "max_entries" in inp:             # a record under another entry limit says nothing of this release's
            return
        yield from _body(inp["kind"], Reader(bytes.fromhex(inp["hex"])))
    elif op == "tx.decode":
        yield from _transaction(_tx_bytes(inp))
    elif op in _FIELD_VALUE:
        yield _FIELD_VALUE[op], int(inp["value"])
    elif op in _FIELD_BYTES:
        yield _FIELD_BYTES[op], len(inp["hex"]) // 2
        if op == "field.uri" and bytes.fromhex(inp["hex"]).startswith(HTTPS):
            yield "uri_len.https", len(inp["hex"]) // 2
    elif op == "milestone.check":
        yield from _milestone(inp["chain_id"], inp["entries"])
    elif op == "offer.file_parse":
        yield from _offer_file(inp["file"], inp["chain_id"])
    elif op == "field.amount_text":
        yield "amount_text", _amount_text(inp["text"])
    elif op == "field.distribution_entry":
        if inp["previous_hex"] is not None and inp["recipient_hex"] <= inp["previous_hex"]:
            return
        yield "dist_amount", int(inp["amount"])
        yield "dist_sum_over_supply", int(inp["running_sum"]) + int(inp["amount"]) - int(inp["supply"])


_LOADER_PARAMS = (("timeLocks.maxEntries", "loader.max_entries"), ("timeLocks.minEntryWholeUnits", "loader.min_entry_whole_units"),
                  ("htlc.minLockBlocks", "loader.min_lock_blocks"))


def _milestone(chain_id, entries):
    """The bounded values of a milestone file in the order the loader judges them (section 7, Order of the checks, (a)):
    entry by entry, the surcharges in file order, each parameter against the range a 64-bit reader holds, the fee floor of
    the values in force from the entry, then this layer's ranges. The walk ends where the loader refuses for something that
    is not a range of the list: a key name, a height, a value of another type, a switch set to false."""
    is_int = milestones._is_int
    for index, e in enumerate(entries):
        kv = e["set"]
        legal = milestones.FEATURE_KEYS + milestones.PARAM_KEYS_ORDER + milestones.ADDON_KEYS + milestones.CONFIG_ADDON_KEYS
        if any(key.startswith(milestones.NAMESPACES + (milestones.ADDON_PREFIX,)) and key not in legal for key in kv):
            raise Refusal("stop")
        if not is_int(e["height"]):
            raise Refusal("stop")
        yield "loader.entry_height", e["height"]
        if not 1 <= e["height"] <= U32:
            raise Refusal("stop")
        for key, v in kv.items():
            if key.startswith(milestones.ADDON_PREFIX):
                if not is_int(v):
                    raise Refusal("stop")
                yield "loader.addon_bytes", v
        if any(key in kv and not isinstance(kv[key], bool) for key in milestones.FEATURE_KEYS):
            raise Refusal("stop")
        for key, q in _LOADER_PARAMS:
            if key in kv:
                if not is_int(kv[key]):
                    raise Refusal("stop")
                yield q + ".reader", kv[key]
                if not milestones.INT64_MIN <= kv[key] <= milestones.UINT64_MAX:
                    yield q, kv[key]                 # outside every range of the list: the walk ends here
                    raise Refusal("stop")
        eff = {}
        for earlier in entries[:index + 1]:
            eff.update(earlier["set"])
        floor = milestones.floor_value(eff)          # None where the bound is not checked
        if floor is not None:
            yield "loader.fee_floor", floor
            if floor > U128:
                raise Refusal("stop")
        if any(kv.get(key, True) is not True for key in milestones.FEATURE_KEYS):
            raise Refusal("stop")
        for key, q in _LOADER_PARAMS:
            if key in kv:
                yield q, kv[key]
                if q == "loader.min_lock_blocks" and chain_id in milestones.PUBLIC_CHAIN_IDS:
                    yield "loader.min_lock_blocks.public", kv[key]


def _amount_text(text):
    """The value of an amount written as text; the walk ends at a text that is not an amount. A text of more than 40 digits is
    read as 10^40: it is far above the limit either way, and its digits are never counted."""
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdigit() or (len(text) > 1 and text[0] == "0"):
        raise Refusal("stop")
    return int(text) if len(text) <= 40 else 10 ** 40


def _offer_file(f, chain_id):
    """The bounded values of an offer file in the order `offerfile.from_file` reads them. The walk ends where the reader
    refuses for something that is not a limit of the list: the shape, the address, a character of a hexadecimal text,
    an amount that is not an amount, the witness, two equal assets."""
    try:
        version, maker, sides = f["version"], f["maker"], (f["give"], f["want"])
        texts = [maker, f["witness"]] + [s[k] for s in sides for k in ("assetId", "amount")]
        if not all(type(x) is int for x in (version, f["expiryHeight"], f["makerNonce"])) or not all(isinstance(x, str) for x in texts):
            raise TypeError
    except (KeyError, TypeError):
        raise Refusal("stop") from None
    yield "offer_file.version", version
    try:
        offerfile.parse_address(maker, offerfile.prefix_of(chain_id))
    except Refusal:
        raise Refusal("stop") from None
    amounts = []
    for side in sides:
        if any(c not in "0123456789abcdef" for c in side["assetId"]):
            raise Refusal("stop")
        yield "offer_file.asset_id_len", len(side["assetId"])
        amounts.append(_amount_text(side["amount"]))
        yield "amount_text", amounts[-1]
    yield "offer_file.expiry_height", f["expiryHeight"]
    yield "offer_file.maker_nonce", f["makerNonce"]
    try:
        r = Reader(offerfile._hex(f["witness"]))
        codec.check_offer_carriage(codec.decode_witness(r))
        r.done()
    except Refusal:
        raise Refusal("stop") from None
    if sides[0]["assetId"] == sides[1]["assetId"]:
        raise Refusal("stop")
    yield "offer_file.give_amount", amounts[0]
    yield "offer_file.want_amount", amounts[1]


def model_outcome(rec):
    """The model's answer for the record's input: "ok" or the refusal code; None for an operation the audit does not read."""
    op, inp = rec["op"], rec["input"]
    try:
        if op == "body.decode":
            prm = P
            if "max_entries" in inp:
                prm = Params(max_entries=inp["max_entries"])
            elif inp.get("assets_active") is False:
                prm = Params(features={k: False for k in P.features})
            r = Reader(bytes.fromhex(inp["hex"]))
            codec.decode_body(inp["kind"], r, prm)
            r.done()
        elif op == "tx.decode":
            prm = Params(features=inp["features"]) if "features" in inp else P
            codec.decode_transaction(_tx_bytes(inp), prm, genesis=inp.get("height") == 1)
        elif op in _FIELD_VALUE:
            _FIELD_CHECK[op](int(inp["value"]))
        elif op in _FIELD_BYTES:
            _FIELD_CHECK[op](bytes.fromhex(inp["hex"]))
        elif op == "field.distribution_entry":
            previous = None if inp["previous_hex"] is None else bytes.fromhex(inp["previous_hex"])
            fields.check_distribution_entry(bytes.fromhex(inp["recipient_hex"]), int(inp["amount"]), previous,
                                            int(inp["running_sum"]), int(inp["supply"]))
        elif op == "milestone.check":
            milestones.check(inp["chain_id"], inp["entries"])
        elif op == "offer.file_parse":
            offerfile.from_file(inp["file"], inp["chain_id"])
        elif op == "field.amount_text":
            base.parse_amount(inp["text"])
        else:
            return None
    except Refusal as r:
        return r.code
    return "ok"


# ---- the audit --------------------------------------------------------------------------------------

@dataclass
class Row:
    bound: Bound
    at: str = None
    below: str = None
    above: str = None
    nearest: dict = dc_field(default_factory=dict)     # leg -> (value, record id) of the closest record farther from the bound
    inside: tuple = None            # (value, record id) of the accepted record nearest the bound, the bound's value included
    outside: tuple = None           # (value, record id) of the nearest record refused with the bound's code
    map_says: str = "silent"

    @property
    def missing(self):
        return [leg for leg, want in (("at", "accepted"), ("below", self.bound.below), ("above", self.bound.above))
                if want and getattr(self, leg) is None]

    @property
    def covered(self):
        return not self.missing

    @property
    def state(self):
        return "covered" if self.covered else "OPEN" if self.bound.open else "UNCOVERED"

    @property
    def loose_state(self):
        return "covered" if self.loose_covered else "OPEN" if self.bound.open else "UNCOVERED"

    @property
    def refuses(self):
        return "refused" in (self.bound.below, self.bound.above)

    @property
    def loose_missing(self):
        return (["inside"] if self.inside is None else []) + (["outside"] if self.refuses and self.outside is None else [])

    @property
    def loose_covered(self):
        return not self.loose_missing


@dataclass
class Result:
    rows: list
    read: int = 0                   # inputs of the operations the audit reads (each transaction of a replay is one)
    stale: list = dc_field(default_factory=list)     # records whose stored outcome is not the model's
    missing_in_model: list = dc_field(default_factory=list)
    unstated: list = dc_field(default_factory=list)

    @property
    def disagreements(self):
        return [r for r in self.rows if r.map_says == "covered" and not r.covered]

    @property
    def sound(self):
        return not (self.stale or self.missing_in_model or self.unstated)

    @property
    def ok(self):
        return all(r.covered for r in self.rows) and self.sound

    @property
    def ok_loose(self):
        return all(r.loose_covered for r in self.rows) and self.sound

    def open(self, loose=False):
        """The bounds declared open that lack a record under the reading."""
        return [r for r in self.rows if (r.loose_state if loose else r.state) == "OPEN"]

    def status(self, loose=False):
        """The exit status: 0 when every bound is covered, 3 when the only bounds that lack a record are declared open,
        1 when a bound that nobody declared open lacks one or the list and the records do not agree."""
        if not self.sound or any((r.loose_state if loose else r.state) == "UNCOVERED" for r in self.rows):
            return 1
        return 3 if self.open(loose) else 0


def _inside(bounds, value):
    exact = [b.value for b in bounds if b.kind == "exact"]
    return (all(value <= b.value for b in bounds if b.kind == "max") and all(value >= b.value for b in bounds if b.kind == "min")
            and (not exact or value in exact))


def _map_says(cov, b):
    """What the coverage map says of the bound's refusal: every operation that lists the code shows an accepting and
    a refusing record (covered), one does not (not covered), or the map does not list the code at all (silent)."""
    if cov is None or not (b.below == "refused" or b.above == "refused"):
        return "silent"
    listed = [cov["kinds"][k] for k in b.map_kinds if k in cov.get("kinds", {}) and b.code in cov["kinds"][k].get("refusals", {})]
    if not listed:
        return "silent"
    return "covered" if all(k.get("accepted") and k["refusals"][b.code] for k in listed) else "not covered"


def _cases(rec):
    """(id, stored outcome, the model's outcome or None when it is not recomputed, a record to walk) for each transaction
    or input a record holds."""
    op, inp, out = rec["op"], rec["input"], rec["output"]
    if op == "apply":
        if "params_for_transaction" not in inp:
            res = out["result"]
            yield rec["id"], "ok" if res.get("ok") else res["error"], None, rec
    elif op == "replay":
        if "milestones" in inp:                  # judged under a milestone file of its own, not this release's parameters
            return
        for i, (b, ob) in enumerate(zip(inp["blocks"], out["blocks"])):
            for j, (t, res) in enumerate(zip(b["txs"], ob["results"])):
                yield (f"{rec['id']} block {i} transaction {j}", "ok" if res.get("ok") else res["error"], None,
                       {"op": "apply", "input": {"transaction": t}})
    else:
        want = model_outcome(rec)
        if want is not None:
            yield rec["id"], out.get("error", "ok") if isinstance(out, dict) else "ok", want, rec


def audit(records, bounds=None, cov=None, spec_text=None):
    bounds = BOUNDS if bounds is None else bounds
    rows = [Row(b, map_says=_map_says(cov, b)) for b in bounds]
    by_q = {}
    for row in rows:
        by_q.setdefault(row.bound.quantity, []).append(row)
    res = Result(rows)

    def nearer(have, value, row):
        return have is None or abs(value - row.bound.value) < abs(have[0] - row.bound.value)

    def note(row, leg, value, rid):
        if abs(value - row.bound.value) <= 1:
            if getattr(row, leg) is None:
                setattr(row, leg, rid)
        else:
            near = row.nearest.get(leg)
            if near is None or abs(value - row.bound.value) < abs(near[0] - row.bound.value):
                row.nearest[leg] = (value, rid)

    for record in records:
        for rid, got, want, rec in _cases(record):
            res.read += 1
            if want is not None and got != want:
                res.stale.append(rid)
                continue
            seen, outside = [], None
            try:
                for q, v in _quantities(rec):
                    if q not in by_q:
                        continue
                    if not _inside([r.bound for r in by_q[q]], v):
                        outside = (q, v)
                        break
                    seen.append((q, v))
            except Refusal:
                pass                         # the bytes end, or the walk cannot go on
            if got == "ok":
                for q, v in seen:
                    for row in by_q[q]:
                        b = row.bound
                        if (v == b.value or b.kind != "exact") and nearer(row.inside, v, row):
                            row.inside = (v, rid)            # the loose reading: any accepted value inside the bound
                        if b.at_code:
                            continue                         # no accepted value is at such a bound or one step inside it
                        if v == b.value:
                            note(row, "at", v, rid)
                        elif b.reach is not None and v == b.reach:
                            if row.at is None:               # the accepted record nearest the bound that an input can hold
                                row.at = rid
                        elif v < b.value and b.below == "accepted":
                            note(row, "below", v, rid)
                        elif v > b.value and b.above == "accepted":
                            note(row, "above", v, rid)
            elif outside is not None:
                q, v = outside
                # the refusing bound is the nearest one of this code that refuses on this side
                side = [row for row in by_q[q] if row.bound.code == got and (
                    (v < row.bound.value and row.bound.below == "refused") or (v > row.bound.value and row.bound.above == "refused"))]
                for row in side:                             # the loose reading: any refusal with the code, outside
                    if nearer(row.outside, v, row):
                        row.outside = (v, rid)
                if side:
                    row = min(side, key=lambda row: abs(v - row.bound.value))
                    note(row, "below" if v < row.bound.value else "above", v, rid)
                # a bound between two refusals: the same value passed it and is refused by the range inside it
                for sq, sv in seen:
                    for row in by_q[sq]:
                        b = row.bound
                        if b.at_code and b.inner == q and sv == v and got == b.at_code:
                            if nearer(row.inside, sv, row):
                                row.inside = (sv, rid)
                            note(row, "at" if sv == b.value else "below" if sv < b.value else "above", sv, rid)
    if spec_text is not None:
        res.missing_in_model = missing_in_model(spec_text, bounds)
        res.unstated = unstated(spec_text, bounds)
    return res


def _show(n):
    named = {U128: "2^128 - 1", U128 - 1: "2^128 - 2", U128 + 1: "2^128", U64: "2^64 - 1", U64 - 1: "2^64 - 2", U64 + 1: "2^64",
             U32: "2^32 - 1", U32 - 1: "2^32 - 2", U32 + 1: "2^32", 2 ** 40: "2^40", 2 ** 40 - 1: "2^40 - 1", 2 ** 40 + 1: "2^40 + 1",
             -2 ** 63: "-2^63", -2 ** 63 + 1: "-2^63 + 1", -2 ** 63 - 1: "-2^63 - 1"}
    return named.get(n, str(n))


def report(res):
    out = []
    for row in res.rows:
        b = row.bound
        cells = [b.name, _show(b.value)]
        for leg, want in (("at", "accepted"), ("below", b.below), ("above", b.above)):
            rid = getattr(row, leg)
            if want is None:
                cell = "n/a"
            elif leg == "at" and b.reach is not None:
                cell = f"NOT CONSTRUCTIBLE, longest accepted {_show(b.reach)}: {rid or 'MISSING'}"
            elif rid is not None:
                cell = rid
            else:
                cell = "MISSING"
                if leg in row.nearest:
                    cell += f" (nearest: {_show(row.nearest[leg][0])} in {row.nearest[leg][1]})"
            cells.append(f"{leg} {cell}")
        cells.append(f"strict {row.state}")
        for leg, hit, asked in (("inside", row.inside, True), ("outside", row.outside, row.refuses)):
            cells.append(f"{leg} " + ("n/a" if not asked else "MISSING" if hit is None else f"{hit[1]} ({_show(hit[0])})"))
        cells.append(f"loose {row.loose_state}")
        cells.append(f"map {row.map_says}")
        out.append(" | ".join(cells))
    for rid in res.stale:
        out.append(f"STALE {rid}: the stored outcome is not the model's answer for this input")
    for name in res.missing_in_model:
        out.append(f"MISSING IN THE MODEL {name}: a row of the field table of the specification with no bound in the list")
    for name in res.unstated:
        out.append(f"NOT FOUND IN THE SPECIFICATION {name}: the text the list refers to is not under the heading it names")
    for row in res.disagreements:
        b = row.bound
        out.append(f"DISAGREEMENT {b.name}: the coverage map shows {b.code} for {', '.join(b.map_kinds)}; "
                   f"the audit finds no record {' and no record '.join(row.missing)}")
    covered = sum(1 for r in res.rows if r.covered)
    lacking = sum(1 for r in res.rows if r.state == "UNCOVERED")
    far = sum(1 for r in res.rows if not r.covered and all(leg in r.nearest for leg in r.missing))
    if covered != len(res.rows):
        out.append(f"of the bounds that lack a record, {far} have a record farther from the bound on each missing side and none one step from it; "
                   f"{len(res.rows) - covered - far} have no record at all on a side")
    for row in res.rows:
        if row.bound.reach is not None:
            out.append(f"NOT CONSTRUCTIBLE {row.bound.name}: {row.bound.no_at}. This bound counts as covered under the strict reading "
                       f"by the accepted record at {_show(row.bound.reach)} and the refusal one step above the bound, not by a record at it")
    loose = sum(1 for r in res.rows if r.loose_covered)
    out.append(f"strict reading: bounds {len(res.rows)}, covered {covered}, uncovered {lacking}, open {len(res.open())}, "
               f"disagreements {len(res.disagreements)}")
    out.append(f"loose reading: bounds {len(res.rows)}, covered {loose}, uncovered {sum(1 for r in res.rows if r.loose_state == 'UNCOVERED')}, "
               f"open {len(res.open(True))}")
    return out


def report_open(res, loose=False):
    """One line for each bound declared open that lacks a record under the reading, with its reason, then the count."""
    rows = res.open(loose)
    return [f"OPEN {r.bound.name}: {r.bound.open} (no record {' and no record '.join(r.loose_missing if loose else r.missing)})"
            for r in rows] + [f"open: {len(rows)}"]


def load(directory):
    """The stored records of every class file, in file order (the setups are not records)."""
    recs = []
    for path in sorted(pathlib.Path(directory).glob("ac-*.jsonl")):
        if path.name == "ac-setups.jsonl":
            continue
        for line in path.read_text().splitlines():
            r = json.loads(line)
            if r.get("op") != "meta":
                recs.append(r)
    return recs


def listing():
    out = []
    for b in BOUNDS:
        legs = ", ".join(f"{leg} {want or 'n/a (' + why + ')'}" for leg, want, why in (("below", b.below, b.no_below), ("above", b.above, b.no_above)))
        where = f"assets.md, {b.spec[0].lstrip('# ')}: \"{b.spec[1]}\"" if b.spec else f"not stated in assets.md ({b.spec_note})"
        if b.reach is not None:
            legs = f"at n/a ({b.no_at}); the accepted record asked for is at {_show(b.reach)}; " + legs
        if b.at_code:
            legs = f"at {b.at}; " + legs
        if b.spec and b.spec_note:
            where += f" ({b.spec_note})"
        if b.open:
            where += f" | declared open: {b.open}"
        out.append(f"{b.name} | {_show(b.value)} | {b.kind}; {legs} | refusal {b.code or 'none (no value outside can be written)'} | model: {b.constant} | {where}")
    for row, acc in FIELD_ROWS.items():
        if isinstance(acc, str):
            out.append(f"no bound: {row} ({acc})")
    return out


def main(argv):
    flags = [a for a in argv if a.startswith("--")]
    argv = [a for a in argv if not a.startswith("--")]
    if set(flags) - {"--list", "--loose"} or len(argv) > 1:
        print("usage: bounds-audit [--loose] [DIR] | bounds-audit --list")
        return 2
    if "--list" in flags:
        print("\n".join(listing()))
        return 0
    loose = "--loose" in flags
    directory = pathlib.Path(argv[0]) if argv else pathlib.Path(os.environ.get("AC_VECTORS_DIR") or VECTORS)
    cov_path = directory / "coverage.json"
    cov = json.loads(cov_path.read_text()) if cov_path.exists() else None
    records = load(directory)
    res = audit(records, cov=cov, spec_text=SPEC.read_text() if SPEC.exists() else None)
    print("\n".join(report(res)))
    print(f"read {res.read} inputs of {len(records)} records in {directory}" + ("" if cov is not None else "; no coverage map there"))
    print("\n".join(report_open(res, loose)))
    status = res.status(loose)
    verdict = {0: "complete", 1: "incomplete", 3: f"complete except for the {len(res.open(loose))} open bounds printed above,"}[status]
    print(f"bounds audit {verdict} under the {'loose' if loose else 'strict'} reading")
    return status
