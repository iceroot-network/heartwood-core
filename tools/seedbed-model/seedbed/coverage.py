"""The coverage map: every operation accepted by at least one vector and every refusal class of every operation
refused by at least one vector, with the ids of the records that show it (docs/spec/assets.md, "Refusal codes").

`python3 -B -m seedbed coverage` fails when an entry has no accepting or no refusing record.
"""

import pathlib
import re

COMMON = ("genesis_type_not_allowed", "paused", "reserved_type", "bad_nonce", "nonce_zero", "witness_members", "bad_signature",
          "key_not_allowed", "fee_too_low", "insufficient_balance", "truncated", "trailing_bytes")
AUTH = ("asset_not_found", "asset_has_no_authority", "authority_renounced", "not_authority_holder")
EXPECTED = {
    "asset_create": ("invalid_asset_name", "invalid_asset_symbol", "invalid_decimals", "invalid_supply", "bad_flag",
                     "invalid_metadata_uri", "count_out_of_range", "invalid_distribution", "distribution_exceeds_supply"),
    "asset_metadata_update": AUTH + ("metadata_unchanged", "bad_flag", "invalid_metadata_uri"),
    "authority_propose": AUTH + ("proposal_to_holder", "invalid_role"),
    "authority_accept": ("asset_not_found", "asset_has_no_authority", "authority_renounced", "not_pending_holder", "invalid_role"),
    "authority_cancel": AUTH + ("no_pending_proposal", "invalid_role"),
    "authority_renounce": AUTH + ("invalid_role",),
    "time_lock_transfer": ("asset_not_found", "entry_below_minimum", "unlock_not_in_future", "amount_overflow", "count_out_of_range",
                           "invalid_unlock_slot", "amount_zero"),
    "time_lock_claim": ("escrow_entry_not_found", "escrow_kind_mismatch", "escrow_asset_mismatch", "time_lock_not_unlocked",
                        "count_out_of_range", "duplicate_entry"),
    "htlc_lock": ("asset_not_found", "htlc_expiry_too_soon", "amount_zero", "amount_overflow"),
    "htlc_claim": ("escrow_entry_not_found", "escrow_kind_mismatch", "escrow_asset_mismatch", "htlc_secret_mismatch", "htlc_expired"),
    "htlc_refund": ("escrow_entry_not_found", "escrow_kind_mismatch", "escrow_asset_mismatch", "not_lock_sender", "htlc_not_expired"),
    "swap": ("swap_self_trade", "asset_not_found", "offer_expired", "offer_nonce_mismatch", "offer_key_mismatch", "key_is_validator_key", "key_in_use",
             "maker_insufficient_balance", "offer_invalid_signature", "swap_same_asset", "invalid_offer_version", "amount_zero",
             "witness_count_zero", "witness_count_high", "bad_scheme", "member_out_of_range", "member_order", "bad_key_length",
             "bad_signature_length", "key_t1_zero"),
    "transfer": ("asset_not_found", "amount_overflow", "amount_zero", "asset_not_accepted", "count_out_of_range", "key_in_use",
                 "key_is_validator_key"),
    "burn": ("asset_not_found", "burn_below_minimum", "amount_zero", "asset_not_accepted"),
    "asset_exit": ("root_cannot_exit", "asset_not_found", "invalid_exit_amount"),
}
# Refusal classes that no input reaches: a guard in the handler, stated in the specification.
GUARDS = {
    "asset_create": ("asset_already_exists",),
    "time_lock_transfer": (),
    "*": ("operation_not_active", "conservation_violation"),
}
# Codes of the catalogue (section 15) that no vector output may show: the two guards, the stop of the node and the pool's
# own refusals (`nonce_reserved`, `escrow_claim_pending` and `too_many_balance_rows`: the pool is not part of a block rule).
NOT_IN_VECTORS = ("operation_not_active", "asset_already_exists", "conservation_violation", "nonce_reserved",
                  "escrow_claim_pending", "too_many_balance_rows")
SPEC = pathlib.Path(__file__).resolve().parents[3] / "docs" / "spec" / "assets.md"
KINDS = tuple(EXPECTED)
AC_KINDS = tuple(k for k in KINDS if k not in ("transfer", "burn"))
REQUIRED_COMMON = ("genesis_type_not_allowed", "paused", "bad_nonce", "witness_members", "bad_signature", "fee_too_low", "insufficient_balance",
                   "truncated", "trailing_bytes")


def _kind_outcomes(rec):
    """Yield (kind, outcome) pairs a record shows: outcome is 'ok' or a refusal code."""
    op, inp, out = rec["op"], rec["input"], rec["output"]
    if op == "apply":
        res = out["result"]
        yield inp["transaction"]["kind"], "ok" if res.get("ok") else res["error"]
    elif op == "replay":
        for b, ob in zip(inp["blocks"], out["blocks"]):
            for t, r in zip(b["txs"], ob["results"]):
                yield t["kind"], "ok" if r.get("ok") else r["error"]
    elif op == "body.decode":
        yield inp["kind"], "ok" if "body" in out else out.get("error", "?")


def _errors(x, out):
    if isinstance(x, dict):
        for k, v in x.items():
            if k == "error" and isinstance(v, str):
                out.add(v)
            _errors(v, out)
    elif isinstance(x, list):
        for v in x:
            _errors(v, out)


def catalogue():
    """The distinct codes of section 15 of the specification."""
    text = SPEC.read_text()
    sec = text[text.index("## 15. Refusal codes"):text.index("## 16. Views")]
    sec = sec[:sec.index("**Names shared with the identity layer.**")]       # the table that follows names the other layer's codes
    return sorted(set(re.findall(r"`([a-z0-9_]+)`", sec)))


def compute(classes, omitted=()):
    """`omitted` are the stand-in records that AC_VECTORS_NO_STANDIN=1 left out: a requirement that only they would have met
    is reported under `skipped` and does not make the map incomplete."""
    cov = {k: {"accepted": [], "refusals": {c: [] for c in EXPECTED[k] + COMMON}} for k in KINDS}
    for cls, recs in classes.items():
        for i, rec in enumerate(recs):
            rid = f"{cls}:{i}"
            for kind, outcome in _kind_outcomes(rec):
                if kind not in cov:
                    continue
                cell = cov[kind]["accepted"] if outcome == "ok" else cov[kind]["refusals"].get(outcome)
                if cell is not None and rid not in cell[-1:]:    # a record that shows an outcome in two blocks is listed once
                    cell.append(rid)
    missing, skipped = [], []
    left_out = {(o["kind"], o["expect"]) for o in omitted}
    for k, c in cov.items():
        if not c["accepted"]:
            missing.append(f"{k}: no accepting record")
        required = set(EXPECTED[k]) | set(REQUIRED_COMMON) | ({"reserved_type"} if k in AC_KINDS else set())
        if k in ("htlc_claim", "htlc_refund"):
            required.discard("paused")          # admitted during a pause, never refused for it
        for code in sorted(required):
            if not c["refusals"][code]:
                (skipped if (k, code) in left_out else missing).append(f"{k}: no record refused with {code}")
        c["accepted"] = c["accepted"][:6]
        for code in c["refusals"]:
            c["refusals"][code] = c["refusals"][code][:6]
    seen = set()
    for cls, recs in classes.items():
        for rec in recs:
            _errors(rec["output"], seen)
    codes = catalogue() if SPEC.exists() else []
    for code in codes:
        if code not in seen and code not in NOT_IN_VECTORS:
            (skipped if code in {o["expect"] for o in omitted} else missing).append(f"catalogue: no record shows the code {code}")
    for code in NOT_IN_VECTORS:
        if code in seen:
            missing.append(f"catalogue: {code} is listed as never shown but a record shows it")
    out = {"kinds": cov, "catalogue": {"codes": len(codes), "shown": sum(1 for c in codes if c in seen), "not_in_vectors": list(NOT_IN_VECTORS)},
           "guards": {k: list(v) for k, v in GUARDS.items()}, "missing": missing, "complete": not missing}
    if omitted:
        out["standin_records_left_out"] = len(omitted)
        out["skipped"] = skipped
    return out


def main(argv):
    from . import vectors
    cov = compute(vectors.build(), vectors.omitted())
    for m in cov["missing"]:
        print("MISSING", m)
    if cov.get("standin_records_left_out"):
        print(f"{cov['standin_records_left_out']} stand-in records are left out (AC_VECTORS_NO_STANDIN=1)")
        for m in cov["skipped"]:
            print("SKIPPED", m, "(only a stand-in record shows it)")
    print("coverage complete" if cov["complete"] else "coverage incomplete")
    return 0 if cov["complete"] else 1
