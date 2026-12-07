"""Mutation check of the candidate vectors.

    python3 -B mutants.py [--only NAME] [--list] [--vectors DIR]

Each mutant is the model with one small change of a rule (a comparison, a missing check, a wrong tag, a dropped
term). The mutated model regenerates the vectors in memory and compares them with the committed files. Every mutant
ends in one of five ways, reported separately:

    vector     the regenerated vectors differ from the committed ones: the vectors alone tell the mutant apart
    invariant  the mutated model stops on its own supply check (`conservation_violation`) before the vectors are compared
    setup      a transaction of a setup is refused by the mutated model, so the fixture cannot be built
    crash      the mutated model raises an exception that is not one of the above (the mutant may be ill-typed, or the
               vector input may reach a path that fails with an exception instead of a typed refusal)
    survived   nothing differs: a rule no vector pins, or an equivalent change
    known      a survivor listed in KNOWN_SURVIVORS below, with the reason (a rule only bytes that these vectors do not carry could pin)

Only `vector` is a kill by the vectors alone. `survived` and `crash` make the exit status non-zero unless the mutant
is listed in EXPECTED_CRASH below with the exception it must raise; a survivor in KNOWN_SURVIVORS is reported as `known`. The list covers the mutation checks the
specification's plan names and the rules and limits that reviews found unpinned.
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

# name: (file, old text, new text)
MUTANTS = {
    "unlock_check_strict": ("rules_escrow.py", "if e.unlock_slot > ctx.slot:", "if e.unlock_slot >= ctx.slot:"),
    "unlock_in_future_loose": ("rules_escrow.py", "if e[\"unlock_slot\"] <= ctx.slot:", "if e[\"unlock_slot\"] < ctx.slot:"),
    "refund_needs_strictly_final": ("rules_escrow.py", "if not ctx.finalized_height >= e.expiry_height:", "if not ctx.finalized_height > e.expiry_height:"),
    "claim_allowed_at_expiry": ("rules_escrow.py", "if not ctx.finalized_height < e.expiry_height:", "if not ctx.finalized_height <= e.expiry_height:"),
    "claim_judged_by_height": ("rules_escrow.py", "if not ctx.finalized_height < e.expiry_height:", "if not ctx.height < e.expiry_height:"),
    "refund_judged_by_height": ("rules_escrow.py", "if not ctx.finalized_height >= e.expiry_height:", "if not ctx.height >= e.expiry_height:"),
    "min_lock_off_by_one": ("rules_escrow.py", "if b[\"expiry_height\"] < ctx.height + params.min_lock_blocks:", "if b[\"expiry_height\"] <= ctx.height + params.min_lock_blocks:"),
    "maker_nonce_not_advanced": ("rules_swap.py", "maker.nonce = o[\"maker_nonce\"] + 1", "maker.nonce = o[\"maker_nonce\"]"),
    "offer_signed_under_tx_tag": ("ids.py", "return sm(SIGNING_TAGS[\"offer\"], chain_id, genesis_hash, oid)", "return sm(SIGNING_TAGS[\"tx\"], chain_id, genesis_hash, oid)"),
    "asset_id_without_genesis": ("ids.py", "u64(chain_id) + genesis_hash + creator + u64(nonce))", "u64(chain_id) + creator + u64(nonce))"),
    "asset_id_without_chain_id": ("ids.py", "u64(chain_id) + genesis_hash + creator + u64(nonce))", "genesis_hash + creator + u64(nonce))"),
    "entry_surcharge_counted_once": ("fees.py", "surcharge_units = checked(addon * units)", "surcharge_units = checked(addon)"),
    "size_term_rounded_down": ("fees.py", "return -(-max(length - allowance * w, 0) // 2)", "return max(length - allowance * w, 0) // 2"),
    "offer_signatures_not_counted": ("codec.py", "n += len(tx.body[\"offer\"][\"witness\"])", "n += 0"),
    "accept_by_any_account": ("rules_assets.py", "    if slot[2] != tx.sender:\n        raise Refusal(\"not_pending_holder\")", "    if False:\n        raise Refusal(\"not_pending_holder\")"),
    "renounce_keeps_pending": ("rules_assets.py", "_set_slot(st.assets[tx.body[\"asset\"]], tx.body[\"role\"], S.RENOUNCED)", "_set_slot(st.assets[tx.body[\"asset\"]], tx.body[\"role\"], S.held(bytes(32), None))"),
    "proposal_to_holder_allowed": ("rules_assets.py", "    if tx.body[\"holder\"] == slot[1]:\n        raise Refusal(\"proposal_to_holder\")", "    if False:\n        raise Refusal(\"proposal_to_holder\")"),
    "metadata_unchanged_allowed": ("rules_assets.py", "    if tx.body[\"metadata\"] == rec.metadata:\n        raise Refusal(\"metadata_unchanged\")", "    if False:\n        raise Refusal(\"metadata_unchanged\")"),
    "feature_may_switch_off": ("milestones.py", "if key in kv and kv[key] is not True:", "if False:"),
    "min_lock_floor_not_enforced": ("milestones.py", "(chain_id in PUBLIC_CHAIN_IDS and value < PUBLIC_MIN_LOCK)", "False"),
    "zero_balance_kept": ("state.py", "if v == 0 and asset != ROOT_ASSET:", "if False:"),
    "escrow_total_zero_kept": ("state.py", "        if left:\n            self.escrow_totals[e.asset] = left", "        if True:\n            self.escrow_totals[e.asset] = left"),
    "self_trade_allowed": ("rules_swap.py", "    if o[\"maker\"] == tx.sender:\n        raise Refusal(\"swap_self_trade\")", "    if False:\n        raise Refusal(\"swap_self_trade\")"),
    "offer_expiry_inclusive": ("rules_swap.py", "if not ctx.height < o[\"expiry_height\"]:", "if not ctx.height <= o[\"expiry_height\"]:"),
    "carried_key_not_bound": ("rules_swap.py", "    if carried is not None:\n        maker.auth = (\"key\", carried)", "    if False:\n        maker.auth = (\"key\", carried)"),
    "nonce_judged_before_the_operation": ("apply.py", "    check(st, tx, ctx, params)                              # stage 3\n    base_stage(st, tx, ctx, params, root_moved(tx))         # stage 4\n", "    base_stage(st, tx, ctx, params, root_moved(tx))\n    check(st, tx, ctx, params)\n"),
    "root_balance_judged_in_the_operation": ("rules_common.py", "    if asset != ROOT_ASSET and st.balance(who, asset) < amount:", "    if st.balance(who, asset) < amount:"),
    "missing_account_has_its_own_refusal": ("rules_common.py", "    auth = _auth_of(st, tx)\n    carried = tx.witness[0].key or None\n    if auth[0] == \"none\" and tx.nonce != 1:", "    auth = _auth_of(st, tx)\n    carried = tx.witness[0].key or None\n    if st.account(tx.sender) is None:\n        raise Refusal(\"no_such_account\")\n    if auth[0] == \"none\" and tx.nonce != 1:"),
    "transfer_overflow_counts_the_fee_for_every_asset": ("codec.py", "    if kind == \"transfer\" and body[\"asset\"] == ROOT_ASSET:", "    if kind == \"transfer\":"),
    "inactive_type_is_unknown": ("codec.py", "        raise Refusal(\"reserved_type\", \"not active\")", "        raise Refusal(\"unknown_type\", \"not active\")"),
    "group_five_is_unknown": ("codec.py", "    if (group, typ) == (0, 1) or group >= 5:", "    if (group, typ) == (0, 1):"),
    "account_exists_when_listed": ("state.py", "    return any(a.balances.values()) or a.nonce > 0 or a.auth != NONE", "    return True"),
    "supply_counters_in_assets_section": ("state.py", "        out += _slot_bytes(r.authority_asset)\n", "        out += _slot_bytes(r.authority_asset) + u128(r.issued)\n"),
    "assets_section_when_non_empty": ("state.py", "        if name in FEATURE_SECTIONS and not features.get(FEATURE_SECTIONS[name]):\n            continue", "        if name in FEATURE_SECTIONS and (not features.get(FEATURE_SECTIONS[name]) or not fn(st)[4:]):\n            continue"),
    "offer_key_rows_in_entry_order": ("codec.py", "    first = entries[0]\n    if first.key:\n        if first.member != 0:\n            raise Refusal(\"key_not_allowed\")\n        if not any(first.key[32:]):\n            raise Refusal(\"key_t1_zero\")\n    if any(e.key for e in entries[1:]):\n        raise Refusal(\"key_not_allowed\")", "    if any(e.key for e in entries[1:]):\n        raise Refusal(\"key_not_allowed\")\n    first = entries[0]\n    if first.key:\n        if first.member != 0:\n            raise Refusal(\"key_not_allowed\")\n        if not any(first.key[32:]):\n            raise Refusal(\"key_t1_zero\")"),
    "floor_bound_without_units": ("milestones.py", "        units = max(eff.get(\"timeLocks.maxEntries\", 1), 1) if eff.get(\"seedbed.timeLocks\") is True and _is_int(eff.get(\"timeLocks.maxEntries\", 1)) else 1", "        units = 1"),
    "floor_bound_counts_a_count_below_one": ("milestones.py", "units = max(eff.get(\"timeLocks.maxEntries\", 1), 1) if", "units = eff.get(\"timeLocks.maxEntries\", 1) if"),
    "floor_bound_after_the_entry_rules": ("milestones.py", "        floor_bound(entries[:index + 1])                      # the earlier entries passed it: this checks the entry's values\n        _layer_check(chain_id, kv)\n", "        _layer_check(chain_id, kv)\n        floor_bound(entries[:index + 1])\n"),
    "switches_before_the_addon_object": ("milestones.py", '        for key in kv:                                        # the object `dynamicFees.addonBytes`: its names in file order,\n            if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:\n                raise Refusal("unknown_key", key)             # then the value of each name\n        for key in kv:\n            if key.startswith(ADDON_PREFIX):\n                _config_check(key, kv[key])\n        for key in FEATURE_KEYS + PARAM_KEYS_ORDER:\n            if key in kv:\n                _config_check(key, kv[key])\n', '        for key in FEATURE_KEYS + PARAM_KEYS_ORDER:\n            if key in kv:\n                _config_check(key, kv[key])\n        for key in kv:                                        # the object `dynamicFees.addonBytes`: its names in file order,\n            if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:\n                raise Refusal("unknown_key", key)             # then the value of each name\n        for key in kv:\n            if key.startswith(ADDON_PREFIX):\n                _config_check(key, kv[key])\n'),
    "config_names_unknown": ("milestones.py", "if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:", "if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS:"),
    "addon_values_before_names": ("milestones.py", "            if key.startswith(ADDON_PREFIX) and key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:\n                raise Refusal(\"unknown_key\", key)             # then the value of each name\n        for key in kv:\n            if key.startswith(ADDON_PREFIX):\n                _config_check(key, kv[key])\n", "            if key.startswith(ADDON_PREFIX):\n                if key not in ADDON_KEYS and key not in CONFIG_ADDON_KEYS:\n                    raise Refusal(\"unknown_key\", key)\n                _config_check(key, kv[key])\n"),
    "switch_type_unchecked": ("milestones.py", "        if not isinstance(value, bool):\n            raise Refusal(\"bad_value\", key)", "        if False:\n            raise Refusal(\"bad_value\", key)"),
    "parameter_64_bit_range_unchecked": ("milestones.py", "or not INT64_MIN <= value <= UINT64_MAX:", "or not INT64_MIN <= value:"),
    "layer_rules_never_run": ("milestones.py", "        _layer_check(chain_id, kv)\n    if entries", "    if entries"),
    "layer_rules_before_config_checks": ("milestones.py", "        for key in kv:\n            if key.startswith(NAMESPACES)", "        try:\n            _layer_check(chain_id, kv)\n        except TypeError:\n            pass\n        for key in kv:\n            if key.startswith(NAMESPACES)"),
    "layer_namespace_key_accepted": ("milestones.py", "if key.startswith(NAMESPACES) and key not in FEATURE_KEYS and key not in PARAM_KEYS_ORDER:", "if False:"),
    "floor_bound_with_an_assumed_base_rate": ("milestones.py", "        if \"dynamicFees.minFee\" not in eff:                    # config.md: the check is made only once a minFee is in force\n            continue\n        min_fee, limit = eff[\"dynamicFees.minFee\"],", "        min_fee, limit = eff.get(\"dynamicFees.minFee\", 2 ** 100),"),
    # the pause filter sits after the witness and before the operation's own rules
    "pause_filter_before_the_witness": ("apply.py", "    witness_stage(st, tx, params)                           # stage 2\n    pause_filter(tx, ctx)                                   # stage 3, first: after the witness, before the operation's rules\n", "    pause_filter(tx, ctx)\n    witness_stage(st, tx, params)\n"),
    "pause_filter_after_the_operation_rules": ("apply.py", "    pause_filter(tx, ctx)                                   # stage 3, first: after the witness, before the operation's rules\n    check, effects = handler\n    check(st, tx, ctx, params)                              # stage 3\n", "    check, effects = handler\n    check(st, tx, ctx, params)\n    pause_filter(tx, ctx)\n"),
    "config_names_range_unchecked": ("milestones.py", "    elif not _is_int(value) or not 0 <= value <= ADDON_MAX:", "    elif not _is_int(value) or (not 0 <= value <= ADDON_MAX and key not in CONFIG_ADDON_KEYS):"),
    "floor_bound_ignores_config_names": ("milestones.py", "if k.startswith(ADDON_PREFIX) and _is_int(v) and k != ADDON_PREFIX + \"timeLockTransfer\"", "if k in ADDON_KEYS and _is_int(v) and k != ADDON_PREFIX + \"timeLockTransfer\""),
    "balance_cover_is_a_comparison": ("rules_common.py", "    needed = checked(tx.fee + root_moved)", "    needed = tx.fee + root_moved"),
    "claim_ids_found_before_the_other_tests": ("rules_escrow.py", "    entries = [_open_entry(st, i, b[\"asset\"], \"time_lock\") for i in b[\"ids\"]]", "    for i in b[\"ids\"]:\n        if st.escrow.get(i) is None:\n            raise Refusal(\"escrow_entry_not_found\")\n    entries = [_open_entry(st, i, b[\"asset\"], \"time_lock\") for i in b[\"ids\"]]"),
    "swap_taker_key_not_introduced": ("rules_common.py", "    if introduces_key(st, tx):\n        check_key_introduction(st, tx.witness[0].key)\n    units, floor", "    if introduces_key(st, tx) and tx.kind != \"swap\":\n        check_key_introduction(st, tx.witness[0].key)\n    units, floor"),
    "offer_version_outside_u8_is_malformed": ("offerfile.py", "    if version != 1:\n        raise Refusal(\"invalid_offer_version\")", "    if not 0 <= version < 256:\n        raise Refusal(\"offer_file_malformed\")\n    if version != 1:\n        raise Refusal(\"invalid_offer_version\")"),
    "offer_file_assets_before_amounts": ("offerfile.py", "    ga = _hex(give_asset, 32)\n    gam = base.parse_amount(give_amount)\n    wa = _hex(want_asset, 32)\n    wam = base.parse_amount(want_amount)", "    ga = _hex(give_asset, 32)\n    wa = _hex(want_asset, 32)\n    gam = base.parse_amount(give_amount)\n    wam = base.parse_amount(want_amount)"),
    "offer_id_of_another_type_is_malformed": ("offerfile.py", "    if \"offerId\" in f and f[\"offerId\"] != ids.offer_id(o).hex():", "    if \"offerId\" in f and not isinstance(f[\"offerId\"], str):\n        raise Refusal(\"offer_file_malformed\")\n    if \"offerId\" in f and f[\"offerId\"] != ids.offer_id(o).hex():"),
    "offer_file_bad_hex_is_malformed": ("offerfile.py", "        raise Refusal(\"bad_hex\")\n    if length is None:", "        raise Refusal(\"offer_file_malformed\")\n    if length is None:"),
    "offer_file_bad_length_is_malformed": ("offerfile.py", "        raise Refusal(\"bad_length\")\n    return bytes.fromhex(text)", "        raise Refusal(\"offer_file_malformed\")\n    return bytes.fromhex(text)"),
    "offer_file_odd_witness_is_not_hex_error": ("offerfile.py", "        if len(text) % 2:\n            raise Refusal(\"bad_hex\")", "        if len(text) % 2:\n            raise Refusal(\"bad_length\")"),
    "offer_file_length_before_characters": ("offerfile.py", "    if any(c not in \"0123456789abcdef\" for c in text):\n        raise Refusal(\"bad_hex\")\n    if length is None:", "    if length is not None and len(text) != 2 * length:\n        raise Refusal(\"bad_length\")\n    if any(c not in \"0123456789abcdef\" for c in text):\n        raise Refusal(\"bad_hex\")\n    if length is None:"),
    "params_at_defaults_the_entry_limit": ("milestones.py", "    p.max_entries = p.min_entry_whole_units = p.min_lock_blocks = None", "    p.max_entries = 256\n    p.min_entry_whole_units = p.min_lock_blocks = None"),
    "offer_flag_is_an_integer": ("offerfile.py", "is_int = lambda x: type(x) is int            # a JSON flag is not an integer", "is_int = lambda x: isinstance(x, int)"),
    "distribution_entry_checked_before_it_is_whole": ("codec.py", "            recipient = r.take(32)\n            amount = r.u128()\n            running = fields.check_distribution_entry(recipient, amount, previous, running, supply)", "            recipient = r.take(32)\n            if previous is not None and recipient <= previous:\n                raise Refusal(\"invalid_distribution\", \"order\")\n            amount = r.u128()\n            running = fields.check_distribution_entry(recipient, amount, previous, running, supply)"),
    "depth_check_recursive_limit": ("docs.py", "    except RecursionError:\n        raise Refusal(\"too_deep\") from None", "    except RecursionError:\n        raise Refusal(\"not_json\") from None"),
    "validator_key_allowed": ("rules_common.py", "    if any(role in S.VALIDATOR_ROLES for role, _ in held):\n        raise Refusal(\"key_is_validator_key\")", "    if False:\n        raise Refusal(\"key_is_validator_key\")"),
    "key_in_use_ignored": ("rules_common.py", "    if any(role in ACCOUNT_SIDE_ROLES for role, _ in held):\n        raise Refusal(\"key_in_use\")", "    if False:\n        raise Refusal(\"key_in_use\")"),
    "member_counts_as_in_use": ("rules_common.py", "ACCOUNT_SIDE_ROLES = (S.ROLE_ACCOUNT, S.ROLE_SECOND, S.ROLE_PROVEN)", "ACCOUNT_SIDE_ROLES = (S.ROLE_ACCOUNT, S.ROLE_SECOND, S.ROLE_PROVEN, S.ROLE_MEMBER)"),
    "proven_does_not_count_as_in_use": ("rules_common.py", "ACCOUNT_SIDE_ROLES = (S.ROLE_ACCOUNT, S.ROLE_SECOND, S.ROLE_PROVEN)", "ACCOUNT_SIDE_ROLES = (S.ROLE_ACCOUNT, S.ROLE_SECOND)"),
    "swap_key_not_introduced": ("rules_swap.py", "        check_key_introduction(st, carried)\n    elif carried is not None:", "        pass\n    elif carried is not None:"),
    "carried_key_not_introduced": ("rules_common.py", "    if introduces_key(st, tx):\n        check_key_introduction(st, tx.witness[0].key)", "    if False:\n        check_key_introduction(st, tx.witness[0].key)"),
    "swap_binds_key_as_proven_too": ("rules_swap.py", "        st.key_index.setdefault(base.key_id_of(carried), set()).add((S.ROLE_ACCOUNT, o[\"maker\"]))", "        st.key_index.setdefault(base.key_id_of(carried), set()).update({(S.ROLE_ACCOUNT, o[\"maker\"]), (S.ROLE_PROVEN, o[\"maker\"])})"),
    "offer_signature_never_checked": ("apply.py", "    embedded = rules_swap.EMBEDDED.get(tx.kind)\n    if embedded is not None:\n        embedded(st, tx, ctx, params)                       # stage 5\n", "    embedded = None\n"),
    "fee_burn_part_wrong": ("fees.py", "return fee * params.fee_basis_points // 10_000", "return fee * params.fee_basis_points // 10_001"),
    "pause_admits_time_lock_claim": ("params.py", "PAUSE_ADMITTED = (\"htlc_claim\", \"htlc_refund\")", "PAUSE_ADMITTED = (\"htlc_claim\", \"htlc_refund\", \"time_lock_claim\")"),
    "pause_refuses_htlc_claim": ("params.py", "PAUSE_ADMITTED = (\"htlc_claim\", \"htlc_refund\")", "PAUSE_ADMITTED = (\"htlc_refund\",)"),
    "claim_credits_submitter": ("rules_escrow.py", "e = st.close_escrow(tx.body[\"escrow_id\"])\n    st.credit(e.recipient, e.asset, e.amount)\n    _close_record(st, e, tx, ctx, \"claimed\", tx.body[\"secret\"])", "e = st.close_escrow(tx.body[\"escrow_id\"])\n    st.credit(tx.sender, e.asset, e.amount)\n    _close_record(st, e, tx, ctx, \"claimed\", tx.body[\"secret\"])"),
    "refund_by_any_account": ("rules_escrow.py", "    if e.sender != tx.sender:\n        raise Refusal(\"not_lock_sender\")", "    if False:\n        raise Refusal(\"not_lock_sender\")"),
    "secret_checked_after_expiry": ("rules_escrow.py", "    if sha256(b[\"secret\"]) != e.hash_lock:\n        raise Refusal(\"htlc_secret_mismatch\")\n    if not ctx.finalized_height < e.expiry_height:\n        raise Refusal(\"htlc_expired\")", "    if not ctx.finalized_height < e.expiry_height:\n        raise Refusal(\"htlc_expired\")\n    if sha256(b[\"secret\"]) != e.hash_lock:\n        raise Refusal(\"htlc_secret_mismatch\")"),
    "minimum_entry_per_asset_ignored": ("rules_escrow.py", "minimum = params.min_entry_base_units(rec.decimals)", "minimum = params.min_entry_base_units(0)"),
    "amounts_checked_after_slots": ("rules_escrow.py", "    for e in b[\"entries\"]:\n        if e[\"amount\"] < minimum:\n            raise Refusal(\"entry_below_minimum\")\n    for e in b[\"entries\"]:\n        if e[\"unlock_slot\"] <= ctx.slot:\n            raise Refusal(\"unlock_not_in_future\")", "    for e in b[\"entries\"]:\n        if e[\"unlock_slot\"] <= ctx.slot:\n            raise Refusal(\"unlock_not_in_future\")\n    for e in b[\"entries\"]:\n        if e[\"amount\"] < minimum:\n            raise Refusal(\"entry_below_minimum\")"),
    "last_slot_off_by_one": ("fields.py", "LAST_SLOT = HEADER_TIMESTAMP_MAX // BLOCK_TIME", "LAST_SLOT = HEADER_TIMESTAMP_MAX // BLOCK_TIME + 1"),
    "name_allows_rtl_override": ("fields.py", "(0x202A, 0x202E), (0x2060, 0x206F)", "(0x2060, 0x206F)"),
    "uri_allows_http": ("fields.py", "URI_SCHEMES = (b\"https://\", b\"ipfs://\")", "URI_SCHEMES = (b\"https://\", b\"ipfs://\", b\"http://\")"),
    "symbol_allows_lowercase": ("fields.py", "0x41 <= c <= 0x5A or 0x30 <= c <= 0x39", "0x41 <= c <= 0x7A or 0x30 <= c <= 0x39"),
    "burn_minimum_dropped": ("rules_assets.py", "if b[\"asset\"] == ROOT_ASSET and b[\"amount\"] < params.burn_minimum:", "if False:"),
    "burn_not_counted": ("rules_assets.py", "    rec.burned += b[\"amount\"]\n    rec.hosted -= b[\"amount\"]", "    rec.hosted -= b[\"amount\"]"),
    # rules and limits that the first review round found unpinned
    "key_address_unchecked": ("codec.py", "        if address_of(first.key) != sender:\n            raise Refusal(\"key_address_mismatch\")", "        if False:\n            raise Refusal(\"key_address_mismatch\")"),
    "time_lock_claim_in_one_pass": ("rules_escrow.py", "    entries = [_open_entry(st, i, b[\"asset\"], \"time_lock\") for i in b[\"ids\"]]\n    for e in entries:\n        if e.unlock_slot > ctx.slot:\n            raise Refusal(\"time_lock_not_unlocked\")", "    for i in b[\"ids\"]:\n        e = _open_entry(st, i, b[\"asset\"], \"time_lock\")\n        if e.unlock_slot > ctx.slot:\n            raise Refusal(\"time_lock_not_unlocked\")"),
    "genesis_judged_after_nonce": ("codec.py", "    if genesis:\n        raise Refusal(\"genesis_type_not_allowed\")\n    nonce = r.u64()\n    if nonce == 0:\n        raise Refusal(\"nonce_zero\")", "    nonce = r.u64()\n    if nonce == 0:\n        raise Refusal(\"nonce_zero\")\n    if genesis:\n        raise Refusal(\"genesis_type_not_allowed\")"),
    "metadata_unchanged_before_holder": ("rules_assets.py", "    _holder_check(rec.authority_asset, tx.sender)\n    if tx.body[\"metadata\"] == rec.metadata:\n        raise Refusal(\"metadata_unchanged\")", "    if tx.body[\"metadata\"] == rec.metadata:\n        raise Refusal(\"metadata_unchanged\")\n    _holder_check(rec.authority_asset, tx.sender)"),
    "maker_nonce_maximum_accepted": ("rules_swap.py", "if nonce != o[\"maker_nonce\"] or nonce >= base.U64:", "if nonce != o[\"maker_nonce\"]:"),
    "name_leading_space_allowed": ("fields.py", "if text.startswith(\" \") or text.endswith(\" \") or \"  \" in text:", "if text.endswith(\" \") or \"  \" in text:"),
    "name_trailing_space_allowed": ("fields.py", "if text.startswith(\" \") or text.endswith(\" \") or \"  \" in text:", "if text.startswith(\" \") or \"  \" in text:"),
    "name_double_space_allowed": ("fields.py", "if text.startswith(\" \") or text.endswith(\" \") or \"  \" in text:", "if text.startswith(\" \") or text.endswith(\" \"):"),
    "name_no_break_space_allowed": ("fields.py", "SPACE_SEPARATORS = (0x00A0, 0x1680,", "SPACE_SEPARATORS = (0x1680,"),
    "name_ideographic_space_allowed": ("fields.py", "0x202F, 0x205F, 0x3000)", "0x202F, 0x205F)"),
    "name_en_quad_range_short": ("fields.py", "0x2008, 0x2009, 0x200A,", "0x2008, 0x2009,"),
    # the readers of the metadata document and the verified list: every limit at the limit and over it
    "number_value_tested": ("docs.py", "    return _Number(token)", "    v = float(token)\n    if v in (float(\"inf\"), float(\"-inf\")):\n        raise Refusal(\"bad_number\")\n    return _Number(token)"),
    "number_token_limit_65": ("docs.py", "MAX_NUMBER_TOKEN = 64", "MAX_NUMBER_TOKEN = 65"),
    "metadata_size_limit_over": ("docs.py", "MAX_METADATA_BYTES = 65536", "MAX_METADATA_BYTES = 65537"),
    "list_size_limit_over": ("docs.py", "MAX_LIST_BYTES = 1 << 22", "MAX_LIST_BYTES = (1 << 22) + 1"),
    "depth_limit_5": ("docs.py", "MAX_DEPTH = 4", "MAX_DEPTH = 5"),
    "links_limit_17": ("docs.py", "MAX_LINKS = 16", "MAX_LINKS = 17"),
    "description_limit_1001": ("docs.py", "\"description\": 1000", "\"description\": 1001"),
    "label_limit_65": ("docs.py", "\"label\": 64", "\"label\": 65"),
    "uri_limit_257": ("docs.py", "\"uri\": 256", "\"uri\": 257"),
    "contact_limit_129": ("docs.py", "\"contact\": 128", "\"contact\": 129"),
    "list_name_limit_65": ("docs.py", "\"name\": 64", "\"name\": 65"),
    "publisher_limit_65": ("docs.py", "\"publisher\": 64", "\"publisher\": 65"),
    "reason_limit_201": ("docs.py", "\"reason\": 200", "\"reason\": 201"),
    "extension_name_limit_33": ("docs.py", "EXT_NAME = re.compile(r\"[a-z][A-Za-z0-9]{0,31}\")", "EXT_NAME = re.compile(r\"[a-z][A-Za-z0-9]{0,32}\")"),
    "list_entries_limit_10001": ("docs.py", "len(entries) > 10000", "len(entries) > 10001"),
    "symbol_surrogate_unchecked": ("docs.py", "        if not _plain(e[\"symbol\"]):", "        if False:"),
    "list_missing_entries_is_bad_list": ("docs.py", "entries = doc.get(\"entries\")", "if \"entries\" not in doc:\n        raise Refusal(\"bad_list\")\n    entries = doc[\"entries\"]"),
    "extension_names_lowercase_only": ("docs.py", "EXT_NAME = re.compile(r\"[a-z][A-Za-z0-9]{0,31}\")", "EXT_NAME = re.compile(r\"[a-z][a-z0-9]{0,31}\")"),
    # the exit and the distribution list
    "exit_of_root_allowed": ("rules_assets.py", "    if b[\"asset\"] == ROOT_ASSET:\n        raise Refusal(\"root_cannot_exit\")", "    if False:\n        raise Refusal(\"root_cannot_exit\")"),
    "exit_counts_as_burned": ("rules_assets.py", "    rec.migrated_out += b[\"amount\"]\n", "    rec.burned += b[\"amount\"]\n"),
    "exit_not_lowering_hosted": ("rules_assets.py", "    rec.migrated_out += b[\"amount\"]\n    rec.hosted -= b[\"amount\"]\n", "    rec.migrated_out += b[\"amount\"]\n"),
    "exit_whole_balance_refused": ("rules_assets.py", "    holding_check(st, tx.sender, b[\"asset\"], b[\"amount\"])\n\n\ndef effects_exit", "    if st.balance(tx.sender, b[\"asset\"]) <= b[\"amount\"]:\n        raise Refusal(\"insufficient_balance\")\n\n\ndef effects_exit"),
    "exit_allowed_in_pause": ("params.py", "PAUSE_ADMITTED = (\"htlc_claim\", \"htlc_refund\")", "PAUSE_ADMITTED = (\"htlc_claim\", \"htlc_refund\", \"asset_exit\")"),
    "exit_zero_amount_allowed": ("fields.py", "def check_exit_amount(a):\n    if a < 1:", "def check_exit_amount(a):\n    if a < 0:"),
    "exit_surcharge_nonzero": ("params.py", "\"swap\": 0, \"assetExit\": 0,", "\"swap\": 0, \"assetExit\": 1,"),
    "htlc_without_enforced_finality": ("milestones.py", "\"seedbed.htlc\": (\"seedbed.timeLocks\", RULES_FROM),", "\"seedbed.htlc\": (\"seedbed.timeLocks\",),"),
    "exit_key_not_required": ("milestones.py", "\"authority_cancel\", \"authority_renounce\", \"asset_exit\")],", "\"authority_cancel\", \"authority_renounce\")],"),
    "exit_read_counts_a_burn": ("exitread.py", "    if tx.kind != \"asset_exit\":", "    if tx.kind not in (\"asset_exit\", \"burn\"):"),
    "exit_read_counts_root_exit": ("exitread.py", "\"counted_as\": None if is_root else \"migrated_out\"", "\"counted_as\": \"migrated_out\""),
    "exit_read_memo_dropped": ("exitread.py", "\"memo\": {\"text\": tx.memo.decode(\"utf-8\"), \"hex\": tx.memo.hex()}", "\"memo\": {\"text\": \"\", \"hex\": \"\"}"),
    "list_sum_unchecked": ("fields.py", "    if running > supply:", "    if False:"),
    "list_unsorted_allowed": ("fields.py", "    if previous is not None and recipient <= previous:", "    if False:"),
    "list_repeat_allowed": ("fields.py", "    if previous is not None and recipient <= previous:", "    if previous is not None and recipient < previous:"),
    "list_zero_amount_allowed": ("fields.py", "    if amount < 1:\n        raise Refusal(\"invalid_distribution\", \"amount\")", "    if False:\n        raise Refusal(\"invalid_distribution\", \"amount\")"),
    "list_count_limit_257": ("fields.py", "DIST_MAX = 256", "DIST_MAX = 257"),
    "list_remainder_dropped": ("rules_assets.py", "    if remainder:\n        credits[sender] = credits.get(sender, 0) + remainder", "    if False:\n        credits[sender] = credits.get(sender, 0) + remainder"),
    "list_creator_entry_replaced": ("rules_assets.py", "credits[sender] = credits.get(sender, 0) + remainder", "credits[sender] = remainder"),
    "list_sum_equal_to_supply_refused": ("fields.py", "    if running > supply:", "    if running >= supply:"),
    "digest_without_migrated_out": ("state.py", "u128(r.issued) + u128(r.burned) + u128(r.migrated_out) + u128(r.hosted)", "u128(r.issued) + u128(r.burned) + u128(r.hosted)"),
    # the offer file's address decoder
    "address_wrong_network_is_bad_format": ("offerfile.py", "raise Refusal(\"wrong_network\" if hrp in (\"ice\", \"tice\") else \"bad_format\")", "raise Refusal(\"bad_format\")"),
    "address_length_51_accepted": ("offerfile.py", "    if len(body) != 52:\n        raise Refusal(\"bad_length\")", "    if len(body) not in (51, 52):\n        raise Refusal(\"bad_length\")"),
    "address_padding_is_bad_length": ("offerfile.py", "    if raw is None:\n        raise Refusal(\"bad_padding\")", "    if raw is None:\n        raise Refusal(\"bad_length\")"),
    "address_length_limit_off": ("offerfile.py", "or len(text) > 90:", "or len(text) > 200:"),
    "address_mixed_case_allowed": ("offerfile.py", "    if text != text.lower() and text != text.upper():\n        raise Refusal(\"mixed_case\")", "    if False:\n        raise Refusal(\"mixed_case\")"),
}


# Survivors accepted with their reason. A mutant belongs here only when pinning it needs a record with cut bytes, which these
# vectors do not carry; a mutant that only lacks a record does not.
KNOWN_SURVIVORS = {
    "distribution_entry_checked_before_it_is_whole": "section 4.1 (reading order): an entry cut inside its recipient or its amount is "
                                                     "`truncated`; only a record with cut bytes tells the two orders apart (a real-bytes case, not a model record)",
}


# Mutants that end in an exception on purpose: the vector input drives the mutated model into a failure that the real
# model answers with a typed refusal. name -> the exception text the run must show.
EXPECTED_CRASH = {
    "symbol_surrogate_unchecked": "UnicodeEncodeError",         # an exception instead of the typed refusal bad_entry
    "maker_nonce_maximum_accepted": "ValueError: u64",           # the maker's nonce would become 2^64, which cannot be stored
    "list_sum_unchecked": "ValueError: u128",                   # a list above the supply reaches a credit above 2^128, which cannot be encoded
}


VECTORS = os.path.abspath(os.path.join(HERE, "..", "..", "vectors", "ac"))


def run(name, spec):
    f, old, new = spec
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, "model")
        shutil.copytree(HERE, dst, ignore=shutil.ignore_patterns("__pycache__", "indep", "tests"))
        path = os.path.join(dst, "seedbed", f)
        text = open(path).read()
        if text.count(old) != 1:
            return "bad-mutant", f"the text occurs {text.count(old)} times"
        open(path, "w").write(text.replace(old, new))
        # compare against the committed vectors; the model is at <tmp>/model, the vectors at the real repository
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", SEEDBED_NO_EXPECT="1")   # the vectors alone must tell the mutant apart
        real = os.path.abspath(os.path.join(HERE, "..", ".."))
        code = ("import sys, pathlib; sys.path.insert(0, %r); from seedbed import vectors, coverage; "
                "vectors.SPEC = pathlib.Path(%r); coverage.SPEC = pathlib.Path(%r)\n"
                "try:\n"
                "    bad, extra = vectors.check(%r)\n"
                "except BaseException as e:\n"
                "    print('EXC ' + type(e).__name__ + ': ' + str(e)[:300]); sys.exit(3)\n"
                "sys.exit(1 if (bad or extra) else 0)\n"
                % (dst, os.path.join(real, "docs", "spec", "assets.md"), os.path.join(real, "docs", "spec", "assets.md"), VECTORS))
        r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env=env, timeout=1800)
        if r.returncode == 0:
            return "survived", ""
        if r.returncode == 1:
            return "vector", "vectors differ"
        msg = (r.stdout.strip().splitlines() or [r.stderr.strip()[-200:]])[-1][:160]
        if "conservation_violation" in msg:
            return "invariant", msg
        if "setup transaction refused" in msg:
            return "setup", msg
        return "crash", msg


def main(argv):
    global VECTORS
    if "--list" in argv:
        print("\n".join(MUTANTS))
        return 0
    if "--vectors" in argv:
        VECTORS = os.path.abspath(argv[argv.index("--vectors") + 1])
    elif os.environ.get("AC_VECTORS_NO_STANDIN") == "1":
        print("skipped: AC_VECTORS_NO_STANDIN=1 and no --vectors DIR. The mutated models would be compared with vectors/ac, which holds the\n"
              "stand-in records; give a set written with the switch (python3 -B -m seedbed vectors --out DIR) as --vectors DIR. A mutant\n"
              "that only a stand-in record tells apart then survives, and is reported as such.")
        return 0
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    counts = {}
    problems = 0
    for name, spec in MUTANTS.items():
        if only and name != only:
            continue
        status, why = run(name, spec)
        if status == "crash" and name in EXPECTED_CRASH and EXPECTED_CRASH[name] in why:
            status = "crash-expected"
        elif status == "survived" and name in KNOWN_SURVIVORS:
            status, why = "known", KNOWN_SURVIVORS[name]
        elif status in ("crash", "survived", "bad-mutant"):
            problems += 1
        print(f"{status:14} {name:38} {why}", flush=True)
        counts[status] = counts.get(status, 0) + 1
    total = sum(counts.values())
    print(f"{total} mutants: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    return 0 if problems == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
