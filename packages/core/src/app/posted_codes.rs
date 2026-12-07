//! Which refusals of a posted block are a fault that needs no local state.
//!
//! A peer that posts a block and has it refused as invalid is given the offence of a refused
//! body only for a fault no honest peer can make, whatever the node's own view is: the bytes
//! alone, read with the protocol's constants, show it. A fault that depends on anything the node
//! holds or reads (its tip, its state, its schedule, its clock, its milestone list, the key its
//! state lists for a producer or a sender) is refused without a ban, because an honest peer on
//! another fork, or one ahead of or behind the node, posts such a block as a matter of course.
//!
//! The decision is made on the refusal code, in [`POSTED_CODES`], the one table of this module.
//! A code that is not listed is not a ban. The test of this module reads the codes of the block
//! processor, the state's header judge and rules, the block and transaction decoders and the
//! witness check, and fails for a code that is not in the table, so that a new code forces a
//! decision. The table with the reason for each row is also kept in a note of the lane's handover
//! (`POSTED-BAN-CODES.md`).
//!
//! The rule applied to each code: the offence is given when the code is fixed by the bytes of
//! the block and the fixed layouts and constants of the protocol (a length, a width, an order, a
//! count or a size over a maximum, or an amount under a minimum, that the release fixes; a
//! deadline in the bytes judged against the block's own header height; a proof checked against
//! the key the transaction's own bytes carry); it is not given when the code reads a list that
//! a milestone sets (versions, formats, finality, banned words), a registry that a later
//! version may extend (types, roles, assets, enumerations), the node's tip, schedule, clock or
//! state, or a signature checked against a key the node's state lists. A code that the
//! processor gives for more than one cause is decided for the cause that depends on the node's
//! view.
//!
//! A bound (a maximum or a minimum) is decided by where it comes from ([`BOUNDS`]): a bound of
//! the milestone table the release fixes (`milestones.json`, read under the entry in force for
//! the block's round, never set by a vote or by the chain's state) or of a protocol constant is a ban when it is
//! broken; a bound that any state sets, wholly or in part, stays no ban, and so does a code
//! that mixes the two (`amount_overflow`). No code gives the offence for a limit that state
//! sets, wholly or in part. A floor that reads state (`fee_too_low`) is not in the table of
//! bounds and is no ban.
//!
//! Two codes of stage 3 are decided by the claim's own bytes and the block's header, with no
//! record read: `claim_not_first` (the claim's nonce is not 1) and `authorization_expired` (the
//! header's height is at or past the expiry in the claim's bytes). Each row names the line.
//!
//! PROVISIONAL: a policy of the node, not a rule of the chain.

/// One refusal code a posted block can carry, and whether it gives the offence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostedCode {
    /// The refusal's stable code.
    pub code: &'static str,
    /// The row of the block processing (`blocks.md`, Validity) or the stage of the transaction
    /// that gives it.
    pub row: &'static str,
    /// Whether the offence is given: the fault needs no local state.
    pub ban: bool,
    /// Why, in one line.
    pub reason: &'static str,
}

const fn ban(code: &'static str, row: &'static str, reason: &'static str) -> PostedCode {
    PostedCode {
        code,
        row,
        ban: true,
        reason,
    }
}

const fn spared(code: &'static str, row: &'static str, reason: &'static str) -> PostedCode {
    PostedCode {
        code,
        row,
        ban: false,
        reason,
    }
}

const LIST: &str = "reads a list or limit a milestone sets";
const EXTENSIBLE: &str = "reads a registry a later version may extend";
const STATE: &str = "a rule of the node's state";
const GENESIS: &str = "the genesis path, which a posted block does not take";
const ASSET_RELEASE: &str = "a body of the asset release, which no network of this build takes";
const KEY: &str = "checked against a key the node's state lists";
const CARRIED_KEY: &str = "judged against the key the transaction's own bytes carry, with \
the sender and nonce from the bytes and the chain's constants";
const BYTES: &str = "fixed by the bytes and the protocol's constants";

/// Every refusal code a posted block can carry, with the decision. See the module.
pub const POSTED_CODES: &[PostedCode] = &[
    // Row 0, the block (the codecs of `heartwood-crypto`).
    spared(
        "header_version_unlisted",
        "0 block",
        "the version list is a milestone's: a peer may be past a milestone the node lacks",
    ),
    ban(
        "truncated",
        "0 block, 0 transaction",
        "the bytes end inside a fixed layout",
    ),
    ban(
        "trailing_bytes",
        "0 block, 0 transaction",
        "bytes are left after a fixed layout",
    ),
    spared(
        "reserved_field_nonzero",
        "0 block",
        "finality is switched on by a milestone the node may not have reached",
    ),
    ban(
        "bad_scheme",
        "0 block, 0 transaction",
        "a scheme byte other than the one scheme the layouts name",
    ),
    ban(
        "bad_signature_length",
        "0 block, 0 transaction",
        "a signature length other than the scheme's fixed length",
    ),
    ban(
        "bad_block_witness",
        "0 block",
        "the genesis witness is not the three fixed bytes",
    ),
    spared(
        "bad_genesis_header",
        "0 genesis",
        "compared with the genesis table the node holds; the genesis path",
    ),
    // Rows 1 to 5, the header against the tip (`State::judge_header_in`).
    spared(
        "bad_height",
        "1",
        "the node's tip: a peer ahead of or behind the node posts such a block",
    ),
    spared(
        "bad_previous",
        "2, 0 genesis",
        "the node's tip: a peer on another fork posts such a block",
    ),
    spared(
        "bad_slot",
        "4",
        "the parent the node holds: a peer on another fork has another parent",
    ),
    spared(
        "wrong_producer",
        "5",
        "the node's schedule: a peer on another fork has another schedule",
    ),
    // After row 5, the rules of the lifted finality fields (`processor::header_fields`).
    spared(
        "previous_forged_height_not_below_height",
        "5, lifted finality fields",
        "judged only once a milestone lifts the fields, which the node may not have reached",
    ),
    spared(
        "set_hash_mismatch",
        "5, lifted finality fields",
        "the seated set and keys of the node's state: a peer on another fork has another set",
    ),
    // Then, where finality is enforced, rules 2 and 3 (`processor::finality_rules`); the block
    // witness decides on the refusal path whether the block or its copy is at fault.
    spared(
        "max_height_prevoted_unexpected",
        "5, enforced finality",
        "the tally of the node's state: a peer on another fork expects another height",
    ),
    spared(
        "previous_forged_height_below_latest",
        "5, enforced finality",
        "the node's chain below the block: a peer on another fork holds other blocks",
    ),
    // Row 6, the body against the header (`processor::body`).
    // Maximum from the fixed milestone table (`block.maxTransactions`, `block.maxPayload`),
    // read at the node's next height, which rows 1 to 5 have shown to be the block's.
    ban(
        "too_many_transactions",
        "6",
        "a count over `block.maxTransactions`, a maximum of the release's milestone table",
    ),
    ban(
        "payload_too_large",
        "6",
        "a size over `block.maxPayload`, a maximum of the release's milestone table",
    ),
    spared(
        "payload_length_mismatch",
        "6",
        "an invalid block only when the witness also fails under the node's key: on the line",
    ),
    spared(
        "total_fee_mismatch",
        "6",
        "an invalid block only when the witness also fails under the node's key: on the line",
    ),
    spared(
        "payload_root_mismatch",
        "6",
        "an invalid block only when the witness also fails under the node's key: on the line",
    ),
    spared(
        "witness_root_mismatch",
        "6",
        "an invalid block only when the witness also fails under the node's key: on the line",
    ),
    // Mixed: the 128-bit range of the decoder's sums (a protocol constant) and the node's
    // balance sums (state) share the code, so it stays no ban (listed in `BOUNDS`).
    spared(
        "amount_overflow",
        "6, 8",
        "mixed: the 128-bit range (a constant) and the node's balance sums (state); no ban",
    ),
    // Row 7, the block witness.
    spared(
        "bad_block_signature",
        "7",
        "checked against the producer key the node's state lists: on the line",
    ),
    // Row 0, the transactions (the decoders of `heartwood-crypto`).
    // Maximum from the fixed milestone table (`block.maxTransactionBytes`), read at the height
    // the header names.
    ban(
        "tx_too_large",
        "0 transaction",
        "a size over `block.maxTransactionBytes`, a maximum of the release's milestone table",
    ),
    spared("format_unlisted", "0 transaction", LIST),
    spared("reserved_type", "0 transaction", EXTENSIBLE),
    spared("unknown_type", "0 transaction", EXTENSIBLE),
    spared(
        "genesis_type_not_allowed",
        "0 transaction, genesis",
        GENESIS,
    ),
    ban("nonce_zero", "0 transaction", BYTES),
    ban("nonce_zero_only", "0 transaction", BYTES),
    ban("sender_not_zero", "0 transaction", BYTES),
    ban("fee_not_zero", "0 transaction", BYTES),
    ban("memo_not_empty", "0 transaction", BYTES),
    ban("bad_utf8", "0 transaction", BYTES),
    ban("witness_count_zero", "0 transaction", BYTES),
    // Maximum from the fixed milestone table (`multisig.maxKeys`), in the witness of a
    // transaction and in the authorization of a name claim.
    ban(
        "witness_count_high",
        "0 transaction",
        "more entries than `multisig.maxKeys`, a maximum of the release's milestone table",
    ),
    ban("witness_count_unexpected", "0 transaction", BYTES),
    // Maximum from the fixed milestone table (`multisig.maxKeys` bounds a member index).
    ban(
        "member_out_of_range",
        "0 transaction",
        "a member index at or over `multisig.maxKeys`, a maximum of the release's milestone table",
    ),
    ban("member_order", "0 transaction", BYTES),
    ban("bad_key_length", "0 transaction", BYTES),
    ban("key_missing", "0 transaction", BYTES),
    ban("key_t1_zero", "0 transaction", BYTES),
    ban("key_address_mismatch", "0 transaction", BYTES),
    ban("key_not_allowed", "0 transaction", BYTES),
    ban("not_canonical", "0 transaction", BYTES),
    // Row 0, the bodies of the operations.
    spared("asset_not_accepted", "0 transaction", EXTENSIBLE),
    // A range, so a minimum as well as a maximum. Its bounds are from the fixed milestone table
    // (`vote.minEntries` and `vote.maxEntries`, `multisig.maxKeys`, and for the genesis issuance
    // `block.maxTransactionBytes`) or from protocol constants (1 and 256 lines of a transfer, 2
    // members of a multisig registration); no cause reads state.
    ban(
        "count_out_of_range",
        "0 transaction, genesis",
        "a count outside a range the release's milestone table or the protocol's constants fix",
    ),
    ban("amount_zero", "0 transaction", BYTES),
    ban("not_increasing", "0 transaction, genesis", BYTES),
    ban("role_mismatch", "0 transaction", BYTES),
    ban("retired_role", "0 transaction", BYTES),
    spared("unknown_role", "0 transaction", EXTENSIBLE),
    spared("bad_flag", "0 transaction", EXTENSIBLE),
    ban("bad_name", "0 transaction", BYTES),
    ban("threshold_range", "0 transaction", BYTES),
    ban("duplicate_member", "0 transaction", BYTES),
    ban(
        "duplicate_key",
        "0 transaction, 3",
        "the registration names one key for both slots, in the transaction's own bytes",
    ),
    // Maximum from a protocol constant (`MAX_SHARE_BASIS_POINTS`).
    ban("share_range", "0 transaction", BYTES),
    // Maximum from the fixed milestone table (`vote.maxContentBytes`).
    ban(
        "vote_too_large",
        "0 transaction",
        "a vote body over `vote.maxContentBytes`, a maximum of the release's milestone table",
    ),
    // Maximum from the fixed milestone table (`vote.maxBasisPointsPerValidator`).
    ban(
        "vote_share_range",
        "0 transaction",
        "a share over `vote.maxBasisPointsPerValidator`, a maximum of the milestone table",
    ),
    ban("vote_sum", "0 transaction", BYTES),
    // The evidence object of an `EVIDENCE` (taken only where the first entry enforces finality).
    ban("evidence_kind", "0 transaction", BYTES),
    ban("evidence_header_length", "0 transaction", BYTES),
    ban("evidence_header_version", "0 transaction", BYTES),
    ban("evidence_identical", "0 transaction", BYTES),
    ban("evidence_order", "0 transaction", BYTES),
    // The bodies of the asset group, taken only where a `seedbed.*` switch is on, which no network
    // of this build turns on. The nine codes of the bodies of `seedbed.assets` are decided by the
    // module's rule: the offence for a code fixed by the bytes of the body and the fixed layouts
    // and constants of the release (`docs/spec/assets.md` section 3), none for the role, a
    // registry that a later version may extend.
    ban(
        "invalid_asset_name",
        "0 transaction",
        "a name outside the fixed length and the fixed table of refused code points",
    ),
    ban(
        "invalid_asset_symbol",
        "0 transaction",
        "a symbol outside the fixed length and the fixed alphabet",
    ),
    ban(
        "invalid_decimals",
        "0 transaction",
        "decimals above the fixed bound of 18",
    ),
    ban(
        "invalid_supply",
        "0 transaction",
        "a supply of 0, the fixed lower bound",
    ),
    ban(
        "invalid_metadata_uri",
        "0 transaction",
        "a URI outside the fixed length, character set and schemes",
    ),
    spared("invalid_role", "0 transaction", EXTENSIBLE),
    ban(
        "invalid_distribution",
        "0 transaction",
        "a list not strictly increasing or an amount of 0, in the body's own bytes",
    ),
    ban(
        "distribution_exceeds_supply",
        "0 transaction",
        "the list's checked sum over the supply, both in the body's own bytes",
    ),
    ban(
        "invalid_exit_amount",
        "0 transaction",
        "an exit amount of 0, the fixed lower bound",
    ),
    // The bodies of the other three features, decided by the same rule.
    ban(
        "invalid_unlock_slot",
        "0 transaction",
        "an unlock slot above the last slot a header can express, a bound of the release's \
milestone table (the block time) and a protocol constant",
    ),
    ban(
        "duplicate_entry",
        "0 transaction",
        "an escrow id named twice in the claim's own bytes",
    ),
    spared("invalid_offer_version", "0 transaction", EXTENSIBLE),
    ban(
        "swap_same_asset",
        "0 transaction",
        "the offer gives and wants one asset, in the offer's own bytes",
    ),
    // Stage 2 of a transaction (`operations.md`, section 3).
    spared("bad_nonce", "2", "the sender's nonce in the node's state"),
    spared("witness_members", "2", KEY),
    spared("bad_signature", "2", KEY),
    // Stage 3, the rules of the operations. The pause reads the stall record of the node's state.
    spared("paused", "3", STATE),
    ban(
        "genesis_only",
        "3",
        "a genesis issuance in a block above height 1: the type and the height",
    ),
    spared("genesis_supply", "3 genesis", GENESIS),
    spared("multisig_account", "3", STATE),
    spared("second_key_exists", "3", STATE),
    spared("key_equals_account_key", "3", STATE),
    spared("key_equals_other_key", "3", STATE),
    spared("key_unchanged", "3", STATE),
    spared("no_second_key", "3", STATE),
    spared("key_is_validator_key", "3", STATE),
    spared("key_in_use", "3", STATE),
    spared("already_validator", "3", STATE),
    spared("name_given_but_held", "3", STATE),
    spared("name_missing", "3", STATE),
    spared("name_forbidden_substring", "3", LIST),
    spared("name_reserved", "3", LIST),
    spared("name_banned", "3", LIST),
    spared("name_taken", "3", STATE),
    spared("already_has_name", "3", STATE),
    spared("has_active_vote", "3", STATE),
    spared("not_validator", "3", STATE),
    spared("already_permanently_resigned", "3", STATE),
    spared("resignation_irrevocable", "3", STATE),
    spared("already_temporarily_resigned", "3", STATE),
    spared("revoke_too_early", "3", STATE),
    spared("not_resigned", "3", STATE),
    spared("too_few_validators", "3", STATE),
    // The rules of the asset layer's registry, authorities and exit (`assets.md` sections 11 and
    // 15). Each reads the registry or a slot of the node's state; `operation_not_active` and
    // `asset_already_exists` are guards that no decoded transaction reaches. `root_cannot_exit` is
    // given for the exit of ROOT by a rule that also reads the pause and the feature in force.
    spared("operation_not_active", "3", ASSET_RELEASE),
    spared("asset_not_found", "3", STATE),
    spared("asset_already_exists", "3", STATE),
    spared("asset_has_no_authority", "3", STATE),
    spared("authority_renounced", "3", STATE),
    spared("not_authority_holder", "3", STATE),
    spared("not_pending_holder", "3", STATE),
    spared("no_pending_proposal", "3", STATE),
    spared("proposal_to_holder", "3", STATE),
    spared("metadata_unchanged", "3", STATE),
    spared("root_cannot_exit", "3", ASSET_RELEASE),
    // The rules of the time-locked, hash time-locked and swap operations (`assets.md` sections 11
    // and 15). The escrow, the asset's decimals, the finalized height, the lock's sender and the
    // maker's account are the node's state; the slot is the node's reading of the block's
    // schedule; the two deadlines in the bytes judged against the block's own header height
    // (`offer_expired`, `htlc_expiry_too_soon`, the latter with the release's `htlc.minLockBlocks`)
    // and the maker that is the sender (`swap_self_trade`) need no state, as `authorization_expired`
    // needs none.
    spared("entry_below_minimum", "3", STATE),
    spared(
        "unlock_not_in_future",
        "3",
        "the block's slot, read from the header by the node's own schedule",
    ),
    spared(
        "time_lock_not_unlocked",
        "3",
        "the block's slot, read from the header by the node's own schedule",
    ),
    spared("escrow_entry_not_found", "3", STATE),
    spared("escrow_kind_mismatch", "3", STATE),
    spared("escrow_asset_mismatch", "3", STATE),
    ban(
        "htlc_expiry_too_soon",
        "3",
        "the expiry in the lock's bytes against the header's height and `htlc.minLockBlocks`, a \
minimum of the release's milestone table: no tip, clock or state",
    ),
    spared("htlc_secret_mismatch", "3", STATE),
    spared(
        "htlc_expired",
        "3",
        "the finalized height of the node's tally",
    ),
    spared(
        "htlc_not_expired",
        "3",
        "the finalized height of the node's tally",
    ),
    spared("not_lock_sender", "3", STATE),
    ban(
        "swap_self_trade",
        "3",
        "the maker named in the offer's bytes is the transaction's sender: bytes alone",
    ),
    ban(
        "offer_expired",
        "3",
        "the header's height against the expiry in the offer's bytes: no tip, clock or state",
    ),
    spared("offer_nonce_mismatch", "3", STATE),
    spared("offer_key_mismatch", "3", STATE),
    spared("offer_invalid_signature", "3", KEY),
    spared("maker_insufficient_balance", "3", STATE),
    // A minimum of the fixed milestone table (`burn.minimumAmount`, read from `milestones.json`
    // under the entry in force for the block's round) against the amount in the burn's bytes:
    // `BurnRule::check` (`transactions/src/handlers/group2/burn.rs:32`) reads `env.ctx.params`,
    // which is the entry the processor judges the block under (by height `Milestones::at` of the
    // block's own height; by slot the entry of the block's round). No vote, no state and no pool
    // sets it.
    ban(
        "burn_below_minimum",
        "3",
        "an amount under `burn.minimumAmount`, a minimum of the release's milestone table \
(group2/burn.rs:32)",
    ),
    spared("validator_cannot_vote", "3", STATE),
    spared("no_vote_to_withdraw", "3", STATE),
    spared("vote_unchanged", "3", STATE),
    spared("unknown_validator", "3", STATE),
    spared("update_pending", "3", STATE),
    // NC-1 is `nonce != 1` on the nonce the claim's own bytes carry (`names/claim.rs:119`, with
    // `env.nonce` from the unsigned part of the transaction, `handlers/transaction.rs:68`). It
    // reads no record: no earlier claim, no account, no block of the node's state. The code is
    // given for no other cause (the refusal is raised at that one place).
    ban(
        "claim_not_first",
        "3",
        "the claim's own nonce is not 1: bytes alone (names/claim.rs:119), no state read",
    ),
    spared("not_holder", "3", STATE),
    spared("stale_authorization", "3", STATE),
    // NC-4 is `height >= claim.expiry` (`names/claim.rs:137`): `height` is `env.ctx.height`,
    // which `apply_block` sets from the block's own header (`state/src/machine.rs:287`, after
    // the height rule of row 1 has held it equal to the tip's plus one), and `expiry` is in the
    // claim's bytes. Neither the node's tip, its clock nor any record is read: the same kind as
    // `genesis_only`.
    ban(
        "authorization_expired",
        "3",
        "the header's height against the expiry in the claim's bytes (names/claim.rs:137): \
no tip, clock or state",
    ),
    spared("holder_was_validator", "3", STATE),
    // The rules of `EVIDENCE` (`operations.md` 7.14): the producers and the contradiction are the
    // object's bytes, two evidence against one accused the block's own; the rest read the rounds of
    // the chain or the book of the penalties.
    ban("evidence_producers_differ", "3", BYTES),
    spared(
        "evidence_height",
        "3",
        "the rounds of the chain's scheme against the block's",
    ),
    ban("evidence_not_contradicting", "3", BYTES),
    spared("evidence_not_validator", "3", STATE),
    ban(
        "evidence_accused_twice",
        "3",
        "two evidence against one accused in the block's bytes",
    ),
    spared("evidence_accused_jailed", "3", STATE),
    spared("evidence_accused_withheld", "3", STATE),
    spared("evidence_pair_recorded", "3", STATE),
    spared("evidence_already_penalized", "3", STATE),
    spared(
        "evidence_round_overflow",
        "3",
        "the round of the block by the chain's scheme",
    ),
    // Stage 4, the base checks.
    spared(
        "fee_too_low",
        "4",
        "the fee floor is a milestone's and the node's state",
    ),
    spared("genesis_fee", "4 genesis", GENESIS),
    spared(
        "insufficient_balance",
        "4",
        "the sender's balance in the node's state",
    ),
    // Stage 5, the embedded signatures.
    ban("bad_proof", "5", CARRIED_KEY),
    spared("bad_authorization", "5", KEY),
    spared("evidence_signature", "5", KEY),
    // The genesis block.
    spared("genesis_order", "genesis", GENESIS),
    spared("genesis_validator_count", "genesis", GENESIS),
    // Rows 8 to 10 and the guards.
    spared("bad_reward", "9", "computed from the node's state"),
    spared(
        "bad_economics",
        "9, 0 genesis",
        "computed from the node's state",
    ),
    spared(
        "conservation_violation",
        "10",
        "the node's own check; the node stops",
    ),
    spared("round_start_failed", "8", "the node's own round state"),
    spared(
        "recovery_not_applicable",
        "round start",
        "the release's recovery records and the node's chain and state",
    ),
];

/// Where the bound (a maximum or a minimum) behind a refusal code comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundSource {
    /// A key of the milestone table the release fixes (`milestones.json`), read under the entry in
    /// force for the block's round: no vote and no state sets it, so every honest peer of the release reads the
    /// same bound.
    MilestoneTable,
    /// A constant of the protocol's layouts.
    Constant,
    /// Anything that state sets, wholly or in part (a governed parameter, a registry, a record),
    /// or a code that mixes a fixed maximum with a state one: the node's view decides it, and a
    /// code that has this source is not a ban. `amount_overflow` is the one code that has it
    /// today.
    State,
}

/// The codes whose fault is a bound that was broken (a maximum exceeded or a minimum not met),
/// with where the bound comes from: the limits of the fixed table, maxima and minima. A code
/// that is listed here gives the offence exactly when its source is not
/// [`BoundSource::State`]; the test of this module holds the table to that. Codes that are not
/// listed are not a bound of the fixed table: a floor that reads state (`fee_too_low`), a list
/// (versions, formats, banned words) or another fault. `count_out_of_range` is a range and is
/// listed, minimum cases included, because every bound of it is fixed by the release;
/// `burn_below_minimum` is a minimum of the table (`burn.minimumAmount`).
pub const BOUNDS: &[(&str, BoundSource)] = &[
    ("too_many_transactions", BoundSource::MilestoneTable),
    ("payload_too_large", BoundSource::MilestoneTable),
    ("tx_too_large", BoundSource::MilestoneTable),
    ("witness_count_high", BoundSource::MilestoneTable),
    ("member_out_of_range", BoundSource::MilestoneTable),
    ("count_out_of_range", BoundSource::MilestoneTable),
    ("vote_too_large", BoundSource::MilestoneTable),
    ("vote_share_range", BoundSource::MilestoneTable),
    ("share_range", BoundSource::Constant),
    ("burn_below_minimum", BoundSource::MilestoneTable),
    // Mixed: the 128-bit range of the decoder (a constant) and the node's balance sums (state).
    ("amount_overflow", BoundSource::State),
];

/// Whether a posted block refused with `code` is given the offence of a refused body: the fault
/// needs no local state ([`POSTED_CODES`]). A refusal with no code, and a code that is not
/// listed, is not.
pub fn needs_no_local_state(code: Option<&str>) -> bool {
    code.is_some_and(|code| POSTED_CODES.iter().any(|row| row.ban && row.code == code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_blockchain::BAD_BLOCK_SIGNATURE;
    use heartwood_blockchain::processor::body::BodyRefusal;
    use heartwood_blockchain::processor::finality_rules::{
        MAX_HEIGHT_PREVOTED_UNEXPECTED, PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
    };
    use heartwood_blockchain::processor::header_fields::{
        PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT, SET_HASH_MISMATCH,
    };
    use heartwood_crypto::assets::AssetBodyError;
    use heartwood_crypto::blocks::BlockError;
    use heartwood_crypto::errors::UnexpectedEnd;
    use heartwood_crypto::transactions::DecodeError;
    use heartwood_crypto::transactions::codec::EntryError;
    use heartwood_crypto::transactions::types::BodyError;
    use heartwood_state::Refusal;
    use std::collections::BTreeSet;

    /// The values of an enumeration and, from the same lines, a match over them with no wildcard:
    /// a variant that is not written here does not compile, and a line written here is a value
    /// the list holds, so the list and the match cannot drift apart. Each line is a value and
    /// the pattern that names its variant.
    macro_rules! every_variant {
        ($($value:expr => $pattern:pat),+ $(,)?) => {{
            let all = vec![$($value),+];
            for item in &all {
                match item {
                    $($pattern => {}),+
                }
            }
            all
        }};
    }

    /// The codes a block's decoder gives (row 0). A new variant does not compile until it is
    /// listed here and so, by the test below, in the table.
    fn block_errors() -> Vec<BlockError> {
        use BlockError::*;
        every_variant![
            HeaderVersionUnlisted => HeaderVersionUnlisted,
            Truncated => Truncated,
            TrailingBytes => TrailingBytes,
            ReservedFieldNonzero => ReservedFieldNonzero,
            BadScheme => BadScheme,
            BadSignatureLength => BadSignatureLength,
            BadBlockWitness => BadBlockWitness,
            BadGenesisHeader => BadGenesisHeader,
            BadPrevious => BadPrevious,
            BadEconomics => BadEconomics,
        ]
    }

    /// The refusals of row 6.
    fn body_refusals() -> Vec<BodyRefusal> {
        use BodyRefusal::*;
        every_variant![
            PayloadLengthMismatch => PayloadLengthMismatch,
            TooManyTransactions => TooManyTransactions,
            PayloadTooLarge => PayloadTooLarge,
            AmountOverflow => AmountOverflow,
            TotalFeeMismatch => TotalFeeMismatch,
            PayloadRootMismatch => PayloadRootMismatch,
            WitnessRootMismatch => WitnessRootMismatch,
        ]
    }

    /// The refusals of an operation's body.
    fn body_errors() -> Vec<BodyError> {
        use BodyError::*;
        every_variant![
            Truncated => Truncated,
            BadScheme => BadScheme,
            BadKeyLength => BadKeyLength,
            KeyT1Zero => KeyT1Zero,
            BadSignatureLength => BadSignatureLength,
            AssetNotAccepted => AssetNotAccepted,
            CountOutOfRange => CountOutOfRange,
            AmountZero => AmountZero,
            NotIncreasing => NotIncreasing,
            RoleMismatch => RoleMismatch,
            RetiredRole => RetiredRole,
            UnknownRole => UnknownRole,
            BadFlag => BadFlag,
            BadName => BadName,
            ThresholdRange => ThresholdRange,
            DuplicateMember => DuplicateMember,
            DuplicateKey => DuplicateKey,
            ShareRange => ShareRange,
            AmountOverflow => AmountOverflow,
            VoteTooLarge => VoteTooLarge,
            VoteShareRange => VoteShareRange,
            VoteSum => VoteSum,
            WitnessCountZero => WitnessCountZero,
            WitnessCountHigh => WitnessCountHigh,
            MemberOutOfRange => MemberOutOfRange,
            MemberOrder => MemberOrder,
            KeyNotAllowed => KeyNotAllowed,
            BadProof => BadProof,
            EvidenceKind => EvidenceKind,
            EvidenceHeaderLength => EvidenceHeaderLength,
            EvidenceHeaderVersion => EvidenceHeaderVersion,
            EvidenceIdentical => EvidenceIdentical,
            EvidenceOrder => EvidenceOrder,
            Asset(AssetBodyError::InvalidAssetName) => Asset(_),
        ]
        .into_iter()
        .chain(asset_body_errors().into_iter().map(BodyError::from))
        .collect()
    }

    /// The refusals of an asset body, every one (a body that ends inside a field is `truncated`).
    fn asset_body_errors() -> Vec<AssetBodyError> {
        use AssetBodyError::*;
        every_variant![
            Truncated => Truncated,
            TrailingBytes => TrailingBytes,
            InvalidAssetName => InvalidAssetName,
            InvalidAssetSymbol => InvalidAssetSymbol,
            InvalidDecimals => InvalidDecimals,
            InvalidSupply => InvalidSupply,
            BadFlag => BadFlag,
            InvalidMetadataUri => InvalidMetadataUri,
            InvalidRole => InvalidRole,
            CountOutOfRange => CountOutOfRange,
            InvalidDistribution => InvalidDistribution,
            DistributionExceedsSupply => DistributionExceedsSupply,
            InvalidExitAmount => InvalidExitAmount,
            AmountZero => AmountZero,
            InvalidUnlockSlot => InvalidUnlockSlot,
            DuplicateEntry => DuplicateEntry,
            InvalidOfferVersion => InvalidOfferVersion,
            SwapSameAsset => SwapSameAsset,
            WitnessCountZero => WitnessCountZero,
            WitnessCountHigh => WitnessCountHigh,
            BadScheme => BadScheme,
            MemberOutOfRange => MemberOutOfRange,
            MemberOrder => MemberOrder,
            BadKeyLength => BadKeyLength,
            BadSignatureLength => BadSignatureLength,
            KeyNotAllowed => KeyNotAllowed,
            KeyT1Zero => KeyT1Zero,
        ]
    }

    /// The refusals of the transaction decoder (row 0), plain values.
    fn decode_errors() -> Vec<DecodeError<BodyError>> {
        use DecodeError::*;
        let end = UnexpectedEnd {
            offset: 0,
            needed: 1,
            remaining: 0,
        };
        every_variant![
            TxTooLarge { len: 2, max: 1 } => TxTooLarge { .. },
            FormatUnlisted(2) => FormatUnlisted(_),
            ReservedType => ReservedType,
            UnknownType => UnknownType,
            GenesisTypeNotAllowed => GenesisTypeNotAllowed,
            NonceZero => NonceZero,
            NonceZeroOnly => NonceZeroOnly,
            SenderNotZero => SenderNotZero,
            FeeNotZero => FeeNotZero,
            MemoNotEmpty => MemoNotEmpty,
            BadUtf8 => BadUtf8,
            Body(BodyError::Truncated) => Body(_),
            WitnessCountZero => WitnessCountZero,
            WitnessCountHigh => WitnessCountHigh,
            WitnessCountUnexpected => WitnessCountUnexpected,
            BadScheme => BadScheme,
            MemberOutOfRange => MemberOutOfRange,
            MemberOrder => MemberOrder,
            BadKeyLength => BadKeyLength,
            BadSignatureLength => BadSignatureLength,
            KeyMissing => KeyMissing,
            KeyT1Zero => KeyT1Zero,
            KeyAddressMismatch => KeyAddressMismatch,
            KeyNotAllowed => KeyNotAllowed,
            TrailingBytes => TrailingBytes,
            Truncated(end) => Truncated(_),
            NotCanonical => NotCanonical,
        ]
    }

    /// The refusals of a run of witness entries.
    fn entry_errors() -> Vec<EntryError> {
        use EntryError::*;
        let end = UnexpectedEnd {
            offset: 0,
            needed: 1,
            remaining: 0,
        };
        every_variant![
            CountZero => CountZero,
            CountHigh => CountHigh,
            BadScheme => BadScheme,
            MemberOutOfRange => MemberOutOfRange,
            MemberOrder => MemberOrder,
            BadKeyLength => BadKeyLength,
            BadSignatureLength => BadSignatureLength,
            Truncated(end) => Truncated(_),
        ]
    }

    /// Every code the processor and the code it calls can give a block, from the sources. A code
    /// the processor gives as a literal (`ProcessError::Block("...")`) is read only when it is a
    /// named constant of `heartwood-blockchain` added here, like `BAD_BLOCK_SIGNATURE`.
    fn codes_of_the_sources() -> BTreeSet<&'static str> {
        let mut codes = BTreeSet::new();
        codes.extend(Refusal::ALL.iter().map(|refusal| refusal.code()));
        codes.extend(block_errors().into_iter().map(BlockError::code));
        codes.extend(body_refusals().into_iter().map(BodyRefusal::code));
        codes.extend(body_errors().into_iter().map(BodyError::code));
        codes.extend(decode_errors().iter().map(DecodeError::code));
        codes.extend(entry_errors().iter().map(EntryError::code));
        codes.insert(BAD_BLOCK_SIGNATURE);
        codes.insert(PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT);
        codes.insert(SET_HASH_MISMATCH);
        codes.insert(MAX_HEIGHT_PREVOTED_UNEXPECTED);
        codes.insert(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST);
        codes
    }

    #[test]
    fn every_code_of_the_processor_the_state_and_the_decoders_is_in_the_table() {
        let listed: BTreeSet<&str> = POSTED_CODES.iter().map(|row| row.code).collect();
        let missing: Vec<&str> = codes_of_the_sources()
            .into_iter()
            .filter(|code| !listed.contains(code))
            .collect();
        assert!(
            missing.is_empty(),
            "decide ban or no ban for these codes in POSTED_CODES: {missing:?}"
        );
    }

    #[test]
    fn every_row_of_the_table_is_a_code_some_source_gives_and_is_listed_once() {
        let sources = codes_of_the_sources();
        let mut seen = BTreeSet::new();
        for row in POSTED_CODES {
            assert!(
                sources.contains(row.code),
                "{} is given by no source",
                row.code
            );
            assert!(seen.insert(row.code), "{} is listed twice", row.code);
            assert!(
                !row.row.is_empty() && !row.reason.is_empty(),
                "{}",
                row.code
            );
        }
    }

    #[test]
    fn the_codes_that_give_the_offence_are_exactly_these() {
        let bans: BTreeSet<&str> = POSTED_CODES
            .iter()
            .filter(|row| row.ban)
            .map(|row| row.code)
            .collect();
        let expected: BTreeSet<&str> = [
            "truncated",
            "trailing_bytes",
            "bad_scheme",
            "bad_signature_length",
            "bad_block_witness",
            "too_many_transactions",
            "payload_too_large",
            "tx_too_large",
            "witness_count_high",
            "member_out_of_range",
            "count_out_of_range",
            "vote_too_large",
            "vote_share_range",
            "bad_proof",
            "nonce_zero",
            "nonce_zero_only",
            "sender_not_zero",
            "fee_not_zero",
            "memo_not_empty",
            "bad_utf8",
            "witness_count_zero",
            "witness_count_unexpected",
            "member_order",
            "bad_key_length",
            "key_missing",
            "key_t1_zero",
            "key_address_mismatch",
            "key_not_allowed",
            "not_canonical",
            "amount_zero",
            "not_increasing",
            "role_mismatch",
            "retired_role",
            "bad_name",
            "threshold_range",
            "duplicate_member",
            "duplicate_key",
            "share_range",
            "vote_sum",
            "genesis_only",
            "burn_below_minimum",
            "claim_not_first",
            "authorization_expired",
            "evidence_kind",
            "evidence_header_length",
            "evidence_header_version",
            "evidence_identical",
            "evidence_order",
            "evidence_producers_differ",
            "evidence_not_contradicting",
            "evidence_accused_twice",
            "invalid_asset_name",
            "invalid_asset_symbol",
            "invalid_decimals",
            "invalid_supply",
            "invalid_metadata_uri",
            "invalid_distribution",
            "distribution_exceeds_supply",
            "invalid_exit_amount",
            "invalid_unlock_slot",
            "duplicate_entry",
            "swap_same_asset",
            "htlc_expiry_too_soon",
            "swap_self_trade",
            "offer_expired",
        ]
        .into_iter()
        .collect();
        assert_eq!(bans, expected);
        for code in &expected {
            assert!(needs_no_local_state(Some(code)), "{code}");
        }
    }

    #[test]
    fn a_bound_gives_the_offence_exactly_when_the_release_fixes_it() {
        let listed: BTreeSet<&str> = POSTED_CODES.iter().map(|row| row.code).collect();
        let mut seen = BTreeSet::new();
        for (code, source) in BOUNDS {
            assert!(listed.contains(code), "{code} is not in the table");
            assert!(seen.insert(*code), "{code} is listed twice");
            assert_eq!(
                needs_no_local_state(Some(code)),
                *source != BoundSource::State,
                "{code}"
            );
        }
        // A code that mixes a constant with the node's balance sums is held as state: no ban.
        assert!(BOUNDS.contains(&("amount_overflow", BoundSource::State)));
        // The milestone bounds (maxima and the one minimum) are all there, so none is decided
        // apart from the others.
        for code in [
            "too_many_transactions",
            "payload_too_large",
            "tx_too_large",
            "witness_count_high",
            "member_out_of_range",
            "count_out_of_range",
            "vote_too_large",
            "vote_share_range",
            "burn_below_minimum",
        ] {
            assert!(
                BOUNDS.contains(&(code, BoundSource::MilestoneTable)),
                "{code}"
            );
        }
    }

    #[test]
    fn no_code_that_reads_the_nodes_view_gives_the_offence() {
        for code in [
            // The tip, the schedule and the parent the node holds.
            "bad_height",
            "bad_previous",
            "bad_slot",
            "wrong_producer",
            // A milestone the node may not have reached.
            "header_version_unlisted",
            "reserved_field_nonzero",
            "previous_forged_height_not_below_height",
            "set_hash_mismatch",
            "format_unlisted",
            // A floor that reads the node's state (its fee table at the height and its balances).
            "fee_too_low",
            // A key or a record in the node's state.
            "bad_block_signature",
            "bad_signature",
            "bad_nonce",
            "insufficient_balance",
            "name_taken",
            "bad_reward",
            "bad_economics",
            // The node's tally and chain (header rules 2 and 3 where finality is enforced).
            "max_height_prevoted_unexpected",
            "previous_forged_height_below_latest",
        ] {
            assert!(!needs_no_local_state(Some(code)), "{code}");
        }
    }

    #[test]
    fn a_missing_code_and_a_code_nobody_listed_are_not_a_ban() {
        assert!(!needs_no_local_state(None));
        assert!(!needs_no_local_state(Some("a_code_of_a_later_version")));
        assert!(!needs_no_local_state(Some("")));
    }

    /// One named test for each row of the table that is a code of the `EVIDENCE` rules
    /// (`operations.md` 7.14): the decision, and the row of the block processing that gives it. A
    /// code that depends only on the bytes is a ban; a code that depends on the node's state or
    /// keys is spared, because an honest peer on another fork can post it.
    macro_rules! evidence_rows {
        ($($test:ident: $code:literal, $ban:literal, $row:literal;)+) => {
            $(
                #[test]
                fn $test() {
                    let row = POSTED_CODES
                        .iter()
                        .find(|row| row.code == $code)
                        .expect("the code is in the table");
                    assert_eq!(row.ban, $ban, "{}", $code);
                    assert_eq!(row.row, $row, "{}", $code);
                    assert_eq!(needs_no_local_state(Some($code)), $ban, "{}", $code);
                }
            )+

            /// The codes the named tests above cover.
            const EVIDENCE_NAMED: &[&str] = &[$($code),+];
        };
    }

    evidence_rows! {
        evidence_kind_gives_the_offence: "evidence_kind", true, "0 transaction";
        evidence_header_length_gives_the_offence: "evidence_header_length", true, "0 transaction";
        evidence_header_version_gives_the_offence: "evidence_header_version", true, "0 transaction";
        evidence_identical_gives_the_offence: "evidence_identical", true, "0 transaction";
        evidence_order_gives_the_offence: "evidence_order", true, "0 transaction";
        evidence_producers_differ_gives_the_offence: "evidence_producers_differ", true, "3";
        evidence_height_is_spared: "evidence_height", false, "3";
        evidence_not_contradicting_gives_the_offence: "evidence_not_contradicting", true, "3";
        evidence_not_validator_is_spared: "evidence_not_validator", false, "3";
        evidence_accused_twice_gives_the_offence: "evidence_accused_twice", true, "3";
        evidence_accused_jailed_is_spared: "evidence_accused_jailed", false, "3";
        evidence_accused_withheld_is_spared: "evidence_accused_withheld", false, "3";
        evidence_pair_recorded_is_spared: "evidence_pair_recorded", false, "3";
        evidence_already_penalized_is_spared: "evidence_already_penalized", false, "3";
        evidence_round_overflow_is_spared: "evidence_round_overflow", false, "3";
        evidence_signature_is_spared: "evidence_signature", false, "5";
    }

    #[test]
    fn every_evidence_row_of_the_table_has_a_named_test() {
        let table: BTreeSet<&str> = POSTED_CODES
            .iter()
            .map(|row| row.code)
            .filter(|code| code.starts_with("evidence_"))
            .collect();
        let named: BTreeSet<&str> = EVIDENCE_NAMED.iter().copied().collect();
        assert_eq!(named.len(), EVIDENCE_NAMED.len(), "a code is named twice");
        assert_eq!(table, named);
        assert_eq!(table.len(), 16);
    }
}
