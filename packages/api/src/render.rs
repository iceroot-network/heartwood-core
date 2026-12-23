//! The `Transaction` and `Block` models of `docs/spec/api.md` section 2, and the operations a
//! transaction becomes (section 5). Every list is derived from the stored bytes and the
//! milestone, nothing else, so every node derives the same one.
//!
//! [`transaction`] renders a transaction (confirmed or pooled), [`block_level`] the block-level
//! transaction that carries the block's credits, [`block`] a block with the operation bound of
//! `/block`.

use heartwood_crypto::assets::EscrowId;
use heartwood_crypto::blocks::block::HEADER_V1_LEN;
use heartwood_crypto::blocks::economics_hash;
use heartwood_crypto::transactions::json::{to_view_body_with, to_view_witness};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::{Milestones, Params};
use heartwood_database::records::{BlockRow, StoredBlock};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::{Address, Amount, AssetId, Hrp};
use heartwood_state::economics::{BlockEconomics, EconomicsRules, block_economics};
use heartwood_state::finality::contradiction_name;
use heartwood_state::machine::Tip;
use heartwood_state::milestone_values::{
    params_after_tip_at, params_of_block, round_of_timestamp, rounds_needed,
};
use heartwood_state::round_state::RoundState;
use heartwood_state::round_state::round_of;
use heartwood_state::slot_rounds::slot_of;
use heartwood_transactions::pool_query::tx_rules;
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::errors::ApiError;
use crate::facts::{Facts, totals_of, totals_value};
use crate::response::{block_identifier, transaction_identifier};
use crate::text;

/// The most operations the transactions of one `/block` answer carry before the rest are left to
/// `/block/transaction` (section 4.6).
pub const BLOCK_OPERATION_BOUND: usize = 2_000;

/// The operations of the registry a network under `params` takes, in the order of the registry:
/// `EVIDENCE` only where the milestone values enforce finality, so that every other network's
/// lists are those of the release before it.
pub fn registry_of(params: &Params) -> std::vec::IntoIter<OperationKind> {
    OperationKind::listed_in(
        heartwood_state::finality::enforces(params),
        &params.seedbed_features(),
    )
    .into_iter()
}

/// The operation types of `/network/options`, in the order of section 2: the operations of the
/// registry the network takes ([`registry_of`]), then the three that only the API derives.
pub fn operation_types(params: &Params) -> Vec<&'static str> {
    let mut types: Vec<&'static str> = registry_of(params).map(|kind| kind.name()).collect();
    types.extend(["FEE", "REWARD", "DONATION"]);
    types
}

/// Where a transaction was read, which decides the fields of its metadata.
#[derive(Debug, Clone, Copy)]
pub enum Placement {
    /// In the pool: no position, no confirmations, no operation status.
    Pool,
    /// In the block at `height`, at `position`, with the chain at `tip`.
    Block {
        /// The block's height.
        height: u32,
        /// The index in the block.
        position: u32,
        /// The chain's tip.
        tip: u32,
        /// On a network that enforces finality, whether the block is at or below the finalized
        /// height of the answering process; `None` on every other network.
        finalized: Option<bool>,
    },
}

/// The tip and the round the state is in, read together: the tip is read again after the round,
/// and the pair is the one read when the tip did not move in between (the blocks the round counts
/// name the height that opened it only with the tip they belong to). After three tries the last
/// pair is used.
pub fn head(context: &ApiContext) -> (Tip, RoundState) {
    let mut tip = context.chain.tip();
    for _ in 0..3 {
        let round = context.chain.round();
        let after = context.chain.tip();
        if after == tip {
            return (tip, round);
        }
        tip = after;
    }
    (tip, context.chain.round())
}

/// The milestone values in force for the block after the tip `tip` of the round `round`, the API's
/// clock deciding which round the block is in on a chain by slot.
pub fn next_params<'a>(context: &'a ApiContext, round: &RoundState, tip: u32) -> &'a Params {
    let epoch = i64::from(context.network.epoch_seconds);
    let now = context.clock.now_ms();
    params_after_tip_at(&context.milestones, round, tip, now, epoch)
}

/// The milestone values in force for the stored block at `height` with `timestamp`. By height those
/// of its height. On a chain by slot an entry above height 1 is in force for the block once the
/// block's round opened at or after the entry's height, which the rounds of the block and of the
/// block before each such entry tell; those are read from the chain only when an entry above
/// height 1 lies at or below `height`.
pub async fn params_of_stored(
    context: &ApiContext,
    height: u32,
    timestamp: u32,
) -> Result<&Params, ApiError> {
    let milestones = &context.milestones;
    let mut rounds = std::collections::BTreeMap::new();
    for wanted in rounds_needed(milestones, height) {
        let time = match wanted == height {
            true => timestamp,
            false => {
                let found = context.chain.history(wanted, None).await?;
                found.ok_or_else(ApiError::internal)?.0.block.timestamp
            }
        };
        rounds.insert(wanted, round_of_timestamp(milestones, time));
    }
    params_of_block(milestones, height, |at| rounds.get(&at).copied().flatten())
        .ok_or_else(ApiError::internal)
}

/// The rules a stored or pooled transaction is read by at `height` under the values `params`.
pub fn rules_in(params: &Params, height: u32) -> TxRules {
    let rules = tx_rules(params);
    if height == 1 {
        rules.for_genesis()
    } else {
        rules
    }
}

/// The transaction in `bytes`, read under the rules of either of two sets of values a block can
/// be under (`milestone_values::params_next_either`), the first that reads it, for a display of a
/// pooled transaction: the pool admitted it under the values of the round it was in, and the
/// clock may since have entered a round under other values. A refusal under both is a fault of
/// the node, as for [`decode`].
pub fn decode_either(
    either: [&Params; 2],
    height: u32,
    bytes: &[u8],
) -> Result<Transaction<Operation>, ApiError> {
    let [held, ahead] = either;
    match Transaction::<Operation>::decode(bytes, &rules_in(held, height)) {
        Ok(decoded) => Ok(decoded),
        Err(_) => decode(ahead, height, bytes),
    }
}

/// The transaction in `bytes`, read under the rules of `params` at `height`. Bytes the node stored
/// or pooled always decode, so a refusal is a fault of the node.
pub fn decode(
    params: &Params,
    height: u32,
    bytes: &[u8],
) -> Result<Transaction<Operation>, ApiError> {
    Transaction::<Operation>::decode(bytes, &rules_in(params, height)).map_err(|error| {
        heartwood_kernel::error!("API: a stored transaction does not decode: {error}");
        ApiError::internal()
    })
}

fn amount_value(
    units: u128,
    debit: bool,
    asset: &[u8; 32],
    facts: &Facts,
) -> Result<Value, ApiError> {
    let asset = AssetId::from_bytes(*asset);
    facts
        .currency(&asset)
        .map(|currency| json!({ "value": text::signed_amount_text(units, debit), "currency": currency }))
        .ok_or_else(|| {
            heartwood_kernel::error!("API: an operation names an asset with no currency");
            ApiError::internal()
        })
}

/// One `Operation`. `status` is `SUCCESS` unless the transaction has not been applied.
fn operation(
    index: usize,
    kind: &str,
    account: &[u8; 32],
    amount: Option<Value>,
    related: Option<usize>,
    applied: bool,
    hrp: Hrp,
) -> Value {
    let mut object = Map::new();
    object.insert("operation_identifier".into(), json!({ "index": index }));
    if let Some(related) = related {
        object.insert("related_operations".into(), json!([{ "index": related }]));
    }
    object.insert("type".into(), Value::from(kind));
    if applied {
        object.insert("status".into(), Value::from("SUCCESS"));
    }
    object.insert(
        "account".into(),
        json!({ "address": text::address_text(&Address::from_bytes(*account), hrp) }),
    );
    if let Some(amount) = amount {
        object.insert("amount".into(), amount);
    }
    Value::Object(object)
}

/// `operation` with the object `metadata` as its `metadata` member.
fn with_metadata(mut operation: Value, metadata: Value) -> Value {
    if let Value::Object(object) = &mut operation {
        object.insert("metadata".into(), metadata);
    }
    operation
}

/// The operations of a transaction (section 5): the fee, then the operations of the body, with
/// indexes from 0 without gaps. `facts` hold the currencies and locks the operations of the asset
/// group need.
pub fn operations_with(
    transaction: &Transaction<Operation>,
    hrp: Hrp,
    applied: bool,
    facts: &Facts,
) -> Result<Vec<Value>, ApiError> {
    let unsigned = transaction.unsigned();
    let sender = &unsigned.sender;
    let mut out: Vec<Value> = Vec::new();
    let op = |index: usize,
              name: &str,
              account: &[u8; 32],
              amount: Option<Value>,
              related: Option<usize>| {
        operation(index, name, account, amount, related, applied, hrp)
    };
    if unsigned.fee > 0 {
        let fee = amount_value(unsigned.fee, true, AssetId::ROOT.as_bytes(), facts)?;
        out.push(op(out.len(), "FEE", sender, Some(fee), None));
    }
    let name = unsigned.operation.type_name();
    match &unsigned.operation {
        Operation::GenesisIssue(issue) => {
            for line in &issue.lines {
                let amount = amount_value(line.amount, false, &issue.asset_id, facts)?;
                out.push(op(out.len(), name, &line.recipient, Some(amount), None));
            }
        }
        Operation::Transfer(transfer) => {
            for line in &transfer.lines {
                let debit = out.len();
                let amount = amount_value(line.amount, true, &transfer.asset_id, facts)?;
                out.push(op(debit, name, sender, Some(amount), None));
                let amount = amount_value(line.amount, false, &transfer.asset_id, facts)?;
                out.push(op(
                    out.len(),
                    name,
                    &line.recipient,
                    Some(amount),
                    Some(debit),
                ));
            }
        }
        Operation::Burn(burn) => {
            let amount = amount_value(burn.amount, true, &burn.asset_id, facts)?;
            out.push(op(out.len(), name, sender, Some(amount), None));
        }
        // One operation on the accused validator's account, with no amount (section 5).
        Operation::Evidence(evidence) => {
            out.push(op(out.len(), name, &evidence.accused(), None, None))
        }
        Operation::AssetCreate(create) => {
            let asset = facts
                .created(&transaction.id().0)
                .ok_or_else(ApiError::internal)?;
            for entry in create.distribution() {
                let amount = amount_value(entry.amount, false, asset.as_bytes(), facts)?;
                out.push(op(
                    out.len(),
                    name,
                    entry.recipient.as_bytes(),
                    Some(amount),
                    None,
                ));
            }
            if create.remainder() > 0 {
                let amount = amount_value(create.remainder(), false, asset.as_bytes(), facts)?;
                out.push(op(out.len(), name, sender, Some(amount), None));
            }
        }
        Operation::AssetExit(exit) => {
            let amount = amount_value(exit.amount(), true, exit.asset.as_bytes(), facts)?;
            out.push(op(out.len(), name, sender, Some(amount), None));
        }
        Operation::TimeLockTransfer(lock) => {
            for (index, entry) in lock.entries().iter().enumerate() {
                let amount = amount_value(entry.amount(), true, lock.asset.as_bytes(), facts)?;
                let id = EscrowId::time_lock(
                    &transaction.id(),
                    u16::try_from(index).unwrap_or(u16::MAX),
                );
                out.push(with_metadata(
                    op(out.len(), name, sender, Some(amount), None),
                    json!({
                        "lock_id": id.to_hex(),
                        "recipient": text::address_text(entry.recipient(), hrp),
                        "unlock_slot": entry.unlock_slot(),
                    }),
                ));
            }
        }
        Operation::HtlcLock(lock) => {
            let amount = amount_value(lock.amount(), true, lock.asset.as_bytes(), facts)?;
            out.push(with_metadata(
                op(out.len(), name, sender, Some(amount), None),
                json!({
                    "lock_id": EscrowId::htlc(&transaction.id()).to_hex(),
                    "recipient": text::address_text(&lock.recipient, hrp),
                    "hash_lock": text::hex_text(&lock.hash_lock),
                    "expiry_height": lock.expiry_height,
                }),
            ));
        }
        Operation::TimeLockClaim(claim) => {
            for id in claim.ids() {
                credit_of_lock(&mut out, name, id, false, facts, applied, hrp)?;
            }
        }
        Operation::HtlcClaim(claim) => {
            credit_of_lock(&mut out, name, &claim.escrow, false, facts, applied, hrp)?;
        }
        Operation::HtlcRefund(refund) => {
            credit_of_lock(&mut out, name, &refund.escrow, true, facts, applied, hrp)?;
        }
        Operation::Swap(swap) => {
            let offer = swap.offer();
            let maker = *offer.maker().as_bytes();
            let meta = || json!({ "offer_id": offer.id().to_hex() });
            for (payer, payee, asset, units) in [
                (*sender, maker, offer.want_asset(), offer.want_amount()),
                (maker, *sender, offer.give_asset(), offer.give_amount()),
            ] {
                let debit = out.len();
                let amount = amount_value(units, true, asset.as_bytes(), facts)?;
                out.push(with_metadata(
                    op(debit, name, &payer, Some(amount), None),
                    meta(),
                ));
                let amount = amount_value(units, false, asset.as_bytes(), facts)?;
                out.push(with_metadata(
                    op(out.len(), name, &payee, Some(amount), Some(debit)),
                    meta(),
                ));
            }
        }
        _ => out.push(op(out.len(), name, sender, None, None)),
    }
    Ok(out)
}

/// The credit of the lock `id` that a claim or a refund makes: `+amount` of the lock's asset on
/// its recipient (a claim) or its sender (a refund). A lock that cannot be read is a fault.
fn credit_of_lock(
    out: &mut Vec<Value>,
    name: &str,
    id: &EscrowId,
    refund: bool,
    facts: &Facts,
    applied: bool,
    hrp: Hrp,
) -> Result<(), ApiError> {
    let lock = facts.lock(id.as_bytes()).ok_or_else(|| {
        heartwood_kernel::error!("API: a claim or a refund names a lock that cannot be read");
        ApiError::internal()
    })?;
    let account = if refund {
        &lock.sender
    } else {
        &lock.recipient
    };
    let amount = amount_value(lock.amount, false, lock.asset.as_bytes(), facts)?;
    out.push(with_metadata(
        operation(
            out.len(),
            name,
            account.as_bytes(),
            Some(amount),
            None,
            applied,
            hrp,
        ),
        json!({ "lock_id": id.to_hex() }),
    ));
    Ok(())
}

/// A transaction as the API shows it: its identifier, its operations and its metadata (section 2).
pub fn transaction(
    context: &ApiContext,
    transaction: &Transaction<Operation>,
    placement: Placement,
    include_raw: bool,
    facts: &Facts,
) -> Result<Value, ApiError> {
    placed(context, transaction, placement, include_raw, facts, None)
}

/// Render from an explicitly tagged history read or the ordinary signed decoder.
pub(crate) fn placed(
    context: &ApiContext,
    transaction: &Transaction<Operation>,
    placement: Placement,
    include_raw: bool,
    facts: &Facts,
    history: Option<&Availability>,
) -> Result<Value, ApiError> {
    let hrp = context.network.hrp;
    let applied = matches!(placement, Placement::Block { .. });
    let unsigned = transaction.unsigned();
    let (group, ty) = unsigned.operation.type_pair();
    let mut metadata = Map::new();
    metadata.insert("kind".into(), Value::from("transaction"));
    if let Placement::Block { position, .. } = placement {
        metadata.insert("position".into(), Value::from(position));
    }
    metadata.insert(
        "format".into(),
        Value::from(heartwood_crypto::transactions::codec::FORMAT_V1),
    );
    metadata.insert("type_group".into(), Value::from(group));
    metadata.insert("type".into(), Value::from(ty));
    metadata.insert(
        "type_name".into(),
        Value::from(unsigned.operation.type_name()),
    );
    metadata.insert("nonce".into(), Value::from(unsigned.nonce.to_string()));
    metadata.insert(
        "sender".into(),
        Value::from(text::address_text(
            &Address::from_bytes(unsigned.sender),
            hrp,
        )),
    );
    metadata.insert("fee".into(), Value::from(text::amount_text(unsigned.fee)));
    metadata.insert("memo".into(), Value::from(unsigned.memo.as_str()));
    let expired = history.is_some_and(|row| row.sealed);
    if let Some(size) = history.map_or(Some(transaction.len()), |row| row.size) {
        metadata.insert("size".into(), Value::from(size));
    }
    metadata.insert(
        "body".into(),
        to_view_body_with(&unsigned.operation, hrp, contradiction_name),
    );
    if let Some(row) = history {
        metadata.insert(
            "witness_status".into(),
            Value::from(if expired { "sealed" } else { "full" }),
        );
        metadata.insert(
            "unsigned".into(),
            Value::from(text::hex_text(transaction.unsigned_bytes())),
        );
        metadata.insert(
            "witness_digest".into(),
            Value::from(text::hex_text(&row.digest)),
        );
        if let Some(key) = transaction.carried_key() {
            metadata.insert(
                "carried_key".into(),
                Value::from(text::hex_text(key.as_bytes())),
            );
        }
    }
    if !expired {
        metadata.insert("witness".into(), to_view_witness(transaction.witnesses()));
    }
    if let Placement::Block {
        height,
        tip,
        finalized,
        ..
    } = placement
    {
        metadata.insert(
            "confirmations".into(),
            Value::from(text::confirmations(tip, height)),
        );
        if let Some(finalized) = finalized {
            metadata.insert("finalized".into(), Value::from(finalized));
        }
    }
    if include_raw && !expired {
        metadata.insert(
            "raw".into(),
            Value::from(text::hex_text(transaction.bytes())),
        );
    }
    if facts.layer() {
        let totals = totals_of([transaction], facts)?;
        metadata.insert("asset_totals".into(), totals_value(&totals, facts)?);
    }
    Ok(json!({
        "transaction_identifier": transaction_identifier(&transaction.id().0),
        "operations": operations_with(transaction, hrp, applied, facts)?,
        "metadata": Value::Object(metadata),
    }))
}

fn operation_count(value: &Value) -> usize {
    value
        .get("operations")
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

/// The economic results of a block: the donations in ascending address order, the burned fees and
/// the producer's payout (`economics.md`). The genesis block has none.
pub struct Credits {
    /// `(recipient, amount)` per donation.
    pub donations: Vec<([u8; 32], u128)>,
    /// The burned part of the fees.
    pub burned_fees: u128,
    /// The producer's payout.
    pub forger_payout: u128,
}

/// The credits of `row` whose transactions are `transactions`, under the milestone at its height.
pub fn credits(
    row: &BlockRow,
    params: &Params,
    transactions: &[Transaction<Operation>],
) -> Result<Credits, ApiError> {
    if row.height == 1 {
        return Ok(Credits {
            donations: Vec::new(),
            burned_fees: 0,
            forger_payout: 0,
        });
    }
    let rules = EconomicsRules::from_params(params).map_err(|error| {
        heartwood_kernel::error!("API: the economics rules of height {}: {error}", row.height);
        ApiError::internal()
    })?;
    let fees: Vec<Amount> = transactions
        .iter()
        .map(|transaction| Amount::new(transaction.unsigned().fee))
        .collect();
    let results = block_economics(
        &rules,
        Address::from_bytes(row.producer),
        Amount::new(row.reward),
        &fees,
    )
    .map_err(|error| {
        heartwood_kernel::error!("API: the economics of height {}: {error}", row.height);
        ApiError::internal()
    })?;
    // A withheld block (`docs/finality.md` 9.3) hashes the smaller payout: the header's own
    // economics hash tells which of the two the block paid.
    let hashed = |economics: &BlockEconomics| economics_hash(&economics.results()).ok();
    let results = match results.clone().withhold() {
        Ok(withheld)
            if hashed(&results) != Some(row.economics_hash)
                && hashed(&withheld) == Some(row.economics_hash) =>
        {
            withheld
        }
        _ => results,
    };
    Ok(Credits {
        donations: results
            .donations
            .iter()
            .map(|(address, amount)| (*address.as_bytes(), amount.units()))
            .collect(),
        burned_fees: results.burned_fees.units(),
        forger_payout: results.forger_payout.units(),
    })
}

/// The block-level transaction of `row`: its identifier is the block's, its operations are the
/// block's credits, one `DONATION` per donation then one `REWARD` on the producer when the payout
/// is above zero. `None` when the block has neither (section 5, item 3).
pub fn block_level(
    context: &ApiContext,
    row: &BlockRow,
    credits: &Credits,
) -> Result<Option<Value>, ApiError> {
    let hrp = context.network.hrp;
    let mut operations: Vec<Value> = Vec::new();
    for (recipient, units) in &credits.donations {
        let amount = amount_value(*units, false, AssetId::ROOT.as_bytes(), &Facts::none())?;
        operations.push(operation(
            operations.len(),
            "DONATION",
            recipient,
            Some(amount),
            None,
            true,
            hrp,
        ));
    }
    if credits.forger_payout > 0 {
        let amount = amount_value(
            credits.forger_payout,
            false,
            AssetId::ROOT.as_bytes(),
            &Facts::none(),
        )?;
        operations.push(operation(
            operations.len(),
            "REWARD",
            &row.producer,
            Some(amount),
            None,
            true,
            hrp,
        ));
    }
    if operations.is_empty() {
        return Ok(None);
    }
    Ok(Some(json!({
        "transaction_identifier": transaction_identifier(&row.id),
        "operations": operations,
        "metadata": { "kind": "block", "position": row.number_of_transactions },
    })))
}

/// The length of the block in bytes: the header, the witness and the body.
pub fn block_size(block: &StoredBlock) -> u64 {
    let body = block.transactions.iter().fold(0_u64, |sum, row| {
        sum.saturating_add(4)
            .saturating_add(u64::try_from(row.bytes.len()).unwrap_or(u64::MAX))
    });
    u64::try_from(HEADER_V1_LEN)
        .unwrap_or(0)
        .saturating_add(u64::try_from(block.block.witness.len()).unwrap_or(u64::MAX))
        .saturating_add(body)
}

/// A block, read and decoded: the row, the decoded transactions in block order and the credits.
pub struct Opened<'a> {
    /// The stored block.
    pub stored: &'a StoredBlock,
    /// Its transactions, decoded.
    pub transactions: Vec<Transaction<Operation>>,
    /// Its credits.
    pub credits: Credits,
    /// The currencies and locks its transactions name, read when the asset layer is in force.
    pub facts: Facts,
    history: Option<Vec<Availability>>,
}

pub(crate) struct Availability {
    pub(crate) sealed: bool,
    digest: [u8; 32],
    size: Option<usize>,
}

impl Opened<'_> {
    pub(crate) fn availability(&self, position: usize) -> Result<Option<&Availability>, ApiError> {
        self.history
            .as_ref()
            .map(|rows| rows.get(position).ok_or_else(ApiError::internal))
            .transpose()
    }
}

/// Decode the transactions of `stored` and derive its credits.
pub async fn open<'a>(
    context: &ApiContext,
    stored: &'a StoredBlock,
) -> Result<Opened<'a>, ApiError> {
    open_history(context, stored, false, false).await
}

pub(crate) async fn open_history<'a>(
    context: &ApiContext,
    stored: &'a StoredBlock,
    sealed: bool,
    negotiated: bool,
) -> Result<Opened<'a>, ApiError> {
    use heartwood_crypto::blocks::merkle::witness_leaf;
    use heartwood_database::sealing::{authority, decode_row, signed_sizes};
    let height = stored.block.height;
    let params = params_of_stored(context, height, stored.block.timestamp).await?;
    let mut transactions = Vec::with_capacity(stored.transactions.len());
    let mut history = negotiated.then(Vec::new);
    for row in &stored.transactions {
        let tx = if sealed {
            let (tx, digest) = decode_row(&row.bytes, &rules_in(params, height))
                .map_err(|_| ApiError::internal())?;
            let expired = !authority(tx.unsigned().operation.kind());
            if expired && !negotiated {
                return Err(ApiError::invalid(
                    "history_version_required",
                    Some("history_version"),
                ));
            }
            if let Some(rows) = &mut history {
                rows.push(Availability {
                    sealed: expired,
                    digest,
                    size: None,
                });
            }
            tx
        } else {
            let tx = decode(params, height, &row.bytes)?;
            if let Some(rows) = &mut history {
                rows.push(Availability {
                    sealed: false,
                    digest: witness_leaf(tx.witness_bytes()),
                    size: Some(tx.len()),
                });
            }
            tx
        };
        if (sealed || negotiated) && tx.id().0 != row.id {
            return Err(ApiError::internal());
        }
        transactions.push(tx);
    }
    if sealed && let Some(rows) = &mut history {
        let sizes = signed_sizes(&transactions, stored.block.payload_length)
            .map_err(|_| ApiError::internal())?;
        for (row, size) in rows.iter_mut().zip(sizes) {
            row.size = size;
        }
    }
    let credits = credits(&stored.block, params, &transactions)?;
    let facts = Facts::gather(context, &transactions, params.seedbed_features().assets).await?;
    Ok(Opened {
        stored,
        transactions,
        credits,
        facts,
        history,
    })
}

/// The round of the block at `height`, whose timestamp is `timestamp` (section 2). By height it is
/// a function of the height and the seats in force at that height; on a network that counts its
/// rounds by slot (`finality.roundsBySlot`, `config.md`) it is a function of the block's slot alone,
/// `origin round + (slot - origin slot) div seats`, however many slots stayed empty before it. The
/// origin is that of a fresh genesis (slot 0, round 1): the switch above height 1 is not built, and
/// the processor refuses a chain that has one (`heartwood_blockchain::chain_state::round_rules`).
pub fn round_at(context: &ApiContext, height: u32, timestamp: u32) -> Result<u32, ApiError> {
    round_of_block(&context.milestones, height, timestamp)
}

/// [`round_at`] over the milestones alone: the round of the block at `height` with `timestamp`.
pub fn round_of_block(
    milestones: &Milestones,
    height: u32,
    timestamp: u32,
) -> Result<u32, ApiError> {
    let scheme = RoundScheme::in_force(milestones, height, SlotOrigin::FRESH_GENESIS);
    if matches!(scheme, RoundScheme::BySlot { .. }) {
        // the block time of a network by slot is the first entry's for the life of the chain
        let block_time = milestones.at(1).block_time.ok_or_else(ApiError::internal)?;
        let slot = slot_of(timestamp, block_time).map_err(|_| ApiError::internal())?;
        return scheme
            .round_of_slot(slot, milestones.seats())
            .ok_or_else(ApiError::internal);
    }
    let seats = milestones
        .at(height)
        .active_validators
        .ok_or_else(ApiError::internal)?;
    round_of(height, seats).map_err(|error| {
        heartwood_kernel::error!("API: the round of height {height}: {error}");
        ApiError::internal()
    })
}

/// The `metadata` of a block (section 2); `finalized` is the finalized height of the answering
/// process on a network that enforces finality.
fn block_metadata(
    context: &ApiContext,
    opened: &Opened<'_>,
    tip: u32,
    finalized: Option<u32>,
) -> Result<Value, ApiError> {
    let row = &opened.stored.block;
    let mut metadata = json!({
        "header_version": row.version,
        "timestamp_seconds": row.timestamp,
        "previous_block": text::hex_text(&row.previous_block),
        "number_of_transactions": row.number_of_transactions,
        "total_fee": text::amount_text(row.total_fee),
        "reward": text::amount_text(row.reward),
        "burned_fees": text::amount_text(opened.credits.burned_fees),
        "forger_payout": text::amount_text(opened.credits.forger_payout),
        "payload_length": row.payload_length,
        "payload_root": text::hex_text(&row.payload_root),
        "witness_root": text::hex_text(&row.witness_root),
        "economics_hash": text::hex_text(&row.economics_hash),
        "producer": text::address_text(&Address::from_bytes(row.producer), context.network.hrp),
        "round": round_at(context, row.height, row.timestamp)?,
        "confirmations": text::confirmations(tip, row.height),
    });
    if let Value::Object(map) = &mut metadata {
        if let Some(finalized) = finalized {
            map.insert("finalized".into(), Value::from(row.height <= finalized));
        }
        let size = if opened.history.is_some() {
            u64::try_from(HEADER_V1_LEN + row.witness.len()).map_err(|_| ApiError::internal())?
                + u64::from(row.number_of_transactions) * 4
                + u64::from(row.payload_length)
        } else {
            block_size(opened.stored)
        };
        map.insert("size".into(), Value::from(size));
        if opened.facts.layer() {
            let totals = totals_of(&opened.transactions, &opened.facts)?;
            map.insert("asset_totals".into(), totals_value(&totals, &opened.facts)?);
        }
    }
    Ok(metadata)
}

/// The `Block` of `opened` with the chain at `tip`, and the identifiers of the transactions left
/// out by the operation bound of `/block`, in block order (section 4.6). `finalized` is the
/// finalized height of the answering process on a network that enforces finality.
pub fn block(
    context: &ApiContext,
    opened: &Opened<'_>,
    tip: u32,
    finalized: Option<u32>,
    parent: (u32, [u8; 32]),
    include_raw: bool,
) -> Result<(Value, Vec<Value>), ApiError> {
    let row = &opened.stored.block;
    let mut shown: Vec<Value> = Vec::new();
    let mut left_out: Vec<Value> = Vec::new();
    let mut operations = 0_usize;
    let mut full = false;
    for (position, decoded) in opened.transactions.iter().enumerate() {
        // Once the bound is reached the rest are named and not rendered.
        if full {
            left_out.push(transaction_identifier(&decoded.id().0));
            continue;
        }
        let placement = Placement::Block {
            height: row.height,
            position: u32::try_from(position).unwrap_or(u32::MAX),
            tip,
            finalized: finalized.map(|finalized| row.height <= finalized),
        };
        let value = placed(
            context,
            decoded,
            placement,
            include_raw,
            &opened.facts,
            opened.availability(position)?,
        )?;
        let count = operation_count(&value);
        if operations.saturating_add(count) <= BLOCK_OPERATION_BOUND {
            operations = operations.saturating_add(count);
            shown.push(value);
        } else {
            full = true;
            left_out.push(transaction_identifier(&decoded.id().0));
        }
    }
    if let Some(value) = block_level(context, row, &opened.credits)? {
        let count = operation_count(&value);
        if !full && operations.saturating_add(count) <= BLOCK_OPERATION_BOUND {
            shown.push(value);
        } else {
            left_out.push(transaction_identifier(&row.id));
        }
    }
    let block = json!({
        "block_identifier": block_identifier(row.height, &row.id),
        "parent_block_identifier": block_identifier(parent.0, &parent.1),
        "timestamp": text::unix_ms(context.network.epoch_seconds, row.timestamp),
        "transactions": shown,
        "metadata": block_metadata(context, opened, tip, finalized)?,
    });
    Ok((block, left_out))
}
