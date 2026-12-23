//! The models every answer shares (`docs/spec/api.md` section 2): identifiers, currency, amounts,
//! the stamp, and a transaction with its operations (section 5), read from the stored bytes and
//! nothing else, so every indexer derives the same view as the relay.

use heartwood_crypto::Params;
use heartwood_crypto::assets::EscrowId;
use heartwood_crypto::transactions::json::{to_view_body_with, to_view_witness};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::asset::ROOT_DECIMALS;
use heartwood_primitives::{Address, AssetId, Hrp};
use heartwood_state::finality::contradiction_name;
use heartwood_state::milestone_values::{params_of_block, round_rules};
use heartwood_transactions::pool_query::tx_rules;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Map, Value, json};

use super::Context;
use super::errors::ApiError;
use super::facts::{Facts, totals_at, totals_value};
use super::text;
use crate::writer::Tip;

/// The symbol of ROOT.
pub const ROOT_SYMBOL: &str = "ROOT";

/// The `Currency` of `asset`; ROOT is the only asset until further assets are specified, so any
/// other asset id has none.
pub fn currency(asset: &AssetId) -> Option<Value> {
    asset.is_root().then(|| {
        json!({
            "symbol": ROOT_SYMBOL,
            "decimals": ROOT_DECIMALS,
            "metadata": { "asset_id": asset.to_hex() },
        })
    })
}

/// The `Amount` of `units` base units of `asset`; `value` begins with `-` for a debit.
pub fn amount(units: u128, debit: bool, asset: &[u8; 32]) -> Result<Value, ApiError> {
    amount_with(&Facts::none(), units, debit, asset)
}

/// [`amount`] where the currencies of `facts` are known as well as ROOT's.
pub fn amount_with(
    facts: &Facts,
    units: u128,
    debit: bool,
    asset: &[u8; 32],
) -> Result<Value, ApiError> {
    let currency = facts.currency(asset).ok_or_else(|| {
        heartwood_kernel::error!("Indexer: a stored amount names an asset with no currency");
        ApiError::internal()
    })?;
    Ok(json!({ "value": text::signed_amount_text(units, debit), "currency": currency }))
}

/// A `BlockIdentifier`.
pub fn block_identifier(index: u32, id: &[u8; 32]) -> Value {
    json!({ "index": index, "hash": text::hex_text(id) })
}

/// A `TransactionIdentifier`.
pub fn transaction_identifier(hash: &[u8; 32]) -> Value {
    json!({ "hash": text::hex_text(hash) })
}

/// The finalized height of the indexer's own tally after the block at `height`, on a network that
/// enforces finality (`indexer.md` section 1: the figure of the block an answer is read at, as its
/// confirmations are); `None` on every other network, whose index holds no such row.
pub fn finalized_at(connection: &Connection, height: u32) -> Result<Option<u32>, ApiError> {
    let found: Option<i64> = connection
        .query_row(
            "SELECT finalized FROM finality_heights WHERE height = ?1",
            [i64::from(height)],
            |row| row.get(0),
        )
        .optional()?;
    found
        .map(|finalized| u32::try_from(finalized).map_err(|_| ApiError::internal()))
        .transpose()
}

/// The stamp of an answer: the `block_identifier` and `timestamp` of the block it is read at
/// (the indexed tip, or the earlier block a search named).
pub fn stamp(context: &Context, tip: Tip) -> Map<String, Value> {
    let mut stamp = Map::new();
    stamp.insert(
        "block_identifier".into(),
        block_identifier(tip.height, &tip.id),
    );
    stamp.insert(
        "timestamp".into(),
        Value::from(text::unix_ms(context.network.epoch_seconds, tip.timestamp)),
    );
    stamp
}

/// The address text of `bytes` under the network's prefix.
pub fn address(context: &Context, bytes: &[u8; 32]) -> String {
    text::address_text(&Address::from_bytes(*bytes), context.network.hrp)
}

/// The milestone values in force for the indexed block at `height`. By height those of its height.
/// On a chain by slot an entry above height 1 is in force for the block once the block's round
/// opened at or after the entry's height, which the rounds the index holds for the block and for
/// the block before each such entry tell; they are read only when such an entry lies at or below
/// `height`.
pub fn params_of_indexed<'a>(
    context: &'a Context,
    connection: &Connection,
    height: u32,
) -> Result<&'a Params, ApiError> {
    let round_at = |at: u32| {
        let found = connection.query_row(
            "SELECT round FROM blocks WHERE height = ?1",
            [i64::from(at)],
            |row| row.get::<_, i64>(0),
        );
        found.ok().and_then(|round| u32::try_from(round).ok())
    };
    params_of_block(&context.milestones, height, round_at).ok_or_else(ApiError::internal)
}

/// The milestone values in force for the block after the indexed tip at `tip`. By height those of
/// the next height. The indexer has no clock, so on a chain by slot they are the values of the
/// indexed tip's round: a block that opens a round under another entry is not foreseen.
pub fn params_after_indexed<'a>(
    context: &'a Context,
    connection: &Connection,
    tip: u32,
) -> Result<&'a Params, ApiError> {
    let by_slot = round_rules(&context.milestones, tip.saturating_add(1))
        .is_ok_and(|rules| rules.is_by_slot());
    match by_slot {
        true => params_of_indexed(context, connection, tip),
        false => Ok(context.milestones.at(tip.saturating_add(1))),
    }
}

/// The rules a stored transaction is read by at `height` under the values `params`.
pub fn rules_in(params: &Params, height: u32) -> TxRules {
    let rules = tx_rules(params);
    if height == 1 {
        rules.for_genesis()
    } else {
        rules
    }
}

/// The transaction in `bytes`, read under the rules of the indexed block at `height`. Bytes the
/// indexer stored always decode, so a refusal is a fault of the index.
pub fn decode(
    context: &Context,
    connection: &Connection,
    height: u32,
    bytes: &[u8],
) -> Result<Transaction<Operation>, ApiError> {
    let params = params_of_indexed(context, connection, height)?;
    Transaction::<Operation>::decode(bytes, &rules_in(params, height)).map_err(|error| {
        heartwood_kernel::error!("Indexer: a stored transaction does not decode: {error}");
        ApiError::internal()
    })
}

/// One `Operation`; `status` is `SUCCESS` (an indexed transaction is always applied).
fn operation(
    index: usize,
    kind: &str,
    account: &[u8; 32],
    amount: Option<Value>,
    related: Option<usize>,
    hrp: Hrp,
) -> Value {
    let mut object = Map::new();
    object.insert("operation_identifier".into(), json!({ "index": index }));
    if let Some(related) = related {
        object.insert("related_operations".into(), json!([{ "index": related }]));
    }
    object.insert("type".into(), Value::from(kind));
    object.insert("status".into(), Value::from("SUCCESS"));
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
    facts: &Facts,
) -> Result<Vec<Value>, ApiError> {
    let unsigned = transaction.unsigned();
    let sender = &unsigned.sender;
    let mut out: Vec<Value> = Vec::new();
    if unsigned.fee > 0 {
        let fee = amount_with(facts, unsigned.fee, true, AssetId::ROOT.as_bytes())?;
        out.push(operation(out.len(), "FEE", sender, Some(fee), None, hrp));
    }
    let name = unsigned.operation.type_name();
    match &unsigned.operation {
        Operation::GenesisIssue(issue) => {
            for line in &issue.lines {
                let value = amount_with(facts, line.amount, false, &issue.asset_id)?;
                out.push(operation(
                    out.len(),
                    name,
                    &line.recipient,
                    Some(value),
                    None,
                    hrp,
                ));
            }
        }
        Operation::Transfer(transfer) => {
            for line in &transfer.lines {
                let debit = out.len();
                let value = amount_with(facts, line.amount, true, &transfer.asset_id)?;
                out.push(operation(debit, name, sender, Some(value), None, hrp));
                let value = amount_with(facts, line.amount, false, &transfer.asset_id)?;
                out.push(operation(
                    out.len(),
                    name,
                    &line.recipient,
                    Some(value),
                    Some(debit),
                    hrp,
                ));
            }
        }
        Operation::Burn(burn) => {
            let value = amount_with(facts, burn.amount, true, &burn.asset_id)?;
            out.push(operation(out.len(), name, sender, Some(value), None, hrp));
        }
        Operation::Evidence(evidence) => out.push(operation(
            out.len(),
            name,
            &evidence.accused(),
            None,
            None,
            hrp,
        )),
        Operation::AssetCreate(create) => {
            let asset = facts
                .created(&transaction.id().0)
                .ok_or_else(ApiError::internal)?;
            for entry in create.distribution() {
                let value = amount_with(facts, entry.amount, false, &asset)?;
                out.push(operation(
                    out.len(),
                    name,
                    entry.recipient.as_bytes(),
                    Some(value),
                    None,
                    hrp,
                ));
            }
            if create.remainder() > 0 {
                let value = amount_with(facts, create.remainder(), false, &asset)?;
                out.push(operation(out.len(), name, sender, Some(value), None, hrp));
            }
        }
        Operation::AssetExit(exit) => {
            let value = amount_with(facts, exit.amount(), true, exit.asset.as_bytes())?;
            out.push(operation(out.len(), name, sender, Some(value), None, hrp));
        }
        Operation::TimeLockTransfer(lock) => {
            for (index, entry) in lock.entries().iter().enumerate() {
                let value = amount_with(facts, entry.amount(), true, lock.asset.as_bytes())?;
                let id = EscrowId::time_lock(
                    &transaction.id(),
                    u16::try_from(index).unwrap_or(u16::MAX),
                );
                out.push(with_metadata(
                    operation(out.len(), name, sender, Some(value), None, hrp),
                    json!({
                        "lock_id": id.to_hex(),
                        "recipient": text::address_text(entry.recipient(), hrp),
                        "unlock_slot": entry.unlock_slot(),
                    }),
                ));
            }
        }
        Operation::HtlcLock(lock) => {
            let value = amount_with(facts, lock.amount(), true, lock.asset.as_bytes())?;
            out.push(with_metadata(
                operation(out.len(), name, sender, Some(value), None, hrp),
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
                credit_of_lock(&mut out, name, id, false, facts, hrp)?;
            }
        }
        Operation::HtlcClaim(claim) => {
            credit_of_lock(&mut out, name, &claim.escrow, false, facts, hrp)?;
        }
        Operation::HtlcRefund(refund) => {
            credit_of_lock(&mut out, name, &refund.escrow, true, facts, hrp)?;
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
                let value = amount_with(facts, units, true, asset.as_bytes())?;
                out.push(with_metadata(
                    operation(debit, name, &payer, Some(value), None, hrp),
                    meta(),
                ));
                let value = amount_with(facts, units, false, asset.as_bytes())?;
                out.push(with_metadata(
                    operation(out.len(), name, &payee, Some(value), Some(debit), hrp),
                    meta(),
                ));
            }
        }
        _ => out.push(operation(out.len(), name, sender, None, None, hrp)),
    }
    Ok(out)
}

/// The credit of the lock `id` that a claim or a refund makes: `+amount` of the lock's asset on
/// its recipient (a claim) or its sender (a refund). A lock the index does not hold is a fault.
fn credit_of_lock(
    out: &mut Vec<Value>,
    name: &str,
    id: &EscrowId,
    refund: bool,
    facts: &Facts,
    hrp: Hrp,
) -> Result<(), ApiError> {
    let lock = facts.lock(id.as_bytes()).ok_or_else(|| {
        heartwood_kernel::error!(
            "Indexer: a claim or a refund names a lock the index does not hold"
        );
        ApiError::internal()
    })?;
    let account = if refund {
        &lock.sender
    } else {
        &lock.recipient
    };
    let value = amount_with(facts, lock.amount, false, &lock.asset)?;
    out.push(with_metadata(
        operation(out.len(), name, account, Some(value), None, hrp),
        json!({ "lock_id": id.to_hex() }),
    ));
    Ok(())
}

/// A confirmed transaction as the API shows it: its identifier, its operations and its metadata
/// (section 2), with the chain at `tip`.
pub fn transaction(
    context: &Context,
    connection: &Connection,
    transaction: &Transaction<Operation>,
    height: u32,
    position: u32,
    tip: u32,
    finalized: Option<u32>,
) -> Result<Value, ApiError> {
    render_tx(
        context,
        connection,
        transaction,
        (height, position, tip, finalized),
        None,
    )
}

fn render_tx(
    context: &Context,
    connection: &Connection,
    transaction: &Transaction<Operation>,
    at: (u32, u32, u32, Option<u32>),
    history: Option<&crate::sealing::Row>,
) -> Result<Value, ApiError> {
    let (height, position, tip, finalized) = at;
    let facts = Facts::gather(context, connection, height, &[transaction])?;
    let hrp = context.network.hrp;
    let unsigned = transaction.unsigned();
    let (group, ty) = unsigned.operation.type_pair();
    let mut metadata = Map::new();
    metadata.insert("kind".into(), Value::from("transaction"));
    metadata.insert("position".into(), Value::from(position));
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
    if let Some(size) = history.map_or_else(|| Some(transaction.len()), |row| row.size) {
        metadata.insert("size".into(), Value::from(size));
    }
    let body = to_view_body_with(&unsigned.operation, hrp, contradiction_name);
    metadata.insert("body".into(), body);
    if let Some(row) = history {
        metadata.insert(
            "witness_status".into(),
            Value::from(if row.sealed { "sealed" } else { "full" }),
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
    if !history.is_some_and(|row| row.sealed) {
        metadata.insert("witness".into(), to_view_witness(transaction.witnesses()));
    }
    metadata.insert(
        "confirmations".into(),
        Value::from(text::confirmations(tip, height)),
    );
    if let Some(finalized) = finalized {
        metadata.insert("finalized".into(), Value::from(height <= finalized));
    }
    if facts.layer() {
        let totals = totals_at(connection, height, Some(position))?;
        let facts = Facts::for_assets(connection, true, totals.keys().copied())?;
        metadata.insert("asset_totals".into(), totals_value(&totals, &facts)?);
    }
    Ok(json!({
        "transaction_identifier": transaction_identifier(&transaction.id().0),
        "operations": operations_with(transaction, hrp, &facts)?,
        "metadata": Value::Object(metadata),
    }))
}

/// The block-level transaction of the block `id` whose transactions number `count`: its
/// operations are the block's credits, as the index stored them (`type`, account, amount).
pub fn block_level(
    context: &Context,
    id: &[u8; 32],
    count: u32,
    credits: &[(String, [u8; 32], u128)],
) -> Result<Option<Value>, ApiError> {
    if credits.is_empty() {
        return Ok(None);
    }
    let hrp = context.network.hrp;
    let mut operations: Vec<Value> = Vec::new();
    for (kind, account, units) in credits {
        let value = amount(*units, false, AssetId::ROOT.as_bytes())?;
        operations.push(operation(
            operations.len(),
            kind,
            account,
            Some(value),
            None,
            hrp,
        ));
    }
    Ok(Some(json!({
        "transaction_identifier": transaction_identifier(id),
        "operations": operations,
        "metadata": { "kind": "block", "position": count },
    })))
}

/// One response can touch several transactions in a block. Decode and verify its
/// bounded vector once, never caching a response across snapshots or cursor changes.
pub(super) struct Transactions<'a> {
    context: &'a Context,
    connection: &'a Connection,
    finalized: Option<u32>,
    tip: u32,
    raw: bool,
    versioned: bool,
    current: Option<(u32, crate::sealing::Body)>,
}

impl<'a> Transactions<'a> {
    pub(super) fn new(
        context: &'a Context,
        connection: &'a Connection,
        tip: u32,
        finalized: Option<u32>,
        raw: bool,
        fields: &super::request::Fields,
    ) -> Self {
        Self {
            context,
            connection,
            tip,
            finalized,
            raw,
            versioned: fields.get("history_version").is_some(),
            current: None,
        }
    }

    fn load(&mut self, height: u32) -> Result<&crate::sealing::Body, ApiError> {
        if self.current.as_ref().is_none_or(|(at, _)| *at != height) {
            let body =
                crate::sealing::Body::read(self.connection, height, &self.context.milestones)?;
            self.current = Some((height, body));
        }
        let (_, body) = self.current.as_ref().ok_or_else(ApiError::internal)?;
        Ok(body)
    }

    /// Check even an empty block and the rows beyond the operation display limit.
    pub(super) fn check_block(&mut self, height: u32) -> Result<(), ApiError> {
        if self.context.reader.activation.is_some() {
            let negotiated = self.versioned;
            let body = self.load(height)?;
            if !negotiated && body.rows.iter().any(|row| row.sealed) {
                return Err(ApiError::invalid(
                    "history_version_required",
                    Some("history_version"),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn item(
        &mut self,
        height: u32,
        position: i64,
        bytes: &[u8],
    ) -> Result<Value, ApiError> {
        let position = u32::try_from(position).map_err(|_| super::search::corrupt("a position"))?;
        let context = self.context;
        let connection = self.connection;
        let decoded;
        let (tip, finalized, raw, versioned) = (self.tip, self.finalized, self.raw, self.versioned);
        let (tx, history) = if context.reader.activation.is_some() {
            let row = self.load(height)?.row(position)?;
            if row.sealed && !versioned {
                return Err(ApiError::invalid(
                    "history_version_required",
                    Some("history_version"),
                ));
            }
            (&row.tx, versioned.then_some(row))
        } else {
            decoded = decode(context, connection, height, bytes)?;
            (&decoded, None)
        };
        let mut value = render_tx(
            context,
            connection,
            tx,
            (height, position, tip, finalized),
            history,
        )?;
        if raw
            && !history.is_some_and(|row| row.sealed)
            && let Some(metadata) = value.get_mut("metadata").and_then(Value::as_object_mut)
        {
            let raw = if context.reader.activation.is_some() {
                tx.bytes()
            } else {
                bytes
            };
            metadata.insert("raw".into(), Value::from(text::hex_text(raw)));
        }
        Ok(value)
    }
}
