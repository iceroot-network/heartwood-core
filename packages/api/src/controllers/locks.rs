//! Lock routes (`docs/spec/api.md` section 4.29): `/lock` and `/account/locks`, and the lock members
//! that `/account/details` and `/account/all-balances` carry where a time-lock or hash-lock feature
//! is in force. A lock is an escrow entry of the asset release; the relay reads an open one from the
//! state and a closed one from the store's escrow index ([`crate::views::StateView::lock`]).

use std::collections::BTreeMap;

use heartwood_primitives::{Address, AssetId};
use heartwood_state::slot_rounds::slot_of;
use serde_json::{Map, Value, json};

use super::state_read::at_one_tip;
use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::facts::Facts;
use crate::render;
use crate::request::{Fields, account_identifier};
use crate::response::{self, Answer, Reply};
use crate::text;
use crate::views::{LockKind, LockPage, LockQuery, LockRecord, LockRole, LockState};

/// The most open locks a role lists in `/account/details`.
pub const DETAILS_LOCKS_MAX: usize = 100;

/// How a page of locks is read when the whole is needed (the totals of `/account/all-balances`).
const SCAN_PAGE: usize = 500;

/// Whether a lock feature (`seedbed.timeLocks` or `seedbed.htlc`) is in force for the next block,
/// which is what opens the routes and the members of this module.
pub fn locks_in_force(context: &ApiContext) -> bool {
    let (tip, round) = render::head(context);
    let features = render::next_params(context, &round, tip.height).seedbed_features();
    features.time_locks || features.htlc
}

/// What a lock's `claimable_now` and `expiry_final` read at the tip.
#[derive(Debug, Clone, Copy)]
pub struct LockClock {
    /// The admission slot: the slot of the tip plus 1 (`assets.md` section 10).
    pub slot: u32,
    /// The finalized height of the state's tally, `None` where finality is not enforced.
    pub finalized: Option<u32>,
}

impl LockClock {
    /// Read the clock at the tip.
    pub async fn read(context: &ApiContext) -> Result<LockClock, ApiError> {
        let (tip, round) = render::head(context);
        let params = render::next_params(context, &round, tip.height);
        let block_time = params.block_time.ok_or_else(ApiError::internal)?;
        let slot = slot_of(tip.timestamp, block_time)
            .map_err(|_| ApiError::internal())?
            .saturating_add(1);
        let finalized = context.state.finalized_height().await?;
        Ok(LockClock { slot, finalized })
    }

    /// Whether `lock` may be claimed in the block after the tip (a claim of a hash lock also needs
    /// the secret, which the view does not know).
    pub fn claimable_now(&self, lock: &LockRecord) -> bool {
        if lock.state != LockState::Open {
            return false;
        }
        match lock.kind {
            LockKind::TimeLock { unlock_slot } => unlock_slot <= self.slot,
            LockKind::Htlc { expiry_height, .. } => self.finalized.unwrap_or(0) < expiry_height,
        }
    }
}

fn state_word(state: LockState) -> &'static str {
    match state {
        LockState::Open => "open",
        LockState::Claimed => "claimed",
        LockState::Refunded => "refunded",
    }
}

fn kind_word(kind: &LockKind) -> &'static str {
    match kind {
        LockKind::TimeLock { .. } => "time-lock",
        LockKind::Htlc { .. } => "htlc",
    }
}

fn amount_of(facts: &Facts, units: u128, asset: &AssetId) -> Result<Value, ApiError> {
    facts
        .currency(asset)
        .map(|currency| json!({ "value": text::amount_text(units), "currency": currency }))
        .ok_or_else(|| {
            heartwood_kernel::error!("API: a lock holds an asset with no currency");
            ApiError::internal()
        })
}

fn event_value(event: &crate::views::LockEvent) -> Value {
    json!({
        "transaction_identifier": response::transaction_identifier(&event.transaction_id),
        "height": event.height,
    })
}

/// The `lock` object of `/lock`.
fn lock_object(
    context: &ApiContext,
    lock: &LockRecord,
    facts: &Facts,
    clock: &LockClock,
) -> Result<Value, ApiError> {
    let hrp = context.network.hrp;
    let currency = facts.currency(&lock.asset).ok_or_else(ApiError::internal)?;
    let mut object = Map::new();
    object.insert("lock_id".into(), Value::from(text::hex_text(&lock.id)));
    object.insert("kind".into(), Value::from(kind_word(&lock.kind)));
    object.insert("currency".into(), currency);
    object.insert("amount".into(), Value::from(text::amount_text(lock.amount)));
    object.insert(
        "sender".into(),
        Value::from(text::address_text(&lock.sender, hrp)),
    );
    object.insert(
        "recipient".into(),
        Value::from(text::address_text(&lock.recipient, hrp)),
    );
    object.insert("state".into(), Value::from(state_word(lock.state)));
    object.insert("created".into(), event_value(&lock.created));
    object.insert(
        "closed".into(),
        lock.closed.as_ref().map_or(Value::Null, event_value),
    );
    object.insert(
        "secret".into(),
        lock.secret
            .as_ref()
            .map_or(Value::Null, |secret| Value::from(text::hex_text(secret))),
    );
    match lock.kind {
        LockKind::TimeLock { unlock_slot } => {
            let (_, round) = render::head(context);
            let block_time = render::next_params(context, &round, context.chain.tip().height)
                .block_time
                .ok_or_else(ApiError::internal)?;
            object.insert("unlock_slot".into(), Value::from(unlock_slot));
            object.insert(
                "unlock_time".into(),
                Value::from(u64::from(unlock_slot) * u64::from(block_time)),
            );
        }
        LockKind::Htlc {
            hash_lock,
            expiry_height,
        } => {
            object.insert("hash_lock".into(), Value::from(text::hex_text(&hash_lock)));
            object.insert("expiry_height".into(), Value::from(expiry_height));
            object.insert(
                "expiry_final".into(),
                Value::from(
                    clock
                        .finalized
                        .is_some_and(|height| height >= expiry_height),
                ),
            );
            object.insert("safe_claim_until_height".into(), Value::from(expiry_height));
        }
    }
    Ok(Value::Object(object))
}

/// `/lock`.
pub async fn one(context: &ApiContext, fields: &Fields) -> Answer {
    let id = text::parse_hash(fields.req_text("lock_id")?, &fields.path_of("lock_id"))?;
    at_one_tip(context, || async {
        let lock = context
            .state
            .lock(id)
            .await?
            .ok_or_else(|| ApiError::new(ApiCode::LockNotFound))?;
        let facts = Facts::for_assets(context, vec![lock.asset], true).await?;
        let clock = LockClock::read(context).await?;
        let mut answer = response::stamp(context)?;
        answer.insert("lock".into(), lock_object(context, &lock, &facts, &clock)?);
        Ok(Reply::ok(answer))
    })
    .await
}

/// A row of `/account/locks` and of the lists of `/account/details`.
fn summary(
    context: &ApiContext,
    role: LockRole,
    lock: &LockRecord,
    facts: &Facts,
    clock: &LockClock,
    full: bool,
) -> Result<Value, ApiError> {
    let hrp = context.network.hrp;
    let currency = facts.currency(&lock.asset).ok_or_else(ApiError::internal)?;
    let mut object = Map::new();
    object.insert("lock_id".into(), Value::from(text::hex_text(&lock.id)));
    if full {
        object.insert("kind".into(), Value::from(kind_word(&lock.kind)));
        object.insert(
            "role".into(),
            Value::from(match role {
                LockRole::Sender => "sender",
                LockRole::Recipient => "recipient",
            }),
        );
    }
    object.insert("currency".into(), currency);
    object.insert("amount".into(), Value::from(text::amount_text(lock.amount)));
    if full {
        object.insert(
            "sender".into(),
            Value::from(text::address_text(&lock.sender, hrp)),
        );
        object.insert(
            "recipient".into(),
            Value::from(text::address_text(&lock.recipient, hrp)),
        );
    }
    if full || role == LockRole::Recipient {
        object.insert(
            "claimable_now".into(),
            Value::from(clock.claimable_now(lock)),
        );
    }
    Ok(Value::Object(object))
}

/// `/account/locks`.
pub async fn account_locks(context: &ApiContext, fields: &Fields) -> Answer {
    let address = account_identifier(context, fields, "account_identifier")?;
    let paging = fields.paging()?;
    let role = match fields.text("role")? {
        None => None,
        Some("sender") => Some(LockRole::Sender),
        Some("recipient") => Some(LockRole::Recipient),
        Some(_) => {
            return Err(ApiError::invalid("bad_flag", Some(&fields.path_of("role"))));
        }
    };
    let htlc = match fields.text("kind")? {
        None => None,
        Some("time-lock") => Some(false),
        Some("htlc") => Some(true),
        Some(_) => {
            return Err(ApiError::invalid("bad_flag", Some(&fields.path_of("kind"))));
        }
    };
    match fields.text("state")? {
        None | Some("open") => {}
        Some(_) => {
            return Err(ApiError::invalid(
                "bad_flag",
                Some(&fields.path_of("state")),
            ));
        }
    }
    at_one_tip(context, || async {
        let (offset, limit) = paging.bounds();
        let page = context
            .state
            .account_locks(LockQuery {
                address,
                role,
                htlc,
                offset,
                limit,
            })
            .await?;
        let assets: Vec<AssetId> = page.rows.iter().map(|(_, lock)| lock.asset).collect();
        let facts = Facts::for_assets(context, assets, true).await?;
        let clock = LockClock::read(context).await?;
        let rows = page
            .rows
            .iter()
            .map(|(role, lock)| summary(context, *role, lock, &facts, &clock, true))
            .collect::<Result<Vec<_>, _>>()?;
        let mut answer = response::stamp(context)?;
        paging.finish(&mut answer, rows.len(), page.total);
        answer.insert("locks".into(), Value::Array(rows));
        Ok(Reply::ok(answer))
    })
    .await
}

/// The `locks` member of `/account/details`: the first locks of each role and the counts.
pub async fn details_member(
    context: &ApiContext,
    address: Address,
    clock: &LockClock,
) -> Result<Value, ApiError> {
    let read = |role| async move {
        context
            .state
            .account_locks(LockQuery {
                address,
                role: Some(role),
                htlc: None,
                offset: 0,
                limit: DETAILS_LOCKS_MAX,
            })
            .await
    };
    let as_recipient = read(LockRole::Recipient).await?;
    let as_sender = read(LockRole::Sender).await?;
    let assets: Vec<AssetId> = as_recipient
        .rows
        .iter()
        .chain(as_sender.rows.iter())
        .map(|(_, lock)| lock.asset)
        .collect();
    let facts = Facts::for_assets(context, assets, true).await?;
    let list = |page: &LockPage, role| {
        page.rows
            .iter()
            .map(|(_, lock)| summary(context, role, lock, &facts, clock, false))
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(json!({
        "as_recipient": list(&as_recipient, LockRole::Recipient)?,
        "as_sender": list(&as_sender, LockRole::Sender)?,
        "recipient_count": as_recipient.total,
        "sender_count": as_sender.total,
    }))
}

/// Every open lock of `address` in `role`: a first page, which also says how many there are, and
/// then the rest in one read. A page read from the state view makes it read every row before the
/// page again, so reading the rest page by page would cost the square of the number of locks;
/// reading it at once costs that number. A lock opened meanwhile adds a read of the few that
/// came, never a re-read of the others.
async fn all_locks(
    context: &ApiContext,
    address: Address,
    role: LockRole,
) -> Result<Vec<LockRecord>, ApiError> {
    let mut found = Vec::new();
    let mut offset = 0;
    let mut limit = SCAN_PAGE;
    loop {
        let page = context
            .state
            .account_locks(LockQuery {
                address,
                role: Some(role),
                htlc: None,
                offset,
                limit,
            })
            .await?;
        let got = page.rows.len();
        found.extend(page.rows.into_iter().map(|(_, lock)| lock));
        offset += got;
        if got == 0 || offset >= page.total {
            return Ok(found);
        }
        limit = (page.total - offset).max(SCAN_PAGE);
    }
}

/// The two entries `/account/all-balances` adds after `spendable`: `locked_as_sender` and
/// `locked_as_recipient`, each one `Amount` per asset ordered by asset id; an entry with no amount
/// is not written.
pub async fn balance_entries(
    context: &ApiContext,
    address: Address,
    clock: &LockClock,
) -> Result<Vec<Value>, ApiError> {
    let sender = all_locks(context, address, LockRole::Sender).await?;
    let recipient = all_locks(context, address, LockRole::Recipient).await?;
    let assets: Vec<AssetId> = sender
        .iter()
        .chain(recipient.iter())
        .map(|lock| lock.asset)
        .collect();
    let facts = Facts::for_assets(context, assets, true).await?;
    let sum = |locks: &[LockRecord], only_claimable: bool| -> Result<Vec<Value>, ApiError> {
        let mut totals: BTreeMap<AssetId, u128> = BTreeMap::new();
        for lock in locks {
            if only_claimable && !clock.claimable_now(lock) {
                continue;
            }
            let slot = totals.entry(lock.asset).or_default();
            *slot = slot
                .checked_add(lock.amount)
                .ok_or_else(ApiError::internal)?;
        }
        totals
            .iter()
            .map(|(asset, units)| amount_of(&facts, *units, asset))
            .collect()
    };
    let mut entries = Vec::new();
    let held = sum(&sender, false)?;
    if !held.is_empty() {
        entries
            .push(json!({ "balance_type": "locked_as_sender", "balances": held, "metadata": {} }));
    }
    let payable = sum(&recipient, false)?;
    if !payable.is_empty() {
        entries.push(json!({
            "balance_type": "locked_as_recipient",
            "balances": payable,
            "metadata": { "claimable_now": sum(&recipient, true)? },
        }));
    }
    Ok(entries)
}
