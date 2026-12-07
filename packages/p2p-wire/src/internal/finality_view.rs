//! The finality view a relay gives its forger: the codec of the bodies of the finality view route.
//!
//! Before it fills the finality fields of a header and checks the candidate against its signing
//! record, the forger needs five facts about the relay's chain and, for each validator it forges
//! for, the height of that validator's latest block on it and its withheld bound
//! (`docs/finality.md` section 9.3). The round's answer ([`CurrentRound`](super::CurrentRound)) has
//! stored vectors that stay as they are, so the view is a route of its own. This module is its two
//! bodies and their limits; the route's registration, its handler on the relay and its client on
//! the forger are in the crates that use it.
//!
//! | Body | JSON |
//! |---|---|
//! | [`FinalityViewRequest`] | `{"validators":[<account>, ...]}`, at most [`MAX_VIEW_VALIDATORS`], all distinct |
//! | [`FinalityView`] | `{"tipHeight":n,"tipId":<id>,"expectedMaxHeightPrevoted":n,"finalizedHeight":n,"ownLatest":[{"validator":<account>,"height":n[,"withheldUntilRound":n]}, ...][,"setSequence":n]}` |
//!
//! An account and an id are 64 lowercase hexadecimal digits. `ownLatest` has one entry for each
//! account asked, in the order asked: the members of the `getOwnLatest` answer (0 for a validator
//! with no block on the chain) and `withheldUntilRound`, the validator's withheld bound: the
//! rewards of its blocks whose round is below it are withheld. `setSequence` is the set sequence of
//! the round of the block after the tip, which that block's validator-set hash carries. The two are
//! written only when they are not 0, a reader takes an absent one as 0 and refuses one written as
//! 0, so the writer gives each view one text (the reader parses JSON and takes the members in any
//! order and spacing), and on a network that does not enforce finality (where both are 0) the text
//! is the one the view had before they existed. Each body has exactly its members and no others,
//! and its text is at most [`finality_view_request_limit`] or [`finality_view_reply_limit`] bytes
//! before it is parsed. The codec reads and writes the facts; whether they are consistent with the
//! round's tip and with the signing record is the forger's rule, not the codec's.

use std::collections::HashSet;

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{Address, hex};
use serde_json::{Map, Value, json};
use thiserror::Error;

use super::{OwnLatest, account, field, integer, object, parse};
use crate::errors::InternalBodyError;
pub use crate::limits::{
    MAX_VIEW_VALIDATORS, finality_view_reply_limit, finality_view_request_limit,
};

#[cfg(test)]
mod tests;

/// A finality view or its request that cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FinalityViewError {
    /// More than [`MAX_VIEW_VALIDATORS`] accounts.
    #[error("a finality view holds at most {MAX_VIEW_VALIDATORS} validators, not {count}")]
    TooMany {
        /// The number of accounts given.
        count: usize,
    },
    /// An account appears twice.
    #[error("an account appears twice in a finality view")]
    Duplicate,
}

/// The validators whose latest block the forger asks for with the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityViewRequest {
    validators: Vec<Address>,
}

impl FinalityViewRequest {
    /// A request for `validators`: at most [`MAX_VIEW_VALIDATORS`], all distinct. An empty list
    /// asks for the view without any latest block.
    pub fn new(validators: Vec<Address>) -> Result<FinalityViewRequest, FinalityViewError> {
        distinct(validators.iter().map(|validator| *validator.as_bytes()))?;
        Ok(FinalityViewRequest { validators })
    }

    /// The accounts asked for, in the order asked.
    pub fn validators(&self) -> &[Address] {
        &self.validators
    }
}

/// One entry of `ownLatest`: a validator's latest block on the relay's current chain, as the
/// `getOwnLatest` answer gives it, and the validator's withheld bound (`docs/finality.md` section
/// 9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewEntry {
    /// The validator's account.
    pub validator: Address,
    /// The height of its latest block on the chain; 0 when it has none.
    pub height: u32,
    /// Its withheld bound: the rewards of its blocks whose round is below it are withheld; 0 when
    /// none are.
    pub withheld_until_round: u32,
}

impl From<OwnLatest> for ViewEntry {
    /// The entry of a validator whose rewards are not withheld.
    fn from(latest: OwnLatest) -> ViewEntry {
        ViewEntry {
            validator: latest.validator,
            height: latest.height,
            withheld_until_round: 0,
        }
    }
}

/// What a relay knows of finality on its current chain, for the forger that fills a header from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalityView {
    tip_height: u32,
    tip_id: BlockId,
    expected_max_height_prevoted: u32,
    finalized_height: u32,
    set_sequence: u32,
    own_latest: Vec<ViewEntry>,
}

impl FinalityView {
    /// A view at the tip `tip_height` with id `tip_id`, of a set sequence 0 and with no rewards
    /// withheld: the view of a network that does not enforce finality. `own_latest` has at most
    /// [`MAX_VIEW_VALIDATORS`] entries, for distinct validators.
    pub fn new(
        tip_height: u32,
        tip_id: BlockId,
        expected_max_height_prevoted: u32,
        finalized_height: u32,
        own_latest: Vec<OwnLatest>,
    ) -> Result<FinalityView, FinalityViewError> {
        let entries = own_latest.into_iter().map(ViewEntry::from).collect();
        FinalityView::with_entries(
            tip_height,
            tip_id,
            expected_max_height_prevoted,
            finalized_height,
            0,
            entries,
        )
    }

    /// A view at the tip `tip_height` with id `tip_id`, with the set sequence of the round of the
    /// block after the tip and the entries `own_latest`: at most [`MAX_VIEW_VALIDATORS`], for
    /// distinct validators.
    pub fn with_entries(
        tip_height: u32,
        tip_id: BlockId,
        expected_max_height_prevoted: u32,
        finalized_height: u32,
        set_sequence: u32,
        own_latest: Vec<ViewEntry>,
    ) -> Result<FinalityView, FinalityViewError> {
        distinct(own_latest.iter().map(|entry| *entry.validator.as_bytes()))?;
        Ok(FinalityView {
            tip_height,
            tip_id,
            expected_max_height_prevoted,
            finalized_height,
            set_sequence,
            own_latest,
        })
    }

    /// The height of the relay's tip; the forger compares it with the round's tip.
    pub fn tip_height(&self) -> u32 {
        self.tip_height
    }

    /// The id of the relay's tip.
    pub fn tip_id(&self) -> BlockId {
        self.tip_id
    }

    /// The expected `maxHeightPrevoted` of the next header, on the chain of the tip.
    pub fn expected_max_height_prevoted(&self) -> u32 {
        self.expected_max_height_prevoted
    }

    /// The finalized height on the chain of the tip.
    pub fn finalized_height(&self) -> u32 {
        self.finalized_height
    }

    /// The set sequence of the round of the block after the tip, which its validator-set hash
    /// carries: 0 on a network that does not enforce finality.
    pub fn set_sequence(&self) -> u32 {
        self.set_sequence
    }

    /// The entry of each validator asked for, in the order asked.
    pub fn own_latest(&self) -> &[ViewEntry] {
        &self.own_latest
    }

    fn entry_of(&self, validator: &Address) -> Option<&ViewEntry> {
        (self.own_latest.iter()).find(|entry| entry.validator == *validator)
    }

    /// The height of `validator`'s latest block, if the view has it.
    pub fn own_latest_of(&self, validator: &Address) -> Option<u32> {
        self.entry_of(validator).map(|entry| entry.height)
    }

    /// `validator`'s withheld bound (the rewards of its blocks whose round is below it are
    /// withheld; 0 when none are), if the view has it.
    pub fn withheld_until_round_of(&self, validator: &Address) -> Option<u32> {
        self.entry_of(validator)
            .map(|entry| entry.withheld_until_round)
    }

    /// Whether `own_latest` answers `request`: the same accounts in the same order.
    pub fn answers(&self, request: &FinalityViewRequest) -> bool {
        self.own_latest.len() == request.validators.len()
            && (self.own_latest.iter())
                .zip(&request.validators)
                .all(|(entry, asked)| entry.validator == *asked)
    }
}

/// Refuses more than [`MAX_VIEW_VALIDATORS`] accounts, or one twice.
fn distinct(accounts: impl ExactSizeIterator<Item = [u8; 32]>) -> Result<(), FinalityViewError> {
    let count = accounts.len();
    if count > MAX_VIEW_VALIDATORS {
        return Err(FinalityViewError::TooMany { count });
    }
    let mut seen = HashSet::with_capacity(count);
    match accounts.into_iter().all(|bytes| seen.insert(bytes)) {
        true => Ok(()),
        false => Err(FinalityViewError::Duplicate),
    }
}

/// The bytes of a request: compact JSON, accounts in lowercase hexadecimal.
pub fn encode_request(request: &FinalityViewRequest) -> Vec<u8> {
    let validators: Vec<String> = (request.validators.iter())
        .map(|validator| hex::encode(validator.as_bytes()))
        .collect();
    heartwood_crypto::utils::js::stringify(&json!({ "validators": validators }), 0).into_bytes()
}

/// The request in `bytes`.
pub fn decode_request(bytes: &[u8]) -> Result<FinalityViewRequest, InternalBodyError> {
    within(
        bytes,
        finality_view_request_limit(MAX_VIEW_VALIDATORS),
        "validators",
    )?;
    let value = parse(bytes)?;
    let asked = members(&value, &["validators"], &[], "validators")?;
    let validators = list(asked.get("validators"), "validators")?
        .iter()
        .map(|item| account(Some(item), "validators"))
        .collect::<Result<Vec<_>, _>>()?;
    FinalityViewRequest::new(validators).map_err(|_| field("validators"))
}

/// The bytes of a view: compact JSON, in the order of the table above, `setSequence` and each
/// `withheldUntilRound` only when they are not 0.
pub fn encode_view(view: &FinalityView) -> Vec<u8> {
    let own_latest: Vec<Value> = (view.own_latest.iter())
        .map(|entry| {
            let mut item = json!({ "validator": hex::encode(entry.validator.as_bytes()), "height": entry.height });
            unless_zero(&mut item, "withheldUntilRound", entry.withheld_until_round);
            item
        })
        .collect();
    let mut body = json!({
        "tipHeight": view.tip_height,
        "tipId": hex::encode(view.tip_id.as_bytes()),
        "expectedMaxHeightPrevoted": view.expected_max_height_prevoted,
        "finalizedHeight": view.finalized_height,
        "ownLatest": own_latest,
    });
    unless_zero(&mut body, "setSequence", view.set_sequence);
    heartwood_crypto::utils::js::stringify(&body, 0).into_bytes()
}

/// Adds the member `name` with `value` at the end of the object `body`, unless `value` is 0.
fn unless_zero(body: &mut Value, name: &str, value: u32) {
    if let (Some(members), true) = (body.as_object_mut(), value != 0) {
        members.insert(name.to_owned(), value.into());
    }
}

/// The view in `bytes`.
pub fn decode_view(bytes: &[u8]) -> Result<FinalityView, InternalBodyError> {
    within(
        bytes,
        finality_view_reply_limit(MAX_VIEW_VALIDATORS),
        "finalityView",
    )?;
    let value = parse(bytes)?;
    let view = members(
        &value,
        &[
            "tipHeight",
            "tipId",
            "expectedMaxHeightPrevoted",
            "finalizedHeight",
            "ownLatest",
        ],
        &["setSequence"],
        "finalityView",
    )?;
    let own_latest = list(view.get("ownLatest"), "ownLatest")?
        .iter()
        .map(latest)
        .collect::<Result<Vec<_>, _>>()?;
    FinalityView::with_entries(
        integer(view.get("tipHeight"), "tipHeight")?,
        BlockId::from_bytes(*account(view.get("tipId"), "tipId")?.as_bytes()),
        integer(
            view.get("expectedMaxHeightPrevoted"),
            "expectedMaxHeightPrevoted",
        )?,
        integer(view.get("finalizedHeight"), "finalizedHeight")?,
        not_zero(view.get("setSequence"), "setSequence")?,
        own_latest,
    )
    .map_err(|_| field("ownLatest"))
}

/// One entry of `ownLatest`: the members of the `getOwnLatest` answer and, when it is not 0,
/// `withheldUntilRound`.
fn latest(item: &Value) -> Result<ViewEntry, InternalBodyError> {
    let entry = members(
        item,
        &["validator", "height"],
        &["withheldUntilRound"],
        "ownLatest",
    )?;
    Ok(ViewEntry {
        validator: account(entry.get("validator"), "ownLatest.validator")?,
        height: integer(entry.get("height"), "ownLatest.height")?,
        withheld_until_round: not_zero(
            entry.get("withheldUntilRound"),
            "ownLatest.withheldUntilRound",
        )?,
    })
}

/// A member written only when it is not 0: 0 when absent, its value when it is above 0, and
/// refused when it is written as 0 (the writer gives a view one text; the reader takes any JSON
/// spelling of it).
fn not_zero(value: Option<&Value>, path: &str) -> Result<u32, InternalBodyError> {
    match value {
        None => Ok(0),
        Some(_) => integer(value, path).and_then(|number: u32| match number {
            0 => Err(field(path)),
            _ => Ok(number),
        }),
    }
}

/// The text is within `limit` bytes.
fn within(bytes: &[u8], limit: usize, path: &str) -> Result<(), InternalBodyError> {
    match bytes.len() <= limit {
        true => Ok(()),
        false => Err(field(path)),
    }
}

/// The object `value` with every member of `required`, and no member that is neither there nor
/// in `optional`.
fn members<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
    path: &str,
) -> Result<&'a Map<String, Value>, InternalBodyError> {
    let members = object(Some(value), path)?;
    let known =
        |name: &String| required.contains(&name.as_str()) || optional.contains(&name.as_str());
    let complete = required.iter().all(|name| members.contains_key(*name));
    match complete && members.keys().all(known) {
        true => Ok(members),
        false => Err(field(path)),
    }
}

/// The items of a JSON array.
fn list<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a [Value], InternalBodyError> {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| field(path))
}
