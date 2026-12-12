//! What the state routes share: a read of one height, the stamp, the validator that a request
//! names and the text of the records they show.
//!
//! Written by group A of the API.

use std::future::Future;

use heartwood_primitives::{Address, AnyPublicKey, KeyId, Name};
use heartwood_state::validators::{KeyRecord, ValidatorRecord, ValidatorSet, ValidatorStatus};
use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::errors::{ApiCode, ApiError};
use crate::request::Fields;
use crate::response::Answer;
use crate::text;

/// How many times a read is repeated when the tip moved while it was made.
const ATTEMPTS: usize = 3;

/// Make the read `read` of the state at one height. The state views answer for the tip of the
/// moment of each call (see [`crate::views`]), so a read that spans several calls could mix two
/// heights if a block were committed between them. The tip is read before and after; when it
/// moved, the read is made again, and when it keeps moving the answer is `unavailable` (the
/// request may be repeated).
pub async fn at_one_tip<F, Fut>(context: &ApiContext, read: F) -> Answer
where
    F: Fn() -> Fut,
    Fut: Future<Output = Answer>,
{
    consistent(|| Ok(context.chain.tip()), |_| read()).await
}

/// Retry when the stamp used to render a response moved during its data lookup.
/// With enforced finality the tip and finalized height come from a single reading.
pub(super) async fn consistent<T: Copy + PartialEq, F: Future<Output = Answer>>(
    stamp: impl Fn() -> Result<T, ApiError>,
    read: impl Fn(T) -> F,
) -> Answer {
    for _ in 0..ATTEMPTS {
        let before = stamp()?;
        let answer = read(before).await;
        if stamp()? == before {
            return answer;
        }
    }
    Err(ApiError::unavailable())
}

/// The text of a validator status.
pub fn status_text(status: ValidatorStatus) -> &'static str {
    match status {
        ValidatorStatus::Active => "active",
        ValidatorStatus::ResignedTemporarily => "resigned_temporary",
        ValidatorStatus::ResignedPermanently => "resigned_permanent",
    }
}

/// The text of a key id.
pub fn key_id_text(id: &KeyId) -> String {
    text::hex_text(&id.0)
}

/// The text of a public key.
pub fn public_key_text(key: &AnyPublicKey) -> String {
    text::hex_text(key.as_bytes())
}

/// A key record as `{ key_id, since_height }`, with `public_key` when `include_keys` is set.
pub fn key_object(record: &KeyRecord, include_keys: bool) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("key_id".into(), Value::from(key_id_text(&record.key_id())));
    object.insert("since_height".into(), Value::from(record.since));
    if include_keys {
        object.insert(
            "public_key".into(),
            Value::from(public_key_text(&record.key)),
        );
    }
    object
}

/// A `ValidatorIdentifier`: a name or an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorKey {
    /// The validator's name.
    Name(Name),
    /// The validator's account address.
    Address(Address),
}

impl ValidatorKey {
    /// The identifier in `validator_identifier`: exactly one of `name` and `address`. Neither is
    /// `missing_field`, both is `unknown_field` for the second key of the object.
    pub fn read(context: &ApiContext, fields: &Fields) -> Result<ValidatorKey, ApiError> {
        let identifier = fields.req_object("validator_identifier", &["name", "address"], &[])?;
        let given: Vec<&str> = identifier.keys().collect();
        match given.as_slice() {
            [] => Err(identifier.missing("name")),
            [_, second, ..] => Err(ApiError::invalid(
                "unknown_field",
                Some(&identifier.path_of(second)),
            )),
            ["name"] => text::parse_name(identifier.req_text("name")?, &identifier.path_of("name"))
                .map(ValidatorKey::Name),
            _ => text::parse_address(
                identifier.req_text("address")?,
                context.network.hrp,
                &identifier.path_of("address"),
            )
            .map(ValidatorKey::Address),
        }
    }

    /// The registered validator this identifier names, or `validator_not_found`.
    pub fn find(&self, context: &ApiContext) -> Result<ValidatorRecord, ApiError> {
        self.find_in(&context.chain.validators())
    }

    /// [`ValidatorKey::find`] among `validators`.
    pub fn find_in(&self, validators: &ValidatorSet) -> Result<ValidatorRecord, ApiError> {
        match self {
            ValidatorKey::Name(name) => validators.iter().find(|record| record.name == *name),
            ValidatorKey::Address(address) => validators.get(address),
        }
        .cloned()
        .ok_or_else(|| ApiError::new(ApiCode::ValidatorNotFound))
    }
}

/// `{ "round", "rank", "seated", "vote_weight", "voters" }` of `record` in `ranking`; a validator
/// the snapshot did not rank has no `rank`, is not seated and has no weight.
pub fn ranking_object(
    ranking: &crate::views::Ranking,
    record: &ValidatorRecord,
) -> Map<String, Value> {
    let entry = ranking
        .entries
        .iter()
        .find(|entry| entry.name == record.name);
    let mut object = Map::new();
    object.insert("round".into(), Value::from(ranking.round));
    if let Some(rank) = entry.and_then(|entry| entry.rank) {
        object.insert("rank".into(), Value::from(rank));
    }
    object.insert(
        "seated".into(),
        Value::from(entry.is_some_and(|entry| entry.seated)),
    );
    let weight = entry.map_or(0, |entry| entry.vote_weight);
    object.insert("vote_weight".into(), Value::from(text::amount_text(weight)));
    object.insert(
        "voters".into(),
        Value::from(entry.map_or(0, |entry| entry.voters)),
    );
    object
}

/// The `{ "name", "status" }` of an account that is or was a validator.
pub fn validator_summary(record: &ValidatorRecord) -> Value {
    json!({ "name": record.name.as_str(), "status": status_text(record.status) })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use heartwood_crypto::blocks::BlockId;
    use heartwood_database::StoredBlock;
    use heartwood_state::machine::Tip;
    use heartwood_state::round_state::RoundState;
    use heartwood_state::validators::ValidatorSet;

    use super::*;
    use crate::response::Reply;
    use crate::testkit;
    use crate::views::{BoxFuture, ChainView, Read};

    /// A chain whose tip moves at each of its first `moves` reads and then stands still.
    struct MovingChain {
        reads: AtomicU32,
        moves: u32,
    }

    impl ChainView for MovingChain {
        fn tip(&self) -> Tip {
            let read = self.reads.fetch_add(1, Ordering::SeqCst);
            Tip {
                height: 1 + read.min(self.moves),
                id: BlockId::from_bytes([7; 32]),
                timestamp: 0,
            }
        }
        fn round(&self) -> RoundState {
            RoundState::new()
        }
        fn validators(&self) -> Arc<ValidatorSet> {
            Arc::new(ValidatorSet::default())
        }
        fn block_at(&self, _height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
            Box::pin(async { Ok(None) })
        }
        fn block_by_id(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
            Box::pin(async { Ok(None) })
        }
    }

    fn context_over(chain: MovingChain) -> ApiContext {
        let base = testkit::context();
        ApiContext {
            config: base.config.clone(),
            network: Arc::clone(&base.network),
            milestones: Arc::clone(&base.milestones),
            software_version: base.software_version.clone(),
            chain: Arc::new(chain),
            state: Arc::clone(&base.state),
            pool: Arc::clone(&base.pool),
            submitter: Arc::clone(&base.submitter),
            peers: Arc::clone(&base.peers),
            clock: Arc::clone(&base.clock),
        }
    }

    #[tokio::test]
    async fn a_read_over_a_tip_that_stands_still_is_made_once() {
        let context = context_over(MovingChain {
            reads: AtomicU32::new(0),
            moves: 0,
        });
        let made = AtomicU32::new(0);
        let answer = at_one_tip(&context, || async {
            made.fetch_add(1, Ordering::SeqCst);
            Ok(Reply::ok(Map::new()))
        })
        .await;
        assert!(answer.is_ok());
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_read_is_made_again_when_the_tip_moved_and_kept_once_it_settles() {
        // The tip moves between the first read and the check, then settles.
        let context = context_over(MovingChain {
            reads: AtomicU32::new(0),
            moves: 1,
        });
        let made = AtomicU32::new(0);
        let answer = at_one_tip(&context, || async {
            made.fetch_add(1, Ordering::SeqCst);
            Ok(Reply::ok(Map::new()))
        })
        .await;
        assert!(answer.is_ok());
        assert_eq!(made.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_tip_that_keeps_moving_is_unavailable() {
        let context = context_over(MovingChain {
            reads: AtomicU32::new(0),
            moves: u32::MAX,
        });
        let answer = at_one_tip(&context, || async { Ok(Reply::ok(Map::new())) }).await;
        let error = answer.expect_err("a refusal");
        assert_eq!(error.status(), 503);
        assert_eq!(error.body()["code"], 6001);
    }
}
