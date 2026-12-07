//! The JSON bodies of the internal routes: what a forger and its relay exchange.
//!
//! The reference's internal codecs are `JSON.stringify` of the object a controller returns and
//! `JSON.parse` of the bytes, read as UTF-8 text. Each body here is typed with the reference's
//! field names, JSON types and key order for every field its forger reads; the other fields are
//! written as the reference writes them where that is cheap. [`encode`] writes a body's bytes and
//! [`decode`] reads them, refusing a body whose used fields are missing or of another type, where
//! the reference's forger fails later with a `TypeError` or computes with the odd value. A field
//! the forger does not use is read when it has its type and left empty otherwise.
//!
//! | Route | Request | Response |
//! |---|---|---|
//! | `getCurrentRound` | `{}` | [`CurrentRound`] |
//! | `getSlotNumber` | [`SlotNumberRequest`] | [`SlotNumber`] |
//! | `getNetworkState` | [`NetworkStateRequest`] | [`NetworkState`] |
//! | `syncBlockchain` | `{}` | `true` |
//! | `emitEvent` | [`EmitEvent`] | `true` |
//! | `getAttestationRequest` (Heartwood only) | `{}` | [`AttestationRequest`] |
//! | `postAttestation` (Heartwood only) | [`AttestationPost`] | `true` |
//! | `getOwnLatest` (Heartwood only) | [`OwnLatestRequest`] | [`OwnLatest`] |
//! | `getFinalityView` (Heartwood only) | [`finality_view::FinalityViewRequest`] | [`finality_view::FinalityView`] |
//!
//! [`QuorumDetails`] carries the counts of the reference's forging quorum and its arithmetic:
//! [`QuorumDetails::quorum`] and [`QuorumDetails::can_forge`]; [`NetworkState`] adds the
//! reference's test status, which always forges.
//!
//! The names of the fields of these records (`allDelegates`, `delegates`, `delegate`) are the
//! records' own, on the wire and in the stored vector records; they are kept, and so is every
//! byte of a record. The Rust names and the comments use the validator words.
//!
//! Every body is untrusted input on the side that reads it: decoding never panics, and a number
//! out of its type's range is refused.

use heartwood_crypto::utils::js;
use heartwood_primitives::{Address, Hrp, KeyId, hex};
use serde_json::{Map, Value, json};

use crate::errors::InternalBodyError;
use crate::routes::RouteId;

pub mod finality_view;

#[cfg(test)]
mod tests;

/// A body of an internal route, written and read as the reference's `JSON.stringify` and
/// `JSON.parse` of its object.
pub trait InternalBody: Sized {
    /// The route whose request or response this body is.
    const ROUTE: RouteId;

    /// The body as the reference's object, keys in its order and numbers in its forms.
    fn to_json(&self) -> Value;

    /// The body read from a parsed value, as the reference's reader uses its fields.
    fn from_json(value: &Value) -> Result<Self, InternalBodyError>;
}

/// The bytes of `body`: `JSON.stringify` of the reference's object.
pub fn encode<T: InternalBody>(body: &T) -> Vec<u8> {
    js::stringify(&body.to_json(), 0).into_bytes()
}

/// The body in `bytes`: `JSON.parse`, then [`InternalBody::from_json`].
pub fn decode<T: InternalBody>(bytes: &[u8]) -> Result<T, InternalBodyError> {
    T::from_json(&parse(bytes)?)
}

/// `JSON.parse` of the bytes read as UTF-8 text, a malformed sequence read as U+FFFD as Node's
/// `toString` reads it: the value of a body the reader then ignores, such as `true`.
pub fn parse(bytes: &[u8]) -> Result<Value, InternalBodyError> {
    serde_json::from_str(&String::from_utf8_lossy(bytes))
        .map_err(|error| InternalBodyError::NotJson(error.to_string()))
}

/// The `getOwnLatest` request: the validator whose latest block is asked for, as the 64 lowercase
/// hexadecimal digits of its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnLatestRequest {
    /// The validator's account.
    pub validator: Address,
}

/// One validator's latest block on the relay's current chain: the height `ownLatest` that the
/// forger's `prev` takes the higher of beside its record. The `getOwnLatest` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnLatest {
    /// The validator's account.
    pub validator: Address,
    /// The height of its latest block on the chain; 0 when it has none.
    pub height: u32,
}

/// The answer to `getCurrentRound`, fields in the reference's order.
#[derive(Debug, Clone, PartialEq)]
pub struct CurrentRound {
    /// Every registered validator (`allByUsername`), each as its wallet data and the `delegate`
    /// attribute.
    pub all_validators: Vec<ValidatorWallet>,
    /// The forging status of the relay's slot (the forger never reads it).
    pub can_forge: bool,
    /// The round of tip + 1.
    pub current: u64,
    /// The validator at the current forger index, if the round has one there.
    pub current_forger: Option<ValidatorWallet>,
    /// The round's active validators, in forging order (`getActiveDelegates`).
    pub validators: Vec<ValidatorWallet>,
    /// The tip's block data.
    pub last_block: LastBlockData,
    /// The validator at the next forger index, if the round has one there.
    pub next_forger: Option<ValidatorWallet>,
    /// The reward of a block by the current forger, as decimal text.
    pub reward: String,
    /// The block timestamp of the current slot, in seconds after the epoch (negative before it).
    pub timestamp: i64,
}

/// A validator's wallet as the round lists it, `{...wallet.getData(), delegate}`: its fields as the
/// relay writes them, and the two the forger reads.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatorWallet {
    /// The wallet's public key, in hex (`publicKey`).
    pub public_key: String,
    /// The validator's username (`delegate.username`).
    pub name: String,
    /// Every field in the relay's order, `publicKey` and `delegate` included: what is written.
    pub fields: Map<String, Value>,
}

/// The name of the wallet field that holds a validator's address, as text: the field
/// the reference's wallet data has, which a version 1 block's producer is named by.
pub const WALLET_ADDRESS: &str = "address";

/// The name of the wallet field that holds the id of the consensus key a validator has in force in
/// the answered round, as 64 lowercase hexadecimal digits. It is Heartwood's own: absent while
/// the validator has registered no consensus key that is in force.
pub const WALLET_CONSENSUS_KEY_ID: &str = "consensusKeyId";

impl ValidatorWallet {
    /// The wallet of `fields`, which must hold `publicKey` and `delegate.username` as texts.
    pub fn new(fields: Map<String, Value>) -> Result<ValidatorWallet, InternalBodyError> {
        let name = fields
            // The name of the internal record's field, kept.
            .get("delegate")
            .and_then(|validator| validator.get("username"));
        Ok(ValidatorWallet {
            public_key: string(fields.get("publicKey"), "publicKey")?,
            // The name of the internal record's field, kept.
            name: string(name, "delegate.username")?,
            fields,
        })
    }

    /// A validator's wallet as the relay writes it from what a round answer needs: the public key
    /// (hex), the username, the address and, when the validator has one in force, the id of its
    /// consensus key. The seam between the relay, which writes the answer, and the forger, which
    /// reads it: tests of either side build the other's answer with this.
    pub fn of_validator(
        public_key: &str,
        name: &str,
        address: &Address,
        hrp: Hrp,
        enacted: Option<&KeyId>,
    ) -> ValidatorWallet {
        let mut fields = Map::new();
        fields.insert(WALLET_ADDRESS.to_owned(), address.to_text(hrp).into());
        fields.insert("publicKey".to_owned(), public_key.into());
        if let Some(id) = enacted {
            fields.insert(
                WALLET_CONSENSUS_KEY_ID.to_owned(),
                hex::encode(&id.0).into(),
            );
        }
        // The name of the internal record's field, kept.
        fields.insert("delegate".to_owned(), json!({ "username": name }));
        ValidatorWallet {
            public_key: public_key.to_owned(),
            name: name.to_owned(),
            fields,
        }
    }

    /// The validator's address, as the relay writes it (`address`): how a version 1 block names its
    /// producer and how the forger matches a slot to a key it holds.
    pub fn address(&self, hrp: Hrp) -> Result<Address, InternalBodyError> {
        let text = string(self.fields.get(WALLET_ADDRESS), WALLET_ADDRESS)?;
        Address::parse(&text, hrp).map_err(|_| field(WALLET_ADDRESS))
    }

    /// The id of the consensus key the validator has in force in the answered round
    /// (`consensusKeyId`), `None` while it has registered none: the forger signs only with the
    /// seed whose key id this names, and refuses a key that is not yet enacted.
    pub fn enacted_consensus_key_id(&self) -> Result<Option<KeyId>, InternalBodyError> {
        match self.fields.get(WALLET_CONSENSUS_KEY_ID) {
            None => Ok(None),
            Some(value) => {
                let text = string(Some(value), WALLET_CONSENSUS_KEY_ID)?;
                // One form: lowercase digits.
                if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
                    return Err(field(WALLET_CONSENSUS_KEY_ID));
                }
                hex::decode_array(&text)
                    .map(|bytes| Some(KeyId(bytes)))
                    .map_err(|_| field(WALLET_CONSENSUS_KEY_ID))
            }
        }
    }
}

/// The tip's block data, as `lastBlock.data` writes it: its fields as the relay writes them
/// (amounts as decimal text), and the height, which the forger reads.
#[derive(Debug, Clone, PartialEq)]
pub struct LastBlockData {
    /// The height.
    pub height: u32,
    /// Every field in the relay's order, `height` included: what is written.
    pub fields: Map<String, Value>,
}

impl LastBlockData {
    /// The block data of `fields`, which must hold the height.
    pub fn new(fields: Map<String, Value>) -> Result<LastBlockData, InternalBodyError> {
        let height = integer(fields.get("height"), "lastBlock.height")?;
        Ok(LastBlockData { height, fields })
    }
}

/// The `getSlotNumber` request: the slot of `timestamp`, or of the relay's now when absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotNumberRequest {
    /// Seconds after the epoch.
    pub timestamp: Option<i64>,
}

/// The `getSlotNumber` answer: a slot number, a bare JSON number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotNumber(pub i64);

/// The `getNetworkState` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkStateRequest {
    /// Whether the relay logs the state it computes (the forger's first attempt of a slot).
    pub log: bool,
}

/// The status of a network state, the reference's numeric enum; unknown by default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NetworkStateStatus {
    /// 0: the state was computed from the peers.
    Default = 0,
    /// 1: fewer active validators across the peers than the minimum validator reach.
    BelowMinimumValidators = 1,
    /// 2: the reference's test environment (never produced by Heartwood); it always forges.
    Test = 2,
    /// 3: the relay started with `--networkStart` and has not ended its cold start.
    ColdStart = 3,
    /// 4: no state: the forger's reading of an answer without a status.
    #[default]
    Unknown = 4,
}

/// The answer to `getNetworkState`, as `NetworkState.parse` reads it on the forger's side.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NetworkState {
    /// The status.
    pub status: NetworkStateStatus,
    /// The relay's tip height.
    pub node_height: Option<u32>,
    /// The relay's tip id.
    pub last_block_id: Option<String>,
    /// The tip's generator, by username (the reference's `lastBlock.data.username`).
    pub last_generator: Option<String>,
    /// The tip's slot.
    pub last_slot_number: Option<i64>,
    /// The quorum's counts.
    pub quorum_details: QuorumDetails,
}

impl NetworkState {
    /// The forger's reading of an answer without a status: status unknown, nothing else.
    pub fn unknown() -> NetworkState {
        NetworkState::default()
    }

    /// The reference's `getQuorum`: 1 with the test status, else [`QuorumDetails::quorum`].
    pub fn quorum(&self) -> f64 {
        match self.status {
            NetworkStateStatus::Test => 1.0,
            _ => self.quorum_details.quorum(),
        }
    }

    /// The reference's `canForge`: always with the test status, else
    /// [`QuorumDetails::can_forge`].
    pub fn can_forge(&self, active_validators: u32) -> bool {
        self.status == NetworkStateStatus::Test || self.quorum_details.can_forge(active_validators)
    }
}

/// The counts of the forging quorum, each peer counted once per active validator it carries.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuorumDetails {
    /// Validators on peers at the relay's height and not forked.
    pub has_quorum: u32,
    /// Validators on peers at another height, or forked.
    pub no_quorum: u32,
    /// Validators on peers above the relay's height.
    pub over_height: u32,
    /// The headers of the peers above the relay's height, by peer IP, as the reference keys them.
    pub over_height_block_headers: Map<String, Value>,
    /// Validators on forked peers.
    pub forked: u32,
    /// Validators on peers in another slot (statistics only).
    pub different_slot: u32,
    /// Validators on peers whose forging is not allowed (statistics only).
    pub forging_not_allowed: u32,
    /// The validators' names in each list.
    pub validators: QuorumValidators,
}

/// The validators' names in each list of the quorum.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuorumValidators {
    /// On peers that count toward the quorum.
    pub has_quorum: Vec<String>,
    /// On peers that count against it.
    pub no_quorum: Vec<String>,
    /// The round's validators in neither list.
    pub no_response: Vec<String>,
}

impl QuorumDetails {
    /// `hasQuorum / (hasQuorum + noQuorum)`, and 0 when that is not finite.
    pub fn quorum(&self) -> f64 {
        let has = f64::from(self.has_quorum);
        let quorum = has / (has + f64::from(self.no_quorum));
        if quorum.is_finite() { quorum } else { 0.0 }
    }

    /// Whether the quorum reaches `min(1, (floor(active_validators / 2) + 1) / (hasQuorum +
    /// noQuorum))`, the reference's `canForge`, computed in integers so that it gives the
    /// reference's answer for every count.
    ///
    /// With no validator counted the quorum is 0 and the threshold 1. Otherwise both sides are
    /// fractions of the same total, and two different counts below 2^33 never round to the same
    /// double, so the comparison of the doubles is the comparison of the counts: all of them
    /// when the half plus one is not below the total, else at least the half plus one.
    pub fn can_forge(&self, active_validators: u32) -> bool {
        let total = u64::from(self.has_quorum).saturating_add(u64::from(self.no_quorum));
        let needed = u64::from(active_validators / 2).saturating_add(1);
        total > 0 && u64::from(self.has_quorum) >= needed.min(total)
    }
}

/// The `emitEvent` request: an event name and its body.
#[derive(Debug, Clone, PartialEq)]
pub struct EmitEvent {
    /// The event's name, such as `block.forged`.
    pub event: String,
    /// The event's body.
    pub body: Value,
}

/// The `getAttestationRequest` answer on a forger's link: the round the relay asks the link's
/// consensus key to attest, `{"round": n}`, or nothing within the long poll, `{"idle": true}`.
///
/// PROVISIONAL (hello-layout): the specification names the two routes and the shape of the long
/// poll and leaves the field layout of the JSON to the codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationRequest {
    /// The round to attest.
    Round(u32),
    /// Nothing to attest: the poll timed out.
    Idle,
}

/// The `postAttestation` request: one attestation object (`attestation::encode`), in hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationPost {
    /// The attestation object's bytes. Their format is judged by `attestation::decode`, not here.
    pub attestation: Vec<u8>,
}

impl InternalBody for CurrentRound {
    const ROUTE: RouteId = RouteId::GetCurrentRound;

    fn to_json(&self) -> Value {
        let wallet = |wallet: &ValidatorWallet| Value::Object(wallet.fields.clone());
        let wallets = |list: &[ValidatorWallet]| list.iter().map(wallet).collect::<Vec<_>>();
        // The names of the internal record's fields `allDelegates` and `delegates`, kept.
        defined(json!({
            "allDelegates": wallets(&self.all_validators), "canForge": self.can_forge,
            "current": self.current, "currentForger": self.current_forger.as_ref().map(wallet),
            "delegates": wallets(&self.validators), "lastBlock": self.last_block.fields,
            "nextForger": self.next_forger.as_ref().map(wallet), "reward": self.reward,
            "timestamp": self.timestamp,
        }))
    }

    fn from_json(value: &Value) -> Result<CurrentRound, InternalBodyError> {
        let round = object(Some(value), "round")?;
        let wallet = |value: &Value| ValidatorWallet::new(object(Some(value), "wallet")?.clone());
        let wallets = |key: &str| match get(round, key) {
            Some(Value::Array(items)) => items.iter().map(wallet).collect(),
            _ => Err(field(key)),
        };
        Ok(CurrentRound {
            // The names of the internal record's fields, here and in `delegates` below, kept.
            all_validators: wallets("allDelegates")?,
            can_forge: get(round, "canForge").is_some_and(js::is_truthy),
            current: integer(get(round, "current"), "current").unwrap_or_default(),
            current_forger: get(round, "currentForger").map(wallet).transpose()?,
            validators: wallets("delegates")?,
            last_block: LastBlockData::new(object(get(round, "lastBlock"), "lastBlock")?.clone())?,
            next_forger: get(round, "nextForger").map(wallet).transpose()?,
            reward: string(get(round, "reward"), "reward")?,
            timestamp: integer(get(round, "timestamp"), "timestamp")?,
        })
    }
}

impl InternalBody for SlotNumberRequest {
    const ROUTE: RouteId = RouteId::GetSlotNumber;

    fn to_json(&self) -> Value {
        defined(json!({ "timestamp": self.timestamp }))
    }

    fn from_json(value: &Value) -> Result<SlotNumberRequest, InternalBodyError> {
        let timestamp = optional(object(Some(value), "timestamp")?, "timestamp", integer)?;
        Ok(SlotNumberRequest { timestamp })
    }
}

impl InternalBody for SlotNumber {
    const ROUTE: RouteId = RouteId::GetSlotNumber;

    fn to_json(&self) -> Value {
        self.0.into()
    }

    fn from_json(value: &Value) -> Result<SlotNumber, InternalBodyError> {
        integer(Some(value), "slot").map(SlotNumber)
    }
}

impl InternalBody for NetworkStateRequest {
    const ROUTE: RouteId = RouteId::GetNetworkState;

    fn to_json(&self) -> Value {
        json!({ "log": self.log })
    }

    fn from_json(value: &Value) -> Result<NetworkStateRequest, InternalBodyError> {
        let log = get(object(Some(value), "log")?, "log").is_some_and(js::is_truthy);
        Ok(NetworkStateRequest { log })
    }
}

impl InternalBody for NetworkState {
    const ROUTE: RouteId = RouteId::GetNetworkState;

    /// The relay's `NetworkState` object: its status, its quorum's counts, then the tip's fields
    /// in the order the reference sets them, each only when it is set.
    fn to_json(&self) -> Value {
        let (details, lists) = (&self.quorum_details, &self.quorum_details.validators);
        defined(json!({
            "status": self.status as u8,
            "quorumDetails": {
                "hasQuorum": details.has_quorum, "noQuorum": details.no_quorum,
                "overHeight": details.over_height,
                "overHeightBlockHeaders": details.over_height_block_headers,
                "forked": details.forked, "differentSlot": details.different_slot,
                "forgingNotAllowed": details.forging_not_allowed,
                // The name of the internal record's field, kept.
                "delegates": {
                    "hasQuorum": lists.has_quorum, "noQuorum": lists.no_quorum,
                    "noResponse": lists.no_response,
                },
            },
            "nodeHeight": self.node_height, "lastBlockId": self.last_block_id,
            "lastGenerator": self.last_generator, "lastSlotNumber": self.last_slot_number,
        }))
    }

    /// `NetworkState.parse`: an answer that is not an object or has no status is the unknown
    /// state; the counts the answer leaves out are 0.
    fn from_json(value: &Value) -> Result<NetworkState, InternalBodyError> {
        let (Some(status), Value::Object(state)) = (value.get("status"), value) else {
            return Ok(NetworkState::unknown());
        };
        let status = match js::safe_integer(status) {
            Some(0) => NetworkStateStatus::Default,
            Some(1) => NetworkStateStatus::BelowMinimumValidators,
            Some(2) => NetworkStateStatus::Test,
            Some(3) => NetworkStateStatus::ColdStart,
            Some(4) => NetworkStateStatus::Unknown,
            _ => return Err(field("status")),
        };
        let empty = Map::new();
        let details = part(state, "quorumDetails", &empty)?;
        // The name of the internal record's field, kept.
        let lists = part(details, "delegates", &empty)?;
        let counts = [
            "hasQuorum",
            "noQuorum",
            "overHeight",
            "forked",
            "differentSlot",
            "forgingNotAllowed",
        ];
        let [has, no, over, forked, different, refused] =
            counts.map(|key| optional(details, key, integer).map(Option::unwrap_or_default));
        let names =
            ["hasQuorum", "noQuorum", "noResponse"].map(|key| strings(get(lists, key), key));
        let [has_quorum, no_quorum, no_response] = names;
        let headers = part(details, "overHeightBlockHeaders", &empty)?;
        Ok(NetworkState {
            status,
            node_height: optional(state, "nodeHeight", integer)?,
            last_block_id: optional(state, "lastBlockId", string)?,
            last_generator: optional(state, "lastGenerator", string)?,
            last_slot_number: optional(state, "lastSlotNumber", integer)?,
            quorum_details: QuorumDetails {
                has_quorum: has?,
                no_quorum: no?,
                over_height: over?,
                over_height_block_headers: headers.clone(),
                forked: forked?,
                different_slot: different?,
                forging_not_allowed: refused?,
                validators: QuorumValidators {
                    has_quorum: has_quorum?,
                    no_quorum: no_quorum?,
                    no_response: no_response?,
                },
            },
        })
    }
}

impl InternalBody for EmitEvent {
    const ROUTE: RouteId = RouteId::EmitEvent;

    fn to_json(&self) -> Value {
        json!({ "event": self.event, "body": self.body })
    }

    fn from_json(value: &Value) -> Result<EmitEvent, InternalBodyError> {
        let event = object(Some(value), "event")?;
        Ok(EmitEvent {
            event: string(get(event, "event"), "event")?,
            body: get(event, "body").cloned().unwrap_or(Value::Null),
        })
    }
}

impl InternalBody for AttestationRequest {
    const ROUTE: RouteId = RouteId::GetAttestationRequest;

    fn to_json(&self) -> Value {
        match self {
            AttestationRequest::Round(round) => json!({ "round": round }),
            AttestationRequest::Idle => json!({ "idle": true }),
        }
    }

    fn from_json(value: &Value) -> Result<AttestationRequest, InternalBodyError> {
        let answer = object(Some(value), "round")?;
        match get(answer, "round") {
            Some(round) => Ok(AttestationRequest::Round(integer(Some(round), "round")?)),
            None if answer.get("idle") == Some(&Value::Bool(true)) => Ok(AttestationRequest::Idle),
            None => Err(field("round")),
        }
    }
}

impl InternalBody for AttestationPost {
    const ROUTE: RouteId = RouteId::PostAttestation;

    fn to_json(&self) -> Value {
        json!({ "attestation": hex::encode(&self.attestation) })
    }

    fn from_json(value: &Value) -> Result<AttestationPost, InternalBodyError> {
        let post = object(Some(value), "attestation")?;
        let text = string(get(post, "attestation"), "attestation")?;
        if text.len() > crate::attestation::MAX_OBJECT_LEN.saturating_mul(2) {
            return Err(field("attestation"));
        }
        let attestation = hex::decode(&text).map_err(|_| field("attestation"))?;
        Ok(AttestationPost { attestation })
    }
}

impl InternalBody for OwnLatestRequest {
    const ROUTE: RouteId = RouteId::GetOwnLatest;

    fn to_json(&self) -> Value {
        json!({ "validator": hex::encode(self.validator.as_bytes()) })
    }

    fn from_json(value: &Value) -> Result<OwnLatestRequest, InternalBodyError> {
        let asked = object(Some(value), "validator")?;
        Ok(OwnLatestRequest {
            validator: account(get(asked, "validator"), "validator")?,
        })
    }
}

impl InternalBody for OwnLatest {
    const ROUTE: RouteId = RouteId::GetOwnLatest;

    fn to_json(&self) -> Value {
        json!({ "validator": hex::encode(self.validator.as_bytes()), "height": self.height })
    }

    fn from_json(value: &Value) -> Result<OwnLatest, InternalBodyError> {
        let answer = object(Some(value), "height")?;
        Ok(OwnLatest {
            validator: account(get(answer, "validator"), "validator")?,
            height: integer(get(answer, "height"), "height")?,
        })
    }
}

/// An account written as 64 lowercase hexadecimal digits.
fn account(value: Option<&Value>, path: &str) -> Result<Address, InternalBodyError> {
    let text = string(value, path)?;
    let lowercase = (text.bytes()).all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    match lowercase {
        true => hex::decode_array::<32>(&text)
            .map(Address::from_bytes)
            .map_err(|_| field(path)),
        false => Err(field(path)),
    }
}

/// `value` without its top-level `null` values: `JSON.stringify` leaves out a key whose value is
/// `undefined`, and no body here writes a `null` at its top level.
fn defined(mut value: Value) -> Value {
    if let Value::Object(map) = &mut value {
        map.retain(|_, found| !found.is_null());
    }
    value
}

fn field(path: &str) -> InternalBodyError {
    InternalBodyError::Field {
        field: path.to_owned(),
    }
}

/// `map[key]`, or `None` where it is absent or `null`, which the reference's readers treat as
/// not set.
fn get<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|found| !found.is_null())
}

fn object<'a>(
    value: Option<&'a Value>,
    path: &str,
) -> Result<&'a Map<String, Value>, InternalBodyError> {
    value.and_then(Value::as_object).ok_or_else(|| field(path))
}

/// The object `map[key]`, or `empty` where it is not set.
fn part<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    empty: &'a Map<String, Value>,
) -> Result<&'a Map<String, Value>, InternalBodyError> {
    get(map, key).map_or(Ok(empty), |found| object(Some(found), key))
}

/// `map[key]` read with `read`, or `None` where it is not set.
fn optional<T>(
    map: &Map<String, Value>,
    key: &str,
    read: impl Fn(Option<&Value>, &str) -> Result<T, InternalBodyError>,
) -> Result<Option<T>, InternalBodyError> {
    get(map, key)
        .map(|found| read(Some(found), key))
        .transpose()
}

/// A JSON number that `JSON.parse` reads as a safe integer, in the range of `T`.
fn integer<T: TryFrom<i64>>(value: Option<&Value>, path: &str) -> Result<T, InternalBodyError> {
    (value.and_then(js::safe_integer))
        .and_then(|number| T::try_from(number).ok())
        .ok_or_else(|| field(path))
}

fn string(value: Option<&Value>, path: &str) -> Result<String, InternalBodyError> {
    (value.and_then(Value::as_str))
        .map(str::to_owned)
        .ok_or_else(|| field(path))
}

/// A list of texts; none when absent.
fn strings(value: Option<&Value>, path: &str) -> Result<Vec<String>, InternalBodyError> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => (items.iter())
            .map(|item| string(Some(item), path))
            .collect(),
        Some(_) => Err(field(path)),
    }
}
