//! The scenario file: the intents of one differential run, written once in the roles of the
//! scenario and read by both encoders (plan 6.5).
//!
//! ```text
//! { "format": "heartwood-n1-scenario/1", "name": "votes-and-transfers", "seed": "s1",
//!   "rounds": 3, "tier": "rounds",
//!   "accounts": ["a1", "a2"],
//!   "intents": [
//!     { "at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100000000"]] },
//!     { "at": 4, "kind": "vote", "sender": "a1", "votes": [["v1", 5], ["v2", 5]] },
//!     { "at": 9, "kind": "burn", "sender": "a2", "amount": "100000000",
//!       "pq": "accepted", "id": "accepted" } ] }
//! ```
//!
//! - Roles: an account of the list (`a1`), a genesis validator by position (`v1` to `v53`), and the
//!   big genesis wallet `funder`. Nothing else is a role.
//! - `at` is the height on the ID chain; the previous release's height follows from the tier
//!   ([`crate::n1::mapping::pq_height`]). Funding is at height 2 and intents start at 3.
//! - Amounts and fees are decimal strings in the previous release's base unit (8 decimals); the ID
//!   side takes them times 10^10. `fee` is the previous release's fee, `fee_id` the ID chain's
//!   when it differs (it is also in 8-decimal units, so a whole multiple of 10^-8 ROOT).
//! - Votes are whole percents, as the previous release takes them; the ID side takes
//!   `percent * 100` basis points. A vote entry names a genesis validator by its role, or a
//!   validator registered after the genesis block by the name its registration carries.
//! - `pq` and `id` are the verdicts each side must give: `accepted` (the default), `absent` (the
//!   side has no such operation) or `refused:<code>` (an ordinary refusal with that code).
//! - `sanctioned` names the SANCTIONED (ID) entry a difference between the two verdicts or effects
//!   is meant to hit (`S-ID-02`).

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use super::Res;
use super::mapping::{MAX_POSITION, SEATS, round_last};

/// The format string of a scenario file.
pub const FORMAT: &str = "heartwood-n1-scenario/1";

/// The first height at which an intent may stand (the funding is at 2).
pub const FIRST_INTENT_HEIGHT: u32 = 3;

/// The setup prefix a scenario runs behind on the previous release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// The formats-only prefix: the chains compare round by round (ID round `r` against round `r + 2`).
    Rounds,
    /// The full-ladder prefix (block scheme, multisig, sunset): one compared round, per-intent rows only.
    Ladder,
}

/// What one side answers an intent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The transaction is in a block.
    Accepted,
    /// An ordinary refusal with this code.
    Refused(String),
    /// The side has no such operation.
    Absent,
}

impl Verdict {
    /// The text of the file: `accepted`, `absent` or `refused:<code>`.
    pub fn text(&self) -> String {
        match self {
            Verdict::Accepted => "accepted".to_owned(),
            Verdict::Absent => "absent".to_owned(),
            Verdict::Refused(code) => format!("refused:{code}"),
        }
    }

    /// Read the text of the file.
    pub fn parse(text: &str) -> Res<Verdict> {
        match text {
            "accepted" => Ok(Verdict::Accepted),
            "absent" => Ok(Verdict::Absent),
            other => {
                let code = other.strip_prefix("refused:").ok_or_else(|| {
                    format!("verdict {other:?} is not accepted, absent or refused:<code>")
                })?;
                if code.is_empty() || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format!(
                        "refusal code {code:?} is not letters, digits and _"
                    ));
                }
                Ok(Verdict::Refused(code.to_owned()))
            }
        }
    }
}

/// The role of a validator key an update replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRole {
    /// The consensus key.
    Consensus,
    /// The node key.
    Node,
}

/// What an intent does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// ROOT to each recipient (role, amount).
    Transfer {
        /// The recipients.
        to: Vec<(String, u128)>,
    },
    /// ROOT burned.
    Burn {
        /// The amount.
        amount: u128,
    },
    /// A vote: validator role and whole percent, in the order the file lists them.
    Vote {
        /// The entries.
        votes: Vec<(String, u32)>,
    },
    /// The sender's account key replaced by a new key of the same scheme.
    Rotate,
    /// A validator's consensus or node key replaced.
    Update {
        /// Which key.
        role: UpdateRole,
    },
    /// A validator resigns.
    Resign {
        /// A permanent resignation (else temporary).
        permanent: bool,
    },
    /// The sender's account becomes `threshold` of `members` keys.
    Multisig {
        /// The threshold.
        threshold: u8,
        /// How many member keys.
        members: u8,
    },
    /// The sender registers as a validator.
    Register {
        /// The validator's name.
        name: Option<String>,
    },
    /// The sender registers a name (ID only).
    NameRegister {
        /// The name.
        name: String,
    },
    /// The sender declares reward-sharing terms (ID only).
    ShareDeclare {
        /// The share in basis points.
        share_bp: u16,
        /// The interval in days.
        days: u8,
        /// The payout account, by role.
        payout: String,
    },
    /// A transaction built and signed elsewhere (the asset model's, from its key pool), placed in
    /// the block as stored: no builder runs, the tracker keeps no account for it, and only the ID
    /// chain judges it (the previous release has no counterpart).
    Raw {
        /// The transaction's bytes.
        bytes: Vec<u8>,
    },
    /// A validator's forger is down for the heights `from` to `to`; no transaction.
    Missed {
        /// The validator, by role.
        validator: String,
        /// The first height, on the ID chain.
        from: u32,
        /// The last height, on the ID chain.
        to: u32,
    },
}

/// One intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// The position in the scenario (the intents are mapped by it).
    pub index: usize,
    /// The ID height.
    pub at: u32,
    /// The sender's role (empty for [`Kind::Missed`]).
    pub sender: String,
    /// What it does.
    pub kind: Kind,
    /// The previous release's fee in its base unit; the default of the kind when absent.
    pub fee: Option<u128>,
    /// The ID chain's fee in the same unit, when it is not the previous release's.
    pub fee_id: Option<u128>,
    /// The previous release's verdict.
    pub pq: Verdict,
    /// The ID chain's verdict.
    pub id: Verdict,
    /// Texts one of which the previous release's refusal message must contain.
    pub because: Vec<String>,
    /// The SANCTIONED entry the intent is meant to hit.
    pub sanctioned: Option<String>,
}

impl Intent {
    /// Whether the intent is a transaction (every kind but [`Kind::Missed`]).
    pub fn is_transaction(&self) -> bool {
        !matches!(self.kind, Kind::Missed { .. })
    }

    /// The previous release's fee: the file's, else the default of the kind.
    pub fn pq_fee(&self) -> u128 {
        self.fee.unwrap_or_else(|| default_fee(&self.kind))
    }

    /// The ID chain's fee in the previous release's unit.
    pub fn id_fee(&self) -> u128 {
        self.fee_id
            .or(self.fee)
            .unwrap_or_else(|| default_id_fee(&self.kind))
    }
}

/// The default fee of a kind on the previous release (its 8-decimal unit, a multiple of 10 so that
/// the 90 % burn is exact on both sides). Generous: above both floors.
pub fn default_fee(kind: &Kind) -> u128 {
    match kind {
        Kind::Transfer { .. } | Kind::Burn { .. } | Kind::Resign { .. } => 5_000_000,
        Kind::Vote { .. } => 9_000_000,
        Kind::Rotate | Kind::Update { .. } => 50_000_000,
        Kind::Multisig { .. } => 100_000_000,
        Kind::Register { .. } => 8_000_000_000,
        Kind::NameRegister { .. } => 13_000_000_000,
        Kind::ShareDeclare { .. } => 2_600_000_000,
        Kind::Raw { .. } | Kind::Missed { .. } => 0,
    }
}

/// The default fee of a kind on the ID chain, in the previous release's unit.
pub fn default_id_fee(kind: &Kind) -> u128 {
    match kind {
        Kind::Register { .. } => 25_100_000_000,
        other => default_fee(other),
    }
}

/// A scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// The name (letters, digits, `-`).
    pub name: String,
    /// The seed of both chains' keys and of the previous release's chain.
    pub seed: String,
    /// Rounds of the ID chain (1 to 3; a ladder scenario has 1).
    pub rounds: u32,
    /// The prefix.
    pub tier: Tier,
    /// The scenario's accounts.
    pub accounts: Vec<String>,
    /// The intents, in order of height.
    pub intents: Vec<Intent>,
}

impl Scenario {
    /// The last ID height of the chain.
    pub fn tip(&self) -> u32 {
        round_last(self.rounds)
    }

    /// The roles that send transactions, in first-use order.
    pub fn senders(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for intent in self.intents.iter().filter(|i| i.is_transaction()) {
            if seen.insert(intent.sender.clone()) {
                out.push(intent.sender.clone());
            }
        }
        out
    }

    /// Read a scenario from its JSON text and check it.
    pub fn parse(text: &str) -> Res<Scenario> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        Scenario::from_value(&value)
    }

    /// Read a scenario from a JSON value and check it.
    pub fn from_value(value: &Value) -> Res<Scenario> {
        let object = value.as_object().ok_or("a scenario is an object")?;
        only_keys(
            object,
            &[
                "format", "name", "seed", "rounds", "tier", "accounts", "intents", "note",
            ],
            "scenario",
        )?;
        if text_of(object, "format")? != FORMAT {
            return Err(format!("format is not {FORMAT}"));
        }
        let name = text_of(object, "name")?.to_owned();
        let seed = text_of(object, "seed")?.to_owned();
        let rounds =
            u32::try_from(uint_of(object, "rounds")?).map_err(|_| "rounds is too large")?;
        let tier = match text_of(object, "tier")? {
            "rounds" => Tier::Rounds,
            "ladder" => Tier::Ladder,
            other => return Err(format!("tier {other:?} is not rounds or ladder")),
        };
        let accounts: Vec<String> = array_of(object, "accounts")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or("an account label is text")
            })
            .collect::<Result<_, _>>()?;
        let mut intents = Vec::new();
        for (index, raw) in array_of(object, "intents")?.iter().enumerate() {
            intents.push(parse_intent(index, raw).map_err(|e| format!("intent {index}: {e}"))?);
        }
        let scenario = Scenario {
            name,
            seed,
            rounds,
            tier,
            accounts,
            intents,
        };
        scenario.check()?;
        Ok(scenario)
    }

    /// The scenario as a JSON value (reads back equal).
    pub fn to_value(&self) -> Value {
        let intents: Vec<Value> = self.intents.iter().map(intent_value).collect();
        json!({
            "format": FORMAT, "name": self.name, "seed": self.seed, "rounds": self.rounds,
            "tier": match self.tier { Tier::Rounds => "rounds", Tier::Ladder => "ladder" },
            "accounts": self.accounts, "intents": intents,
        })
    }

    /// Check what a file cannot say for itself: names, roles, heights, ordering and what the
    /// previous release's setup allows.
    pub fn check(&self) -> Res<()> {
        let word = |s: &str, what: &str, max: usize| -> Res<()> {
            let ok = !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && s.as_bytes()[0].is_ascii_alphanumeric();
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "{what} {s:?} is not 1 to {max} letters, digits, - or _"
                ))
            }
        };
        word(&self.name, "name", 40)?;
        word(&self.seed, "seed", 40)?;
        match self.tier {
            Tier::Rounds if !(1..=3).contains(&self.rounds) => {
                return Err("a rounds scenario has 1 to 3 rounds".into());
            }
            Tier::Ladder if self.rounds != 1 => return Err("a ladder scenario has 1 round".into()),
            _ => {}
        }
        let mut seen = BTreeSet::new();
        for account in &self.accounts {
            let plain = account.len() <= 16
                && account
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_lowercase)
                && account
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            if !plain {
                return Err(format!(
                    "account {account:?} is not a lower-case label of up to 16 characters"
                ));
            }
            if validator_position(account).is_some()
                || super::ids::WALLETS.contains(&account.as_str())
            {
                return Err(format!("account {account:?} is a reserved role"));
            }
            if !seen.insert(account.as_str()) {
                return Err(format!("account {account:?} twice"));
            }
        }
        let known = |role: &str| -> bool {
            self.accounts.iter().any(|a| a == role)
                || validator_position(role).is_some()
                || role == "funder"
        };
        let mut last = 0;
        for intent in &self.intents {
            let at = |m: &str| format!("intent {}: {m}", intent.index);
            if intent.at < last {
                return Err(at(
                    "is before the one above it (the file is in height order)",
                ));
            }
            last = intent.at;
            if intent.at < FIRST_INTENT_HEIGHT || intent.at > self.tip() {
                return Err(at(&format!(
                    "height {} is outside {FIRST_INTENT_HEIGHT} to {}",
                    intent.at,
                    self.tip()
                )));
            }
            if intent.is_transaction() && !known(&intent.sender) {
                return Err(at(&format!("sender {:?} is no role", intent.sender)));
            }
            check_kind(intent, self, &known).map_err(|m| at(&m))?;
            for fee in [intent.fee, intent.fee_id].into_iter().flatten() {
                if fee == 0 || !fee.is_multiple_of(10) {
                    return Err(at(
                        "a fee is a positive multiple of 10 base units, so that the 90 % burn is exact",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The genesis position of a validator role `v<N>`.
pub fn validator_position(role: &str) -> Option<u32> {
    let digits = role.strip_prefix('v')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|p| (1..=SEATS).contains(p))
}

/// The validator role of a genesis position.
pub fn validator_role(position: u32) -> String {
    assert!((1..=MAX_POSITION).contains(&position));
    format!("v{position}")
}

fn check_kind(intent: &Intent, scenario: &Scenario, known: &dyn Fn(&str) -> bool) -> Res<()> {
    let is_account = |r: &str| scenario.accounts.iter().any(|a| a == r);
    match &intent.kind {
        Kind::Transfer { to } => {
            if to.is_empty() || to.len() > 20 {
                return Err("a transfer has 1 to 20 recipients".into());
            }
            for (role, amount) in to {
                if !known(role) || role == "funder" {
                    return Err(format!("recipient {role:?} is no role"));
                }
                if *amount == 0 {
                    return Err("a transfer amount is above 0".into());
                }
            }
        }
        Kind::Burn { amount } if *amount == 0 => return Err("a burn amount is above 0".into()),
        Kind::Burn { .. } => {}
        Kind::Raw { bytes } => {
            if bytes.is_empty() {
                return Err("a raw transaction holds bytes".into());
            }
            if intent.pq != Verdict::Absent {
                return Err("a raw transaction has no counterpart on the previous release".into());
            }
        }
        Kind::Vote { votes } => {
            if votes.is_empty() || votes.len() > 53 {
                return Err("a vote has 1 to 53 entries".into());
            }
            let mut seen = BTreeSet::new();
            let mut total = 0;
            for (role, percent) in votes {
                if validator_position(role).is_none() {
                    return Err(format!("vote entry {role:?} is not a validator role"));
                }
                if !seen.insert(role.as_str()) {
                    return Err(format!("vote entry {role:?} twice"));
                }
                if !(1..=100).contains(percent) {
                    return Err("a vote percent is 1 to 100".into());
                }
                total += percent;
            }
            if total != 100 {
                return Err(format!("the percents add up to {total}, not 100"));
            }
            if !is_account(&intent.sender)
                && intent.sender != "funder"
                && validator_position(&intent.sender).is_none()
            {
                return Err("only an account or a validator votes".into());
            }
        }
        Kind::Rotate if !is_account(&intent.sender) => {
            return Err("only a scenario account rotates its key".into());
        }
        Kind::Update { .. } | Kind::Resign { .. }
            if validator_position(&intent.sender).is_none() =>
        {
            return Err("only a validator updates its keys or resigns".into());
        }
        Kind::Multisig { threshold, members } => {
            if scenario.tier != Tier::Ladder {
                return Err("a multisig account needs the full-ladder prefix (tier ladder)".into());
            }
            if !(2..=5).contains(members) || *threshold == 0 || threshold > members {
                return Err(
                    "a multisig account has 2 to 5 members and a threshold of 1 to that".into(),
                );
            }
            if !is_account(&intent.sender) {
                return Err("only a scenario account converts to multisig".into());
            }
        }
        Kind::Register { .. } | Kind::NameRegister { .. } | Kind::ShareDeclare { .. }
            if !is_account(&intent.sender) =>
        {
            return Err("only a scenario account registers or declares".into());
        }
        Kind::ShareDeclare { payout, .. } if !known(payout) => {
            return Err(format!("payout {payout:?} is no role"));
        }
        Kind::Missed {
            validator,
            from,
            to,
        } => {
            if validator_position(validator).is_none() {
                return Err("a missed validator is a validator role".into());
            }
            if from > to || *from != intent.at {
                return Err("a missed step starts at its own height and ends no earlier".into());
            }
            if *to > scenario.tip() {
                return Err("a missed step ends inside the chain".into());
            }
        }
        _ => {}
    }
    if matches!(
        intent.kind,
        Kind::NameRegister { .. } | Kind::ShareDeclare { .. }
    ) && intent.pq != Verdict::Absent
    {
        return Err("the previous release has no such operation: pq is absent".into());
    }
    Ok(())
}

// ---- reading ---------------------------------------------------------------------------------

fn only_keys(object: &Map<String, Value>, allowed: &[&str], what: &str) -> Res<()> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{what}: unknown key {key:?}"));
        }
    }
    Ok(())
}

fn text_of<'a>(object: &'a Map<String, Value>, key: &str) -> Res<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} is text"))
}

fn uint_of(object: &Map<String, Value>, key: &str) -> Res<u64> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key} is a whole number"))
}

fn array_of<'a>(object: &'a Map<String, Value>, key: &str) -> Res<&'a Vec<Value>> {
    object
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{key} is a list"))
}

fn amount_of(value: &Value, what: &str) -> Res<u128> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{what} is a decimal string"))?;
    if text.is_empty()
        || text.len() > 30
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!("{what} {text:?} is not a decimal number"));
    }
    text.parse()
        .map_err(|_| format!("{what} {text:?} is too large"))
}

/// Read one intent of a scenario file (the form of [`Scenario::parse`]); the checks that tie it to a
/// scenario's rounds are [`Scenario::check`]'s.
pub fn parse_intent(index: usize, raw: &Value) -> Res<Intent> {
    let object = raw.as_object().ok_or("an intent is an object")?;
    only_keys(
        object,
        &[
            "at",
            "kind",
            "sender",
            "to",
            "hex",
            "amount",
            "votes",
            "role",
            "permanent",
            "threshold",
            "members",
            "name",
            "share_bp",
            "days",
            "payout",
            "validator",
            "from",
            "until",
            "fee",
            "fee_id",
            "pq",
            "id",
            "because",
            "sanctioned",
        ],
        "intent",
    )?;
    let at = u32::try_from(uint_of(object, "at")?).map_err(|_| "at is too large")?;
    let kind_text = text_of(object, "kind")?;
    let sender = object
        .get("sender")
        .map(|v| v.as_str().map(str::to_owned).ok_or("sender is text"))
        .transpose()?;
    let kind = match kind_text {
        "transfer" => {
            let mut to = Vec::new();
            for pair in array_of(object, "to")? {
                let pair = pair
                    .as_array()
                    .filter(|p| p.len() == 2)
                    .ok_or("a recipient is [role, amount]")?;
                to.push((
                    pair[0]
                        .as_str()
                        .ok_or("a recipient role is text")?
                        .to_owned(),
                    amount_of(&pair[1], "amount")?,
                ));
            }
            Kind::Transfer { to }
        }
        "burn" => Kind::Burn {
            amount: amount_of(object.get("amount").ok_or("burn has an amount")?, "amount")?,
        },
        "vote" => {
            let mut votes = Vec::new();
            for pair in array_of(object, "votes")? {
                let pair = pair
                    .as_array()
                    .filter(|p| p.len() == 2)
                    .ok_or("a vote entry is [role, percent]")?;
                let percent = pair[1]
                    .as_u64()
                    .and_then(|p| u32::try_from(p).ok())
                    .ok_or("a percent is a whole number")?;
                votes.push((
                    pair[0].as_str().ok_or("a vote role is text")?.to_owned(),
                    percent,
                ));
            }
            Kind::Vote { votes }
        }
        "rotate" => Kind::Rotate,
        "update" => Kind::Update {
            role: match text_of(object, "role")? {
                "consensus" => UpdateRole::Consensus,
                "node" => UpdateRole::Node,
                other => return Err(format!("role {other:?} is not consensus or node")),
            },
        },
        "resign" => Kind::Resign {
            permanent: object
                .get("permanent")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        "multisig" => Kind::Multisig {
            threshold: u8::try_from(uint_of(object, "threshold")?)
                .map_err(|_| "threshold is too large")?,
            members: u8::try_from(uint_of(object, "members")?)
                .map_err(|_| "members is too large")?,
        },
        "register" => Kind::Register {
            name: object
                .get("name")
                .map(|v| v.as_str().map(str::to_owned).ok_or("name is text"))
                .transpose()?,
        },
        "name_register" => Kind::NameRegister {
            name: text_of(object, "name")?.to_owned(),
        },
        "share_declare" => Kind::ShareDeclare {
            share_bp: u16::try_from(uint_of(object, "share_bp")?)
                .map_err(|_| "share_bp is too large")?,
            days: u8::try_from(uint_of(object, "days")?).map_err(|_| "days is too large")?,
            payout: text_of(object, "payout")?.to_owned(),
        },
        "raw" => Kind::Raw {
            bytes: heartwood_primitives::hex::decode(text_of(object, "hex")?)
                .map_err(|_| "hex is not hexadecimal text".to_owned())?,
        },
        "missed" => Kind::Missed {
            validator: text_of(object, "validator")?.to_owned(),
            from: at,
            to: u32::try_from(uint_of(object, "until")?).map_err(|_| "until is too large")?,
        },
        other => return Err(format!("kind {other:?} is not one this differential knows")),
    };
    let sender = match (&kind, sender) {
        (Kind::Missed { .. }, None) => String::new(),
        (Kind::Missed { .. }, Some(_)) => return Err("a missed step has no sender".into()),
        (_, Some(s)) => s,
        (_, None) => return Err("an intent has a sender".into()),
    };
    let fee = object.get("fee").map(|v| amount_of(v, "fee")).transpose()?;
    let fee_id = object
        .get("fee_id")
        .map(|v| amount_of(v, "fee_id"))
        .transpose()?;
    let pq_default = if matches!(
        kind,
        Kind::NameRegister { .. } | Kind::ShareDeclare { .. } | Kind::Raw { .. }
    ) {
        "absent"
    } else {
        "accepted"
    };
    let pq = Verdict::parse(
        object
            .get("pq")
            .map_or(Ok(pq_default), |v| v.as_str().ok_or("pq is text"))?,
    )?;
    let id = Verdict::parse(
        object
            .get("id")
            .map_or(Ok("accepted"), |v| v.as_str().ok_or("id is text"))?,
    )?;
    let because = match object.get("because") {
        None => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or("because is a list")?
            .iter()
            .map(|t| {
                t.as_str()
                    .map(str::to_owned)
                    .ok_or("a because text is text")
            })
            .collect::<Result<_, _>>()?,
    };
    let sanctioned = object
        .get("sanctioned")
        .map(|v| v.as_str().map(str::to_owned).ok_or("sanctioned is text"))
        .transpose()?;
    Ok(Intent {
        index,
        at,
        sender,
        kind,
        fee,
        fee_id,
        pq,
        id,
        because,
        sanctioned,
    })
}

fn intent_value(intent: &Intent) -> Value {
    let mut o = Map::new();
    o.insert("at".into(), json!(intent.at));
    if !intent.sender.is_empty() {
        o.insert("sender".into(), json!(intent.sender));
    }
    match &intent.kind {
        Kind::Transfer { to } => {
            o.insert("kind".into(), json!("transfer"));
            o.insert(
                "to".into(),
                Value::Array(to.iter().map(|(r, a)| json!([r, a.to_string()])).collect()),
            );
        }
        Kind::Burn { amount } => {
            o.insert("kind".into(), json!("burn"));
            o.insert("amount".into(), json!(amount.to_string()));
        }
        Kind::Vote { votes } => {
            o.insert("kind".into(), json!("vote"));
            o.insert(
                "votes".into(),
                Value::Array(votes.iter().map(|(r, p)| json!([r, p])).collect()),
            );
        }
        Kind::Rotate => {
            o.insert("kind".into(), json!("rotate"));
        }
        Kind::Update { role } => {
            o.insert("kind".into(), json!("update"));
            o.insert(
                "role".into(),
                json!(match role {
                    UpdateRole::Consensus => "consensus",
                    UpdateRole::Node => "node",
                }),
            );
        }
        Kind::Resign { permanent } => {
            o.insert("kind".into(), json!("resign"));
            o.insert("permanent".into(), json!(permanent));
        }
        Kind::Multisig { threshold, members } => {
            o.insert("kind".into(), json!("multisig"));
            o.insert("threshold".into(), json!(threshold));
            o.insert("members".into(), json!(members));
        }
        Kind::Register { name } => {
            o.insert("kind".into(), json!("register"));
            if let Some(name) = name {
                o.insert("name".into(), json!(name));
            }
        }
        Kind::NameRegister { name } => {
            o.insert("kind".into(), json!("name_register"));
            o.insert("name".into(), json!(name));
        }
        Kind::ShareDeclare {
            share_bp,
            days,
            payout,
        } => {
            o.insert("kind".into(), json!("share_declare"));
            o.insert("share_bp".into(), json!(share_bp));
            o.insert("days".into(), json!(days));
            o.insert("payout".into(), json!(payout));
        }
        Kind::Raw { bytes } => {
            o.insert("kind".into(), json!("raw"));
            o.insert(
                "hex".into(),
                json!(heartwood_primitives::hex::encode(bytes)),
            );
        }
        Kind::Missed { validator, to, .. } => {
            o.insert("kind".into(), json!("missed"));
            o.insert("validator".into(), json!(validator));
            o.insert("until".into(), json!(to));
        }
    }
    if let Some(fee) = intent.fee {
        o.insert("fee".into(), json!(fee.to_string()));
    }
    if let Some(fee) = intent.fee_id {
        o.insert("fee_id".into(), json!(fee.to_string()));
    }
    let pq_default = if matches!(
        intent.kind,
        Kind::NameRegister { .. } | Kind::ShareDeclare { .. } | Kind::Raw { .. }
    ) {
        Verdict::Absent
    } else {
        Verdict::Accepted
    };
    if intent.pq != pq_default {
        o.insert("pq".into(), json!(intent.pq.text()));
    }
    if intent.id != Verdict::Accepted {
        o.insert("id".into(), json!(intent.id.text()));
    }
    if !intent.because.is_empty() {
        o.insert("because".into(), json!(intent.because));
    }
    if let Some(s) = &intent.sanctioned {
        o.insert("sanctioned".into(), json!(s));
    }
    Value::Object(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "format": FORMAT, "name": "t", "seed": "s1", "rounds": 2, "tier": "rounds",
            "accounts": ["a1", "a2"],
            "intents": [
                {"at": 3, "kind": "transfer", "sender": "a1", "to": [["a2", "100"]]},
                {"at": 5, "kind": "burn", "sender": "a2", "amount": "10", "fee": "5000000"},
                {"at": 60, "kind": "update", "sender": "v7", "role": "node"},
                {"at": 70, "kind": "missed", "validator": "v9", "until": 90},
            ]
        })
    }

    #[test]
    fn a_scenario_reads_and_writes_back_the_same() {
        let scenario = Scenario::from_value(&base()).unwrap();
        assert_eq!(scenario.intents.len(), 4);
        assert_eq!(scenario.tip(), 106);
        assert_eq!(scenario.senders(), ["a1", "a2", "v7"]);
        let again = Scenario::from_value(&scenario.to_value()).unwrap();
        assert_eq!(again, scenario);
        assert_eq!(scenario.intents[1].pq_fee(), 5_000_000);
        assert_eq!(scenario.intents[0].pq_fee(), 5_000_000);
    }

    fn broken(change: impl FnOnce(&mut Value)) -> String {
        let mut v = base();
        change(&mut v);
        Scenario::from_value(&v).unwrap_err()
    }

    #[test]
    fn a_scenario_is_refused_for_each_fault_of_its_own() {
        assert!(broken(|v| v["format"] = json!("x")).contains("format"));
        assert!(broken(|v| v["rounds"] = json!(4)).contains("1 to 3"));
        assert!(broken(|v| v["tier"] = json!("ladder")).contains("1 round"));
        assert!(broken(|v| v["accounts"] = json!(["a1", "a1"])).contains("twice"));
        assert!(broken(|v| v["accounts"] = json!(["v3"])).contains("reserved"));
        assert!(broken(|v| v["intents"][0]["at"] = json!(2)).contains("outside"));
        assert!(broken(|v| v["intents"][0]["sender"] = json!("zz")).contains("no role"));
        assert!(broken(|v| v["intents"][1]["fee"] = json!("5000001")).contains("multiple of 10"));
        assert!(broken(|v| v["intents"][2]["sender"] = json!("a1")).contains("only a validator"));
        assert!(broken(|v| v["intents"][3]["until"] = json!(200)).contains("inside the chain"));
        assert!(broken(|v| v["intents"][0]["extra"] = json!(1)).contains("unknown key"));
        assert!(broken(|v| v["intents"][0]["to"] = json!([["a2", "0"]])).contains("above 0"));
        assert!(
            broken(|v| v["intents"][0]["to"] = json!([["a2", "01"]])).contains("not a decimal")
        );
    }

    #[test]
    fn heights_must_not_go_back() {
        let mut v = base();
        v["intents"][1]["at"] = json!(2 + 1);
        v["intents"][0]["at"] = json!(4);
        assert!(
            Scenario::from_value(&v)
                .unwrap_err()
                .contains("height order")
        );
    }

    #[test]
    fn votes_add_up_and_name_validators() {
        let mut v = base();
        v["intents"] =
            json!([{"at": 3, "kind": "vote", "sender": "a1", "votes": [["v1", 50], ["v2", 40]]}]);
        assert!(
            Scenario::from_value(&v)
                .unwrap_err()
                .contains("add up to 90")
        );
        v["intents"][0]["votes"] = json!([["v1", 50], ["v54", 50]]);
        assert!(
            Scenario::from_value(&v)
                .unwrap_err()
                .contains("not a validator role")
        );
        v["intents"][0]["votes"] = json!([["v1", 50], ["v1", 50]]);
        assert!(Scenario::from_value(&v).unwrap_err().contains("twice"));
        v["intents"][0]["votes"] = json!([["v1", 50], ["v2", 50]]);
        assert!(Scenario::from_value(&v).is_ok());
    }

    #[test]
    fn a_multisig_needs_the_ladder_and_an_id_only_operation_is_absent_on_the_previous_release() {
        let mut v = base();
        v["intents"] =
            json!([{"at": 3, "kind": "multisig", "sender": "a1", "threshold": 2, "members": 3}]);
        assert!(Scenario::from_value(&v).unwrap_err().contains("ladder"));
        v["tier"] = json!("ladder");
        v["rounds"] = json!(1);
        assert!(Scenario::from_value(&v).is_ok());
        v["intents"] = json!([{"at": 3, "kind": "name_register", "sender": "a1", "name": "alice"}]);
        let s = Scenario::from_value(&v).unwrap();
        assert_eq!(s.intents[0].pq, Verdict::Absent);
        v["intents"][0]["pq"] = json!("accepted");
        assert!(
            Scenario::from_value(&v)
                .unwrap_err()
                .contains("pq is absent")
        );
    }

    #[test]
    fn verdict_text_reads_back_and_refuses_other_text() {
        for text in ["accepted", "absent", "refused:vote_too_few"] {
            assert_eq!(Verdict::parse(text).unwrap().text(), text);
        }
        assert!(Verdict::parse("refused:").is_err());
        assert!(Verdict::parse("refused:a b").is_err());
        assert!(Verdict::parse("denied").is_err());
    }

    #[test]
    fn validator_roles_are_positions_one_to_fifty_three() {
        assert_eq!(validator_position("v1"), Some(1));
        assert_eq!(validator_position("v53"), Some(53));
        assert_eq!(validator_position("v54"), None);
        assert_eq!(validator_position("v01"), None);
        assert_eq!(validator_position("v"), None);
        assert_eq!(validator_role(12), "v12");
    }
}
