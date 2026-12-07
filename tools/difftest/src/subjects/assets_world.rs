//! The world of a rule record of the asset vectors: the ledger its setup's steps build.
//!
//! A setup (`ac-setups.jsonl`) is a list of steps. `fund`, `auth`, `membership` and `reserve_key`
//! state plain values, and the builder writes them with the state crate's public functions: a
//! credit that is counted as issued, an account's nonce and authentication record, a membership of
//! the key index. A `block` step is a block of stored transactions; the builder hands it to its
//! caller, which applies the stored bytes.
//!
//! An account is a label or 64 hexadecimal digits. The label `x` is the account of the key with
//! the label `account/x`; a key source ([`Keys`]) gives the key of a label. Two sources exist: the
//! stand-in keys the stored set `vectors/ac` defines in its README ([`StandIn`]), which let the
//! builder be tested but which no signature verifies under, and the real keys of the signed set's
//! fixture ([`Fixture`]).
//!
//! The digest of a record names five sections. The hashes of `supply`, `accounts` and `key_index`
//! are those of the state digest, and those of `assets` and `escrow` are the asset layer's; the
//! state crate's `ledger_sections` gives all of them for a ledger, and [`sections`] asks it.

use std::collections::BTreeMap;

use heartwood_primitives::hash::sha256_concat;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, SchemeId, hex};
use heartwood_state::Ledger;
use heartwood_state::accounts::AuthRecord;
use heartwood_state::key_index::{Membership, MembershipRole};
use serde_json::Value;

use super::{Outcome, failed, number, text, wide};

/// The key of a key label such as `account/alice`.
pub trait Keys {
    /// The public key of `label`.
    fn key(&self, label: &str) -> Outcome<AnyPublicKey>;
}

/// The stand-in keys of `vectors/ac/README.md`: the first 1,952 bytes of
/// `SHA-256(seed ‖ u32 0) ‖ SHA-256(seed ‖ u32 1) ‖ ...` with the seed `"idref/synthetic-key/" ‖
/// label` and a little-endian counter. They have the length of a key and nothing else of one.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandIn;

impl Keys for StandIn {
    fn key(&self, label: &str) -> Outcome<AnyPublicKey> {
        let seed = format!("idref/synthetic-key/{label}");
        let length = SchemeId::MlDsa65.key_len();
        let mut bytes = Vec::with_capacity(length + 32);
        let mut counter = 0_u32;
        while bytes.len() < length {
            bytes.extend(sha256_concat([seed.as_bytes(), &counter.to_le_bytes()]));
            counter += 1;
        }
        bytes.truncate(length);
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)
            .map_err(|e| failed(format!("the stand-in key of {label}: {e}")))
    }
}

/// The keys of a signature fixture (`heartwood-sign-fixture/1`, the file `fixtures/signatures.json`
/// of the signed set): the key of the label `x` is stored under the seed label `ac/x`.
#[derive(Debug, Clone, Default)]
pub struct Fixture {
    keys: BTreeMap<String, AnyPublicKey>,
}

impl Fixture {
    /// The keys of the fixture `fixture`.
    pub fn read(fixture: &Value) -> Result<Fixture, String> {
        if fixture["format"] != "heartwood-sign-fixture/1" || fixture["scheme"] != "ML-DSA-65" {
            return Err("not a signature fixture of ML-DSA-65".to_owned());
        }
        let stored = fixture["keys"]
            .as_object()
            .ok_or("the fixture has no keys")?;
        let mut keys = BTreeMap::new();
        for (seed_label, key) in stored {
            let bytes = (key.as_str())
                .and_then(|text| hex::decode(text).ok())
                .ok_or_else(|| format!("{seed_label}: the key is not hexadecimal"))?;
            let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)
                .map_err(|e| format!("{seed_label}: {e}"))?;
            keys.insert(seed_label.clone(), key);
        }
        Ok(Fixture { keys })
    }

    /// The number of keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the fixture holds no key.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl Keys for Fixture {
    fn key(&self, label: &str) -> Outcome<AnyPublicKey> {
        (self.keys.get(&format!("ac/{label}")).cloned())
            .ok_or_else(|| failed(format!("the fixture has no key for {label}")))
    }
}

/// The ledger of a setup while its steps are applied, and the labels its steps named.
pub struct World<'a> {
    /// The ledger.
    pub ledger: Ledger,
    /// The height of the state: that of the last block applied, 0 before any.
    pub height: u32,
    keys: &'a dyn Keys,
    labels: BTreeMap<Address, String>,
}

/// What a step was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step<'a> {
    /// A step of plain values: applied.
    Applied,
    /// A `block` step: its member, for the caller to apply from the stored bytes.
    Block(&'a Value),
}

fn state<T>(result: Result<T, heartwood_state::StateError>, what: &str) -> Outcome<T> {
    result.map_err(|e| failed(format!("{what}: {e}")))
}

impl<'a> World<'a> {
    /// The world before any step: the ledger before the genesis block, ROOT registered, with the
    /// asset layer and the escrow in place from the first block (the records' network has the
    /// release's switches on from its first entry, so every digest names both sections).
    pub fn new(keys: &'a dyn Keys) -> Outcome<World<'a>> {
        let mut ledger = Ledger::new();
        state(ledger.activate_assets(1), "the asset layer")?;
        state(ledger.activate_escrow(1), "the escrow")?;
        Ok(World {
            ledger,
            height: 0,
            keys,
            labels: BTreeMap::new(),
        })
    }

    /// The key of a bare label of a step or a description: the key labelled `account/<label>`.
    pub fn key_of(&self, label: &str) -> Outcome<AnyPublicKey> {
        self.keys.key(&format!("account/{label}"))
    }

    /// The address of an account: 64 hexadecimal digits, or the address of a label's key.
    pub fn address(&self, account: &str) -> Outcome<Address> {
        if account.len() == 64
            && let Ok(bytes) = hex::decode(account)
            && let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(Address::from_bytes(bytes));
        }
        Ok(Address::from_public_key(&self.key_of(account)?))
    }

    /// The address of the account a step names, remembered with its label.
    fn named(&mut self, account: &str) -> Outcome<Address> {
        let address = self.address(account)?;
        if account.len() != 64 || hex::decode(account).is_err() {
            self.labels.insert(address, account.to_owned());
        }
        Ok(address)
    }

    /// Note the label of a block's producer, as a step that names an account does.
    pub fn name_producer(&mut self, account: &str) -> Outcome<Address> {
        self.named(account)
    }

    /// How an answer prints `address`: by its label when a step named it, in hexadecimal otherwise.
    pub fn print(&self, address: &Address) -> String {
        (self.labels.get(address).cloned()).unwrap_or_else(|| hex::encode(address.as_bytes()))
    }

    fn add(&mut self, key: &AnyPublicKey, role: MembershipRole, holder: Address) -> Outcome<()> {
        let id: KeyId = key.key_id();
        state(
            self.ledger
                .add_membership(id, Membership::new(role, holder)),
            "membership",
        )
    }

    /// Apply one step of a setup, or hand back a `block` step.
    pub fn step<'s>(&mut self, step: &'s Value) -> Outcome<Step<'s>> {
        let (name, body) = (step.as_object())
            .and_then(|map| map.iter().next())
            .ok_or_else(|| failed("a step is not an object of one member"))?;
        match name.as_str() {
            "block" => return Ok(Step::Block(body)),
            "fund" => {
                // A credit that is counted as issued: the stand-in for the genesis issuance. A
                // setup funds ROOT only; another asset is credited by a creation in a block.
                if body.get("asset").is_some_and(|asset| *asset != "ROOT") {
                    return Err(failed("a fund step of an asset other than ROOT"));
                }
                let address = self.named(text(body, "account")?)?;
                let amount = Amount::new(wide(body, "amount")?);
                state(self.ledger.record_issued(AssetId::ROOT, amount), "fund")?;
                state(self.ledger.credit(address, AssetId::ROOT, amount), "fund")?;
            }
            "auth" => {
                let account = text(body, "account")?;
                let address = self.named(account)?;
                let nonce = number(body, "nonce")?;
                let listed: Vec<&str> = match body.get("keys") {
                    None => vec![account],
                    Some(keys) => (keys.as_array().into_iter().flatten())
                        .map(|key| key.as_str().ok_or_else(|| failed("a key label")))
                        .collect::<Outcome<_>>()?,
                };
                let keys: Vec<AnyPublicKey> = (listed.iter())
                    .map(|label| self.key_of(label))
                    .collect::<Outcome<_>>()?;
                let auth = match (text(body, "kind")?, keys.as_slice()) {
                    ("key", [account]) => {
                        self.add(account, MembershipRole::Account, address)?;
                        AuthRecord::Key(account.clone())
                    }
                    ("key2", [account, second]) => {
                        self.add(account, MembershipRole::Account, address)?;
                        self.add(second, MembershipRole::Second, address)?;
                        self.add(second, MembershipRole::Proven, address)?;
                        AuthRecord::KeyAndSecond {
                            account: account.clone(),
                            second: second.clone(),
                        }
                    }
                    ("multisig", members) if !members.is_empty() => {
                        for member in members {
                            self.add(member, MembershipRole::Member, address)?;
                        }
                        let threshold = u8::try_from(number(body, "threshold")?)
                            .map_err(|_| failed("a threshold above 255"))?;
                        AuthRecord::Multisig {
                            threshold,
                            members: members.to_vec(),
                        }
                    }
                    (kind, _) => return Err(failed(format!("an auth step of kind {kind}"))),
                };
                let change = self.ledger.modify_account(address, |account| {
                    account.set_nonce(nonce);
                    account.set_auth(auth);
                    Ok(())
                });
                state(change, "auth")?;
            }
            "membership" | "reserve_key" => {
                let holder = self.named(text(body, "holder")?)?;
                let key = self.key_of(text(body, "key")?)?;
                let role = match (name.as_str(), text(body, "role")?) {
                    ("membership", "account") => MembershipRole::Account,
                    ("membership", "second") => MembershipRole::Second,
                    ("membership", "proven") => MembershipRole::Proven,
                    ("membership", "member") => MembershipRole::Member,
                    (_, "consensus") => MembershipRole::Consensus,
                    (_, "node") => MembershipRole::Node,
                    (_, role) => return Err(failed(format!("a {name} step of role {role}"))),
                };
                self.add(&key, role, holder)?;
            }
            other => return Err(failed(format!("a setup step {other}"))),
        }
        Ok(Step::Applied)
    }
}

/// The names of a record's digest sections, in the order of its combined hash.
pub const SECTIONS: [&str; 5] = ["supply", "accounts", "key_index", "assets", "escrow"];

/// The section hashes of `ledger` in the order of [`SECTIONS`], `None` for a section the ledger
/// does not hold: the state crate's own function, which the whole-state digest calls too, so the
/// payloads are written once, there.
pub fn sections(ledger: &Ledger) -> Outcome<[Option<[u8; 32]>; 5]> {
    heartwood_state::digest::ledger_sections(ledger)
        .map(|sections| sections.hashes())
        .map_err(|e| failed(format!("the sections of the ledger: {e}")))
}

/// The model's combined hash of a record's digest: `TH("heartwood/csd2/height/v1", u32 height ‖
/// the section hashes present)`, which is the state digest's own function over fewer sections.
pub fn combined(height: u32, sections: &[Option<[u8; 32]>; 5]) -> [u8; 32] {
    let present: Vec<[u8; 32]> = sections.iter().flatten().copied().collect();
    heartwood_state::digest::height_digest_of(height, &present)
}
