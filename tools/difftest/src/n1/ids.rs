//! This release's identities and the transactions of a scenario's intents, built with the
//! production builders and real ML-DSA-65 signatures (no stand-in, no altered byte).
//!
//! Keys are derived from the scenario's seed and a label (`a1/account/0`, `v7/consensus/2`, ...):
//! the same scenario gives the same keys on every run. An account's address is the address of its
//! first account key, so a rotation does not move it. The tracker below follows what each account
//! and validator holds (nonce, key generation, multisig members, pending consensus key), so that
//! the next transaction is signed by the right keys; it is advanced only for transactions the chain
//! accepted.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::builders::{
    BuildError, Builder, assemble_genesis, genesis_issue,
};
use heartwood_crypto::transactions::types::{Operation, ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, UnsignedTransaction};
use heartwood_primitives::mldsa::selftest;
use heartwood_primitives::signing::{self, ceremony_id};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole, MlDsaSeed,
    SigningContext, SigningScope, SigningTag,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Res;
use super::mapping::{K, SEATS, id_validator_name};
use super::scenario::{Intent, Kind, UpdateRole, validator_position};

/// The chain id of the development network.
pub const CHAIN_ID: u64 = 27_668;
/// The development network's name.
pub const NETWORK: &str = "iceroot-devnet";
/// The ceremony epoch of the development network (seconds).
pub const EPOCH: u32 = 1_767_225_600;
/// One ROOT in base units.
pub const ONE_ROOT: u128 = 1_000_000_000_000_000_000;
/// The development genesis allocations, in ROOT (genesis.md, Profiles).
pub const ALLOCATIONS: [u128; 3] = [34_000_000, 33_000_000, 33_000_000];
/// The roles of the three genesis wallets, in the order of [`ALLOCATIONS`].
pub const WALLETS: [&str; 3] = ["funder", "wallet2", "wallet3"];
/// The donation recipients' share, in basis points each (the previous release's development
/// profile gives two recipients 500 each).
pub const DONATION_BP: u16 = 500;

/// The start of the seed of a scenario whose `p<index>` accounts hold the keys of the asset
/// harness's pool.
pub const POOL_SEED: &str = "ac-pool/";

/// The seed text of the pool's keys: `SHA-256(prefix || index as 8 bytes, little-endian)` (the same
/// derivation as `model::key_pool`; a test of the asset mix holds the two equal).
pub const POOL_SEED_PREFIX: &[u8] = b"heartwood ac pool seed/";

/// The secret keys of one scenario, derived on demand and kept.
pub struct Identity {
    seed: String,
    secrets: BTreeMap<String, AnySecretKey>,
}

impl Identity {
    /// The identities of the scenario seeded `seed`. Runs the verifier's self-test once, as every
    /// signer of the node does before it signs.
    pub fn new(seed: &str) -> Res<Identity> {
        selftest::run().map_err(|e| format!("the verifier's self-test failed: {e:?}"))?;
        Ok(Identity {
            seed: seed.to_owned(),
            secrets: BTreeMap::new(),
        })
    }

    /// The scenario's seed.
    pub fn seed(&self) -> &str {
        &self.seed
    }

    fn derive(&self, label: &str) -> AnySecretKey {
        // A chain of the asset mix names its accounts `p<index>`: the key of such an account is the
        // key of the same index in the asset harness's pool (its public seeds), so the transactions
        // the model signs from the pool are the accounts' own.
        if let Some(index) = self.pool_index_of(label) {
            let mut hasher = Sha256::new();
            hasher.update(POOL_SEED_PREFIX);
            hasher.update(index.to_le_bytes());
            let bytes: [u8; 32] = hasher.finalize().into();
            return AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"heartwood n1 key/");
        hasher.update(self.seed.as_bytes());
        hasher.update(b"/");
        hasher.update(label.as_bytes());
        let bytes: [u8; 32] = hasher.finalize().into();
        AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)))
    }

    /// The pool index a label stands for: `p<index>/account/0` on a scenario whose seed starts with
    /// [`POOL_SEED`].
    fn pool_index_of(&self, label: &str) -> Option<u64> {
        if !self.seed.starts_with(POOL_SEED) {
            return None;
        }
        let digits = label.strip_prefix('p')?.strip_suffix("/account/0")?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }

    /// The secret key labelled `label`.
    pub fn secret(&mut self, label: &str) -> &AnySecretKey {
        if !self.secrets.contains_key(label) {
            let key = self.derive(label);
            self.secrets.insert(label.to_owned(), key);
        }
        &self.secrets[label]
    }

    /// The public key labelled `label`.
    pub fn public(&mut self, label: &str) -> AnyPublicKey {
        heartwood_crypto::transactions::public_key_of(self.secret(label))
    }

    /// The address of the key labelled `label`.
    pub fn address_of_label(&mut self, label: &str) -> Address {
        Address::from_public_key(&self.public(label))
    }

    /// The address of a role: the address of its first account key.
    pub fn address(&mut self, role: &str) -> Address {
        self.address_of_label(&format!("{role}/account/0"))
    }

    /// The key id of the key labelled `label`.
    pub fn key_id(&mut self, label: &str) -> KeyId {
        let key = self.public(label);
        KeyId::of(key.scheme(), key.as_bytes())
    }
}

/// What the chain holds of one account that the next transaction depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountTrack {
    /// The nonce of the last accepted transaction.
    pub nonce: u64,
    /// The generation of the account key that signs.
    pub key_gen: u32,
    /// The multisig registration, if the account is one.
    pub multisig: Option<Multisig>,
}

/// A multisig account's members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Multisig {
    /// The threshold.
    pub threshold: u8,
    /// How many members.
    pub members: u8,
    /// The generation of the member keys.
    pub generation: u32,
}

/// What the chain holds of one validator's keys.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidatorTrack {
    /// The generation of the consensus key in force.
    pub consensus_gen: u32,
    /// A consensus key not in force yet: its generation and the round whose start enacts it (by
    /// height; rounds by slot read `pending_since`).
    pub pending: Option<(u32, u32)>,
    /// The height of the block that carries the pending key (rounds by slot decide from it).
    pub pending_since: u32,
    /// The generation of the node key.
    pub node_gen: u32,
}

/// The tracker of the whole scenario.
#[derive(Debug, Clone, Default)]
pub struct Tracker {
    /// The accounts by role.
    pub accounts: BTreeMap<String, AccountTrack>,
    /// The validators by role (genesis positions `v<N>` and validators a scenario registers).
    pub validators: BTreeMap<String, ValidatorTrack>,
}

impl Tracker {
    /// The tracker at the end of genesis: every genesis validator has sent its registration
    /// (nonce 1, key carried) and holds generation 0 of each key.
    pub fn after_genesis() -> Tracker {
        let mut t = Tracker::default();
        for position in 1..=SEATS {
            let role = format!("v{position}");
            t.accounts.insert(
                role.clone(),
                AccountTrack {
                    nonce: 1,
                    key_gen: 0,
                    multisig: None,
                },
            );
            t.validators.insert(role, ValidatorTrack::default());
        }
        t
    }

    fn account(&mut self, role: &str) -> &mut AccountTrack {
        self.accounts
            .entry(role.to_owned())
            .or_insert(AccountTrack {
                nonce: 0,
                key_gen: 0,
                multisig: None,
            })
    }
}

/// The round whose start enacts a consensus key carried in the block at `height`
/// (`operations.md`, VALIDATOR_UPDATE): the next round, or the one after for a round's last block.
pub fn enactment_round(height: u32, seats: u32) -> u32 {
    let round = height.div_ceil(seats);
    if height == round * seats {
        round + 2
    } else {
        round + 1
    }
}

/// A transaction built for an intent, with what its acceptance changes.
pub struct Built {
    /// The index of the intent.
    pub intent: usize,
    /// The sender's role.
    pub sender: String,
    /// The bytes of the transaction (U then W).
    pub bytes: Vec<u8>,
    /// The change to the tracker when the chain accepts it.
    pub effect: Effect,
}

/// What the acceptance of a transaction changes in the tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Only the nonce.
    Nonce,
    /// The account key is replaced by the next generation.
    Rotate,
    /// A consensus key is pending.
    UpdateConsensus,
    /// The node key is replaced by the next generation.
    UpdateNode,
    /// The account becomes this multisig.
    Multisig(Multisig),
    /// The account registered as a validator under its own role.
    Registered,
    /// A stored transaction placed as it is ([`Kind::Raw`]): the tracker keeps nothing for it.
    Stored,
}

/// What the supplier of a raw intent with no bytes is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupplyAsk {
    /// The intent's index in the scenario.
    pub intent: usize,
    /// The height of the block that carries it.
    pub height: u32,
    /// The id of the chain's genesis block, which every signature of the chain covers.
    pub genesis_hash: [u8; 32],
}

/// A function that gives the bytes of a raw intent.
pub type Supplier = Box<dyn FnMut(&SupplyAsk) -> Res<Vec<u8>>>;

thread_local! {
    static SUPPLIER: std::cell::RefCell<Option<Supplier>> = const { std::cell::RefCell::new(None) };
}

/// Set (or, with `None`, clear) the supplier of the raw intents with no bytes on this thread.
pub fn set_supplier(supplier: Option<Supplier>) {
    SUPPLIER.with(|slot| *slot.borrow_mut() = supplier);
}

fn supply(ask: &SupplyAsk) -> Res<Vec<u8>> {
    SUPPLIER.with(|slot| match slot.borrow_mut().as_mut() {
        Some(supplier) => supplier(ask),
        None => Err(format!(
            "intent {}: a raw intent with no bytes and no supplier",
            ask.intent
        )),
    })
}

/// How a chain's transactions are signed: the chain's identity and the rules the codec applies.
pub struct Signing {
    /// The scope above height 1.
    pub scope: SigningScope,
    /// The codec rules of an ordinary block.
    pub rules: TxRules,
}

impl Signing {
    /// The signing of a chain whose genesis block has the id `genesis_id`.
    pub fn new(genesis_id: [u8; 32]) -> Signing {
        Signing {
            scope: SigningScope {
                chain: ChainIdentity {
                    chain_id: CHAIN_ID,
                    genesis_hash: genesis_id,
                    hrp: Hrp::Tice,
                },
                context: SigningContext::Chain,
            },
            rules: TxRules::default(),
        }
    }
}

fn proven(
    builder: &Builder<'_>,
    role: KeyRole,
    secret: &AnySecretKey,
) -> Res<heartwood_crypto::transactions::types::ProvenKey> {
    builder
        .prove(role, secret)
        .map_err(|e| format!("proof of possession: {e}"))
}

/// The result of building an intent: a transaction, or the production builder's own refusal of
/// the body (a vote of the wrong shape, a name that is not letters). A refused body is never
/// written: the refusal is this release's verdict on the intent.
pub enum Attempt {
    /// The transaction was built.
    Built(Built),
    /// The production body reader refused the intent.
    Refused {
        /// The index of the intent.
        intent: usize,
        /// The refusal code.
        code: String,
    },
}

/// The refusal code of a builder error, if the error is a refusal of the intent's contents: the
/// body reader's or decoder's own code, and `bad_name` for a name that is not 1 to 20 lower case
/// letters. Any other error (a memo, a signing failure) is not a verdict.
pub fn refusal_code(error: &BuildError) -> Option<String> {
    match error {
        BuildError::Name(_) => Some("bad_name".to_owned()),
        other => other.code().map(str::to_owned),
    }
}

/// Build the transaction of `intent`. `nonce_ahead` counts the transactions of the same sender
/// already built for the same block (they are taken as accepted, so the nonce goes on from them),
/// and `rotations_ahead` the key rotations among them: the chain applies a block's transactions in
/// order, so a later transaction of the sender is signed by the key the rotation before it put in
/// force, and a later rotation moves on to the key after that one.
pub fn build(
    ids: &mut Identity,
    tracker: &Tracker,
    sg: &Signing,
    intent: &Intent,
    nonce_ahead: u64,
    rotations_ahead: u32,
) -> Res<Attempt> {
    let sender_role = intent.sender.clone();
    // The hook of the asset mix: a transaction the model built and signed is placed as it is stored.
    // A raw intent with no bytes is supplied when its block is built, by the supplier the asset mix
    // set (the transaction signs the genesis block's id, which a chain knows only once it is made).
    if let Kind::Raw { bytes } = &intent.kind {
        let bytes = if bytes.is_empty() {
            supply(&SupplyAsk {
                intent: intent.index,
                height: intent.at,
                genesis_hash: sg.scope.chain.genesis_hash,
            })?
        } else {
            bytes.clone()
        };
        return Ok(Attempt::Built(Built {
            intent: intent.index,
            sender: sender_role,
            bytes,
            effect: Effect::Stored,
        }));
    }
    let sender_address = ids.address(&sender_role);
    let mut held = tracker
        .accounts
        .get(&sender_role)
        .cloned()
        .unwrap_or(AccountTrack {
            nonce: 0,
            key_gen: 0,
            multisig: None,
        });
    held.key_gen += rotations_ahead;
    let nonce = held.nonce + nonce_ahead + 1;
    let fee = Amount::new(
        intent
            .id_fee()
            .checked_mul(K)
            .ok_or("the fee does not fit")?,
    );
    let builder = Builder::new(sender_address, nonce, fee, &sg.scope, &sg.rules);
    let mut effect = Effect::Nonce;
    let made: Result<UnsignedTransaction<Operation>, BuildError> = match &intent.kind {
        Kind::Transfer { to } => {
            let outputs: Vec<(Address, Amount)> = to
                .iter()
                .map(|(r, a)| {
                    Ok((
                        ids.address(r),
                        Amount::new(a.checked_mul(K).ok_or("amount")?),
                    ))
                })
                .collect::<Res<_>>()?;
            builder.transfer(&outputs)
        }
        Kind::Burn { amount } => builder.burn(Amount::new(amount.checked_mul(K).ok_or("amount")?)),
        Kind::Vote { votes } => {
            let names: Vec<(String, u16)> = votes
                .iter()
                .map(|(r, p)| {
                    // a genesis validator by its role; any other text is the name a validator registered
                    // under after the genesis block (the production builder reads it as a name)
                    let name = validator_position(r).map_or_else(|| r.clone(), id_validator_name);
                    let bp = u16::try_from(p * 100).map_err(|_| "percent")?;
                    Ok((name, bp))
                })
                .collect::<Res<_>>()?;
            let refs: Vec<(&str, u16)> = names.iter().map(|(n, b)| (n.as_str(), *b)).collect();
            builder.vote(&refs)
        }
        Kind::Rotate => {
            let label = format!("{sender_role}/account/{}", held.key_gen + 1);
            let secret = ids.secret(&label);
            let key = proven(&builder, KeyRole::Account, secret)?;
            effect = Effect::Rotate;
            builder.key_rotate(RotateTarget::Account, key)
        }
        Kind::Update { role } => {
            let track = tracker
                .validators
                .get(&sender_role)
                .cloned()
                .unwrap_or_default();
            let (key_role, word, generation) = match role {
                UpdateRole::Consensus => (
                    KeyRole::Consensus,
                    "consensus",
                    track.pending.map_or(track.consensus_gen, |(g, _)| g) + 1,
                ),
                UpdateRole::Node => (KeyRole::Node, "node", track.node_gen + 1),
            };
            let label = format!("{sender_role}/{word}/{generation}");
            let secret = ids.secret(&label);
            let key = proven(&builder, key_role, secret)?;
            effect = match role {
                UpdateRole::Consensus => Effect::UpdateConsensus,
                UpdateRole::Node => Effect::UpdateNode,
            };
            builder.validator_update(key_role, key)
        }
        Kind::Resign { permanent } => builder.validator_resign(if *permanent {
            ResignKind::Permanent
        } else {
            ResignKind::Temporary
        }),
        Kind::Multisig { threshold, members } => {
            let generation = held.multisig.as_ref().map_or(1, |m| m.generation + 1);
            let keys: Vec<AnyPublicKey> = (0..*members)
                .map(|i| ids.public(&format!("{sender_role}/member/{generation}/{i}")))
                .collect();
            effect = Effect::Multisig(Multisig {
                threshold: *threshold,
                members: *members,
                generation,
            });
            builder.multisig_register(*threshold, &keys)
        }
        Kind::Register { name } => {
            let consensus = proven(
                &builder,
                KeyRole::Consensus,
                ids.secret(&format!("{sender_role}/consensus/0")),
            )?;
            let node = proven(
                &builder,
                KeyRole::Node,
                ids.secret(&format!("{sender_role}/node/0")),
            )?;
            effect = Effect::Registered;
            builder.validator_register(name.as_deref(), consensus, node)
        }
        Kind::NameRegister { name } => builder.name_register(name),
        Kind::ShareDeclare {
            share_bp,
            days,
            payout,
        } => {
            let payout = ids.address(payout);
            builder.share_declare(*share_bp, *days, payout)
        }
        Kind::Raw { .. } => {
            return Err("a raw transaction is placed before any builder runs".into());
        }
        Kind::Missed { .. } => return Err("a missed step is not a transaction".into()),
    };
    let unsigned = match made {
        Ok(unsigned) => unsigned,
        Err(error) => {
            return match refusal_code(&error) {
                Some(code) => Ok(Attempt::Refused {
                    intent: intent.index,
                    code,
                }),
                None => Err(format!("intent {}: {error}", intent.index)),
            };
        }
    };
    let bytes = sign(ids, &builder, &unsigned, &sender_role, &held)?
        .bytes()
        .to_vec();
    Ok(Attempt::Built(Built {
        intent: intent.index,
        sender: sender_role,
        bytes,
        effect,
    }))
}

fn sign(
    ids: &mut Identity,
    builder: &Builder<'_>,
    unsigned: &UnsignedTransaction<Operation>,
    role: &str,
    held: &AccountTrack,
) -> Res<Transaction<Operation>> {
    // Make every key first (the map borrows `ids` mutably), then borrow them together.
    let labels: Vec<(u8, String)> = match &held.multisig {
        Some(m) => (0..m.threshold)
            .map(|i| (i, format!("{role}/member/{}/{i}", m.generation)))
            .collect(),
        None => vec![(0, format!("{role}/account/{}", held.key_gen))],
    };
    for (_, label) in &labels {
        ids.secret(label);
    }
    let keys: Vec<MemberKey<'_>> = labels
        .iter()
        .map(|(member, label)| MemberKey {
            member: *member,
            secret: &ids.secrets[label],
        })
        .collect();
    builder
        .sign(unsigned, &keys)
        .map_err(|e| format!("signing for {role}: {e}"))
}

/// Advance the tracker for an accepted transaction included in the block at `height`.
pub fn commit(tracker: &mut Tracker, built: &Built, height: u32) {
    if built.effect == Effect::Stored {
        return;
    }
    let account = tracker.account(&built.sender);
    account.nonce += 1;
    match &built.effect {
        Effect::Nonce => {}
        Effect::Rotate => account.key_gen += 1,
        Effect::Multisig(m) => account.multisig = Some(m.clone()),
        Effect::UpdateConsensus => {
            let track = tracker.validators.entry(built.sender.clone()).or_default();
            let generation = track.pending.map_or(track.consensus_gen, |(g, _)| g) + 1;
            track.pending = Some((generation, enactment_round(height, SEATS)));
            track.pending_since = height;
        }
        Effect::UpdateNode => {
            tracker
                .validators
                .entry(built.sender.clone())
                .or_default()
                .node_gen += 1
        }
        Effect::Registered => {
            tracker.validators.entry(built.sender.clone()).or_default();
        }
        Effect::Stored => {}
    }
}

/// The label of the consensus key that signs blocks of `round` for the validator `role`.
pub fn consensus_label(tracker: &Tracker, role: &str, round: u32) -> String {
    let track = tracker.validators.get(role).cloned().unwrap_or_default();
    let generation = match track.pending {
        Some((g, at)) if at <= round => g,
        _ => track.consensus_gen,
    };
    format!("{role}/consensus/{generation}")
}

/// Fold the enactments of the rounds up to `round` into the tracker (a pending key whose round has
/// started becomes the key in force).
pub fn enact(tracker: &mut Tracker, round: u32) {
    for track in tracker.validators.values_mut() {
        if let Some((generation, at)) = track.pending
            && at <= round
        {
            track.consensus_gen = generation;
            track.pending = None;
        }
    }
}

/// Rounds by slot: whether the consensus key carried by the block at height `since` is enacted at the
/// start of round `opened`, which the block after the parent (`parent_height`, `parent_round`) opens.
/// A key carried before the parent is due at the first round start after its block; a key carried by
/// the parent itself, the last block of its round, is due only when a whole round stayed empty.
pub fn key_due_by_slot(since: u32, parent_height: u32, parent_round: u32, opened: u32) -> bool {
    since != parent_height || opened.saturating_sub(parent_round) >= 2
}

/// Rounds by slot: fold into the tracker the pending consensus keys that the start of round `opened`
/// enacts (the block that opens a round does this before it is signed).
pub fn enact_by_slot(tracker: &mut Tracker, parent_height: u32, parent_round: u32, opened: u32) {
    for track in tracker.validators.values_mut() {
        if let Some((generation, _)) = track.pending
            && key_due_by_slot(track.pending_since, parent_height, parent_round, opened)
        {
            track.consensus_gen = generation;
            track.pending = None;
        }
    }
}

/// The label of the consensus key in force for the validator `role` now (rounds by slot, after the
/// enactments of the block's round start).
pub fn enacted_label(tracker: &Tracker, role: &str) -> String {
    let generation = tracker
        .validators
        .get(role)
        .map_or(0, |track| track.consensus_gen);
    format!("{role}/consensus/{generation}")
}

/// The genesis block's transactions, signed, and the ceremony id they are signed under.
pub struct GenesisBuild {
    /// The ceremony id.
    pub ceremony: [u8; 32],
    /// The nonce the ceremony id is made from.
    pub nonce: [u8; 32],
    /// The transactions' bytes in block order.
    pub transactions: Vec<Vec<u8>>,
    /// The donation recipients with their basis points, in increasing address order.
    pub donations: Vec<([u8; 32], u16)>,
}

/// Build the development genesis: the three allocations and 53 validators named
/// `validatoraa`..`validatorca` (genesis.md, Profiles).
pub fn genesis(ids: &mut Identity) -> Res<GenesisBuild> {
    let nonce: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(b"heartwood n1 ceremony/");
        h.update(ids.seed().as_bytes());
        h.finalize().into()
    };
    let ceremony =
        ceremony_id(CHAIN_ID, NETWORK, EPOCH, &nonce).map_err(|e| format!("ceremony id: {e:?}"))?;
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: CHAIN_ID,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(ceremony),
    };
    let rules = TxRules::default().for_genesis();
    // The issuance: one wallet each; the first is the scenario's `funder`.
    let lines: Vec<(Address, Amount)> = WALLETS
        .iter()
        .zip(ALLOCATIONS)
        .map(|(role, root)| (ids.address(role), Amount::new(root * ONE_ROOT)))
        .collect();
    let issue = genesis_issue(&lines, &rules).map_err(|e| format!("genesis issuance: {e}"))?;
    let issue = assemble_genesis(&issue, &rules).map_err(|e| format!("genesis issuance: {e}"))?;
    let mut registrations: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for position in 1..=SEATS {
        let role = format!("v{position}");
        let sender = ids.address(&role);
        let builder = Builder::new(sender, 1, Amount::new(0), &scope, &rules);
        let consensus = proven(
            &builder,
            KeyRole::Consensus,
            ids.secret(&format!("{role}/consensus/0")),
        )?;
        let node = proven(
            &builder,
            KeyRole::Node,
            ids.secret(&format!("{role}/node/0")),
        )?;
        let unsigned = builder
            .validator_register(Some(&id_validator_name(position)), consensus, node)
            .map_err(|e| format!("registration of {role}: {e}"))?;
        let held = AccountTrack {
            nonce: 0,
            key_gen: 0,
            multisig: None,
        };
        let tx = sign(ids, &builder, &unsigned, &role, &held)?;
        registrations.push((*sender.as_bytes(), tx.bytes().to_vec()));
    }
    registrations.sort();
    let mut transactions = vec![issue.bytes().to_vec()];
    transactions.extend(registrations.into_iter().map(|(_, bytes)| bytes));
    let mut donations: Vec<([u8; 32], u16)> = (1..=2)
        .map(|i| {
            (
                *ids.address(&format!("donation{i}")).as_bytes(),
                DONATION_BP,
            )
        })
        .collect();
    donations.sort();
    Ok(GenesisBuild {
        ceremony,
        nonce,
        transactions,
        donations,
    })
}

/// The signature of the block `block_id` by the key labelled `label`, as the block witness holds it
/// (the scheme byte and length are the bridge's: only the signature bytes are returned).
pub fn sign_block(
    ids: &mut Identity,
    signing_scope: &SigningScope,
    label: &str,
    block_id: &[u8; 32],
) -> Res<Vec<u8>> {
    let message = signing_scope.message(SigningTag::Block, block_id);
    let signature = signing::sign(ids.secret(label), &message)
        .map_err(|e| format!("block signature: {e:?}"))?;
    Ok(signature.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enactment_follows_the_rounds_last_block_rule() {
        assert_eq!(enactment_round(1, 53), 2);
        assert_eq!(enactment_round(52, 53), 2);
        assert_eq!(enactment_round(53, 53), 3);
        assert_eq!(enactment_round(54, 53), 3);
        assert_eq!(enactment_round(106, 53), 4);
    }

    #[test]
    fn keys_are_the_same_for_a_seed_and_differ_between_labels_and_seeds() {
        let mut a = Identity::new("s1").unwrap();
        let mut b = Identity::new("s1").unwrap();
        let mut c = Identity::new("s2").unwrap();
        assert_eq!(a.address("a1"), b.address("a1"));
        assert_ne!(a.address("a1"), a.address("a2"));
        assert_ne!(a.address("a1"), c.address("a1"));
        // A rotation does not move an address: it is the first account key's.
        assert_eq!(a.address("a1"), a.address_of_label("a1/account/0"));
    }

    #[test]
    fn the_tracker_follows_rotations_updates_and_enactments() {
        let mut t = Tracker::after_genesis();
        let make = |sender: &str, effect: Effect| Built {
            intent: 0,
            sender: sender.into(),
            bytes: vec![],
            effect,
        };
        commit(&mut t, &make("v3", Effect::UpdateConsensus), 10);
        assert_eq!(t.validators["v3"].pending, Some((1, 2)));
        assert_eq!(consensus_label(&t, "v3", 1), "v3/consensus/0");
        assert_eq!(consensus_label(&t, "v3", 2), "v3/consensus/1");
        enact(&mut t, 2);
        assert_eq!(t.validators["v3"].consensus_gen, 1);
        assert_eq!(t.validators["v3"].pending, None);
        commit(&mut t, &make("a1", Effect::Rotate), 11);
        assert_eq!(
            t.accounts["a1"],
            AccountTrack {
                nonce: 1,
                key_gen: 1,
                multisig: None
            }
        );
        assert_eq!(t.accounts["v3"].nonce, 2);
    }

    #[test]
    fn a_body_the_reader_refuses_is_a_refusal_with_its_code_and_a_bad_name_is_bad_name() {
        use super::super::scenario::Scenario;
        let doc = |intent: serde_json::Value| {
            Scenario::from_value(&serde_json::json!({
                "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 1,
                "tier": "rounds", "accounts": ["a1"], "intents": [intent],
            }))
            .unwrap()
        };
        let mut ids = Identity::new("refusals").unwrap();
        let signing = Signing::new([1; 32]);
        let tracker = Tracker::default();
        let two = doc(serde_json::json!(
            {"at": 3, "kind": "vote", "sender": "a1", "votes": [["v1", 50], ["v2", 50]]}
        ));
        match build(&mut ids, &tracker, &signing, &two.intents[0], 0, 0).unwrap() {
            Attempt::Refused { intent, code } => {
                assert_eq!(intent, 0);
                assert_eq!(code, "count_out_of_range");
            }
            Attempt::Built(_) => panic!("two entries must be refused"),
        }
        let name = doc(serde_json::json!(
            {"at": 3, "kind": "name_register", "sender": "a1", "name": "bad1name", "pq": "absent"}
        ));
        match build(&mut ids, &tracker, &signing, &name.intents[0], 0, 0).unwrap() {
            Attempt::Refused { code, .. } => assert_eq!(code, "bad_name"),
            Attempt::Built(_) => panic!("a name with a digit must be refused"),
        }
        let fine = doc(serde_json::json!(
            {"at": 3, "kind": "name_register", "sender": "a1", "name": "alice", "pq": "absent"}
        ));
        assert!(matches!(
            build(&mut ids, &tracker, &signing, &fine.intents[0], 0, 0).unwrap(),
            Attempt::Built(_)
        ));
    }

    /// The key a built rotation moves to, and whether the key labelled `signer` signed it.
    fn rotation_to_and_signed_by(
        bytes: &[u8],
        sg: &Signing,
        ids: &mut Identity,
        signer: &str,
    ) -> (AnyPublicKey, bool) {
        use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, InputKind, Sampling};
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 0 },
            consensus_objects: AfterAccept,
        };
        let tx = Transaction::<Operation>::decode(bytes, &sg.rules).unwrap();
        let Operation::KeyRotate(rotation) = &tx.unsigned().operation else {
            panic!("a rotation was built");
        };
        let message = tx.signing_message(&sg.scope);
        let signed = signing::verify(
            &policy,
            InputKind::Transaction,
            &ids.public(signer),
            &message,
            &tx.witnesses()[0].signature,
        );
        (rotation.key.key.clone(), signed)
    }

    #[test]
    fn two_rotations_of_one_account_in_one_block_go_on_from_each_other() {
        use super::super::scenario::Scenario;
        let doc = Scenario::from_value(&serde_json::json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 1,
            "tier": "rounds", "accounts": ["a1"],
            "intents": [{"at": 3, "kind": "rotate", "sender": "a1"}, {"at": 3, "kind": "rotate", "sender": "a1"}],
        }))
        .unwrap();
        let mut ids = Identity::new("two-rotations").unwrap();
        let sg = Signing::new([1; 32]);
        let mut tracker = Tracker::default();
        tracker.accounts.insert(
            "a1".into(),
            AccountTrack {
                nonce: 5,
                key_gen: 0,
                multisig: None,
            },
        );
        let bytes = |attempt: Attempt| match attempt {
            Attempt::Built(built) => {
                assert_eq!(built.effect, Effect::Rotate);
                built.bytes
            }
            Attempt::Refused { .. } => panic!("a rotation is built"),
        };
        let first = bytes(build(&mut ids, &tracker, &sg, &doc.intents[0], 0, 0).unwrap());
        // The same block, the sender's second transaction: one rotation is ahead of it.
        let second = bytes(build(&mut ids, &tracker, &sg, &doc.intents[1], 1, 1).unwrap());
        let (to_first, by_first) = rotation_to_and_signed_by(&first, &sg, &mut ids, "a1/account/0");
        let (to_second, by_second) =
            rotation_to_and_signed_by(&second, &sg, &mut ids, "a1/account/1");
        assert!(by_first, "the first rotation is signed by the key in force");
        assert!(
            by_second,
            "the second is signed by the key the first put in force"
        );
        assert_eq!(to_first, ids.public("a1/account/1"));
        assert_eq!(to_second, ids.public("a1/account/2"));
        assert_ne!(
            to_first, to_second,
            "a rotation never goes to the key it replaces"
        );
        // With no rotation ahead the recipe would draw the same target twice: this is what the
        // count prevents.
        let again = bytes(build(&mut ids, &tracker, &sg, &doc.intents[1], 1, 0).unwrap());
        let (to_again, _) = rotation_to_and_signed_by(&again, &sg, &mut ids, "a1/account/0");
        assert_eq!(to_again, to_first);
    }

    #[test]
    fn a_stored_transaction_is_placed_as_it_is_and_the_tracker_keeps_nothing_for_it() {
        use super::super::scenario::Scenario;
        let bytes = vec![0xA5_u8; 37];
        let doc = Scenario::from_value(&serde_json::json!({
            "format": "heartwood-n1-scenario/1", "name": "t", "seed": "s", "rounds": 1,
            "tier": "rounds", "accounts": ["a1"],
            "intents": [{"at": 3, "kind": "raw", "sender": "a1", "hex": "a5".repeat(37), "id": "refused:decode"}],
        }))
        .unwrap();
        assert_eq!(
            doc.intents[0].kind,
            Kind::Raw {
                bytes: bytes.clone()
            }
        );
        assert!(doc.intents[0].is_transaction());
        // The scenario writes back as it was read.
        assert_eq!(Scenario::from_value(&doc.to_value()).unwrap(), doc);
        let mut ids = Identity::new("stored").unwrap();
        let sg = Signing::new([1; 32]);
        let mut tracker = Tracker::default();
        let built = match build(&mut ids, &tracker, &sg, &doc.intents[0], 0, 0).unwrap() {
            Attempt::Built(built) => built,
            Attempt::Refused { .. } => panic!("a stored transaction is not refused by a builder"),
        };
        assert_eq!(built.bytes, bytes);
        assert_eq!(built.effect, Effect::Stored);
        commit(&mut tracker, &built, 3);
        assert!(
            tracker.accounts.is_empty(),
            "no account is made for a stored transaction"
        );
    }

    #[test]
    fn the_genesis_has_an_issuance_and_fifty_three_registrations_in_sender_order() {
        let mut ids = Identity::new("genesis-test").unwrap();
        let g = genesis(&mut ids).unwrap();
        assert_eq!(g.transactions.len(), 1 + SEATS as usize);
        assert_eq!(g.donations.len(), 2);
        assert!(g.donations[0].0 < g.donations[1].0);
        let again = genesis(&mut Identity::new("genesis-test").unwrap()).unwrap();
        assert_eq!(g.ceremony, again.ceremony);
        // The issuance is deterministic; the registrations carry hedged signatures and differ.
        assert_eq!(g.transactions[0], again.transactions[0]);
    }
}
