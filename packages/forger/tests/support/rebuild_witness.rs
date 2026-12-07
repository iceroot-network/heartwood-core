//! The scene of the first-start rebuild tests: a network whose forger has made the first rounds,
//! and a second forger of the same validators started with no record under the first-start flag,
//! so that it rebuilds the record of the validator it signs for from that validator's latest block
//! on the relay's chain.
//!
//! Every block here is built by the production path: the blocks of the chain by the forger, the
//! one block of another signer by the forger crate's block builder (`assemble`, `seal`) and a
//! second, ordinary key. No byte of a block is altered after it is signed. The module is shared by
//! `fin_rebuild_witness.rs` and `rebuild_witness_unlisted.rs`, which include it with the
//! processor's test network (`common`) and `lifted_chain.rs`.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use heartwood_crypto::blocks::{BlockWitness, decode_block};
use heartwood_crypto::transactions::public_key_of;
use heartwood_forger::attestation::Schedule;
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal};
use heartwood_forger::forger_service::{ForgeValidator, ForgerService, ValidatorKey};
use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, record_path};
use heartwood_forger::{KeySignError, KeySigner};
use heartwood_primitives::mldsa::{
    AnyPublicKey, AnySignature, InputKind, MlDsaSeed, VerifyOutcome,
};
use heartwood_primitives::signing::{SigningMessage, sign, verify_outcome};
use heartwood_primitives::{Address, AnySecretKey, SigningTag};

use super::common::{self, Net, Scratch};
use super::lifted_chain::{
    BLOCK_TIME, HeldKey, LiftedRelay, NetKey, World, first_start_service, hold_all, replace_key,
};

/// The record lines a signer found on disk at each of its signatures: `None` for no file.
pub type Seen = Arc<Mutex<Vec<Option<String>>>>;

/// A signer that looks at the validator's record file when it signs, and signs as its inner signer.
pub struct Watching {
    pub inner: Arc<dyn KeySigner>,
    pub record: PathBuf,
    pub seen: Seen,
}

impl KeySigner for Watching {
    fn public_key(&self) -> AnyPublicKey {
        self.inner.public_key()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        let found = std::fs::read_to_string(&self.record).ok();
        self.seen.lock().unwrap().push(found);
        self.inner.sign(payload)
    }
}

/// A second, ordinary consensus key, which no validator of the network registers.
pub fn another_key() -> Arc<HeldKey> {
    Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    })
}

/// Whether the block witness of `bytes` verifies under `key`, as the chain's block signature does.
pub fn witness_verifies(net: &Net, bytes: &[u8], key: &AnyPublicKey) -> bool {
    let block = decode_block(bytes, |_, _| true, true).expect("a block");
    let BlockWitness::Signature(signature) = &block.witness else {
        panic!("an unsigned block");
    };
    let message = net
        .chain_scope
        .message(SigningTag::Block, block.id.as_bytes());
    verify_outcome(
        &common::POLICY,
        InputKind::ConsensusObject,
        key,
        &message,
        signature,
    ) == VerifyOutcome::Accepted
}

/// The scene: a network whose rounds 1 has been forged, and a first-start forger in a new
/// directory that holds every validator, `target`'s keys through signers that watch its record.
pub struct Scene {
    pub world: World,
    /// The validator whose record is rebuilt, its place among the network's validators.
    pub target: usize,
    pub validator: Address,
    /// The key the network registered for `target`.
    pub registered: AnyPublicKey,
    /// The replacement `target` named in its block of slot 1, active from round 2.
    pub replacement: Option<Arc<HeldKey>>,
    /// The height and the bytes of `target`'s latest block on the chain.
    pub latest: (u32, Vec<u8>),
    /// The slot of round 2 in which `target` forges.
    pub slot: u32,
    /// The first-start forger and its directory; no record of `target` is in it.
    pub service: ForgerService<LiftedRelay>,
    pub dir: Scratch,
    /// What the signers of `target` found of its record at each of their signatures.
    pub seen: Seen,
}

impl Scene {
    /// Round 1 forged by a forger of all the validators (slot 0 is the genesis block's), and the
    /// first-start forger over a new directory. With `update`, the producer of slot 1 names a
    /// replacement for its consensus key in its block, enacted by the start of round 2.
    pub async fn new(lifted: bool, update: bool, name: &str) -> Scene {
        Scene::build(lifted, update, false, name).await
    }

    /// The scene after a key update, where the first-start forger holds only the replacement key:
    /// the key the chain's block was signed by is not among its keys.
    pub async fn new_holding_only_the_replacement(lifted: bool, name: &str) -> Scene {
        Scene::build(lifted, true, true, name).await
    }

    async fn build(lifted: bool, update: bool, only_the_replacement: bool, name: &str) -> Scene {
        let world = World::new(lifted);
        let validator = world.producer_of(1);
        let target = world.index_of(&validator);
        let replacement = update.then(another_key);
        let held = |net: &Arc<Net>| hold_all(net, replacement.as_ref().map(|key| (target, key, 2)));
        let first_dir = Scratch::new(&format!("{name}-first"));
        let first = first_start_service(
            &world.net,
            &world.relay,
            &world.clock,
            &first_dir,
            held(&world.net),
        );
        if let Some(key) = &replacement {
            let transaction = world
                .relay
                .with_state(|state| replace_key(&world.net, state, target, &key.secret));
            world.relay.set_pool(&[transaction]);
        }
        assert_eq!(world.forged(&first, 1).await, 2);
        world.relay.set_pool(&[]);
        assert_eq!(world.forged(&first, 2).await, 3);
        assert_eq!(world.forged(&first, 3).await, 4);
        let latest_height = *world.relay.latest.lock().unwrap().get(&validator).unwrap();
        let bytes = world.relay.blocks.lock().unwrap()[&latest_height].clone();
        let slot = (4..8)
            .find(|slot| world.producer_of(*slot) == validator)
            .expect("the validator forges in round 2");
        // The forger that starts with no record of the validator.
        let dir = Scratch::new(&format!("{name}-restart"));
        let seen: Seen = Arc::default();
        let watch = |signer: Arc<dyn KeySigner>| -> Arc<dyn KeySigner> {
            Arc::new(Watching {
                inner: signer,
                record: record_path(&dir.dir, &validator),
                seen: seen.clone(),
            })
        };
        let mut validators = held(&world.net);
        let registered_signer: Arc<dyn KeySigner> = Arc::new(NetKey {
            net: world.net.clone(),
            index: target,
        });
        let registered_schedule = Schedule::new(0);
        let mut keys = vec![];
        match &replacement {
            Some(key) if only_the_replacement => {
                keys.push(ValidatorKey::new(watch(key.clone()), Schedule::new(2)));
            }
            Some(key) => {
                registered_schedule.set(0, Some(2));
                keys.push(ValidatorKey::new(
                    watch(registered_signer),
                    registered_schedule,
                ));
                keys.push(ValidatorKey::new(watch(key.clone()), Schedule::new(2)));
            }
            None => keys.push(ValidatorKey::new(
                watch(registered_signer),
                registered_schedule,
            )),
        }
        validators[target] = ForgeValidator {
            address: validator,
            keys,
        };
        let service = first_start_service(&world.net, &world.relay, &world.clock, &dir, validators);
        Scene {
            registered: public_key_of(&world.net.validators[target].consensus),
            world,
            target,
            validator,
            replacement,
            latest: (latest_height, bytes),
            slot,
            service,
            dir,
            seen,
        }
    }

    /// The record of the validator on disk in the restart directory, if there is one.
    pub fn record(&self) -> Option<SigningRecordByValidator> {
        std::fs::read_to_string(record_path(&self.dir.dir, &self.validator))
            .ok()
            .map(|text| SigningRecordByValidator::from_text(text.as_bytes()).expect("a record"))
    }

    /// A block of the validator at its latest height that another key signed, built the way the
    /// forger builds a block (the block builder, the header's fields as the forger fills them,
    /// the signature over the id) for the slot after the one of the validator's latest block, and
    /// signed once by `key`. The relay serves it in place of the validator's latest block.
    pub fn serve_block_signed_by(&self, key: &HeldKey) -> Vec<u8> {
        let original = decode_block(&self.latest.1, |_, _| true, true).expect("a block");
        let header = original.header;
        let params = self.world.net.milestones.at(header.height);
        let rules = BlockRules::from_params(params).expect("block rules");
        let facts = SlotFacts {
            height: header.height,
            timestamp: header.timestamp + BLOCK_TIME,
            previous_block: header.previous_block,
            producer: header.producer,
            reward: header.reward,
            withheld: false,
        };
        let mut unsigned = assemble(&facts, &rules, &[]).expect("a block");
        unsigned.header.max_height_previously_forged = header.max_height_previously_forged;
        unsigned.header.max_height_prevoted = header.max_height_prevoted;
        unsigned.header.validator_set_hash = header.validator_set_hash;
        let id = unsigned.id().expect("an id");
        let signature = sign(
            &key.secret,
            &self
                .world
                .net
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let forged = seal(&unsigned, signature.as_bytes()).expect("sealed");
        self.world
            .relay
            .blocks
            .lock()
            .unwrap()
            .insert(self.latest.0, forged.bytes.clone());
        forged.bytes
    }
}
