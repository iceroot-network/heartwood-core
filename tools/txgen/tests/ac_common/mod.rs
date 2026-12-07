//! What the tests of the asset release's stages share: a devnet made by the command line crate's
//! generator with the release switched on, the ledger of its genesis block, and the judgement of a
//! stage's phases by the full rules of the state and transactions crates.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use heartwood_cli::network::generate;
use heartwood_cli::{GenerateOptions, Profile};
use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::genesis::devnet::EntrySetting;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_kernel::SystemClock;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{Address, AssetId, ChainIdentity, Hrp, SigningContext, hex};
use heartwood_state::finality::stall::Pause;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::verify_signatures;
use heartwood_txgen::assets::Staged;
use heartwood_txgen::devnet::Devnet;
use heartwood_txgen::edge::Phase;
use serde_json::Value;

pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

/// The fee surcharges of the four milestones, in the file's own form.
pub const FEES: &str = r#"{"assetCreate":2400000,"assetExit":0,"assetMetadataUpdate":32000,"authorityAccept":32000,"authorityCancel":32000,"authorityPropose":32000,"authorityRenounce":32000,"timeLockTransfer":32000,"timeLockClaim":0,"htlcLock":32000,"htlcClaim":0,"htlcRefund":0,"swap":0}"#;

/// A devnet and the ledger of its genesis block.
pub struct Fixture {
    pub dev: Devnet,
    pub ledger: Ledger,
    /// The block at which the release takes effect, by the file's own reading.
    pub activation: u32,
}

pub fn setting(text: &str) -> EntrySetting {
    text.parse().expect("an entry setting")
}

/// A chain generated with `entries`, by slot (settings at height 1, finality fields and rules on)
/// or by height.
pub fn make(name: &str, by_slot: bool, entries: &[String]) -> Fixture {
    selftest::run().expect("the verifier's self-test");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let genesis = dir.join("genesis");
    let options = GenerateOptions {
        network: "devnet".into(),
        seed: "unused".into(),
        epoch: Some("2026-01-01T00:00:00Z".into()),
        profile: Profile::Devnet,
        hrp: None,
        ceremony_nonce: Some("5a".repeat(32)),
        token: None,
        symbol: None,
        explorer: None,
        out: genesis.clone(),
        chain_only: true,
        force: false,
        donation_validators: None,
        rounds_by_slot: by_slot,
        fields_from: by_slot,
        milestone_entries: entries.iter().map(|text| setting(text)).collect(),
    };
    generate(&options, &SystemClock).expect("the chain is generated");
    let dev = Devnet::load(&dir).expect("the generator reads the devnet");
    let mut ledger = genesis_ledger(&genesis, &dev);
    let activation = dev
        .nominal_activation()
        .expect("the chain turns the release on");
    // The migrations of the release run at the activation block; the tests start after it.
    let features = dev.params(activation).seedbed_features();
    if features.assets {
        ledger.activate_assets(activation).expect("the asset layer");
    }
    if features.time_locks || features.htlc {
        ledger.activate_escrow(activation).expect("the escrow");
    }
    Fixture {
        dev,
        ledger,
        activation,
    }
}

fn genesis_ledger(genesis: &Path, dev: &Devnet) -> Ledger {
    let text = std::fs::read_to_string(genesis.join("crypto/genesisBlock.json")).expect("the file");
    let file: Value = serde_json::from_str(&text).expect("JSON");
    let bytes = hex::decode(file["block"].as_str().expect("the block")).expect("hex");
    let ceremony =
        hex::decode_array::<32>(file["ceremonyId"].as_str().expect("the id")).expect("hex");
    let block = decode_genesis_block(&bytes, |version, _| version == 1).expect("decodes");
    let rules = TxRules::default().for_genesis();
    let transactions: Vec<Transaction<Operation>> = block
        .transactions
        .iter()
        .map(|raw| Transaction::decode(raw, &rules).expect("a transaction"))
        .collect();
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: dev.scope.chain.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(ceremony),
    };
    let ctx = ApplyContext {
        height: 1,
        params: dev.params(1),
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let input = BlockInput {
        header: &block.header,
        id: block.id,
        transactions: &transactions,
    };
    State::from_genesis(&Handlers, &ctx, &input)
        .expect("the genesis applies")
        .ledger()
        .clone()
}

/// What a block of the judgement is: its height, its slot and the finalized height of its parent.
#[derive(Clone, Copy)]
pub struct Block {
    pub height: u32,
    pub slot: u32,
    pub finalized: Option<u32>,
}

pub fn context(dev: &Devnet, block: Block) -> ApplyContext<'_> {
    ApplyContext {
        height: block.height,
        params: dev.params(block.height),
        scope: &dev.scope,
        policy: &POLICY,
        slot: block.slot,
        finalized_height: block.finalized,
    }
}

/// Judge every phase of `staged` on `ledger`, one block per transaction from `first` on (slots
/// follow the heights): the confirmed phases are applied, the refused ones refused as they say with
/// their signatures verified. Gives the refusal codes in order and the last block.
pub fn judge(
    dev: &Devnet,
    staged: &Staged,
    ledger: &mut Ledger,
    first: Block,
    finalized: Option<u32>,
    pause: Pause,
) -> (Vec<String>, Block) {
    let mut refusals = Vec::new();
    let mut block = first;
    for phase in &staged.edge.phases {
        for item in &phase.stage().items {
            block = Block {
                height: block.height + 1,
                slot: block.slot + 1,
                finalized,
            };
            let ctx = context(dev, block);
            match phase {
                Phase::Confirmed(stage) => {
                    let result =
                        Handlers.apply(&ctx, ledger, &item.tx, &mut BlockScope::plain(pause));
                    assert!(
                        result.is_ok(),
                        "{}: {} by nonce {} was refused: {result:?}",
                        stage.name,
                        item.operation(),
                        item.nonce
                    );
                }
                Phase::Refused(stage) => {
                    let expected = item.expect.expect("a refused item names its refusal");
                    let mut scratch = ledger.clone();
                    let result =
                        Handlers.apply(&ctx, &mut scratch, &item.tx, &mut BlockScope::plain(pause));
                    let got = result.as_ref().err().and_then(|e| e.code());
                    assert_eq!(
                        got,
                        Some(expected),
                        "{}: {}: {result:?}",
                        stage.name,
                        item.operation()
                    );
                    // The signatures are good, unless the refusal is a signature's own (an offer
                    // signed for another chain is refused by the check of its embedded witness).
                    if let Err(failure) = verify_signatures(&ctx, ledger, &item.tx) {
                        let said = format!("{failure:?}").to_lowercase();
                        assert!(
                            said.contains(&expected.replace('_', "")),
                            "{}: {} has a bad signature: {failure:?}",
                            stage.name,
                            item.operation()
                        );
                    }
                    refusals.push(expected.to_owned());
                }
                Phase::Pending(_) | Phase::Await(..) => {
                    unreachable!("a pool phase: judge it with the pool test's own judge")
                }
            }
        }
    }
    (refusals, block)
}

pub fn balance(ledger: &Ledger, address: &Address, asset: AssetId) -> u128 {
    ledger
        .account(address)
        .map_or(0, |account| account.balance(asset).units())
}

/// The nonce of `address` on `ledger`.
pub fn nonce(ledger: &Ledger, address: &Address) -> u64 {
    ledger.account(address).map_or(0, |account| account.nonce())
}
