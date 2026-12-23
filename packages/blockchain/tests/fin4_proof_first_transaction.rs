//! The builder of finality proofs over a validator whose first transaction is of a kind the asset
//! release adds. The builder reads every stored transaction of an account seated in a proof's span
//! that carries a key, its first among them; a stored row was judged when its block was applied, so
//! it is read with the rules of the store, under which every kind the chain can hold decodes. An
//! account sends one transaction (an asset creation, a time-locked transfer, a hash-locked transfer,
//! a swap, or a plain transfer as the control), registers as a validator, is voted for, elected and
//! seated; every final block is proven from the genesis point, with and without the successor
//! extension, and the production verifier accepts each proof with the builder's finalizing height
//! and extension.
//!
//! Every block is made by the production builders and signed with its producer's valid key, and the
//! processor judges each one; nothing here alters a byte.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
mod fin4_chain;
mod lifted;

use common::{Actor, Net};
use fin4_chain::{assert_clean, builder, genesis_point, stored, verdicts};
use heartwood_blockchain::ChainRules;
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{SwapOffer, native_asset_id};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction};
use heartwood_primitives::{Amount, AssetId, Hrp};
use heartwood_state::State;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, OTHERS, SEATS};

/// The height from which the asset release's operations are on.
const RELEASE: u32 = 3;

/// Four seats with an election check every round; the asset release's operations from
/// [`RELEASE`].
fn net() -> Net {
    let later = format!(
        r#", {{"height": {RELEASE}, "seedbed.assets": true, "seedbed.timeLocks": true,
        "seedbed.htlc": true, "seedbed.swaps": true, "timeLocks.maxEntries": 256,
        "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10,
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0}}}}"#
    );
    let extra = r#""finality.rulesFrom": true, "finality.electionCheckRounds": 1,"#;
    let text = lifted::milestones_text(extra, &later);
    let milestones =
        Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("the milestones");
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), OTHERS, milestones)
}

/// A transaction by `sender` for the block after `state`'s tip, under the rules of that block and
/// with the fee at its floor.
fn signed(
    net: &Net,
    state: &State,
    sender: &Actor,
    build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let height = state.height() + 1;
    let rules = tx_rules(net.milestones.at(height));
    let ctx = net.block_context(height);
    let nonce = (state.ledger().account(&sender.address)).map_or(0, |a| a.nonce()) + 1;
    let mut fee = 0_u128;
    for _ in 0..4 {
        let b = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        let keys = [MemberKey {
            member: 0,
            secret: &sender.secret,
        }];
        let transaction = b.sign(&build(&b), &keys).expect("signed");
        let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// The first transaction of the account that becomes a validator.
#[derive(Clone, Copy, Debug)]
enum First {
    Transfer,
    Asset,
    TimeLock,
    HashLock,
    Swap,
}

/// The chain: `others[0]` sends its first transaction of the kind `first`, registers as
/// `extraseat`, is voted for by `others[1]` and is elected and seated; empty slots up to slot 70.
/// For a swap, `others[4]` creates an asset first and offers some of it for ROOT.
fn chain(net: &Net, first: First) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    for slot in 1..=RELEASE {
        chain.accept(slot, &[]);
    }
    let (sender, other) = (&net.others[0], net.others[2].address);
    let one_root = 1_000_000_000_000_000_000_u128;
    let maker = &net.others[4];
    let created = signed(net, &chain.state, maker, &|b| {
        b.asset_create("Maker asset", "MKR", 0, 1_000, None, &[])
            .expect("an asset")
    });
    chain.accept(RELEASE + 1, &[created]);
    let scope = &net.chain_scope.chain;
    let asset = native_asset_id(scope.chain_id, &scope.genesis_hash, &maker.address, 1);
    let tx = match first {
        First::Transfer => signed(net, &chain.state, sender, &|b| {
            b.transfer(&[(other, Amount::new(one_root))])
                .expect("a transfer")
        }),
        First::Asset => signed(net, &chain.state, sender, &|b| {
            b.asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
                .expect("an asset")
        }),
        First::TimeLock => signed(net, &chain.state, sender, &|b| {
            b.time_lock_transfer(AssetId::ROOT, &[(other, 2 * one_root, 10_000)])
                .expect("a time lock")
        }),
        First::HashLock => signed(net, &chain.state, sender, &|b| {
            b.htlc_lock(AssetId::ROOT, other, 2 * one_root, [7; 32], 1_000)
                .expect("a hash lock")
        }),
        First::Swap => {
            let offer = SwapOffer::new(maker.address, asset, 10, AssetId::ROOT, 1_000, 1_000, 1)
                .expect("an offer");
            let keys = [MemberKey {
                member: 0,
                secret: &maker.secret,
            }];
            let rules = tx_rules(net.milestones.at(chain.state.height() + 1));
            let maker_builder =
                Builder::new(maker.address, 2, Amount::ZERO, &net.chain_scope, &rules);
            let witness = (maker_builder.sign_offer(&offer, &keys, false)).expect("a witness");
            signed(net, &chain.state, sender, &|b| {
                b.swap(offer, witness.clone()).expect("a swap")
            })
        }
    };
    chain.accept(RELEASE + 2, &[tx]);
    let reg = chain.register(0, "extraseat");
    chain.accept(RELEASE + 3, &[reg]);
    let vote = chain.vote(1, "extraseat");
    chain.accept(RELEASE + 4, &[vote]);
    for slot in RELEASE + 5..=70 {
        chain.accept(slot, &[]);
    }
    assert!(
        chain.state.round().order().contains(&sender.address),
        "{first:?}: the account holds a seat"
    );
    chain.blocks
}

fn proven(first: First) {
    let net = net();
    let blocks = chain(&net, first);
    let (_scratch, store, rows, state) = stored(&net, &blocks, &format!("fin4-first-{first:?}"));
    assert!(!rows.is_empty(), "{first:?}: an election took effect");
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    let all = verdicts(&net, &store, &b, (1, &genesis), 2..=b.finalized);
    assert_clean(&format!("{first:?}"), &all);
    assert!(all.accepted > 100, "{first:?}: {all:?}");
}

#[test]
fn a_validator_whose_first_transaction_is_a_transfer_is_proven() {
    proven(First::Transfer);
}

#[test]
fn a_validator_whose_first_transaction_creates_an_asset_is_proven() {
    proven(First::Asset);
}

#[test]
fn a_validator_whose_first_transaction_is_a_time_lock_is_proven() {
    proven(First::TimeLock);
}

#[test]
fn a_validator_whose_first_transaction_is_a_hash_lock_is_proven() {
    proven(First::HashLock);
}

#[test]
fn a_validator_whose_first_transaction_is_a_swap_is_proven() {
    proven(First::Swap);
}
