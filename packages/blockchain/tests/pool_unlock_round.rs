//! A time-locked transfer the collation cannot include is refused at admission: the pool judges a
//! transfer at the last slot of the clock's round, the bound the collation uses
//! (`docs/spec/assets.md` section 10), so an unlock slot inside the current round is
//! `unlock_not_in_future` at the door, and the clean-up at a new tip drops it the same way.

mod common;
mod lifted;

use std::sync::Arc;

use common::{Net, Scratch};
use heartwood_blockchain::chain_state::{params_for_next, pool_slots, round_rules};
use heartwood_blockchain::post_to_pool;
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction};
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::{Amount, AssetId, Hrp};
use heartwood_state::State;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SEATS};

const OTHERS: usize = 4;
/// Rounds are by slot with four seats: the round of `slot` is `1 + slot / 4`.
const CLOCK_SLOT: u32 = 9;
/// The last slot of the round of `CLOCK_SLOT` (slots 8 to 11).
const LAST_SLOT: u32 = 11;

fn milestones() -> Milestones {
    let later = r#", {"height": 3, "seedbed.assets": true, "seedbed.timeLocks": true,
        "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1,
        "dynamicFees.addonBytes": {"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0}}"#;
    let extra = r#""finality.rulesFrom": true, "finality.electionCheckRounds": 24,"#;
    let text = lifted::milestones_text(extra, later);
    Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("the milestones")
}

/// A chain whose tip is in slot 6 (round 2) and the entry in force for the next block.
fn chain(net: &Net) -> Lifted<'_> {
    let mut chain = Lifted::new(net);
    for slot in 1..=6 {
        chain.accept(slot, &[]);
    }
    chain
}

fn now() -> u32 {
    CLOCK_SLOT * BLOCK_TIME + 1
}

/// A time-locked transfer of one ROOT by `others[0]` unlocking at `unlock`, at its fee floor.
fn lock(net: &Net, state: &State, unlock: u32) -> Transaction<Operation> {
    let rules = round_rules(&net.milestones, state.height() + 1).expect("round rules");
    let params = params_for_next(&net.milestones, &rules, state, now()).expect("the values");
    let tx_rules = tx_rules(params);
    let ctx = heartwood_blockchain::ChainRules::block_context_in(net, state.height() + 1, params);
    let sender = &net.others[0];
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let mut fee = 0u128;
    for _ in 0..4 {
        let builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &tx_rules,
        );
        let unsigned = builder
            .time_lock_transfer(
                AssetId::ROOT,
                &[(net.others[1].address, 1_000_000_000_000_000_000, unlock)],
            )
            .expect("a time-locked transfer");
        let transaction = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed");
        let floor = heartwood_transactions::handlers::transaction::fee_floor(&ctx, &transaction)
            .expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// What the node's pool answers to a lock unlocking at `unlock`: the refusal reason, if any.
fn post(net: &Arc<Net>, chain: &mut Lifted<'_>, unlock: u32) -> Option<String> {
    let transaction = lock(net, &chain.state, unlock);
    let scratch = Scratch::new(&format!("pool-unlock-round-{unlock}"));
    let mut pool = Pool::open(Options::defaults(&scratch.dir, 2), None).expect("a pool");
    let entry = Entry {
        bytes: transaction.bytes().to_vec(),
    };
    let result = post_to_pool(
        &Rules(Arc::clone(net)),
        &mut chain.state,
        &mut pool,
        now(),
        &[entry],
    )
    .expect("no fatal")
    .expect("a batch");
    result
        .refused
        .first()
        .map(|refused| refused.refusal.reason.to_owned())
}

#[test]
fn an_unlock_slot_inside_the_current_round_is_refused_at_admission() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        OTHERS,
        milestones(),
    ));
    let mut chain = chain(&net);
    for unlock in [CLOCK_SLOT + 1, LAST_SLOT - 1, LAST_SLOT] {
        assert_eq!(
            post(&net, &mut chain, unlock).as_deref(),
            Some("unlock_not_in_future"),
            "unlock slot {unlock}"
        );
    }
    assert_eq!(
        post(&net, &mut chain, LAST_SLOT + 1),
        None,
        "the first slot of the next round is collatable"
    );
}

#[test]
fn admission_and_collation_judge_a_transfer_at_one_slot() {
    let net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), OTHERS, milestones());
    let chain = chain(&net);
    let admission = pool_slots(&net.milestones, &chain.state, now(), false);
    let collation = pool_slots(&net.milestones, &chain.state, now(), true);
    assert_eq!(admission.transfer, LAST_SLOT);
    assert_eq!(admission.transfer, collation.transfer);
    assert_eq!(admission.claim, collation.claim);
}
