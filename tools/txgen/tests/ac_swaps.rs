//! The stages of the swap milestone against the node's rules, on a chain whose first milestone
//! entry turns the whole asset release on. Every transaction is judged by the full rules of the
//! state and transactions crates, with its signatures verified; the confirmed phases are applied
//! and the refused ones refused with the code they expect. Nothing is posted anywhere, and an
//! offer for another chain is an honest offer of that chain.

use std::sync::OnceLock;

use heartwood_primitives::AssetId;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{Ctx, Staged};
use heartwood_txgen::plan::Cast;
use heartwood_txgen::swaps::{self, SwapCast};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, judge, make, nonce};

const SEED: &str = "ac-swaps";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-swaps",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.swaps=true".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

fn staged(fix: &Fixture, cast: &Cast, name: &str, tip: u32) -> Staged {
    let ctx = Ctx {
        dev: &fix.dev,
        cast,
        seed: SEED,
        tip,
        activation: None,
        source_nonce: 0,
    };
    swaps::stage(name, &ctx, None).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn every_swap_stage_is_admitted_and_refused_as_it_says() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let swap_cast = SwapCast::new(SEED);
    let mut ledger = fix.ledger.clone();
    let mut height = fix.activation;
    let mut seen = Vec::new();
    for name in swaps::STAGES {
        let made = staged(fix, &cast, name, height);
        let first = Block {
            height,
            slot: height,
            finalized: None,
        };
        let (codes, last) = judge(&fix.dev, &made, &mut ledger, first, None, Pause::Free);
        height = last.height;
        seen.push((name, codes));
    }
    let want: [(&str, Vec<&str>); 9] = [
        ("swap-setup", vec![]),
        ("swap-take", vec![]),
        ("swap-repeat", vec!["offer_nonce_mismatch"]),
        ("swap-cancelled", vec!["offer_nonce_mismatch"]),
        ("swap-expired", vec!["offer_expired"]),
        ("swap-carried-key", vec![]),
        ("swap-multisig-maker", vec![]),
        ("swap-other-chain", vec!["offer_invalid_signature"]),
        ("swap-maker-next", vec![]),
    ];
    let seen: Vec<(&str, Vec<&str>)> = seen
        .iter()
        .map(|(n, c)| (*n, c.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(seen, want);
    // The maker's nonce: its first transaction, the swap of `swap-take` (+1), its own transfer of
    // `swap-cancelled`, the swap of `swap-maker-next` (+1) and its own next transaction.
    let asset = swap_cast.asset(&Ctx {
        dev: &fix.dev,
        cast: &cast,
        seed: SEED,
        tip: fix.activation,
        activation: None,
        source_nonce: 0,
    });
    assert_eq!(nonce(&ledger, &swap_cast.maker.address), 5);
    // The newcomer never sent a transaction, and its swap put its key on chain with its nonce at 1.
    assert_eq!(nonce(&ledger, &swap_cast.newcomer.address), 1);
    assert_eq!(nonce(&ledger, &swap_cast.multisig.address), 2);
    // Each swap moved the give amount to the taker and the want amount to the maker.
    let given = |who: &heartwood_primitives::Address| balance(&ledger, who, asset);
    assert_eq!(
        given(&swap_cast.maker.address),
        swaps::MAKER_HOLDS - 2 * swaps::GIVE
    );
    assert_eq!(
        given(&swap_cast.newcomer.address),
        swaps::MAKER_HOLDS - swaps::GIVE
    );
    assert_eq!(
        given(&swap_cast.multisig.address),
        swaps::MAKER_HOLDS - swaps::GIVE
    );
    assert_eq!(given(&swap_cast.taker.address), 2 * swaps::GIVE);
    assert_eq!(given(&swap_cast.taker2.address), 2 * swaps::GIVE);
    let _ = AssetId::ROOT;
}

#[test]
fn a_swap_stage_is_a_function_of_the_seed_and_the_stages_before_it() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let bytes = |name: &str, tip: u32| -> Vec<Vec<u8>> {
        staged(fix, &cast, name, tip)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    let tip = fix.activation + 5;
    assert_eq!(bytes("swap-take", tip), bytes("swap-take", tip));
    assert_ne!(
        bytes("swap-take", tip).first(),
        bytes("swap-carried-key", tip).first()
    );
    // The setup assumes nothing of the cast; the later ones assume what the earlier ones left.
    assert!(
        staged(fix, &cast, "swap-setup", tip)
            .edge
            .assumes
            .is_empty()
    );
    let later = staged(fix, &cast, "swap-repeat", tip).edge.assumes;
    let maker = SwapCast::new(SEED).maker.address;
    assert!(later.contains(&(maker, 2)), "{later:?}");
}
