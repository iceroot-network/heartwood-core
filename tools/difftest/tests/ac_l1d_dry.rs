//! The strategies of the differential level against the model alone (no node): every class draws
//! descriptions the model can build and sign with the key pool, the draws reach each kind of the
//! class, and the model both accepts and refuses them. This is a dry run of the draws, not a pass
//! of the level: the node's side is compared when the code it needs is built.

use heartwood_difftest::ac_model::{Config, dry_run};
use heartwood_difftest::strategies::assets::Class;

fn config(class: Class, seqs: u64) -> Config {
    Config {
        class,
        seqs,
        seed: 11,
        max_ops: 25,
    }
}

#[test]
fn the_asset_class_draws_every_kind_and_the_model_accepts_and_refuses_them() {
    let report = dry_run(&config(Class::Assets, 3)).expect("the dry run");
    let text = report.render(&config(Class::Assets, 3), 10_000);
    assert_eq!(report.sequences, 3, "{text}");
    assert_eq!(report.unbuildable, 0, "the model builds every draw: {text}");
    for kind in Class::Assets.kinds() {
        let (accepted, refused) = report.by_kind.get(*kind).copied().unwrap_or_default();
        assert!(accepted + refused > 0, "{kind} was never drawn: {text}");
    }
    let accepted: u64 = report.by_kind.values().map(|(a, _)| a).sum();
    let refused: u64 = report.by_kind.values().map(|(_, r)| r).sum();
    assert!(
        accepted > 10 && refused > 4,
        "{accepted} accepted, {refused} refused: {text}"
    );
    // The creations the model accepted give the transfers something to move.
    assert!(
        report.by_kind["asset_create"].0 > 0 && report.by_kind["transfer"].0 > 0,
        "{text}"
    );
}

#[test]
fn the_later_classes_draw_their_own_kinds_through_the_model() {
    for class in [Class::TimeLock, Class::Htlc, Class::Swap] {
        let report = dry_run(&config(class, 2)).expect("the dry run");
        let text = report.render(&config(class, 2), 10_000);
        assert!(report.compared > 30, "{text}");
        assert!(
            report.unbuildable * 20 <= report.compared,
            "at most one draw in twenty may fail to build: {text}"
        );
        for kind in class.kinds() {
            let (accepted, refused) = report.by_kind.get(*kind).copied().unwrap_or_default();
            assert!(accepted + refused > 0, "{kind} was never drawn: {text}");
        }
    }
}
