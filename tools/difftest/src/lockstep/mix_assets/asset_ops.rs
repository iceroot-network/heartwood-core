//! The mix of the milestone AC-1's operations: which types it must show, and how a draw is
//! steered towards the type a chain lacks the most.

use super::{MIN_APPLIED, MIN_REFUSED, Mix};
use crate::strategies::assets::Draw;

/// The seven types the milestone adds (`TRANSFER` and `BURN` are extended to other assets and are
/// drawn beside them, not required by the judge).
pub const TYPES: &[&str] = &[
    "asset_create",
    "asset_metadata_update",
    "authority_propose",
    "authority_accept",
    "authority_cancel",
    "authority_renounce",
    "asset_exit",
];

/// The types of the milestone that still lack something, in the order of the milestones: those
/// under [`MIN_APPLIED`] applied operations or [`MIN_REFUSED`] refusals.
fn lacking(mix: &Mix) -> Vec<&'static str> {
    super::types_up_to(mix.ac)
        .into_iter()
        .filter(|kind| {
            let count = mix.tally.of(kind);
            count.applied < MIN_APPLIED || count.refused < MIN_REFUSED
        })
        .collect()
}

/// The assets of the shadow whose authority is not renounced.
fn live_assets(mix: &Mix) -> usize {
    mix.draws.assets.iter().filter(|a| !a.renounced).count()
}

/// The open hash locks of the shadow, as `(open, refundable)`: those that are, and those whose expiry the
/// finalized height has reached.
pub(super) fn hash_locks(mix: &Mix) -> (usize, usize) {
    let g = &mix.draws;
    let open = g.learned.iter().filter(|e| e["lock"] == "htlc");
    let all = open.clone().count();
    let refundable = open
        .filter(|e| e["expiry_height"].as_u64().unwrap_or(0) <= u64::from(g.finalized))
        .count();
    (all, refundable)
}

/// Whether the draw of `kind` has something to work on and would be applied, by the generator's shadow of
/// the chain: an asset (a creation needs none), a live one for the operations of its authority, a proposal
/// pending for an acceptance or a cancellation, an unlocked entry for a claim, a lock that can be claimed
/// or refunded. A claim of a hash lock leaves the locks a refund still needs.
fn feasible(mix: &Mix, kind: &str) -> bool {
    let g = &mix.draws;
    let assets = !g.assets.is_empty();
    match kind {
        "asset_create" => true,
        "authority_accept" | "authority_cancel" => g.assets.iter().any(|a| a.pending.is_some()),
        "authority_propose" | "authority_renounce" | "asset_metadata_update" => {
            live_assets(mix) > 0
        }
        "time_lock_claim" => g.learned.iter().any(|e| {
            e["lock"] == "time" && e["unlock_slot"].as_u64().unwrap_or(0) <= u64::from(g.slot)
        }),
        "htlc_refund" => hash_locks(mix).1 > 0,
        "htlc_claim" => {
            let (open, refundable) = hash_locks(mix);
            let refunds_done = mix.tally.of("htlc_refund").applied >= MIN_APPLIED;
            open > refundable && (refunds_done || open >= 12)
        }
        _ => assets,
    }
}

/// The type whose acceptance makes `kind` possible: a proposal for an acceptance or a cancellation, a
/// transfer for a claim, a lock for a hash-lock claim or refund.
fn enabler(kind: &str) -> Option<&'static str> {
    match kind {
        "authority_accept" | "authority_cancel" => Some("authority_propose"),
        "time_lock_claim" => Some("time_lock_transfer"),
        "htlc_claim" | "htlc_refund" => Some("htlc_lock"),
        _ => None,
    }
}

/// The next draw of a mix: three times in four a type that lacks something, chosen at random among
/// those that lack applied operations and have something to work on (or whose enabler does), and those
/// that lack a refusal only (drawn to be refused); otherwise a free draw of the class. A creation comes
/// first while no asset exists and whenever fewer than two assets keep their authority.
pub fn draw(mix: &mut Mix) -> Option<Draw> {
    let steer = mix.draws.rng.chance(3, 4);
    // (kind, drawn to be refused)
    let mut wanted: Vec<(&'static str, bool)> = Vec::new();
    for kind in lacking(mix) {
        let count = mix.tally.of(kind);
        if count.refused < MIN_REFUSED {
            wanted.push((kind, true));
        }
        if count.applied >= MIN_APPLIED {
            continue;
        }
        if feasible(mix, kind) {
            // What is possible only for a while (a refund once the finalized height reaches the expiry, a claim
            // before it) is taken when it comes.
            let weight = if matches!(kind, "htlc_refund" | "htlc_claim" | "time_lock_claim") {
                3
            } else {
                1
            };
            wanted.extend(std::iter::repeat_n((kind, false), weight));
        } else if let Some(enabler) = enabler(kind)
            && feasible(mix, enabler)
            && !wanted.contains(&(enabler, false))
        {
            wanted.push((enabler, false));
        }
    }
    // Refunds need locks that stay open until the finalized height reaches their expiry.
    if mix.tally.of("htlc_refund").applied < MIN_APPLIED
        && super::types_up_to(mix.ac).contains(&"htlc_refund")
        && hash_locks(mix).0 < 8
        && !wanted.contains(&("htlc_lock", false))
    {
        wanted.push(("htlc_lock", false));
    }
    if live_assets(mix) < 2 && !wanted.contains(&("asset_create", false)) {
        wanted.push(("asset_create", false));
    }
    if !steer || wanted.is_empty() {
        // A free draw does not claim a hash lock before the refunds have what they need.
        for _ in 0..8 {
            let draw = mix.draws.draw();
            match &draw {
                Some(d) if d.kind == "htlc_claim" && !feasible(mix, "htlc_claim") => continue,
                _ => return draw,
            }
        }
        return mix.draws.draw();
    }
    let (kind, refused) = wanted[mix.draws.rng.index(wanted.len())];
    let g = &mut mix.draws;
    g.focus_pending = !refused && matches!(kind, "authority_accept" | "authority_cancel");
    g.focus_live = !refused;
    g.focus_lock = !refused;
    g.want_refusal = refused;
    let draw = g.draw_kind(kind);
    g.focus_pending = false;
    g.focus_live = false;
    g.focus_lock = false;
    g.want_refusal = false;
    draw
}
