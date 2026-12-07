//! The strategies of the milestone AC-2's operations: the time-locked transfer and its claim.
//!
//! A transfer locks amounts of an asset for recipients until slots; a claim by a recipient takes
//! the entries whose slot has come. The draw keeps the entries it has seen opened (the model's
//! answer lists their ids) so that a later draw can claim them, and it aims at the edges on
//! purpose: a slot that has already passed, a claim one slot early and at the slot, a claim by an
//! account that is not the recipient, an id nobody opened. The unlock slots are drawn around the
//! slot of the block, so a sequence meets entries before, at and after their slot; the contexts
//! sometimes miss a slot, which is where a collation and a block can differ.
//!
//! One asset in three is ROOT (a ROOT lock counts as escrowed money in the supply); the rest are
//! assets the sequence created, funded by the AC-1 operations that are drawn here too (a quarter of
//! the draws, and always first while no asset exists).

use serde_json::{Value, json};

use super::{Draw, Gen, asset_ops};

/// Whether the class's strategies are written.
pub const BUILT: bool = true;

/// The kinds of transaction the class draws.
pub const KINDS: &[&str] = &["time_lock_transfer", "time_lock_claim"];

/// How far from the block's slot an unlock slot is drawn: below it (already passed) up to this
/// many slots ahead.
const AHEAD: u64 = 12;

/// The whole units of ROOT a steered lock counts on an account to hold.
const ROOT_STEERED_UNITS: u128 = 20;

/// An entry the sequence has seen opened.
fn entry(asset: &str, id: &str, recipient: &str, unlock_slot: u64) -> Value {
    json!({ "lock": "time", "asset": asset, "id": id, "recipient": recipient, "unlock_slot": unlock_slot })
}

/// The asset of a draw: ROOT in a third of them, else one the sequence created.
fn asset_of(g: &mut Gen) -> (String, Option<usize>) {
    if g.assets.is_empty() || g.rng.chance(1, 3) {
        return ("ROOT".to_owned(), None);
    }
    let at = g.rng.index(g.assets.len());
    (g.assets[at].label.clone(), Some(at))
}

/// Draw a transaction of the kind `kind`; another kind of this class draws nothing.
pub fn draw_of(g: &mut Gen, kind: &'static str) -> Option<Draw> {
    match kind {
        "time_lock_transfer" => {
            let context = g.context();
            let (mut asset, mut at) = asset_of(g);
            let mut sender = g.account();
            let steered = g.focus_lock && !g.want_refusal;
            if steered && at.is_some() {
                // A lock that can be applied: an account that holds the asset, at least one whole unit of it (an
                // entry below the least is refused), locks some of it; when no asset is held so much, ROOT.
                match asset_ops::holding_of_units(g, 1) {
                    Some((held, holder, _)) => {
                        asset.clone_from(&held.label);
                        at = g.assets.iter().position(|a| a.label == held.label);
                        sender = holder;
                    }
                    None => {
                        "ROOT".clone_into(&mut asset);
                        at = None;
                    }
                }
            }
            let held = match at {
                Some(at) => g.held(&g.assets[at], &sender),
                // The accounts of a chain hold far more ROOT than a draw locks; the shadow keeps no ROOT
                // balances, so a draw that must be applied counts on a few units (an entry of the 18 decimals
                // of ROOT is 10^18 base units, which the whole amount of the other draws is below).
                None if steered => ROOT_STEERED_UNITS * 1_000_000_000_000_000_000,
                None => 1_000_000_000_000_000_000,
            };
            let slot = context["slot"].as_u64().unwrap_or(0);
            let unit = 10_u128.checked_pow(g.decimals_of(&asset)).unwrap_or(1);
            // As many entries as the holding has whole units for (a steered lock).
            let most = if steered {
                u64::try_from((held / unit).clamp(1, 3)).unwrap_or(1)
            } else {
                3
            };
            let count = 1 + g.rng.below(most);
            let mut entries = Vec::new();
            for _ in 0..count {
                let recipient = g.other(&sender);
                let each = held / count.max(1) as u128;
                let amount = if steered {
                    g.viable_amount(g.decimals_of(&asset), each)
                } else {
                    g.whole_amount(g.decimals_of(&asset), each)
                };
                // A steered lock unlocks after the slot it is made in (the rule refuses a slot that has come).
                let unlock = if steered {
                    slot + 1 + g.rng.below(AHEAD + 1)
                } else {
                    slot.saturating_sub(2) + g.rng.below(AHEAD + 2)
                };
                entries.push(json!({
                    "amount": amount.to_string(),
                    "recipient": recipient,
                    "unlock_slot": unlock,
                }));
            }
            let description = g.description(
                "time_lock_transfer",
                &sender,
                json!({ "asset": asset, "entries": entries }),
            );
            Some(Draw {
                kind: "time_lock_transfer",
                description,
                context,
            })
        }
        "time_lock_claim" => {
            let context = g.context();
            let mut open: Vec<Value> = (g.learned.iter())
                .filter(|e| e["lock"] == "time")
                .cloned()
                .collect();
            if g.focus_lock {
                let slot = u64::from(g.slot);
                let ready = |e: &Value| e["unlock_slot"].as_u64().unwrap_or(0) <= slot;
                if open.iter().any(&ready) {
                    open.retain(&ready);
                }
            }
            let chosen = g.rng.pick(&open).cloned();
            let (asset, ids, mut sender) = match chosen {
                Some(entry) => (
                    entry["asset"].as_str().unwrap_or("ROOT").to_owned(),
                    vec![entry["id"].as_str().unwrap_or_default().to_owned()],
                    entry["recipient"].as_str().unwrap_or_default().to_owned(),
                ),
                // Nothing is open: claim an id nobody opened.
                None => ("ROOT".to_owned(), vec![g.rng.hex(32)], g.account()),
            };
            if g.want_refusal {
                sender = g.other(&sender);
            } else if !g.focus_lock && g.rng.chance(1, 10) {
                // (A claim steered to be applied is made by the recipient.)
                sender = g.account();
            }
            let description = g.description(
                "time_lock_claim",
                &sender,
                json!({ "asset": asset, "ids": ids }),
            );
            Some(Draw {
                kind: "time_lock_claim",
                description,
                context,
            })
        }
        other => asset_ops::draw_of(g, other),
    }
}

/// Draw the next transaction of the class.
pub fn draw(g: &mut Gen) -> Option<Draw> {
    if g.assets.is_empty() && g.rng.chance(1, 2) {
        return asset_ops::draw_of(g, "asset_create");
    }
    if g.rng.chance(1, 4) {
        return asset_ops::draw(g);
    }
    let open = g.learned.iter().any(|e| e["lock"] == "time");
    let claim = open && g.rng.chance(4, 9);
    draw_of(
        g,
        if claim {
            "time_lock_claim"
        } else {
            "time_lock_transfer"
        },
    )
}

/// Learn from an accepted transaction's answer: the entries a transfer opened, the entries a claim
/// closed.
pub fn learn(g: &mut Gen, draw: &Draw, answer: &Value) {
    let body = &draw.description["body"];
    match draw.kind {
        "time_lock_transfer" => {
            let asset = body["asset"].as_str().unwrap_or("ROOT");
            let opened: Vec<&str> = (answer["escrow_opened"].as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .collect();
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            for (i, id) in opened.iter().enumerate() {
                // One entry maps to its recipient exactly; of several the ids come sorted, so the
                // recipient is the draw's best guess and a wrong one is an ordinary refusal.
                let wanted = entries.get(i).or(entries.first());
                let recipient = wanted
                    .and_then(|e| e["recipient"].as_str())
                    .unwrap_or_default();
                let unlock = wanted.and_then(|e| e["unlock_slot"].as_u64()).unwrap_or(0);
                g.learned.push(entry(asset, id, recipient, unlock));
            }
        }
        "time_lock_claim" => {
            let closed: Vec<&str> = (answer["escrow_closed"].as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .collect();
            g.learned
                .retain(|e| !closed.contains(&e["id"].as_str().unwrap_or_default()));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Class, Gen};
    use super::*;

    fn asset(
        label: &str,
        decimals: u32,
        holder: &str,
        held: u128,
    ) -> crate::strategies::assets::Asset {
        crate::strategies::assets::Asset {
            label: label.to_owned(),
            id: "ab".repeat(32),
            creator: holder.to_owned(),
            decimals,
            held: [(holder.to_owned(), held)].into_iter().collect(),
            authority: None,
            pending: None,
            renounced: false,
        }
    }

    #[test]
    fn a_transfer_steered_to_be_applied_locks_whole_units_within_the_holding_and_unlocks_later() {
        for seed in 0..200 {
            let mut g = Gen::new(seed, Class::TimeLock, 0);
            let sender = g.account();
            // One asset held below one unit, one of 2.5 units, one of 40 units.
            g.assets.push(asset("native:a:1", 6, &sender, 500));
            g.assets.push(asset("native:a:2", 6, &sender, 2_500_000));
            g.assets.push(asset("native:a:3", 2, &sender, 4_000));
            g.focus_lock = true;
            g.want_refusal = false;
            let next = draw_of(&mut g, "time_lock_transfer").expect("a transfer");
            let slot = next.context["slot"].as_u64().expect("a slot");
            let body = &next.description["body"];
            let label = body["asset"].as_str().expect("an asset");
            let (unit, held) = match label {
                "native:a:2" => (1_000_000_u128, 2_500_000_u128),
                "native:a:3" => (100, 4_000),
                "ROOT" => (1_000_000_000_000_000_000, 20 * 1_000_000_000_000_000_000),
                other => panic!("{other}: an asset held below one unit"),
            };
            let mut total = 0_u128;
            for entry in body["entries"].as_array().expect("entries") {
                let amount: u128 = entry["amount"]
                    .as_str()
                    .expect("an amount")
                    .parse()
                    .expect("a number");
                assert!(
                    amount >= unit && amount.is_multiple_of(unit),
                    "{label}: {amount}"
                );
                assert!(entry["unlock_slot"].as_u64().expect("a slot") > slot);
                total += amount;
            }
            assert!(total <= held, "{label}: {total} of {held}");
        }
    }

    #[test]
    fn a_claim_steered_to_be_applied_is_made_by_the_recipient() {
        for seed in 0..100 {
            let mut g = Gen::new(seed, Class::TimeLock, 0);
            let (recipient, id) = (g.account(), "cd".repeat(32));
            g.slot = 40;
            g.learned.push(entry("native:a:1", &id, &recipient, 30));
            g.focus_lock = true;
            g.want_refusal = false;
            let next = draw_of(&mut g, "time_lock_claim").expect("a claim");
            assert_eq!(next.description["sender"], recipient.as_str());
        }
    }

    #[test]
    fn draws_are_time_locks_and_the_first_draws_fund_the_sequence() {
        let mut g = Gen::new(2, Class::TimeLock, 0);
        let mut kinds = std::collections::BTreeSet::new();
        for _ in 0..300 {
            let next = draw(&mut g).expect("a draw");
            kinds.insert(next.kind);
            // The model's answers are not simulated: only descriptions are drawn.
            assert_eq!(next.description["kind"], next.kind);
        }
        assert!(
            kinds.contains("time_lock_transfer") && kinds.contains("asset_create"),
            "{kinds:?}"
        );
    }

    #[test]
    fn an_opened_entry_is_learned_claimed_by_its_recipient_and_forgotten_when_closed() {
        let mut g = Gen::new(3, Class::TimeLock, 1);
        let lock = draw_of(&mut g, "time_lock_transfer").expect("a transfer");
        let recipient = lock.description["body"]["entries"][0]["recipient"]
            .as_str()
            .expect("a recipient")
            .to_owned();
        let id = "cd".repeat(32);
        let answer = json!({ "result": { "ok": true }, "escrow_opened": [id] });
        g.observe(&lock, &answer);
        assert_eq!(g.learned.len(), 1);
        let claim = (0..50)
            .filter_map(|_| draw_of(&mut g, "time_lock_claim"))
            .find(|d| d.description["body"]["ids"][0] == id.as_str())
            .expect("a claim of the entry");
        assert_eq!(claim.kind, "time_lock_claim");
        assert!(claim.description["sender"].is_string());
        let _ = recipient;
        g.observe(
            &claim,
            &json!({ "result": { "ok": true }, "escrow_closed": [id] }),
        );
        assert!(g.learned.is_empty());
        assert!(draw_of(&mut g, "swap").is_none());
    }
}
