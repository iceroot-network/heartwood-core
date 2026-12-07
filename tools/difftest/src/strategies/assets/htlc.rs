//! The strategies of the milestone AC-3's operations: the hash time-locked lock, claim and refund.
//!
//! A lock holds an amount for a recipient against the hash of a secret until a height; the
//! recipient claims it with the secret while the chain has not finalized the expiry, and the sender
//! takes it back once the expiry height is final. The draw keeps the locks it has seen opened and
//! the secrets it made for them (the secret is drawn here and given to the model in the lock's
//! description; the model hashes it), and it aims at the edges: a wrong secret, a claim by an
//! account that is not the recipient, a refund before the expiry and at it, an expiry too near
//! the height, a lock the sequence never saw. The contexts trail the finalized height behind the
//! height by a few blocks, so claims and refunds meet both sides of what is final.

use serde_json::{Value, json};

use super::{Draw, Gen, asset_ops};

/// Whether the class's strategies are written.
pub const BUILT: bool = true;

/// The kinds of transaction the class draws.
pub const KINDS: &[&str] = &["htlc_lock", "htlc_claim", "htlc_refund"];

/// The assets a lock may hold: ROOT in a third of the draws.
fn asset_of(g: &mut Gen) -> (String, Option<usize>) {
    if g.assets.is_empty() || g.rng.chance(1, 3) {
        return ("ROOT".to_owned(), None);
    }
    let at = g.rng.index(g.assets.len());
    (g.assets[at].label.clone(), Some(at))
}

fn open_locks(g: &Gen) -> Vec<Value> {
    (g.learned.iter())
        .filter(|e| e["lock"] == "htlc")
        .cloned()
        .collect()
}

/// Draw a transaction of the kind `kind`; another kind draws nothing of this class.
pub fn draw_of(g: &mut Gen, kind: &'static str) -> Option<Draw> {
    match kind {
        "htlc_lock" => {
            let context = g.context();
            let (mut asset, mut at) = asset_of(g);
            let mut sender = g.account();
            if g.focus_lock && !g.want_refusal && at.is_some() {
                // A lock that can be applied: an account that holds the asset locks some of it.
                if let Some((held, holder, _)) = asset_ops::holding(g) {
                    asset.clone_from(&held.label);
                    at = g.assets.iter().position(|a| a.label == held.label);
                    sender = holder;
                }
            }
            let held = at.map_or(1_000_000_000_000_000_000, |at| {
                g.held(&g.assets[at], &sender)
            });
            let recipient = g.other(&sender);
            let amount = if g.focus_lock && !g.want_refusal {
                g.viable_amount(g.decimals_of(&asset), held)
            } else {
                g.whole_amount(g.decimals_of(&asset), held)
            };
            let height = context["height"].as_u64().unwrap_or(0);
            // From a height already passed to well beyond the least lock.
            // In the asset mix a lock that is meant to be applied expires as soon as the rule lets it, so that its
            // refund is possible once the finalized height has caught up.
            let expiry = if g.focus_lock && !g.want_refusal {
                height + 10 + g.rng.below(3)
            } else {
                height + 8 + g.rng.below(24)
            };
            let secret = g.rng.hex(32);
            let description = g.description(
                "htlc_lock",
                &sender,
                json!({
                    "asset": asset,
                    "recipient": recipient,
                    "amount": amount.to_string(),
                    "secret": secret,
                    "expiry_height": expiry,
                }),
            );
            Some(Draw {
                kind: "htlc_lock",
                description,
                context,
            })
        }
        "htlc_claim" | "htlc_refund" => {
            let context = g.context();
            let claim = kind == "htlc_claim";
            let mut open = open_locks(g);
            if g.focus_lock {
                let finalized = u64::from(g.finalized);
                let usable = |lock: &Value| {
                    let expiry = lock["expiry_height"].as_u64().unwrap_or(0);
                    (expiry > finalized) == claim
                };
                if open.iter().any(&usable) {
                    open.retain(&usable);
                }
            }
            let chosen = g.rng.pick(&open).cloned();
            let (asset, id, secret, mut sender) = match chosen {
                Some(lock) => (
                    lock["asset"].as_str().unwrap_or("ROOT").to_owned(),
                    lock["id"].as_str().unwrap_or_default().to_owned(),
                    lock["secret"].as_str().unwrap_or_default().to_owned(),
                    lock[if claim { "recipient" } else { "sender" }]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                ),
                None => ("ROOT".to_owned(), g.rng.hex(32), g.rng.hex(32), g.account()),
            };
            if g.want_refusal {
                sender = g.other(&sender);
            } else if !g.focus_lock && g.rng.chance(1, 10) {
                // (A claim or a refund steered to be applied is made by the account the lock names.)
                sender = g.account();
            }
            let body = if claim {
                // A wrong secret now and then: the lock must hold (not in a claim steered to be applied).
                let secret = if !g.focus_lock && g.rng.chance(1, 8) {
                    g.rng.hex(32)
                } else {
                    secret
                };
                json!({ "asset": asset, "escrow_id": id, "secret": secret })
            } else {
                json!({ "asset": asset, "escrow_id": id })
            };
            let description = g.description(kind, &sender, body);
            Some(Draw {
                kind,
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
    if g.rng.chance(1, 5) {
        return asset_ops::draw(g);
    }
    let kind = if open_locks(g).is_empty() || g.rng.chance(1, 3) {
        "htlc_lock"
    } else if g.rng.chance(1, 2) {
        "htlc_claim"
    } else {
        "htlc_refund"
    };
    draw_of(g, kind)
}

/// Learn from an accepted transaction's answer: the lock a lock opened with the secret that was
/// drawn for it, the lock a claim or a refund closed.
pub fn learn(g: &mut Gen, draw: &Draw, answer: &Value) {
    let body = &draw.description["body"];
    match draw.kind {
        "htlc_lock" => {
            let id = answer["escrow_opened"][0].as_str().unwrap_or_default();
            g.learned.push(json!({
                "lock": "htlc",
                "asset": body["asset"],
                "id": id,
                "sender": draw.description["sender"],
                "recipient": body["recipient"],
                "secret": body["secret"],
                "expiry_height": body["expiry_height"],
            }));
        }
        "htlc_claim" | "htlc_refund" => {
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

    #[test]
    fn a_claim_or_refund_steered_to_be_applied_is_made_by_the_named_account_with_the_secret() {
        for seed in 0..100 {
            let mut g = Gen::new(seed, Class::Htlc, 0);
            g.finalized = 20;
            let secret = "ee".repeat(32);
            for (id, expiry) in [("aa".repeat(32), 50_u64), ("bb".repeat(32), 5)] {
                g.learned.push(json!({
                    "lock": "htlc", "asset": "ROOT", "id": id, "sender": "s1",
                    "recipient": "r1", "secret": secret, "expiry_height": expiry,
                }));
            }
            g.focus_lock = true;
            g.want_refusal = false;
            let claim = draw_of(&mut g, "htlc_claim").expect("a claim");
            assert_eq!(claim.description["sender"], "r1");
            assert_eq!(claim.description["body"]["secret"], secret.as_str());
            let refund = draw_of(&mut g, "htlc_refund").expect("a refund");
            assert_eq!(refund.description["sender"], "s1");
        }
    }

    #[test]
    fn a_lock_is_learned_with_its_secret_and_claimed_or_refunded_by_the_right_account() {
        let mut g = Gen::new(4, Class::Htlc, 0);
        let lock = draw_of(&mut g, "htlc_lock").expect("a lock");
        assert_eq!(
            lock.description["body"]["secret"].as_str().map(str::len),
            Some(64)
        );
        let id = "ef".repeat(32);
        g.observe(
            &lock,
            &json!({ "result": { "ok": true }, "escrow_opened": [id] }),
        );
        assert_eq!(g.learned.len(), 1);
        let secret = lock.description["body"]["secret"].clone();
        let recipient = lock.description["body"]["recipient"].clone();
        let sender = lock.description["sender"].clone();
        let claims: Vec<Draw> = (0..60)
            .filter_map(|_| draw_of(&mut g, "htlc_claim"))
            .collect();
        assert!(
            claims
                .iter()
                .any(|c| c.description["body"]["secret"] == secret
                    && c.description["sender"] == recipient)
        );
        assert!(
            claims
                .iter()
                .any(|c| c.description["body"]["secret"] != secret),
            "a wrong secret is drawn too"
        );
        let refunds: Vec<Draw> = (0..60)
            .filter_map(|_| draw_of(&mut g, "htlc_refund"))
            .collect();
        assert!(refunds.iter().any(|r| r.description["sender"] == sender));
        assert!(
            refunds
                .iter()
                .all(|r| r.description["body"].get("secret").is_none())
        );
        let claim = claims.into_iter().next().expect("a claim");
        g.observe(
            &claim,
            &json!({ "result": { "ok": true }, "escrow_closed": [id] }),
        );
        assert!(g.learned.is_empty());
    }

    #[test]
    fn the_class_draws_all_three_kinds_and_creations_to_fund_them() {
        let mut g = Gen::new(5, Class::Htlc, 2);
        let mut kinds = std::collections::BTreeSet::new();
        for _ in 0..400 {
            let next = draw(&mut g).expect("a draw");
            if next.kind == "htlc_lock" {
                let id = g.rng.hex(32);
                g.observe(
                    &next,
                    &json!({ "result": { "ok": true }, "escrow_opened": [id] }),
                );
            }
            kinds.insert(next.kind);
        }
        for kind in ["htlc_lock", "htlc_claim", "htlc_refund", "asset_create"] {
            assert!(kinds.contains(kind), "{kind}: {kinds:?}");
        }
    }
}
