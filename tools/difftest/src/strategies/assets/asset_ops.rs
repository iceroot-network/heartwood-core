//! The strategies of the milestone AC-1's operations: creation, metadata update, the four
//! authority operations, exit, and the transfer and burn of an asset other than ROOT.
//!
//! Descriptions only (see the module above): amounts, names, holders and contexts are drawn, the
//! model builds and signs the bytes. A draw before any asset exists is a creation. Distribution
//! lists are written in the order drawn, not sorted by address (the harness holds no address
//! bytes): a list of two or more entries is then sometimes in the order the rules want and
//! sometimes not, and the refusal is as much a part of the comparison as the acceptance.

use serde_json::{Value, json};

use super::{Asset, Draw, Gen};

/// The kinds of transaction this milestone adds, and the two it extends to other assets.
pub const KINDS: &[&str] = &[
    "asset_create",
    "asset_metadata_update",
    "authority_propose",
    "authority_accept",
    "authority_cancel",
    "authority_renounce",
    "asset_exit",
    "transfer",
    "burn",
];

/// The authority role of an asset: the one role of this release.
const ROLE: u64 = 0;

fn metadata(g: &mut Gen) -> Value {
    if g.rng.chance(1, 3) {
        return Value::Null;
    }
    let serial = g.serial();
    json!({
        "uri": format!("https://example.org/asset/{serial}.json"),
        "content_hash": g.rng.hex(32),
    })
}

fn create(g: &mut Gen, sender: &str) -> Value {
    let serial = g.serial();
    let supply = match g.rng.below(6) {
        0 => 1_u128,
        1 => u128::from(u64::MAX),
        _ => u128::from(g.rng.below(1_000_000_000_000).saturating_add(1)),
    };
    let mut distribution = Vec::new();
    for _ in 0..g.rng.below(4) {
        let recipient = g.other(sender);
        let amount = g.amount(supply / 4);
        distribution.push(json!({ "recipient": recipient, "amount": amount.to_string() }));
    }
    json!({
        "name": format!("Asset{serial}"),
        "symbol": format!("T{}", serial % 1000),
        "decimals": g.rng.below(19),
        "supply": supply.to_string(),
        "metadata": metadata(g),
        "distribution": distribution,
    })
}

/// The asset a draw works on: usually one the sequence created, rarely one that is not
/// registered.
fn target(g: &mut Gen) -> Option<Asset> {
    if g.rng.chance(1, 25) {
        return None;
    }
    let mut assets = g.assets.clone();
    if g.focus_pending && assets.iter().any(|asset| asset.pending.is_some()) {
        assets.retain(|asset| asset.pending.is_some());
    } else if (g.focus_pending || g.focus_live) && assets.iter().any(|asset| !asset.renounced) {
        assets.retain(|asset| !asset.renounced);
    }
    g.rng.pick(&assets).cloned()
}

/// An asset an account holds, with the account that holds the most of it and what it holds, from the
/// shadow: one of the assets that has a holder, at random.
pub fn holding(g: &mut Gen) -> Option<(Asset, String, u128)> {
    let held: Vec<(Asset, String, u128)> = g
        .assets
        .iter()
        .filter_map(|asset| {
            asset
                .held
                .iter()
                .filter(|(_, amount)| **amount > 0)
                .max_by_key(|(_, amount)| **amount)
                .map(|(account, amount)| (asset.clone(), account.clone(), *amount))
        })
        .collect();
    g.rng.pick(&held).cloned()
}

/// As [`holding`], among the assets whose richest holder holds at least `units` whole units of it: what a
/// draw that locks entries of a whole unit at least (the time-locked transfer) can work on.
pub fn holding_of_units(g: &mut Gen, units: u128) -> Option<(Asset, String, u128)> {
    let held: Vec<(Asset, String, u128)> = g
        .assets
        .iter()
        .filter_map(|asset| {
            let unit = 10_u128.checked_pow(asset.decimals).unwrap_or(1);
            asset
                .held
                .iter()
                .max_by_key(|(_, amount)| **amount)
                .filter(|(_, amount)| **amount >= unit.saturating_mul(units))
                .map(|(account, amount)| (asset.clone(), account.clone(), *amount))
        })
        .collect();
    g.rng.pick(&held).cloned()
}

/// The asset's label in a body: the created one, or one nobody created.
fn label(asset: &Option<Asset>) -> String {
    asset.as_ref().map_or_else(
        || format!("{:064x}", 0xdead_u32),
        |asset| asset.label.clone(),
    )
}

/// The account that sends an authority transaction: the holder when it is known and usually
/// right, the pending holder for an accept, otherwise any account.
fn actor(g: &mut Gen, asset: &Option<Asset>, kind: &str) -> String {
    let wanted = asset.as_ref().and_then(|asset| match kind {
        "authority_accept" => asset.pending.clone(),
        _ => asset
            .authority
            .clone()
            .or_else(|| Some(asset.creator.clone())),
    });
    match wanted {
        Some(account) if g.want_refusal => g.other(&account),
        // (A draw steered to be applied is made by the account the rule names.)
        Some(account) if g.focus_live || !g.rng.chance(1, 8) => account,
        _ => g.account(),
    }
}

/// Draw the next transaction of the class.
pub fn draw(g: &mut Gen) -> Option<Draw> {
    let kind: &'static str = if g.assets.is_empty() || g.rng.chance(1, 8) {
        "asset_create"
    } else {
        let weights: [(&'static str, u64); 8] = [
            ("asset_metadata_update", 2),
            ("authority_propose", 3),
            ("authority_accept", 3),
            ("authority_cancel", 1),
            ("authority_renounce", 1),
            ("asset_exit", 3),
            ("transfer", 5),
            ("burn", 3),
        ];
        let total: u64 = weights.iter().map(|(_, weight)| weight).sum();
        let mut roll = g.rng.below(total);
        let mut chosen = "transfer";
        for (kind, weight) in weights {
            if roll < weight {
                chosen = kind;
                break;
            }
            roll -= weight;
        }
        chosen
    };
    draw_of(g, kind)
}

/// Draw a transaction of the kind `kind` (one of [`KINDS`]; another kind draws nothing). Before
/// any asset exists every kind but a creation, a transfer or a burn of ROOT names an asset nobody
/// created, which is a refusal worth comparing too.
pub fn draw_of(g: &mut Gen, kind: &'static str) -> Option<Draw> {
    if !KINDS.contains(&kind) {
        return None;
    }
    let context = g.context();
    let asset = target(g);
    let (sender, body, memo) = match kind {
        "asset_create" => {
            let sender = g.account();
            let body = create(g, &sender);
            (sender, body, None)
        }
        "asset_metadata_update" => {
            let sender = actor(g, &asset, kind);
            let body = json!({ "asset": label(&asset), "metadata": metadata(g) });
            (sender, body, None)
        }
        "authority_propose" => {
            let sender = actor(g, &asset, kind);
            let holder = g.other(&sender);
            let body = json!({ "asset": label(&asset), "role": ROLE, "holder": holder });
            (sender, body, None)
        }
        "authority_accept" | "authority_cancel" | "authority_renounce" => {
            let sender = actor(g, &asset, kind);
            (
                sender,
                json!({ "asset": label(&asset), "role": ROLE }),
                None,
            )
        }
        "asset_exit" if g.focus_lock && !g.want_refusal && holding(g).is_some() => {
            // An exit that can be applied: the richest holder of an asset exits whole units of it,
            // never more than the holder has (a holding below one unit exits all of it, which the
            // rule takes: it asks no whole unit, only that the holder has the amount).
            let (asset, sender, held) = holding(g).expect("a holding");
            let amount = g.viable_amount(asset.decimals, held);
            let memo = Some(format!("destination {}", g.serial()));
            (
                sender,
                json!({ "asset": asset.label, "amount": amount.to_string() }),
                memo,
            )
        }
        "asset_exit" | "burn" => {
            let sender = g.account();
            let held = asset.as_ref().map_or(0, |asset| g.held(asset, &sender));
            let amount = g.amount(held);
            let memo = (kind == "asset_exit").then(|| format!("destination {}", g.serial()));
            (
                sender,
                json!({ "asset": label(&asset), "amount": amount.to_string() }),
                memo,
            )
        }
        _ => {
            // A transfer: ROOT now and then (the rule of the old kind stays), otherwise the asset.
            let sender = g.account();
            let rooted = asset.is_none() || g.rng.chance(1, 8);
            let held = asset
                .as_ref()
                .filter(|_| !rooted)
                .map_or(0, |asset| g.held(asset, &sender));
            let mut items = Vec::new();
            for _ in 0..=g.rng.below(2) {
                let recipient = g.other(&sender);
                let amount = g.amount(held);
                items.push(json!({ "recipient": recipient, "amount": amount.to_string() }));
            }
            let id = if rooted {
                "ROOT".to_owned()
            } else {
                label(&asset)
            };
            (sender, json!({ "asset": id, "items": items }), None)
        }
    };
    let mut description = g.description(kind, &sender, body);
    if let Some(memo) = memo {
        description["memo"] = json!(memo);
    }
    Some(Draw {
        kind,
        description,
        context,
    })
}

/// Learn from an accepted transaction's answer: the asset a creation made, the balances it moved
/// and the authority's moves.
pub fn learn(g: &mut Gen, draw: &Draw, answer: &Value) {
    let sender = draw.description["sender"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    if draw.kind == "asset_create" {
        let nonce = draw.description["nonce"].as_u64().unwrap_or_default();
        let id = answer["assets_created"][0]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        g.assets.push(Asset {
            label: format!("native:{sender}:{nonce}"),
            id,
            creator: sender.clone(),
            decimals: draw.description["body"]["decimals"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0),
            held: Default::default(),
            authority: Some(sender.clone()),
            pending: None,
            renounced: false,
        });
    }
    // The balances the answer lists, by account label and asset id.
    if let Some(changes) = answer["balance_changes"].as_object() {
        for (account, assets) in changes {
            for asset in g.assets.iter_mut() {
                let Some(delta) = assets[&asset.id].as_str() else {
                    continue;
                };
                let held = asset.held.entry(account.clone()).or_insert(0);
                let (sign, digits) = delta.split_at(delta.len().min(1));
                let units: u128 = digits.parse().unwrap_or(0);
                *held = if sign == "-" {
                    held.saturating_sub(units)
                } else {
                    held.saturating_add(units)
                };
            }
        }
    }
    let label = draw.description["body"]["asset"]
        .as_str()
        .unwrap_or_default();
    if let Some(asset) = g.assets.iter_mut().find(|asset| asset.label == label) {
        match draw.kind {
            "authority_propose" => {
                asset.pending = draw.description["body"]["holder"]
                    .as_str()
                    .map(str::to_owned);
            }
            "authority_accept" => {
                asset.authority = asset.pending.take();
            }
            "authority_cancel" => asset.pending = None,
            "authority_renounce" => {
                asset.authority = None;
                asset.pending = None;
                asset.renounced = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Class;
    use super::*;

    #[test]
    fn the_first_draw_is_a_creation_and_every_draw_is_a_description() {
        let mut g = Gen::new(3, Class::Assets, 0);
        let first = draw(&mut g).expect("a draw");
        assert_eq!(first.kind, "asset_create");
        for _ in 0..200 {
            let next = draw(&mut g).expect("a draw");
            assert!(KINDS.contains(&next.kind), "{}", next.kind);
            assert_eq!(next.description["kind"], next.kind);
            assert_eq!(next.description["fee"], "auto");
            assert!(next.context["height"].as_u64().is_some());
        }
    }

    #[test]
    fn a_steered_exit_never_asks_for_more_than_the_holder_has() {
        // A holder of less than one unit (decimals 18, 7 base units) and one of many units.
        for (decimals, held, whole_only) in
            [(18_u32, 7_u128, false), (2, 12_345, true), (0, 1, true)]
        {
            for seed in 0..40 {
                let mut g = Gen::new(seed, Class::Assets, 0);
                g.focus_lock = true;
                g.want_refusal = false;
                let sender = g.account();
                g.assets.push(Asset {
                    label: format!("native:{sender}:1"),
                    id: "cd".repeat(32),
                    creator: sender.clone(),
                    decimals,
                    held: [(sender.clone(), held)].into_iter().collect(),
                    authority: None,
                    pending: None,
                    renounced: false,
                });
                let exit = draw_of(&mut g, "asset_exit").expect("a draw");
                let amount: u128 = exit.description["body"]["amount"]
                    .as_str()
                    .and_then(|amount| amount.parse().ok())
                    .expect("an amount");
                assert!(amount >= 1 && amount <= held, "{amount} of {held}");
                if whole_only {
                    assert_eq!(amount % 10_u128.pow(decimals), 0);
                }
            }
        }
    }

    #[test]
    fn an_authority_draw_steered_to_be_applied_is_made_by_the_account_the_rule_names() {
        for seed in 0..100 {
            let mut g = Gen::new(seed, Class::Assets, 0);
            let creator = g.account();
            let mut asset = Asset {
                label: "native:a:1".to_owned(),
                id: "ab".repeat(32),
                creator: creator.clone(),
                decimals: 6,
                held: std::collections::BTreeMap::new(),
                authority: None,
                pending: None,
                renounced: false,
            };
            asset.authority = Some(creator.clone());
            g.assets.push(asset);
            g.focus_live = true;
            for kind in [
                "authority_propose",
                "authority_renounce",
                "asset_metadata_update",
            ] {
                let next = draw_of(&mut g, kind).expect("a draw");
                let on = next.description["body"]["asset"]
                    .as_str()
                    .expect("an asset");
                // The draw names the asset (a fraction of the draws name none: a refusal drawn on purpose).
                if on == "native:a:1" {
                    assert_eq!(next.description["sender"], creator.as_str(), "{kind}");
                }
            }
        }
    }

    #[test]
    fn a_draw_with_the_same_seed_repeats_and_a_creation_is_learned_from_its_answer() {
        let sequence = |seed| {
            let mut g = Gen::new(seed, Class::Assets, 4);
            (0..30)
                .filter_map(|_| draw(&mut g))
                .map(|d| d.description)
                .collect::<Vec<_>>()
        };
        assert_eq!(sequence(9), sequence(9));
        assert_ne!(sequence(9), sequence(10));
        let mut g = Gen::new(1, Class::Assets, 0);
        let creation = draw(&mut g).expect("a draw");
        let sender = creation.description["sender"]
            .as_str()
            .expect("sender")
            .to_owned();
        let answer = json!({
            "result": { "ok": true },
            "assets_created": ["ab".repeat(32)],
            "balance_changes": { sender.clone(): { "ab".repeat(32): "+500" } },
        });
        g.observe(&creation, &answer);
        assert_eq!(g.assets.len(), 1);
        assert_eq!(g.assets[0].held.get(&sender), Some(&500));
        assert_eq!(g.nonce(&sender), super::super::START_NONCE + 2);
        // A refused transaction changes nothing.
        let before = g.nonces.clone();
        g.observe(&creation, &json!({ "result": { "error": "bad_nonce" } }));
        assert_eq!(g.nonces, before);
    }
}
