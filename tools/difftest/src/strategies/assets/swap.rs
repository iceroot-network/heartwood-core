//! The strategies of the milestone AC-4's operation: the swap.
//!
//! The sender of a swap is the taker; the offer carries the maker, what the maker gives and wants,
//! an expiry height and the maker's nonce, and the offer's witness is the maker's (the model signs
//! it with the pool's key for the maker). The draw takes the two parties' holdings from the shadow
//! and offers a pair of assets in both directions, with amounts around what each side holds, and
//! it aims at the edges on purpose: a maker's nonce that is not the maker's next, an expiry in the
//! past, a taker who is the maker, a pair of one asset, an offer for more than the maker holds.
//! An accepted swap advances the maker's nonce as well as the taker's, and the shadow follows.

use serde_json::{Value, json};

use super::{Draw, Gen, asset_ops};

/// Whether the class's strategies are written.
pub const BUILT: bool = true;

/// The kinds of transaction the class draws.
pub const KINDS: &[&str] = &["swap"];

/// An asset of the draw and the account that holds the most of it, from the shadow: ROOT, or one
/// the sequence created.
fn side(g: &mut Gen) -> (String, Option<usize>) {
    if g.assets.is_empty() || g.rng.chance(1, 4) {
        return ("ROOT".to_owned(), None);
    }
    let at = g.rng.index(g.assets.len());
    (g.assets[at].label.clone(), Some(at))
}

/// Draw a transaction of the kind `kind`; another kind draws nothing of this class.
pub fn draw_of(g: &mut Gen, kind: &'static str) -> Option<Draw> {
    if kind != "swap" {
        return asset_ops::draw_of(g, kind);
    }
    let context = g.context();
    if g.focus_lock
        && !g.want_refusal
        && let Some((asset, maker, held)) = asset_ops::holding(g)
    {
        // A swap that can be applied: the maker gives some of an asset it holds for a little ROOT.
        let taker = g.other(&maker);
        let give_amount = 1 + u128::from(g.rng.below(u64::try_from(held).unwrap_or(u64::MAX)));
        let want_amount = 1_000_000 + u128::from(g.rng.below(1_000_000_000_000));
        let height = context["height"].as_u64().unwrap_or(0);
        let expiry = height + 6 + g.rng.below(30);
        let maker_nonce = g.nonce(&maker).saturating_sub(1);
        let description = g.description(
            "swap",
            &taker,
            json!({
                "offer": {
                    "maker": maker,
                    "give_asset": asset.label,
                    "give_amount": give_amount.to_string(),
                    "want_asset": "ROOT",
                    "want_amount": want_amount.to_string(),
                    "expiry_height": expiry,
                    "maker_nonce": maker_nonce,
                }
            }),
        );
        return Some(Draw {
            kind: "swap",
            description,
            context,
        });
    }
    let taker = g.account();
    let maker = if g.rng.chance(1, 15) {
        taker.clone()
    } else {
        g.other(&taker)
    };
    let (give, give_at) = side(g);
    let (mut want, mut want_at) = side(g);
    // Two sides of one asset are a refusal worth drawing now and then, not most of the time.
    if want == give && !g.rng.chance(1, 15) {
        (want, want_at) = match give_at {
            None if !g.assets.is_empty() => {
                let at = g.rng.index(g.assets.len());
                (g.assets[at].label.clone(), Some(at))
            }
            _ => ("ROOT".to_owned(), None),
        };
    }
    let give_held = give_at.map_or(1_000_000_000_000_000_000, |at| {
        g.held(&g.assets[at], &maker)
    });
    let want_held = want_at.map_or(1_000_000_000_000_000_000, |at| {
        g.held(&g.assets[at], &taker)
    });
    let give_amount = g.amount(give_held);
    let want_amount = g.amount(want_held);
    let height = context["height"].as_u64().unwrap_or(0);
    let expiry = (height + g.rng.below(40)).saturating_sub(3);
    // The offer names the maker's current nonce, one below the nonce of the maker's next transaction.
    let mut maker_nonce = g.nonce(&maker).saturating_sub(1);
    match g.rng.below(14) {
        0 => maker_nonce = maker_nonce.saturating_sub(1),
        1 => maker_nonce += 1,
        _ => {}
    }
    let description = g.description(
        "swap",
        &taker,
        json!({
            "offer": {
                "maker": maker,
                "give_asset": give,
                "give_amount": give_amount.to_string(),
                "want_asset": want,
                "want_amount": want_amount.to_string(),
                "expiry_height": expiry,
                "maker_nonce": maker_nonce,
            }
        }),
    );
    Some(Draw {
        kind: "swap",
        description,
        context,
    })
}

/// Draw the next transaction of the class.
pub fn draw(g: &mut Gen) -> Option<Draw> {
    if g.assets.is_empty() && g.rng.chance(2, 3) {
        return asset_ops::draw_of(g, "asset_create");
    }
    if g.rng.chance(1, 4) {
        return asset_ops::draw(g);
    }
    draw_of(g, "swap")
}

/// Learn from an accepted swap: the maker's nonce moves with the taker's.
pub fn learn(g: &mut Gen, draw: &Draw, _answer: &Value) {
    if draw.kind != "swap" {
        return;
    }
    let maker = draw.description["body"]["offer"]["maker"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let taker = draw.description["sender"].as_str().unwrap_or_default();
    // The taker's nonce moved in `observe`; a maker who is the taker is spent once.
    if maker != taker {
        let next = g.nonce(&maker) + 1;
        g.nonces.insert(maker, next);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Class, Gen, START_NONCE};
    use super::*;

    #[test]
    fn an_offer_names_both_sides_and_the_makers_nonce_and_an_accepted_swap_spends_both() {
        let mut g = Gen::new(6, Class::Swap, 0);
        let mut exact = 0;
        let mut taken = None;
        for _ in 0..200 {
            let next = draw_of(&mut g, "swap").expect("a swap");
            let offer = &next.description["body"]["offer"];
            assert!(offer["maker"].is_string() && offer["give_asset"].is_string());
            let maker = offer["maker"].as_str().unwrap_or_default();
            if offer["maker_nonce"] == g.nonce(maker).saturating_sub(1) {
                exact += 1;
                if maker != next.description["sender"] && taken.is_none() {
                    taken = Some(next);
                }
            }
        }
        assert!(
            exact > 100,
            "most offers carry the maker's next nonce: {exact}"
        );
        let swap = taken.expect("a swap by two accounts");
        let maker = swap.description["body"]["offer"]["maker"]
            .as_str()
            .expect("maker")
            .to_owned();
        let taker = swap.description["sender"]
            .as_str()
            .expect("taker")
            .to_owned();
        g.observe(&swap, &json!({ "result": { "ok": true } }));
        assert_eq!(g.nonce(&maker), START_NONCE + 2);
        assert_eq!(g.nonce(&taker), START_NONCE + 2);
    }

    #[test]
    fn the_class_funds_itself_with_creations_first() {
        let mut g = Gen::new(7, Class::Swap, 1);
        let kinds: std::collections::BTreeSet<&str> = (0..100)
            .filter_map(|_| draw(&mut g))
            .map(|d| d.kind)
            .collect();
        assert!(
            kinds.contains("swap") && kinds.contains("asset_create"),
            "{kinds:?}"
        );
    }
}
