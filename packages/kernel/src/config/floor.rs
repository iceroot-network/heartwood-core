//! The version floor: the node's own version against the `p2p.minimumVersions` of the milestones.
//!
//! The floor in force at the stored tip (height 1 at a first start) must admit the node's version,
//! or the start stops and names the height. A later milestone whose floor would refuse the node is
//! a warning, with its height: the node is cut off there, as the network intends.

use heartwood_crypto::{Milestones, Params};
use thiserror::Error;

/// A later milestone whose floor refuses the node's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorWarning {
    /// The milestone's height.
    pub height: u32,
    /// Its minimum versions.
    pub ranges: Vec<String>,
}

/// The floor in force refuses the node's version.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "this node's version {version} is below the minimum versions {} in force at height {height}",
    ranges.join(", ")
)]
pub struct FloorError {
    /// The height whose milestone refuses the node.
    pub height: u32,
    /// The node's version.
    pub version: String,
    /// The milestone's minimum versions.
    pub ranges: Vec<String>,
}

/// Check the node's version `own_version` on the network named `network_name` against the floor
/// in force at `height` and the later ones; `gate` is the peers' version gate (whether a version
/// passes a milestone's minimum versions on the network). On a chain by slot `opened` is the
/// height of the block that opened the round of the tip: an entry is in force once its height is at
/// or below it (the entry takes effect at the first round start at or after its height), and not at
/// the position by height; by height it is `None`.
pub fn check(
    milestones: &Milestones,
    own_version: &str,
    network_name: &str,
    height: u32,
    opened: Option<u32>,
    gate: &dyn Fn(&str, &Params, &str) -> bool,
) -> Result<Vec<FloorWarning>, FloorError> {
    let admits = |params: &Params| gate(own_version, params, network_name);
    let ranges = |params: &Params| params.minimum_versions.clone().unwrap_or_default();
    let warning = |p: &Params| FloorWarning {
        height: p.height(),
        ranges: ranges(p),
    };
    let all = milestones.all();
    let started = |p: &Params| match opened {
        Some(opened) => p.height() <= opened,
        None => p.effective_height() <= u64::from(height),
    };
    let in_force = match opened {
        Some(_) => all.iter().rev().find(|p| started(p)),
        None => Some(milestones.at(height)),
    }
    .unwrap_or_else(|| milestones.at(1));
    let later = all.iter().filter(|p| !started(p) && !admits(p));
    match admits(in_force) {
        true => Ok(later.map(warning).collect()),
        false => Err(FloorError {
            height,
            version: own_version.to_owned(),
            ranges: ranges(in_force),
        }),
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::Hrp;
    use serde_json::{Value, json};

    use super::*;

    /// A first milestone with the floor `>=4.3.0`, then `later`.
    fn milestones(later: &[Value]) -> Milestones {
        let first = json!({"height": 1, "activeValidators": 1, "blockTime": 8,
                           "p2p.minimumVersions": [">=4.3.0"]});
        let all: Vec<Value> = std::iter::once(first)
            .chain(later.iter().cloned())
            .collect();
        Milestones::load(&json!({"milestones": all}).to_string(), Hrp::Tice).unwrap()
    }

    /// A gate of `>=a.b.c` ranges over plain versions.
    fn gate(version: &str, params: &Params, _network: &str) -> bool {
        let parse =
            |text: &str| -> Vec<u32> { text.split('.').map(|n| n.parse().unwrap()).collect() };
        let listed = params.minimum_versions.as_ref().unwrap();
        listed
            .iter()
            .any(|range| parse(version) >= parse(range.trim_start_matches(">=")))
    }

    #[test]
    fn the_floor_in_force_refuses_and_a_later_one_warns() {
        let raised =
            |height: u32, floor: &str| json!({"height": height, "p2p.minimumVersions": [floor]});
        let later = milestones(&[raised(100, ">=4.4.0"), raised(200, ">=5.0.0")]);
        // The first floor is >=4.3.0 from height 1.
        assert_eq!(
            check(&later, "4.3.1", "devnet", 1, None, &gate),
            Ok(vec![
                FloorWarning {
                    height: 100,
                    ranges: vec![">=4.4.0".into()]
                },
                FloorWarning {
                    height: 200,
                    ranges: vec![">=5.0.0".into()]
                },
            ])
        );
        assert_eq!(
            check(&later, "4.4.0", "devnet", 99, None, &gate)
                .unwrap()
                .len(),
            1
        );
        let error = check(&later, "4.3.1", "devnet", 150, None, &gate).unwrap_err();
        assert_eq!(
            error,
            FloorError {
                height: 150,
                version: "4.3.1".into(),
                ranges: vec![">=4.4.0".into()]
            }
        );
        assert!(error.to_string().contains("150"), "{error}");
        assert_eq!(
            check(&later, "5.0.0", "devnet", 1, None, &gate),
            Ok(Vec::new())
        );
        assert!(check(&milestones(&[]), "4.2.9", "devnet", 1, None, &gate).is_err());
    }

    #[test]
    fn on_a_chain_by_slot_a_floor_is_in_force_from_the_block_that_opens_a_round_at_or_after_it() {
        // One seat gives a round of one slot by height; the file below stands for a chain by slot
        // whose round opened at height 8, with a raised floor at height 9 that has not taken effect
        // (the next round start is later).
        let raised = json!({"height": 9, "p2p.minimumVersions": [">=4.4.0"]});
        let file = milestones(&[raised]);
        // By height the entry is in force from its own position: the node is refused at height 10.
        assert!(check(&file, "4.3.1", "devnet", 10, None, &gate).is_err());
        // By slot the round of the tip opened at height 8: the entry is a later floor, a warning.
        assert_eq!(
            check(&file, "4.3.1", "devnet", 10, Some(8), &gate),
            Ok(vec![FloorWarning {
                height: 9,
                ranges: vec![">=4.4.0".into()]
            }])
        );
        // Once a round opens at or after height 9 the entry is in force.
        let error = check(&file, "4.3.1", "devnet", 12, Some(12), &gate).unwrap_err();
        assert_eq!(error.ranges, vec![">=4.4.0".to_owned()]);
        assert_eq!(
            check(&file, "4.4.0", "devnet", 12, Some(12), &gate),
            Ok(Vec::new())
        );
    }
}
