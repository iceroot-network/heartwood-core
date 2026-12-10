//! The version gate (`isValidVersion`).

use heartwood_crypto::Params;

use super::npm_semver;

/// `isValidVersion`: `version` is present and not empty, valid semver, and satisfies one of the
/// ranges of the milestone's `p2p.minimumVersions` when that is a list with entries, or else one
/// of `configured` (the p2p option), with prereleases included unless `network_name` is `mainnet`.
/// An entry of the milestone's list that is not text satisfies nothing.
pub fn is_valid_version(
    version: Option<&str>,
    milestone: &Params,
    configured: &[String],
    network_name: &str,
) -> bool {
    let Some(version) = version.filter(|version| npm_semver::valid(version).is_some()) else {
        return false;
    };
    let include_prerelease = network_name != "mainnet";
    let satisfied = |range: &str| npm_semver::satisfies(version, range, include_prerelease);
    let listed = milestone
        .minimum_versions
        .as_ref()
        .filter(|ranges| !ranges.is_empty());
    match listed {
        Some(ranges) => ranges.iter().any(|range| satisfied(range)),
        None => configured.iter().any(|range| satisfied(range)),
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::managers::{Hrp, Milestones};
    use serde_json::json;

    use super::*;

    /// The version a node of `v0.1.0-testnet.1` reports, and the one of `v0.1.0-testnet.2`.
    const TESTNET_1: &str = "4.3.1-heartwood.0.1.0";
    const TESTNET_2: &str = "0.1.0";

    /// One milestone entry with the floors `floors`, or none.
    fn first(floors: Option<&[&str]>) -> Milestones {
        let mut entry = json!({"height": 1, "activeValidators": 53, "blockTime": 8});
        if let Some(floors) = floors {
            entry["p2p.minimumVersions"] = json!(floors);
        }
        Milestones::load(&json!({ "milestones": [entry] }).to_string(), Hrp::Tice).unwrap()
    }

    #[test]
    fn the_testnet_floor_admits_both_testnet_releases_off_mainnet() {
        let floor = first(Some(&[">=0.1.0"]));
        // The configured floor of a testnet.1 node (>=4.3.0) is not read while the milestone has one.
        for configured in [vec![">=4.3.0".to_owned()], vec![">=0.1.0".to_owned()]] {
            for version in [TESTNET_1, TESTNET_2] {
                let valid = is_valid_version(Some(version), floor.at(1), &configured, "testnet");
                assert!(valid, "{version} under >=0.1.0, configured {configured:?}");
            }
        }
        // The prerelease passes only off mainnet; the plain version passes on mainnet too.
        let on_mainnet = |version| is_valid_version(Some(version), floor.at(1), &[], "mainnet");
        assert!(!on_mainnet(TESTNET_1));
        assert!(on_mainnet(TESTNET_2));
        assert!(!on_mainnet("0.0.9"));
    }

    #[test]
    fn without_a_milestone_floor_the_configured_floor_decides() {
        let unfloored = first(None);
        let at = unfloored.at(1);
        // A testnet.2 node floors at >=0.1.0 and admits both releases off mainnet.
        let new = [">=0.1.0".to_owned()];
        assert!(is_valid_version(Some(TESTNET_2), at, &new, "devnet"));
        assert!(is_valid_version(Some(TESTNET_1), at, &new, "devnet"));
        // A testnet.1 node floors at >=4.3.0 and refuses 0.1.0: such a network moves at once.
        let old = [">=4.3.0".to_owned()];
        assert!(is_valid_version(Some(TESTNET_1), at, &old, "devnet"));
        assert!(!is_valid_version(Some(TESTNET_2), at, &old, "devnet"));
    }

    #[test]
    fn the_shipped_testnet_floor_admits_both_releases_at_every_entry() {
        let text = include_str!("../../../kernel/networks/testnet/milestones.json");
        let milestones = Milestones::load(text, Hrp::Tice).unwrap();
        let old = [">=4.3.0".to_owned()];
        for params in milestones.all() {
            let floors = params.minimum_versions.as_deref().unwrap_or_default();
            assert_eq!(floors, [">=0.1.0".to_owned()], "at {}", params.height());
            for version in [TESTNET_1, TESTNET_2] {
                let valid = is_valid_version(Some(version), params, &old, "testnet");
                assert!(valid, "{version} at {}", params.height());
            }
        }
    }
}
