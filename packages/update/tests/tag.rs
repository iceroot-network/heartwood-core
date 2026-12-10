//! Release tags: what parses, the order, and the track of each network.

use heartwood_update::{ReleaseTag, Track, UpdateError};

fn tag(text: &str) -> ReleaseTag {
    ReleaseTag::parse(text).unwrap()
}

#[test]
fn numbers_are_ordered_as_numbers() {
    assert!(tag("v0.1.9") < tag("v0.1.10"));
    assert!(tag("v0.9.0") < tag("v0.10.0"));
    assert!(tag("v1.0.0") > tag("v0.99.99"));
    assert!(tag("v0.1.0-testnet.2") < tag("v0.1.0-testnet.10"));
    assert!(tag("v0.1.0-testnet.9") < tag("v0.1.0-testnet.10"));
}

#[test]
fn a_pre_release_is_below_its_release_and_above_the_one_before() {
    assert!(tag("v0.1.0-testnet.10") < tag("v0.1.0"));
    assert!(tag("v0.1.0") < tag("v0.1.1-testnet.1"));
    assert!(tag("v0.0.9") < tag("v0.1.0-testnet.1"));
}

#[test]
fn pre_release_fields_follow_semantic_version_precedence() {
    // A number below a word, words by their bytes, a shorter list below a longer one it starts.
    let ordered = [
        "v1.0.0-alpha",
        "v1.0.0-alpha.1",
        "v1.0.0-alpha.beta",
        "v1.0.0-beta",
        "v1.0.0-beta.2",
        "v1.0.0-beta.11",
        "v1.0.0-rc.1",
        "v1.0.0",
    ];
    for pair in ordered.windows(2) {
        assert!(tag(pair[0]) < tag(pair[1]), "{} < {}", pair[0], pair[1]);
    }
    let mut shuffled: Vec<ReleaseTag> = ordered.iter().rev().map(|text| tag(text)).collect();
    shuffled.sort();
    let sorted: Vec<&str> = shuffled.iter().map(ReleaseTag::as_str).collect();
    assert_eq!(sorted, ordered);
}

#[test]
fn equal_tags_compare_equal() {
    assert_eq!(tag("v0.1.0-testnet.3"), tag("v0.1.0-testnet.3"));
    assert_eq!(
        tag("v0.1.0-testnet.3").cmp(&tag("v0.1.0-testnet.3")),
        std::cmp::Ordering::Equal
    );
    assert_eq!(tag("v0.1.0-testnet.3").to_string(), "v0.1.0-testnet.3");
}

#[test]
fn text_that_is_not_a_tag_is_refused() {
    for text in [
        "",
        "0.1.0",
        "v0.1",
        "v0.1.0.1",
        "v01.1.0",
        "v0.1.0-testnet.02",
        "v0.1.0-",
        "v0.1.0-testnet..1",
        "v0.1.0+build.1",
        "v0.1.0-test_net.1",
        "v0.1.0-testnet.1/../x",
        "V0.1.0",
        "v-1.0.0",
        "v99999999999999999999.0.0",
    ] {
        assert_eq!(
            ReleaseTag::parse(text),
            Err(UpdateError::Tag(text.to_owned())),
            "{text:?}"
        );
    }
    let long = format!("v0.1.0-{}", "a".repeat(80));
    assert!(ReleaseTag::parse(&long).is_err());
}

#[test]
fn each_network_has_its_own_track() {
    assert_eq!(Track::of_network("testnet"), Some(Track::Testnet));
    assert_eq!(Track::of_network("mainnet"), Some(Track::Mainnet));
    assert_eq!(Track::of_network("devnet"), None);
    assert_eq!(tag("v0.1.0-testnet.3").track(), Some(Track::Testnet));
    assert_eq!(tag("v0.1.0").track(), Some(Track::Mainnet));
    assert_eq!(tag("v0.1.0-devnet.1").track(), None);
    assert_eq!(tag("v0.1.0-testnet").track(), None);
    assert_eq!(tag("v0.1.0-rc.1").track(), None);
    assert!(tag("v0.1.0-testnet.3").is_for("testnet"));
    assert!(!tag("v0.1.0-testnet.3").is_for("mainnet"));
    assert!(tag("v0.2.0").is_for("mainnet"));
    assert!(!tag("v0.2.0").is_for("testnet"));
    assert!(!tag("v0.1.0-devnet.1").is_for("devnet"));
    assert_eq!(
        tag("v0.1.0").require_for("testnet"),
        Err(UpdateError::WrongTrack {
            tag: "v0.1.0".to_owned(),
            network: "testnet".to_owned()
        })
    );
}
