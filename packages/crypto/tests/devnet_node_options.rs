//! The node options of a development network: the text `[NODE:]KEY=VALUE`, the table of options
//! the nodes' configuration knows, the checks of a list of them, and the table held to the source
//! of the reader of the options. Every input is a plain setting.

use heartwood_crypto::genesis::devnet::{self, NODE_OPTIONS, NodeOption, NodeOptionKind};
use serde_json::json;

fn option(text: &str) -> NodeOption {
    text.parse().expect("a node option")
}

fn checked(texts: &[&str], nodes: u32) -> Result<(), String> {
    let list: Vec<NodeOption> = texts.iter().map(|text| option(text)).collect();
    devnet::check_node_options(&list, nodes).map_err(|error| error.to_string())
}

#[test]
fn an_option_is_an_optional_node_a_key_and_a_json_value() {
    let every = option("p2p.minimumNetworkReach=3");
    assert_eq!(
        (every.node, every.key.as_str(), every.value.clone()),
        (None, "p2p.minimumNetworkReach", json!(3))
    );
    let one = option("12:p2p.networkStart=true");
    assert_eq!((one.node, one.value), (Some(12), json!(true)));
    // A value that holds a colon or an equals sign is still the value.
    let text = option("p2p.server.hostname=\"127.0.0.1:1=2\"");
    assert_eq!(text.value, json!("127.0.0.1:1=2"));
    assert_eq!(option("2:p2p.rateLimit=7").to_string(), "2:p2p.rateLimit=7");
    assert_eq!(every.to_string(), "p2p.minimumNetworkReach=3");
}

#[test]
fn a_text_that_is_not_an_option_is_refused() {
    for text in [
        "",
        "p2p.minimumNetworkReach",
        "p2p.minimumNetworkReach=",
        "p2p.minimumNetworkReach=three",
        "=3",
        "2:=3",
        ":p2p.rateLimit=7",
        "x:p2p.rateLimit=7",
        "0:p2p.rateLimit=7",
        "-1:p2p.rateLimit=7",
        "99999999999:p2p.rateLimit=7",
    ] {
        assert!(text.parse::<NodeOption>().is_err(), "{text:?}");
    }
}

#[test]
fn a_known_key_with_a_value_of_its_kind_is_accepted() {
    assert!(checked(&["p2p.minimumNetworkReach=3"], 5).is_ok());
    assert!(checked(&["p2p.minimumNetworkReach=0", "p2p.rateLimit=7"], 5).is_ok());
    assert!(checked(&["p2p.networkStart=true", "5:p2p.skipDiscovery=false"], 5).is_ok());
    assert!(checked(&["p2p.server.banSeconds=0"], 1).is_ok());
    assert!(checked(&["p2p.finalityConflictDisconnectSeconds=60"], 4).is_ok());
    assert!(checked(&[], 1).is_ok());
}

#[test]
fn the_inbound_limits_of_the_peer_to_peer_package_are_node_options() {
    for text in [
        "p2p.maxPeersPerSubnet=16",
        "p2p.maxInboundConnections=512",
        "p2p.reservedInboundConnections=0",
        "p2p.maxAddressConnections=8",
    ] {
        assert!(checked(&[text], 4).is_ok(), "{text}");
    }
    assert!(checked(&["p2p.maxInboundConnections=0"], 4).is_err());
}

#[test]
fn a_key_the_nodes_configuration_does_not_know_is_refused_and_the_known_ones_are_named() {
    for text in [
        "p2p.noSuchOption=1",
        "p2p=1",
        "pool.maxTransactionsInPool=10",
        // Options the devnet writes itself are not for the command line.
        "p2p.remoteAccess=[\"127.0.0.1\"]",
        "p2p.devnet={}",
        "p2p.server.hostname=\"127.0.0.2\"",
        // A key is spelled as the entry spells it.
        "p2p.MinimumNetworkReach=3",
        "minimumNetworkReach=3",
        "3:p2p.noSuchOption=1",
    ] {
        let refused = checked(&[text], 5).expect_err(text);
        assert!(
            refused.contains("p2p.minimumNetworkReach"),
            "{text}: {refused}"
        );
    }
}

#[test]
fn a_value_of_the_wrong_kind_is_refused() {
    for text in [
        "p2p.minimumNetworkReach=\"3\"",
        "p2p.minimumNetworkReach=-1",
        "p2p.minimumNetworkReach=1.5",
        "p2p.minimumNetworkReach=true",
        "p2p.minimumNetworkReach=9007199254740992",
        "p2p.rateLimit=0",
        "p2p.networkStart=1",
        "p2p.networkStart=\"true\"",
        "p2p.skipDiscovery=null",
    ] {
        assert!(checked(&[text], 5).is_err(), "{text}");
    }
}

#[test]
fn a_node_that_is_none_of_the_devnets_and_an_option_set_twice_for_one_node_are_refused() {
    assert!(checked(&["5:p2p.rateLimit=7"], 5).is_ok());
    assert!(checked(&["6:p2p.rateLimit=7"], 5).is_err());
    assert!(checked(&["1:p2p.rateLimit=7", "2:p2p.rateLimit=8"], 5).is_ok());
    assert!(checked(&["1:p2p.rateLimit=7", "1:p2p.rateLimit=8"], 5).is_err());
    assert!(checked(&["p2p.rateLimit=7", "p2p.rateLimit=8"], 5).is_err());
    // One for every node and one for a node would set the option twice there.
    assert!(checked(&["p2p.rateLimit=7", "2:p2p.rateLimit=8"], 5).is_err());
    assert!(checked(&["2:p2p.rateLimit=8", "p2p.rateLimit=7"], 5).is_err());
}

#[test]
fn a_deny_file_option_takes_an_absolute_path() {
    assert!(checked(&["2:p2p.devnet.denyFile=\"/x\""], 5).is_ok());
    assert!(checked(&["1:p2p.devnet.denyFile=\"/run/node1/partition.deny\""], 5).is_ok());
    for text in [
        "2:p2p.devnet.denyFile=\"x\"",
        "2:p2p.devnet.denyFile=\"node2/partition.deny\"",
        "2:p2p.devnet.denyFile=5",
        "2:p2p.devnet.denyFile=true",
    ] {
        let refused = checked(&[text], 5).expect_err(text);
        assert!(refused.contains("absolute path"), "{text}: {refused}");
    }
}

/// The reader of the p2p options: a row of the table is an option the reader reads, as the
/// helper of its kind, with the same minimum; a path is read by the devnet block's reader.
#[test]
fn the_table_is_held_to_the_source_of_the_reader_of_the_options() {
    let read_source = |file: &str| {
        let path = format!("{}/../p2p/src/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).expect("the p2p options source")
    };
    let (source, devnet) = (read_source("options.rs"), read_source("devnet.rs"));
    assert!(!NODE_OPTIONS.is_empty());
    for (key, kind) in NODE_OPTIONS {
        let option = key
            .strip_prefix("p2p.")
            .unwrap_or_else(|| panic!("{key}: a p2p option"));
        let (read, source) = match kind {
            NodeOptionKind::Integer(min) => (format!("int(\"{option}\", {min})"), &source),
            NodeOptionKind::Boolean => (format!("flag(\"{option}\")"), &source),
            NodeOptionKind::AbsolutePath => {
                let (block, name) = option.split_once('.').expect("a key in a block");
                assert!(source.contains(&format!("get(\"{block}\")")), "{key}");
                (format!("get(\"{name}\")"), &devnet)
            }
        };
        assert!(source.contains(&read), "{key}: the reader has no `{read}`");
    }
    // No two rows for one key.
    for (at, (key, _)) in NODE_OPTIONS.iter().enumerate() {
        assert!(
            !NODE_OPTIONS[..at].iter().any(|(other, _)| other == key),
            "{key}"
        );
    }
}
