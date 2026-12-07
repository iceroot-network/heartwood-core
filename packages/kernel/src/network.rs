//! The one predicate that decides whether a network's name is a devnet's.
//!
//! The reference and Heartwood both guard devnet-only behaviour (a node's mode B addressing, the
//! forger's test-only misbehaviour) behind the network's name: a network named `devnet`, or a name
//! starting with `devnet-`, is a devnet, and nothing else is. The rule was written inline in two
//! places (the peer-to-peer crate's devnet guard and the commands' generator check); it lives here
//! now, in the kernel, so there is one copy that the commands crate, the peer-to-peer crate and the
//! forger all reach under the layer map (none of them may depend on each other past the kernel), and
//! so it compiles without the peer-to-peer crate's `node` feature. The peer-to-peer crate re-exports
//! it as `heartwood_p2p::devnet::is_devnet_network`.

/// Whether `name` names a devnet: exactly `devnet`, or a name beginning with `devnet-`. This is the
/// whole rule, with one limit: what follows `devnet-` is made of ASCII letters, digits and `-`, so
/// a name is never a path that leaves the directory it is joined to (`devnet-/../x`). It reads the
/// name only and holds no other state.
pub fn is_devnet_network(name: &str) -> bool {
    name == "devnet"
        || name
            .strip_prefix("devnet-")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

#[cfg(test)]
mod tests {
    use super::is_devnet_network;

    #[test]
    fn the_two_devnet_forms_pass_and_nothing_else_does() {
        assert!(is_devnet_network("devnet"));
        assert!(is_devnet_network("devnet-"));
        assert!(is_devnet_network("devnet-x"));
        assert!(!is_devnet_network("devnetx"));
        assert!(!is_devnet_network("mainnet"));
        assert!(!is_devnet_network(""));
    }

    #[test]
    fn a_devnet_name_with_other_characters_is_not_a_devnet() {
        for name in [
            "devnet-/../x",
            "devnet-..",
            "devnet-a/b",
            "devnet-a.b",
            "devnet-a b",
            "devnet-\u{e9}",
            "devnet-a_b",
        ] {
            assert!(!is_devnet_network(name), "{name}");
        }
        assert!(is_devnet_network("devnet-A-9-z"));
    }
}
