//! Sentry mode: a validator's relay that runs privately behind public relays that carry no
//! validator identity.
//!
//! Three roles. An ordinary relay is [`Role::Public`]. A [`Role::Sentry`] is a public relay that
//! stands in front of a private one: it carries no validator identity in its hello, and its
//! `hiddenPeers` list (see [`crate::hidden`]) keeps the private relay out of every answer to
//! getPeers, so that nobody learns where the validator's relay is from it. A [`Role::Private`]
//! relay is reachable through its sentries only: it dials them and no one else, and admits them
//! and the forger and no one else. The sentries are listed in the `sentries` option, by address,
//! by block of addresses, or by node id (the same entries as `hiddenPeers`).
//!
//! The forger of a private relay is admitted by its address (`remoteAccess`), whatever the role:
//! the forger's links are not peers and carry a consensus key, not a listed node id.
//!
//! A connection to a private relay from an address that no entry names, where every entry is an
//! address or a block, is refused at accept time, before any TLS work. Where an entry is a node
//! id, an address cannot decide, and the connection goes on to its handshake; the key it proves is
//! then looked up, and a key that is not listed is refused and scored. A TLS 1.3 server signs
//! before it learns the client's key, so a private relay with node-id entries spends the same
//! signature on a stranger as any server does; the handshake limits and the scores bound it.
//!
//! The policy is a pure set of rules; the server applies [`SentryPolicy::admits_address`] and
//! [`SentryPolicy::admits_node`] on the connections it accepts, and the dialling side applies
//! [`SentryPolicy::may_dial`] to the peers it would connect to.

use std::net::IpAddr;

use crate::hidden::{HiddenEntry, HiddenPeers};

/// What the node is in a sentry layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Role {
    /// An ordinary relay.
    #[default]
    Public,
    /// A validator's relay that is reachable through its sentries only.
    Private,
    /// A public relay that stands in front of a private one and carries no validator identity.
    Sentry,
}

impl Role {
    /// The role written `public`, `private` or `sentry`.
    pub fn parse(text: &str) -> Option<Role> {
        match text {
            "public" => Some(Role::Public),
            "private" => Some(Role::Private),
            "sentry" => Some(Role::Sentry),
            _ => None,
        }
    }

    /// The role as the option writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Public => "public",
            Role::Private => "private",
            Role::Sentry => "sentry",
        }
    }
}

/// The rules of a role: who a private relay connects to and admits, and what a sentry leaves out of
/// its hello.
#[derive(Debug, Clone, Default)]
pub struct SentryPolicy {
    role: Role,
    sentries: HiddenPeers,
    /// Whether a sentry entry names a node id: the address of a connection cannot decide then.
    names_ids: bool,
}

impl SentryPolicy {
    /// The policy of `role`; `sentries` are a private relay's (they bind no other role).
    pub fn new(role: Role, sentries: impl IntoIterator<Item = HiddenEntry>) -> SentryPolicy {
        let entries: Vec<HiddenEntry> = sentries.into_iter().collect();
        let names_ids = entries
            .iter()
            .any(|entry| matches!(entry, HiddenEntry::Node(_)));
        SentryPolicy {
            role,
            sentries: HiddenPeers::new(entries),
            names_ids,
        }
    }

    /// The policy of an ordinary relay: nothing is restricted.
    pub fn public() -> SentryPolicy {
        SentryPolicy::default()
    }

    /// The node's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Whether the node may dial the peer at `ip` that is known by `node_id` (64 lowercase
    /// hexadecimal digits), if it is. A private relay dials its sentries and no other peer; every
    /// other role dials whom it likes. A candidate peer is known by its address when it is named,
    /// so a sentry is dialled through an entry that names its address; an entry that is a node id
    /// alone admits that key when it connects in, and cannot be dialled.
    pub fn may_dial(&self, ip: IpAddr, node_id: Option<&str>) -> bool {
        match self.role {
            Role::Private => self.sentries.hides_peer(ip, node_id),
            Role::Public | Role::Sentry => true,
        }
    }

    /// Whether a connection from `ip` goes on to its handshake. A private relay refuses an address
    /// that no entry names when every entry is an address or a block; with a node id among the
    /// entries the address cannot decide and the connection goes on ([`SentryPolicy::admits_node`]
    /// judges it after the handshake). The forger's addresses are the caller's to let through.
    pub fn admits_address(&self, ip: IpAddr) -> bool {
        match self.role {
            Role::Private => self.names_ids || self.sentries.hides_peer(ip, None),
            Role::Public | Role::Sentry => true,
        }
    }

    /// Whether a connection from `ip` that proved the node id `node_id` is admitted: a private
    /// relay admits a listed address and a listed id; the other roles admit every key.
    pub fn admits_node(&self, ip: IpAddr, node_id: &str) -> bool {
        self.may_dial(ip, Some(node_id))
    }

    /// Whether a connection from `ip` that proved no key (a `ws://` socket, which the tests keep)
    /// is admitted: a private relay admits a listed address only, since it has no id to look up.
    pub fn admits_unkeyed(&self, ip: IpAddr) -> bool {
        self.may_dial(ip, None)
    }

    /// The validator a hello names: a sentry carries no validator identity, so it names none
    /// whatever it is configured with; every other role names the one it is configured with.
    pub fn hello_validator<T>(&self, configured: Option<T>) -> Option<T> {
        match self.role {
            Role::Sentry => None,
            Role::Public | Role::Private => configured,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn entries(texts: &[&str]) -> Vec<HiddenEntry> {
        texts
            .iter()
            .map(|text| HiddenEntry::parse(text).unwrap())
            .collect()
    }

    fn id(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    #[test]
    fn a_role_is_written_public_private_or_sentry() {
        for role in [Role::Public, Role::Private, Role::Sentry] {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        for bad in ["", "Public", "relay", "sentries", " sentry"] {
            assert_eq!(Role::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Role::default(), Role::Public);
    }

    #[test]
    fn an_ordinary_relay_and_a_sentry_restrict_nothing() {
        for policy in [
            SentryPolicy::public(),
            SentryPolicy::new(Role::Sentry, entries(&["192.0.2.0/24"])),
        ] {
            assert!(policy.may_dial(ip("203.0.113.9"), None));
            assert!(policy.admits_address(ip("203.0.113.9")));
            assert!(policy.admits_node(ip("203.0.113.9"), &id(1)));
        }
    }

    #[test]
    fn a_sentry_carries_no_validator_identity_and_the_others_keep_theirs() {
        let sentry = SentryPolicy::new(Role::Sentry, []);
        assert_eq!(sentry.hello_validator(Some("validator")), None);
        assert_eq!(sentry.hello_validator::<&str>(None), None);
        for role in [Role::Public, Role::Private] {
            let policy = SentryPolicy::new(role, entries(&["192.0.2.1"]));
            assert_eq!(policy.hello_validator(Some("validator")), Some("validator"));
        }
    }

    #[test]
    fn a_private_relay_dials_and_admits_its_sentries_by_address_and_no_one_else() {
        let policy = SentryPolicy::new(Role::Private, entries(&["192.0.2.0/24", "198.51.100.7"]));
        for listed in [
            "192.0.2.1",
            "192.0.2.254",
            "198.51.100.7",
            "::ffff:192.0.2.9",
        ] {
            assert!(policy.may_dial(ip(listed), None), "{listed}");
            assert!(policy.admits_address(ip(listed)), "{listed}");
            assert!(policy.admits_node(ip(listed), &id(9)), "{listed}");
        }
        for stranger in ["192.0.3.1", "198.51.100.8", "203.0.113.9", "2001:db8::1"] {
            assert!(!policy.may_dial(ip(stranger), None), "{stranger}");
            assert!(!policy.admits_address(ip(stranger)), "{stranger}");
            assert!(!policy.admits_node(ip(stranger), &id(9)), "{stranger}");
        }
    }

    #[test]
    fn a_private_relay_with_a_node_id_entry_lets_the_handshake_decide() {
        let policy = SentryPolicy::new(Role::Private, entries(&["192.0.2.1", &id(5)]));
        // Any address goes on to its handshake, since a listed id may come from anywhere.
        assert!(policy.admits_address(ip("203.0.113.9")));
        // After it, the key decides: the listed id is admitted from any address, another key only
        // from the listed address.
        assert!(policy.admits_node(ip("203.0.113.9"), &id(5)));
        assert!(!policy.admits_node(ip("203.0.113.9"), &id(6)));
        assert!(policy.admits_node(ip("192.0.2.1"), &id(6)));
        // Dialling: a peer known by the listed id, or at the listed address.
        assert!(policy.may_dial(ip("203.0.113.9"), Some(&id(5))));
        assert!(!policy.may_dial(ip("203.0.113.9"), Some(&id(6))));
        assert!(!policy.may_dial(ip("203.0.113.9"), None));
        // A connection with no key is judged by its address alone.
        assert!(policy.admits_unkeyed(ip("192.0.2.1")));
        assert!(!policy.admits_unkeyed(ip("203.0.113.9")));
    }

    #[test]
    fn a_private_relay_with_no_sentry_admits_and_dials_no_one() {
        let policy = SentryPolicy::new(Role::Private, []);
        assert!(!policy.admits_address(ip("192.0.2.1")));
        assert!(!policy.admits_node(ip("192.0.2.1"), &id(1)));
        assert!(!policy.may_dial(ip("192.0.2.1"), Some(&id(1))));
    }
}
