//! The one enumeration of key roles: used by proofs of possession, validator registration slots
//! and key updates.
//!
//! | Role | Name | Signs |
//! |---:|---|---|
//! | 0 | account key | the account's transactions |
//! | 1 | second key | co-signs every transaction of an account that has one |
//! | 2 | consensus key | blocks, online attestations, and TLS handshakes for forger links; never transactions |
//! | 3 | node key | the transport handshake; its hash is the node's identity |
//!
//! Role 4 was used by an earlier format and is retired: no key has it and a body that names it is
//! refused (`retired_role`). Every other byte above 3 is unknown (`unknown_role`); role 5 never
//! shipped. The role of a key is not stored with the key bytes: it is the slot, the target or the
//! proof body that names it.

use crate::errors::RoleError;
use crate::sig::SigningDomain;

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyRole {
    /// An account (primary) key, 0.
    Account = 0,
    /// A second key, 1.
    Second = 1,
    /// A validator's consensus key, 2.
    Consensus = 2,
    /// A relay's node key, 3.
    Node = 3,
}

impl KeyRole {
    /// Every role, in the order of their bytes.
    pub const ALL: [KeyRole; 4] = [
        KeyRole::Account,
        KeyRole::Second,
        KeyRole::Consensus,
        KeyRole::Node,
    ];

    /// The role's byte on the wire.
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    /// The role of the byte `byte`: 4 is [`RoleError::Retired`], every other byte above 3 is
    /// [`RoleError::Unknown`].
    pub const fn from_wire(byte: u8) -> Result<KeyRole, RoleError> {
        match byte {
            0 => Ok(KeyRole::Account),
            1 => Ok(KeyRole::Second),
            2 => Ok(KeyRole::Consensus),
            3 => Ok(KeyRole::Node),
            4 => Err(RoleError::Retired),
            _ => Err(RoleError::Unknown { byte }),
        }
    }

    /// The signing domain of a proof of possession for a key of this role.
    pub const fn proof_domain(self) -> SigningDomain {
        match self {
            KeyRole::Account => SigningDomain::AccountKeyProof,
            KeyRole::Second => SigningDomain::SecondKeyProof,
            KeyRole::Consensus => SigningDomain::ConsensusKeyProof,
            KeyRole::Node => SigningDomain::NodeKeyProof,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_roles_are_the_bytes_zero_to_three() {
        for (byte, role) in KeyRole::ALL.into_iter().enumerate() {
            let byte = u8::try_from(byte).unwrap();
            assert_eq!(role.wire_value(), byte);
            assert_eq!(KeyRole::from_wire(byte), Ok(role));
        }
    }

    #[test]
    fn role_four_is_retired_and_every_other_byte_is_unknown() {
        assert_eq!(KeyRole::from_wire(4), Err(RoleError::Retired));
        assert_eq!(RoleError::Retired.code(), "retired_role");
        for byte in 5..=u8::MAX {
            let error = KeyRole::from_wire(byte).unwrap_err();
            assert_eq!(error, RoleError::Unknown { byte });
            assert_eq!(error.code(), "unknown_role");
        }
    }

    #[test]
    fn every_role_has_its_own_proof_domain() {
        // An exhaustive match: a role added to the enum is a compile error until it is placed.
        fn place(role: KeyRole) -> usize {
            match role {
                KeyRole::Account => 0,
                KeyRole::Second => 1,
                KeyRole::Consensus => 2,
                KeyRole::Node => 3,
            }
        }
        for (index, role) in KeyRole::ALL.into_iter().enumerate() {
            assert_eq!(place(role), index);
            for other in KeyRole::ALL.into_iter().filter(|other| *other != role) {
                assert_ne!(role.proof_domain(), other.proof_domain());
            }
        }
    }
}
