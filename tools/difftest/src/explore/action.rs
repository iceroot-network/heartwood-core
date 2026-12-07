//! The actions of the explorer (`ID-PLAN.md`, section 6.4) and their enumeration.
//!
//! An action is a value: it names its accounts, names and keys by small indexes into the universe.
//! A transaction action is built and signed when it is applied (see `build`), against the ledger it
//! is applied to, so its nonce and its signing key are always the right ones; an ordinary refusal
//! (a name taken, a key in use, no balance) is wanted and counted. No action makes a signature or a
//! proof that is wrong.

use super::universe::{C0, C1, F, KeyIx, M0, M1, M2, N0, N1, U0, U1, W};

/// Which key a `VALIDATOR_UPDATE` replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The consensus key (the new key is pending until a round start).
    Consensus,
    /// The node key (replaced at once).
    Node,
}

/// One step of the explorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// `NAME_REGISTER` of name `name` by account `who`.
    NameRegister {
        /// The sender (0 to 2).
        who: u8,
        /// The name (0 or 1).
        name: u8,
    },
    /// The holder `holder` signs, off chain, an authorization of `claimant` to claim `name` at the
    /// holder's current nonce. Changes no block and no height.
    Authorize {
        /// The holder.
        holder: u8,
        /// The name.
        name: u8,
        /// The claimant.
        claimant: u8,
    },
    /// `NAME_CLAIM` by `claimant`, using the newest authorization of the holder for that claimant
    /// and name. Only enabled when one exists.
    Claim {
        /// The claimant.
        claimant: u8,
        /// The name.
        name: u8,
        /// The holder.
        holder: u8,
    },
    /// `VALIDATOR_REGISTER` by candidate `who` (0 or 1): `name` is `None` or the name to register
    /// with; `keys` picks one of four key choices (see `build`).
    ValidatorRegister {
        /// The candidate.
        who: u8,
        /// The name given, if any.
        name: Option<u8>,
        /// The key choice.
        keys: u8,
    },
    /// `VALIDATOR_UPDATE` of one key to the pool key `key`.
    ValidatorUpdate {
        /// The sender.
        who: u8,
        /// The role.
        role: Role,
        /// The new key.
        key: KeyIx,
    },
    /// `KEY_ROTATE` of the account key to the pool key `key`.
    KeyRotate {
        /// The sender.
        who: u8,
        /// The new key.
        key: KeyIx,
    },
    /// `MULTISIG_REGISTER` (threshold 1) with member set `set`.
    Multisig {
        /// The sender.
        who: u8,
        /// The member set (0 to 2, see [`MEMBER_SETS`]).
        set: u8,
    },
    /// `VALIDATOR_RESIGN`: kind 0 temporary, 1 permanent, 2 revoke.
    Resign {
        /// The sender.
        who: u8,
        /// The kind.
        kind: u8,
    },
    /// `VOTE`: choice 0 names the first name, 1 the second, 2 withdraws.
    Vote {
        /// The sender.
        who: u8,
        /// The choice.
        choice: u8,
    },
    /// `BURN` of the minimum: a transaction with no other effect than the nonce step.
    Burn {
        /// The sender.
        who: u8,
    },
    /// `SHARE_DECLARE` of 5 % to the poor account, every day.
    ShareDeclare {
        /// The sender.
        who: u8,
    },
}

/// The member sets of `MULTISIG_REGISTER`: two fresh keys, two overlapping fresh keys, and the
/// first candidate's consensus key with a fresh one.
pub const MEMBER_SETS: [[KeyIx; 2]; 3] = [[M0, M1], [M1, M2], [C0, M1]];
/// The keys a rotation may name: a candidate's consensus key, a node key, a fresh key.
pub const ROTATE_KEYS: [KeyIx; 3] = [C0, N1, F];

impl Action {
    /// A short name for the kind, for the coverage counts.
    pub fn kind(&self) -> &'static str {
        match self {
            Action::NameRegister { .. } => "NAME_REGISTER",
            Action::Authorize { .. } => "AUTHORIZE",
            Action::Claim { .. } => "NAME_CLAIM",
            Action::ValidatorRegister { .. } => "VALIDATOR_REGISTER",
            Action::ValidatorUpdate { .. } => "VALIDATOR_UPDATE",
            Action::KeyRotate { .. } => "KEY_ROTATE",
            Action::Multisig { .. } => "MULTISIG_REGISTER",
            Action::Resign { .. } => "VALIDATOR_RESIGN",
            Action::Vote { .. } => "VOTE",
            Action::Burn { .. } => "BURN",
            Action::ShareDeclare { .. } => "SHARE_DECLARE",
        }
    }
}

/// Which actions an exploration draws from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionSet {
    /// Every action of the plan's list.
    Full,
    /// A reduced set for a smoke pass: one sender per kind, the keys that matter.
    Small,
}

/// The block actions (the transactions), in a fixed order. `Authorize` is not here: it is a
/// step of its own.
pub fn block_actions(set: ActionSet) -> Vec<Action> {
    let mut all = Vec::new();
    let senders: &[u8] = match set {
        ActionSet::Full => &[0, 1, 2],
        ActionSet::Small => &[0, 1],
    };
    for &who in senders {
        for name in 0..2 {
            all.push(Action::NameRegister { who, name });
        }
    }
    for claimant in 0..3u8 {
        for holder in 0..2u8 {
            if claimant == holder {
                continue;
            }
            for name in 0..2u8 {
                all.push(Action::Claim {
                    claimant,
                    name,
                    holder,
                });
            }
        }
    }
    for who in 0..2u8 {
        let names: &[Option<u8>] = match (set, who) {
            (ActionSet::Full, _) => &[None, Some(0), Some(1)],
            (ActionSet::Small, 0) => &[None, Some(0)],
            (ActionSet::Small, _) => &[None, Some(1)],
        };
        for &name in names {
            for keys in 0..4u8 {
                all.push(Action::ValidatorRegister { who, name, keys });
            }
        }
        let (own_c, other_c, own_n, other_n, fresh_c, other_fresh) = if who == 0 {
            (C0, C1, N0, N1, U0, U1)
        } else {
            (C1, C0, N1, N0, U1, U0)
        };
        for key in [fresh_c, other_fresh, other_c, own_n] {
            all.push(Action::ValidatorUpdate {
                who,
                role: Role::Consensus,
                key,
            });
        }
        for key in [W, other_n, own_c] {
            all.push(Action::ValidatorUpdate {
                who,
                role: Role::Node,
                key,
            });
        }
        for kind in 0..3u8 {
            all.push(Action::Resign { who, kind });
        }
    }
    if set == ActionSet::Full {
        for who in 0..3u8 {
            for key in ROTATE_KEYS {
                all.push(Action::KeyRotate { who, key });
            }
            for set in 0..3u8 {
                all.push(Action::Multisig { who, set });
            }
        }
    } else {
        for who in 0..2u8 {
            all.push(Action::KeyRotate { who, key: C0 });
            all.push(Action::Multisig { who, set: 0 });
        }
    }
    for who in 0..3u8 {
        for choice in 0..3u8 {
            all.push(Action::Vote { who, choice });
        }
        all.push(Action::Burn { who });
        all.push(Action::ShareDeclare { who });
    }
    // The poor account tries to pay a fee it cannot cover.
    all.push(Action::Burn { who: 3 });
    all
}

/// The off-chain authorizations that can be issued.
pub fn authorizations() -> Vec<Action> {
    let mut all = Vec::new();
    for holder in 0..2u8 {
        for claimant in 0..3u8 {
            if claimant == holder {
                continue;
            }
            for name in 0..2u8 {
                all.push(Action::Authorize {
                    holder,
                    name,
                    claimant,
                });
            }
        }
    }
    all
}
