//! The forger's test-only misbehaviour mode (feature `malicious`; listed apart from the ceiling).
//!
//! The one misbehaviour built is a double sign made only of legal parts: in a slot the plan names,
//! the forger signs its block as usual and then a second block for the same slot, which differs from
//! the first in its transactions (the last transaction of the first is left out). Both blocks are
//! made by the production builders: the same assembly, the same header fields (`MHPF`, `MHP` and the
//! set hash, as the honest path wrote them for the first block from the relay's view) and the same
//! signing call, which checks the signature against the key before it returns. Neither block has a
//! field value the honest path would not write, and no byte of either is changed after it is made.
//! The second block skips the record and the check before signing, which is what makes it a
//! misbehaviour: an honest forger signs a slot once.
//!
//! Everything that needs a value the production builders would not write (a prevoted height above
//! the view's, a header field set by hand, a relay serving a view it does not hold) is not built
//! here; it is on the list of security tests that are run by hand.
//!
//! The mode is a child module of the slot loop, so that it reads the loop's private types. It exists
//! only with the `malicious` feature, which no release build enables (`make release-check`,
//! `heartwood version --verbose`); a build without the feature has no call site, so the honest path
//! is byte-for-byte unchanged. `Plan::load` reads the plan from `malicious.json` in the forger's
//! configuration directory and refuses it unless the network's name is a devnet's
//! (`heartwood_p2p::devnet::is_devnet_network`). The gate is the network's name only, not the
//! chain's identity (its chain id and genesis hash): a build with the feature is for test networks
//! and is never given the files of a real network.

use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

use heartwood_crypto::blocks::decode_block_head;
use heartwood_kernel::warning;
use heartwood_primitives::{Address, KeyId, hex};

use super::{ForgeValidator, ForgerService, Inner, Ready, SignFailure, pick_key};
use crate::block::{ForgeError, assemble_chosen, choose};
use crate::seams::{Deadline, RelayLink};

/// A misbehaviour plan, read from `malicious.json`. Each entry names the rounds it covers, the
/// validators it applies to, and the misbehaviour.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// The plan's entries, read in order; the first that matches a slot acts.
    pub entries: Vec<PlanEntry>,
}

/// One entry of a [`Plan`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEntry {
    /// The inclusive round range the entry covers, as `[first, last]`.
    #[serde(with = "round_range")]
    pub rounds: RangeInclusive<u32>,
    /// The validators the entry applies to.
    #[serde(rename = "validators", alias = "delegates")]
    pub validators: Selector,
    /// The misbehaviour to commit.
    pub act: Misbehaviour,
}

/// Which validators an entry applies to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Selector {
    /// Every validator this forger holds.
    All,
    /// The validators with these accounts (lowercase hex of the 32 account bytes).
    Keys(Vec<String>),
}

/// An insider misbehaviour made of legal parts. The plan file names one by its shape.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Misbehaviour {
    /// Two different signed blocks for one slot; the second is sent to `second_to`, and the
    /// signing record and the check before signing are bypassed for it only.
    DoubleSign {
        /// Where the second block goes.
        second_to: HostChoice,
    },
}

/// Where the second block of a double sign goes. The relay client sends to the one host it has
/// selected, so that is the only place the mode can send to; a plan that names another is refused
/// when it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum HostChoice {
    /// The host the honest block went to.
    SameHost,
}

/// A plan could not be read.
#[derive(Debug, Error)]
pub enum PlanError {
    /// The configuration directory holds a `malicious.json`, but the network is not a devnet, so a
    /// misbehaviour plan must never run.
    #[error("a misbehaviour plan is set for the network {network:?}, which is not a devnet")]
    Network {
        /// The network's name.
        network: String,
    },
    /// The plan file could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: String,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// The plan was attached to a service that is already shared (a clone exists or its loop has
    /// started), so it would never be read.
    #[error("the plan must be attached before the service is shared")]
    Shared,
    /// The plan file is not valid JSON, or breaks the schema.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: String,
        /// What is wrong.
        message: String,
    },
}

impl Plan {
    /// The misbehaviour plan for a forger whose configuration is in `config_dir`, running on the
    /// network named `network_name`:
    ///
    /// - no `malicious.json` in `config_dir`: `Ok(None)`, the honest forger;
    /// - a `malicious.json` on a network that is not a devnet: [`PlanError::Network`] (the forger
    ///   refuses to start);
    /// - a `malicious.json` on a devnet: the parsed plan.
    pub fn load(config_dir: &Path, network_name: &str) -> Result<Option<Plan>, PlanError> {
        let path = config_dir.join("malicious.json");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(PlanError::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        if !heartwood_p2p::devnet::is_devnet_network(network_name) {
            return Err(PlanError::Network {
                network: network_name.to_owned(),
            });
        }
        let plan = serde_json::from_str(&text).map_err(|error| PlanError::Parse {
            path: path.display().to_string(),
            message: error.to_string(),
        })?;
        Ok(Some(plan))
    }

    /// The misbehaviour the plan sets for the validator `account` in `round`, if any: the first
    /// matching entry in the plan's order.
    pub fn act(&self, round: u32, account: &Address) -> Option<&Misbehaviour> {
        let text = hex::encode(account.as_bytes());
        (self.entries.iter())
            .find(|entry| entry.rounds.contains(&round) && entry.validators.matches(&text))
            .map(|entry| &entry.act)
    }
}

impl Selector {
    /// Whether this selector applies to the validator whose account is `text` (lowercase hex).
    fn matches(&self, text: &str) -> bool {
        match self {
            Selector::All => true,
            Selector::Keys(keys) => keys.iter().any(|key| key.eq_ignore_ascii_case(text)),
        }
    }
}

/// `[first, last]` for an inclusive round range in the plan file.
mod round_range {
    use std::ops::RangeInclusive;

    use serde::Deserialize;

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<RangeInclusive<u32>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let [first, last] = <[u32; 2]>::deserialize(deserializer)?;
        if last < first {
            return Err(serde::de::Error::custom(
                "the last round is before the first",
            ));
        }
        Ok(first..=last)
    }
}

/// A misbehaviour could not be carried out. The slot loop logs it and the slot ends with the
/// honest block alone.
#[derive(Debug, Error)]
enum MalError {
    /// The first block holds no transaction, so no second block can differ from it by its
    /// transactions without a field the production builders would not write.
    #[error("the first block holds no transaction, so a second block cannot differ from it")]
    NothingToDiffer,
    /// The key for the round was not found, or the signature did not verify.
    #[error(transparent)]
    Sign(#[from] SignFailure),
    /// The second block could not be assembled.
    #[error(transparent)]
    Forge(#[from] ForgeError),
    /// The first block's header could not be read back.
    #[error("the first block's header cannot be read: {0}")]
    Head(&'static str),
}

/// The state behind `shared`, when nothing else holds it; else the error that tells a plan would
/// never be read.
fn exclusive<T>(shared: &mut Arc<T>) -> Result<&mut T, PlanError> {
    Arc::get_mut(shared).ok_or(PlanError::Shared)
}

impl<L> ForgerService<L> {
    /// This service with the misbehaviour plan `plan`. The service must not have run yet: it is
    /// the one holder of its state when it is made; otherwise the plan would be dropped and the
    /// forger would stay honest without a word, so this is an error.
    ///
    /// # Errors
    /// [`PlanError::Shared`] when the service's state is already shared.
    pub fn with_plan(mut self, plan: Plan) -> Result<ForgerService<L>, PlanError> {
        exclusive(&mut self.inner)?.plan = Some(plan);
        Ok(self)
    }

    /// Whether the service holds a misbehaviour plan.
    #[must_use]
    pub fn has_plan(&self) -> bool {
        self.inner.plan.is_some()
    }
}

impl<L: RelayLink + 'static> Inner<L> {
    /// Carry out the misbehaviour the plan sets for the slot whose first block, `first`, was just
    /// signed, recorded and posted by the honest path; nothing when the plan sets none.
    pub(super) async fn misbehave(
        &self,
        validator: &ForgeValidator,
        enacted: Option<KeyId>,
        ready: &Ready,
        first: &[u8],
        deadline: Deadline,
    ) {
        let Some(Misbehaviour::DoubleSign { second_to }) = (self.plan.as_ref())
            .and_then(|plan| plan.act(ready.round, &validator.address))
            .cloned()
        else {
            return;
        };
        match self.second_block(validator, enacted, ready, first) {
            Ok(bytes) => {
                warning!(
                    "A test-only misbehaviour signs a second block for slot {} :warning:",
                    ready.slot
                );
                self.deliver(&bytes, second_to, deadline).await;
            }
            Err(error) => warning!("A test-only misbehaviour is not carried out: {error}"),
        }
    }

    /// The second block of the slot: the first block's transactions without the last, with the
    /// header fields the first block carries, signed through the production signing call.
    fn second_block(
        &self,
        validator: &ForgeValidator,
        enacted: Option<KeyId>,
        ready: &Ready,
        first: &[u8],
    ) -> Result<Vec<u8>, MalError> {
        let key = pick_key(validator, ready.round, enacted)?;
        let kept = choose(&ready.rules, &ready.offered).kept;
        let fewer = kept.checked_sub(1).ok_or(MalError::NothingToDiffer)?;
        let offer = ready
            .offered
            .get(..fewer)
            .ok_or(MalError::NothingToDiffer)?;
        let chosen = choose(&ready.rules, offer);
        let mut unsigned = assemble_chosen(&ready.facts, &ready.rules, &chosen)?;
        let head = decode_block_head(first, |_, _| true, ready.lifted)
            .map_err(|error| MalError::Head(error.code()))?;
        let header = &mut unsigned.header;
        header.max_height_previously_forged = head.header.max_height_previously_forged;
        header.max_height_prevoted = head.header.max_height_prevoted;
        header.validator_set_hash = head.header.validator_set_hash;
        Ok(self.sign(&key.signer, &unsigned)?.bytes)
    }

    /// Send the second block to the host the honest block went to, through the production call.
    async fn deliver(&self, bytes: &[u8], second_to: HostChoice, deadline: Deadline) {
        match second_to {
            HostChoice::SameHost => self.link.broadcast_block(bytes, deadline).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_that_is_shared_is_an_error_and_one_that_is_not_is_handed_out() {
        let mut alone = Arc::new(1_u8);
        assert!(exclusive(&mut alone).is_ok());
        let mut shared = Arc::new(1_u8);
        let _other = Arc::clone(&shared);
        assert!(matches!(exclusive(&mut shared), Err(PlanError::Shared)));
    }
}
