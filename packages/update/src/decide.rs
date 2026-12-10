//! Which release to install, from the installed one and the channel file.
//!
//! The installed release comes from the binary's build stamp (`HEARTWOOD_RELEASE`, shown by
//! `version --verbose`), never from the node version string. A binary without a stamp (testnet.2
//! and older, or one built by hand) cannot be ordered against a tag, so installing over it needs
//! `--yes`.

use crate::channel::Channel;
use crate::{ReleaseTag, UpdateError};

/// What is installed now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    /// A binary stamped with this release.
    Stamped(ReleaseTag),
    /// A binary without a release stamp.
    Unstamped,
}

/// What the operator asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// `--to TAG`: this tag rather than the newest.
    pub to: Option<ReleaseTag>,
    /// `--yes` (or `--force`): confirmed without a question.
    pub yes: bool,
    /// `--reinstall`: install the installed tag again.
    pub reinstall: bool,
}

/// What update will do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The installed release is the one asked for: nothing to do.
    UpToDate(ReleaseTag),
    /// Install `to` over `from` (`None`: an unstamped binary).
    Install {
        /// The installed release, if the binary says.
        from: Option<ReleaseTag>,
        /// The release to install.
        to: ReleaseTag,
        /// Whether `to` is older than `from` (asked for with `--to` and `--yes`).
        downgrade: bool,
    },
}

/// The step for `request`, given the checked `channel` and what is `installed`. Without `--to` the
/// channel must not have expired; with it, the tag must still be of the channel's network and not
/// below its lowest supported release.
pub fn decide(
    channel: &Channel,
    installed: &Installed,
    request: &Request,
) -> Result<Step, UpdateError> {
    let target = match (&request.to, installed) {
        (Some(to), _) => to.clone(),
        (None, Installed::Stamped(tag)) if request.reinstall => tag.clone(),
        (None, _) => channel.current()?.newest.clone(),
    };
    let target = target.require_for(&channel.network)?;
    if target < channel.lowest_supported {
        return Err(UpdateError::BelowFloor {
            tag: target.to_string(),
            floor: channel.lowest_supported.to_string(),
        });
    }
    let from = match installed {
        Installed::Unstamped if !request.yes => {
            return Err(UpdateError::Unstamped(target.to_string()));
        }
        Installed::Unstamped => None,
        Installed::Stamped(from) => Some(from.clone()),
    };
    let downgrade = from.as_ref().is_some_and(|from| target < *from);
    if downgrade && !(request.to.is_some() && request.yes) {
        return Err(UpdateError::Downgrade {
            installed: from.map(|tag| tag.to_string()).unwrap_or_default(),
            tag: target.to_string(),
        });
    }
    if from.as_ref() == Some(&target) && !request.reinstall {
        return Ok(Step::UpToDate(target));
    }
    Ok(Step::Install {
        from,
        to: target,
        downgrade,
    })
}
