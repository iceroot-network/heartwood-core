//! The relay's sync state and its fork recoveries.

use heartwood_kernel::log::Level;

use crate::doctor::checks::process::{fin, ints, on_relay, relay};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::{Chain, Log, Process};
use crate::doctor::report::Finding;
use crate::doctor::report::Status::{Fail, Pass, Warn};
use crate::doctor::seams::RoleState;
use crate::doctor::seams::Subject::Relay;
use crate::doctor::sources::logs::LineKind;
use crate::doctor::sources::patterns::written;
use crate::doctor::view::{Reason, Source, Unknown, View};
use crate::seams::Role;

/// One round of blocks: how far behind a relay fails.
pub(crate) const ROUND: i64 = 53;
/// Fork recoveries in the window from which the relay fails.
const FORKS_FAIL: u32 = 3;

/// Whether the relay logged "in sync" since its last start; unknown when its log cannot say: the
/// file level hides info lines, or the window holds neither the start nor an "in sync" line (a
/// relay that started before the window and has been in sync all along logs neither).
pub(crate) fn synced_once(view: &dyn View) -> Result<bool, Unknown> {
    let log = view.log(Role::Relay)?;
    log.shows(Level::Info)?;
    let events = &log.events;
    let start = events
        .iter()
        .rposition(|e| e.kind == LineKind::RelayStarted);
    let since = events.get(start.unwrap_or(0)..).unwrap_or_default();
    match (since.iter().any(|e| e.kind == LineKind::InSync), start) {
        (false, None) => Err(Unknown::new(Source::RelayLog, Reason::Missing)),
        (synced, _) => Ok(synced),
    }
}

/// `sync.state`: the lag is judged first. Seated validators that announce an activation the
/// relay's software does not know are a finding of their own; it comes after a `fell-behind` and
/// stands alone where the lag is no failure, and a relay that holds below the activation is the
/// failure that says it.
pub fn state(input: &CheckInput<'_>) -> Vec<Finding> {
    on_relay(input, || {
        let view = input.view;
        let (status, syncing) = (view.api_status()?, view.api_syncing()?);
        let (height, blocks) = (status.now, status.blocks_count.max(syncing.blocks).max(0));
        // Only a relay far behind needs the log to tell a first sync from a fall.
        let lag = match (status.synced, blocks > ROUND, synced_once(view)) {
            (true, ..) => Ok((Pass, "synced")),
            (_, _, Ok(false)) => Ok((Warn, "first-sync")),
            (_, true, Ok(true)) => Ok((Fail, "fell-behind")),
            (_, true, Err(cause)) => Err(cause),
            _ => Ok((Warn, "catching-up")),
        };
        let behind = |verdict| fin(input, Relay, (Chain, verdict, ints!(height, blocks)));
        let Some(announced) = status.activation else {
            return Ok(vec![behind(lag?)]);
        };
        let (at, protocol) = (announced.height, announced.protocol_version);
        let (seats, of) = (announced.seats, announced.of);
        let facts = ints!(height, at, protocol, seats, of);
        // Enough seats announce it, and the relay holds below it: whatever its sync, it needs the
        // release that knows it.
        let verdict = if announced.held {
            (Fail, "upgrade-required")
        } else {
            (Warn, "activation-announced")
        };
        let announcement = fin(input, Relay, (Chain, verdict, facts));
        Ok(match lag {
            Ok(fell @ (Fail, _)) if !announced.held => vec![behind(fell), announcement],
            _ => vec![announcement],
        })
    })
}

/// `sync.forks`.
pub fn forks(input: &CheckInput<'_>) -> Vec<Finding> {
    relay(input, |view| {
        let log = view.log(Role::Relay)?;
        log.shows(Level::Info)?;
        let (mut forks, mut failures, mut corrupt) = (0u32, 0u32, 0u32);
        let mut recovering = false;
        for event in &log.events {
            match &event.kind {
                // A fork recovery of an earlier release also logged its removal: one fork.
                LineKind::BlocksRemoved { .. } if recovering => recovering = false,
                LineKind::ForkRecoveryStarted
                | LineKind::BranchSwitched
                | LineKind::BlocksRemoved { .. } => {
                    forks += 1;
                    recovering = event.kind == LineKind::ForkRecoveryStarted;
                }
                LineKind::DownloadedBlockNotAccepted
                | LineKind::NoBlocksFromAnyPeer { .. }
                | LineKind::NoPeersToDownload
                | LineKind::DownloadFailed => failures += 1,
                LineKind::StateCorrupted | LineKind::StateMightBeCorrupted => corrupt += 1,
                _ => {}
            }
        }
        let window = view.window();
        let first = log
            .covered
            .whole
            .then_some(window.from_ms)
            .or(log.covered.first_ms);
        let minutes = window
            .to_ms
            .saturating_sub(first.unwrap_or(window.to_ms))
            .max(0)
            / 60_000;
        let state = view.process(Role::Relay).map(|p| p.state);
        let stopped = matches!(state, Ok(RoleState::Stopped | RoleState::Errored));
        // A corruption line alone is only logged; the process table must agree for a fail.
        let (basis, verdict) = match () {
            _ if corrupt > 0 && stopped => (Process, (Fail, "corrupted")),
            _ if forks >= FORKS_FAIL => (Log, (Fail, "many")),
            _ if corrupt > 0 => (Log, (Warn, "corruption-logged")),
            _ if forks > 0 || failures > 0 => (Log, (Warn, "some")),
            _ => {
                let kinds = ["ForkRecoveryStarted", "BranchSwitched", "BlocksRemoved"];
                written(&kinds, Source::RelayLog)?;
                (Log, (Pass, "none"))
            }
        };
        Ok((basis, verdict, ints!(forks, failures, minutes)))
    })
}
