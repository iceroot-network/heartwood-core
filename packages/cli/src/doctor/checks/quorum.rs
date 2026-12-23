//! Attestation and quorum: the forger's refusals at our slots, the relay's attestation of its
//! forger, and (later) the relay's reach.
//!
//! In this release the doctor sees the quorum as the relay reports it to the forger: the forger
//! logs a refusal (at debug level) at each of our slots where the relay's network state forbids
//! forging. The forger link is authenticated, so a relay attests a forger on another machine as it
//! does one on the same machine: a relay off loopback is no finding of its own.

use std::net::IpAddr;

use heartwood_kernel::log::Level;

use super::forger::{linked, loopback};
use super::slots::{self, about, counted, int};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::{Log, Socket};
use crate::doctor::report::Status::{Fail, Pass, Warn};
use crate::doctor::report::{Fact, Finding, keys};
use crate::doctor::seams::Subject;
use crate::doctor::sources::logs::{LineKind as K, LogEvent, LogWindow};
use crate::doctor::sources::patterns::written;
use crate::doctor::sources::procfs::TcpState;
use crate::doctor::view::{Source, View};
use crate::seams::Role;

/// The slot length assumed when the chain definition cannot be read.
const DEFAULT_SLOT_MS: i64 = 8_000;

/// `quorum.forging-allowed`.
///
/// The forger writes the relay's refusal to let it forge at debug level only, one line a slot: at
/// a higher file level the refusals are not in the log, and the answer is unknown, never a pass.
pub fn forging_allowed(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        let log = view.log(Role::Forger)?;
        let chain = slots::chain(view).ok();
        let slot_ms = chain.map_or(DEFAULT_SLOT_MS, slots::slot_ms);
        let slot = |at: i64| chain.map_or(at / slot_ms, |chain| slots::slot_at(chain, at));
        // Our slots, each with whether the relay refused it: the forger acts only at its own slots.
        let mut ours: Vec<(i64, bool)> = Vec::new();
        let mut refusals: Vec<&LogEvent> = Vec::new();
        for event in &log.events {
            let refused = match event.kind {
                K::QuorumRefused => true,
                K::Forged { .. } | K::SendsAgain { .. } | K::WillNotSign { .. } => false,
                _ => continue,
            };
            refusals.extend(refused.then_some(event));
            let at = slot(event.at_ms);
            match ours.last_mut() {
                Some((last, was)) if *last == at => *was |= refused,
                _ => ours.push((at, refused)),
            }
        }
        let Some(last) = refusals.last() else {
            let warned = log.events.iter().rev().find_map(|event| match event.kind {
                K::HeightsOutOfSync { .. } => Some(event.at_ms),
                _ => None,
            });
            if let Some(at) = warned {
                return out.one(Warn, Log, "out-of-sync", vec![("time", Fact::Time(at))]);
            }
            log.shows(Level::Debug)?;
            super::running(view, Role::Forger)?;
            return out.one(Pass, Log, "none", vec![("slots", int(ours.len()))]);
        };
        let last_two = ours.len() >= 2 && ours.iter().rev().take(2).all(|(_, refused)| *refused);
        let status = if last_two { Fail } else { Warn };
        out.one(status, Log, "quorum", counted(refusals.len(), last.at_ms))
    })
}

/// `quorum.attestation`.
pub fn attestation(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        let mut findings = Vec::new();
        let hosts = &view.forger_config()?.hosts;
        // The sockets of a node that holds keys are hidden from its own user: the logs are read
        // all the same, and the socket table's answer is the answer only when they give none.
        let link = linked(view, hosts);
        if link.as_ref().is_ok_and(Vec::is_empty) {
            findings.push(out.to(Fail, Socket, "no-link", Vec::new()));
        }
        // The relay's log is needed only when a relay runs on this host: a forger may drive a
        // relay on another machine. A log that cannot be read leaves the socket table's findings;
        // with none, the answer is unknown.
        let relay_here = view.roles_present()?.has(Role::Relay);
        let logs = view.log(Role::Forger).and_then(|forger| {
            let relay = if relay_here {
                Some(view.log(Role::Relay)?)
            } else {
                None
            };
            Ok((forger, relay))
        });
        let (forger_log, relay_log) = match logs {
            Ok(logs) => logs,
            Err(unknown) if findings.is_empty() => return Err(link.err().unwrap_or(unknown)),
            Err(_) => return Ok(findings),
        };
        let events = |role| match (role, relay_log) {
            (Role::Forger, _) => forger_log.events.as_slice(),
            (_, Some(relay_log)) => relay_log.events.as_slice(),
            (_, None) => &[][..],
        };
        let refusing =
            |e: &&LogEvent| matches!(e.kind, K::NotAttesting { .. } | K::AttestationNotSigned);
        let refused: Vec<&LogEvent> = events(Role::Forger).iter().filter(refusing).collect();
        if let Some(last) = refused.last() {
            let values = counted(refused.len(), last.at_ms);
            findings.push(out.to(Warn, Log, "not-attesting", values));
        }
        let started = events(Role::Forger)
            .iter()
            .filter(|e| e.kind == K::ForgerStarted);
        let starts = started.count();
        let replaced: Vec<(IpAddr, IpAddr)> = (events(Role::Relay).iter())
            .filter_map(|event| match event.kind {
                K::AttestationSessionReplaced { new, old } => Some((new, old)),
                _ => None,
            })
            .collect();
        // Sessions that take turns: A replaces B, then B replaces A.
        let turns = replaced.windows(2).find_map(|pair| match pair {
            [(a, b), (c, d)] if a == d && b == c => Some((*a, *b)),
            _ => None,
        });
        let relay = out.about(Subject::Relay);
        if relay_log.is_some_and(unreached) {
            findings.push(relay.to(Warn, Log, "unreached", Vec::new()));
        }
        if let Some((a, b)) = turns {
            let values = vec![("first", Fact::Address(a)), ("second", Fact::Address(b))];
            findings.push(match both_connected(view, a, b) {
                true => relay.to(Fail, Socket, "alternating", values),
                false => relay.to(Warn, Log, "alternating-logged", values),
            });
        } else if replaced.len() > starts {
            let values = vec![("count", int(replaced.len())), ("starts", int(starts))];
            findings.push(relay.to(Warn, Log, "replaced", values));
        }
        if findings.is_empty() {
            link?;
            written(&["NotAttesting", "AttestationNotSigned"], Source::ForgerLog)?;
            findings.push(out.to(Pass, Socket, "attested", Vec::new()));
        }
        Ok(findings)
    })
}

/// Whether the relay's newest line about its status is its warning that no peer has asked for
/// it: no other node holds the relay as a peer, so its attestations reach no other node.
pub(super) fn unreached(log: &LogWindow) -> bool {
    let status = |e: &&LogEvent| matches!(e.kind, K::StatusUnasked | K::StatusAskedAgain);
    let newest = log.events.iter().rev().find(status);
    newest.is_some_and(|e| e.kind == K::StatusUnasked)
}

/// Whether the socket table shows established connections from both loopback addresses `a` and
/// `b` to this relay's P2P port: two forgers on this host taking turns.
fn both_connected(view: &dyn View, a: IpAddr, b: IpAddr) -> bool {
    let (Ok(relay), Ok(rows)) = (view.relay_config(), view.sockets()) else {
        return false;
    };
    let from = |ip: IpAddr| {
        loopback(ip)
            && rows.iter().any(|row| {
                row.state == TcpState::Established
                    && row.local.port() == relay.p2p.port()
                    && row.remote.ip().to_canonical() == ip.to_canonical()
            })
    };
    a != b && from(a) && from(b)
}

/// `quorum.reach`: the relay's reach and quorum come with the health file of a later release.
pub fn reach(input: &CheckInput<'_>) -> Vec<Finding> {
    vec![Finding::skipped(
        input.id(),
        Subject::Relay,
        keys::SKIPPED_RELEASE,
    )]
}
