//! The forger's link and failover: its relays, its connection, its link failures, one key on two
//! forgers, its signing record and its start errors.
//!
//! A log line is evidence that something was logged, not that it happened: a relay can put text
//! into the forger's log. A check passes on the absence of a line only when the node writes that
//! line at the log level the file keeps; `forger.one-key-one-forger` has no such line and says so.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use heartwood_kernel::log::Level;
use heartwood_primitives::{Address, Hrp};

use super::slots::{self, about, counted, int};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::{Chain, Config, Log, Socket, System};
use crate::doctor::report::Status::{Fail, Pass, Warn};
use crate::doctor::report::{Fact, Finding};
use crate::doctor::seams::FileFacts;
use crate::doctor::sources::logs::{LineKind as K, LogEvent, StartError as E};
use crate::doctor::sources::procfs::TcpState;
use crate::doctor::view::{NodeFile, Reason, Source, Unknown, View};
use crate::seams::Role;

/// How recent a link failure must be to fail together with no connection now.
const RECENT_MS: i64 = 5 * 60 * 1_000;

/// The relays the forger is connected to, with their place in its list.
pub(super) type Links = Vec<(usize, SocketAddr)>;

/// Whether `ip` is a loopback address, an IPv4-mapped one included.
pub(super) fn loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// An address as a fact.
fn address(host: &SocketAddr) -> (&'static str, Fact) {
    ("address", Fact::Address(host.ip()))
}

/// The relays of `hosts` the running forger holds an established connection to, with their
/// place in the list (0 is the first).
pub(super) fn linked(view: &dyn View, hosts: &[SocketAddr]) -> Result<Links, Unknown> {
    let (inodes, rows) = (view.role_socket_inodes(Role::Forger)?, view.sockets()?);
    let to = |host: &SocketAddr| {
        rows.iter().any(|row| {
            row.state == TcpState::Established
                && inodes.contains(&row.inode)
                && row.remote.ip().to_canonical() == host.ip().to_canonical()
                && row.remote.port() == host.port()
        })
    };
    let listed = hosts.iter().copied().enumerate();
    Ok(listed.filter(|(_, host)| to(host)).collect())
}

/// `forger.hosts`.
pub fn hosts(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let hosts = &input.view.forger_config()?.hosts;
        let count = vec![("count", int(hosts.len()))];
        // A relay attests a forger on another machine as one on the same machine: a relay off
        // loopback, the first one too, is a fact on the pass line, not a warn.
        let finding = match hosts.len() {
            0 | 1 => out.to(Warn, Config, "one-relay", count),
            4.. => out.to(Warn, Config, "too-many", count),
            _ => match hosts.iter().position(|host| !loopback(host.ip())) {
                Some(at) => out.to(Pass, Config, "pass-remote", vec![("relay", int(at + 1))]),
                None => out.to(Pass, Config, "pass", count),
            },
        };
        Ok(vec![finding])
    })
}

/// `forger.link`.
pub fn link(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let hosts = &input.view.forger_config()?.hosts;
        match linked(input.view, hosts)?.first() {
            Some((0, host)) => out.one(Pass, Socket, "first", vec![address(host)]),
            Some((at, host)) => {
                let values = vec![("relay", int(at + 1)), address(host)];
                out.one(Warn, Socket, "failover", values)
            }
            None => out.one(Fail, Socket, "none", vec![("count", int(hosts.len()))]),
        }
    })
}

/// `forger.link-history`.
pub fn link_history(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        let log = view.log(Role::Forger)?;
        // "Waiting for relay to become ready" is an info line.
        log.shows(Level::Info)?;
        // Waiting for the relay counts only once the relay says it is not syncing.
        let ready = view.api_syncing().is_ok_and(|syncing| !syncing.syncing);
        let failures: Vec<&LogEvent> = (log.events.iter())
            .filter(|event| match event.kind {
                K::WaitingForHost | K::NoOpenSocket | K::RelayRequestFailed => true,
                K::HostsDidNotRespond | K::SessionError | K::SyncCheckFailed => true,
                K::BroadcastFailed | K::EmitFailed => true,
                K::WaitingForRelayReady => ready,
                _ => false,
            })
            .collect();
        let Some(last) = failures.last() else {
            super::running(view, Role::Forger)?;
            return out.one(Pass, Log, "none", Vec::new());
        };
        // The forger broadcasts only the block it forged at its own slot.
        let broadcast = failures.iter().rev().find(|e| e.kind == K::BroadcastFailed);
        if let Some(event) = broadcast {
            let at = vec![("time", Fact::Time(event.at_ms))];
            return out.one(Fail, Log, "broadcast", at);
        }
        let values = counted(failures.len(), last.at_ms);
        let hosts = view.forger_config().map(|forger| forger.hosts.as_slice());
        let unlinked = hosts.and_then(|hosts| linked(view, hosts));
        let recent = last.at_ms >= view.now_ms().saturating_sub(RECENT_MS);
        match recent && unlinked.is_ok_and(|links| links.is_empty()) {
            true => out.one(Fail, Socket, "down", values),
            false => out.one(Warn, Log, "failures", values),
        }
    })
}

/// `forger.one-key-one-forger`.
///
/// The ID forger keeps a signing record per key and writes no line when a key signs on another
/// node, so the log gives no evidence either way; the doctor says that, and never passes on the
/// absence of a line the node does not write. A block of ours signed in a slot that the record
/// holds with another block would show only in the chain, which the doctor does not read yet.
pub fn one_key_one_forger(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |_| {
        Err(Unknown::new(Source::ForgerLog, Reason::NoLine))
    })
}

/// `forger.signing-record`.
pub fn signing_record(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        let by_validator = view
            .forger_config()
            .is_ok_and(|facts| facts.records_by_validator());
        let mut missing = Vec::new();
        let (file, keys) = if by_validator {
            let addresses: BTreeSet<_> = input
                .options
                .validators
                .iter()
                .filter_map(|text| {
                    [Hrp::Ice, Hrp::Tice]
                        .into_iter()
                        .find_map(|hrp| Address::parse(text, hrp).ok())
                })
                .collect();
            for address in addresses {
                let record = NodeFile::ValidatorSigningRecord(address);
                if view.file(record)?.is_none()
                    && let Some(path) = record.path(view.scope())
                {
                    missing.push(out.to(
                        Warn,
                        System,
                        "validator-missing",
                        vec![("path", Fact::Path(path))],
                    ));
                }
            }
            (None, view.file(NodeFile::SigningRecordValidators)?)
        } else {
            (
                view.file(NodeFile::SigningRecord)?,
                view.file(NodeFile::SigningRecordKeys)?,
            )
        };
        let absent = || {
            if !by_validator {
                // A configuration that cannot be read leaves the record's kind unknown.
                view.forger_config()?;
                return out.one(Pass, System, "absent", Vec::new());
            }
            if !missing.is_empty() {
                return Ok(missing.clone());
            }
            let dir = NodeFile::SigningRecordValidators
                .path(view.scope())
                .map(|path| ("path", Fact::Path(path)));
            out.one(Warn, System, "validator-missing", dir.into_iter().collect())
        };
        let Some(found) = file.as_ref().or(keys.as_ref()) else {
            return absent();
        };
        let path = ("path", Fact::Path(found.path.clone()));
        let mode_of = |file: Option<&FileFacts>| file.map_or(0, |f| f.target.unwrap_or(f.own).mode);
        // The marker's mode and the key files' widest, the directories' widest.
        let read = view.signing_record().ok().flatten();
        let mode = mode_of(file.as_ref()) | read.map_or(0, |record| record.key_mode);
        let dir = view.file(NodeFile::SigningRecordDir)?;
        let dir = mode_of(dir.as_ref()) | mode_of(keys.as_ref());
        if (mode | dir) & 0o077 != 0 {
            let (mode, dir) = (Fact::Mode(mode), Fact::Mode(dir));
            // Without the marker, the finding names where it goes.
            let marker = NodeFile::SigningRecord.path(view.scope()).map(Fact::Path);
            let (path, key) = match (by_validator, &file, marker) {
                (true, _, _) => (path, "wide-mode-validators"),
                (false, None, Some(marker)) => (("path", marker), "wide-mode-keys"),
                _ => (path, "wide-mode"),
            };
            let values = vec![path, ("mode", mode), ("dirMode", dir)];
            return out.one(Fail, System, key, values);
        }
        let record = match view.signing_record() {
            Ok(Some(record)) if record.known_format => record,
            Ok(None) => return absent(),
            Ok(Some(_)) => return out.one(Fail, System, "unparsed", vec![path]),
            Err(unknown) if unknown.reason == Reason::Unparsed => {
                return out.one(Fail, System, "unparsed", vec![path]);
            }
            Err(unknown) => return Err(unknown),
        };
        let chain = &view.forger_config()?.chain;
        if record.genesis_hash != chain.genesis_hash || record.chain_id != Some(chain.chain_id) {
            return out.one(Fail, Chain, "other-network", vec![path]);
        }
        let now = slots::slot_at(chain, view.now_ms());
        let finding = match record.entries.iter().find(|entry| entry.slot > now) {
            Some(entry) => {
                let values = vec![("slot", int(entry.slot)), ("current", int(now))];
                out.to(Warn, Chain, "slot-ahead", values)
            }
            None => out.to(Pass, System, "pass", vec![path]),
        };
        missing.push(finding);
        Ok(missing)
    })
}

/// `forger.start-errors`.
pub fn start_errors(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        // A forger that keeps restarting fails each start as a stopped one does.
        let facts = view.process(Role::Forger)?;
        let lines = (K::ForgerStarted, K::ForgerManagerStarted);
        let down = super::process::failing(view, Role::Forger, facts, lines);
        // Only the built-in supervisor writes the error capture: a forger that runs passes without
        // one, and a forger run by a unit or in a terminal writes its errors to the journal.
        let capture = match view.error_capture(Role::Forger) {
            _ if !down => return out.one(Pass, Log, "none", Vec::new()),
            Err(cause) if cause.reason == Reason::Missing => {
                return out.one(
                    crate::doctor::report::Status::Unknown,
                    Log,
                    "no-capture",
                    vec![],
                );
            }
            capture => capture?,
        };
        // A stopped forger whose capture holds only lines the doctor does not read is not a
        // forger with no start error: the node's start errors it does not know are unread lines.
        let unread = down && capture.errors.is_empty() && capture.other_lines > 0;
        let error = capture.errors.last().filter(|_| down);
        let Some(error) = error.or_else(|| unread.then_some(&E::Other)) else {
            return out.one(Pass, Log, "none", Vec::new());
        };
        let key = match error {
            E::KeyFileMissing => "key-file-missing",
            E::NoKeys => "no-keys",
            E::KeyFileTooOpen { .. } => "key-file-open",
            E::KeyFileSecrets => "key-file-secrets",
            E::KeyFileInvalid => "key-file-invalid",
            E::SigningRecordOtherNetwork => "record-other-network",
            E::SigningRecordInvalid => "record-invalid",
            E::SeedbedNotSupported => "seedbed-not-supported",
            E::ForgerOption => "option",
            E::Config => "config",
            _ => "other",
        };
        let mut values = Vec::new();
        if let E::KeyFileTooOpen { mode } = error {
            values.push(("mode", Fact::Mode(*mode)));
        }
        let path = NodeFile::KeyFile
            .path(view.scope())
            .filter(|_| key.starts_with("key-file"));
        values.extend(path.map(|path| ("path", Fact::Path(path))));
        let mut finding = out.to(Fail, Log, key, values);
        let skip = capture.excerpts.len().saturating_sub(3);
        finding.untrusted = capture.excerpts.iter().skip(skip).cloned().collect();
        Ok(vec![finding])
    })
}
