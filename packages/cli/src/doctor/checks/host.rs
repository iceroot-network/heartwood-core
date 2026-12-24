//! The host: its size against the planning estimates, its free memory, the user running the
//! doctor and the roles' limit of open files.

use crate::doctor::checks::process::{either, fin, guard, int, single};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::System;
use crate::doctor::report::Status::{Fail, Pass, Warn};
use crate::doctor::report::{Fact, Finding, keys};
use crate::doctor::seams::{Subject::Host, subject_of};
use crate::doctor::view::{NodeDir, NodeFile, Reason, RolePresence, Source, Unknown};
use crate::seams::Role;

/// The planning estimates, shipped as data.
const PLANNING: &str = include_str!("../docs/planning.json");
/// The share of the estimated memory a host must show: the kernel keeps some of what is installed.
const MEMORY_PERCENT: u64 = 90;
/// The bytes in a GiB.
const GIB: u64 = 1 << 30;

/// A role's planning estimate: its CPUs and its memory in GiB.
fn estimate(planning: &serde_json::Value, role: Role) -> Option<(u64, u64)> {
    let entry = planning.get("roles")?.get(role.name())?;
    Some((
        entry.get("vcpus")?.as_u64()?,
        entry.get("memory_gb")?.as_u64()?,
    ))
}

/// `host.resources`: never fails; the estimates are for planning.
pub fn resources(input: &CheckInput<'_>) -> Vec<Finding> {
    single(input, Host, |view| {
        let cpus = view
            .host()
            .cpus
            .ok_or(Unknown::new(Source::Proc, Reason::Unparsed))?;
        let (memory, presence) = (view.meminfo()?.total, view.roles_present()?);
        // The planning table only estimates the split roles.
        if presence.indexer {
            return Err(Unknown::new(Source::Build, Reason::NotBuilt));
        }
        let unparsed = Unknown::new(Source::Build, Reason::Unparsed);
        let planning: serde_json::Value = serde_json::from_str(PLANNING).map_err(|_| unparsed)?;
        let present: Vec<Role> = Role::SPLIT
            .into_iter()
            .filter(|role| presence.has(*role))
            .collect();
        let mut need = (0, 0);
        for role in &present {
            let (vcpus, gb) = estimate(&planning, *role).ok_or(unparsed)?;
            need = (need.0 + vcpus, need.1 + gb);
        }
        let roles = match present.as_slice() {
            [] => return Err(Unknown::new(Source::Process, Reason::NotConfigured)),
            [Role::Relay] => "relay",
            [_] => "forger",
            _ => "relay-and-forger",
        };
        let wanted = u128::from(need.1) * u128::from(GIB * MEMORY_PERCENT);
        let enough = u64::from(cpus) >= need.0 && u128::from(memory) * 100 >= wanted;
        let facts = vec![
            ("cpus", int(cpus)),
            ("memory_bytes", Fact::Bytes(memory)),
            ("roles", Fact::Word(roles)),
            ("need_cpus", int(need.0)),
            ("need_memory_bytes", Fact::Bytes(need.1.saturating_mul(GIB))),
        ];
        Ok((
            System,
            either(enough, (Pass, "enough"), (Warn, "below-estimate")),
            facts,
        ))
    })
}

/// `host.memory`: low available memory, and swap in use by a role.
pub fn memory(input: &CheckInput<'_>) -> Vec<Finding> {
    guard(input, Host, || {
        let view = input.view;
        let mem = view.meminfo()?;
        if mem.total == 0 {
            return Err(Unknown::new(Source::Proc, Reason::Unparsed));
        }
        // In u128, so that no value of /proc/meminfo overflows.
        let (available, total) = (u128::from(mem.available) * 100, u128::from(mem.total));
        let low = match () {
            _ if available < total * 2 => Some((Fail, "exhausted")),
            _ if available <= total * 10 => Some((Warn, "low")),
            _ => None,
        };
        let done = |verdict, facts| Ok(vec![fin(input, Host, (System, verdict, facts))]);
        let percent = vec![("percent", int(available / total))];
        if let Some(verdict) = low {
            return done(verdict, percent);
        }
        let shadow = view.roles_present().is_ok_and(|p| p.indexer && !p.relay);
        for role in RolePresence::ROLES {
            if !input.options.roles.wants(subject_of(role)) || (shadow && role == Role::Relay) {
                continue;
            }
            match view.role_status(role) {
                Ok(status) if status.swap_bytes.unwrap_or(0) > 0 => {
                    return done((Warn, "swap"), vec![("role", Fact::Word(role.name()))]);
                }
                Err(unknown) if unknown.reason != Reason::NotRunning => return Err(unknown),
                _ => {}
            }
        }
        done((Pass, "enough"), percent)
    })
}

/// `host.user`.
pub fn user(input: &CheckInput<'_>) -> Vec<Finding> {
    single(input, Host, |view| {
        let uid = view.own_uid()?;
        let data = view.file(NodeFile::Dir(NodeDir::Data))?;
        let holder = data
            .ok_or(Unknown::new(Source::Files, Reason::Missing))?
            .own
            .uid;
        let verdict = match (uid, holder) {
            (0, _) => (Warn, "root"),
            (uid, holder) if uid != holder => (Warn, "other-user"),
            _ => (Pass, "node-user"),
        };
        Ok((
            System,
            verdict,
            vec![("uid", int(uid)), ("holder", int(holder))],
        ))
    })
}

/// `host.open-files`: the limit of open files of the relay and the indexer that run here against
/// what their connection limits need (`heartwood_cli::open_files`). A forger holds few connections
/// and is not judged. The first role below its need warns.
pub fn open_files(input: &CheckInput<'_>) -> Vec<Finding> {
    guard(input, Host, || {
        let view = input.view;
        let presence = view.roles_present()?;
        let mut judged = None;
        for role in [Role::Relay, Role::Indexer] {
            if !presence.has(role) || !input.options.roles.wants(subject_of(role)) {
                continue;
            }
            let limit = match view.role_open_files(role) {
                Ok(limit) => limit.soft,
                Err(unknown) if unknown.reason == Reason::NotRunning => continue,
                Err(unknown) => return Err(unknown),
            };
            let need = view.open_files_needed(role)?;
            let facts = vec![
                ("role", Fact::Word(role.name())),
                ("limit", int(limit)),
                ("need", int(need)),
            ];
            if limit < need {
                return Ok(vec![fin(
                    input,
                    Host,
                    (System, (Warn, "below-need"), facts),
                )]);
            }
            if judged.is_none() {
                judged = Some(facts);
            }
        }
        Ok(vec![match judged {
            Some(facts) => fin(input, Host, (System, (Pass, "enough"), facts)),
            None => Finding::skipped(input.id(), Host, keys::SKIPPED_ABSENT),
        }])
    })
}
