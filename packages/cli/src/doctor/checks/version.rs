//! Versions: the version floor, the installed and running versions, this build's features and the
//! peers' versions.

use heartwood_kernel::utils::release::release_of;

use crate::doctor::checks::process::{Facts, either, fin, int, on_relay, relay};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::{Chain, Config, Process};
use crate::doctor::report::Status::{self, Fail, Pass, Warn};
use crate::doctor::report::{Fact, Finding, Id, IdKind, Untrusted, UntrustedSource, keys};
use crate::doctor::seams::RoleState;
use crate::doctor::seams::Subject::{Host, Relay};
use crate::doctor::view::{Reason, Source, Unknown, View};
use crate::seams::Role;

/// The most peer versions kept as untrusted text.
const EXCERPTS: usize = 3;

/// A valid version, as a fact.
fn version(text: &str) -> Option<Id> {
    Id::new(IdKind::Version, text)
}

/// The API's `core.version`, when it is a valid version.
fn core_version(view: &dyn View) -> Option<String> {
    let config = view.api_configuration().ok()?;
    config
        .core_version
        .clone()
        .filter(|text| version(text).is_some())
}

/// The running relay's version, preferring the API over the local process record.
fn relay_version(view: &dyn View) -> Option<String> {
    let process = view.process(Role::Relay).ok();
    let recorded = process
        .and_then(|p| p.supervisor.as_ref())
        .map(|s| s.version.clone())
        .filter(|text| version(text).is_some());
    core_version(view).or(recorded).or_else(|| {
        let row = &process?.row;
        version(&row.version).map(|_| row.version.clone())
    })
}

/// `version.floor`: the tip's height from the API, else from the store (the relay's API may be off).
pub fn floor(input: &CheckInput<'_>) -> Vec<Finding> {
    relay(input, |view| {
        let text = relay_version(view);
        let height = view
            .api_status()
            .map(|status| status.now)
            .or_else(|_| view.api_last_block().map(|block| block.height))
            .or_else(|_| super::slots::store_tip(view, input.options));
        let chain = view.relay_config().ok().map(|c| &c.chain);
        let mut facts = Facts::new();
        let election = chain.and_then(|c| c.election_upgrade.as_ref());
        if let Some((at, minimum)) = election {
            let minimum = version(minimum).ok_or(Unknown::new(Source::Config, Reason::Unparsed))?;
            facts.extend([
                ("election_height", int(*at)),
                ("minimum", Fact::Id(minimum)),
            ]);
            if height.is_err() || text.is_none() {
                return Ok((Config, (Status::Unknown, "election-unverified"), facts));
            }
        }
        let height = height?;
        let text = text.unwrap_or_else(|| view.build().version.into());
        // The first testnet build reported an earlier label but cannot pass the protocol step.
        let checked = election.map_or(text.as_str(), |_| release_of(&text));
        let verdict = view.floor(checked, height)?;
        facts.push(("height", int(height)));
        facts.extend(version(&text).map(|v| ("version", Fact::Id(v))));
        if verdict.refused_now {
            let reached = election.is_some_and(|(at, _)| height >= *at);
            let key = if reached {
                "election-refused"
            } else {
                "refused"
            };
            return Ok((Config, (Fail, key), facts));
        }
        let Some(from) = verdict.refused_from.iter().min() else {
            let ready = election.is_some_and(|(at, _)| height < *at);
            let key = if ready { "election-ready" } else { "ok" };
            return Ok((Config, (Pass, key), facts));
        };
        facts.push(("from", int(*from)));
        let seconds = view.api_configuration().ok().and_then(|c| c.block_time_s);
        let configured = chain.map(|c| c.block_time_s);
        let Some(seconds) = seconds.or(configured) else {
            return Ok((Config, (Warn, "later-height"), facts));
        };
        let secs = u64::from(from.saturating_sub(height)) * u64::from(seconds);
        facts.extend([
            ("days", int(secs / 86_400)),
            ("hours", int(secs % 86_400 / 3_600)),
        ]);
        let due = election.is_some_and(|(at, _)| at == from);
        let key = if due { "election-due" } else { "later" };
        Ok((Config, (Warn, key), facts))
    })
}

/// `version.installed`: only the relay can supply its version through the relay API.
pub fn installed(input: &CheckInput<'_>) -> Vec<Finding> {
    let (view, installed) = (input.view, input.view.build().version);
    super::config::per_role(input, |role, subject| {
        let unknown = |cause| Finding::unknown(input.id(), subject, &cause);
        let process = match view.process(role) {
            Ok(process) => process,
            Err(cause) => return unknown(cause),
        };
        if process.state == RoleState::Stopped {
            return Finding::skipped(input.id(), subject, keys::SKIPPED_ABSENT);
        }
        let api = (role == Role::Relay).then(|| core_version(view)).flatten();
        let text = api.as_deref().unwrap_or(&process.row.version);
        // A process that started before the installed file was replaced runs an earlier build.
        let older = text == crate::seams::OLDER;
        let running = version(text);
        if running.is_none() && !older {
            if role == Role::Indexer {
                let verdict = (Status::Unknown, "indexer-unverified");
                return fin(input, subject, (Process, verdict, Facts::new()));
            }
            return unknown(Unknown::new(Source::Process, Reason::Unparsed));
        }
        let Some(latest) = version(installed) else {
            return unknown(Unknown::new(Source::Build, Reason::Unparsed));
        };
        let verdict = match older {
            true => (Warn, "started-before"),
            false => either(text == installed, (Pass, "same"), (Warn, "restart-pending")),
        };
        let mut facts = vec![("role", Fact::Word(role.name()))];
        facts.extend(running.map(|running| ("running", Fact::Id(running))));
        facts.push(("installed", Fact::Id(latest)));
        fin(input, subject, (Process, verdict, facts))
    })
}

/// `version.build`: a build with test-only code fails; a devnet build is acceptable.
pub fn build(input: &CheckInput<'_>) -> Vec<Finding> {
    let features = input.view.build().features;
    let has = |name| features.contains(&name);
    let verdict = either(
        has("difftest"),
        (Fail, "test-build"),
        (Pass, "release-build"),
    );
    let facts = vec![
        ("devnet", Fact::Bool(has("devnet"))),
        ("difftest", Fact::Bool(has("difftest"))),
    ];
    vec![fin(input, Host, (Config, verdict, facts))]
}

/// Compare a peer to this plain build by its release numbers. A prerelease of the same
/// version sorts earlier, regardless of its testnet counter.
fn release_rank(text: &str) -> (Vec<u32>, bool) {
    let release = release_of(text);
    let (core, plain) = release
        .split_once('-')
        .map_or((release, true), |(v, _)| (v, false));
    (
        core.split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect(),
        plain,
    )
}

/// `version.peers`.
pub fn peers(input: &CheckInput<'_>) -> Vec<Finding> {
    on_relay(input, || {
        let view = input.view;
        let peers = &view.api_peers()?.peers;
        if peers.is_empty() {
            return Err(Unknown::new(Source::Api, Reason::Missing));
        }
        let (ours, mut newer, mut odd) = (release_rank(view.build().version), 0, Vec::new());
        for text in peers
            .iter()
            .map(|peer| peer.version.as_deref().unwrap_or_default())
        {
            match version(text) {
                Some(_) if release_rank(text) > ours => newer += 1,
                Some(_) => {}
                None => odd.push(text),
            }
        }
        let verdict = either(
            newer * 2 > peers.len(),
            (Warn, "mostly-newer"),
            (Pass, "current"),
        );
        let facts = vec![("newer", int(newer)), ("total", int(peers.len()))];
        let mut found = fin(input, Relay, (Chain, verdict, facts));
        let at_ms = Some(view.now_ms());
        let source = UntrustedSource::PeerVersion;
        let odd = odd
            .into_iter()
            .filter(|text| !text.is_empty())
            .take(EXCERPTS);
        found.untrusted = odd
            .map(|t| Untrusted {
                source,
                at_ms,
                text: t.to_owned(),
            })
            .collect();
        Ok(vec![found])
    })
}
