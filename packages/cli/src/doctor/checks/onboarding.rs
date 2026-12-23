//! The onboarding proof: the facts an applicant shows that the relay is synced and its API is
//! reachable.

use crate::doctor::checks::net::listeners;
use crate::doctor::checks::process::{Facts, ints, relay};
use crate::doctor::registry::CheckInput;
use crate::doctor::report::Basis::Chain;
use crate::doctor::report::Status::{Fail, Pass};
use crate::doctor::report::{Fact, Finding, Id, IdKind};
use crate::doctor::view::{Reason, Source, Unknown};

/// How many blocks behind the relay's sync target still counts as synced.
const TOLERANCE: i64 = 2;
/// The height whose block the proof shows: the first after genesis.
const FIRST_BLOCK: u32 = 2;

/// `onboarding.sync-proof`: prints the facts and no text to sign.
pub fn sync_proof(input: &CheckInput<'_>) -> Vec<Finding> {
    relay(input, |view| {
        // The relay reports its sync target even when it withholds the individual peers.
        let sync = view.api_syncing()?;
        let (height, behind, syncing) = (sync.height, sync.blocks, sync.syncing);
        let tip = view.api_last_block()?;
        let block = view.api_block(FIRST_BLOCK)?;
        let block_2 = block.is_some();
        let mut facts: Facts = ints!(height, behind);
        facts.extend([
            ("syncing", Fact::Bool(syncing)),
            ("has_block_2", Fact::Bool(block_2)),
        ]);
        if syncing || behind > TOLERANCE || !block_2 {
            return Ok((Chain, (Fail, "not-ready"), facts));
        }
        let port = view.api_address()?.port();
        let mut bound = listeners(view, crate::seams::Role::Relay)?;
        bound.retain(|row| row.local.port() == port);
        if bound.is_empty() {
            return Err(Unknown::new(Source::Sockets, Reason::Missing));
        }
        // The proof is its block ids: an id the API gives out of its grammar leaves it unknown.
        let unparsed = Unknown::new(Source::Api, Reason::Unparsed);
        let hex = |text: &str| Id::new(IdKind::Hex64, text).map(Fact::Id).ok_or(unparsed);
        facts.push(("tip_id", hex(&tip.id)?));
        facts.push(("block_2_id", hex(&block.ok_or(unparsed)?.id)?));
        let local = bound
            .iter()
            .all(|row| row.local.ip().to_canonical().is_loopback());
        let scope = if local {
            "loopback-only"
        } else {
            "beyond-loopback"
        };
        facts.push(("api", Fact::Word(scope)));
        Ok((Chain, (Pass, "ready"), facts))
    })
}
