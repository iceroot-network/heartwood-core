//! The protocol facts a forger's hello states, and how it finds the ones its relay accepts.
//!
//! The hello is the first frame of a link, so nothing can be asked of a relay before it is
//! accepted, and the relay accepts a hello only when its protocol version is the relay's own at
//! its tip, or one side is about to pass what the other has passed (`wire.md`, "The hello"). A
//! forger therefore states a guess first, and learns the truth from its first plain call
//! (`getStatus`) to the relay it is pinned to: the tip's height gives the version in force there
//! ([`LinkFacts::at`]), which the next hello of that relay states, whenever the link is made
//! again. A guess that the relay refuses as `incompatible_protocol` is followed by the next
//! version of the forger's own milestones ([`Facts::refused`]), one at a time, so a forger that
//! starts or reconnects after two or more activations finds the relay's version in at most as
//! many tries as the milestones list versions.
//!
//! Only the relays the forger names are ever asked; nothing here reads another peer.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use heartwood_primitives::ChainIdentity;
use tokio::time::Instant;

use crate::client::LinkFacts;

/// The wait after a relay refused every version the forger knows, before the next try.
pub const CYCLE_PAUSE: Duration = Duration::from_secs(5);

impl LinkFacts {
    /// The facts a node whose tip is at `height` states: the version of the latest entry at or
    /// below the height that sets one (1 when none does), and the first entry above it that sets
    /// one. `activations` are the (height, version) pairs of the milestone entries that set a
    /// protocol version, by ascending height.
    pub fn at(activations: &[(u32, u16)], chain: ChainIdentity, height: u32) -> LinkFacts {
        let protocol_version = (activations.iter().rev())
            .find(|(from, _)| *from <= height)
            .map_or(1, |(_, version)| *version);
        let next = (activations.iter())
            .find(|(from, _)| *from > height)
            .copied();
        LinkFacts {
            chain,
            protocol_version,
            next,
        }
    }
}

/// The facts to try, one for each distinct protocol version the milestones know, by the height
/// each takes force at.
pub fn candidates(activations: &[(u32, u16)], chain: ChainIdentity) -> Vec<LinkFacts> {
    let mut seen: Vec<u16> = Vec::new();
    let mut list = Vec::new();
    // The version in force at height 1, before any entry above it applies.
    let first = LinkFacts::at(activations, chain, 1);
    seen.push(first.protocol_version);
    list.push(first);
    for (height, version) in activations {
        if !seen.contains(version) {
            seen.push(*version);
            list.push(LinkFacts::at(activations, chain, *height));
        }
    }
    list
}

/// What each relay of a forger is told in the hello, and how that changes.
#[derive(Debug)]
pub struct Facts {
    chain: ChainIdentity,
    activations: Vec<(u32, u16)>,
    /// For each relay, what its next hello states and the refusals since it last accepted one.
    relays: Mutex<Vec<Relay>>,
    /// The refused hellos that moved a relay to the next version, in all.
    refusals: AtomicU32,
}

#[derive(Debug, Clone, Copy)]
struct Relay {
    states: LinkFacts,
    refused: usize,
    held_until: Option<Instant>,
}

impl Facts {
    /// The facts of `relays` relays, each starting from `initial`, which knows the milestone
    /// entries `activations` (by ascending height; none: the hello always states `initial`).
    pub fn new(initial: LinkFacts, activations: Vec<(u32, u16)>, relays: usize) -> Facts {
        let relay = Relay {
            states: initial,
            refused: 0,
            held_until: None,
        };
        Facts {
            chain: initial.chain,
            activations,
            relays: Mutex::new(vec![relay; relays]),
            refusals: AtomicU32::new(0),
        }
    }

    /// How many refused hellos moved a relay to the next version since the forger started.
    pub fn refusals(&self) -> u32 {
        self.refusals.load(Ordering::Relaxed)
    }

    fn relays(&self) -> std::sync::MutexGuard<'_, Vec<Relay>> {
        self.relays.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the next hello to `relay` states.
    pub fn states(&self, relay: usize) -> Option<LinkFacts> {
        self.relays().get(relay).map(|held| held.states)
    }

    /// The relay accepted a hello; its tip is at `height`: the next hello states the facts there.
    pub fn learned(&self, relay: usize, height: u32) {
        let at = LinkFacts::at(&self.activations, self.chain, height);
        if let Some(held) = self.relays().get_mut(relay) {
            held.states = at;
            held.refused = 0;
            held.held_until = None;
        }
    }

    /// The relay accepted a hello (its tip is not known yet): the refusals so far are forgotten.
    pub fn accepted(&self, relay: usize) {
        if let Some(held) = self.relays().get_mut(relay) {
            held.refused = 0;
            held.held_until = None;
        }
    }

    /// The relay refused a hello that stated `version` as `incompatible_protocol`: the next hello
    /// states the next version of the milestones, wrapping round. A refusal of a version that is
    /// no longer the one stated (another key's link was refused first) changes nothing. After a
    /// whole round of refusals the relay is left alone for [`CYCLE_PAUSE`]. Whether the facts
    /// changed.
    pub fn refused(&self, relay: usize, version: u16) -> bool {
        let list = candidates(&self.activations, self.chain);
        let mut relays = self.relays();
        let Some(held) = relays.get_mut(relay) else {
            return false;
        };
        if held.states.protocol_version != version || list.len() < 2 {
            return false;
        }
        let at = list.iter().position(|c| c.protocol_version == version);
        let next = at.map_or(0, |at| {
            at.saturating_add(1).checked_rem(list.len()).unwrap_or(0)
        });
        if let Some(facts) = list.get(next) {
            held.states = *facts;
        }
        self.refusals.fetch_add(1, Ordering::Relaxed);
        held.refused = held.refused.saturating_add(1);
        if held.refused >= list.len() {
            held.refused = 0;
            held.held_until = Instant::now().checked_add(CYCLE_PAUSE);
        }
        true
    }

    /// Whether `relay` is left alone for now, after a round of refusals.
    pub fn held_off(&self, relay: usize) -> bool {
        let relays = self.relays();
        relays
            .get(relay)
            .and_then(|held| held.held_until)
            .is_some_and(|until| Instant::now() < until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::Hrp;

    const CHAIN: ChainIdentity = ChainIdentity {
        chain_id: 7,
        genesis_hash: [3; 32],
        hrp: Hrp::Tice,
    };
    /// Version 2 from height 3, version 3 from height 10.
    const ENTRIES: [(u32, u16); 2] = [(3, 2), (10, 3)];

    fn facts() -> Facts {
        Facts::new(LinkFacts::at(&ENTRIES, CHAIN, 1), ENTRIES.to_vec(), 2)
    }

    #[test]
    fn the_facts_at_a_height_are_the_version_in_force_and_the_next_activation() {
        let at = |height| LinkFacts::at(&ENTRIES, CHAIN, height);
        assert_eq!((at(1).protocol_version, at(1).next), (1, Some((3, 2))));
        assert_eq!((at(2).protocol_version, at(2).next), (1, Some((3, 2))));
        assert_eq!((at(3).protocol_version, at(3).next), (2, Some((10, 3))));
        assert_eq!((at(9).protocol_version, at(9).next), (2, Some((10, 3))));
        assert_eq!((at(10).protocol_version, at(10).next), (3, None));
        assert_eq!((at(500).protocol_version, at(500).next), (3, None));
        // No entry sets a version: version 1 throughout.
        let plain = LinkFacts::at(&[], CHAIN, 40);
        assert_eq!((plain.protocol_version, plain.next), (1, None));
    }

    #[test]
    fn the_candidates_are_each_version_once_in_the_order_of_the_milestones() {
        let list = candidates(&ENTRIES, CHAIN);
        let versions: Vec<u16> = list.iter().map(|c| c.protocol_version).collect();
        assert_eq!(versions, [1, 2, 3]);
        // A version set twice is listed once, and an entry at height 1 is the first.
        let again = candidates(&[(1, 2), (5, 3), (9, 2)], CHAIN);
        let versions: Vec<u16> = again.iter().map(|c| c.protocol_version).collect();
        assert_eq!(versions, [2, 3]);
        assert_eq!(candidates(&[], CHAIN).len(), 1);
    }

    #[test]
    fn a_refused_version_is_followed_by_the_next_and_the_tip_gives_the_exact_one() {
        let facts = facts();
        let stated = |relay| facts.states(relay).unwrap().protocol_version;
        assert_eq!(stated(0), 1);
        // Two activations passed: version 1 and then version 2 are refused, 3 is not.
        assert!(facts.refused(0, 1));
        assert_eq!(stated(0), 2);
        // A second link refused at version 1 meanwhile changes nothing (and is not counted).
        assert!(!facts.refused(0, 1));
        assert_eq!(stated(0), 2);
        assert_eq!(facts.refusals(), 1);
        assert!(facts.refused(0, 2));
        assert_eq!(facts.refusals(), 2);
        assert_eq!(stated(0), 3);
        // The other relay is its own.
        assert_eq!(stated(1), 1);
        facts.accepted(0);
        // The first plain call gives the tip: the next hello states the facts there, and again
        // after the chain moved on.
        facts.learned(0, 4);
        assert_eq!(facts.states(0).unwrap().protocol_version, 2);
        facts.learned(0, 12);
        assert_eq!(facts.states(0).unwrap().protocol_version, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_refuses_every_version_is_left_alone_for_a_while() {
        let facts = facts();
        for version in [1, 2] {
            assert!(facts.refused(0, version));
            assert!(!facts.held_off(0));
        }
        assert!(facts.refused(0, 3));
        assert!(facts.held_off(0), "a whole round was refused");
        assert!(!facts.held_off(1));
        tokio::time::advance(CYCLE_PAUSE).await;
        assert!(!facts.held_off(0));
        // Without milestone versions there is nothing to try.
        let fixed = Facts::new(LinkFacts::at(&[], CHAIN, 1), Vec::new(), 1);
        assert!(!fixed.refused(0, 1));
    }
}
