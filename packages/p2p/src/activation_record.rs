//! The record of the activations that seated validators announce and this node does not know
//! (`docs/spec/wire.md`, "Announced activations").
//!
//! A peer's hello states its protocol version and the next activation it knows (`next`). When a
//! peer announces an activation `A = (H, v)` that this node's milestones do not have, with `v`
//! above this node's own protocol version, the node is running software that does not know the
//! network's next rules. Peers' words alone prove nothing, so the record counts them in seats, not
//! in peers: a seated validator counts toward `A` when one of the node keys it registered (role 3)
//! is the key the transport authenticated for a peer that announces `A`, or that announced `A`
//! and has since crossed it (its hello states a protocol version of at least `v`). A peer counts
//! only toward an activation it named itself: a relay that merely runs version `v` or later names
//! no height and counts for nothing, so no seat can count toward a height it never announced. A
//! relay that hosts several validators shares one node key, so it counts once for each of them; a
//! peer whose key no seated validator registered counts for nothing.
//!
//! What a peer stated is kept after its session closes: a peer that has crossed the activation
//! drops this node, and the count is needed exactly then. A later hello of the same key replaces
//! it, so a peer that stops announcing `A` stops counting toward it. Only the keys of seated
//! validators are kept, so the record stays as small as the seats.
//!
//! A seat's own word is the second source: a forger whose milestones schedule `A` names it in the
//! version text of the online attestation its consensus key signs (`+at.<H>.<v>`). Whichever peer
//! carried it, the node verified that signature in its round or the next ([`crate::attestation`]),
//! so a seated validator counts toward `A` when its newest verified attestation names `A`. A newer
//! attestation of the validator replaces its word, an older one never does. A seat counts once,
//! whichever source vouches for it.
//!
//! When at least the finality supermajority of the seats (36 of 53) announce the same activation,
//! the node holds: it applies no block at or above the activation's height and its forgers sign
//! nothing there. Fewer seats cannot make it hold; seats that many already decide finality. The
//! hold is local policy, not a rule of the chain: a held node is, to the network, a node that is
//! offline. It never takes a block back. It lifts when the node runs software whose milestones
//! know the activation, or when the seats stop announcing it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use heartwood_p2p_wire::hello::Hello;
use heartwood_primitives::Address;

use crate::node_id::NodeId;
use crate::view::{ChainView, OnlineSink};

/// The most activations a peer is remembered to have announced and crossed.
const MOST_CROSSED: usize = 4;

/// What a peer's hello stated of the protocol: its version and the next activation it announces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// The protocol version the peer runs at its tip.
    pub protocol: u16,
    /// The next activation it announces, by height and protocol version.
    pub next: Option<(u32, u16)>,
    /// The activations this peer announced and has since crossed (its protocol version is at or
    /// above theirs), which its hello no longer names: the record keeps them so the seat still
    /// counts toward exactly those. At most four, the highest versions.
    pub crossed: Vec<(u32, u16)>,
}

impl Stated {
    /// What `hello` states.
    pub fn of(hello: &Hello) -> Stated {
        Stated {
            protocol: hello.protocol_version,
            next: hello.next,
            crossed: Vec::new(),
        }
    }

    /// Whether this statement counts toward the activation `(height, version)`: the peer announces
    /// exactly it, or announced exactly it before it crossed it. Running version `version` or a
    /// later one names no height and so supports no activation.
    fn supports(&self, activation: (u32, u16)) -> bool {
        self.next == Some(activation) || self.crossed.contains(&activation)
    }
}

/// This node's own side of the protocol, against which an announcement is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    /// The protocol version of this node at its tip.
    pub protocol: u16,
    /// The next activation this node's milestones announce.
    pub next: Option<(u32, u16)>,
}

/// An activation that seated validators announce and this node does not know, with its count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announced {
    /// The height the activation takes effect at.
    pub height: u32,
    /// The protocol version from that height.
    pub protocol_version: u16,
    /// The seated validators that announce it (or announced it and have crossed it).
    pub seats: u32,
    /// The seats of the network.
    pub of: u32,
}

/// A seated validator and the ids of the node keys it registered.
pub type SeatKeys = (Address, Vec<NodeId>);

/// The hold of a node whose software does not know an activation that enough seats announce: it
/// applies no block at or above `height` and its forgers sign nothing there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    /// The activation and its count.
    pub announced: Announced,
    /// The seats the hold needs: the finality supermajority of the network's seats.
    pub quorum: u32,
}

impl Hold {
    /// The first height the node does not apply.
    pub fn height(&self) -> u32 {
        self.announced.height
    }
}

/// What a validator's newest verified attestation names: its round and the activation its version
/// text announces, if any this node does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attested {
    /// The round of the attestation.
    pub round: u32,
    /// The activation it announces, by height and protocol version.
    pub activation: Option<(u32, u16)>,
}

/// What the record keeps across restarts: the peers' statements and the newest attestation of
/// each seated validator it holds, which announces an activation or names none (a withdrawal, so
/// an older attestation that a peer serves again after a restart does not count).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kept {
    /// The statements, by node id.
    pub stated: Vec<(NodeId, Stated)>,
    /// The newest attestations, by validator.
    pub attested: Vec<(Address, Attested)>,
}

/// Where the record keeps what it holds across restarts: called with all of it after it changes.
pub type Keeper = Box<dyn Fn(&Kept) + Send + Sync>;

/// What the record holds under its lock.
#[derive(Debug, Default)]
struct Entries {
    stated: BTreeMap<NodeId, Stated>,
    attested: BTreeMap<Address, Attested>,
}

/// The statements of the peers whose keys seated validators registered, by node id, what the
/// validators' own attestations announce, and the hold they make.
pub struct ActivationRecord {
    entries: Mutex<Entries>,
    /// The seats a hold needs, of the network's seats; none holds nothing.
    quorum: Option<fn(u32) -> u32>,
    hold: Mutex<Option<Hold>>,
    /// One keeper at a time takes its snapshot and writes it, so the snapshots land in order.
    keeper: Option<Mutex<Keeper>>,
    /// The tip height the hold was last logged at.
    told: AtomicU32,
}

impl std::fmt::Debug for ActivationRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivationRecord")
            .field("entries", &*self.lock())
            .field("hold", &self.hold())
            .finish_non_exhaustive()
    }
}

impl Default for ActivationRecord {
    fn default() -> ActivationRecord {
        ActivationRecord {
            entries: Mutex::default(),
            quorum: None,
            hold: Mutex::default(),
            keeper: None,
            told: AtomicU32::new(0),
        }
    }
}

impl Entries {
    /// The attestation of `validator` held, when it announces an activation.
    fn contents_of(&self, validator: &Address) -> Option<Attested> {
        (self.attested.get(validator).copied()).filter(|held| held.activation.is_some())
    }
}

/// The most statements the record keeps: a node key is registered by a seated validator, and the
/// seats are at most 255, each with a few keys.
const MOST: usize = 1_024;

impl ActivationRecord {
    /// An empty record that counts and never holds.
    pub fn new() -> ActivationRecord {
        ActivationRecord::default()
    }

    /// An empty record that holds once `quorum` of the network's seats announce an activation.
    pub fn holding(quorum: fn(u32) -> u32) -> ActivationRecord {
        ActivationRecord {
            quorum: Some(quorum),
            ..ActivationRecord::default()
        }
    }

    /// The record with `keeper` called after each change of its statements.
    #[must_use]
    pub fn kept(mut self, keeper: Keeper) -> ActivationRecord {
        self.keeper = Some(Mutex::new(keeper));
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take `kept` as what the record holds, as a restart reads it back.
    pub fn restore(&self, kept: Kept) {
        let mut entries = self.lock();
        entries.stated = kept.stated.into_iter().take(MOST).collect();
        entries.attested = kept.attested.into_iter().take(MOST).collect();
    }

    /// Every statement, by node id.
    pub fn entries(&self) -> Vec<(NodeId, Stated)> {
        (self.lock().stated.iter())
            .map(|(id, stated)| (*id, stated.clone()))
            .collect()
    }

    /// What the record keeps across restarts: every statement and every attestation.
    pub fn contents(&self) -> Kept {
        let entries = self.lock();
        Kept {
            stated: (entries.stated.iter())
                .map(|(id, stated)| (*id, stated.clone()))
                .collect(),
            attested: (entries.attested.iter())
                .map(|(validator, attested)| (*validator, *attested))
                .collect(),
        }
    }

    /// What the newest attestation of `validator` the record holds announces.
    pub fn attested(&self, validator: &Address) -> Option<Attested> {
        self.lock().attested.get(validator).copied()
    }

    /// Note that `validator`'s attestation of `round`, verified, announces `activation` (none when
    /// its version text names none), against `own` and the activations `known` to the node's
    /// milestones. Only the validators of `seated` are kept, and the others are let go. An
    /// attestation older than the one held for the validator changes nothing; a newer one replaces
    /// it, and one that announces nothing unknown keeps only its round, so an older one that names
    /// an activation never counts after it. Whether what the record keeps changed: an attestation
    /// that names an activation, or the first that names none after one that did (a withdrawal);
    /// a later one that names none is no change to keep.
    pub fn note_attested(
        &self,
        (validator, round): (Address, u32),
        activation: Option<(u32, u16)>,
        seated: &[SeatKeys],
        own: Own,
        known: &dyn Fn(u32, u16) -> bool,
    ) -> bool {
        let activation = activation.filter(|&(height, version)| {
            version > own.protocol && own.next != Some((height, version)) && !known(height, version)
        });
        let mut entries = self.lock();
        let before = entries.contents_of(&validator);
        let is_seated = |held: &Address| seated.iter().any(|(seat, _)| seat == held);
        let mut changed = (entries.attested.iter())
            .any(|(held, word)| word.activation.is_some() && !is_seated(held));
        entries.attested.retain(|held, _| is_seated(held));
        let held = entries.attested.get(&validator).copied();
        if held.is_some_and(|held| held.round > round) {
            return changed;
        }
        let word = Attested { round, activation };
        let room = held.is_some() || entries.attested.len() < MOST;
        if is_seated(&validator) && room {
            entries.attested.insert(validator, word);
        }
        changed |= before != entries.contents_of(&validator);
        changed
    }

    /// Note what the peer whose transport authenticated `authenticated` stated in `remote`, a hello
    /// of this node's chain, against `own`. A hello that names another node id is ignored, and so
    /// is a peer whose key `seated` does not register. The statement replaces the peer's last, but
    /// remembers the activations the last one announced once the peer has crossed them (its
    /// protocol version is at least theirs); a statement that announces nothing `own` lacks (no
    /// unknown `next`, no higher protocol version) is not kept. The statements of keys no seat
    /// registers any more are let go. Whether the statements changed.
    pub fn note(
        &self,
        authenticated: NodeId,
        remote: &Hello,
        seated: &[SeatKeys],
        own: Own,
    ) -> bool {
        if NodeId(remote.node_id) != authenticated {
            return false;
        }
        let registered_keys: BTreeSet<NodeId> = (seated.iter())
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        let registered = registered_keys.contains(&authenticated);
        let mut entries = self.lock();
        let stated = &mut entries.stated;
        let held = stated.len();
        stated.retain(|id, _| registered_keys.contains(id));
        let pruned = stated.len() != held;
        let before = stated.get(&authenticated).cloned();
        let mut statement = Stated::of(remote);
        // An activation the peer announced and has now crossed is remembered: the hello of a peer
        // that crossed names it no more (or names a later one), and the node still knows where it
        // holds once the seats have crossed. Only what the peer itself announced is remembered, so
        // a seat never counts toward a height it did not name.
        let protocol = statement.protocol;
        let mut crossed: Vec<(u32, u16)> = (before.iter())
            .flat_map(|before| before.crossed.iter().copied().chain(before.next))
            .chain(statement.next)
            .filter(|&(_, version)| version <= protocol && version > own.protocol)
            .collect();
        crossed.sort_unstable_by_key(|&(height, version)| (version, height));
        crossed.dedup();
        statement.crossed = crossed.split_off(crossed.len().saturating_sub(MOST_CROSSED));
        let unknown = statement
            .next
            .is_some_and(|next| next.1 > own.protocol && Some(next) != own.next);
        let relevant = unknown || statement.protocol > own.protocol;
        match registered && relevant {
            true if stated.len() < MOST || before.is_some() => {
                stated.insert(authenticated, statement);
            }
            true => {}
            false => {
                stated.remove(&authenticated);
            }
        }
        pruned || before.as_ref() != stated.get(&authenticated)
    }

    /// What the peer `node` last stated, if the record holds it.
    pub fn stated(&self, node: NodeId) -> Option<Stated> {
        self.lock().stated.get(&node).cloned()
    }

    /// The activations the statements and the attestations announce that `own` does not know and
    /// `known` does not have, each with the seated validators of `seated` that count toward it, of
    /// `of` seats: the most seats first, then the lowest height. A seat counts once, by its
    /// relay's statement or by its own attestation.
    pub fn tally(
        &self,
        own: Own,
        seated: &[SeatKeys],
        of: u32,
        known: &dyn Fn(u32, u16) -> bool,
    ) -> Vec<Announced> {
        let entries = self.lock();
        let Entries { stated, attested } = &*entries;
        let word = |validator: &Address| attested.get(validator).and_then(|held| held.activation);
        let mut candidates: Vec<(u32, u16)> = (stated.values())
            .flat_map(|stated| stated.crossed.iter().copied().chain(stated.next))
            .chain(seated.iter().filter_map(|(validator, _)| word(validator)))
            .filter(|&(height, version)| {
                version > own.protocol
                    && own.next != Some((height, version))
                    && !known(height, version)
            })
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        let mut found: Vec<Announced> = candidates
            .into_iter()
            .map(|activation| {
                let counted = seated.iter().filter(|(validator, ids)| {
                    word(validator) == Some(activation)
                        || ids.iter().any(|id| {
                            (stated.get(id)).is_some_and(|stated| stated.supports(activation))
                        })
                });
                Announced {
                    height: activation.0,
                    protocol_version: activation.1,
                    seats: u32::try_from(counted.count()).unwrap_or(u32::MAX),
                    of,
                }
            })
            .filter(|announced| announced.seats > 0)
            .collect();
        found.sort_by_key(|announced| (std::cmp::Reverse(announced.seats), announced.height));
        found
    }

    /// [`ActivationRecord::note`] over `chain`: the hello must be of its chain, the seated
    /// validators are its round's and `own` is its tip's. A change is kept and the hold judged
    /// again.
    pub fn note_on(&self, chain: &dyn ChainView, authenticated: NodeId, remote: &Hello) {
        let Some(identity) = chain.chain_identity() else {
            return;
        };
        if remote.chain_id != identity.chain_id || remote.genesis_hash != identity.genesis_hash {
            return;
        }
        if self.note(authenticated, remote, &seat_keys(chain), own(chain)) {
            self.changed(chain);
        }
    }

    /// [`ActivationRecord::note_attested`] over `chain`: the seated validators are its round's,
    /// `own` is its tip's and the activations its milestones schedule are known. The attestation was verified
    /// against `chain` ([`crate::attestation`]). A change is kept and the hold judged again.
    pub fn attested_on(
        &self,
        chain: &dyn ChainView,
        attestation: (Address, u32),
        activation: Option<(u32, u16)>,
    ) {
        // The usual attestation names nothing, of a validator the record holds nothing for: no
        // read of the chain.
        if activation.is_none() && self.lock().attested.is_empty() {
            return;
        }
        let milestones = chain.milestones();
        let known =
            |height: u32, version: u16| crate::handshake::schedules(milestones, (height, version));
        let seated = seat_keys(chain);
        if self.note_attested(attestation, activation, &seated, own(chain), &known) {
            self.changed(chain);
        }
    }

    /// Keep what the record holds and judge the hold again over `chain`.
    fn changed(&self, chain: &dyn ChainView) {
        if let Some(keeper) = &self.keeper {
            let keeper = keeper.lock().unwrap_or_else(PoisonError::into_inner);
            keeper(&self.contents());
        }
        self.assess(chain);
    }

    /// The activations [`ActivationRecord::tally`] finds over `chain`: its protocol at the tip, its
    /// round's seated validators and the network's seats; an activation its milestones schedule is
    /// known.
    pub fn announced(&self, chain: &dyn ChainView) -> Vec<Announced> {
        let milestones = chain.milestones();
        let known =
            |height: u32, version: u16| crate::handshake::schedules(milestones, (height, version));
        self.tally(own(chain), &seat_keys(chain), milestones.seats(), &known)
    }

    /// The hold the statements make over `chain`, kept for [`ActivationRecord::hold`]: the lowest
    /// activation that at least the quorum of the network's seats announce. Arming and lifting it
    /// are logged.
    pub fn assess(&self, chain: &dyn ChainView) -> Option<Hold> {
        let quorum = self.quorum?;
        let found = holding(&self.announced(chain), quorum);
        let tip = chain.network_tip().0;
        let mut hold = self.hold.lock().unwrap_or_else(PoisonError::into_inner);
        if *hold != found {
            match (found, *hold) {
                (Some(armed), _) => heartwood_kernel::error!("{}", held_line(&armed, tip)),
                (None, Some(lifted)) => {
                    let (height, version) = (lifted.height(), lifted.announced.protocol_version);
                    heartwood_kernel::warning!(
                        "The hold before height {height} is lifted: fewer than {} seated validators announce protocol version {version} from height {height} that this node does not know",
                        lifted.quorum
                    );
                }
                (None, None) => {}
            }
            *hold = found;
            self.told.store(tip, Ordering::Relaxed);
        }
        found
    }

    /// The hold last judged, if any.
    pub fn hold(&self) -> Option<Hold> {
        *self.hold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The first height the node does not apply, while it holds.
    pub fn hold_height(&self) -> Option<u32> {
        self.hold().map(|hold| hold.height())
    }

    /// Whether the node holds the block after `tip`: it holds and that block is at or above the
    /// hold's height. The hold is logged again once for each tip it stops at.
    pub fn holds_after(&self, tip: u32) -> bool {
        let Some(hold) = self
            .hold()
            .filter(|hold| tip.saturating_add(1) >= hold.height())
        else {
            return false;
        };
        if self.told.swap(tip, Ordering::Relaxed) != tip {
            heartwood_kernel::error!("{}", held_line(&hold, tip));
        }
        true
    }

    /// The activation the most seats announce over `chain`, if any.
    pub fn leading(&self, chain: &dyn ChainView) -> Option<Announced> {
        self.announced(chain).into_iter().next()
    }

    /// The count of the activation `(height, version)` over `chain`, when seats announce it.
    pub fn of_activation(
        &self,
        chain: &dyn ChainView,
        activation: (u32, u16),
    ) -> Option<Announced> {
        (self.announced(chain).into_iter())
            .find(|found| (found.height, found.protocol_version) == activation)
    }
}

/// The online record that attestations feed, which also tells the record of announced
/// activations what each validator's own attestation announces.
pub struct AnnouncingOnline {
    /// The online record.
    pub online: Arc<dyn OnlineSink>,
    /// The record of announced activations.
    pub record: Arc<ActivationRecord>,
    /// The chain the attestations were verified against.
    pub chain: Arc<dyn ChainView>,
    /// The activation a signed version text announces, by the grammar of the online record.
    pub activation_of: fn(&str) -> Option<(u32, u16)>,
}

impl OnlineSink for AnnouncingOnline {
    fn set_version(&self, validator: Address, round: u32, version: String) {
        let activation = (self.activation_of)(&version);
        self.online.set_version(validator, round, version);
        (self.record).attested_on(self.chain.as_ref(), (validator, round), activation);
    }
}

/// The lowest activation of `found` that at least `quorum` of its seats announce.
fn holding(found: &[Announced], quorum: fn(u32) -> u32) -> Option<Hold> {
    (found.iter())
        .map(|announced| Hold {
            announced: *announced,
            quorum: quorum(announced.of),
        })
        .filter(|hold| hold.announced.seats >= hold.quorum)
        .min_by_key(|hold| hold.height())
}

/// What the node logs of `hold` at `tip`, with the one step out of it.
fn held_line(hold: &Hold, tip: u32) -> String {
    let Announced {
        height,
        protocol_version,
        seats,
        of,
    } = hold.announced;
    let mut line = format!(
        "Holding below height {height}: {seats} of {of} seated validators announce protocol version {protocol_version} from height {height}, which this node's software does not know. It applies no block at or above height {height} and its forgers sign nothing there. Install the release that knows it (`heartwood update`); the hold lifts when the node runs it."
    );
    if tip >= height {
        line.push_str(&format!(
            " The node already holds blocks up to height {tip}: if the new release refuses to start, run `heartwood snapshot rollback --network <network> --height {height}`."
        ));
    }
    line
}

/// What `chain`'s node states of the protocol at its tip.
fn own(chain: &dyn ChainView) -> Own {
    let (protocol, next) = crate::handshake::announced(chain, chain.network_tip().0);
    Own { protocol, next }
}

/// The seated validators of `chain`'s round, each once, with the ids of their node keys.
pub fn seat_keys(chain: &dyn ChainView) -> Vec<SeatKeys> {
    let mut seated: Vec<SeatKeys> = Vec::new();
    for validator in chain.active_validators() {
        if seated.iter().any(|(held, _)| *held == validator) {
            continue;
        }
        let ids = (chain.node_keys_of(&validator).iter())
            .map(NodeId::of)
            .collect();
        seated.push((validator, ids));
    }
    seated
}

#[cfg(test)]
mod tests;
