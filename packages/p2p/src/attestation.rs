//! The attestations a node judges and keeps: which validators the objects prove online, the
//! versions recorded for them (the online record), and the store a status reply is served from.
//!
//! An attestation object (`heartwood_p2p_wire::attestation`) is valid while the node's round is
//! the attestation's round or the one after. It is verified with the consensus key the node's
//! state holds as active for its round ([`ChainView::consensus_key_for_round`]); an attestation of
//! the previous round does not count when that key was replaced at the start of the current round.
//! The node's round is the round of its tip.
//!
//! A node keeps the newest valid attestation per validator ([`AttestationStore`]) and serves it in
//! its status replies. The gate that counts them is [`crate::network_state`]; it counts each
//! validator once.
//!
//! A node ignores an attestation it cannot verify: [`Ignored`] names why, and nothing is sent or
//! scored for it. Only a malformed object is a refusal (`bad_attestation`), caught when the
//! status reply is read.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use heartwood_kernel::{RoundScheme, SlotOrigin, calculate_round};
use heartwood_p2p_wire::attestation::{self as object, Attestation};
use heartwood_primitives::hash::{sha256, sha256_concat};
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, SchemeId};
use rand::rand_core::{OsError, OsRng, TryRngCore};

use crate::tls::CROSS_CHECK;
use crate::view::{ChainView, OnlineSink};

/// An attestation that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The validator the attestation names.
    pub validator: Address,
    /// The round attested.
    pub round: u32,
    /// The software version the attestation states.
    pub version: String,
}

/// Why an attestation does not count. None of these is sent to a peer or scored; the node simply
/// goes on without the attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// The object does not parse (`bad_attestation`). A status reply with such an object is
    /// refused when it is read; this is the verdict of a caller that judges one object alone.
    Malformed,
    /// The node's round is neither the attestation's round nor the one after.
    OutsideWindow,
    /// The state holds no consensus key for the named validator in that round: the name is no
    /// registered validator, or has no key active then.
    NoKey,
    /// The attestation is of the previous round and its key was replaced at the start of the
    /// current round.
    KeyReplaced,
    /// The node does not know its chain and genesis yet, so no signing message can be built.
    NoChain,
    /// The signature is not valid under the validator's consensus key.
    BadSignature,
    /// The verifier could not judge (its start-up self-test has not passed, or it failed).
    VerifierUnavailable,
}

/// The round scheme in force at the tip of `chain`.
fn scheme_at_tip(chain: &dyn ChainView) -> RoundScheme {
    let height = chain.last_block().height();
    RoundScheme::in_force(chain.milestones(), height, SlotOrigin::FRESH_GENESIS)
}

/// The round numbers whose key can be the key a block after the tip is signed with, or the key
/// pending for it: the node's round and the next, and by slot also the one after, because a
/// round that no block opens leaves the next block in a round two or more numbers on, where a key
/// carried by the tip's block is due. Round numbers by slot may skip.
pub(crate) fn rounds_ahead(chain: &dyn ChainView, round: u32) -> Vec<u32> {
    let reach = if matches!(scheme_at_tip(chain), RoundScheme::BySlot { .. }) {
        2
    } else {
        1
    };
    (0..=reach).filter_map(|n| round.checked_add(n)).collect()
}

/// The round of the node: the round of its tip. By height it is the round of the tip's height; on
/// a chain by slot it is the round of the tip's slot (`floor(timestamp / blockTime)`), which is the
/// round the state is in, and round numbers may skip a round that no block opened. An attestation
/// names a round and is valid in it and the next either way ([`in_window`]).
pub fn node_round(chain: &dyn ChainView) -> u64 {
    let milestones = chain.milestones();
    let tip = chain.last_block();
    let height = tip.height();
    let scheme = scheme_at_tip(chain);
    let slot_round = || {
        let block_time = u32::from(milestones.at(height).block_time?);
        let slot = tip.header.timestamp.checked_div(block_time)?;
        scheme.round_of_slot(slot, milestones.seats())
    };
    match scheme {
        RoundScheme::BySlot { .. } => slot_round().map_or(0, u64::from),
        RoundScheme::ByHeight => calculate_round(height, milestones).round,
    }
}

/// Whether an attestation of `round` is valid while the node is in `node_round`: in the round it
/// names and in the next one, counted in round numbers (a number a round no block opened skipped
/// is no round of the node, so an attestation of the round before a skipped number is not valid
/// two rounds on).
pub fn in_window(node_round: u64, round: u32) -> bool {
    let round = u64::from(round);
    round == node_round || round.checked_add(1) == Some(node_round)
}

/// The consensus key that verifies an attestation of `round` by `validator` in `node_round`, when
/// the attestation counts at all: the key active for its round, which must also be the key active
/// now when the attestation is of the previous round.
fn key_for(
    chain: &dyn ChainView,
    validator: &Address,
    round: u32,
    node_round: u64,
) -> Result<AnyPublicKey, Ignored> {
    if !in_window(node_round, round) {
        return Err(Ignored::OutsideWindow);
    }
    let key = chain
        .consensus_key_for_round(validator, round)
        .ok_or(Ignored::NoKey)?;
    if u64::from(round) != node_round {
        let now = u32::try_from(node_round)
            .ok()
            .and_then(|current| chain.consensus_key_for_round(validator, current));
        if now.as_ref() != Some(&key) {
            return Err(Ignored::KeyReplaced);
        }
    }
    Ok(key)
}

/// Whether `signature` is the consensus key's signature of the attestation's body.
fn signature_is_valid(
    chain: &dyn ChainView,
    key: &AnyPublicKey,
    attestation: &Attestation,
) -> Result<(), Ignored> {
    let identity = chain.chain_identity().ok_or(Ignored::NoChain)?;
    let message = attestation
        .body
        .signing_message(&identity)
        .map_err(|_| Ignored::Malformed)?;
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &attestation.signature)
        .map_err(|_| Ignored::Malformed)?;
    match verify_outcome(
        &CROSS_CHECK,
        InputKind::Attestation,
        key,
        &message,
        &signature,
    ) {
        VerifyOutcome::Accepted => Ok(()),
        VerifyOutcome::Unavailable => Err(Ignored::VerifierUnavailable),
        _ => Err(Ignored::BadSignature),
    }
}

/// The attestation held for a validator.
#[derive(Debug, Clone)]
struct Held {
    verified: Verified,
    object: Vec<u8>,
    key: AnyPublicKey,
}

/// The newest valid attestation per validator that the node holds. The handle is shared: the
/// client that reads status replies, the server that serves them and the forger links that post
/// attestations hold clones of one store.
#[derive(Clone, Default)]
pub struct AttestationStore {
    held: Arc<Mutex<State>>,
    /// The key the choice among the attestations a reply cannot all carry is rotated by: a hash
    /// of the node's id and a secret ([`AttestationStore::random_keyed`]).
    rotation: [u8; 32],
}

/// The rotation key is a secret of the node (it decides what a node offers, and nobody else may
/// compute that), so a debug print shows a fixed marker in its place, never the key.
impl std::fmt::Debug for AttestationStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationStore")
            .field("held", &self.held)
            .field("rotation", &"<redacted>")
            .finish()
    }
}

/// The most objects whose signature failed that the store remembers: a peer that repeats one pays
/// nothing the second time. The memory is cleared when it is full.
const REJECTED_KEPT: usize = 1_024;

/// What the store keeps under its lock.
#[derive(Debug, Default)]
struct State {
    held: BTreeMap<Address, Held>,
    /// The validators whose attestation arrived over this node's own forger links
    /// ([`accept_posted`]): the hosted mark ([`AttestationStore::offer_local`]). The mark has no
    /// expiry of its own: it is kept while the validator's attestation is held, and dropped with
    /// it when [`AttestationStore::objects`]
    /// drops that attestation for leaving its window or for a replaced key. Until then a validator
    /// stays marked even if its forger link has closed.
    local: BTreeSet<Address>,
    /// Hashes of the objects that parsed, were in their window and had a registered key, and whose
    /// signature was not valid under it, with the key they were judged by.
    rejected: BTreeMap<[u8; 32], AnyPublicKey>,
}

/// What a batch of objects from one status reply came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdicts {
    /// The attestations that verified, at most one per validator (the highest round), in the order
    /// the validators first appeared.
    pub verified: Vec<Verified>,
    /// The attestations among [`Verdicts::verified`] that the store kept as the newest for their
    /// validator: the ones to record as online. A replay of an object already held is not among
    /// them.
    pub fresh: Vec<Verified>,
    /// The objects that did not parse.
    pub malformed: usize,
    /// The objects that parsed and were ignored, and those beyond the most a reply may carry.
    pub ignored: usize,
}

impl AttestationStore {
    /// An empty store with the all-zero rotation key. The unkeyed constructor of tests; a node
    /// serves from [`AttestationStore::random_keyed`].
    pub fn new() -> AttestationStore {
        AttestationStore::default()
    }

    /// An empty store whose rotation is keyed by `node` alone, with no secret. Deterministic, for
    /// tests: anyone who knows a node's id can compute what such a store offers, so a node does
    /// not serve from it.
    pub fn keyed(node: [u8; 32]) -> AttestationStore {
        AttestationStore::keyed_with_secret(node, [0; 32])
    }

    /// An empty store whose rotation is keyed by `node` and by `secret`. Deterministic, for tests
    /// that need two stores of one node id to differ.
    pub fn keyed_with_secret(node: [u8; 32], secret: [u8; 32]) -> AttestationStore {
        AttestationStore {
            rotation: sha256_concat([&node[..], &secret[..]]),
            ..AttestationStore::default()
        }
    }

    /// An empty store for a node: its rotation is keyed by the node's id and by a secret drawn
    /// here, once, from the operating system's randomness and never stored or sent, so that
    /// nodes differ from each other and nobody else can compute what this one offers. An error
    /// when the system gives no randomness.
    pub fn random_keyed(node: [u8; 32]) -> Result<AttestationStore, OsError> {
        let mut secret = [0_u8; 32];
        OsRng.try_fill_bytes(&mut secret)?;
        Ok(AttestationStore::keyed_with_secret(node, secret))
    }

    /// The rank of `validator` in the rotation of a reply served in `round`: the lower, the
    /// earlier it is offered. Local to this store; for tests.
    pub fn rank(&self, validator: &Address, round: u64) -> u64 {
        rotation(&self.rotation, validator, round)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number of attestations held, valid or not.
    pub fn len(&self) -> usize {
        self.lock().held.len()
    }

    /// Whether the store holds nothing.
    pub fn is_empty(&self) -> bool {
        self.lock().held.is_empty()
    }

    /// Judge `bytes` against `chain` and keep it when it is valid and not older than the one held
    /// for its validator. The verdict is the object's, whether or not it is kept: a valid
    /// attestation that a newer one replaces still counts.
    pub fn offer(&self, chain: &dyn ChainView, bytes: &[u8]) -> Result<Verified, Ignored> {
        self.offer_kept(chain, bytes).map(|(found, _)| found)
    }

    /// [`AttestationStore::offer`], also saying whether the store kept the object as the newest for
    /// its validator. An object of the same round as the held one replaces it only when the held
    /// one no longer counts, so re-presenting a captured object of the round cannot change what is
    /// held or recorded.
    ///
    /// The signature is not checked again for an object equal to the one held under the same key,
    /// and an object whose signature failed under a key is not checked again under that key.
    pub fn offer_kept(
        &self,
        chain: &dyn ChainView,
        bytes: &[u8],
    ) -> Result<(Verified, bool), Ignored> {
        let attestation = object::decode(bytes).map_err(|_| Ignored::Malformed)?;
        let validator = Address::from_bytes(attestation.body.validator);
        let round = attestation.body.round;
        let current = node_round(chain);
        let key = key_for(chain, &validator, round, current)?;
        let id = sha256(bytes);
        let (known, failed) = {
            let state = self.lock();
            let known = (state.held.get(&validator))
                .is_some_and(|held| held.object == bytes && held.key == key);
            (known, state.rejected.get(&id) == Some(&key))
        };
        if failed {
            return Err(Ignored::BadSignature);
        }
        let checked = if known {
            Ok(())
        } else {
            signature_is_valid(chain, &key, &attestation)
        };
        if let Err(refused) = checked {
            if refused == Ignored::BadSignature {
                let mut state = self.lock();
                if state.rejected.len() >= REJECTED_KEPT {
                    state.rejected.clear();
                }
                state.rejected.insert(id, key);
            }
            return Err(refused);
        }
        let verified = Verified {
            validator,
            round,
            version: attestation.body.version,
        };
        let mut state = self.lock();
        let replaces = match state.held.get(&validator) {
            None => true,
            Some(held) if held.verified.round != round => held.verified.round < round,
            Some(held) => {
                held.object != bytes
                    && key_for(chain, &validator, held.verified.round, current)
                        .map_or(true, |held_key| held_key != held.key)
            }
        };
        if replaces {
            state.held.insert(
                validator,
                Held {
                    verified: verified.clone(),
                    object: bytes.to_vec(),
                    key,
                },
            );
        }
        Ok((verified, replaces))
    }

    /// Whether the store holds an attestation of `validator` that counts now: valid in the node's
    /// round and verified by the key the state holds for it.
    pub fn counts(&self, chain: &dyn ChainView, validator: &Address) -> bool {
        let state = self.lock();
        let Some(held) = state.held.get(validator) else {
            return false;
        };
        key_for(chain, validator, held.verified.round, node_round(chain))
            .is_ok_and(|key| key == held.key)
    }

    /// The objects a status reply carries: the newest attestation per validator that counts now,
    /// at most `limit` of them. Attestations that no longer count are dropped from the store.
    ///
    /// When the store holds no more than `limit`, all of them are carried: the `seated`
    /// validators first, then the highest rounds, then by address. When it holds more, the reply
    /// still has `limit` objects, but up to [`UNSEATED_RESERVE`] slots (at most a third of `limit`,
    /// none under eight, and at most the number of unseated attestations held) are kept for the
    /// unseated validators, so that an
    /// entrant's attestation reaches the peers that a full set of seated ones would otherwise
    /// fill the reply against. The unseated whose attestation arrived over this node's own forger
    /// links ([`accept_posted`]) take those slots first; the others follow in the order of a hash
    /// keyed on the node's id and secret, the address and the node's round. The seated attestations
    /// that are left out are those of the lowest rounds, ties broken by the same hash. The bytes
    /// of an object, the list and the count limit of the reply are those of any reply.
    pub fn objects(&self, chain: &dyn ChainView, seated: &[Address], limit: usize) -> Vec<Vec<u8>> {
        let round = node_round(chain);
        let mut state = self.lock();
        let State { held, local, .. } = &mut *state;
        held.retain(|validator, entry| {
            key_for(chain, validator, entry.verified.round, round).is_ok_and(|key| key == entry.key)
        });
        local.retain(|validator| held.contains_key(validator));
        let (mut seated_held, mut unseated_held): (Vec<&Held>, Vec<&Held>) = held
            .values()
            .partition(|entry| seated.contains(&entry.verified.validator));
        let by_round = |entry: &&Held| {
            (
                std::cmp::Reverse(entry.verified.round),
                entry.verified.validator,
            )
        };
        seated_held.sort_by_key(by_round);
        unseated_held.sort_by_key(by_round);
        let short = seated_held.len().saturating_add(unseated_held.len()) > limit;
        let cap = match limit {
            0..=7 => 0,
            _ => UNSEATED_RESERVE.min(limit / UNSEATED_SHARE),
        };
        let reserved = cap.min(unseated_held.len());
        if short && reserved > 0 {
            let taken = reserved
                .max(limit.saturating_sub(seated_held.len()))
                .min(unseated_held.len());
            let rank = |entry: &Held| rotation(&self.rotation, &entry.verified.validator, round);
            // The ranks are computed once per entry, not once per comparison.
            unseated_held.sort_by_cached_key(|entry| {
                (!local.contains(&entry.verified.validator), rank(entry))
            });
            unseated_held.truncate(taken);
            unseated_held.sort_by_key(by_round);
            seated_held
                .sort_by_cached_key(|entry| (std::cmp::Reverse(entry.verified.round), rank(entry)));
            seated_held.truncate(limit.saturating_sub(taken));
            seated_held.sort_by_key(by_round);
        }
        seated_held
            .into_iter()
            .chain(unseated_held)
            .take(limit)
            .map(|entry| entry.object.clone())
            .collect()
    }

    /// [`AttestationStore::offer_kept`] for an object a forger posted over one of this node's own
    /// links: the validator is marked as hosted here, which gives its attestation the first of the
    /// slots a reply keeps for the unseated.
    pub fn offer_local(
        &self,
        chain: &dyn ChainView,
        bytes: &[u8],
    ) -> Result<(Verified, bool), Ignored> {
        let found = self.offer_kept(chain, bytes)?;
        self.lock().local.insert(found.0.validator);
        Ok(found)
    }
}

/// The slots of a status reply kept for the attestations of unseated validators when the
/// attestations held exceed the reply: at most a third of the reply's count, and sixteen. The
/// forging gate counts the seated validators that each peer's latest reply carried, so the
/// omission is felt by the gate at once, on the next ping, and the five rounds an online record
/// keeps an entry do not absorb it. It stays safe because a reply that reserves still carries at
/// least `limit - min(16, limit / 3)` objects, all of them seated while the node holds that many
/// (37 of 53 seats), against the 27 the gate needs; an operator who sets `minimumValidatorReach`
/// above that, with one peer, can be held below it.
pub const UNSEATED_RESERVE: usize = 16;

/// The share of a reply's count that the unseated validators may take: a third. A reply of fewer
/// than eight objects keeps nothing for them.
pub const UNSEATED_SHARE: usize = 3;

/// The rank of `validator` in the rotation of the reply served in `round` under `key`: the first
/// eight bytes of the SHA-256 of the key, the validator's address and the round, from a stack
/// buffer. Local to the reply's choice; no peer and no rule reads it.
fn rotation(key: &[u8; 32], validator: &Address, round: u64) -> u64 {
    let mut input = [0_u8; 72];
    input[..32].copy_from_slice(key);
    input[32..64].copy_from_slice(validator.as_bytes());
    input[64..].copy_from_slice(&round.to_be_bytes());
    let digest = sha256(&input);
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// The most attestations one status reply is read for: the milestone's `activeValidators` at the
/// tip, the number of seats.
pub fn reply_limit(chain: &dyn ChainView) -> usize {
    usize::try_from(chain.milestones().seats()).unwrap_or(usize::MAX)
}

/// The attestations among `objects` (the objects of a status reply) that verify against the keys
/// `chain` holds, kept in `store`: at most one per validator (the highest round), and only the
/// first [`reply_limit`] objects are looked at, so a reply costs at most that many signature
/// checks.
pub fn verified(chain: &dyn ChainView, store: &AttestationStore, objects: &[Vec<u8>]) -> Verdicts {
    let limit = reply_limit(chain);
    let mut verdicts = Verdicts {
        ignored: objects.len().saturating_sub(limit),
        ..Verdicts::default()
    };
    for bytes in objects.iter().take(limit) {
        match store.offer_kept(chain, bytes) {
            Ok((found, kept)) => {
                if kept {
                    verdicts.fresh.push(found.clone());
                }
                match verdicts
                    .verified
                    .iter_mut()
                    .find(|known| known.validator == found.validator)
                {
                    Some(known) if known.round < found.round => *known = found,
                    Some(_) => {}
                    None => verdicts.verified.push(found),
                }
            }
            Err(Ignored::Malformed) => verdicts.malformed = verdicts.malformed.saturating_add(1),
            Err(_) => verdicts.ignored = verdicts.ignored.saturating_add(1),
        }
    }
    verdicts
}

/// Tell the online record that the attestation `found` proved its validator online in its round,
/// with its version: the feed of the offline rule.
pub fn record(online: &dyn OnlineSink, found: &Verified) {
    online.set_version(found.validator, found.round, found.version.clone());
}

/// An attestation object that a forger posted over its validator's link: judged and kept like any
/// other (and marked as hosted here, [`AttestationStore::offer_local`]), and recorded as online when it verifies and the store keeps it as the newest. The caller has admitted the link; whose link it
/// was does not matter here, since only the validator's own consensus key can make the signature.
pub fn accept_posted(
    chain: &dyn ChainView,
    store: &AttestationStore,
    online: &dyn OnlineSink,
    bytes: &[u8],
) -> Result<Verified, Ignored> {
    let (found, kept) = store.offer_local(chain, bytes)?;
    if kept {
        record(online, &found);
    }
    Ok(found)
}
