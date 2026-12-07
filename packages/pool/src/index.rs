//! The in-memory index of the admitted transactions: by id, by sender in nonce order, by arrival,
//! the pending claim of each holder and the pending evidence of each accused validator (an
//! `EVIDENCE` has no sender and is in no sender's queue). `pool.sqlite` mirrors it; this is what admission, the
//! queries and the collation read.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_transactions::pool_query::swap::{maker_of, offer_id_of};
use heartwood_transactions::pool_query::{PoolQuery, claim_holder};

use crate::nonce_reservation::{NonceReservation, Reserved, ReservedFor};

/// One admitted transaction.
#[derive(Debug, Clone)]
pub(crate) struct Pooled {
    /// The transaction.
    pub(crate) tx: Transaction<Operation>,
    /// Its sender.
    pub(crate) sender: [u8; 32],
    /// Its nonce.
    pub(crate) nonce: u64,
    /// Its fee.
    pub(crate) fee: u128,
    /// Its place in the order of arrival.
    pub(crate) seq: u64,
    /// The tip's height when it was admitted.
    pub(crate) height: u32,
}

impl Pooled {
    /// The record of `tx`, which arrived as number `seq` with the tip at `height`.
    pub(crate) fn new(tx: Transaction<Operation>, seq: u64, height: u32) -> Pooled {
        let unsigned = tx.unsigned();
        Pooled {
            sender: unsigned.sender,
            nonce: unsigned.nonce,
            fee: unsigned.fee,
            tx,
            seq,
            height,
        }
    }

    pub(crate) fn id(&self) -> TransactionId {
        self.tx.id()
    }
}

/// The transactions held.
#[derive(Debug, Default)]
pub(crate) struct Index {
    by_id: BTreeMap<TransactionId, Pooled>,
    queues: BTreeMap<[u8; 32], BTreeMap<u64, TransactionId>>,
    claims: BTreeMap<[u8; 32], TransactionId>,
    /// The pending claim of each escrow entry a pooled `TIME_LOCK_CLAIM` or `HTLC_CLAIM` names.
    escrow_claims: BTreeMap<[u8; 32], TransactionId>,
    evidence: BTreeMap<[u8; 32], TransactionId>,
    arrival: BTreeMap<u64, TransactionId>,
    reservation: NonceReservation,
    next_seq: u64,
}

/// The escrow entries a claim names: the ids of a `TIME_LOCK_CLAIM`, the entry of an `HTLC_CLAIM`;
/// empty for any other operation.
pub(crate) fn escrow_claim_ids(operation: &Operation) -> Vec<[u8; 32]> {
    match operation {
        Operation::TimeLockClaim(claim) => claim.ids().iter().map(|id| *id.as_bytes()).collect(),
        Operation::HtlcClaim(claim) => vec![*claim.escrow.as_bytes()],
        _ => Vec::new(),
    }
}

/// The accused of a pooled `EVIDENCE`.
fn accused_of(pooled: &Pooled) -> Option<[u8; 32]> {
    match &pooled.tx.unsigned().operation {
        Operation::Evidence(body) => Some(body.accused()),
        _ => None,
    }
}

impl Index {
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    /// The transactions that count against the pool's size: every one but the evidence.
    pub(crate) fn counted_len(&self) -> usize {
        self.by_id.len().saturating_sub(self.evidence.len())
    }

    /// The pending `EVIDENCE` against `accused`.
    pub(crate) fn evidence_for(&self, accused: &[u8; 32]) -> Option<TransactionId> {
        self.evidence.get(accused).copied()
    }

    /// The pending evidence, ascending by accused.
    pub(crate) fn evidence(&self) -> Vec<&Pooled> {
        (self.evidence.values())
            .filter_map(|id| self.by_id.get(id))
            .collect()
    }

    /// The next place in the order of arrival.
    pub(crate) fn take_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    pub(crate) fn get(&self, id: &TransactionId) -> Option<&Pooled> {
        self.by_id.get(id)
    }

    pub(crate) fn contains(&self, id: &TransactionId) -> bool {
        self.by_id.contains_key(id)
    }

    /// Hold `pooled`. A transaction already held at its sender's nonce, or a claim already held
    /// for its holder, is taken out first, so that nothing held is ever out of reach of the
    /// queues; the callers keep nonces and claims unique, and storage follows them.
    pub(crate) fn insert(&mut self, pooled: Pooled) {
        let id = pooled.id();
        if let Some(accused) = accused_of(&pooled) {
            if let Some(old) = self.evidence.insert(accused, id) {
                self.remove_held(&old);
            }
            self.arrival.insert(pooled.seq, id);
            self.by_id.insert(id, pooled);
            return;
        }
        let same_nonce = self
            .queues
            .get(&pooled.sender)
            .and_then(|queue| queue.get(&pooled.nonce))
            .copied();
        if let Some(old) = same_nonce {
            self.remove(&old);
        }
        if let Some(holder) = claim_holder(&pooled.tx.unsigned().operation)
            && let Some(old) = self.claims.get(&holder).copied()
        {
            self.remove(&old);
        }
        self.queues
            .entry(pooled.sender)
            .or_default()
            .insert(pooled.nonce, id);
        if let Some(holder) = claim_holder(&pooled.tx.unsigned().operation) {
            self.claims.insert(holder, id);
        }
        for entry in escrow_claim_ids(&pooled.tx.unsigned().operation) {
            self.escrow_claims.insert(entry, id);
        }
        self.hold_reservation(&pooled, id);
        self.arrival.insert(pooled.seq, id);
        self.by_id.insert(id, pooled);
    }

    /// Reserve the next nonce of the maker of a swap, or of the holder of a claim, for `pooled`.
    /// The callers have refused or evicted what held it; a stale entry is overwritten.
    fn hold_reservation(&mut self, pooled: &Pooled, id: TransactionId) {
        let operation = &pooled.tx.unsigned().operation;
        if let (Some(maker), Some(offer)) = (maker_of(operation), offer_id_of(operation)) {
            let kind = ReservedFor::Swap {
                offer,
                fee: pooled.fee,
            };
            self.reservation.release(&maker);
            let _ = self.reservation.reserve(&maker, Reserved { by: id, kind });
        } else if let Some(holder) = claim_holder(operation) {
            let kind = ReservedFor::NameClaim;
            self.reservation.release(&holder);
            let _ = self.reservation.reserve(&holder, Reserved { by: id, kind });
        }
    }

    /// What reserves accounts' next nonces.
    pub(crate) fn reservation(&self) -> &NonceReservation {
        &self.reservation
    }

    pub(crate) fn remove(&mut self, id: &TransactionId) -> Option<Pooled> {
        let pooled = self.remove_held(id)?;
        if let Some(accused) = accused_of(&pooled)
            && self.evidence.get(&accused) == Some(id)
        {
            self.evidence.remove(&accused);
        }
        Some(pooled)
    }

    /// Take `id` out of every map but the evidence's.
    fn remove_held(&mut self, id: &TransactionId) -> Option<Pooled> {
        let pooled = self.by_id.remove(id)?;
        if accused_of(&pooled).is_some() {
            self.arrival.remove(&pooled.seq);
            return Some(pooled);
        }
        if let Some(queue) = self.queues.get_mut(&pooled.sender) {
            queue.remove(&pooled.nonce);
            if queue.is_empty() {
                self.queues.remove(&pooled.sender);
            }
        }
        if let Some(holder) = claim_holder(&pooled.tx.unsigned().operation)
            && self.claims.get(&holder) == Some(id)
        {
            self.claims.remove(&holder);
        }
        for entry in escrow_claim_ids(&pooled.tx.unsigned().operation) {
            if self.escrow_claims.get(&entry) == Some(id) {
                self.escrow_claims.remove(&entry);
            }
        }
        self.reservation.release_by(id);
        self.arrival.remove(&pooled.seq);
        Some(pooled)
    }

    /// The transactions of `sender`, in nonce order.
    pub(crate) fn queue(&self, sender: &[u8; 32]) -> Vec<&Pooled> {
        self.queues
            .get(sender)
            .map(|queue| queue.values().filter_map(|id| self.by_id.get(id)).collect())
            .unwrap_or_default()
    }

    pub(crate) fn queue_len(&self, sender: &[u8; 32]) -> usize {
        self.queues.get(sender).map_or(0, BTreeMap::len)
    }

    /// The highest nonce `sender` has in the pool.
    pub(crate) fn highest_nonce(&self, sender: &[u8; 32]) -> Option<u64> {
        self.queues
            .get(sender)
            .and_then(|queue| queue.keys().next_back().copied())
    }

    /// The senders that have transactions in the pool, ascending.
    pub(crate) fn senders(&self) -> Vec<[u8; 32]> {
        self.queues.keys().copied().collect()
    }

    /// The pending claim of the escrow entry `entry`.
    pub(crate) fn escrow_claim_on(&self, entry: &[u8; 32]) -> Option<TransactionId> {
        self.escrow_claims.get(entry).copied()
    }

    /// The pending claim for `holder`.
    pub(crate) fn claim_for(&self, holder: &[u8; 32]) -> Option<TransactionId> {
        self.claims.get(holder).copied()
    }

    /// Every transaction in a sender's queue, which is every one but the evidence.
    pub(crate) fn queued(&self) -> impl Iterator<Item = &Pooled> {
        self.queues
            .values()
            .flat_map(BTreeMap::values)
            .filter_map(|id| self.by_id.get(id))
    }

    /// `limit` ids in the order of arrival from `offset`.
    pub(crate) fn arrival_page(&self, offset: usize, limit: usize) -> Vec<TransactionId> {
        self.arrival
            .values()
            .skip(offset)
            .take(limit)
            .copied()
            .collect()
    }

    /// Every transaction held, ordered by id.
    pub(crate) fn all(&self) -> impl Iterator<Item = &Pooled> {
        self.by_id.values()
    }

    /// The pending claims as (holder, claim id), ascending by holder.
    pub(crate) fn claims(&self) -> Vec<([u8; 32], TransactionId)> {
        self.claims.iter().map(|(h, id)| (*h, *id)).collect()
    }

    pub(crate) fn clear(&mut self) {
        self.by_id.clear();
        self.queues.clear();
        self.claims.clear();
        self.escrow_claims.clear();
        self.evidence.clear();
        self.arrival.clear();
        self.reservation.clear();
    }
}

impl PoolQuery for Index {
    fn has_pending_from(&self, sender: &[u8; 32]) -> bool {
        self.queues.contains_key(sender)
    }

    fn has_pending_claim_for(&self, holder: &[u8; 32]) -> bool {
        self.claims.contains_key(holder)
    }
}

/// The order transactions are offered in: the highest fee first among the next transaction of each
/// sender, the earlier arrival first among equal fees, a sender's own in nonce order.
pub(crate) struct Walk<'a> {
    queues: BTreeMap<[u8; 32], Vec<&'a Pooled>>,
    cursor: BTreeMap<[u8; 32], usize>,
    heads: BTreeSet<(Reverse<u128>, u64, [u8; 32])>,
}

impl<'a> Walk<'a> {
    pub(crate) fn new(index: &'a Index) -> Walk<'a> {
        let mut walk = Walk {
            queues: BTreeMap::new(),
            cursor: BTreeMap::new(),
            heads: BTreeSet::new(),
        };
        for sender in index.queues.keys() {
            let queue = index.queue(sender);
            if let Some(first) = queue.first() {
                walk.heads.insert((Reverse(first.fee), first.seq, *sender));
                walk.cursor.insert(*sender, 0);
            }
            walk.queues.insert(*sender, queue);
        }
        walk
    }

    /// The best next transaction. The sender's following transaction waits for [`Walk::advance`].
    pub(crate) fn pop_best(&mut self) -> Option<&'a Pooled> {
        let best = self.heads.pop_first()?;
        let position = self.cursor.get(&best.2).copied()?;
        self.queues.get(&best.2)?.get(position).copied()
    }

    /// Offer the sender's following transaction too.
    pub(crate) fn advance(&mut self, sender: &[u8; 32]) {
        let Some(position) = self.cursor.get_mut(sender) else {
            return;
        };
        *position += 1;
        let next = self
            .queues
            .get(sender)
            .and_then(|queue| queue.get(*position));
        if let Some(next) = next {
            self.heads.insert((Reverse(next.fee), next.seq, *sender));
        }
    }
}

#[cfg(test)]
mod reservation_tests {
    use heartwood_crypto::assets::SwapOffer;
    use heartwood_crypto::managers::SeedbedFeatures;
    use heartwood_crypto::transactions::builders::Builder;
    use heartwood_crypto::transactions::{MemberKey, TxRules, public_key_of};
    use heartwood_primitives::mldsa::MlDsaSeed;
    use heartwood_primitives::{
        Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, SigningContext, SigningScope,
    };

    use super::*;

    struct Party {
        secret: AnySecretKey,
        address: Address,
    }

    fn party() -> Party {
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        Party {
            address: Address::from_public_key(&public_key_of(&secret)),
            secret,
        }
    }

    /// A swap of `offer_nonce`'s offer by `taker`, the maker's witness being a signature by a
    /// key of the test (the pool's index reads no signature).
    fn swap(
        maker: &Party,
        taker: &Party,
        nonce: u64,
        fee: u128,
        want: u128,
    ) -> Transaction<Operation> {
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: 9,
                genesis_hash: [1; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        let rules = TxRules {
            seedbed: SeedbedFeatures {
                assets: true,
                time_locks: true,
                htlc: true,
                swaps: true,
            },
            ..TxRules::default()
        };
        let give = AssetId::from_bytes([3; 32]);
        let want_asset = AssetId::from_bytes([4; 32]);
        let offer =
            SwapOffer::new(maker.address, give, 10, want_asset, want, 100, 1).expect("an offer");
        let maker_builder = Builder::new(maker.address, 2, Amount::new(0), &scope, &rules);
        let witness = maker_builder
            .sign_offer(
                &offer,
                &[MemberKey {
                    member: 0,
                    secret: &maker.secret,
                }],
                true,
            )
            .expect("an offer witness");
        let builder = Builder::new(taker.address, nonce, Amount::new(fee), &scope, &rules);
        let unsigned = builder.swap(offer, witness).expect("a swap");
        builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &taker.secret,
                }],
            )
            .expect("signed")
    }

    fn held(tx: Transaction<Operation>, seq: u64) -> Pooled {
        Pooled::new(tx, seq, 1)
    }

    #[test]
    fn a_held_swap_reserves_its_makers_next_nonce_and_a_removal_frees_it() {
        let (maker, first, second) = (party(), party(), party());
        let mut index = Index::default();
        let a = held(swap(&maker, &first, 2, 10, 5), 0);
        let (a_id, maker_bytes) = (a.id(), *maker.address.as_bytes());
        index.insert(a);
        assert_eq!(index.reservation().reserved_by(&maker_bytes), Some(a_id));
        assert_eq!(index.reservation().swap_on(&maker_bytes), Some(a_id));
        // Another taker's swap for the same offer at a higher fee is a replacement, at the same
        // fee a refusal; another offer of the same maker is a refusal.
        let same = swap(&maker, &second, 2, 11, 5);
        let offer = offer_id_of(&same.unsigned().operation).expect("an offer");
        assert_eq!(
            index
                .reservation()
                .judge_swap(&maker_bytes, &offer, same.unsigned().fee),
            crate::nonce_reservation::SwapVerdict::Replaces(a_id)
        );
        let other_offer = swap(&maker, &second, 2, 99, 6);
        let other = offer_id_of(&other_offer.unsigned().operation).expect("an offer");
        assert!(matches!(
            index.reservation().judge_swap(&maker_bytes, &other, 99),
            crate::nonce_reservation::SwapVerdict::Refused(_)
        ));
        // Taking the swap out of the index frees the reservation at once.
        index.remove(&a_id);
        assert_eq!(index.reservation().reserved_by(&maker_bytes), None);
        assert!(index.reservation().is_empty());
    }

    #[test]
    fn a_cleared_index_holds_no_reservation() {
        let (maker, taker) = (party(), party());
        let mut index = Index::default();
        index.insert(held(swap(&maker, &taker, 2, 10, 5), 0));
        assert_eq!(index.reservation().len(), 1);
        index.clear();
        assert!(index.reservation().is_empty());
    }
}
