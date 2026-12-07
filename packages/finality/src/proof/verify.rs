//! The verifier of a proof's bytes (docs/finality.md section 15): the rules of [`super::rules`] with
//! the header's fields read from its 249 bytes, its id computed from them, its round from its
//! timestamp, its witness verified under the derived table's key from the proof's dictionary, and
//! every update shown with its inclusion in the payload root, its proof of possession and its
//! authorization under the account's record (an unbound account's, by the first two only).
//!
//! Rounds. A header's round is the chain's, read from its timestamp ([`ProofParams::round_of`]):
//! the genesis block, at height 1 in slot 0, opens round 1, and the point
//! [`TrustedPoint::genesis`] derives from it has round 1. The rules read a round's number in one
//! place only, the check-round test of an election (a multiple of `election_check_rounds`); every
//! other use copies a round, compares two or adds to one. A header opens a round only when its round
//! is above its predecessor's (the trusted point's for the header right after it), so no header of
//! a proof from the genesis point opens round 1 and no election is shown in it, as no election
//! check runs in the round the genesis block opens (finality.md section 11).
//!
//! The reference's abstract proof records (`finality_ref.proofchain`, replayed through the same
//! rules) count from an anchor at height 0 and round 0 that is no block: their round 1 is the first
//! round above the anchor, opened by their header at height 1. Their numbers enter the rules
//! unchanged, so a record is judged in its own numbering: an election in its round `r` is in a
//! check round when `r` is a multiple of the cadence. Above a genesis point the `r`-th round is the
//! chain's round `r + 1`, a check round when `r + 1` is a multiple of the cadence. The two agree at
//! a cadence of 1 (the records' round 1 stands for round 2, the chain's first check round); at a
//! higher cadence the shift moves which rounds above the trusted point are check rounds, so the
//! records are not a fresh chain's rounds transcribed.
//!
//! No I/O, no clock, no key lookup outside the proof's dictionary and the trusted point. The
//! signature verifier answers nothing until the process has passed its self-test
//! (`heartwood_primitives::mldsa::selftest::run`); before that every proof is
//! `verifier_unavailable`, never a verdict.

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::blocks::merkle::verify_payload;
use heartwood_crypto::transactions::types::{Operation, ProvenKey, RotateTarget, proof_digest};
use heartwood_crypto::transactions::{Authentication, VerifyError, address_of_key};
use heartwood_primitives::mldsa::{CrossCheckPolicy, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    Address, AnyPublicKey, ChainIdentity, KeyId, KeyRole, SigningContext, SigningScope, SigningTag,
};

use super::codec::{Event, Proof, TxRef};
use super::rules::{Chain, Election, Oracles, PlainEvent, PlainHeader, State, Unavailable, replay};
use super::{Cause, PendingElection, Record, Refusal, RefusalCode, TrustedPoint, TrustedSeat};
use crate::Params;

/// The parameters a proof is judged under: the network's finality values and its block time (both
/// first-entry values on a network that enforces finality). Rounds are counted as on a fresh
/// network: slot 0 is the genesis block's and round 1 holds it (finality.md 3.2); a network with
/// another origin slot or round is not one this verifier judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofParams {
    /// The finality parameters.
    pub finality: Params,
    /// The block time in seconds.
    pub block_time: u32,
}

impl ProofParams {
    /// The round of a header with `timestamp`: `1 + (timestamp / blockTime) / N` (1 when either
    /// value is 0, which no network has).
    pub fn round_of(&self, timestamp: u32) -> u32 {
        timestamp
            .checked_div(self.block_time)
            .and_then(|slot| slot.checked_div(self.finality.round_slots))
            .map_or(1, |r| r.saturating_add(1))
    }
}

/// The block a proof is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// Its height.
    pub height: u32,
    /// Its id.
    pub id: BlockId,
}

/// What an accepted proof gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The trusted point's height.
    pub trusted_height: u32,
    /// The trusted point's block id.
    pub trusted_id: BlockId,
    /// The target.
    pub target: Target,
    /// The height of the header at which the target became final.
    pub finalizing_height: u32,
    /// The state at the target as a trusted point, when the proof binds it.
    pub successor: Option<TrustedPoint>,
}

/// The state of a trusted point, for the rules.
pub fn state_of(point: &TrustedPoint) -> State {
    State {
        table: point
            .seats
            .iter()
            .map(|s| (s.account, s.consensus_key))
            .collect(),
        sequence: point.sequence,
        height: point.height,
        round: point.round,
        id: point.block_id,
        pending: point.pending.clone(),
        election: point.election.map(|e| Election {
            height: e.height,
            leaving: e.leaving,
            entering: e.entering,
            key: e.entrant_key,
            fin: Some((e.fin_height, e.fin_round)),
        }),
        records: Some(
            point
                .seats
                .iter()
                .map(|s| (s.account, s.record.clone()))
                .collect(),
        ),
        records_from: point.records_from,
    }
}

/// The trusted point of a successor state on `chain`; `None` when the state is not one (an election
/// with no finalizing header, a seat without a record).
pub fn point_of(state: &State, chain: &ChainIdentity) -> Option<TrustedPoint> {
    let records = state.records.as_ref()?;
    let seats = state
        .table
        .iter()
        .map(|(a, k)| {
            Some(TrustedSeat {
                account: *a,
                consensus_key: *k,
                record: records.get(a)?.clone(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let election = match state.election {
        None => None,
        Some(e) => {
            let (fin_height, fin_round) = e.fin?;
            Some(PendingElection {
                height: e.height,
                leaving: e.leaving,
                entering: e.entering,
                entrant_key: e.key,
                fin_height,
                fin_round,
            })
        }
    };
    let mut point = TrustedPoint {
        chain_id: chain.chain_id,
        genesis_hash: chain.genesis_hash,
        height: state.height,
        round: state.round,
        block_id: state.id,
        set_hash: [0; 32],
        sequence: state.sequence,
        records_from: state.records_from,
        seats,
        pending: state.pending.clone(),
        election,
    };
    point.set_hash = point.table_hash();
    Some(point)
}

/// The oracles of the rules over a proof's bytes; every dictionary key read is marked.
struct Bytes<'a> {
    proof: &'a Proof,
    scope: SigningScope,
    policy: &'a CrossCheckPolicy,
    read: Vec<bool>,
}

impl Bytes<'_> {
    /// The dictionary key of id `id`, marked as read.
    fn key(&mut self, id: &KeyId) -> Option<&AnyPublicKey> {
        let i = self
            .proof
            .keys
            .binary_search_by(|k| k.key_id().cmp(id))
            .ok()?;
        if let Some(r) = self.read.get_mut(i) {
            *r = true;
        }
        self.proof.keys.get(i)
    }

    /// The dictionary key whose address is `account`, marked as read.
    fn address_key(&mut self, account: &Address) -> Option<KeyId> {
        let i = self
            .proof
            .keys
            .iter()
            .position(|k| address_of_key(k) == *account.as_bytes())?;
        if let Some(r) = self.read.get_mut(i) {
            *r = true;
        }
        self.proof.keys.get(i).map(AnyPublicKey::key_id)
    }

    /// After the replay: every dictionary key was read, else `key_unreferenced`.
    fn all_read(&self) -> Result<(), Refusal> {
        (self.read.iter().all(|r| *r))
            .then_some(())
            .ok_or(Refusal::of(RefusalCode::KeyUnreferenced))
    }

    fn tx(&self, s: usize, h: usize, e: usize) -> Option<&TxRef> {
        match self.proof.segments.get(s)?.get(h)?.events.get(e)? {
            Event::Rotation(tx) | Event::Record(tx) => Some(tx),
            Event::Election { .. } => None,
        }
    }

    /// The authentication of `record` with the dictionary's keys.
    fn authentication(
        &mut self,
        record: &Record,
        sender: &Address,
    ) -> Result<Authentication, Cause> {
        if *record == Record::Unrecorded {
            let id = self.address_key(sender).ok_or(Cause::RecordUnknown)?;
            return self
                .key(&id)
                .cloned()
                .map(Authentication::Key)
                .ok_or(Cause::RecordUnknown);
        }
        let mut key = |id: &KeyId| self.key(id).cloned().ok_or(Cause::Authorization);
        Ok(match record {
            Record::Unrecorded | Record::Unbound => return Err(Cause::RecordUnknown),
            Record::Key(k) => Authentication::Key(key(k)?),
            Record::KeyAndSecond(k, second) => Authentication::KeyAndSecond {
                account: key(k)?,
                second: key(second)?,
            },
            Record::Multisig { threshold, members } => Authentication::Multisig {
                threshold: *threshold,
                members: members.iter().map(&mut key).collect::<Result<_, _>>()?,
            },
        })
    }

    /// Whether the proof of possession of `proven` for `role` verifies.
    fn possession(&self, tx: &TxRef, role: KeyRole, proven: &ProvenKey) -> VerifyOutcome {
        let unsigned = tx.transaction.unsigned();
        let digest = proof_digest(role, &unsigned.sender, unsigned.nonce, &proven.key);
        let message = self.scope.message(SigningTag::Proof(role), &digest);
        verify_outcome(
            self.policy,
            InputKind::Transaction,
            &proven.key,
            &message,
            &proven.proof,
        )
    }
}

impl Oracles for Bytes<'_> {
    fn signed_by(&mut self, s: usize, h: usize, key: &KeyId) -> Result<bool, Unavailable> {
        let Some(public) = self.key(key).cloned() else {
            return Ok(false);
        };
        let proof = self.proof;
        let Some(entry) = proof.segments.get(s).and_then(|x| x.get(h)) else {
            return Ok(false);
        };
        match entry.header.verify(&self.scope.chain, self.policy, &public) {
            VerifyOutcome::Accepted => Ok(true),
            VerifyOutcome::Rejected => Ok(false),
            VerifyOutcome::Unavailable => Err(Unavailable),
        }
    }

    fn authorized(
        &mut self,
        s: usize,
        h: usize,
        e: usize,
        record: Option<&Record>,
        _account: Option<&Address>,
    ) -> Result<Result<(), Option<Cause>>, Unavailable> {
        let proof = self.proof;
        let Some(tx) = self.tx(s, h, e).cloned() else {
            // an election has no transaction: it is bound by the set hash and its header's finality
            return Ok(Ok(()));
        };
        let Some(entry) = proof.segments.get(s).and_then(|x| x.get(h)) else {
            return Ok(Err(Some(Cause::Inclusion)));
        };
        if !verify_payload(
            &tx.transaction.id().0,
            &tx.path,
            &entry.header.header().payload_root,
        ) {
            return Ok(Err(Some(Cause::Inclusion)));
        }
        let proven = match &tx.transaction.unsigned().operation {
            Operation::ValidatorUpdate(u) => Some((u.role, &u.key)),
            Operation::KeyRotate(r) => Some((
                match r.target {
                    RotateTarget::Account => KeyRole::Account,
                    RotateTarget::Second => KeyRole::Second,
                },
                &r.key,
            )),
            Operation::SecondKeyRegister(k) => Some((KeyRole::Second, &k.key)),
            _ => None,
        };
        if let Some((role, proven)) = proven {
            match self.possession(&tx, role, proven) {
                VerifyOutcome::Accepted => {}
                VerifyOutcome::Rejected => return Ok(Err(Some(Cause::Possession))),
                VerifyOutcome::Unavailable => return Err(Unavailable),
            }
        }
        let Some(record) = record else {
            return Ok(Ok(()));
        };
        let sender = Address::from_bytes(tx.transaction.unsigned().sender);
        let auth = match self.authentication(record, &sender) {
            Ok(auth) => auth,
            Err(cause) => return Ok(Err(Some(cause))),
        };
        match tx
            .transaction
            .verify_witness(&auth, &self.scope, self.policy)
        {
            Ok(()) => Ok(Ok(())),
            Err(VerifyError::Unavailable) => Err(Unavailable),
            Err(_) => Ok(Err(Some(Cause::Authorization))),
        }
    }

    fn record_after(&mut self, s: usize, h: usize, e: usize, before: &Record) -> Option<Record> {
        let tx = self.tx(s, h, e)?.clone();
        let sender = Address::from_bytes(tx.transaction.unsigned().sender);
        record_after(&tx.transaction.unsigned().operation, before, || {
            self.address_key(&sender)
        })
    }
}

/// The account record after `operation` of an account whose record is `before` (operations.md 7.2,
/// 7.8 and 7.10); `None` when the operation does not apply to that record. `address_key` gives the
/// id of the key whose address is the sender, which a second key added to an unrecorded account
/// keeps as its account key. A `MULTISIG_REGISTER` replaces any record: an account with a second key
/// converts, and a multisig account takes the new members.
fn record_after(
    operation: &Operation,
    before: &Record,
    address_key: impl FnOnce() -> Option<KeyId>,
) -> Option<Record> {
    match (operation, before) {
        (Operation::KeyRotate(r), _) => {
            let new = r.key.key.key_id();
            match (r.target, before) {
                (RotateTarget::Account, Record::Unrecorded | Record::Key(_)) => {
                    Some(Record::Key(new))
                }
                (RotateTarget::Account, Record::KeyAndSecond(_, second)) => {
                    Some(Record::KeyAndSecond(new, *second))
                }
                (RotateTarget::Second, Record::KeyAndSecond(k, _)) => {
                    Some(Record::KeyAndSecond(*k, new))
                }
                _ => None,
            }
        }
        (Operation::SecondKeyRegister(k), Record::Key(account)) => {
            Some(Record::KeyAndSecond(*account, k.key.key.key_id()))
        }
        (Operation::SecondKeyRegister(k), Record::Unrecorded) => {
            Some(Record::KeyAndSecond(address_key()?, k.key.key.key_id()))
        }
        (Operation::MultisigRegister(m), _) => Some(Record::Multisig {
            threshold: m.threshold,
            members: m.members.iter().map(AnyPublicKey::key_id).collect(),
        }),
        _ => None,
    }
}

/// The header of `entry` as the rules read it.
fn plain(entry: &super::codec::Entry, params: &ProofParams) -> PlainHeader {
    let header = entry.header.header();
    PlainHeader {
        height: header.height,
        round: params.round_of(header.timestamp),
        producer: Address::from_bytes(header.producer),
        mhpf: header.max_height_previously_forged,
        set_hash: header.validator_set_hash,
        prev: BlockId::from_bytes(header.previous_block),
        id: entry.header.id(),
        id_ok: true,
        events: entry
            .events
            .iter()
            .map(|ev| match ev {
                Event::Rotation(tx) => PlainEvent::Rotation {
                    account: Address::from_bytes(tx.transaction.unsigned().sender),
                    key: match &tx.transaction.unsigned().operation {
                        Operation::ValidatorUpdate(u) => Some(u.key.key.key_id()),
                        _ => None,
                    },
                },
                Event::Record(tx) => PlainEvent::RecordChange {
                    account: Address::from_bytes(tx.transaction.unsigned().sender),
                },
                Event::Election {
                    leaving,
                    entering,
                    entrant_key,
                } => PlainEvent::Election {
                    leaving: *leaving,
                    entering: *entering,
                    key: *entrant_key,
                },
            })
            .collect(),
    }
}

/// Verify the proof `bytes` for `target` from the caller's trusted point `trusted` on the caller's
/// chain `chain`. With `successor`, an accepted proof that binds the state at the target returns it
/// as the next trusted point.
///
/// The order of the checks: the bytes; the binding (the proof's, then the trusted point's own); the
/// trusted point's shape; the trusted point and the target the proof names; the rules of
/// [`super::rules`]; and last, a dictionary key the replay never read (`key_unreferenced`).
pub fn verify(
    bytes: &[u8],
    trusted: &TrustedPoint,
    chain: &ChainIdentity,
    params: &ProofParams,
    target: Target,
    policy: &CrossCheckPolicy,
    successor: bool,
) -> Result<Verified, Refusal> {
    let proof = Proof::decode(bytes)?;
    let pinned = (chain.chain_id, chain.genesis_hash);
    if (proof.chain_id, proof.genesis_hash) != pinned
        || (trusted.chain_id, trusted.genesis_hash) != pinned
    {
        return Err(RefusalCode::Binding.into());
    }
    let shaped = trusted
        .encode()
        .and_then(|bytes| TrustedPoint::decode(&bytes, params.finality.seats));
    if shaped.as_ref() != Ok(trusted) {
        return Err(RefusalCode::TrustShape.into());
    }
    if (proof.trusted_height, proof.trusted_id) != (trusted.height, trusted.block_id) {
        return Err(RefusalCode::TrustMismatch.into());
    }
    if (proof.target_height, proof.target_id) != (target.height, target.id) {
        return Err(RefusalCode::TargetId.into());
    }
    let segments: Vec<Vec<PlainHeader>> = proof
        .segments
        .iter()
        .map(|seg| seg.iter().map(|e| plain(e, params)).collect())
        .collect();
    let mut oracles = Bytes {
        proof: &proof,
        scope: SigningScope {
            chain: *chain,
            context: SigningContext::Chain,
        },
        policy,
        read: vec![false; proof.keys.len()],
    };
    let replayed = replay(
        &state_of(trusted),
        &segments,
        target.height,
        target.id,
        &params.finality,
        &Chain {
            chain_id: chain.chain_id,
            genesis_hash: chain.genesis_hash,
        },
        successor,
        &mut oracles,
    )?;
    oracles.all_read()?;
    Ok(Verified {
        trusted_height: trusted.height,
        trusted_id: trusted.block_id,
        target,
        finalizing_height: replayed.finalizing_height,
        successor: replayed.successor.as_ref().and_then(|s| point_of(s, chain)),
    })
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::transactions::TxRules;
    use heartwood_crypto::transactions::builders::Builder;
    use heartwood_crypto::transactions::types::{KeyRotation, MultisigRegistration, SecondKey};
    use heartwood_primitives::mldsa::{AfterAccept, MlDsaSeed, Sampling};
    use heartwood_primitives::{Amount, AnySecretKey, Hrp};
    use zeroize::Zeroizing;

    use super::*;

    const CHAIN: ChainIdentity = ChainIdentity {
        chain_id: 27_668,
        genesis_hash: [7; 32],
        hrp: Hrp::Tice,
    };
    const POLICY: CrossCheckPolicy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    const SCOPE: SigningScope = SigningScope {
        chain: CHAIN,
        context: SigningContext::Chain,
    };

    fn secret(n: u8) -> AnySecretKey {
        AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new([n; 32])))
    }

    fn public(n: u8) -> AnyPublicKey {
        MlDsaSeed::from_bytes(Zeroizing::new([n; 32])).public_key()
    }

    fn address(n: u8) -> Address {
        Address::from_bytes(address_of_key(&public(n)))
    }

    /// The key of the seed `n` with its proof of possession for `role` by the account of seed 1,
    /// made by the production builder.
    fn proven(role: KeyRole, n: u8) -> ProvenKey {
        let rules = TxRules::default();
        Builder::new(address(1), 2, Amount::ZERO, &SCOPE, &rules)
            .prove(role, &secret(n))
            .expect("a proof")
    }

    fn id(n: u8) -> KeyId {
        public(n).key_id()
    }

    /// Record `00` is judged by the one dictionary key whose address is the sender, whatever else the
    /// dictionary holds, and only that key is marked as read.
    #[test]
    fn the_unrecorded_rule_selects_only_the_key_of_the_senders_address() {
        let mut keys = vec![public(1), public(2), public(3)];
        keys.sort_by_key(AnyPublicKey::key_id);
        let proof = Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: 1,
            trusted_id: BlockId::from_bytes([1; 32]),
            target_height: 2,
            target_id: BlockId::from_bytes([2; 32]),
            keys,
            segments: Vec::new(),
        };
        for n in [1, 2, 3] {
            let mut bytes = Bytes {
                proof: &proof,
                scope: SCOPE,
                policy: &POLICY,
                read: vec![false; 3],
            };
            assert_eq!(
                bytes.authentication(&Record::Unrecorded, &address(n)),
                Ok(Authentication::Key(public(n))),
                "the sender of seed {n}"
            );
            let read: Vec<&AnyPublicKey> = proof
                .keys
                .iter()
                .zip(&bytes.read)
                .filter_map(|(k, r)| r.then_some(k))
                .collect();
            assert_eq!(read, [&public(n)], "only its key is read");
        }
        let mut bytes = Bytes {
            proof: &proof,
            scope: SCOPE,
            policy: &POLICY,
            read: vec![false; 3],
        };
        assert_eq!(
            bytes.authentication(&Record::Unrecorded, &address(4)),
            Err(Cause::RecordUnknown),
            "no key of the sender's address"
        );
        assert_eq!(bytes.read, [false; 3]);
    }

    /// The check after the replay: a dictionary entry never read is `key_unreferenced`; once every
    /// entry is read (by its id or by the address of a sender under record `00`) the check passes.
    #[test]
    fn an_entry_never_read_is_unreferenced() {
        let mut keys = vec![public(1), public(2), public(3)];
        keys.sort_by_key(AnyPublicKey::key_id);
        let proof = Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: 1,
            trusted_id: BlockId::from_bytes([1; 32]),
            target_height: 2,
            target_id: BlockId::from_bytes([2; 32]),
            keys,
            segments: Vec::new(),
        };
        let mut bytes = Bytes {
            proof: &proof,
            scope: SCOPE,
            policy: &POLICY,
            read: vec![false; 3],
        };
        let unreferenced = Err(Refusal::from(RefusalCode::KeyUnreferenced));
        assert_eq!(bytes.all_read(), unreferenced, "nothing read");
        assert_eq!(bytes.key(&id(4)), None, "a key the dictionary lacks");
        assert_eq!(bytes.key(&id(2)), Some(&public(2)));
        assert_eq!(bytes.all_read(), unreferenced, "two entries unread");
        assert_eq!(bytes.address_key(&address(3)), Some(id(3)));
        assert_eq!(bytes.all_read(), unreferenced, "one entry unread");
        assert_eq!(bytes.key(&id(1)), Some(&public(1)));
        assert_eq!(bytes.all_read(), Ok(()), "every entry read");
        let empty = Proof {
            keys: Vec::new(),
            ..proof.clone()
        };
        let none = Bytes {
            proof: &empty,
            scope: SCOPE,
            policy: &POLICY,
            read: Vec::new(),
        };
        assert_eq!(none.all_read(), Ok(()), "an empty dictionary");
    }

    #[test]
    fn a_multisig_registration_replaces_every_record() {
        let operation = Operation::MultisigRegister(MultisigRegistration {
            threshold: 2,
            members: vec![public(7), public(8), public(9)],
        });
        let after = Record::Multisig {
            threshold: 2,
            members: vec![id(7), id(8), id(9)],
        };
        for before in [
            Record::Unrecorded,
            Record::Key(id(1)),
            Record::KeyAndSecond(id(1), id(2)),
            Record::Multisig {
                threshold: 1,
                members: vec![id(3), id(4)],
            },
        ] {
            assert_eq!(
                record_after(&operation, &before, || None),
                Some(after.clone()),
                "from {before:?}"
            );
        }
    }

    #[test]
    fn the_key_changes_apply_to_the_records_operations_allow() {
        let rotate = |target, n| {
            Operation::KeyRotate(KeyRotation {
                target,
                key: proven(
                    match target {
                        RotateTarget::Account => KeyRole::Account,
                        RotateTarget::Second => KeyRole::Second,
                    },
                    n,
                ),
            })
        };
        let second = Operation::SecondKeyRegister(SecondKey {
            key: proven(KeyRole::Second, 6),
        });
        let multisig = Record::Multisig {
            threshold: 1,
            members: vec![id(3), id(4)],
        };
        let account = rotate(RotateTarget::Account, 5);
        let other = rotate(RotateTarget::Second, 5);
        let table = [
            (&account, Record::Unrecorded, Some(Record::Key(id(5)))),
            (&account, Record::Key(id(1)), Some(Record::Key(id(5)))),
            (
                &account,
                Record::KeyAndSecond(id(1), id(2)),
                Some(Record::KeyAndSecond(id(5), id(2))),
            ),
            (&account, multisig.clone(), None),
            (&other, Record::Key(id(1)), None),
            (
                &other,
                Record::KeyAndSecond(id(1), id(2)),
                Some(Record::KeyAndSecond(id(1), id(5))),
            ),
            (&other, multisig.clone(), None),
            (
                &second,
                Record::Key(id(1)),
                Some(Record::KeyAndSecond(id(1), id(6))),
            ),
            (
                &second,
                Record::Unrecorded,
                Some(Record::KeyAndSecond(id(1), id(6))),
            ),
            (&second, Record::KeyAndSecond(id(1), id(2)), None),
            (&second, multisig, None),
        ];
        for (operation, before, want) in table {
            assert_eq!(
                record_after(operation, &before, || Some(id(1))),
                want,
                "{before:?}"
            );
        }
        assert_eq!(
            record_after(&second, &Record::Unrecorded, || None),
            None,
            "no key of the sender's address"
        );
    }
}
