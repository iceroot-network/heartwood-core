//! The bytes of a proof and of a trusted point (integers little-endian).
//!
//! ```text
//! proof     = u8 version (1) ‖ u64 chain_id ‖ [32] genesis_hash
//!           ‖ u32 trusted_height ‖ [32] trusted_id ‖ u32 target_height ‖ [32] target_id
//!           ‖ u16 k ‖ k × (u8 scheme ‖ key bytes)            ascending by key id
//!           ‖ u8 s ‖ s × (u16 c ‖ c × entry)                 1 <= s, 1 <= c
//! entry     = [249] header ‖ [3,312] witness ‖ u8 e ‖ e × event
//! event     = 01 ‖ tx_ref                                    consensus-key update (role 2)
//!           | 02 ‖ [32] leaving ‖ [32] entering ‖ [32] entrant_key_id
//!           | 03 ‖ tx_ref                                    account-record change
//! tx_ref    = u8 d ‖ d × (u8 side ‖ [32] sibling) ‖ u16 len ‖ len bytes
//! ```
//!
//! Every count is compared with its limit before anything is allocated, and every field is
//! checked when it has been read. Inside an entry the election, if any, comes first, then the
//! transaction events in strictly increasing block position.

use std::cmp::Ordering;

use heartwood_crypto::blocks::evidence_object::ObjectHeader;
use heartwood_crypto::blocks::merkle::{ProofStep, Side};
use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, BlockId, HEADER_V1_LEN, HEADER_VERSION_1, decode_header, validator_set_hash,
};
use heartwood_crypto::errors::UnexpectedEnd;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::{Address, AnyPublicKey, KeyId, KeyRole, SchemeId};

use super::{
    MAX_EVENTS, MAX_HEADERS, MAX_KEYS, MAX_PATH, MAX_PROOF_BYTES, MAX_SEGMENTS,
    MAX_TRANSACTION_BYTES, PROOF_VERSION, PendingElection, PendingKey, Record, Refusal,
    RefusalCode, TRUSTED_POINT_VERSION, TrustedPoint, TrustedSeat,
};
use crate::evidence::SignedHeader;

/// A transaction shown with its inclusion path in the header's payload root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRef {
    /// The path from the transaction's leaf upward.
    pub path: Vec<ProofStep>,
    /// The transaction.
    pub transaction: Transaction<Operation>,
}

/// A change a header's block carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A `VALIDATOR_UPDATE` of the consensus key (role 2).
    Rotation(TxRef),
    /// An election recorded by this round-opening block.
    Election {
        /// The account that leaves.
        leaving: Address,
        /// The account that enters.
        entering: Address,
        /// The entrant's key id in the key table of the effect round.
        entrant_key: KeyId,
    },
    /// A `KEY_ROTATE`, `SECOND_KEY_REGISTER` or `MULTISIG_REGISTER` of a seated account.
    Record(TxRef),
}

/// A signed header with the events its block carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The header of version 1 and its witness.
    pub header: SignedHeader,
    /// The events, the election first, then by block position.
    pub events: Vec<Event>,
}

/// A finality proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The chain id the proof is for.
    pub chain_id: u64,
    /// The genesis block's id the proof is for.
    pub genesis_hash: [u8; 32],
    /// The trusted point's height.
    pub trusted_height: u32,
    /// The trusted point's block id.
    pub trusted_id: BlockId,
    /// The target's height.
    pub target_height: u32,
    /// The target's block id.
    pub target_id: BlockId,
    /// The keys the verifier reads (the encoder writes them ascending by id).
    pub keys: Vec<AnyPublicKey>,
    /// The segments of consecutive headers.
    pub segments: Vec<Vec<Entry>>,
}

const EVENT_ROTATION: u8 = 0x01;
const EVENT_ELECTION: u8 = 0x02;
const EVENT_RECORD: u8 = 0x03;
const SIDE_LEFT: u8 = 0x00;
const SIDE_RIGHT: u8 = 0x01;

/// The block order of two transactions by their inclusion paths (each from the leaf upward):
/// compared from the root down, the one that is the left child at the first step where the paths
/// differ (its sibling is on the right) comes first. `None` when the paths name one position.
pub fn block_order(a: &[ProofStep], b: &[ProofStep]) -> Option<Ordering> {
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        match (x.side, y.side) {
            (Side::Right, Side::Left) => return Some(Ordering::Less),
            (Side::Left, Side::Right) => return Some(Ordering::Greater),
            _ => {}
        }
    }
    None
}

/// A reader whose every short read is the refusal `short`.
struct In<'a>(Reader<'a>, RefusalCode);

fn cut<V>(short: RefusalCode, read: Result<V, UnexpectedEnd>) -> Result<V, Refusal> {
    read.map_err(|_| Refusal::of(short))
}

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        cut(self.1, self.0.bytes(n))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        cut(self.1, self.0.array())
    }
    fn u8(&mut self) -> Result<u8, Refusal> {
        cut(self.1, self.0.u8())
    }
    fn u16(&mut self) -> Result<u16, Refusal> {
        cut(self.1, self.0.u16_le())
    }
    fn u32(&mut self) -> Result<u32, Refusal> {
        cut(self.1, self.0.u32_le())
    }
    fn u64(&mut self) -> Result<u64, Refusal> {
        cut(self.1, self.0.u64_le())
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn read_tx_ref(r: &mut In<'_>, kind: u8) -> Result<TxRef, Refusal> {
    let d = usize::from(r.u8()?);
    if d > MAX_PATH {
        return Err(RefusalCode::ProofLimit.into());
    }
    let mut path = Vec::with_capacity(d);
    for _ in 0..d {
        let side = match r.u8()? {
            SIDE_LEFT => Side::Left,
            SIDE_RIGHT => Side::Right,
            _ => return Err(RefusalCode::EventShape.into()),
        };
        path.push(ProofStep {
            side,
            hash: r.array()?,
        });
    }
    let len = usize::from(r.u16()?);
    if len > MAX_TRANSACTION_BYTES {
        return Err(RefusalCode::ProofLimit.into());
    }
    let bytes = r.take(len)?;
    let transaction = Transaction::<Operation>::decode(bytes, &TxRules::default())
        .map_err(|_| Refusal::of(RefusalCode::EventShape))?;
    let fits = match (&transaction.unsigned().operation, kind) {
        (Operation::ValidatorUpdate(u), EVENT_ROTATION) => u.role == KeyRole::Consensus,
        (
            Operation::KeyRotate(_)
            | Operation::SecondKeyRegister(_)
            | Operation::MultisigRegister(_),
            EVENT_RECORD,
        ) => true,
        _ => false,
    };
    if !fits {
        return Err(RefusalCode::EventShape.into());
    }
    Ok(TxRef { path, transaction })
}

fn read_events(r: &mut In<'_>) -> Result<Vec<Event>, Refusal> {
    let e = usize::from(r.u8()?);
    if e > MAX_EVENTS {
        return Err(RefusalCode::ProofLimit.into());
    }
    let mut events: Vec<Event> = Vec::with_capacity(e);
    let mut last: Option<Vec<ProofStep>> = None;
    for i in 0..e {
        let event = match r.u8()? {
            EVENT_ELECTION => {
                if i != 0 {
                    return Err(RefusalCode::EventShape.into());
                }
                Event::Election {
                    leaving: Address::from_bytes(r.array()?),
                    entering: Address::from_bytes(r.array()?),
                    entrant_key: KeyId(r.array()?),
                }
            }
            kind @ (EVENT_ROTATION | EVENT_RECORD) => {
                let tx = read_tx_ref(r, kind)?;
                if let Some(before) = &last
                    && block_order(before, &tx.path) != Some(Ordering::Less)
                {
                    return Err(RefusalCode::EventShape.into());
                }
                last = Some(tx.path.clone());
                if kind == EVENT_ROTATION {
                    Event::Rotation(tx)
                } else {
                    Event::Record(tx)
                }
            }
            _ => return Err(RefusalCode::EventKind.into()),
        };
        events.push(event);
    }
    Ok(events)
}

fn read_entry(r: &mut In<'_>) -> Result<Entry, Refusal> {
    let bytes = r.take(HEADER_V1_LEN)?;
    let header = decode_header(bytes, |version, _| version == HEADER_VERSION_1, true)
        .map_err(|_| Refusal::of(RefusalCode::HeaderVersion))?;
    let witness = r.take(BLOCK_WITNESS_LEN)?;
    let header = SignedHeader::of_parts(ObjectHeader {
        header,
        bytes: bytes.to_vec(),
        id: BlockId::of_header_bytes(bytes),
        witness: witness.to_vec(),
    });
    let events = read_events(r)?;
    Ok(Entry { header, events })
}

impl Proof {
    /// Read a proof, checking each count against its limit before it allocates and each field when
    /// it has read it.
    pub fn decode(bytes: &[u8]) -> Result<Proof, Refusal> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(RefusalCode::ProofLimit.into());
        }
        let r = &mut In(Reader::new(bytes), RefusalCode::Truncated);
        if r.u8()? != PROOF_VERSION {
            return Err(RefusalCode::ProofVersion.into());
        }
        let chain_id = r.u64()?;
        let genesis_hash = r.array()?;
        let trusted_height = r.u32()?;
        let trusted_id = BlockId::from_bytes(r.array()?);
        let target_height = r.u32()?;
        let target_id = BlockId::from_bytes(r.array()?);
        let k = usize::from(r.u16()?);
        if k > MAX_KEYS {
            return Err(RefusalCode::ProofLimit.into());
        }
        let mut keys: Vec<AnyPublicKey> = Vec::with_capacity(k);
        for _ in 0..k {
            let scheme =
                SchemeId::from_wire(r.u8()?).map_err(|_| Refusal::of(RefusalCode::KeyScheme))?;
            let key = AnyPublicKey::from_bytes(scheme, r.take(scheme.key_len())?)
                .map_err(|_| Refusal::of(RefusalCode::KeyWeak))?;
            if keys
                .last()
                .is_some_and(|before| before.key_id() >= key.key_id())
            {
                return Err(RefusalCode::KeyOrder.into());
            }
            keys.push(key);
        }
        let s = usize::from(r.u8()?);
        if s == 0 {
            return Err(RefusalCode::TargetMissing.into());
        }
        if s > MAX_SEGMENTS {
            return Err(RefusalCode::ProofLimit.into());
        }
        let mut segments = Vec::with_capacity(s);
        let mut headers = 0usize;
        for si in 0..s {
            let c = usize::from(r.u16()?);
            if c == 0 {
                return Err(Refusal::of(RefusalCode::SegmentOrder).at(si, 0));
            }
            headers = headers.saturating_add(c);
            if headers > MAX_HEADERS {
                return Err(RefusalCode::ProofLimit.into());
            }
            let mut entries = Vec::with_capacity(c);
            for hi in 0..c {
                entries.push(read_entry(r).map_err(|e| e.at(si, hi))?);
            }
            segments.push(entries);
        }
        if !r.done() {
            return Err(RefusalCode::TrailingBytes.into());
        }
        Ok(Proof {
            chain_id,
            genesis_hash,
            trusted_height,
            trusted_id,
            target_height,
            target_id,
            keys,
            segments,
        })
    }

    /// The proof's bytes, with the dictionary written ascending by key id. A count or a length above
    /// its limit, or one its field cannot hold, is `proof_limit`, and so is a proof of more than
    /// [`MAX_PROOF_BYTES`]: the encoder never writes what the decoder refuses for a limit.
    pub fn encode(&self) -> Result<Vec<u8>, Refusal> {
        let headers = self
            .segments
            .iter()
            .try_fold(0usize, |sum, s| sum.checked_add(s.len()))
            .ok_or(LIMIT)?;
        if headers > MAX_HEADERS {
            return Err(LIMIT);
        }
        let mut w = Vec::new();
        w.push(PROOF_VERSION);
        w.extend_from_slice(&self.chain_id.to_le_bytes());
        w.extend_from_slice(&self.genesis_hash);
        w.extend_from_slice(&self.trusted_height.to_le_bytes());
        w.extend_from_slice(self.trusted_id.as_bytes());
        w.extend_from_slice(&self.target_height.to_le_bytes());
        w.extend_from_slice(self.target_id.as_bytes());
        let mut keys: Vec<&AnyPublicKey> = self.keys.iter().collect();
        keys.sort_by_key(|k| k.key_id());
        w.extend_from_slice(&count::<u16>(keys.len(), MAX_KEYS)?.to_le_bytes());
        for key in keys {
            w.push(key.scheme().wire_value());
            w.extend_from_slice(key.as_bytes());
        }
        w.push(count::<u8>(self.segments.len(), MAX_SEGMENTS)?);
        for segment in &self.segments {
            w.extend_from_slice(&count::<u16>(segment.len(), MAX_HEADERS)?.to_le_bytes());
            for entry in segment {
                w.extend_from_slice(entry.header.bytes());
                w.extend_from_slice(entry.header.witness());
                w.push(count::<u8>(entry.events.len(), MAX_EVENTS)?);
                for event in &entry.events {
                    write_event(&mut w, event)?;
                }
            }
        }
        if w.len() > MAX_PROOF_BYTES {
            return Err(LIMIT);
        }
        Ok(w)
    }
}

const LIMIT: Refusal = Refusal::of(RefusalCode::ProofLimit);

/// `n` as the field type `T`, when it is at most `limit` and the field holds it; else `proof_limit`.
fn count<T: TryFrom<usize>>(n: usize, limit: usize) -> Result<T, Refusal> {
    if n > limit {
        return Err(LIMIT);
    }
    T::try_from(n).map_err(|_| LIMIT)
}

fn write_event(w: &mut Vec<u8>, event: &Event) -> Result<(), Refusal> {
    let (kind, tx) = match event {
        Event::Election {
            leaving,
            entering,
            entrant_key,
        } => {
            w.push(EVENT_ELECTION);
            w.extend_from_slice(leaving.as_bytes());
            w.extend_from_slice(entering.as_bytes());
            w.extend_from_slice(&entrant_key.0);
            return Ok(());
        }
        Event::Rotation(tx) => (EVENT_ROTATION, tx),
        Event::Record(tx) => (EVENT_RECORD, tx),
    };
    w.push(kind);
    w.push(count::<u8>(tx.path.len(), MAX_PATH)?);
    for step in &tx.path {
        w.push(match step.side {
            Side::Left => SIDE_LEFT,
            Side::Right => SIDE_RIGHT,
        });
        w.extend_from_slice(&step.hash);
    }
    let bytes = tx.transaction.bytes();
    w.extend_from_slice(&count::<u16>(bytes.len(), MAX_TRANSACTION_BYTES)?.to_le_bytes());
    w.extend_from_slice(bytes);
    Ok(())
}

const S: RefusalCode = RefusalCode::TrustShape;

/// A seat's record: `00` (not recorded), `01 ‖ [32] key`, `02 ‖ [32] key ‖ [32] second`,
/// `03 ‖ u8 threshold ‖ u8 m ‖ m × [32] member`, or `04` (unbound: no record the chain binds).
fn read_record(r: &mut In<'_>) -> Result<Record, Refusal> {
    Ok(match r.u8()? {
        0 => Record::Unrecorded,
        1 => Record::Key(KeyId(r.array()?)),
        2 => Record::KeyAndSecond(KeyId(r.array()?), KeyId(r.array()?)),
        3 => {
            let threshold = r.u8()?;
            let m = r.u8()?;
            if threshold == 0 || threshold > m {
                return Err(S.into());
            }
            let mut members: Vec<KeyId> = Vec::with_capacity(usize::from(m));
            for _ in 0..m {
                let key = KeyId(r.array()?);
                if members.contains(&key) {
                    return Err(S.into());
                }
                members.push(key);
            }
            Record::Multisig { threshold, members }
        }
        4 => Record::Unbound,
        _ => return Err(S.into()),
    })
}

/// A record's bytes; more members than the count byte holds is `trust_shape`, never a cut count.
fn write_record(w: &mut Vec<u8>, record: &Record) -> Result<(), Refusal> {
    match record {
        Record::Unrecorded => w.push(0),
        Record::Key(k) => {
            w.push(1);
            w.extend_from_slice(&k.0);
        }
        Record::KeyAndSecond(k, second) => {
            w.push(2);
            w.extend_from_slice(&k.0);
            w.extend_from_slice(&second.0);
        }
        Record::Multisig { threshold, members } => {
            w.push(3);
            w.push(*threshold);
            w.push(u8::try_from(members.len()).map_err(|_| Refusal::of(S))?);
            for m in members {
                w.extend_from_slice(&m.0);
            }
        }
        Record::Unbound => w.push(4),
    }
    Ok(())
}

impl TrustedPoint {
    /// The hash of the point's seated table at its sequence, as a header names it.
    pub fn table_hash(&self) -> [u8; 32] {
        let seats: Vec<(Address, KeyId)> = self
            .seats
            .iter()
            .map(|s| (s.account, s.consensus_key))
            .collect();
        validator_set_hash(self.chain_id, &self.genesis_hash, self.sequence, &seats)
    }

    /// Whether `account` holds a seat.
    pub fn is_seated(&self, account: &Address) -> bool {
        self.seats
            .binary_search_by(|s| s.account.cmp(account))
            .is_ok()
    }

    /// Read a trusted point of a network of at most `seats` seats. Everything a verifier cannot
    /// start from is `trust_shape`: another version, no seat or more than `seats`, accounts out of
    /// order, a pending key of an account that holds no seat or twice, an election whose leaving
    /// account holds no seat or whose entering one holds one, an election final below its own
    /// height, `records_from` above the height, a record of another form, a multisig record outside
    /// `1 <= threshold <= m` or naming a member twice, a set hash that is not the table's, and bytes
    /// that end early or go on.
    pub fn decode(bytes: &[u8], seats: u8) -> Result<TrustedPoint, Refusal> {
        let r = &mut In(Reader::new(bytes), S);
        if r.u8()? != TRUSTED_POINT_VERSION {
            return Err(S.into());
        }
        let chain_id = r.u64()?;
        let genesis_hash = r.array()?;
        let height = r.u32()?;
        let round = r.u32()?;
        let block_id = BlockId::from_bytes(r.array()?);
        let set_hash = r.array()?;
        let sequence = r.u32()?;
        let records_from = r.u32()?;
        let n = r.u8()?;
        if n == 0 || n > seats || records_from > height {
            return Err(S.into());
        }
        let mut table: Vec<TrustedSeat> = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let account = Address::from_bytes(r.array()?);
            if table.last().is_some_and(|before| before.account >= account) {
                return Err(S.into());
            }
            table.push(TrustedSeat {
                account,
                consensus_key: KeyId(r.array()?),
                record: read_record(r)?,
            });
        }
        let p = r.u8()?;
        let mut pending: Vec<PendingKey> = Vec::with_capacity(usize::from(p));
        for _ in 0..p {
            let effect_round = r.u32()?;
            let account = Address::from_bytes(r.array()?);
            if pending
                .last()
                .is_some_and(|before| before.account >= account)
            {
                return Err(S.into());
            }
            pending.push(PendingKey {
                effect_round,
                account,
                key: KeyId(r.array()?),
            });
        }
        let election = match r.u8()? {
            0 => None,
            1 => Some(PendingElection {
                height: r.u32()?,
                leaving: Address::from_bytes(r.array()?),
                entering: Address::from_bytes(r.array()?),
                entrant_key: KeyId(r.array()?),
                fin_height: r.u32()?,
                fin_round: r.u32()?,
            }),
            _ => return Err(S.into()),
        };
        if !r.done() {
            return Err(S.into());
        }
        let point = TrustedPoint {
            chain_id,
            genesis_hash,
            height,
            round,
            block_id,
            set_hash,
            sequence,
            records_from,
            seats: table,
            pending,
            election,
        };
        let pending_ok = point.pending.iter().all(|x| point.is_seated(&x.account));
        let election_ok = point.election.is_none_or(|e| {
            point.is_seated(&e.leaving) && !point.is_seated(&e.entering) && e.fin_height >= e.height
        });
        if !pending_ok || !election_ok || point.table_hash() != point.set_hash {
            return Err(S.into());
        }
        Ok(point)
    }

    /// The point's bytes. The seats and the pending keys are written in the order they are held,
    /// which [`TrustedPoint::decode`] requires to be ascending by account. More seats, more
    /// pending keys or more members of a multisig record than their count byte holds is
    /// `trust_shape`: the count is never written cut.
    pub fn encode(&self) -> Result<Vec<u8>, Refusal> {
        let n = u8::try_from(self.seats.len()).map_err(|_| Refusal::of(S))?;
        let p = u8::try_from(self.pending.len()).map_err(|_| Refusal::of(S))?;
        let mut w =
            Vec::with_capacity(124usize.saturating_add(self.seats.len().saturating_mul(97)));
        w.push(TRUSTED_POINT_VERSION);
        w.extend_from_slice(&self.chain_id.to_le_bytes());
        w.extend_from_slice(&self.genesis_hash);
        w.extend_from_slice(&self.height.to_le_bytes());
        w.extend_from_slice(&self.round.to_le_bytes());
        w.extend_from_slice(self.block_id.as_bytes());
        w.extend_from_slice(&self.set_hash);
        w.extend_from_slice(&self.sequence.to_le_bytes());
        w.extend_from_slice(&self.records_from.to_le_bytes());
        w.push(n);
        for seat in &self.seats {
            w.extend_from_slice(seat.account.as_bytes());
            w.extend_from_slice(&seat.consensus_key.0);
            write_record(&mut w, &seat.record)?;
        }
        w.push(p);
        for x in &self.pending {
            w.extend_from_slice(&x.effect_round.to_le_bytes());
            w.extend_from_slice(x.account.as_bytes());
            w.extend_from_slice(&x.key.0);
        }
        match &self.election {
            None => w.push(0),
            Some(e) => {
                w.push(1);
                w.extend_from_slice(&e.height.to_le_bytes());
                w.extend_from_slice(e.leaving.as_bytes());
                w.extend_from_slice(e.entering.as_bytes());
                w.extend_from_slice(&e.entrant_key.0);
                w.extend_from_slice(&e.fin_height.to_le_bytes());
                w.extend_from_slice(&e.fin_round.to_le_bytes());
            }
        }
        Ok(w)
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::blocks::merkle::inclusion_proof;
    use heartwood_crypto::blocks::{BlockHeader, BlockWitness, genesis_economics_hash, header_id};
    use heartwood_primitives::mldsa::MlDsaSeed;
    use heartwood_primitives::{
        AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningMessage, SigningTag, sign,
    };
    use zeroize::Zeroizing;

    use super::*;

    const CHAIN: ChainIdentity = ChainIdentity {
        chain_id: 27_668,
        genesis_hash: [7; 32],
        hrp: Hrp::Tice,
    };

    fn seed(n: u8) -> MlDsaSeed {
        MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
    }

    fn account(n: u8) -> Address {
        Address::from_bytes([n; 32])
    }

    /// A header of version 1 at `height` by the validator `producer`, signed by its key: plain
    /// values, the production encoder and the production signer.
    fn entry(height: u32, producer: u8, events: Vec<Event>) -> Entry {
        let header = BlockHeader {
            version: HEADER_VERSION_1,
            timestamp: height.saturating_mul(8),
            height,
            previous_block: [0x11; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0x44; 32],
            witness_root: [0x22; 32],
            economics_hash: genesis_economics_hash(),
            producer: [producer; 32],
            max_height_previously_forged: height.saturating_sub(1),
            max_height_prevoted: height.saturating_sub(1),
            validator_set_hash: [0x33; 32],
        };
        let id = header_id(&header).expect("version 1");
        let message = SigningMessage::new(
            SigningTag::Block,
            &CHAIN,
            SigningContext::Chain,
            id.as_bytes(),
        );
        let signature = sign(&AnySecretKey::MlDsa65(seed(producer)), &message).expect("signs");
        Entry {
            header: SignedHeader::new(&header, &BlockWitness::Signature(signature))
                .expect("a signed header"),
            events,
        }
    }

    /// A proof value of three signed headers in two segments, with no event: no header carries a
    /// change its block did not record.
    fn proof(keys: Vec<AnyPublicKey>) -> Proof {
        Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: 1,
            trusted_id: BlockId::from_bytes([5; 32]),
            target_height: 3,
            target_id: BlockId::from_bytes([6; 32]),
            keys,
            segments: vec![
                vec![entry(2, 1, vec![]), entry(3, 2, vec![])],
                vec![entry(9, 3, vec![])],
            ],
        }
    }

    #[test]
    fn a_proof_round_trips() {
        let mut keys: Vec<AnyPublicKey> = (1..=3).map(|n| seed(n).public_key()).collect();
        keys.sort_by_key(AnyPublicKey::key_id);
        let p = proof(keys);
        let bytes = p.encode().expect("within the limits");
        assert_eq!(Proof::decode(&bytes), Ok(p.clone()));
        // the fixed part, a `c` per segment, the entries with their event counts, the keys
        let fixed = 1 + 8 + 32 + 4 + 32 + 4 + 32 + 2 + 1;
        let entries = 3 * (HEADER_V1_LEN + BLOCK_WITNESS_LEN + 1);
        assert_eq!(bytes.len(), fixed + 2 * 2 + entries + 3 * (1 + 1_952));
    }

    #[test]
    fn the_encoder_sorts_the_dictionary_and_drops_nothing() {
        let mut keys: Vec<AnyPublicKey> = (1..=3).map(|n| seed(n).public_key()).collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.key_id()));
        let decoded = Proof::decode(&proof(keys.clone()).encode().expect("within the limits"))
            .expect("decodes");
        keys.reverse();
        assert_eq!(decoded.keys, keys);
    }

    /// A proof value of `keys` keys and `segments` segments of `headers` copies of one legal entry
    /// each; the encoder judges its counts only.
    fn counted(keys: usize, segments: usize, headers: usize) -> Proof {
        let mut p = proof(Vec::new());
        p.keys = (0..keys)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..2].copy_from_slice(&u16::try_from(i).expect("small").to_le_bytes());
                MlDsaSeed::from_bytes(Zeroizing::new(bytes)).public_key()
            })
            .collect();
        let one = entry(2, 1, vec![]);
        p.segments = vec![vec![one; headers]; segments];
        p
    }

    #[test]
    fn the_encoder_refuses_a_count_above_its_limit() {
        let limit = Err(RefusalCode::ProofLimit);
        let encoded = |p: Proof| p.encode().map(|_| ()).map_err(|e| e.code);
        for (what, at, above) in [
            ("keys", counted(MAX_KEYS, 1, 1), counted(MAX_KEYS + 1, 1, 1)),
            (
                "segments",
                counted(0, MAX_SEGMENTS, 1),
                counted(0, MAX_SEGMENTS + 1, 1),
            ),
            (
                "headers",
                counted(0, 1, MAX_HEADERS),
                counted(0, 1, MAX_HEADERS + 1),
            ),
            (
                "headers of two segments",
                counted(0, 2, MAX_HEADERS / 2),
                counted(0, 2, MAX_HEADERS / 2 + 1),
            ),
        ] {
            assert_eq!(encoded(at), Ok(()), "{what} at the limit");
            assert_eq!(encoded(above), limit, "{what} above the limit");
        }
        // every count within its limit, the bytes above 4 MiB
        assert_eq!(
            encoded(counted(MAX_KEYS, 1, MAX_HEADERS)),
            limit,
            "the bytes"
        );
    }

    fn point() -> TrustedPoint {
        let mut seats: Vec<TrustedSeat> = (1..=5)
            .map(|n| TrustedSeat {
                account: account(n),
                consensus_key: seed(n).public_key().key_id(),
                record: match n {
                    1 => Record::Unrecorded,
                    2 => Record::KeyAndSecond(KeyId([2; 32]), KeyId([3; 32])),
                    3 => Record::Multisig {
                        threshold: 2,
                        members: vec![KeyId([4; 32]), KeyId([5; 32]), KeyId([6; 32])],
                    },
                    _ => Record::Key(KeyId([n; 32])),
                },
            })
            .collect();
        seats.sort_by_key(|s| s.account);
        let mut p = TrustedPoint {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            height: 40,
            round: 8,
            block_id: BlockId::from_bytes([8; 32]),
            set_hash: [0; 32],
            sequence: 3,
            records_from: 1,
            seats,
            pending: vec![PendingKey {
                effect_round: 9,
                account: account(4),
                key: KeyId([0x40; 32]),
            }],
            election: Some(PendingElection {
                height: 36,
                leaving: account(5),
                entering: account(7),
                entrant_key: KeyId([0x70; 32]),
                fin_height: 39,
                fin_round: 8,
            }),
        };
        p.set_hash = p.table_hash();
        p
    }

    #[test]
    fn a_trusted_point_round_trips() {
        let p = point();
        let bytes = p.encode().expect("a valid point");
        assert_eq!(TrustedPoint::decode(&bytes, 5), Ok(p.clone()));
        assert_eq!(
            TrustedPoint::decode(&bytes, 4).map_err(|e| e.code),
            Err(RefusalCode::TrustShape),
            "five seats where the network has four"
        );
        let no_election = TrustedPoint {
            election: None,
            pending: vec![],
            ..p
        };
        // 53 single-key seats give 5,265 bytes; five of these records give their own sizes
        assert_eq!(
            no_election.encode().map(|b| b.len()),
            Ok(121 + 1 + 5 * 64 + (1 + 65 + 3 + 96 + 33 + 33) + 1 + 1)
        );
    }

    #[test]
    fn a_point_whose_values_break_its_rules_is_trust_shape() {
        let shape = |p: &TrustedPoint| {
            p.encode()
                .and_then(|b| TrustedPoint::decode(&b, 53))
                .map_err(|e| e.code)
        };
        let good = point();
        let mut p = good.clone();
        p.records_from = 41;
        assert_eq!(
            shape(&p),
            Err(RefusalCode::TrustShape),
            "records_from above the height"
        );
        let mut p = good.clone();
        p.sequence = 4;
        assert_eq!(
            shape(&p),
            Err(RefusalCode::TrustShape),
            "a hash of another sequence"
        );
        let mut p = good.clone();
        p.pending[0].account = account(9);
        assert_eq!(
            shape(&p),
            Err(RefusalCode::TrustShape),
            "a pending key of no seat"
        );
        let mut p = good.clone();
        if let Some(e) = p.election.as_mut() {
            e.fin_height = 35;
        }
        assert_eq!(
            shape(&p),
            Err(RefusalCode::TrustShape),
            "final below its height"
        );
        let mut p = good.clone();
        if let Some(e) = p.election.as_mut() {
            e.entering = account(1);
        }
        assert_eq!(shape(&p), Err(RefusalCode::TrustShape), "a seated entrant");
        let mut p = good;
        p.seats.reverse();
        assert_eq!(
            shape(&p),
            Err(RefusalCode::TrustShape),
            "seats out of order"
        );
    }

    #[test]
    fn an_unbound_record_round_trips_and_a_form_above_it_is_trust_shape() {
        let mut p = point();
        p.seats[0].record = Record::Unbound;
        let bytes = p.encode().expect("a valid point");
        assert_eq!(TrustedPoint::decode(&bytes, 5), Ok(p.clone()));
        // the unbound form is one byte: the first seat's record starts after the fixed fields
        let at = 1 + 8 + 32 + 4 + 4 + 32 + 32 + 4 + 4 + 1 + 64;
        assert_eq!(bytes.get(at), Some(&4));
        let mut next = bytes.clone();
        if let Some(b) = next.get_mut(at) {
            *b = 5;
        }
        assert_eq!(
            TrustedPoint::decode(&next, 5).map_err(|e| e.code),
            Err(RefusalCode::TrustShape),
            "a record form the codec does not know"
        );
    }

    #[test]
    fn the_block_order_of_two_paths() {
        let items: Vec<[u8; 1]> = (0..7u8).map(|i| [i]).collect();
        let paths: Vec<Vec<ProofStep>> = (0..items.len())
            .map(|i| inclusion_proof(&items, i).expect("in range"))
            .collect();
        for (i, a) in paths.iter().enumerate() {
            for (j, b) in paths.iter().enumerate() {
                let want = if i == j { None } else { Some(i.cmp(&j)) };
                assert_eq!(block_order(a, b), want, "positions {i} and {j}");
            }
        }
    }
}
