//! The trusted point of a genesis block (docs/finality.md section 15), derived from the block's
//! bytes alone: the caller pins the genesis hash, which is the block's id, and the header binds the
//! body by its payload and witness roots.
//!
//! The seats are the senders of the block's `VALIDATOR_REGISTER` transactions (genesis.md: exactly
//! `activeValidators` of them, every one seated at genesis), each with the consensus key of its body.
//! Each seat's record is its account's authentication state after the block, from all four groups:
//! the key its nonce-1 transaction carries (in whichever group that transaction is), or the members of
//! a `MULTISIG_REGISTER` that converted it. A second key cannot be registered at genesis.

use std::collections::BTreeMap;

use heartwood_crypto::blocks::{
    BodyEntry, GENESIS_HEIGHT, HEADER_VERSION_1, decode_genesis_block, summarise_body,
};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::{Address, AnyPublicKey, ChainIdentity, KeyId};

use super::verify::ProofParams;
use super::{Record, Refusal, RefusalCode, TrustedPoint, TrustedSeat};

const SHAPE: Refusal = Refusal::of(RefusalCode::TrustShape);

impl TrustedPoint {
    /// The trusted point of the genesis block whose bytes are `genesis_block`, on the chain `chain`
    /// the caller pins: height 1, the round of its slot 0, set sequence 0, `records_from` 1, nothing
    /// pending. `binding` when the block's id is not `chain`'s genesis hash; `trust_shape` when the
    /// bytes are not a genesis block whose header binds its body, or its registrations do not make a
    /// point of at most the parameters' seats.
    pub fn genesis(
        genesis_block: &[u8],
        chain: &ChainIdentity,
        params: &ProofParams,
    ) -> Result<TrustedPoint, Refusal> {
        let block = decode_genesis_block(genesis_block, |version, _| version == HEADER_VERSION_1)
            .map_err(|_| SHAPE)?;
        if *block.id.as_bytes() != chain.genesis_hash {
            return Err(RefusalCode::Binding.into());
        }
        let header = &block.header;
        if header.height != GENESIS_HEIGHT {
            return Err(SHAPE);
        }
        // Every decode error is the one shape code, so the switches of the height-1 entry would
        // change no answer: a block with a group-3 body is refused here either way, and the
        // binding to the chain's genesis hash was checked above.
        let rules = TxRules::default().for_genesis();
        let transactions = block
            .transactions
            .iter()
            .map(|bytes| Transaction::<Operation>::decode(bytes, &rules))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| SHAPE)?;
        let entries: Vec<BodyEntry<'_>> = transactions
            .iter()
            .map(|tx| BodyEntry {
                id: tx.id().0,
                transaction: tx.bytes(),
                witness: tx.witness_bytes(),
            })
            .collect();
        let body = summarise_body(&entries).map_err(|_| SHAPE)?;
        if (body.payload_root, body.witness_root, body.count)
            != (
                header.payload_root,
                header.witness_root,
                header.number_of_transactions,
            )
        {
            return Err(SHAPE);
        }
        let mut records: BTreeMap<Address, Record> = BTreeMap::new();
        let mut seats: Vec<(Address, KeyId)> = Vec::new();
        for tx in &transactions {
            let sender = Address::from_bytes(tx.unsigned().sender);
            if let Some(key) = tx.carried_key() {
                records.insert(sender, Record::Key(key.key_id()));
            }
            match &tx.unsigned().operation {
                Operation::MultisigRegister(m) => {
                    records.insert(
                        sender,
                        Record::Multisig {
                            threshold: m.threshold,
                            members: m.members.iter().map(AnyPublicKey::key_id).collect(),
                        },
                    );
                }
                Operation::ValidatorRegister(v) => seats.push((sender, v.consensus.key.key_id())),
                _ => {}
            }
        }
        if seats.len() > usize::from(params.finality.seats) {
            return Err(SHAPE);
        }
        seats.sort_by_key(|(account, _)| *account);
        let mut point = TrustedPoint {
            chain_id: chain.chain_id,
            genesis_hash: chain.genesis_hash,
            height: GENESIS_HEIGHT,
            round: params.round_of(header.timestamp),
            block_id: block.id,
            set_hash: [0; 32],
            sequence: 0,
            records_from: GENESIS_HEIGHT,
            seats: seats
                .into_iter()
                .map(|(account, consensus_key)| TrustedSeat {
                    account,
                    consensus_key,
                    record: records.remove(&account).unwrap_or(Record::Unrecorded),
                })
                .collect(),
            pending: Vec::new(),
            election: None,
        };
        point.set_hash = point.table_hash();
        // every rule of a trusted point: one seat at least, no account twice
        TrustedPoint::decode(&point.encode()?, params.finality.seats)
    }
}
