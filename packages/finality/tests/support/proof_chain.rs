//! A signed chain of four validators for the proof tests that draw their chains: headers of version 1
//! made from plain field values by the production header type and encoder and signed by the
//! production signer, consensus-key updates made by the production transaction builder and signed
//! under the account's key by the production signer, each shown with its path in the payload root,
//! and proofs written by the production encoder. Every block is a legal block; no byte of a header, a
//! transaction or a proof is changed after it is made.

#![allow(dead_code, reason = "each test file uses its own part of the support")]

use std::collections::BTreeMap;

use heartwood_crypto::blocks::merkle::{inclusion_proof, payload_root};
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, HEADER_VERSION_1, genesis_economics_hash, header_id,
    validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::signer::MemberKey;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules, address_of_key};
use heartwood_finality::Params;
use heartwood_finality::evidence::SignedHeader;
use heartwood_finality::proof::codec::{Entry, Event, Proof, TxRef};
use heartwood_finality::proof::verify::{ProofParams, Target, Verified, verify};
use heartwood_finality::proof::{Record, Refusal, TrustedPoint, TrustedSeat};
use heartwood_primitives::{
    Address, Amount, AnyPublicKey, AnySecretKey, KeyId, KeyRole, SigningContext, SigningMessage,
    SigningScope, SigningTag, sign,
};

use super::signed::{CHAIN, POLICY, key, seed};

/// The parameters of the four validators' chain.
pub const PARAMS: ProofParams = ProofParams {
    finality: Params::scaled(4),
    block_time: 8,
};

const SCOPE: SigningScope = SigningScope {
    chain: CHAIN,
    context: SigningContext::Chain,
};

pub fn timestamp(height: u32) -> u32 {
    8 * (height + 3)
}

pub fn round(height: u32) -> u32 {
    PARAMS.round_of(timestamp(height))
}

fn secret(n: u8) -> AnySecretKey {
    AnySecretKey::MlDsa65(seed(n))
}

/// The account of validator `v`: the address of its first account key, the seed `v + 100`.
pub fn account(v: u8) -> Address {
    Address::from_bytes(address_of_key(&key(v + 100)))
}

/// A signed chain of four validators above a trusted block at height 1.
pub struct Chain {
    pub point: TrustedPoint,
    pub entries: Vec<Entry>,
    /// The consensus seed each header was signed with, by height.
    pub signer: BTreeMap<u32, u8>,
    /// The keys the verifier reads to judge the transactions of a block, by height.
    pub needs: BTreeMap<u32, Vec<AnyPublicKey>>,
}

impl Chain {
    /// Heights 2 to `top`, the block at height `at` of each `(at, v, n)` carrying the update of the
    /// consensus key of the validator `v` to the seed `n`, signed by the account key of `v`. The
    /// caller keeps the updates of one validator apart by more than a round.
    pub fn with(top: u32, updates: &[(u32, u8, u8)]) -> Chain {
        let mut table: BTreeMap<Address, u8> = (1..=4).map(|n| (account(n), n)).collect();
        let order: Vec<Address> = table.keys().copied().collect();
        let hash = |t: &BTreeMap<Address, u8>| {
            let seats: Vec<(Address, KeyId)> =
                t.iter().map(|(a, n)| (*a, key(*n).key_id())).collect();
            validator_set_hash(CHAIN.chain_id, &CHAIN.genesis_hash, 0, &seats)
        };
        let point = TrustedPoint {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            height: 1,
            round: round(1),
            block_id: BlockId::from_bytes([0xb1; 32]),
            set_hash: hash(&table),
            sequence: 0,
            records_from: 1,
            seats: table
                .iter()
                .map(|(a, n)| TrustedSeat {
                    account: *a,
                    consensus_key: key(*n).key_id(),
                    record: Record::Key(key(*n + 100).key_id()),
                })
                .collect(),
            pending: vec![],
            election: None,
        };
        let mut nonces: BTreeMap<u8, u64> = (1..=4).map(|v| (v, 2)).collect();
        let rules = TxRules::default();
        let mut entries = Vec::new();
        let mut signer = BTreeMap::new();
        let mut needs: BTreeMap<u32, Vec<AnyPublicKey>> = BTreeMap::new();
        let mut prev = point.block_id;
        let mut own: BTreeMap<Address, u32> = BTreeMap::new();
        let mut pending: Vec<(u32, Address, u8)> = Vec::new();
        for height in 2..=top {
            let rnd = round(height);
            for (_, a, n) in pending.iter().filter(|(effect, _, _)| *effect <= rnd) {
                table.insert(*a, *n);
            }
            pending.retain(|(effect, _, _)| *effect > rnd);
            let producer = order[height as usize % order.len()];
            let mut txs: Vec<Transaction<Operation>> = Vec::new();
            for (_, v, n) in updates.iter().filter(|(at, _, _)| *at == height) {
                let nonce = nonces.get_mut(v).expect("a validator");
                let builder = Builder::new(account(*v), *nonce, Amount::ZERO, &SCOPE, &rules);
                *nonce += 1;
                needs.entry(height).or_default().push(key(*v + 100));
                let unsigned = builder
                    .validator_update(
                        KeyRole::Consensus,
                        builder
                            .prove(KeyRole::Consensus, &secret(*n))
                            .expect("a proof"),
                    )
                    .expect("a transaction");
                let by = secret(*v + 100);
                let signing = [MemberKey {
                    member: 0,
                    secret: &by,
                }];
                txs.push(builder.sign(&unsigned, &signing).expect("signed"));
                let last_of_round = round(height + 1) > rnd;
                pending.push((rnd + if last_of_round { 2 } else { 1 }, account(*v), *n));
            }
            let ids: Vec<[u8; 32]> = txs.iter().map(|tx| tx.id().0).collect();
            let root = if ids.is_empty() {
                [0u8; 32]
            } else {
                payload_root(&ids)
            };
            let events: Vec<Event> = txs
                .into_iter()
                .enumerate()
                .map(|(i, transaction)| {
                    Event::Rotation(TxRef {
                        path: inclusion_proof(&ids, i).expect("in range"),
                        transaction,
                    })
                })
                .collect();
            let header = BlockHeader {
                version: HEADER_VERSION_1,
                timestamp: timestamp(height),
                height,
                previous_block: *prev.as_bytes(),
                number_of_transactions: u32::try_from(events.len()).expect("small"),
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: root,
                witness_root: [0x22; 32],
                economics_hash: genesis_economics_hash(),
                producer: *producer.as_bytes(),
                max_height_previously_forged: own.get(&producer).copied().unwrap_or(0),
                max_height_prevoted: 0,
                validator_set_hash: hash(&table),
            };
            let n = table[&producer];
            let id = header_id(&header).expect("version 1");
            let message = SigningMessage::new(
                SigningTag::Block,
                &CHAIN,
                SigningContext::Chain,
                id.as_bytes(),
            );
            let signature = sign(&secret(n), &message).expect("signs");
            let header = SignedHeader::new(&header, &BlockWitness::Signature(signature))
                .expect("a signed header");
            prev = header.id();
            own.insert(producer, height);
            signer.insert(height, n);
            entries.push(Entry { header, events });
        }
        Chain {
            point,
            entries,
            signer,
            needs,
        }
    }

    pub fn top(&self) -> u32 {
        u32::try_from(self.entries.len()).expect("small") + 1
    }

    pub fn entry(&self, height: u32) -> &Entry {
        &self.entries[(height - 2) as usize]
    }

    pub fn target(&self, height: u32) -> Target {
        Target {
            height,
            id: self.entry(height).header.id(),
        }
    }

    /// The proof of `target` with one segment of the heights `from..=to`, carrying the keys its
    /// headers and events read.
    pub fn proof(&self, target: u32, from: u32, to: u32) -> Proof {
        let mut keys: Vec<AnyPublicKey> = Vec::new();
        let segment: Vec<Entry> = (from..=to).map(|h| self.entry(h).clone()).collect();
        for h in from..=to {
            keys.push(key(self.signer[&h]));
            keys.extend(self.needs.get(&h).into_iter().flatten().cloned());
        }
        keys.sort_by_key(AnyPublicKey::key_id);
        keys.dedup();
        Proof {
            chain_id: CHAIN.chain_id,
            genesis_hash: CHAIN.genesis_hash,
            trusted_height: self.point.height,
            trusted_id: self.point.block_id,
            target_height: target,
            target_id: self.entry(target).header.id(),
            keys,
            segments: vec![segment],
        }
    }

    pub fn verify(
        &self,
        point: &TrustedPoint,
        proof: &Proof,
        target: u32,
        successor: bool,
    ) -> Result<Verified, Refusal> {
        verify(
            &proof.encode().expect("within the limits"),
            point,
            &CHAIN,
            &PARAMS,
            self.target(target),
            &POLICY,
            successor,
        )
    }

    /// The finalizing height of `target` by the replay of every header from height 2.
    pub fn full_replay(&self, target: u32) -> u32 {
        self.verify(
            &self.point,
            &self.proof(target, 2, self.top()),
            target,
            false,
        )
        .expect("the whole chain verifies")
        .finalizing_height
    }
}
