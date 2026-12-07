//! The pool's answers to the types the asset release adds, from the entry's height up to the effective block (the
//! first block, at or above the entry's height, that opens a round: `docs/spec/assets.md` section 7), on a chain
//! that crosses an activation.
//!
//! In that window the block processor refuses a transaction of such a type with `reserved_type`, because the values
//! it reads for the block are those of the round the block is in, and the entry is not in force there. The previous
//! release has no such type and refuses it with the same code at its decoder. This release's pool must answer as
//! its processor does: its pool context reads the same round-aware values (`heartwood_blockchain::next_params`), so
//! the answer is `reserved_type` too, one code on both releases.
//!
//! Here, for each chain: one transaction of every kind the entry's switches take, made by the production builders
//! under the entry's rules and signed honestly by a derived test key (nothing is altered after signing); this
//! release's pool is asked through the node's own admission ([`heartwood_blockchain::post_to_pool`]) with the
//! replayed state at the tip of each height of the window and the clock at the start of that height's slot; the
//! previous release's pool is asked by its own binary (`ac-n1-pool answers`, `overlay/ac_n1_pool.rs`) about the same
//! bytes. The chains' judge ([`crate::ac_nminus1::judge_chains`]) holds the two answers equal and refusals.

use std::path::Path;

use heartwood_blockchain::{ChainRules, post_to_pool};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{EscrowId, SwapOffer};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, AssetId, SigningScope};
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::pool_query::tx_rules;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::n1::Res;

/// One transaction of a kind the entry takes: its kind's name and its wire bytes.
pub type Kind = (&'static str, Vec<u8>);

/// What this release's pool answered to the kinds with the tip at a height: the height of the block after the tip
/// and one verdict per kind, in the order of the kinds.
pub type Window = Vec<(u32, Vec<String>)>;

/// The rules of the chain as the node's pool context reads them: its milestones (with the entry) and its signing
/// scope. The admission reads the values of the next block through the milestones and the state, not these contexts'
/// params.
pub struct PoolRules<'a> {
    /// The chain's milestones, the entry included.
    pub milestones: &'a Milestones,
    /// The chain's signing scope.
    pub scope: &'a SigningScope,
}

impl PoolRules<'_> {
    fn context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: self.scope,
            policy: &crate::ac_n1_replay::POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

impl ChainRules for PoolRules<'_> {
    fn milestones(&self) -> &Milestones {
        self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.context(1)
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.context(height)
    }
}

/// The key of the sender of the transactions, the same on every run.
fn secret(label: &str) -> AnySecretKey {
    let mut hasher = Sha256::new();
    hasher.update(b"heartwood ac n1 window/");
    hasher.update(label.as_bytes());
    let bytes: [u8; 32] = hasher.finalize().into();
    AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(bytes)))
}

/// One transaction of each kind that the switches of the entry's values take: the seven operations of the asset
/// switch, the two of the time-lock switch, the three of the hash-lock switch and the swap. They are legal in form
/// and name an asset and escrows that do not exist: the answer measured is the decoder's, which comes before any
/// judgement of a state.
pub fn new_types(milestones: &Milestones, scope: &SigningScope) -> Res<Vec<Kind>> {
    let rules = tx_rules(milestones.at(u32::MAX));
    let seedbed = rules.seedbed;
    let (sender, maker) = (secret("sender"), secret("maker"));
    let sender_address = Address::from_public_key(&public_key_of(&sender));
    let maker_address = Address::from_public_key(&public_key_of(&maker));
    let builder = Builder::new(sender_address, 1, Amount::new(0), scope, &rules);
    let maker_builder = Builder::new(maker_address, 1, Amount::new(0), scope, &rules);
    let keys = [MemberKey {
        member: 0,
        secret: &sender,
    }];
    let asset = AssetId::from_bytes([0x55; 32]);
    let escrow = EscrowId::from_bytes([0x66; 32]);
    let mut made: Vec<(&'static str, Result<_, _>)> = Vec::new();
    if seedbed.assets {
        made.push((
            "asset_create",
            builder.asset_create("Test asset", "TST", 6, 1_000_000, None, &[]),
        ));
        made.push((
            "asset_metadata_update",
            builder.asset_metadata_update(asset, None),
        ));
        made.push((
            "authority_propose",
            builder.authority_propose(asset, maker_address),
        ));
        made.push(("authority_accept", builder.authority_accept(asset)));
        made.push(("authority_cancel", builder.authority_cancel(asset)));
        made.push(("authority_renounce", builder.authority_renounce(asset)));
        made.push(("asset_exit", builder.asset_exit(asset, 5)));
    }
    if seedbed.time_locks
        && let Some(bounds) = rules.time_locks
    {
        made.push((
            "time_lock_transfer",
            builder.time_lock_transfer(asset, &[(maker_address, 1_000_000, bounds.last_slot / 2)]),
        ));
        made.push(("time_lock_claim", builder.time_lock_claim(asset, &[escrow])));
    }
    if seedbed.htlc {
        made.push((
            "htlc_lock",
            builder.htlc_lock(asset, maker_address, 1_000_000, [7; 32], 100_000),
        ));
        made.push(("htlc_claim", builder.htlc_claim(asset, escrow, [9; 32])));
        made.push(("htlc_refund", builder.htlc_refund(asset, escrow)));
    }
    if seedbed.swaps {
        let offer = SwapOffer::new(maker_address, asset, 10, AssetId::ROOT, 10, 100_000, 1)
            .map_err(|e| format!("the offer: {e:?}"))?;
        let witness = maker_builder
            .sign_offer(
                &offer,
                &[MemberKey {
                    member: 0,
                    secret: &maker,
                }],
                true,
            )
            .map_err(|e| format!("the maker's witness: {e}"))?;
        made.push(("swap", builder.swap(offer, witness)));
    }
    made.into_iter()
        .map(|(kind, unsigned)| {
            let unsigned = unsigned.map_err(|e| format!("{kind}: {e}"))?;
            let signed = builder
                .sign(&unsigned, &keys)
                .map_err(|e| format!("{kind}: {e}"))?;
            Ok((kind, signed.bytes().to_vec()))
        })
        .collect()
}

/// The verdict of this release's pool on each of `txs` with the tip at `state` and the clock at `now` seconds: the
/// node's admission for the block after the tip, one transaction at a time into a pool that stays empty (every
/// answer in the window is a refusal).
pub fn this_release(
    rules: &PoolRules<'_>,
    state: &mut State,
    pool: &mut Pool,
    now: u32,
    txs: &[Kind],
) -> Res<Vec<String>> {
    txs.iter()
        .map(|(kind, bytes)| {
            let posted = post_to_pool(
                rules,
                state,
                pool,
                now,
                &[Entry {
                    bytes: bytes.clone(),
                }],
            )
            .map_err(|e| format!("{kind}: {e:?}"))?
            .map_err(|e| format!("{kind}: {e:?}"))?;
            Ok(posted.refused.first().map_or_else(
                || "ok".to_owned(),
                |refused| refused.refusal.reason.to_owned(),
            ))
        })
        .collect()
}

/// A pool of this release in a directory of its own under `work`, empty.
pub fn open_pool(work: &Path, name: &str) -> Res<Pool> {
    let dir = work.join("pool-window").join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Pool::open(Options::defaults(&dir, 2), None).map_err(|e| format!("the pool: {e:?}"))
}

/// The hex of the bytes of `txs`, one line each: the file the previous release's probe reads.
pub fn hex_lines(txs: &[Kind]) -> String {
    let mut out = String::new();
    for (_, bytes) in txs {
        out.push_str(&heartwood_primitives::hex::encode(bytes));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::{ChainIdentity, Hrp, SigningContext};

    fn scope() -> SigningScope {
        SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [0x5c; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        }
    }

    fn milestones(more: &str) -> Milestones {
        let text = format!(
            r#"{{"milestones": [{{"height": 1, "activeValidators": 1, "blockTime": 8,
            "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
            "block.maxTransactions": 150, "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
            "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
            "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
            "dynamicFees.addonBytes": {{"transfer": 85}}, "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true}}{more}]}}"#
        );
        Milestones::load_seedbed(&text, Hrp::Tice, 27_668).expect("milestones")
    }

    const ALL: &str = r#", {"height": 5, "seedbed.assets": true, "seedbed.timeLocks": true,
        "seedbed.htlc": true, "seedbed.swaps": true, "timeLocks.maxEntries": 256,
        "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10,
        "dynamicFees.addonBytes": {"transfer": 85, "assetCreate": 2400000, "assetMetadataUpdate": 32000,
        "authorityPropose": 32000, "authorityAccept": 32000, "authorityCancel": 32000,
        "authorityRenounce": 32000, "assetExit": 0, "timeLockTransfer": 32000, "timeLockClaim": 0,
        "htlcLock": 32000, "htlcClaim": 0, "htlcRefund": 0, "swap": 0}}"#;

    #[test]
    fn the_kinds_are_the_thirteen_operations_when_every_switch_is_on_and_each_is_reserved_without_its_switch()
     {
        let with = milestones(ALL);
        let kinds = new_types(&with, &scope()).expect("the kinds");
        let names: Vec<&str> = kinds.iter().map(|(name, _)| *name).collect();
        assert_eq!(names.len(), 13, "{names:?}");
        // Under the values before the entry every one is reserved; under the entry's, none is.
        let before = tx_rules(with.at(4));
        let after = tx_rules(with.at(5));
        for (name, bytes) in &kinds {
            let read = |rules| {
                heartwood_crypto::transactions::Transaction::<
                    heartwood_crypto::transactions::types::Operation,
                >::decode(bytes, rules)
            };
            assert_eq!(
                read(&before).map(|_| ()).unwrap_err().code(),
                "reserved_type",
                "{name}"
            );
            assert!(read(&after).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_milestone_that_turns_on_the_asset_switch_alone_takes_seven_kinds() {
        let one = milestones(
            r#", {"height": 5, "seedbed.assets": true, "dynamicFees.addonBytes": {"transfer": 85,
            "assetCreate": 2400000, "assetMetadataUpdate": 32000, "authorityPropose": 32000,
            "authorityAccept": 32000, "authorityCancel": 32000, "authorityRenounce": 32000,
            "assetExit": 0}}"#,
        );
        let kinds = new_types(&one, &scope()).expect("the kinds");
        assert_eq!(kinds.len(), 7);
    }

    #[test]
    fn the_previous_release_s_side_of_the_window_is_reserved_for_every_kind() {
        // The probe's pool, which both releases run (this one here), answers the decoder's refusal of a
        // type its first entry does not take.
        let with = milestones(ALL);
        let kinds = new_types(&with, &scope()).expect("the kinds");
        let txs: Vec<Vec<u8>> = kinds.iter().map(|(_, bytes)| bytes.clone()).collect();
        let dir = crate::scratch::ScratchDir::new("ac-n1-window").expect("a directory");
        let answers = crate::ac_n1_pool::answers(dir.path(), &txs).expect("answers");
        assert_eq!(answers.len(), 13);
        assert!(answers.iter().all(|a| a == "reserved_type"), "{answers:?}");
        assert_eq!(
            hex_lines(&kinds).lines().count(),
            13,
            "one line per transaction"
        );
    }
}
