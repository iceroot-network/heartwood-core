//! All thirteen Seedbed kinds on the four-seat signed slot fixture, including a
//! maker whose first key enters inside the offer carried by a swap.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{
    EscrowId, MetadataRef, MetadataUri, SwapOffer, hash_lock, native_asset_id,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, TransactionId, UnsignedTransaction};
use heartwood_primitives::{Address, Amount, AssetId, Hrp};
use heartwood_state::State;

use crate::codec::Tx;
use crate::common::{Actor, BURN_MINIMUM, CHAIN_ID, LATE, Net, SECONDARY, TIERS, lifted};

pub(super) fn network() -> Net {
    let file = format!(
        r#"{{"milestones":[{{"height":1, "activeValidators":{}, "blockTime":{},
        "block.headerVersions":[1], "transaction.formats":[1], "feeBasisPoints":9000,
        "block.maxTransactions":150, "block.maxPayload":4194304, "block.maxTransactionBytes":32768,
        "validator.revokeDelay":5, "names.listVersion":1, "burn.minimumAmount":"{BURN_MINIMUM}",
        "dynamicFees.minFee":"31250000000000", "dynamicFees.witnessAllowance":{{"ml-dsa-65":3000}},
        "dynamicFees.addonBytes":{{"transfer":85, "assetCreate":2400000, "assetMetadataUpdate":32000,
        "authorityPropose":32000, "authorityAccept":32000, "authorityCancel":32000, "authorityRenounce":32000,
        "assetExit":0, "timeLockTransfer":32000, "timeLockClaim":0, "htlcLock":32000, "htlcClaim":0,
        "htlcRefund":0, "swap":0}},
        "seedbed.assets":true, "seedbed.timeLocks":true, "seedbed.htlc":true, "seedbed.swaps":true,
        "timeLocks.maxEntries":256, "timeLocks.minEntryWholeUnits":1, "htlc.minLockBlocks":10,
        "reward.tiers":["{}","{}","{}","{}","{}"], "reward.secondary":"{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints":500,
        "finality.roundsBySlot":true, "finality.fieldsFrom":true, "finality.rulesFrom":true,
        "donations":[{{"address":"{}", "basisPoints":500}}]}}]}}"#,
        lifted::SEATS,
        lifted::BLOCK_TIME,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    );
    let rules = Milestones::load_seedbed(&file, Hrp::Tice, CHAIN_ID).unwrap();
    Net::with_milestones(u8::try_from(lifted::SEATS).unwrap(), 3, rules)
}

struct Fixture<'a> {
    net: &'a Net,
    state: State,
    last: BTreeMap<Address, u32>,
    kinds: BTreeSet<(u32, u16)>,
    blocks: Vec<Vec<u8>>,
}

impl Fixture<'_> {
    fn next(&mut self, rows: &[Tx]) {
        let slot = self.state.height();
        let bytes = lifted::forge_with(self.net, &self.state, (slot, None), &self.last, rows);
        let result = self
            .net
            .process(&mut self.state, bytes.clone(), LATE)
            .unwrap_or_else(|e| panic!("asset block slot={slot}: {e}"));
        self.last.insert(
            Address::from_bytes(result.block.block.producer),
            self.state.height(),
        );
        self.blocks.push(bytes);
    }

    fn send(
        &mut self,
        actor: &Actor,
        build: impl Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> TransactionId {
        let tx = self.net.signed(&self.state, actor, &build);
        self.kinds.insert(tx.unsigned().operation.type_pair());
        self.next(std::slice::from_ref(&tx));
        tx.id()
    }
}

fn blocks(net: &Net) -> Vec<Vec<u8>> {
    let mut chain = Fixture {
        net,
        state: net.genesis_state(),
        last: BTreeMap::new(),
        kinds: BTreeSet::new(),
        blocks: vec![net.genesis.bytes.clone()],
    };
    let (issuer, holder, maker) = (&net.others[0], &net.others[1], &net.others[2]);
    let id = native_asset_id(CHAIN_ID, &net.pinned.genesis_hash, &issuer.address, 1);
    chain.send(issuer, |b| {
        b.asset_create("Replay", "RPL", 0, 1000, None, &[(holder.address, 50)])
            .unwrap()
    });
    chain.send(issuer, |b| {
        b.asset_metadata_update(
            id,
            Some(MetadataRef {
                uri: MetadataUri::parse(b"https://example.org/meta.json").unwrap(),
                content_hash: [7; 32],
            }),
        )
        .unwrap()
    });
    chain.send(issuer, |b| b.authority_propose(id, holder.address).unwrap());
    chain.send(issuer, |b| b.authority_cancel(id).unwrap());
    chain.send(issuer, |b| b.authority_propose(id, holder.address).unwrap());
    chain.send(holder, |b| b.authority_accept(id).unwrap());
    chain.send(holder, |b| b.authority_renounce(id).unwrap());

    let release = chain.state.height().checked_add(2).unwrap();
    let time = chain.send(issuer, |b| {
        b.time_lock_transfer(id, &[(holder.address, 5, release)])
            .unwrap()
    });
    let preimage = [0x42; 32];
    let expiry = 32;
    let claim = chain.send(issuer, |b| {
        b.htlc_lock(id, holder.address, 7, hash_lock(&preimage), expiry)
            .unwrap()
    });
    chain.send(holder, |b| {
        b.time_lock_claim(id, &[EscrowId::time_lock(&time, 0)])
            .unwrap()
    });
    chain.send(holder, |b| {
        b.htlc_claim(id, EscrowId::htlc(&claim), preimage).unwrap()
    });
    let refund = chain.send(issuer, |b| {
        b.htlc_lock(id, holder.address, 11, hash_lock(&[0x43; 32]), expiry)
            .unwrap()
    });

    let offer = SwapOffer::new(
        maker.address,
        AssetId::ROOT,
        1_000_000_000_000_000_000,
        id,
        3,
        expiry,
        0,
    )
    .unwrap();
    let witness = Builder::new(
        maker.address,
        1,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    )
    .sign_offer(
        &offer,
        &[MemberKey {
            member: 0,
            secret: &maker.secret,
        }],
        true,
    )
    .unwrap();
    chain.send(holder, |b| b.swap(offer, witness.clone()).unwrap());
    assert_eq!(
        chain
            .state
            .ledger()
            .account(&maker.address)
            .unwrap()
            .nonce(),
        1
    );
    chain.send(maker, |b| {
        b.transfer_asset(id, &[(holder.address, Amount::new(1))])
            .unwrap()
    });
    chain.send(maker, |b| b.burn_asset(id, Amount::new(1)).unwrap());
    chain.send(issuer, |b| {
        b.clone()
            .with_memo("exit")
            .unwrap()
            .asset_exit(id, 9)
            .unwrap()
    });

    // A refund needs the expiry finalized at the parent. Wait for the live tally.
    while chain.state.finalized_height().unwrap() < expiry {
        assert!(chain.state.height() < 100, "no finality progress");
        chain.next(&[]);
    }
    chain.send(issuer, |b| {
        b.htlc_refund(id, EscrowId::htlc(&refund)).unwrap()
    });
    let ledger = chain.state.ledger();
    assert!(ledger.escrow().unwrap().is_empty());
    for (account, expected) in [(issuer, 929), (holder, 60), (maker, 1)] {
        assert_eq!(
            ledger
                .account(&account.address)
                .unwrap()
                .balance(id)
                .units(),
            expected
        );
    }
    let counters = ledger.supply().get(&id).unwrap();
    assert_eq!(
        (
            counters.issued.units(),
            counters.burned.units(),
            counters.migrated_out.units(),
            counters.hosted.units()
        ),
        (1000, 1, 9, 990)
    );
    for kind in OperationKind::ASSETS {
        assert!(chain.kinds.contains(&(kind.group(), kind.type_id())));
    }
    // Include a finalizing suffix after the last refund.
    while chain.state.finalized_height().unwrap() < 400 {
        assert!(chain.state.height() < 500, "no finality progress");
        chain.next(&[]);
    }
    chain.blocks
}

#[test]
fn every_asset_kind_survives_both_layouts() {
    let net = network();
    let rows = blocks(&net);
    let mut full = crate::stage(&net);
    let mut projected = crate::stage(&net);
    let tail = &rows[1..];
    for (i, block) in tail.iter().enumerate() {
        let bytes = crate::codec::simulate(&crate::decode(block), &net.tx_rules);
        let lookup = |at| Ok(crate::recovery::lifted::producer_in(&net, &tail[..i], at));
        let a = full.push(&net, block, false, &lookup).unwrap().0;
        let b = projected.push(&net, &bytes, true, &lookup).unwrap().0;
        assert_eq!(a, b);
        assert_eq!(full.state(), projected.state());
        assert_eq!(full.state().newest_undo(), projected.state().newest_undo());
    }
}
