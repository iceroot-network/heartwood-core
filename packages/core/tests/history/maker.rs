//! The first account key a validator used can be buried inside somebody else's
//! swap. Replay that offer before judging a retained rotation and registration.
use std::collections::BTreeMap;

use heartwood_crypto::assets::{SwapOffer, native_asset_id};
use heartwood_crypto::transactions::types::{ResignKind, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, public_key_of};
use heartwood_primitives::{Address, AssetId, KeyRole};
use heartwood_state::key_index::{Membership, MembershipRole};
use heartwood_state::{Refusal, State};

use crate::codec::{Tx, simulate};
use crate::common::{Actor, CHAIN_ID, LATE, Net, actor, lifted};
use crate::{Stage, push, stage};
use crate::{asset_cases, decode};

const CURSOR: u32 = 9;
const MARGIN: u32 = 300;

struct Chain<'a> {
    net: &'a Net,
    state: State,
    last: BTreeMap<Address, u32>,
    history: Vec<Vec<u8>>,
}

impl Chain<'_> {
    fn forge(&self, rows: &[Tx]) -> Vec<u8> {
        lifted::forge_with(
            self.net,
            &self.state,
            (self.state.height(), None),
            &self.last,
            rows,
        )
    }

    fn add(&mut self, rows: &[Tx]) {
        let full = self.forge(rows);
        self.net
            .process(&mut self.state, full.clone(), LATE)
            .unwrap();
        let block = decode(&full);
        let h = block.header.height;
        self.last
            .insert(Address::from_bytes(block.header.producer), h);

        let bytes = if h <= CURSOR {
            simulate(&block, &self.net.tx_rules)
        } else {
            full
        };
        self.history.push(bytes);
    }

    // Each refusal has a fresh producer signature over matching roots. Compare
    // the actual failure with the full processor's on precisely the same bytes.
    fn refuse(&self, tx: Tx, reason: Refusal) {
        self.refuse_after(&[], &tx, reason)
    }

    fn refuse_after(&self, prefix: &[Vec<u8>], tx: &Tx, reason: Refusal) {
        let full = self.forge(std::slice::from_ref(tx));
        let mut state = self.state.clone_without_journal();
        let error = self
            .net
            .process(&mut state, full.clone(), LATE)
            .err()
            .unwrap();
        assert_eq!(error.code(), Some(reason.code()));
        let block = decode(&full);
        let mut verifier = stage(self.net);
        let mut prior = Vec::new();
        for row in prefix.iter().chain(&self.history) {
            push(&mut verifier, self.net, &prior, row, true).unwrap();
            prior.push(row.clone());
        }
        let mixed = simulate(&block, &self.net.tx_rules);
        let error = push(&mut verifier, self.net, &prior, &mixed, true).unwrap_err();
        assert!(
            error.contains(&reason.to_string()),
            "{error} expected {reason}"
        );
    }

    fn swap(&self, nonce: u64, signer: &Actor, carry: Option<&Actor>) -> Tx {
        let [issuer, taker, maker] = self.net.others.as_slice() else {
            unreachable!()
        };
        let asset = native_asset_id(CHAIN_ID, &self.net.pinned.genesis_hash, &issuer.address, 1);
        let offer = SwapOffer::new(
            maker.address,
            AssetId::ROOT,
            1_000_000_000_000_000_000,
            asset,
            3,
            64,
            nonce,
        )
        .unwrap();
        self.net.signed(&self.state, taker, &|b| {
            let mut witness = b
                .sign_offer(
                    &offer,
                    &[MemberKey {
                        member: 0,
                        secret: &signer.secret,
                    }],
                    false,
                )
                .unwrap();
            witness[0].public_key = carry.map(|key| public_key_of(&key.secret));
            b.swap(offer, witness).unwrap()
        })
    }

    fn register(&self, sender: &Actor, consensus: &Actor, node: &Actor) -> Tx {
        self.net.signed(&self.state, sender, &|b| {
            b.validator_register(
                Some("ottermaker"),
                b.prove(KeyRole::Consensus, &consensus.secret).unwrap(),
                b.prove(KeyRole::Node, &node.secret).unwrap(),
            )
            .unwrap()
        })
    }

    fn sync(self) -> Stage {
        let mut verifier = stage(self.net);
        for (i, row) in self.history.iter().enumerate() {
            push(
                &mut verifier,
                self.net,
                &self.history[..i],
                row,
                decode(row).header.height <= CURSOR,
            )
            .unwrap();
        }
        assert!(verifier.covered() >= CURSOR);
        assert_eq!(verifier.state(), &self.state);
        verifier
    }
}

fn exercise(payment_first: bool) {
    let net = asset_cases::network();
    let [issuer, taker, maker] = net.others.as_slice() else {
        unreachable!()
    };
    let rotated = Actor {
        address: maker.address,
        ..actor()
    };
    let mut chain = Chain {
        net: &net,
        state: net.genesis_state(),
        last: BTreeMap::new(),
        history: vec![],
    };
    chain.add(&[net.signed(&chain.state, issuer, &|b| {
        b.asset_create("Replay", "RPL", 0, 1000, None, &[(taker.address, 50)])
            .unwrap()
    })]);
    if payment_first {
        chain.add(&[net.transfer(&chain.state, 2, taker.address, 1)]);
    } else {
        chain.add(&[]);
    }

    let nonce = u64::from(payment_first);
    let carried = (!payment_first).then_some(maker);
    chain.refuse(
        chain.swap(nonce, maker, payment_first.then_some(maker)),
        Refusal::OfferKeyMismatch,
    );
    chain.refuse(
        chain.swap(nonce, &rotated, Some(&rotated)),
        Refusal::OfferKeyMismatch,
    );
    chain.refuse(
        chain.swap(nonce, &rotated, carried),
        Refusal::OfferInvalidSignature,
    );
    // Make a linked alternative without this swap. Its next block will contain
    // the exact same signed rotation. No height or header link is missing.
    let mut omitted = Chain {
        net: &net,
        state: chain.state.clone_without_journal(),
        last: chain.last.clone(),
        history: vec![],
    };
    omitted.add(&[]);
    let prefix = chain.history.len();
    chain.add(&[chain.swap(nonce, maker, carried)]);

    // A taker-only index would miss the maker's account membership here.
    let node = actor();
    chain.refuse(chain.register(maker, maker, &node), Refusal::KeyInUse);
    let rotate = |sender: &Actor, role| {
        net.signed(&chain.state, sender, &|b| {
            b.key_rotate(
                RotateTarget::Account,
                b.prove(role, &rotated.secret).unwrap(),
            )
            .unwrap()
        })
    };
    chain.refuse(rotate(&rotated, KeyRole::Account), Refusal::BadSignature);
    chain.refuse(rotate(maker, KeyRole::Node), Refusal::BadProof);
    let rotation = rotate(maker, KeyRole::Account);
    omitted.refuse_after(&chain.history[..prefix], &rotation, Refusal::BadNonce);
    chain.add(&[rotation]);

    let consensus = actor();
    chain.refuse(
        chain.register(maker, &consensus, &node),
        Refusal::BadSignature,
    );
    chain.add(&[chain.register(&rotated, &consensus, &node)]);
    // Leave the four-seat fixture's schedule unchanged at the next opener.
    chain.add(&[net.signed(&chain.state, &rotated, &|b| {
        b.validator_resign(ResignKind::Temporary).unwrap()
    })]);
    chain.refuse(
        chain.swap(nonce, maker, carried),
        Refusal::OfferNonceMismatch,
    );
    chain.refuse(
        chain.swap(nonce + 4, maker, None),
        Refusal::OfferInvalidSignature,
    );
    chain.add(&[chain.swap(nonce + 4, &rotated, None)]);
    chain.add(&[]);
    chain.add(&[chain.swap(nonce + 5, &rotated, None)]);
    while chain.state.finalized_height().unwrap() < CURSOR + MARGIN {
        assert!(chain.state.height() < 400);
        chain.add(&[]);
    }
    let received = chain.sync();
    let ledger = received.state().ledger();
    let account = ledger.account(&maker.address).unwrap();
    let key = public_key_of(&rotated.secret);
    assert_eq!(account.nonce(), nonce + 6);
    assert_eq!(account.auth().account_key(), Some(&key));
    assert!(
        ledger
            .key_index()
            .memberships(&key.key_id())
            .unwrap()
            .contains(&Membership::new(MembershipRole::Account, maker.address))
    );
    assert_eq!(
        ledger
            .validators()
            .get(&maker.address)
            .unwrap()
            .keys
            .consensus
            .key,
        public_key_of(&consensus.secret)
    );
}

#[test]
fn maker_first_bound_by_takers_offer() {
    exercise(false);
}

#[test]
fn maker_first_bound_by_sealed_payment() {
    exercise(true);
}
