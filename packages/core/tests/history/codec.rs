//! Project through the actual database codec. Verify the inverse before replay.
use heartwood_crypto::{
    blocks::{Block, encode_block},
    transactions::TxRules,
};
pub use heartwood_database::sealing::Tx;
use heartwood_database::sealing::{join, split};

pub fn simulate(block: &Block<'_>, rules: &TxRules) -> Vec<u8> {
    let raw = block
        .transactions
        .iter()
        .map(|r| r.to_vec())
        .collect::<Vec<_>>();
    let split = split(&raw, rules).unwrap();
    assert!(join(&split.rows, split.vector.as_deref(), rules).unwrap() == raw);
    encode_block(&block.header, &block.witness, &split.rows).unwrap()
}

#[test]
fn exact_framing() {
    let net = crate::chain::network();
    let bytes = crate::chain::Chain::new(&net).next();
    let block = crate::decode(&bytes);
    let rules = &net.tx_rules;
    let raw = block
        .transactions
        .iter()
        .map(|r| r.to_vec())
        .collect::<Vec<_>>();
    let split = split(&raw, rules).unwrap();
    let original = split.vector.unwrap();
    let read = |v: Option<&[u8]>| join(&split.rows, v, rules);
    assert_eq!(read(Some(&original)).unwrap(), block.transactions);
    assert!(read(None).is_err());
    for i in [0, 1, 5, 9, 13, original.len() - 1] {
        let mut v = original.clone();
        v[i] ^= 1;
        assert!(read(Some(&v)).is_err());
    }
    let mut v = original.clone();
    v[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(read(Some(&v)).is_err());
    let mut v = original.clone();
    v.push(0);
    assert!(read(Some(&v)).is_err());
    assert!(read(Some(&original[..original.len() - 1])).is_err());
}
pub const ENTRY: usize = 6 + heartwood_crypto::transactions::codec::WITNESS_SIGNATURE_LEN;

#[test]
fn mixed_rows_require_the_original_order_digests_and_authority_witness() {
    use heartwood_crypto::blocks::{HEADER_V1_LEN, merkle::witness_leaf};
    use heartwood_database::sealing::authority;
    let net = crate::chain::network();
    let mut chain = crate::chain::Chain::new(&net);
    let bytes = chain.next();
    let block = crate::decode(&bytes);
    let rules = &net.tx_rules;
    let mixed = simulate(&block, rules);
    let historical = crate::decode(&mixed);
    let rows: Vec<_> = historical.transactions.iter().map(|r| r.to_vec()).collect();
    assert_eq!(rows.len(), 3);
    let transfer = Tx::decode(block.transactions[0], rules).unwrap();
    let full = Tx::decode(&rows[1], rules).unwrap();
    assert!(authority(full.unsigned().operation.kind()));
    assert!(Tx::decode(&rows[0], rules).is_err());
    let reject = |bad: &[u8], sealed| {
        // One invalid record poisons its entire stage. Start each case
        // independently so a previous refusal cannot satisfy the next one.
        let mut stage = crate::stage(&net);
        assert!(crate::push(&mut stage, &net, &[], bad, sealed).is_err());
        assert_eq!(stage.state().height(), 1);
        assert!(crate::push(&mut stage, &net, &[], &mixed, true).is_err());
    };
    for fault in 0..7 {
        let mut bad = rows.clone();
        match fault {
            0 => bad[0][64] ^= 1,
            1 => bad[0][transfer.unsigned_bytes().len()] ^= 1,
            2 => *bad[0].last_mut().unwrap() ^= 1,
            3 => bad.swap(0, 2),
            4 => {
                bad[1] = full
                    .unsigned_bytes()
                    .iter()
                    .copied()
                    .chain(witness_leaf(full.witness_bytes()))
                    .collect()
            }
            5 => bad[0].push(0),
            _ => bad[2] = bad[0].clone(),
        }
        let encoded = encode_block(&historical.header, &historical.witness, &bad).unwrap();
        reject(&encoded, true);
    }
    let mut bad = mixed.clone();
    bad[HEADER_V1_LEN + 3] ^= 1;
    reject(&bad, true);
    reject(&mixed, false);
    reject(&mixed[..mixed.len() - 1], true);
    let mut pin = net.pinned.clone();
    pin.genesis_hash = [0; 32];
    assert!(crate::Stage::new(&net, &pin, &net.genesis.bytes).is_err());
    let mut good = crate::stage(&net);
    crate::push(&mut good, &net, &[], &mixed, true).unwrap();
    assert_eq!(good.state(), &chain.state);
}

#[test]
fn live_payments_and_validator_updates_require_the_current_key() {
    use heartwood_blockchain::{ChainRules, ProcessError};
    use heartwood_transactions::pool_query::{SignatureStage, judge_unsigned, verify_signatures};
    let net = crate::chain::network();
    let mut chain = crate::chain::Chain::new(&net);
    let previous: Vec<_> = (2..=4).map(|_| chain.next()).collect();
    let before = heartwood_state::digest::csd2(&chain.state).unwrap();
    for permanent in [true, false] {
        let bytes = chain.invalid_block(permanent);
        let signed = Tx::decode(crate::decode(&bytes).transactions[0], &net.tx_rules).unwrap();
        let ctx = net.block_context(5);
        judge_unsigned(&ctx, chain.state.ledger(), &signed).unwrap();
        let err = verify_signatures(&ctx, chain.state.ledger(), &signed).unwrap_err();
        assert_eq!(err.stage, SignatureStage::Witness);
        assert_eq!(err.error.code(), Some("bad_signature"));
        assert!(matches!(
            net.process(&mut chain.state, bytes.clone(), crate::common::LATE),
            Err(ProcessError::Transaction {
                index: 0,
                code: "bad_signature"
            })
        ));
        assert_eq!(heartwood_state::digest::csd2(&chain.state).unwrap(), before);
        if permanent {
            let mut stage = crate::stage(&net);
            for (i, b) in previous.iter().enumerate() {
                let mixed = simulate(&crate::decode(b), &net.tx_rules);
                crate::push(&mut stage, &net, &previous[..i], &mixed, true).unwrap();
            }
            assert_eq!(simulate(&crate::decode(&bytes), &net.tx_rules), bytes);
            assert!(crate::push(&mut stage, &net, &previous, &bytes, true).is_err());
        }
    }
}
