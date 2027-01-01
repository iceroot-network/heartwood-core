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
