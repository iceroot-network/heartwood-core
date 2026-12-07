//! The limits of a proof's bytes and of a trusted point's bytes, on bytes the production encoder
//! wrote from legal values: copies of one header of version 1 signed by the production signer,
//! and public keys of the production key derivation, with no event. No byte is edited.
//!
//! A proof AT each limit decodes to the value it was written from. A proof whose counts are above a
//! limit is one the production encoder refuses to write (the codec's own test), so no such proof is
//! decoded here; the byte cap is met exactly, and one byte more is refused by the encoder although
//! every count is within its limit. A trusted point of more seats than the network has is written and
//! refused by the decoder; one of more seats, pending keys or multisig members than their count byte
//! holds is refused by the encoder.

#[path = "support/signed.rs"]
mod signed;

use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, BlockId, HEADER_V1_LEN};
use heartwood_finality::proof::codec::{Entry, Proof};
use heartwood_finality::proof::{
    MAX_HEADERS, MAX_KEYS, MAX_PROOF_BYTES, MAX_SEGMENTS, PendingKey, Record, RefusalCode,
    TrustedPoint, TrustedSeat,
};
use heartwood_primitives::{Address, AnyPublicKey, KeyId};
use signed::{CHAIN, Fields, key, signed};

/// One legal entry: a header of version 1 at height 2 signed by its producer's key, no event.
fn entry() -> Entry {
    let fields = Fields {
        producer: 1,
        height: 2,
        mhpf: 1,
        mhp: 1,
        content: 0,
    };
    Entry {
        header: signed(&fields, 1),
        events: Vec::new(),
    }
}

/// The first `n` keys of the seeds 0 to 255, ascending by key id as the encoder writes them.
fn keys(n: usize) -> Vec<AnyPublicKey> {
    let mut keys: Vec<AnyPublicKey> = (0..=u8::MAX).take(n).map(key).collect();
    keys.sort_by_key(AnyPublicKey::key_id);
    keys
}

/// A proof of `keys` and of segments of `sizes` copies of `one` each.
fn proof(keys: Vec<AnyPublicKey>, one: &Entry, sizes: &[usize]) -> Proof {
    Proof {
        chain_id: CHAIN.chain_id,
        genesis_hash: CHAIN.genesis_hash,
        trusted_height: 1,
        trusted_id: BlockId::from_bytes([5; 32]),
        target_height: 2,
        target_id: BlockId::from_bytes([6; 32]),
        keys,
        segments: sizes.iter().map(|&c| vec![one.clone(); c]).collect(),
    }
}

/// Encode `p`, which is within every limit, and decode the bytes: the value comes back.
fn round_trip(what: &str, p: &Proof) -> usize {
    let bytes = p
        .encode()
        .unwrap_or_else(|e| panic!("{what}: the encoder writes a proof at the limit: {e:?}"));
    assert_eq!(Proof::decode(&bytes).as_ref(), Ok(p), "{what}: decodes");
    bytes.len()
}

#[test]
fn a_proof_at_each_count_limit_decodes_to_its_value() {
    let one = entry();
    round_trip("keys", &proof(keys(MAX_KEYS), &one, &[1]));
    round_trip("segments", &proof(Vec::new(), &one, &[1; MAX_SEGMENTS]));
    round_trip(
        "headers in one segment",
        &proof(Vec::new(), &one, &[MAX_HEADERS]),
    );
    round_trip(
        "headers over two segments",
        &proof(Vec::new(), &one, &[MAX_HEADERS / 2; 2]),
    );
    // 12 segments of 35 headers and 20 of 34: both counts at their limits at once
    let mut sizes = vec![35; 12];
    sizes.extend([34; 20]);
    assert_eq!(sizes.len(), MAX_SEGMENTS);
    assert_eq!(sizes.iter().sum::<usize>(), MAX_HEADERS);
    round_trip(
        "headers over every segment",
        &proof(Vec::new(), &one, &sizes),
    );
}

/// The bytes of a proof of `keys` keys and `segments` segments holding `headers` entries with no
/// event (the encoding of section 15).
fn size_of(keys: usize, segments: usize, headers: usize) -> usize {
    let fixed = 1 + 8 + 32 + 4 + 32 + 4 + 32 + 1 + 2;
    let key_bytes = 1 + key(0).as_bytes().len();
    let entry = HEADER_V1_LEN + BLOCK_WITNESS_LEN + 1;
    fixed + keys * key_bytes + segments * 2 + headers * entry
}

/// A proof of `keys` keys and `headers` entries spread evenly over `segments` segments, no event.
fn spread(keys_n: usize, segments: usize, headers: usize) -> Proof {
    let sizes: Vec<usize> = (0..segments)
        .map(|i| headers / segments + usize::from(i < headers % segments))
        .collect();
    proof(keys(keys_n), &entry(), &sizes)
}

#[test]
fn a_proof_of_exactly_the_byte_cap_decodes_and_one_byte_more_is_not_written() {
    // 30 segments, 196 keys, 1,070 headers: exactly the cap
    assert_eq!(size_of(196, 30, 1_070), MAX_PROOF_BYTES);
    let at = spread(196, 30, 1_070);
    assert!(at.segments.iter().flatten().all(|e| e.events.is_empty()));
    assert_eq!(round_trip("the byte cap", &at), MAX_PROOF_BYTES);

    // 25 segments, 165 keys, 1,087 headers: one byte more; the same layout one header short is
    // written by the encoder at the size the encoding gives
    assert_eq!(size_of(165, 25, 1_087), MAX_PROOF_BYTES + 1);
    let short = spread(165, 25, 1_086);
    assert_eq!(
        round_trip("one header short", &short),
        size_of(165, 25, 1_086)
    );
    let above = spread(165, 25, 1_087);
    let headers: usize = above.segments.iter().map(Vec::len).sum();
    assert!(above.keys.len() <= MAX_KEYS && above.segments.len() <= MAX_SEGMENTS);
    assert!(headers <= MAX_HEADERS);
    assert!(above.segments.iter().flatten().all(|e| e.events.is_empty()));
    assert_eq!(
        above.encode().map(|b| b.len()).map_err(|e| e.code),
        Err(RefusalCode::ProofLimit),
        "one byte above the cap, every count within its limit"
    );
}

/// A trusted point of `n` seats of plain values, its set hash the hash of its table.
fn point(n: usize) -> TrustedPoint {
    let seats = (0..n)
        .map(|i| {
            let mut account = [0u8; 32];
            account[..2].copy_from_slice(&u16::try_from(i).expect("small").to_be_bytes());
            TrustedSeat {
                account: Address::from_bytes(account),
                consensus_key: KeyId([0x40; 32]),
                record: Record::Unrecorded,
            }
        })
        .collect();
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
        pending: Vec::new(),
        election: None,
    };
    p.set_hash = p.table_hash();
    p
}

#[test]
fn a_point_of_more_seats_than_the_network_has_is_trust_shape() {
    let shape = |p: &TrustedPoint, seats: u8| {
        TrustedPoint::decode(&p.encode().expect("a count its byte holds"), seats)
    };
    let at = point(53);
    assert_eq!(shape(&at, 53).as_ref(), Ok(&at), "53 seats of 53");
    assert_eq!(
        shape(&point(54), 53).map_err(|e| e.code),
        Err(RefusalCode::TrustShape),
        "54 seats of 53"
    );
    let at = point(255);
    assert_eq!(shape(&at, 255).as_ref(), Ok(&at), "255 seats of 255");
}

/// The seat count, the pending count and a multisig record's member count are one byte each: the
/// encoder refuses a point of more, never writing the count cut.
#[test]
fn the_encoder_refuses_a_point_of_more_seats_than_its_count_byte_holds() {
    for n in [256, 257, 309] {
        assert_eq!(
            point(n).encode().map_err(|e| e.code),
            Err(RefusalCode::TrustShape),
            "{n} seats"
        );
    }
    // the pending keys of plain values are given to the encoder only, never decoded
    let mut p = point(5);
    p.pending = (0..256u32)
        .map(|i| PendingKey {
            effect_round: 9 + i,
            account: Address::from_bytes([0x50; 32]),
            key: KeyId([0x40; 32]),
        })
        .collect();
    assert_eq!(
        p.encode().map_err(|e| e.code),
        Err(RefusalCode::TrustShape),
        "256 pending keys"
    );
    p.pending.truncate(255);
    assert_eq!(
        p.encode().map(|b| b.len()),
        Ok(121 + 1 + 5 * 65 + 1 + 255 * 68 + 1),
        "255 pending keys"
    );
    // a record of plain values is given to the encoder only; 255 members is the most the byte holds
    let multisig = |m: u16| {
        let mut p = point(5);
        p.seats[0].record = Record::Multisig {
            threshold: 1,
            members: (0..m)
                .map(|i| {
                    let mut id = [0x60; 32];
                    id[..2].copy_from_slice(&i.to_be_bytes());
                    KeyId(id)
                })
                .collect(),
        };
        p
    };
    assert_eq!(
        multisig(256).encode().map_err(|e| e.code),
        Err(RefusalCode::TrustShape),
        "256 members"
    );
    let at = multisig(255);
    assert_eq!(
        TrustedPoint::decode(&at.encode().expect("255 members"), 5).as_ref(),
        Ok(&at),
        "255 members"
    );
}
