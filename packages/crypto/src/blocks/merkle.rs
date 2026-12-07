//! Merkle roots and inclusion proofs of a block: the payload root over the transaction ids and the
//! witness root over the witness leaves.
//!
//! The shape is RFC 6962's with SHA-256 and Heartwood's own tags (`docs/spec/blocks.md`, Roots).
//! A tree over one item is that item's leaf; a tree over `n` items is the node of the trees over the
//! first `k` and the rest, with `k` the largest power of two below `n`, so a tree never repeats an
//! item and the order of the items matters. A leaf is the tagged hash of the item's bytes, a node
//! the tagged hash of its two children, and the empty tree is the leaf tag's hash of nothing. The
//! two tags differ, so no node can be read as a leaf.

use heartwood_primitives::domain::{DomainTag, tagged_hash};

/// The leaf of an item: `TH("heartwood/merkle/leaf/v1", item)`.
pub fn leaf(item: &[u8]) -> [u8; 32] {
    tagged_hash(DomainTag::MerkleLeaf, &[item])
}

/// The node over two children: `TH("heartwood/merkle/node/v1", left || right)`.
pub fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    tagged_hash(DomainTag::MerkleNode, &[left, right])
}

/// The size of the left tree of a tree over `n >= 2` items: the largest power of two below `n`.
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// The root over leaves that are already hashed.
fn fold(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => leaf(&[]),
        [only] => *only,
        _ => {
            let (left, right) = leaves
                .split_at_checked(split(leaves.len()))
                .unwrap_or_default();
            node(&fold(left), &fold(right))
        }
    }
}

fn hashed<T: AsRef<[u8]>>(items: &[T]) -> Vec<[u8; 32]> {
    items.iter().map(|item| leaf(item.as_ref())).collect()
}

/// The root over `items`, each hashed as a leaf. The empty list has the root `leaf("")`.
pub fn root<T: AsRef<[u8]>>(items: &[T]) -> [u8; 32] {
    fold(&hashed(items))
}

/// The payload root: the tree over the transaction ids, in block order.
pub fn payload_root(ids: &[[u8; 32]]) -> [u8; 32] {
    root(ids)
}

/// The witness leaf of one transaction: `TH("heartwood/witness-leaf/v1", W)`.
pub fn witness_leaf(witness: &[u8]) -> [u8; 32] {
    tagged_hash(DomainTag::WitnessLeaf, &[witness])
}

/// The witness root: the tree over the witness leaves of the transactions' witness bytes, in block
/// order. The merkle leaf function applies on top of each witness leaf.
pub fn witness_root<T: AsRef<[u8]>>(witnesses: &[T]) -> [u8; 32] {
    let items: Vec<[u8; 32]> = witnesses
        .iter()
        .map(|witness| witness_leaf(witness.as_ref()))
        .collect();
    root(&items)
}

/// Which side of the path a sibling hash is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The sibling is the left child; the path's hash is the right one.
    Left,
    /// The sibling is the right child; the path's hash is the left one.
    Right,
}

/// One step of an inclusion proof: a sibling hash and its side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    /// The side the sibling is on.
    pub side: Side,
    /// The sibling's hash.
    pub hash: [u8; 32],
}

/// The inclusion proof of `items[index]`: the sibling hashes from the leaf upward. `None` when
/// `index` is out of range.
pub fn inclusion_proof<T: AsRef<[u8]>>(items: &[T], index: usize) -> Option<Vec<ProofStep>> {
    if index >= items.len() {
        return None;
    }
    let mut steps = Vec::new();
    let leaves = hashed(items);
    let mut index = index;
    // Walk down the splits, remembering the sibling of each, then reverse to run from the leaf up.
    let mut window: &[[u8; 32]] = &leaves;
    while window.len() > 1 {
        let k = split(window.len());
        let (left, right) = window.split_at_checked(k)?;
        if index < k {
            steps.push(ProofStep {
                side: Side::Right,
                hash: fold(right),
            });
            window = left;
        } else {
            steps.push(ProofStep {
                side: Side::Left,
                hash: fold(left),
            });
            index -= k;
            window = right;
        }
    }
    steps.reverse();
    Some(steps)
}

/// Whether `item` with `proof` gives `expected_root`.
pub fn verify_inclusion(item: &[u8], proof: &[ProofStep], expected_root: &[u8; 32]) -> bool {
    let mut hash = leaf(item);
    for step in proof {
        hash = match step.side {
            Side::Left => node(&step.hash, &hash),
            Side::Right => node(&hash, &step.hash),
        };
    }
    hash == *expected_root
}

/// Whether the transaction id `id` is in the payload tree of root `payload_root` by `proof`.
pub fn verify_payload(id: &[u8; 32], proof: &[ProofStep], payload_root: &[u8; 32]) -> bool {
    verify_inclusion(id, proof, payload_root)
}

/// Whether the witness bytes `witness` are in the witness tree of root `witness_root` by `proof`:
/// the item of that tree is the witness leaf of the bytes, not the bytes.
pub fn verify_witness(witness: &[u8], proof: &[ProofStep], witness_root: &[u8; 32]) -> bool {
    verify_inclusion(&witness_leaf(witness), proof, witness_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::hash::sha256;

    fn item(i: u8) -> [u8; 32] {
        sha256(&[i])
    }

    #[test]
    fn the_split_is_the_largest_power_of_two_below_the_count() {
        let expected = [
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 4),
            (8, 4),
            (9, 8),
            (150, 128),
            (257, 256),
        ];
        for (n, k) in expected {
            assert_eq!(split(n), k, "{n}");
        }
    }

    #[test]
    fn small_trees_are_built_from_their_definition() {
        let items: Vec<[u8; 32]> = (0..5).map(item).collect();
        let lf = |i: usize| leaf(&items[i]);
        assert_eq!(root::<[u8; 32]>(&[]), leaf(&[]));
        assert_eq!(root(&items[..1]), lf(0));
        assert_eq!(root(&items[..2]), node(&lf(0), &lf(1)));
        // Three items: two on the left, one on the right (no repeated item).
        let left = node(&lf(0), &lf(1));
        assert_eq!(root(&items[..3]), node(&left, &lf(2)));
        // Five items: four on the left, one on the right.
        let four = node(&left, &node(&lf(2), &lf(3)));
        assert_eq!(root(&items[..4]), four);
        assert_eq!(root(&items[..5]), node(&four, &lf(4)));
    }

    #[test]
    fn the_order_and_the_content_of_the_items_matter() {
        let items: Vec<[u8; 32]> = (0..4).map(item).collect();
        let swapped = [items[1], items[0], items[2], items[3]];
        assert_ne!(root(&items), root(&swapped));
        // A tree over three items is not a tree over those items and a repeat of the last.
        assert_ne!(
            root(&items[..3]),
            root(&[items[0], items[1], items[2], items[2]])
        );
        // An item is not its own root, and the two tags differ.
        assert_ne!(root(&items[..1]), items[0]);
        assert_ne!(
            leaf(&items[0]),
            tagged_hash(DomainTag::MerkleNode, &[&items[0]])
        );
    }

    #[test]
    fn the_empty_tree_is_the_leaf_tag_over_nothing() {
        // 0x18 (the tag's 24 bytes) then the tag text, hashed.
        let mut preimage = vec![24u8];
        preimage.extend_from_slice(b"heartwood/merkle/leaf/v1");
        assert_eq!(root::<[u8; 0]>(&[]), sha256(&preimage));
    }

    #[test]
    fn the_specification_example_of_five_items() {
        let items: [&[u8]; 5] = [b"a", b"b", b"c", b"d", b"e"];
        let hex = |hash: [u8; 32]| heartwood_primitives::hex::encode(&hash);
        assert_eq!(
            hex(leaf(b"a")),
            "adec4f191a002f4bb6a7efdfa0fb0d25512cced9b3cad6cce3a099c39eae0028"
        );
        assert_eq!(
            hex(root(&items[..0])),
            "2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26"
        );
        assert_eq!(
            hex(root(&items[..2])),
            "b2ef488ed0aab7fd3006e6dea9377806e96978e460da1bff6477e646e2c962b3"
        );
        assert_eq!(
            hex(root(&items[..3])),
            "82721ddac239da1675c762251bf0e8873e4ae03a670b6a29dcf330983a24b408"
        );
        assert_eq!(
            hex(root(&items[..4])),
            "670bf3f4a2e32e8b71a2be6396976f7be457db4f295eae3f64c778c67ed1c8fd"
        );
        assert_eq!(
            hex(root(&items)),
            "897cf8e30ff4e82d3b37bb04672d270d7b8f2e3f2101c33badd14e638e92420b"
        );
    }

    /// The root straight from the definition: split at the largest power of two below n, found by
    /// doubling instead of by bit arithmetic as the code under test does.
    fn reference_root(items: &[Vec<u8>]) -> [u8; 32] {
        fn go(items: &[Vec<u8>]) -> [u8; 32] {
            match items.len() {
                0 => leaf(&[]),
                1 => leaf(&items[0]),
                n => {
                    let mut k = 1;
                    while k * 2 < n {
                        k *= 2;
                    }
                    node(&go(&items[..k]), &go(&items[k..]))
                }
            }
        }
        go(items)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        #[test]
        fn the_root_and_every_proof_agree_with_the_definition(
            items in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8), 0..40),
        ) {
            let expected = reference_root(&items);
            proptest::prop_assert_eq!(root(&items), expected);
            for (i, one) in items.iter().enumerate() {
                let proof = inclusion_proof(&items, i).unwrap();
                proptest::prop_assert!(verify_inclusion(one, &proof, &expected));
                proptest::prop_assert!(!verify_inclusion(one, &proof, &leaf(b"other")));
            }
        }
    }

    #[test]
    fn the_witness_root_hashes_a_witness_leaf_under_the_merkle_leaf() {
        let witnesses: [&[u8]; 3] = [b"", b"\x00", b"witness bytes"];
        let leaves: Vec<[u8; 32]> = witnesses.iter().map(|w| witness_leaf(w)).collect();
        assert_eq!(witness_root(&witnesses), root(&leaves));
        assert_ne!(witness_leaf(b"x"), leaf(b"x"));
        assert_eq!(payload_root(&leaves), root(&leaves));
    }

    #[test]
    fn payload_and_witness_proofs_are_checked_against_the_right_item() {
        let ids: Vec<[u8; 32]> = (0..5).map(item).collect();
        let witnesses: [&[u8]; 4] = [b"", b"\x00", b"w2", b"w3"];
        let leaves: Vec<[u8; 32]> = witnesses.iter().map(|w| witness_leaf(w)).collect();
        for i in 0..ids.len() {
            let proof = inclusion_proof(&ids, i).unwrap();
            assert!(verify_payload(&ids[i], &proof, &payload_root(&ids)));
        }
        for (i, witness) in witnesses.iter().enumerate() {
            let proof = inclusion_proof(&leaves, i).unwrap();
            let expected = witness_root(&witnesses);
            assert!(verify_witness(witness, &proof, &expected));
            // The witness leaf is the item: the bytes themselves do not verify as an item.
            assert!(!verify_inclusion(witness, &proof, &expected));
        }
    }

    #[test]
    fn every_proof_verifies_and_only_for_its_item_and_root() {
        for n in 1..=20u8 {
            let items: Vec<[u8; 32]> = (0..n).map(item).collect();
            let expected = root(&items);
            for (i, one) in items.iter().enumerate() {
                let proof = inclusion_proof(&items, i).expect("in range");
                assert!(verify_inclusion(one, &proof, &expected), "{n} {i}");
                let other = items[(i + 1) % items.len()];
                if other != *one {
                    assert!(!verify_inclusion(&other, &proof, &expected), "{n} {i}");
                }
                assert!(!verify_inclusion(one, &proof, &[0; 32]));
            }
            assert!(inclusion_proof(&items, items.len()).is_none());
        }
    }
}
