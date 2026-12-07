//! The forging order of a round (`docs/spec/blocks.md`, The forging order).
//!
//! An unbiased Durstenfeld shuffle of the seated validators driven by a hash stream: block 0 is
//! `SHA-256` of the ASCII decimal text of the round number, block `k + 1` is `SHA-256` of block `k`,
//! read four bytes at a time as little-endian `u32` words; `draw(b)` rejects a word at or above
//! `2^32 − (2^32 mod b)`. For `i` from `n − 1` down to 1, entry `i` swaps with entry
//! `draw(i + 1)`. The stream is plain SHA-256, the one consensus hash without a domain tag.

use heartwood_primitives::Address;
use heartwood_primitives::hash::sha256;

use crate::errors::StateError;

/// The words per stream block: 32 bytes read four at a time.
const WORDS_PER_BLOCK: usize = 8;

/// `2^32`, the number of values of a word.
const WORD_RANGE: u64 = 1 << 32;

/// The hash stream of a round, as little-endian `u32` words.
struct WordStream {
    block: [u8; 32],
    words: [u32; WORDS_PER_BLOCK],
    next_word: usize,
    /// The words thrown away by the unbiased draw.
    rejected: u64,
}

impl WordStream {
    /// The stream of `round`: its block 0 is `SHA-256` of the decimal text of the round.
    fn new(round: u32) -> WordStream {
        let block = sha256(round.to_string().as_bytes());
        WordStream {
            block,
            words: words_of(&block),
            next_word: 0,
            rejected: 0,
        }
    }

    /// The next word. After the eighth word of a block the stream moves to `SHA-256` of the block.
    fn word(&mut self) -> Result<u32, StateError> {
        if self.next_word == WORDS_PER_BLOCK {
            self.block = sha256(&self.block);
            self.words = words_of(&self.block);
            self.next_word = 0;
        }
        let word = *self.words.get(self.next_word).ok_or(StateError::Invariant(
            "the hash stream word is out of range",
        ))?;
        self.next_word = self.next_word.checked_add(1).ok_or(StateError::Invariant(
            "the hash stream word index overflows",
        ))?;
        Ok(word)
    }

    /// `draw(b)` for `1 <= b <= 2^32`: the next word below `2^32 − (2^32 mod b)`, modulo `b`.
    fn draw(&mut self, bound: u64) -> Result<u64, StateError> {
        let excess = WORD_RANGE
            .checked_rem(bound)
            .ok_or(StateError::Invariant("a draw needs a bound of at least 1"))?;
        let limit = WORD_RANGE
            .checked_sub(excess)
            .ok_or(StateError::Invariant("the draw limit underflows"))?;
        loop {
            let word = u64::from(self.word()?);
            if word >= limit {
                self.rejected = self
                    .rejected
                    .checked_add(1)
                    .ok_or(StateError::Invariant("the rejected word count overflows"))?;
                continue;
            }
            return word
                .checked_rem(bound)
                .ok_or(StateError::Invariant("a draw needs a bound of at least 1"));
        }
    }
}

/// The eight little-endian `u32` words of a 32-byte stream block, in order.
fn words_of(block: &[u8; 32]) -> [u32; WORDS_PER_BLOCK] {
    let mut words = [0u32; WORDS_PER_BLOCK];
    let (chunks, _) = block.as_chunks::<4>();
    for (word, bytes) in words.iter_mut().zip(chunks) {
        *word = u32::from_le_bytes(*bytes);
    }
    words
}

/// The shuffled indices `0..n` of round `round` and the number of stream words the unbiased draw
/// threw away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shuffle {
    /// The indices into the rank order (0 is the validator of rank 1), in forging order.
    pub order: Vec<usize>,
    /// The words of the stream that were rejected.
    pub rejected_draws: u64,
}

/// The shuffle of the indices `0..n` for `round`: for `i` from `n − 1` down to 1, entry `i` swaps
/// with entry `draw(i + 1)`.
pub fn shuffle_indices(round: u32, n: usize) -> Result<Shuffle, StateError> {
    let mut stream = WordStream::new(round);
    let mut order: Vec<usize> = (0..n).collect();
    let mut i = n;
    while i > 1 {
        i = i.saturating_sub(1);
        let bound = u64::try_from(i)
            .ok()
            .and_then(|i| i.checked_add(1))
            .ok_or(StateError::Invariant("the number of seats overflows"))?;
        let partner = usize::try_from(stream.draw(bound)?)
            .map_err(|_| StateError::Invariant("a draw does not fit an index"))?;
        if i >= order.len() || partner > i {
            return Err(StateError::Invariant("a draw is outside the shuffle"));
        }
        order.swap(i, partner);
    }
    Ok(Shuffle {
        order,
        rejected_draws: stream.rejected,
    })
}

/// The forging order of round `round` for the seated validators `seated` (rank order).
pub fn forging_order(round: u32, seated: &[Address]) -> Result<Vec<Address>, StateError> {
    let shuffle = shuffle_indices(round, seated.len())?;
    shuffle
        .order
        .iter()
        .map(|index| {
            seated.get(*index).copied().ok_or(StateError::Invariant(
                "a shuffled index is outside the seats",
            ))
        })
        .collect()
}
