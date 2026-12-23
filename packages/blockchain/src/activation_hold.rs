//! The hold of a relay whose software does not know an activation that the finality supermajority
//! of the seats announce (`docs/spec/wire.md`, "Announced activations"): the node applies no block
//! at or above the activation's height, and a branch that would need one is refused. The refusal
//! is no fault of the block or its sender ([`crate::Verdict::HeldForActivation`]); once the node
//! runs software that knows the activation, the same blocks are applied. Nothing is taken back.
//!
//! The record of the announcements belongs to the peer-to-peer side; the node reads it through
//! [`ActivationHold`].

/// What the node reads of the hold.
pub trait ActivationHold: Send + Sync {
    /// The first height not applied, while the node holds.
    fn hold_height(&self) -> Option<u32>;

    /// Whether the block after `tip` is held. The implementation may log the hold.
    fn holds_after(&self, tip: u32) -> bool {
        self.hold_height()
            .is_some_and(|height| tip.saturating_add(1) >= height)
    }
}

/// The seats a hold needs of `seats`: the finality supermajority, never fewer (36 of 53).
pub fn activation_quorum(seats: u32) -> u32 {
    u32::from(heartwood_finality::threshold(
        u8::try_from(seats).unwrap_or(u8::MAX),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_quorum_is_the_finality_supermajority() {
        assert_eq!(activation_quorum(53), 36);
        assert_eq!(activation_quorum(1), 1);
        assert_eq!(activation_quorum(3), 3);
    }
}
