//! The refusals of the asset layer's state, with their codes of `docs/spec/assets.md` section 15.
//!
//! The catalogue of the transaction refusals (`crate::refusal`) belongs to the group that writes the
//! handlers; the state's own transitions (the registry and the authority slot) answer with this
//! small type, and `StateError::code` gives the code, so a handler turns the one into the other by
//! the code.

use thiserror::Error;

/// Why the registry or an authority slot refused a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AssetRefusal {
    /// The asset is not registered (`asset_not_found`).
    #[error("asset_not_found")]
    AssetNotFound,
    /// The asset is registered already (`asset_already_exists`, a guard no input reaches).
    #[error("asset_already_exists")]
    AssetAlreadyExists,
    /// The slot is held by the protocol: nobody holds the role (`asset_has_no_authority`).
    #[error("asset_has_no_authority")]
    AssetHasNoAuthority,
    /// The slot is renounced for good (`authority_renounced`).
    #[error("authority_renounced")]
    AuthorityRenounced,
    /// The sender is not the holder (`not_authority_holder`).
    #[error("not_authority_holder")]
    NotAuthorityHolder,
    /// The sender is not the proposed holder (`not_pending_holder`).
    #[error("not_pending_holder")]
    NotPendingHolder,
    /// No proposal is pending (`no_pending_proposal`).
    #[error("no_pending_proposal")]
    NoPendingProposal,
    /// The proposal names the holder itself (`proposal_to_holder`).
    #[error("proposal_to_holder")]
    ProposalToHolder,
}

impl AssetRefusal {
    /// Every refusal, in the order of `assets.md` section 15.
    pub const ALL: [AssetRefusal; 8] = [
        AssetRefusal::AssetNotFound,
        AssetRefusal::AssetAlreadyExists,
        AssetRefusal::AssetHasNoAuthority,
        AssetRefusal::AuthorityRenounced,
        AssetRefusal::NotAuthorityHolder,
        AssetRefusal::NotPendingHolder,
        AssetRefusal::NoPendingProposal,
        AssetRefusal::ProposalToHolder,
    ];

    /// The stable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            AssetRefusal::AssetNotFound => "asset_not_found",
            AssetRefusal::AssetAlreadyExists => "asset_already_exists",
            AssetRefusal::AssetHasNoAuthority => "asset_has_no_authority",
            AssetRefusal::AuthorityRenounced => "authority_renounced",
            AssetRefusal::NotAuthorityHolder => "not_authority_holder",
            AssetRefusal::NotPendingHolder => "not_pending_holder",
            AssetRefusal::NoPendingProposal => "no_pending_proposal",
            AssetRefusal::ProposalToHolder => "proposal_to_holder",
        }
    }
}
