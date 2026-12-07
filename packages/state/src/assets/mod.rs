//! The asset records of the asset release (`docs/spec/assets.md` section 9.1): the record of an
//! asset with its metadata pointer and its authority, the registry of the native assets, and the
//! authority's transitions.
//!
//! A state holds a registry only from the block at which `seedbed.assets` takes effect
//! (`crate::migrations::ac1_asset_record`); before it the state has none, and its records and
//! digest are those of the release before. No network turns the feature on while the start refusal
//! stands, so no state of the current release holds one.

pub mod authority;
pub mod record;
pub mod refusal;
pub mod registry;
