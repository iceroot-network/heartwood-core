//! The registry of the native assets (`docs/spec/assets.md` section 9.1).

use std::collections::BTreeMap;

use heartwood_crypto::assets::AuthorityRole;
use heartwood_primitives::AssetId;

use super::record::{AssetRecord, AuthoritySlot};
use super::refusal::AssetRefusal;
use crate::errors::StateError;

/// The asset records of the state, by AssetID, ascending. ROOT has no record in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetRegistry {
    /// The height of the block at which the asset layer came into being (the migration).
    since: u32,
    records: BTreeMap<AssetId, AssetRecord>,
}

impl AssetRegistry {
    /// The empty registry the migration creates at the block at `since`.
    pub fn new(since: u32) -> AssetRegistry {
        AssetRegistry {
            since,
            records: BTreeMap::new(),
        }
    }

    /// The height of the block at which the asset layer came into being.
    pub fn since(&self) -> u32 {
        self.since
    }

    /// The number of registered native assets.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no native asset is registered.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The record of `id`, if a native asset of that id is registered (ROOT has none).
    pub fn get(&self, id: &AssetId) -> Option<&AssetRecord> {
        self.records.get(id)
    }

    /// The records, ascending by AssetID.
    pub fn iter(&self) -> impl Iterator<Item = (&AssetId, &AssetRecord)> {
        self.records.iter()
    }

    /// The asset authority's slot of `id`: the protocol's for ROOT, the record's for a registered
    /// native asset, `None` for an asset that is not registered.
    pub fn slot_of(&self, id: &AssetId) -> Option<AuthoritySlot> {
        if id.is_root() {
            return Some(AuthoritySlot::Protocol);
        }
        self.records.get(id).map(|record| record.authorities.asset)
    }

    /// Register a native asset's record. An id that is registered, and ROOT's, is
    /// `asset_already_exists`.
    pub fn register_native(&mut self, record: AssetRecord) -> Result<(), StateError> {
        if record.id.is_root() || self.records.contains_key(&record.id) {
            return Err(AssetRefusal::AssetAlreadyExists.into());
        }
        self.records.insert(record.id, record);
        Ok(())
    }

    /// Put a record back as an image holds it (`None`: the asset was absent); the undo's restore.
    pub(crate) fn restore(&mut self, id: AssetId, image: Option<AssetRecord>) {
        match image {
            Some(record) => {
                self.records.insert(id, record);
            }
            None => {
                self.records.remove(&id);
            }
        }
    }

    /// The slot of the role `role` of the asset `id`, to change it. An asset that is not
    /// registered, ROOT included, is `asset_not_found`: ROOT's slot is the protocol's and never
    /// changes (read it with [`AssetRegistry::slot_of`]).
    pub fn authority_mut(
        &mut self,
        id: &AssetId,
        role: AuthorityRole,
    ) -> Result<&mut AuthoritySlot, StateError> {
        let AuthorityRole::Asset = role;
        self.records
            .get_mut(id)
            .map(|record| &mut record.authorities.asset)
            .ok_or_else(|| AssetRefusal::AssetNotFound.into())
    }

    /// The record of `id`, to change its metadata pointer; absent is `asset_not_found`.
    pub(crate) fn record_mut(&mut self, id: &AssetId) -> Result<&mut AssetRecord, StateError> {
        self.records
            .get_mut(id)
            .ok_or_else(|| AssetRefusal::AssetNotFound.into())
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals};
    use heartwood_primitives::Address;

    use super::*;

    fn record(byte: u8) -> AssetRecord {
        AssetRecord::native(
            AssetId::from_bytes([byte; 32]),
            AssetName::parse(b"Gold").expect("a name"),
            AssetSymbol::parse(b"GLD").expect("a symbol"),
            Decimals::new(2).expect("decimals"),
            Address::from_bytes([9; 32]),
        )
    }

    #[test]
    fn records_are_kept_ascending_and_a_second_registration_is_refused() {
        let mut registry = AssetRegistry::new(0);
        for byte in [5_u8, 2, 9] {
            registry.register_native(record(byte)).expect("registered");
        }
        let ids: Vec<u8> = registry.iter().map(|(id, _)| id.as_bytes()[0]).collect();
        assert_eq!(ids, [2, 5, 9]);
        let error = registry.register_native(record(5)).unwrap_err();
        assert_eq!(error.code(), Some("asset_already_exists"));
        assert_eq!(registry.len(), 3);
    }

    #[test]
    fn root_has_the_protocol_slot_and_cannot_be_registered_or_changed() {
        let mut registry = AssetRegistry::new(0);
        assert_eq!(
            registry.slot_of(&AssetId::ROOT),
            Some(AuthoritySlot::Protocol)
        );
        assert_eq!(registry.slot_of(&AssetId::from_bytes([1; 32])), None);
        let mut root = record(0);
        root.id = AssetId::ROOT;
        assert!(registry.register_native(root).is_err());
        let error = registry
            .authority_mut(&AssetId::ROOT, AuthorityRole::Asset)
            .unwrap_err();
        assert_eq!(error.code(), Some("asset_not_found"));
    }
}
