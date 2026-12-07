//! The peer rules: the address rules, the version gate and its npm semver subset, the /24 subnet
//! test, and [`rules::Rules`], which gives them and the wire's requests, reply checks and the
//! outgoing rate limiter to the rest of the client through [`crate::seams::PeerRules`].

pub mod is_valid_peer;
pub mod is_valid_version;
pub mod npm_semver;
pub mod rules;
pub mod subnet;

use std::hash::Hash;

use indexmap::IndexMap;

/// Put `value` under `key` as the newest entry of `map`, and let the oldest go past `kept`.
pub(crate) fn insert_bounded<K: Hash + Eq, V>(
    map: &mut IndexMap<K, V>,
    key: K,
    value: V,
    kept: usize,
) {
    map.shift_remove(&key);
    map.insert(key, value);
    while map.len() > kept {
        map.shift_remove_index(0);
    }
}

#[cfg(test)]
mod tests;
