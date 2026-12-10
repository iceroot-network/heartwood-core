//! The `key: value` lines that a binary's `version --verbose` prints and that `BUILD-INFO.txt`
//! holds (`release: v0.1.0-testnet.3`, `features: none`, `store_schema: 3`).
//!
//! The staged binary itself is asked what it is: it must name the release being installed and have
//! no test feature, and it tells the store schema it expects. Lines without `: ` (the version line)
//! are skipped; a key given twice is refused.

use std::collections::BTreeMap;

use crate::{ReleaseTag, UpdateError};

/// The `key: value` pairs of `text`.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, UpdateError> {
    let mut facts = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(": ") {
            let key = key.trim();
            if facts
                .insert(key.to_owned(), value.trim().to_owned())
                .is_some()
            {
                return Err(UpdateError::Staged(format!("it names {key} twice")));
            }
        }
    }
    Ok(facts)
}

/// What a staged binary says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFacts {
    /// The store schema the binary expects.
    pub store_schema: u32,
}

/// Check the `version --verbose` output `text` of a staged binary against the release `tag`: it
/// must report `release: <tag>`, `features: none` and a `store_schema`.
pub fn check_staged(text: &str, tag: &ReleaseTag) -> Result<StagedFacts, UpdateError> {
    let facts = parse(text)?;
    let get = |key: &str| facts.get(key).map(String::as_str);
    match get("release") {
        Some(release) if release == tag.as_str() => {}
        Some(release) => {
            return Err(UpdateError::Staged(format!(
                "it says release {release}, not {tag}"
            )));
        }
        None => return Err(UpdateError::Staged("it has no release stamp".to_owned())),
    }
    if get("features") != Some("none") {
        return Err(UpdateError::Staged(format!(
            "it is built with features {:?}, not none",
            get("features").unwrap_or("(not said)")
        )));
    }
    let store_schema = get("store_schema")
        .and_then(|schema| schema.parse().ok())
        .ok_or_else(|| UpdateError::Staged("it does not say its store_schema".to_owned()))?;
    Ok(StagedFacts { store_schema })
}
