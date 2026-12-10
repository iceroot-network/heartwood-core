//! `SHA256SUMS` and its ML-DSA-65 signature.
//!
//! The release's `SHA256SUMS` lists `<64 hex digits>  <file name>` per line, as `sha256sum` writes
//! it. `SHA256SUMS.mldsa65.sig` is the release key's signature over its exact bytes. The archive's
//! name holds the tag (`heartwood-<tag>-x86_64-unknown-linux-gnu.tar.gz`), so the signed list of
//! one tag cannot be passed off as another's.

use crate::{ReleaseTag, TARGET, TrustedKeys, UpdateError};

/// The name of the checksum list.
pub const SUMS_NAME: &str = "SHA256SUMS";

/// The name of the checksum list's signature.
pub const SUMS_SIGNATURE_NAME: &str = "SHA256SUMS.mldsa65.sig";

/// The largest checksum list read.
pub const SUMS_MAX: u64 = 64 * 1024;

/// The name of the release archive of `tag`.
pub fn archive_name(tag: &ReleaseTag) -> String {
    format!("heartwood-{tag}-{TARGET}.tar.gz")
}

/// The SHA-256 that the signed checksum list `sums` gives for the archive of `tag`. The signature
/// is checked first, against `keys`; the slot that signed it is returned with the hash.
pub fn signed_archive_hash(
    sums: &[u8],
    signature: &[u8],
    keys: &TrustedKeys,
    tag: &ReleaseTag,
) -> Result<([u8; 32], String), UpdateError> {
    let slot = keys.verify(SUMS_NAME, sums, signature)?.to_owned();
    let text = std::str::from_utf8(sums).map_err(|_| UpdateError::Sums("not text".to_owned()))?;
    let wanted = archive_name(tag);
    let mut found = None;
    for (number, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = || UpdateError::Sums(format!("line {} is not `<sha256>  <name>`", number + 1));
        let (digest, rest) = line.split_at_checked(64).ok_or_else(bad)?;
        let name = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(bad)?;
        let digest = heartwood_primitives::hex::decode_array::<32>(digest).map_err(|_| bad())?;
        if name == wanted {
            if found.is_some() {
                return Err(UpdateError::Sums(format!("{wanted} is listed twice")));
            }
            found = Some(digest);
        }
    }
    let digest = found.ok_or_else(|| UpdateError::Sums(format!("{wanted} is not listed")))?;
    Ok((digest, slot))
}
