//! The part of JavaScript that decides the reference's values on the wire: Node's lossy UTF-8
//! decoding.

#[cfg(test)]
mod tests;

/// The text of `bytes` as Node's `Buffer.toString()` decodes it: each maximal invalid UTF-8
/// subpart becomes U+FFFD.
pub(crate) fn utf8_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
