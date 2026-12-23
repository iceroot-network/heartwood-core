//! Explicit history negotiation on the block channel. The request uses a versioned,
//! length-delimited protobuf extension, retaining the usual version and limit checks.
//! The response has a disjoint framing and never enters the live block decoder or cache.
//! Its hash detects damage. All endpoints and transactions still need independent replay.

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{decode_block, decode_block_head};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::ChainIdentity;
use heartwood_primitives::hash::{sha256, sha256_concat};

use crate::limits::{self, MAX_BLOCKS};
use crate::messages::Proto;
use crate::messages::blocks::GetBlocksRequest;
use crate::requests::{BlockLimit, ClientRequest, Headers};

const REQUEST: &[u8] = b"\x32\x05HIST\x01";
const RESPONSE: &[u8] = b"HIST\x01";
/// Space to leave for the envelope including its trailing digest.
pub const ENVELOPE: usize = 5 + 8 + 32 + 32 + 3 * 36 + 2 + 32;
/// Endpoint reported by the sender. Height zero names the genesis predecessor.
pub type Point = (u32, [u8; 32]);

/// Bind the exact settings and recovery schedule, including the separate height.
pub fn preset(milestones: &Milestones, activation: u32) -> [u8; 32] {
    sha256_concat(
        std::iter::once(activation.to_le_bytes().as_slice()).chain(
            milestones
                .entries()
                .iter()
                .map(|entry| entry.fingerprint.as_slice()),
        ),
    )
}

/// A distinct history request. The caller must have sealing configured locally.
pub fn request(from: u32, limit: u32, headers: &Headers) -> Option<Vec<u8>> {
    let request = ClientRequest::GetBlocks {
        last_block_height: std::num::NonZeroU32::new(from.checked_sub(1)?)?,
        block_limit: BlockLimit::new(limit)?,
        headers_only: false,
    };
    let mut out = REQUEST.to_vec();
    out.extend(request.encode(headers));
    (out.len() <= 1024).then_some(out)
}

/// The ordinary request decoder has already checked the height, version and limits.
pub fn negotiated(bytes: &[u8], decoded: &GetBlocksRequest) -> Result<bool, &'static str> {
    let Some(rest) = bytes.strip_prefix(REQUEST) else {
        return Ok(false);
    };
    if rest != decoded.encode()
        || decoded.headers_only.is_some()
        || decoded.serialised != Some(true)
    {
        return Err("noncanonical history request");
    }
    Ok(true)
}

/// One provisional range. It stops at the sender's cursor, tip or byte limit.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    /// Digest of the chain settings.
    pub preset: [u8; 32],
    /// Contiguous prefix the peer has sealed.
    pub cursor: Point,
    /// The peer's claimed finalized block.
    pub finalized: Point,
    /// The peer's published tip.
    pub tip: Point,
    /// Signed headers and ordered rows in the block format. For heights through
    /// the cursor the rows are the historical representations.
    pub blocks: Vec<Vec<u8>>,
}

impl Page {
    /// Check byte and count limits before building the message.
    pub fn encode(&self, chain: &ChainIdentity) -> Option<Vec<u8>> {
        if self.blocks.is_empty() || self.blocks.len() > MAX_BLOCKS {
            return None;
        }
        let mut left = limits::block_reply_limit(0).checked_sub(ENVELOPE)?;
        let mut bytes = RESPONSE.to_vec();
        bytes.extend(chain.chain_id.to_le_bytes());
        bytes.extend(chain.genesis_hash);
        bytes.extend(self.preset);
        for (height, id) in [self.cursor, self.finalized, self.tip] {
            bytes.extend(height.to_le_bytes());
            bytes.extend(id);
        }
        bytes.extend(u16::try_from(self.blocks.len()).ok()?.to_le_bytes());
        for block in &self.blocks {
            left = left.checked_sub(4)?.checked_sub(block.len())?;
            bytes.extend(u32::try_from(block.len()).ok()?.to_le_bytes());
            bytes.extend(block);
        }
        bytes.extend(sha256(&bytes));
        Some(bytes)
    }

    /// Check the envelope, all lengths, continuity and endpoints. This admits a
    /// page to isolated verification only, never to the chain or fork choice.
    pub fn decode(bytes: &[u8], chain: &ChainIdentity, from: u32, limit: u32) -> Option<Self> {
        if !(ENVELOPE..=limits::block_reply_limit(0)).contains(&bytes.len()) || from <= 1 {
            return None;
        }
        let (body, digest) = bytes.split_at(bytes.len().checked_sub(32)?);
        if sha256(body) != digest {
            return None;
        }
        let mut r = Reader::new(body.strip_prefix(RESPONSE)?);
        if r.u64_le().ok()? != chain.chain_id || r.array::<32>().ok()? != chain.genesis_hash {
            return None;
        }
        let preset = r.array().ok()?;
        let mut point = || Some((r.u32_le().ok()?, r.array::<32>().ok()?));
        let (cursor, finalized, tip) = (point()?, point()?, point()?);
        let count = usize::from(r.u16_le().ok()?);
        if !(1..=MAX_BLOCKS).contains(&count)
            || count > usize::try_from(limit).ok()?
            || cursor.0 > finalized.0.saturating_sub(32_400)
            || finalized.0 > tip.0
            || (finalized.0 == tip.0 && finalized.1 != tip.1)
        {
            return None;
        }
        let mut blocks = Vec::with_capacity(count);
        let mut parent = None;
        let sealed = from <= cursor.0;
        let largest = limits::max_block_bytes(
            limits::DEFAULT_MAX_PAYLOAD,
            limits::DEFAULT_MAX_TRANSACTIONS,
        );
        for index in 0..count {
            let height = from.checked_add(u32::try_from(index).ok()?)?;
            if height > tip.0 || sealed != (height <= cursor.0) {
                return None;
            }
            let length = r.u32_le().ok()?;
            if u64::from(length)
                > largest.checked_add(31 * u64::from(limits::DEFAULT_MAX_TRANSACTIONS))?
            {
                return None;
            }
            let raw = r.bytes(usize::try_from(length).ok()?).ok()?;
            let head = decode_block_head(raw, |v, _| v == 1, true).ok()?;
            let h = head.header;
            if h.height != height
                || h.number_of_transactions > limits::DEFAULT_MAX_TRANSACTIONS
                || h.payload_length > limits::DEFAULT_MAX_PAYLOAD
                || parent.is_some_and(|id| h.previous_block != id)
            {
                return None;
            }
            for (at, id) in [cursor, finalized, tip] {
                if (height == at && head.id.as_bytes() != &id)
                    || (height.checked_sub(1) == Some(at) && h.previous_block != id)
                {
                    return None;
                }
            }
            let block = decode_block(raw, |v, _| v == 1, true).ok()?;
            let mut total = 0usize;
            let extra = if sealed { 31 } else { 0 };
            for row in block.transactions {
                if row.is_empty()
                    || row.len()
                        > usize::try_from(limits::DEFAULT_MAX_TRANSACTION_BYTES)
                            .ok()?
                            .checked_add(extra)?
                {
                    return None;
                }
                total = total.checked_add(row.len())?;
            }
            let payload = usize::try_from(h.payload_length).ok()?;
            if (!sealed && total != payload)
                || total
                    > payload.checked_add(
                        extra.checked_mul(usize::try_from(h.number_of_transactions).ok()?)?,
                    )?
            {
                return None;
            }
            parent = Some(*head.id.as_bytes());
            blocks.push(raw.to_vec());
        }
        r.is_empty().then_some(Page {
            preset,
            cursor,
            finalized,
            tip,
            blocks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::blocks::get_blocks_decode_request;
    use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, BlockId, HEADER_V1_LEN};
    use heartwood_primitives::{Hrp, SchemeId};

    #[test]
    fn ordinary_requests_are_disjoint_and_headers_survive_negotiation() {
        let headers = Headers::new("1.2.3", 4000).unwrap();
        let bytes = request(2, 400, &headers).unwrap();
        let ordinary = bytes.strip_prefix(REQUEST).unwrap();
        let decoded = get_blocks_decode_request(&bytes).unwrap();
        assert_eq!(decoded, get_blocks_decode_request(ordinary).unwrap());
        assert_eq!(negotiated(&bytes, &decoded), Ok(true));
        assert_eq!(negotiated(ordinary, &decoded), Ok(false));
        assert!(negotiated(&[REQUEST, &bytes].concat(), &decoded).is_err());
        assert!(request(2, 401, &headers).is_none());
        assert!(request(1, 1, &headers).is_none());
    }

    fn empty(height: u32, parent: [u8; 32]) -> (Vec<u8>, [u8; 32]) {
        let mut bytes = vec![0; HEADER_V1_LEN + BLOCK_WITNESS_LEN];
        bytes[0] = 1;
        bytes[5..9].copy_from_slice(&height.to_le_bytes());
        bytes[9..41].copy_from_slice(&parent);
        let scheme = SchemeId::MlDsa65;
        bytes[HEADER_V1_LEN] = scheme.wire_value();
        bytes[HEADER_V1_LEN + 1..HEADER_V1_LEN + 3]
            .copy_from_slice(&u16::try_from(scheme.signature_len()).unwrap().to_le_bytes());
        let id = BlockId::of_header_bytes(&bytes[..HEADER_V1_LEN]);
        (bytes, *id.as_bytes())
    }

    #[test]
    fn a_history_page_stops_at_the_line_and_never_supplies_finality() {
        let chain = ChainIdentity {
            chain_id: 3,
            genesis_hash: [7; 32],
            hrp: Hrp::Tice,
        };
        let (first, id) = empty(2, chain.genesis_hash);
        let (second, last) = empty(3, id);
        let mut page = Page {
            preset: [2; 32],
            cursor: (3, last),
            finalized: (32_403, [5; 32]),
            tip: (33_000, [9; 32]),
            blocks: vec![first, second],
        };
        let mut raw = page.encode(&chain).unwrap();
        let decode = |bytes: &[u8]| Page::decode(bytes, &chain, 2, 2);
        assert_eq!(decode(&raw).unwrap(), page);
        assert_eq!(
            raw.len(),
            ENVELOPE + 8 + 2 * (HEADER_V1_LEN + BLOCK_WITNESS_LEN)
        );
        assert!(Page::decode(&raw, &chain, 2, 1).is_none());
        assert!(Page::decode(&raw, &chain, 3, 2).is_none());
        for n in [0, 1, ENVELOPE, raw.len() - 1] {
            assert!(decode(&raw[..n]).is_none());
        }
        raw[120] ^= 1;
        assert!(decode(&raw).is_none());
        page.cursor = (2, id);
        assert!(decode(&page.encode(&chain).unwrap()).is_none());
        page.cursor = (3, last);
        page.finalized.0 -= 1;
        assert!(decode(&page.encode(&chain).unwrap()).is_none());
        page.finalized.0 += 1;
        page.blocks[1][9] ^= 1;
        assert!(decode(&page.encode(&chain).unwrap()).is_none());
        page.blocks[1][9] ^= 1;
        page.blocks[1][41..45].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&page.encode(&chain).unwrap()).is_none());
    }
}
