//! The hello: the first frame each side sends after the TLS handshake and the WebSocket upgrade
//! (`docs/spec/wire.md`, "The hello").
//!
//! Layout (`has_validator` decides the offsets after it): `u8 layout` (1), `u64 chain_id`,
//! `[32] genesis_hash`, `u16 protocol_version`, `u32 next_height`, `u16 next_protocol_version`,
//! `[32] node_id`, `u8 has_validator`, `[32] validator` when set, `u16 p2p_port`, `u16 api_port`,
//! `u16 indexer_port`, `u8 version_len` (1 to 32) and the printable-ASCII `version`.
//!
//! The layout is the specification's: every integer is little-endian, the size is 90 to 153 bytes,
//! and a hello that is cut short, has bytes left over, has another `layout`, a `has_validator`
//! above 1, a protocol version of 0, a half-set activation or a version outside its limits does
//! not parse. [`decode`] judges the bytes' format only; whether the values are acceptable is the
//! caller's (`heartwood-p2p`'s `handshake`).

use thiserror::Error;

use crate::attestation::version_is_valid;

/// The layout byte of the hello.
pub const LAYOUT: u8 = 1;
/// The shortest hello: no validator and a one-byte version.
pub const MIN_LEN: usize = 90;
/// The longest hello: a validator and a 32-byte version.
pub const MAX_LEN: usize = 153;
pub use crate::attestation::MAX_VERSION_LEN;

/// What a hello states. Whether the values are acceptable (chain id, genesis hash, node id,
/// protocol compatibility) is checked after the hello is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// The network's chain id.
    pub chain_id: u64,
    /// The genesis hash.
    pub genesis_hash: [u8; 32],
    /// The protocol version of the latest milestone entry at or below the sender's tip, 1 to 65,535.
    pub protocol_version: u16,
    /// The height and protocol version of the next scheduled activation, if any.
    pub next: Option<(u32, u16)>,
    /// The sender's node id.
    pub node_id: [u8; 32],
    /// The validator address the sender claims, if any.
    pub validator: Option<[u8; 32]>,
    /// The listening peer-to-peer port; 0 offers no service.
    pub p2p_port: u16,
    /// The node API port; 0 offers no service.
    pub api_port: u16,
    /// The indexer port; 0 offers no service.
    pub indexer_port: u16,
    /// The software version, 1 to 32 printable ASCII bytes.
    pub version: String,
}

impl Hello {
    /// The protocol version in force at `height` according to this hello: [`version_at`] of its
    /// two fields. The caller passes the height it judges (the block after the tip) and compares the
    /// two sides' answers for equality; the heights on both sides are the raw entry heights that a
    /// hello carries, and this function does not move one to the block at which the entry takes
    /// effect.
    pub fn protocol_version_at(&self, height: u32) -> u16 {
        version_at(self.protocol_version, self.next, height)
    }
}

/// The protocol version in force at `height` for a node that states `protocol_version` and the
/// scheduled activation `next`: the announced version from its height on, `protocol_version`
/// below it and when nothing is announced. This is the one computation of a version at a height
/// from the two fields of a hello: the relay applies it to its own facts and to a forger's hello
/// at the height of the block after its tip, and states the forger link's rule with it (the
/// versions are equal there, or the round is refused). `next` and the heights of a node's own
/// entries are raw entry heights on both sides, not effective heights.
pub fn version_at(protocol_version: u16, next: Option<(u32, u16)>, height: u32) -> u16 {
    match next {
        Some((from, version)) if height >= from => version,
        _ => protocol_version,
    }
}

/// A hello that does not parse (`bad_hello`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("bad_hello")]
pub struct BadHello;

/// The bytes of `hello`; [`BadHello`] when a field is outside its limits: a protocol version of 0,
/// an activation with a height or a version of 0, or a version outside 1 to 32 printable ASCII
/// bytes.
pub fn encode(hello: &Hello) -> Result<Vec<u8>, BadHello> {
    let (next_height, next_version) = match hello.next {
        None => (0, 0),
        Some((0, _)) | Some((_, 0)) => return Err(BadHello),
        Some(next) => next,
    };
    if hello.protocol_version == 0 || !version_is_valid(hello.version.as_bytes()) {
        return Err(BadHello);
    }
    let mut out = Vec::with_capacity(MAX_LEN);
    out.push(LAYOUT);
    out.extend_from_slice(&hello.chain_id.to_le_bytes());
    out.extend_from_slice(&hello.genesis_hash);
    out.extend_from_slice(&hello.protocol_version.to_le_bytes());
    out.extend_from_slice(&next_height.to_le_bytes());
    out.extend_from_slice(&next_version.to_le_bytes());
    out.extend_from_slice(&hello.node_id);
    match &hello.validator {
        Some(validator) => {
            out.push(1);
            out.extend_from_slice(validator);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&hello.p2p_port.to_le_bytes());
    out.extend_from_slice(&hello.api_port.to_le_bytes());
    out.extend_from_slice(&hello.indexer_port.to_le_bytes());
    // The version's length was checked above: 1 to 32.
    out.push(u8::try_from(hello.version.len()).map_err(|_| BadHello)?);
    out.extend_from_slice(hello.version.as_bytes());
    Ok(out)
}

/// A read position over the bytes of a hello: each read is checked against the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], BadHello> {
        let (head, rest) = self.0.split_at_checked(count).ok_or(BadHello)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BadHello> {
        self.take(N)?.try_into().map_err(|_| BadHello)
    }

    fn u8(&mut self) -> Result<u8, BadHello> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, BadHello> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, BadHello> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, BadHello> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}

/// The hello in `bytes`; [`BadHello`] for a cut or longer hello, another layout, a `has_validator`
/// above 1, a protocol version of 0, a half-set activation or a version outside its limits.
pub fn decode(bytes: &[u8]) -> Result<Hello, BadHello> {
    if !(MIN_LEN..=MAX_LEN).contains(&bytes.len()) {
        return Err(BadHello);
    }
    let mut reader = Reader(bytes);
    if reader.u8()? != LAYOUT {
        return Err(BadHello);
    }
    let chain_id = reader.u64()?;
    let genesis_hash = reader.array()?;
    let protocol_version = reader.u16()?;
    let (next_height, next_version) = (reader.u32()?, reader.u16()?);
    let node_id = reader.array()?;
    let validator = match reader.u8()? {
        0 => None,
        1 => Some(reader.array()?),
        _ => return Err(BadHello),
    };
    let (p2p_port, api_port, indexer_port) = (reader.u16()?, reader.u16()?, reader.u16()?);
    let version_len = usize::from(reader.u8()?);
    let version = reader.take(version_len)?;
    // Nothing may follow the version.
    if !reader.0.is_empty() || protocol_version == 0 || !version_is_valid(version) {
        return Err(BadHello);
    }
    let next = match (next_height, next_version) {
        (0, 0) => None,
        (0, _) | (_, 0) => return Err(BadHello),
        (height, version) => Some((height, version)),
    };
    Ok(Hello {
        chain_id,
        genesis_hash,
        protocol_version,
        next,
        node_id,
        validator,
        p2p_port,
        api_port,
        indexer_port,
        // Printable ASCII was checked above, so this is valid UTF-8.
        version: String::from_utf8(version.to_vec()).map_err(|_| BadHello)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The specification this module implements, read at build time.
    const SPEC: &str = include_str!("../../../docs/spec/wire.md");

    /// The `name = value` lines of the specification's example block `block`.
    fn example(block: &str) -> Vec<(String, String)> {
        let fence = format!("```example {block}\n");
        let body = SPEC
            .split(&fence)
            .nth(1)
            .and_then(|rest| rest.split("\n```").next())
            .expect("the example block");
        body.lines()
            .filter_map(|line| line.split_once(" = "))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    fn field(block: &[(String, String)], name: &str) -> String {
        block
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .expect("a field")
    }

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        unhex_vec(text).try_into().expect("the length")
    }

    fn unhex_vec(text: &str) -> Vec<u8> {
        hex::decode(text).expect("hex")
    }

    /// The hello of the specification's example, built from its stated values.
    fn example_hello(validator: Option<[u8; 32]>, next: Option<(u32, u16)>, ports: u16) -> Hello {
        let identity = example("node_identity");
        let genesis = field(&example("attestation"), "context");
        Hello {
            chain_id: 27_668,
            genesis_hash: unhex(&genesis),
            protocol_version: 1,
            next,
            node_id: unhex(&field(&identity, "node_id")),
            validator,
            p2p_port: if ports == 0 { 0 } else { 27_668 },
            api_port: if ports == 0 { 0 } else { 27_669 },
            indexer_port: if ports == 0 { 0 } else { 27_670 },
            version: "0.4.2".to_owned(),
        }
    }

    #[test]
    fn the_protocol_version_at_a_height_follows_the_announced_activation() {
        let plain = example_hello(None, None, 1);
        assert_eq!(plain.protocol_version_at(1), 1);
        assert_eq!(plain.protocol_version_at(u32::MAX), 1);
        let announcing = example_hello(None, Some((1000, 2)), 1);
        assert_eq!(announcing.protocol_version_at(999), 1);
        assert_eq!(announcing.protocol_version_at(1000), 2);
        assert_eq!(announcing.protocol_version_at(1001), 2);
        // The method is the free function applied to the hello's two fields.
        for hello in [&plain, &announcing] {
            for height in [1, 999, 1000, 1001, u32::MAX] {
                let (version, next) = (hello.protocol_version, hello.next);
                assert_eq!(
                    hello.protocol_version_at(height),
                    version_at(version, next, height)
                );
            }
        }
    }

    #[test]
    fn the_two_hellos_of_the_specification_encode_and_decode() {
        let block = example("hello");
        let plain = example_hello(None, None, 1);
        let forger = example_hello(Some([0x61; 32]), Some((1000, 2)), 0);
        for (name, hello) in [("plain", plain), ("forger", forger)] {
            let bytes = unhex_vec(&field(&block, &format!("hello_{name}_hex")));
            let length: usize = field(&block, &format!("hello_{name}_length"))
                .parse()
                .expect("a length");
            assert_eq!(bytes.len(), length, "{name}");
            assert_eq!(encode(&hello).expect("encodes"), bytes, "{name}");
            assert_eq!(decode(&bytes).expect("decodes"), hello, "{name}");
        }
    }

    /// A small deterministic generator, so that the cases do not depend on a test library.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 24
        }

        fn bytes<const N: usize>(&mut self) -> [u8; N] {
            std::array::from_fn(|_| self.next().to_le_bytes()[0])
        }
    }

    fn generated(rng: &mut Lcg) -> Hello {
        let flag = |rng: &mut Lcg| rng.next().is_multiple_of(2);
        let version_len = usize::try_from(rng.next() % 32).expect("small") + 1;
        let version = (0..version_len)
            .map(|_| char::from(0x20 + u8::try_from(rng.next() % 95).expect("small")))
            .collect();
        let next = flag(rng).then(|| {
            (
                u32::try_from(rng.next() % u64::from(u32::MAX)).expect("small") + 1,
                u16::try_from(rng.next() % 65_535).expect("small") + 1,
            )
        });
        Hello {
            chain_id: rng.next(),
            genesis_hash: rng.bytes(),
            protocol_version: u16::try_from(rng.next() % 65_535).expect("small") + 1,
            next,
            node_id: rng.bytes(),
            validator: flag(rng).then(|| rng.bytes()),
            p2p_port: u16::from_le_bytes(rng.bytes()),
            api_port: u16::from_le_bytes(rng.bytes()),
            indexer_port: u16::from_le_bytes(rng.bytes()),
            version,
        }
    }

    #[test]
    fn a_hello_survives_a_round_trip_and_keeps_to_its_size_limits() {
        let mut rng = Lcg(7);
        let (mut shortest, mut longest) = (usize::MAX, 0);
        for _ in 0..4_000 {
            let hello = generated(&mut rng);
            let bytes = encode(&hello).expect("a valid hello encodes");
            assert!((MIN_LEN..=MAX_LEN).contains(&bytes.len()));
            let validator = hello.validator.map_or(0, |_| 32);
            assert_eq!(bytes.len(), 89 + validator + hello.version.len());
            assert_eq!(decode(&bytes).expect("it decodes"), hello);
            (shortest, longest) = (shortest.min(bytes.len()), longest.max(bytes.len()));
        }
        // The extremes of the size range are reached by hand: a one-byte version with no
        // validator, a 32-byte version with one.
        let mut hello = example_hello(None, None, 1);
        hello.version = "x".to_owned();
        assert_eq!(encode(&hello).expect("encodes").len(), MIN_LEN);
        hello.validator = Some([9; 32]);
        hello.version = "x".repeat(MAX_VERSION_LEN);
        assert_eq!(encode(&hello).expect("encodes").len(), MAX_LEN);
        assert!(shortest < longest);
    }

    #[test]
    fn a_hello_the_limits_do_not_allow_is_not_written() {
        let good = example_hello(None, None, 1);
        let refused = |change: &dyn Fn(&mut Hello)| {
            let mut hello = good.clone();
            change(&mut hello);
            assert_eq!(encode(&hello), Err(BadHello));
        };
        refused(&|h| h.protocol_version = 0);
        refused(&|h| h.next = Some((0, 2)));
        refused(&|h| h.next = Some((1000, 0)));
        refused(&|h| h.version = String::new());
        refused(&|h| h.version = "x".repeat(MAX_VERSION_LEN + 1));
        refused(&|h| h.version = "0.4.\u{7f}".to_owned());
        refused(&|h| h.version = "0.4.\u{e9}".to_owned());
        refused(&|h| h.version = "0.4.\n".to_owned());
        assert!(encode(&good).is_ok());
    }
}
