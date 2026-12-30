//! The file that keeps a relay's record of announced activations across restarts
//! (`<data>/activation-record.json`): what each seated validator's node last stated of the
//! protocol in its hello, and the activation each seated validator's own newest attestation
//! announces ([`heartwood_p2p::activation_record`]). A relay that holds for an
//! activation its software does not know still holds after a restart of the same software,
//! before any peer has spoken to it again; a relay whose new software knows the activation reads
//! the same statements and does not hold.
//!
//! The file is the node's own: written for its user only (as the finality anchor file is), read
//! back only when it is a regular file that gives its group and others no access, of at most
//! [`MAX_BYTES`], of this chain and genesis. Any other file is ignored with a warning, and the
//! record starts empty: the hold then waits for the peers to speak again. A file of the first
//! format, statements only, is read as it was written.
//!
//! The newest attestation of a seat that names no activation (a withdrawal) is kept apart, under
//! `untagged`, with its round only: a release that reads only `attested` still reads the file, and
//! a file without the list reads as one with none. Both lists share the record's bound, and a
//! validator named twice, in one list or across both, makes the file malformed.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use heartwood_p2p::activation_record::{Attested, Kept, Stated};
use heartwood_p2p::tls::NodeId;
use heartwood_primitives::Address;
use serde_json::{Value, json};

/// The file's name in the data directory.
pub const FILE_NAME: &str = "activation-record.json";

/// The largest file read: far above the statements of the most seats.
pub const MAX_BYTES: u64 = 256 * 1024;

/// The file's format: 2 adds the attestations to the statements of 1.
const FORMAT: u64 = 2;

/// The lowercase hex of `bytes`.
fn to_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The 32 bytes of a lowercase hex text of 64 digits.
fn of_hex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    if text.len() != 64 || text.bytes().any(|digit| digit.is_ascii_uppercase()) {
        return None;
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// The file in the data directory `data`.
pub fn path_in(data: &Path) -> PathBuf {
    data.join(FILE_NAME)
}

/// The file's text for the chain `chain_id` of genesis `genesis_hash`.
pub fn text(chain_id: u64, genesis_hash: &[u8; 32], kept: &Kept) -> String {
    let pair = |(height, version): (u32, u16)| json!([height, version]);
    let stated: Vec<Value> = (kept.stated.iter())
        .map(|(node, stated)| {
            json!({
                "nodeId": to_hex(&node.0),
                "protocol": stated.protocol,
                "next": stated.next.map(pair),
                "crossed": stated.crossed.iter().copied().map(pair).collect::<Vec<_>>(),
            })
        })
        .collect();
    let attested: Vec<Value> = (kept.attested.iter())
        .filter_map(|(validator, attested)| {
            let (height, version) = attested.activation?;
            Some(json!({
                "validator": to_hex(validator.as_bytes()),
                "round": attested.round,
                "height": height,
                "version": version,
            }))
        })
        .collect();
    let untagged: Vec<Value> = (kept.attested.iter())
        .filter(|(_, attested)| attested.activation.is_none())
        .map(|(validator, attested)| {
            json!({"validator": to_hex(validator.as_bytes()), "round": attested.round})
        })
        .collect();
    let file = json!({
        "format": FORMAT,
        "chainId": chain_id,
        "genesisHash": to_hex(genesis_hash),
        "stated": stated,
        "attested": attested,
        "untagged": untagged,
    });
    format!("{file}\n")
}

/// Write what the record keeps to `path`, durably; a failure is logged and the record goes on in
/// memory.
pub fn write(path: &Path, chain_id: u64, genesis_hash: &[u8; 32], kept: &Kept) {
    let bytes = text(chain_id, genesis_hash, kept);
    if let Err(error) = heartwood_blockchain::finality_anchor::write_bytes(path, bytes.as_bytes()) {
        heartwood_kernel::warning!(
            "Could not write the record of announced activations to {}: {error}",
            path.display()
        );
    }
}

/// What the file at `path` keeps for the chain `chain_id` of genesis `genesis_hash`: nothing when
/// there is no file; a file that is refused is named in a warning, and gives nothing.
pub fn read(path: &Path, chain_id: u64, genesis_hash: &[u8; 32]) -> Kept {
    match read_checked(path, chain_id, genesis_hash) {
        Ok(entries) => entries,
        Err(why) => {
            heartwood_kernel::warning!(
                "Ignored the record of announced activations {}: {why}",
                path.display()
            );
            Kept::default()
        }
    }
}

fn read_checked(path: &Path, chain_id: u64, genesis_hash: &[u8; 32]) -> Result<Kept, String> {
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Kept::default()),
        metadata => metadata.map_err(|error| error.to_string())?,
    };
    if !metadata.file_type().is_file() {
        return Err("not a regular file".to_owned());
    }
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
        return Err("the file gives its group or others access".to_owned());
    }
    if metadata.len() > MAX_BYTES {
        return Err(format!("longer than {MAX_BYTES} bytes"));
    }
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    parse(&bytes, chain_id, genesis_hash)
}

/// What the file's `bytes` keep, of the chain `chain_id` and genesis `genesis_hash`.
pub fn parse(bytes: &[u8], chain_id: u64, genesis_hash: &[u8; 32]) -> Result<Kept, String> {
    let file: Value = serde_json::from_slice(bytes).map_err(|_| "not JSON".to_owned())?;
    let format = file.get("format").and_then(Value::as_u64);
    if !matches!(format, Some(1 | FORMAT)) {
        return Err("of another format".to_owned());
    }
    if file.get("chainId").and_then(Value::as_u64) != Some(chain_id)
        || file.get("genesisHash").and_then(Value::as_str) != Some(to_hex(genesis_hash).as_str())
    {
        return Err("of another chain".to_owned());
    }
    let list = (file.get("stated").and_then(Value::as_array)).ok_or_else(malformed)?;
    let stated = (list.iter())
        .map(|entry| statement(entry).ok_or_else(malformed))
        .collect::<Result<_, _>>()?;
    let mut attested: Vec<(Address, Attested)> = match (format, file.get("attested")) {
        (Some(1), None) => Vec::new(),
        (Some(FORMAT), Some(Value::Array(list))) => (list.iter())
            .map(|entry| attestation(entry).ok_or_else(malformed))
            .collect::<Result<_, _>>()?,
        _ => return Err(malformed()),
    };
    match (format, file.get("untagged")) {
        (_, None) => {}
        (Some(FORMAT), Some(Value::Array(list))) => {
            for entry in list {
                attested.push(withdrawal(entry).ok_or_else(malformed)?);
            }
        }
        _ => return Err(malformed()),
    }
    // A validator has one newest attestation: one named twice, in a list or across both, is a bad
    // entry.
    let mut named = std::collections::BTreeSet::new();
    if !attested
        .iter()
        .all(|(validator, _)| named.insert(*validator))
    {
        return Err(malformed());
    }
    Ok(Kept { stated, attested })
}

fn malformed() -> String {
    "a statement is malformed".to_owned()
}

/// One statement of the file, when it reads as one.
fn statement(entry: &Value) -> Option<(NodeId, Stated)> {
    let node = of_hex(entry.get("nodeId")?.as_str()?)?;
    let protocol = u16::try_from(entry.get("protocol")?.as_u64()?).ok()?;
    let next = match entry.get("next")? {
        Value::Null => None,
        pair => Some(activation(pair)?),
    };
    // A file written before the seats that crossed were kept by what they announced has no
    // "crossed": it reads as none, and a `next` kept after the crossing still counts.
    let crossed = match entry.get("crossed") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => (list.iter()).map(activation).collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    Some((
        NodeId(node),
        Stated {
            protocol,
            next,
            crossed,
        },
    ))
}

/// An activation of the file, `[height, version]`, when it reads as one.
fn activation(pair: &Value) -> Option<(u32, u16)> {
    match pair.as_array()?.as_slice() {
        [height, version] => Some((
            u32::try_from(height.as_u64()?).ok()?,
            u16::try_from(version.as_u64()?).ok()?,
        )),
        _ => None,
    }
}

/// One attestation of the file, when it reads as one.
fn attestation(entry: &Value) -> Option<(Address, Attested)> {
    let validator = Address::from_bytes(of_hex(entry.get("validator")?.as_str()?)?);
    let number = |key: &str| entry.get(key)?.as_u64();
    let round = u32::try_from(number("round")?).ok()?;
    let height = u32::try_from(number("height")?).ok()?;
    let version = u16::try_from(number("version")?).ok()?;
    let activation = Some((height, version));
    Some((validator, Attested { round, activation }))
}

/// One attestation of the file that names no activation, when it reads as one.
fn withdrawal(entry: &Value) -> Option<(Address, Attested)> {
    let validator = Address::from_bytes(of_hex(entry.get("validator")?.as_str()?)?);
    let round = u32::try_from(entry.get("round")?.as_u64()?).ok()?;
    let activation = None;
    Some((validator, Attested { round, activation }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: [u8; 32] = [9; 32];

    fn scratch(name: &str) -> PathBuf {
        let data = std::env::temp_dir().join(format!("heartwood-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        fs::create_dir_all(&data).unwrap();
        data
    }

    fn entries() -> Kept {
        let stated = vec![
            (
                NodeId([1; 32]),
                Stated {
                    protocol: 2,
                    next: Some((36_000, 3)),
                    crossed: Vec::new(),
                },
            ),
            (
                NodeId([2; 32]),
                Stated {
                    protocol: 3,
                    next: Some((50_000, 4)),
                    crossed: vec![(36_000, 3)],
                },
            ),
        ];
        let attested = vec![
            (
                Address::from_bytes([3; 32]),
                Attested {
                    round: 700,
                    activation: Some((36_000, 3)),
                },
            ),
            (
                Address::from_bytes([4; 32]),
                Attested {
                    round: 701,
                    activation: None,
                },
            ),
        ];
        Kept { stated, attested }
    }

    #[test]
    fn a_validator_named_twice_is_a_bad_entry_in_one_list_or_across_both() {
        let file: Value = serde_json::from_str(&text(7, &GENESIS, &entries())).unwrap();
        assert!(parse(file.to_string().as_bytes(), 7, &GENESIS).is_ok());
        let tagged = file["attested"][0].clone();
        let untagged = file["untagged"][0].clone();
        let mut later = tagged.clone();
        later["round"] = json!(702);
        let mut also = untagged.clone();
        also["round"] = json!(703);
        let mut both = untagged.clone();
        both["validator"] = tagged["validator"].clone();
        for (attested, withdrawn) in [
            (json!([tagged.clone(), later]), json!([untagged.clone()])),
            (json!([tagged.clone()]), json!([untagged.clone(), also])),
            (json!([tagged.clone()]), json!([untagged.clone(), both])),
        ] {
            let mut twice = file.clone();
            twice["attested"] = attested;
            twice["untagged"] = withdrawn;
            assert_eq!(
                parse(twice.to_string().as_bytes(), 7, &GENESIS),
                Err(malformed()),
                "{twice}"
            );
        }
    }

    #[test]
    fn a_withdrawal_is_kept_apart_so_a_reader_of_the_attested_list_alone_reads_the_file() {
        let text = text(7, &GENESIS, &entries());
        let file: Value = serde_json::from_str(&text).unwrap();
        // Every entry of `attested` is whole, as a release that knows no `untagged` reads it.
        let attested = file["attested"].as_array().unwrap();
        assert_eq!(attested.len(), 1);
        assert!(attested[0]["height"].is_u64() && attested[0]["version"].is_u64());
        assert_eq!(
            file["untagged"],
            json!([{"validator": to_hex(&[4; 32]), "round": 701}])
        );
        // A file written without the list (by such a release) reads as one with none.
        let mut without = file.clone();
        without.as_object_mut().unwrap().remove("untagged");
        let read = parse(without.to_string().as_bytes(), 7, &GENESIS).unwrap();
        assert_eq!(read.attested, entries().attested[..1]);
        // A malformed entry is refused as any other.
        let mut cut = file;
        cut["untagged"] = json!([{"round": 3}]);
        assert!(parse(cut.to_string().as_bytes(), 7, &GENESIS).is_err());
    }

    #[test]
    fn the_statements_come_back_from_the_file_as_written() {
        let dir = scratch("activation-file-back");
        let path = path_in(&dir);
        write(&path, 7, &GENESIS, &entries());
        assert_eq!(read(&path, 7, &GENESIS), entries());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_statement_without_the_crossed_list_reads_as_crossing_nothing() {
        let entry = json!({"nodeId": to_hex(&[1; 32]), "protocol": 3, "next": [36_000, 3]});
        let (_, stated) = statement(&entry).unwrap();
        assert!(stated.crossed.is_empty());
        let bad =
            json!({"nodeId": to_hex(&[1; 32]), "protocol": 3, "next": null, "crossed": [[1]]});
        assert!(statement(&bad).is_none());
    }

    #[test]
    fn a_file_of_another_chain_or_a_shared_file_gives_nothing() {
        let dir = scratch("activation-file-refused");
        let path = path_in(&dir);
        assert_eq!(read(&path, 7, &GENESIS), Kept::default(), "no file");
        write(&path, 7, &GENESIS, &entries());
        assert_eq!(read(&path, 8, &GENESIS), Kept::default(), "another chain");
        assert_eq!(read(&path, 7, &[8; 32]), Kept::default(), "another genesis");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                read(&path, 7, &GENESIS),
                Kept::default(),
                "readable by others"
            );
        }
        let malformed = br#"{"format":1,"chainId":7,"genesisHash":"x","stated":[]}"#;
        assert!(parse(malformed, 7, &GENESIS).is_err());
        let empty = text(7, &GENESIS, &Kept::default());
        let text = empty.replace("\"stated\":[]", "\"stated\":[{\"nodeId\":\"01\"}]");
        assert!(parse(text.as_bytes(), 7, &GENESIS).is_err());
        // The second format must list its attestations, each one whole.
        let none = empty
            .replace(",\"attested\":[]", "")
            .replace("\"attested\":[],", "");
        assert!(parse(none.as_bytes(), 7, &GENESIS).is_err());
        let cut = empty.replace("\"attested\":[]", "\"attested\":[{\"round\":3}]");
        assert!(parse(cut.as_bytes(), 7, &GENESIS).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_of_the_first_format_gives_its_statements() {
        let kept = entries();
        let first = json!({
            "format": 1,
            "chainId": 7,
            "genesisHash": to_hex(&GENESIS),
            "stated": [
                {"nodeId": to_hex(&[1; 32]), "protocol": 2, "next": [36_000, 3]},
                {"nodeId": to_hex(&[2; 32]), "protocol": 3, "next": null},
            ],
        });
        let read = parse(first.to_string().as_bytes(), 7, &GENESIS).unwrap();
        let statement = |protocol, next| Stated {
            protocol,
            next,
            crossed: Vec::new(),
        };
        assert_eq!(
            read.stated,
            [
                (NodeId([1; 32]), statement(2, Some((36_000, 3)))),
                (NodeId([2; 32]), statement(3, None)),
            ]
        );
        assert!(read.attested.is_empty());
        // The first format with attestations is no file of either.
        let mixed = text(7, &GENESIS, &kept).replace("\"format\":2", "\"format\":1");
        assert!(parse(mixed.as_bytes(), 7, &GENESIS).is_err());
        let later = text(7, &GENESIS, &kept).replace("\"format\":2", "\"format\":3");
        assert!(parse(later.as_bytes(), 7, &GENESIS).is_err());
    }
}
