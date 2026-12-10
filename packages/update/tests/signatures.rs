//! The release keys, the detached ML-DSA-65 signatures, SHA256SUMS and the channel file.

mod support;

use heartwood_primitives::hash::sha256;
use heartwood_update::channel::{Channel, parse_utc};
use heartwood_update::keys::{self, PRIMARY_SPKI, STANDBY_SPKI, public_key_of_spki};
use heartwood_update::staging::DirSource;
use heartwood_update::sums::{archive_name, signed_archive_hash};
use heartwood_update::{TrustedKeys, UpdateError, hex};
use support::{NOW, TempDir, TestKey, channel_text, tag, write_channel};

const GOLDEN_SPKI: &[u8] = include_bytes!("golden/openssl-test.spki.der");
const GOLDEN_SUMS: &[u8] = include_bytes!("golden/SHA256SUMS");
const GOLDEN_SIGNATURE: &[u8] = include_bytes!("golden/SHA256SUMS.mldsa65.sig");

#[test]
fn the_pinned_keys_are_the_owners_primary_and_standby_keys() {
    assert_eq!(
        hex(&sha256(PRIMARY_SPKI)),
        "62bf76052765edd245524b3985fb17289f5c35feb118444e213073a817fbe190"
    );
    assert_eq!(
        hex(&sha256(STANDBY_SPKI)),
        "f7a3487d637f6cbe18ef6217018f5d31451bbff24fe20e5f72c215a3493cb931"
    );
    let pinned = TrustedKeys::pinned().unwrap();
    assert_eq!(pinned.slot_names(), ["primary", "standby"]);
    for spki in [PRIMARY_SPKI, STANDBY_SPKI] {
        let key = public_key_of_spki("pinned", spki).unwrap();
        assert_eq!(key.as_bytes(), &spki[22..]);
    }
}

#[test]
fn a_signature_made_by_openssl_pkeyutl_rawin_verifies() {
    // tests/golden: a throwaway ML-DSA-65 key made by `openssl genpkey -algorithm ML-DSA-65` (its
    // private half deleted), and `openssl pkeyutl -sign -rawin` over SHA256SUMS: the format the
    // release procedure makes.
    let keys = TrustedKeys::from_spki(&[("openssl", GOLDEN_SPKI)]).unwrap();
    assert_eq!(
        keys.verify("SHA256SUMS", GOLDEN_SUMS, GOLDEN_SIGNATURE),
        Ok("openssl")
    );
    let (digest, slot) = signed_archive_hash(
        GOLDEN_SUMS,
        GOLDEN_SIGNATURE,
        &keys,
        &tag("v0.1.0-testnet.3"),
    )
    .unwrap();
    assert_eq!(slot, "openssl");
    assert_eq!(
        hex(&digest),
        "d9a1b7d3c1a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7"
    );
    // One changed byte of the file, or the pinned keys in place of the one that signed: refused.
    let mut changed = GOLDEN_SUMS.to_vec();
    changed[0] ^= 1;
    assert_eq!(
        keys.verify("SHA256SUMS", &changed, GOLDEN_SIGNATURE),
        Err(UpdateError::BadSignature("SHA256SUMS".to_owned()))
    );
    assert_eq!(
        TrustedKeys::pinned()
            .unwrap()
            .verify("SHA256SUMS", GOLDEN_SUMS, GOLDEN_SIGNATURE),
        Err(UpdateError::BadSignature("SHA256SUMS".to_owned()))
    );
}

#[test]
fn either_slot_may_sign_and_another_key_may_not() {
    let (current, next, stranger) = (TestKey::new(), TestKey::new(), TestKey::new());
    let keys = TrustedKeys::from_keys(vec![
        ("primary".to_owned(), current.public.clone()),
        ("standby".to_owned(), next.public.clone()),
    ]);
    let message = b"the exact bytes";
    assert_eq!(
        keys.verify("file", message, &current.sign(message)),
        Ok("primary")
    );
    assert_eq!(
        keys.verify("file", message, &next.sign(message)),
        Ok("standby")
    );
    assert_eq!(
        keys.verify("file", message, &stranger.sign(message)),
        Err(UpdateError::BadSignature("file".to_owned()))
    );
    assert_eq!(
        keys.verify("file", message, b"not a signature"),
        Err(UpdateError::BadSignature("file".to_owned()))
    );
}

#[test]
fn a_key_file_that_is_not_an_ml_dsa_65_key_is_refused() {
    assert_eq!(
        keys::public_key_of_spki("short", &PRIMARY_SPKI[..100]).err(),
        Some(UpdateError::BadKey("short".to_owned()))
    );
    let mut other_algorithm = PRIMARY_SPKI.to_vec();
    other_algorithm[16] = 0x11; // ML-DSA-44's object identifier
    assert!(public_key_of_spki("oid", &other_algorithm).is_err());
}

#[test]
fn sha256sums_gives_the_hash_of_the_archive_of_the_tag() {
    let key = TestKey::new();
    let keys = key.trusted();
    let wanted = tag("v0.1.0-testnet.3");
    assert_eq!(
        archive_name(&wanted),
        "heartwood-v0.1.0-testnet.3-x86_64-unknown-linux-gnu.tar.gz"
    );
    let line = |digest: &str, name: &str| format!("{digest}  {name}\n");
    let good = format!(
        "{}{}",
        line(&"11".repeat(32), "join-bundle.tar.gz"),
        line(&"22".repeat(32), &archive_name(&wanted))
    );
    let (digest, _) =
        signed_archive_hash(good.as_bytes(), &key.sign(good.as_bytes()), &keys, &wanted).unwrap();
    assert_eq!(digest, [0x22; 32]);
    // The binary-mode marker of sha256sum is read too.
    let binary_mode = format!("{} *{}\n", "33".repeat(32), archive_name(&wanted));
    let (digest, _) = signed_archive_hash(
        binary_mode.as_bytes(),
        &key.sign(binary_mode.as_bytes()),
        &keys,
        &wanted,
    )
    .unwrap();
    assert_eq!(digest, [0x33; 32]);

    let refused = |text: String, tag_text: &str| {
        signed_archive_hash(
            text.as_bytes(),
            &key.sign(text.as_bytes()),
            &keys,
            &tag(tag_text),
        )
        .unwrap_err()
    };
    // The signed list of another tag does not serve this one.
    assert_eq!(
        refused(good.clone(), "v0.1.0-testnet.4"),
        UpdateError::Sums(
            "heartwood-v0.1.0-testnet.4-x86_64-unknown-linux-gnu.tar.gz is not listed".to_owned()
        )
    );
    let twice = format!("{good}{}", line(&"44".repeat(32), &archive_name(&wanted)));
    assert!(
        matches!(refused(twice, "v0.1.0-testnet.3"), UpdateError::Sums(m) if m.contains("twice"))
    );
    let malformed = format!("{good}not a line\n");
    assert!(
        matches!(refused(malformed, "v0.1.0-testnet.3"), UpdateError::Sums(m) if m.contains("line 3"))
    );
    // A list signed by a key that is not trusted.
    let stranger = TestKey::new();
    assert_eq!(
        signed_archive_hash(
            good.as_bytes(),
            &stranger.sign(good.as_bytes()),
            &keys,
            &wanted
        ),
        Err(UpdateError::BadSignature("SHA256SUMS".to_owned()))
    );
}

#[test]
fn utc_times_are_read_exactly() {
    assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_utc("2026-12-11T18:00:00Z"), Some(NOW));
    assert_eq!(parse_utc("2028-02-29T00:00:00Z"), Some(1_835_395_200));
    for text in [
        "2026-12-11 18:00:00Z",
        "2026-12-11T18:00:00",
        "2026-12-11T18:00:00+00:00",
        "2027-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-12-11T24:00:00Z",
        "1969-12-31T23:59:59Z",
    ] {
        assert_eq!(parse_utc(text), None, "{text}");
    }
}

fn open(text: &str, key: &TestKey, network: &str, now: u64) -> Result<Channel, UpdateError> {
    Channel::open(
        text.as_bytes(),
        &key.sign(text.as_bytes()),
        &key.trusted(),
        network,
        now,
    )
}

const ISSUED: &str = "2026-12-11T00:00:00Z";
const EXPIRES: &str = "2027-06-09T00:00:00Z";

#[test]
fn a_signed_channel_file_names_the_newest_and_lowest_release() {
    let key = TestKey::new();
    let text = channel_text(
        "testnet",
        "v0.1.0-testnet.10",
        "v0.1.0-testnet.2",
        ISSUED,
        EXPIRES,
    );
    let channel = open(&text, &key, "testnet", NOW).unwrap();
    assert_eq!(channel.newest, tag("v0.1.0-testnet.10"));
    assert_eq!(channel.lowest_supported, tag("v0.1.0-testnet.2"));
    assert_eq!(channel.signed_by, "test");
    assert!(!channel.expired);
    assert!(channel.current().is_ok());
    // Read from a release directory, as `--release-dir` and the download do.
    let dir = TempDir::new("channel");
    write_channel(dir.path(), "testnet", &text, &key);
    let fetched = Channel::fetch(
        &mut DirSource(dir.path().to_path_buf()),
        &key.trusted(),
        "testnet",
        NOW,
    )
    .unwrap();
    assert_eq!(fetched, channel);
    let mainnet = channel_text("mainnet", "v0.2.0", "v0.1.0", ISSUED, EXPIRES);
    assert_eq!(
        open(&mainnet, &key, "mainnet", NOW).unwrap().newest,
        tag("v0.2.0")
    );
}

#[test]
fn an_expired_channel_file_is_stale_never_up_to_date() {
    let key = TestKey::new();
    let text = channel_text(
        "testnet",
        "v0.1.0-testnet.3",
        "v0.1.0-testnet.2",
        ISSUED,
        EXPIRES,
    );
    let after = parse_utc(EXPIRES).unwrap();
    let channel = open(&text, &key, "testnet", after).unwrap();
    assert!(channel.expired);
    let error = channel.current().unwrap_err();
    assert_eq!(
        error.to_string(),
        "channel file is stale (issued 2026-12-11T00:00:00Z): the release list may be withheld"
    );
}

#[test]
fn a_channel_file_that_cannot_be_trusted_is_refused() {
    let key = TestKey::new();
    let text = channel_text(
        "testnet",
        "v0.1.0-testnet.3",
        "v0.1.0-testnet.2",
        ISSUED,
        EXPIRES,
    );
    // Signed by another key; the signature file missing from the release directory.
    let stranger = TestKey::new();
    assert_eq!(
        Channel::open(
            text.as_bytes(),
            &stranger.sign(text.as_bytes()),
            &key.trusted(),
            "testnet",
            NOW
        ),
        Err(UpdateError::BadSignature("channel-testnet.json".to_owned()))
    );
    let dir = TempDir::new("channel-missing");
    std::fs::write(dir.join("channel-testnet.json"), &text).unwrap();
    assert!(matches!(
        Channel::fetch(
            &mut DirSource(dir.path().to_path_buf()),
            &key.trusted(),
            "testnet",
            NOW
        ),
        Err(UpdateError::Channel(m)) if m.contains("channel-testnet.json.mldsa65.sig cannot be read")
            && m.contains("the file is not there")
    ));
    // The file of another network.
    assert!(
        matches!(open(&text, &key, "mainnet", NOW), Err(UpdateError::Channel(m)) if m.contains("testnet network"))
    );
}

#[test]
fn a_channel_file_with_wrong_contents_is_refused() {
    let key = TestKey::new();
    let channel = |newest: &str, lowest: &str, issued: &str, expires: &str| {
        open(
            &channel_text("testnet", newest, lowest, issued, expires),
            &key,
            "testnet",
            NOW,
        )
    };
    assert!(matches!(
        channel("v0.1.0", "v0.1.0-testnet.2", ISSUED, EXPIRES),
        Err(UpdateError::WrongTrack { .. })
    ));
    assert!(matches!(
        channel("v0.1.0-testnet.2", "v0.1.0-testnet.3", ISSUED, EXPIRES),
        Err(UpdateError::Channel(m)) if m.contains("above the newest")
    ));
    assert!(matches!(
        channel("v0.1.0-testnet.3", "v0.1.0-testnet.2", ISSUED, "2027-06-10T00:00:01Z"),
        Err(UpdateError::Channel(m)) if m.contains("180 days")
    ));
    assert!(matches!(
        channel("v0.1.0-testnet.3", "v0.1.0-testnet.2", EXPIRES, ISSUED),
        Err(UpdateError::Channel(m)) if m.contains("180 days")
    ));
    assert!(matches!(
        channel("v0.1.0-testnet.3", "v0.1.0-testnet.2", "2026-12-13T00:00:00Z", "2027-01-13T00:00:00Z"),
        Err(UpdateError::Channel(m)) if m.contains("clock")
    ));
    assert!(matches!(
        channel("v0.1.0-testnet.3", "v0.1.0-testnet.2", "yesterday", EXPIRES),
        Err(UpdateError::Channel(m)) if m.contains("issued")
    ));
    let extra = r#"{"format": 1, "network": "testnet", "newest": "v0.1.0-testnet.3", "lowest_supported": "v0.1.0-testnet.2", "issued": "2026-12-11T00:00:00Z", "expires": "2027-06-09T00:00:00Z", "mirror": "x"}"#;
    assert!(matches!(
        open(extra, &key, "testnet", NOW),
        Err(UpdateError::Channel(_))
    ));
    let format_two = extra
        .replace(r#""format": 1"#, r#""format": 2"#)
        .replace(r#", "mirror": "x""#, "");
    assert!(
        matches!(open(&format_two, &key, "testnet", NOW), Err(UpdateError::Channel(m)) if m.contains("format"))
    );
}
