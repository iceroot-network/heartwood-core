use heartwood_primitives::Address;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;

use super::*;

fn address(last: u8) -> Address {
    let mut bytes = [0u8; 32];
    bytes[31] = last;
    Address::from_bytes(bytes)
}

/// `assets.md` section 3, the example `unicode_table`: 22 ranges, 4,245 code points, and the
/// SHA-256 of the ranges written `LO-HI` in upper-case hexadecimal, joined by commas.
#[test]
fn the_refused_table_is_the_specifications() {
    let text: Vec<String> = REFUSED_CODE_POINTS
        .iter()
        .map(|(low, high)| format!("{low:X}-{high:X}"))
        .collect();
    let count: u32 = REFUSED_CODE_POINTS
        .iter()
        .map(|(low, high)| high - low + 1)
        .sum();
    assert_eq!(REFUSED_CODE_POINTS.len(), 22);
    assert_eq!(count, 4_245);
    assert_eq!(
        hex::encode(&sha256(text.join(",").as_bytes())),
        "a6f57794edb333bf75ed4061db1614a5d2f68e947e54c27e75b7849a5015b56b"
    );
    assert!(
        REFUSED_CODE_POINTS
            .windows(2)
            .all(|pair| pair[0].1 < pair[1].0)
    );
}

#[test]
fn names_follow_the_length_and_space_rules() {
    let longest = "x".repeat(32);
    for good in [
        "a",
        "Gold",
        "Gold Coin",
        "a b c d",
        longest.as_str(),
        "Ünïcödé",
        "e\u{301}",
    ] {
        let name = AssetName::parse(good.as_bytes()).expect(good);
        assert_eq!(name.as_str(), good);
    }
    let long = "x".repeat(33);
    for bad in ["", " ", "  ", " Gold", "Gold ", "Go  ld", long.as_str()] {
        assert_eq!(
            AssetName::parse(bad.as_bytes()),
            Err(AssetBodyError::InvalidAssetName),
            "{bad:?}"
        );
    }
}

#[test]
fn names_refuse_every_listed_code_point_and_other_spaces() {
    for &(low, high) in &REFUSED_CODE_POINTS {
        for point in [low, high] {
            let c = char::from_u32(point).expect("a scalar value");
            let name = format!("A{c}B");
            assert_eq!(
                AssetName::parse(name.as_bytes()),
                Err(AssetBodyError::InvalidAssetName),
                "U+{point:04X}"
            );
        }
    }
    for point in SPACE_SEPARATORS {
        let name = format!("A{}B", char::from_u32(point).expect("a scalar value"));
        assert!(AssetName::parse(name.as_bytes()).is_err(), "U+{point:04X}");
    }
    // A format character that is not default-ignorable stays allowed.
    assert!(AssetName::parse("A\u{600}B".as_bytes()).is_ok());
}

#[test]
fn symbols_are_upper_case_letters_and_digits() {
    for good in ["A", "GLD", "OR9", "ABCDEFGHIJ12"] {
        assert_eq!(
            AssetSymbol::parse(good.as_bytes()).expect(good).as_str(),
            good
        );
    }
    for bad in ["", "gld", "G D", "ABCDEFGHIJ123", "G-D", "É"] {
        assert_eq!(
            AssetSymbol::parse(bad.as_bytes()),
            Err(AssetBodyError::InvalidAssetSymbol),
            "{bad:?}"
        );
    }
}

#[test]
fn decimals_supply_flags_roles_and_exits_have_their_bounds() {
    assert_eq!(Decimals::new(18).map(Decimals::get), Ok(18));
    assert_eq!(Decimals::new(19), Err(AssetBodyError::InvalidDecimals));
    assert_eq!(check_supply(0), Err(AssetBodyError::InvalidSupply));
    assert_eq!(check_supply(u128::MAX), Ok(u128::MAX));
    assert_eq!(check_flag(0), Ok(false));
    assert_eq!(check_flag(1), Ok(true));
    assert_eq!(check_flag(2), Err(AssetBodyError::BadFlag));
    assert_eq!(AuthorityRole::from_byte(0), Ok(AuthorityRole::Asset));
    assert_eq!(AuthorityRole::Asset.wire_value(), 0);
    assert_eq!(
        AuthorityRole::from_byte(1),
        Err(AssetBodyError::InvalidRole)
    );
    assert_eq!(check_exit_amount(0), Err(AssetBodyError::InvalidExitAmount));
    assert_eq!(check_exit_amount(1), Ok(1));
}

#[test]
fn uris_need_a_scheme_and_printable_ascii() {
    let longest = format!("https://{}", "a".repeat(URI_MAX - 8));
    for good in ["https://a", "ipfs://abc", "ipfs://a", longest.as_str()] {
        assert_eq!(
            MetadataUri::parse(good.as_bytes()).expect(good).as_str(),
            good
        );
    }
    let too_long = format!("{longest}a");
    for bad in [
        "https://",
        "ipfs://",
        "http://abc",
        "https://a b",
        "ftp://abcdef",
        "https:/abc",
        too_long.as_str(),
    ] {
        assert_eq!(
            MetadataUri::parse(bad.as_bytes()),
            Err(AssetBodyError::InvalidMetadataUri),
            "{bad:?}"
        );
    }
}

#[test]
fn distribution_entries_increase_and_stay_within_the_supply() {
    let entry = |last: u8, amount: u128| DistributionEntry {
        recipient: address(last),
        amount,
    };
    assert_eq!(check_distribution_count(256), Ok(256));
    assert_eq!(
        check_distribution_count(257),
        Err(AssetBodyError::CountOutOfRange)
    );
    assert_eq!(check_distribution_entry(&entry(1, 4), None, 0, 10), Ok(4));
    assert_eq!(
        check_distribution_entry(&entry(2, 6), Some(&address(1)), 4, 10),
        Ok(10)
    );
    assert_eq!(
        check_distribution_entry(&entry(1, 1), Some(&address(1)), 0, 10),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        check_distribution_entry(&entry(1, 1), Some(&address(2)), 0, 10),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        check_distribution_entry(&entry(3, 0), Some(&address(2)), 0, 10),
        Err(AssetBodyError::InvalidDistribution)
    );
    assert_eq!(
        check_distribution_entry(&entry(3, 7), Some(&address(2)), 4, 10),
        Err(AssetBodyError::DistributionExceedsSupply)
    );
    // Near the top of u128 the room is compared, never a sum formed.
    assert_eq!(
        check_distribution_entry(&entry(3, u128::MAX), None, 1, u128::MAX),
        Err(AssetBodyError::DistributionExceedsSupply)
    );
    assert_eq!(
        check_distribution_entry(&entry(3, u128::MAX - 1), None, 1, u128::MAX),
        Ok(u128::MAX)
    );
}
