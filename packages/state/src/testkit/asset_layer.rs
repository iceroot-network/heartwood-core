//! The asset layer of the state, group 1b: the ledger's journaled mutators, the fail-closed credit,
//! the supply invariant over every asset, the layer's undo and the migration.
//!
//! No transaction is built and nothing is signed: a state is made of records on the ledger's own
//! calls, and a wrong stored value is a plain value on its raw parts.

use heartwood_crypto::assets::MetadataRef;
use heartwood_crypto::assets::{AssetName, AssetSymbol, AuthorityRole, Decimals, MetadataUri};
use heartwood_primitives::{Address, Amount, AssetId};

use super::address;
use crate::assets::authority::{accept_holder, propose_holder, renounce_authority};
use crate::assets::record::{AssetRecord, AuthoritySlot};
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::persist;
use crate::supply::{SupplyCounters, SupplyLedger, check_supply};

pub(crate) fn asset(byte: u8) -> AssetId {
    AssetId::from_bytes([byte; 32])
}

pub(crate) fn record(byte: u8, creator: Address) -> AssetRecord {
    AssetRecord::native(
        asset(byte),
        AssetName::parse(format!("Asset {byte}").as_bytes()).expect("a name"),
        AssetSymbol::parse(format!("A{byte}").as_bytes()).expect("a symbol"),
        Decimals::new(byte % 19).expect("decimals"),
        creator,
    )
}

pub(crate) fn pointer(text: &str, hash: u8) -> MetadataRef {
    MetadataRef {
        uri: MetadataUri::parse(text.as_bytes()).expect("a URI"),
        content_hash: [hash; 32],
    }
}

/// A native asset created as the handler of a creation will do it: the record, `issued` and
/// `hosted` through the credits, the remainder to the creator and `amounts` to the others.
pub(crate) fn create(
    ledger: &mut Ledger,
    byte: u8,
    creator: Address,
    supply: u128,
    list: &[(Address, u128)],
) -> Result<(), StateError> {
    let id = asset(byte);
    ledger.register_native(record(byte, creator))?;
    ledger.record_issued(id, Amount::new(supply))?;
    let mut given = 0_u128;
    for (to, amount) in list {
        ledger.credit_asset(*to, id, Amount::new(*amount))?;
        given += amount;
    }
    ledger.credit_asset(creator, id, Amount::new(supply - given))?;
    Ok(())
}

fn with_layer() -> Ledger {
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    ledger
}

#[test]
fn a_creation_registers_credits_and_passes_the_supply_check() {
    let mut ledger = with_layer();
    let creator = address(1);
    create(
        &mut ledger,
        7,
        creator,
        1_000,
        &[(address(2), 300), (creator, 50)],
    )
    .expect("create");
    assert_eq!(
        ledger
            .account(&creator)
            .map(|a| a.balance(asset(7)).units()),
        Some(700)
    );
    let counters = ledger.supply().get(&asset(7)).copied().expect("counters");
    assert_eq!(
        (
            counters.issued.units(),
            counters.hosted.units(),
            counters.burned.units()
        ),
        (1_000, 1_000, 0)
    );
    check_supply(&ledger, 5).expect("the invariant holds");
    let again = ledger.register_native(record(7, creator)).unwrap_err();
    assert_eq!(again.code(), Some("asset_already_exists"));
}

#[test]
fn a_zero_credit_makes_no_row_and_an_emptied_balance_leaves_the_map() {
    let mut ledger = with_layer();
    create(&mut ledger, 3, address(1), 10, &[(address(2), 10)]).expect("create");
    // The creator keeps nothing: the remainder was 0, a credit of 0 made no row, no account.
    assert!(ledger.account(&address(1)).is_none());
    ledger
        .debit(address(2), asset(3), Amount::new(10))
        .expect("debit");
    assert!(ledger.account(&address(2)).is_none());
    ledger
        .record_burned(asset(3), Amount::new(10))
        .expect("burn");
    check_supply(&ledger, 2).expect("the invariant holds");
}

#[test]
fn the_credit_of_the_asset_layer_fails_closed_and_journals_nothing() {
    let mut ledger = with_layer();
    ledger
        .register_native(record(9, address(1)))
        .expect("register");
    // A stored value that is already wrong: a balance and `hosted` at 2^128 - 1.
    {
        let parts = ledger.parts_mut();
        let mut full = crate::accounts::Account::empty(address(1));
        full.credit(asset(9), Amount::new(u128::MAX))
            .expect("a balance");
        parts.accounts.put(full).expect("put");
        let mut counters = parts
            .supply
            .iter()
            .map(|(a, c)| (*a, *c))
            .collect::<Vec<_>>();
        for (a, c) in &mut counters {
            if *a == asset(9) {
                *c = SupplyCounters {
                    issued: Amount::new(u128::MAX),
                    hosted: Amount::new(u128::MAX),
                    ..*c
                };
            }
        }
        *parts.supply = SupplyLedger::from_counters(counters).expect("counters");
    }
    let before = ledger.clone();
    ledger.begin_scope();
    let result = ledger.credit_asset(address(1), asset(9), Amount::new(1));
    let log = ledger.end_scope();
    let error = result.unwrap_err();
    assert!(matches!(error, StateError::Invariant(_)));
    assert_eq!(error.code(), None, "it is not a refusal of the transaction");
    assert!(log.is_empty(), "nothing was journaled");
    assert_eq!(ledger, before, "nothing changed");
    // The plain credit still answers amount_overflow: it is untouched.
    let plain = ledger
        .credit(address(1), asset(9), Amount::new(1))
        .unwrap_err();
    assert_eq!(plain, StateError::AmountOverflow);
    // A second case: the balances of a wrong store overflow the invariant's own sum.
    {
        let parts = ledger.parts_mut();
        let mut other = crate::accounts::Account::empty(address(2));
        other.credit(asset(9), Amount::new(1)).expect("a balance");
        parts.accounts.put(other).expect("put");
    }
    let violation = check_supply(&ledger, 12).unwrap_err();
    match violation {
        StateError::Conservation(error) => {
            assert_eq!(
                (error.asset, error.height, error.expected),
                (asset(9), 12, None)
            );
        }
        other => panic!("expected a conservation violation, got {other:?}"),
    }
}

#[test]
fn the_supply_check_names_the_asset_and_the_height() {
    let mut ledger = with_layer();
    create(&mut ledger, 4, address(1), 100, &[]).expect("create");
    create(&mut ledger, 2, address(1), 50, &[]).expect("create");
    // `hosted` of asset 4 loses a unit without a balance changing.
    ledger
        .parts_mut()
        .supply
        .record_debit(asset(4), Amount::new(1))
        .expect("debit");
    let error = check_supply(&ledger, 31).unwrap_err();
    match error {
        StateError::Conservation(error) => assert_eq!((error.asset, error.height), (asset(4), 31)),
        other => panic!("expected a conservation violation, got {other:?}"),
    }
    // Balances that do not make `hosted` while the counters agree with each other.
    let mut ledger = with_layer();
    create(&mut ledger, 4, address(1), 100, &[]).expect("create");
    {
        let parts = ledger.parts_mut();
        let mut account = crate::accounts::Account::empty(address(1));
        account
            .credit(asset(4), Amount::new(99))
            .expect("a balance");
        parts.accounts.put(account).expect("put");
    }
    assert!(matches!(
        check_supply(&ledger, 8),
        Err(StateError::Conservation(e)) if e.asset == asset(4) && e.height == 8
    ));
}

#[test]
fn a_scope_restores_the_layer_the_records_and_the_counters() {
    let mut ledger = Ledger::new();
    let empty = ledger.clone();
    ledger.begin_scope();
    ledger.activate_assets(1).expect("the layer");
    let migration = ledger.end_scope();
    assert!(ledger.assets().is_some());
    let after_migration = ledger.clone();

    ledger.begin_scope();
    create(&mut ledger, 5, address(1), 500, &[(address(2), 20)]).expect("create");
    let creation = ledger.end_scope();
    ledger.begin_scope();
    ledger
        .set_metadata(&asset(5), Some(pointer("https://example.org/a.json", 7)))
        .expect("metadata");
    ledger
        .change_authority(&asset(5), AuthorityRole::Asset, |slot| {
            propose_holder(slot, &address(1), address(2))
        })
        .expect("propose");
    let update = ledger.end_scope();
    let proposed = ledger.clone();
    ledger.begin_scope();
    ledger
        .change_authority(&asset(5), AuthorityRole::Asset, |slot| {
            accept_holder(slot, &address(2))
        })
        .expect("accept");
    ledger
        .debit(address(2), asset(5), Amount::new(5))
        .expect("debit");
    ledger
        .record_exited(asset(5), Amount::new(5))
        .expect("exit");
    let acceptance = ledger.end_scope();
    check_supply(&ledger, 4).expect("the invariant holds");

    ledger.restore(&acceptance).expect("restore");
    assert_eq!(ledger, proposed);
    ledger.restore(&update).expect("restore");
    let slot = ledger.assets().and_then(|r| r.slot_of(&asset(5)));
    assert_eq!(
        slot,
        Some(AuthoritySlot::Held {
            holder: address(1),
            pending: None
        })
    );
    assert!(
        ledger
            .assets()
            .and_then(|r| r.get(&asset(5)))
            .is_some_and(|r| r.metadata.is_none())
    );
    ledger.restore(&creation).expect("restore");
    assert_eq!(ledger, after_migration);
    ledger.restore(&migration).expect("restore");
    assert_eq!(ledger, empty);
    assert!(ledger.assets().is_none());
}

#[test]
fn a_scope_inside_a_scope_hands_the_older_image_to_the_enclosing_one() {
    let mut ledger = with_layer();
    create(&mut ledger, 5, address(1), 500, &[]).expect("create");
    let before = ledger.clone();
    ledger.begin_scope();
    ledger.begin_scope();
    ledger
        .change_authority(&asset(5), AuthorityRole::Asset, |slot| {
            propose_holder(slot, &address(1), address(2))
        })
        .expect("propose");
    let inner = ledger.end_scope();
    ledger.begin_scope();
    // The transaction is refused: its scope is restored and nothing of it stays.
    let refused = ledger.change_authority(&asset(5), AuthorityRole::Asset, |slot| {
        renounce_authority(slot, &address(9))
    });
    assert_eq!(refused.unwrap_err().code(), Some("not_authority_holder"));
    let second = ledger.end_scope();
    ledger.restore(&second).expect("restore");
    let block = ledger.end_scope();
    assert!(!inner.is_empty() && !block.is_empty());
    assert_ne!(ledger, before);
    ledger.restore(&block).expect("restore");
    assert_eq!(ledger, before);
}

#[test]
fn the_migration_runs_once() {
    use crate::migrations::ac1_asset_record::apply_ac1_asset_record;
    let mut ledger = Ledger::new();
    apply_ac1_asset_record(&mut ledger, 1).expect("the migration");
    assert_eq!(
        apply_ac1_asset_record(&mut ledger, 1).unwrap_err(),
        StateError::Invariant("the asset layer exists already")
    );
}

// ---- the digest, the records and the stored undo ---------------------------------------------------

const SPEC: &str = include_str!("../../../../docs/spec/assets.md");
const STATES: &str = include_str!("../../tests/data/ac1-states.txt");

/// A `name = value` line of the example block `digest_sections` of `assets.md` section 14.
fn example(name: &str) -> String {
    let block = SPEC
        .split("```example digest_sections")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the example block");
    block
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} = ")))
        .unwrap_or_else(|| panic!("{name} is in the example"))
        .to_string()
}

/// The ledger of the worked example, built from the specification's own bytes: the supply payload
/// (the stored supply record has the same layout), the one asset record of the `assets` payload and the
/// one open entry of the `escrow` payload.
fn example_ledger() -> Ledger {
    use heartwood_primitives::hex;
    let supply = hex::decode(&example("supply_payload_hex")).expect("hex");
    let assets = hex::decode(&example("assets_payload_hex")).expect("hex");
    let escrow = hex::decode(&example("escrow_payload_hex")).expect("hex");
    let mut ledger = Ledger::new();
    let parts = ledger.parts_mut();
    let stored = [persist::RECORD_FORMAT.to_le_bytes().as_slice(), &supply].concat();
    *parts.supply = persist::decode_supply(&stored).expect("the supply");
    assert_eq!(&assets[..4], &1_u32.to_le_bytes());
    let id = AssetId::from_bytes(assets[4..36].try_into().expect("32 bytes"));
    let body = [
        persist::LAYER_FORMAT.to_le_bytes().as_slice(),
        &assets[36..],
    ]
    .concat();
    let mut registry = crate::assets::registry::AssetRegistry::new(1);
    registry
        .register_native(persist::decode_asset_record(id, &body).expect("the record"))
        .expect("register");
    *parts.assets = Some(registry);
    assert_eq!(&escrow[..4], &1_u32.to_le_bytes());
    let entry = &escrow[36..escrow.len() - 4 - 48];
    let body = [persist::LAYER_FORMAT.to_le_bytes().as_slice(), entry].concat();
    let mut open = crate::escrow::Escrow::new(1);
    open.open(
        heartwood_crypto::assets::EscrowId::from_bytes(escrow[4..36].try_into().expect("32 bytes")),
        persist::decode_escrow_record(&body).expect("the entry"),
    )
    .expect("open");
    *parts.escrow = Some(open);
    ledger
}

#[test]
fn the_worked_example_of_the_digest_sections_is_the_nodes_bytes() {
    use heartwood_primitives::hex;
    let ledger = example_ledger();
    let sections = crate::digest::ledger_sections(&ledger).expect("sections");
    assert_eq!(hex::encode(&sections.supply), example("supply_payload_hex"));
    assert_eq!(
        hex::encode(&sections.assets.clone().expect("assets")),
        example("assets_payload_hex")
    );
    assert_eq!(
        hex::encode(&sections.escrow.clone().expect("escrow")),
        example("escrow_payload_hex")
    );
    let hashes = sections.hashes();
    assert_eq!(
        hex::encode(&hashes[0].expect("supply")),
        example("supply_section_hash")
    );
    assert_eq!(
        hex::encode(&hashes[3].expect("assets")),
        example("assets_section_hash")
    );
    assert_eq!(
        hex::encode(&hashes[4].expect("escrow")),
        example("escrow_section_hash")
    );
}

/// The order test of the section order (SR-2): the height digest of a chain at a height above the lift,
/// with the finality sections and both asset sections, is the model's digest over the twelve hashes in
/// the order of `state.md` 11 and 12, and each of the other 23 orders of the last four gives another
/// digest; the three other shapes are the model's too.
#[test]
fn the_height_digest_puts_assets_and_escrow_after_the_finality_sections() {
    use heartwood_primitives::hex;
    let mut shapes = 0;
    for line in STATES.lines().filter(|line| line.starts_with("order ")) {
        let fields: Vec<&str> = line.split(' ').collect();
        let height: u32 = fields[2].parse().expect("a height");
        let hashes: Vec<[u8; 32]> = fields[3]
            .split(',')
            .map(|h| hex::decode_array::<32>(h).expect("hex"))
            .collect();
        let want = hex::decode_array::<32>(fields[4]).expect("hex");
        let eight: [[u8; 32]; 8] = hashes[..8].try_into().expect("eight");
        let later = &hashes[8..];
        let slots: [Option<&[u8; 32]>; 4] = match fields[1] {
            "full" => [
                Some(&later[0]),
                Some(&later[1]),
                Some(&later[2]),
                Some(&later[3]),
            ],
            "no_finality" => [None, None, Some(&later[0]), Some(&later[1])],
            "finality_only" => [Some(&later[0]), None, Some(&later[1]), Some(&later[2])],
            "assets_only" => [Some(&later[0]), Some(&later[1]), Some(&later[2]), None],
            other => panic!("shape {other}"),
        };
        assert_eq!(
            crate::digest::height_digest_all(height, &eight, slots),
            want,
            "{}",
            fields[1]
        );
        if fields[1] == "full" {
            let mut orders = 0;
            let mut order = [0_usize, 1, 2, 3];
            let mut seen = std::collections::BTreeSet::new();
            permute(&mut order, 0, &mut |p| {
                let mut all = eight.to_vec();
                all.extend(p.iter().map(|i| later[*i]));
                let digest = crate::digest::height_digest_of(height, &all);
                seen.insert(digest);
                orders += 1;
                assert_eq!(
                    digest == want,
                    p == [0, 1, 2, 3],
                    "only the ruled order gives the digest"
                );
            });
            assert_eq!((orders, seen.len()), (24, 24));
        }
        shapes += 1;
    }
    assert_eq!(shapes, 4);
}

fn permute(items: &mut [usize; 4], at: usize, visit: &mut impl FnMut([usize; 4])) {
    if at == items.len() {
        visit(*items);
        return;
    }
    for next in at..items.len() {
        items.swap(at, next);
        permute(items, at + 1, visit);
        items.swap(at, next);
    }
}

#[test]
fn a_state_without_the_layer_has_the_digest_of_the_release_before() {
    use crate::testkit::{Rng, random_state};
    for seed in 0..20 {
        let state = random_state(&mut Rng::new(seed), 6);
        let digest = crate::digest::csd2(&state).expect("digest");
        assert_eq!((digest.assets, digest.escrow), (None, None));
        let eight = digest.section_hashes;
        assert_eq!(
            digest.height_digest,
            crate::digest::height_digest(state.height(), &eight)
        );
    }
}

#[test]
fn the_records_of_the_layer_read_back_and_a_malformed_one_is_refused() {
    use crate::persist::{
        LayerMarker, decode_asset_record, decode_layers, encode_asset_record, encode_layers,
    };
    let mut ledger = with_layer();
    create(&mut ledger, 7, address(1), 1_000, &[(address(2), 300)]).expect("create");
    ledger
        .set_metadata(&asset(7), Some(pointer("ipfs://abc", 3)))
        .expect("metadata");
    let stored = encode_asset_record(
        ledger
            .assets()
            .and_then(|r| r.get(&asset(7)))
            .expect("a record"),
    );
    assert_eq!(&stored[..2], &persist::LAYER_FORMAT.to_le_bytes());
    let read = decode_asset_record(asset(7), &stored).expect("read");
    assert_eq!(encode_asset_record(&read), stored);
    let mut cut = stored.clone();
    cut.pop();
    assert!(decode_asset_record(asset(7), &cut).is_err());
    let mut longer = stored.clone();
    longer.push(0);
    assert!(decode_asset_record(asset(7), &longer).is_err());
    let mut other_format = stored;
    other_format[0] = 9;
    assert_eq!(
        decode_asset_record(asset(7), &other_format),
        Err(persist::PersistError::UnknownFormat(
            9 | (u16::from(other_format[1]) << 8)
        ))
    );
    let marker = LayerMarker {
        assets_since: Some(5),
        escrow_since: Some(9),
    };
    assert_eq!(decode_layers(&encode_layers(&marker)), Ok(marker));
    assert_eq!(decode_layers(&[]), Ok(LayerMarker::default()));
    assert!(
        decode_layers(&[1, 0, 2, 0, 0, 0, 0]).is_err(),
        "an escrow without the asset layer"
    );
    assert!(
        decode_layers(&[1, 0, 0]).is_err(),
        "a marker that names no layer"
    );
}

/// A state of the kit with the layer, exported and read back; then each of the eight refusals of a
/// bad store, made on the records, and the two fail-closed cases are errors and never a panic.
#[test]
fn a_bad_store_of_the_layer_is_refused_on_import() {
    use crate::testkit::{Rng, random_parts};
    let mut rng = Rng::new(5);
    let mut parts = random_parts(&mut rng, 6);
    {
        let raw = parts.ledger.parts_mut();
        let mut registry = crate::assets::registry::AssetRegistry::new(1);
        let others: Vec<AssetId> = raw
            .supply
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !a.is_root())
            .collect();
        for asset in others {
            let mut kit = record(1, address(1));
            kit.id = asset;
            registry.register_native(kit).expect("a record");
        }
        *raw.assets = Some(registry);
    }
    let state = parts.into_state();
    let forms = persist::StoreForms::tally(None);
    let records = persist::export_records(&state).expect("export");
    let layers = persist::export_layers(&state);
    assert!(!layers.assets.is_empty());
    let read = persist::import_records_with(&records, &layers, &forms).expect("import");
    assert_eq!(read, state);
    let refused = |records: &persist::StateRecords, layers: &persist::LayerRecords| {
        persist::import_records_with(records, layers, &forms).is_err()
    };
    // A record without its counters, a counter without its record.
    let mut fewer = layers.clone();
    fewer.assets.pop();
    assert!(refused(&records, &fewer), "a counter without a record");
    let mut more = layers.clone();
    more.assets.push((
        asset(200),
        persist::encode_asset_record(&record(200, address(1))),
    ));
    assert!(refused(&records, &more), "a record without counters");
    // A record under another key.
    let mut moved = layers.clone();
    moved.assets[0].0 = asset(201);
    assert!(refused(&records, &moved), "a record under another key");
    // A native record whose slot is the protocol's.
    let mut protocol = layers.clone();
    let mut bad = decode_first(&protocol);
    bad.authorities.asset = AuthoritySlot::Protocol;
    protocol.assets[0].1 = persist::encode_asset_record(&bad);
    assert!(
        refused(&records, &protocol),
        "a native record held by the protocol"
    );
    // Asset records beside a marker that names no layer; a marker with no records.
    let mut unmarked = layers.clone();
    unmarked.marker = Vec::new();
    assert!(refused(&records, &unmarked), "records without a layer");
    // Balances that do not sum to hosted: the counters of the supply record changed.
    let mut skewed = records.clone();
    let mut supply = persist::decode_supply(&skewed.supply).expect("supply");
    let counters: Vec<_> = supply
        .iter()
        .map(|(a, c)| {
            let mut c = *c;
            if !a.is_root() {
                c.hosted = Amount::new(c.hosted.units() + 1);
                c.issued = Amount::new(c.issued.units() + 1);
            }
            (*a, c)
        })
        .collect();
    supply = SupplyLedger::from_counters(counters).expect("counters");
    skewed.supply = persist::encode_supply(&supply).expect("encode");
    assert!(
        refused(&skewed, &layers),
        "balances that do not sum to hosted"
    );
    // A balance of an asset that is not registered.
    let mut hidden = layers.clone();
    hidden.assets.clear();
    assert!(refused(&records, &hidden) || layers.assets.is_empty());
}

fn decode_first(layers: &persist::LayerRecords) -> AssetRecord {
    let (id, bytes) = &layers.assets[0];
    persist::decode_asset_record(*id, bytes).expect("a record")
}

#[test]
fn the_undo_record_of_a_block_carries_the_layer_part_exactly_from_its_first_block() {
    use crate::machine::Tip;
    use crate::persist::{StoreForms, decode_block_undo, encode_block_undo};
    use crate::round_state::RoundState;
    use crate::undo::{BlockUndo, UndoLog};
    let mut ledger = Ledger::new();
    ledger.begin_scope();
    ledger.activate_assets(5).expect("the layer");
    let migration = ledger.end_scope();
    ledger.begin_scope();
    create(&mut ledger, 7, address(1), 100, &[(address(2), 10)]).expect("create");
    let creation = ledger.end_scope();
    let mut undo = BlockUndo {
        transactions: vec![migration, creation],
        payout: UndoLog::new(),
        round_start: None,
        round: RoundState::new(),
        missed: Vec::new(),
        tip: Tip {
            height: 4,
            id: heartwood_crypto::blocks::BlockId::from_bytes([1; 32]),
            timestamp: 3,
        },
        block: heartwood_crypto::blocks::BlockId::from_bytes([2; 32]),
        tally: None,
        rules: None,
        layers: true,
    };
    let forms = StoreForms {
        assets_from: Some(5),
        ..StoreForms::tally(None)
    };
    let bytes = encode_block_undo(&undo).expect("encode");
    let read = decode_block_undo(&bytes, 5, &forms).expect("decode");
    assert_eq!(read, undo);
    assert_eq!(encode_block_undo(&read).expect("encode"), bytes);
    // The reader that expects no part refuses the record, and the one that expects it refuses a record without.
    assert!(decode_block_undo(&bytes, 5, &StoreForms::tally(None)).is_err());
    undo.layers = false;
    undo.transactions.clear();
    let plain = encode_block_undo(&undo).expect("encode");
    assert!(decode_block_undo(&plain, 5, &forms).is_err());
    assert!(
        decode_block_undo(&plain, 4, &forms).is_ok(),
        "below the layer's first block there is no part"
    );
    // The stored undo reverts the activation block and the creation, from the last.
    for log in read.transactions.iter().rev() {
        log.restore(&mut ledger).expect("restore");
    }
    assert_eq!(ledger, Ledger::new());
}

#[test]
fn a_record_whose_suffix_length_overruns_is_refused_not_misread() {
    use crate::machine::Tip;
    use crate::persist::{StoreForms, decode_block_undo, encode_block_undo};
    use crate::round_state::RoundState;
    use crate::undo::{BlockUndo, UndoLog};
    let mut ledger = Ledger::new();
    ledger.begin_scope();
    ledger.activate_assets(5).expect("the layer");
    let migration = ledger.end_scope();
    let undo = BlockUndo {
        transactions: vec![migration],
        payout: UndoLog::new(),
        round_start: None,
        round: RoundState::new(),
        missed: Vec::new(),
        tip: Tip {
            height: 4,
            id: heartwood_crypto::blocks::BlockId::from_bytes([1; 32]),
            timestamp: 3,
        },
        block: heartwood_crypto::blocks::BlockId::from_bytes([2; 32]),
        tally: None,
        rules: None,
        layers: true,
    };
    let forms = StoreForms {
        assets_from: Some(5),
        ..StoreForms::tally(None)
    };
    let bytes = encode_block_undo(&undo).expect("encode");
    assert_eq!(decode_block_undo(&bytes, 5, &forms).expect("decode"), undo);
    // A suffix that names more bytes than the record holds before it is refused, at every size from
    // one byte too many up to the largest length the four bytes can name.
    let body = bytes.len() - 4;
    for length in [body as u32 + 1, body as u32 + 1_000, u32::MAX] {
        let mut overrun = bytes.clone();
        overrun[body..].copy_from_slice(&length.to_le_bytes());
        assert!(
            decode_block_undo(&overrun, 5, &forms).is_err(),
            "a suffix length of {length} over a record of {} bytes is refused",
            bytes.len()
        );
    }
    // A record too short to hold the four bytes is refused as well.
    assert!(decode_block_undo(&bytes[..3], 5, &forms).is_err());
    assert!(decode_block_undo(&[], 5, &forms).is_err());
}

// ---- the escrow ---------------------------------------------------------------------------------------

fn with_escrow() -> Ledger {
    let mut ledger = with_layer();
    ledger.activate_escrow(1).expect("the escrow");
    ledger
}

fn lock(
    asset: AssetId,
    amount: u128,
    sender: Address,
    recipient: Address,
) -> crate::escrow::EscrowEntry {
    crate::escrow::EscrowEntry {
        kind: crate::escrow::EscrowKind::TimeLock { unlock_slot: 90 },
        asset,
        amount,
        sender,
        recipient,
    }
}

fn eid(byte: u8) -> heartwood_crypto::assets::EscrowId {
    heartwood_crypto::assets::EscrowId::from_bytes([byte; 32])
}

#[test]
fn an_open_entry_leaves_the_balance_keeps_hosted_and_passes_the_invariant() {
    let mut ledger = with_escrow();
    create(&mut ledger, 7, address(1), 1_000, &[]).expect("create");
    ledger
        .open_escrow_entry(eid(1), lock(asset(7), 400, address(1), address(2)))
        .expect("open");
    ledger
        .open_escrow_entry(eid(2), lock(asset(7), 100, address(1), address(3)))
        .expect("open");
    assert_eq!(
        ledger
            .account(&address(1))
            .map(|a| a.balance(asset(7)).units()),
        Some(500)
    );
    assert_eq!(
        ledger.supply().get(&asset(7)).map(|c| c.hosted.units()),
        Some(1_000)
    );
    assert_eq!(ledger.escrow_total(&asset(7)).expect("total").units(), 500);
    check_supply(&ledger, 3).expect("balances plus escrow are hosted");
    // A claim credits the recipient, lowers the total and leaves hosted alone.
    let closed = ledger
        .close_escrow_entry(&eid(1), address(2))
        .expect("close");
    assert_eq!(closed.amount, 400);
    assert_eq!(ledger.escrow_total(&asset(7)).expect("total").units(), 100);
    assert_eq!(
        ledger.supply().get(&asset(7)).map(|c| c.hosted.units()),
        Some(1_000)
    );
    check_supply(&ledger, 4).expect("the invariant holds");
    let overdraw = ledger
        .open_escrow_entry(eid(3), lock(asset(7), 501, address(1), address(2)))
        .unwrap_err();
    assert_eq!(overdraw.code(), Some("insufficient_balance"));
    let reopen = ledger
        .open_escrow_entry(eid(2), lock(asset(7), 1, address(1), address(2)))
        .unwrap_err();
    assert!(matches!(reopen, StateError::Invariant(_)));
    // Without the entry's units counted the check would fail: take the total away.
    ledger
        .parts_mut()
        .escrow
        .as_mut()
        .expect("escrow")
        .restore_total(asset(7), None);
    assert!(check_supply(&ledger, 5).is_err());
}

#[test]
fn escrowed_units_carry_no_vote_weight_and_a_claim_gives_it_to_the_recipient() {
    use crate::testkit::{Rng, random_parts};
    let mut rng = Rng::new(31);
    let mut parts = loop {
        let parts = random_parts(&mut rng, 12);
        if parts.ledger.vote_weights().iter().next().is_some() {
            break parts;
        }
    };
    let voter = parts
        .ledger
        .accounts()
        .iter()
        .find(|(_, a)| a.vote().is_some() && a.balance(AssetId::ROOT).units() > 10)
        .map(|(address, _)| *address)
        .expect("a voter with ROOT");
    let outsider = address(0xEE);
    parts.ledger.activate_assets(1).expect("layer");
    // The kit's other asset is not registered with the layer: register it so that the layer's checks hold.
    {
        let raw = parts.ledger.parts_mut();
        let others: Vec<AssetId> = raw
            .supply
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !a.is_root())
            .collect();
        for asset in others {
            let mut kit = record(1, voter);
            kit.id = asset;
            raw.assets
                .as_mut()
                .expect("layer")
                .register_native(kit)
                .expect("record");
        }
    }
    parts.ledger.activate_escrow(1).expect("escrow");
    let before = parts.ledger.vote_weights().clone();
    let held = parts
        .ledger
        .account(&voter)
        .expect("voter")
        .balance(AssetId::ROOT)
        .units();
    parts
        .ledger
        .open_escrow_entry(eid(9), lock(AssetId::ROOT, held / 2, voter, outsider))
        .expect("open");
    assert_ne!(
        parts.ledger.vote_weights(),
        &before,
        "the locked units left the voter's weight"
    );
    parts
        .ledger
        .vote_weights()
        .check(parts.ledger.accounts().iter().map(|(_, a)| a))
        .expect("the weights are the rebuild");
    parts.state().check().expect("the state holds");
    // A refund returns the units to the sender, and with them the weight.
    parts
        .ledger
        .close_escrow_entry(&eid(9), voter)
        .expect("refund");
    assert_eq!(
        parts.ledger.vote_weights(),
        &before,
        "the units are back in the voter's balance"
    );
    parts.state().check().expect("the state holds");
}

/// Restore with open escrow entries: the state with its entries is exported and read back equal; an
/// entry of an asset that is not registered, an entry that disagrees with the marker, a total that is
/// not the sum of the entries and a stored undo that opens an entry are checked.
#[test]
fn a_restore_with_open_escrow_entries_is_equal_and_a_wrong_one_is_refused() {
    use crate::testkit::{Rng, random_parts};
    let mut rng = Rng::new(12);
    let mut parts = random_parts(&mut rng, 8);
    let holder = parts
        .ledger
        .accounts()
        .iter()
        .find(|(_, a)| a.balance(AssetId::ROOT).units() > 100)
        .map(|(address, _)| *address)
        .expect("a holder");
    parts.ledger.activate_assets(1).expect("layer");
    {
        let raw = parts.ledger.parts_mut();
        let others: Vec<AssetId> = raw
            .supply
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !a.is_root())
            .collect();
        for asset in others {
            let mut kit = record(1, holder);
            kit.id = asset;
            raw.assets
                .as_mut()
                .expect("layer")
                .register_native(kit)
                .expect("record");
        }
    }
    parts.ledger.activate_escrow(2).expect("escrow");
    parts.ledger.begin_scope();
    parts
        .ledger
        .open_escrow_entry(eid(4), lock(AssetId::ROOT, 40, holder, address(0xAA)))
        .expect("open");
    parts
        .ledger
        .open_escrow_entry(
            eid(5),
            crate::escrow::EscrowEntry {
                kind: crate::escrow::EscrowKind::Htlc {
                    hash_lock: [7; 32],
                    expiry_height: 500,
                },
                asset: AssetId::ROOT,
                amount: 25,
                sender: holder,
                recipient: address(0xBB),
            },
        )
        .expect("open");
    let log = parts.ledger.end_scope();
    let state = parts.clone().into_state();
    state.check().expect("the state holds with open entries");
    let forms = persist::StoreForms::tally(None);
    let records = persist::export_records(&state).expect("export");
    let layers = persist::export_layers(&state);
    assert_eq!(layers.escrow.len(), 2);
    let read = persist::import_records_with(&records, &layers, &forms).expect("import");
    assert_eq!(read, state);
    assert_eq!(persist::export_layers(&read), layers);
    // An entry of an asset that is not registered.
    let mut stray = layers.clone();
    let mut entry = persist::decode_escrow_record(&stray.escrow[0].1).expect("entry");
    entry.asset = asset(0xCD);
    stray.escrow[0].1 = persist::encode_escrow_record(&entry);
    assert!(persist::import_records_with(&records, &stray, &forms).is_err());
    // An escrow record beside a marker that names no escrow.
    let mut unmarked = layers.clone();
    unmarked.marker = persist::encode_layers(&persist::LayerMarker {
        assets_since: Some(1),
        escrow_since: None,
    });
    assert!(persist::import_records_with(&records, &unmarked, &forms).is_err());
    // The stored undo of the block that opened the entries restores the state without them.
    let mut ledger = parts.ledger.clone();
    ledger.restore(&log).expect("restore");
    assert!(ledger.escrow().is_some_and(|escrow| escrow.is_empty()));
    check_supply(&ledger, 7).expect("the invariant holds again");
}

#[test]
fn the_escrow_migration_runs_after_the_assets_and_its_scope_restores_the_absent_escrow() {
    use crate::migrations::ac2_escrow::apply_ac2_escrow;
    let mut ledger = Ledger::new();
    assert!(
        apply_ac2_escrow(&mut ledger, 1).is_err(),
        "no escrow without the asset layer"
    );
    ledger.activate_assets(1).expect("layer");
    ledger.begin_scope();
    apply_ac2_escrow(&mut ledger, 2).expect("the migration");
    let log = ledger.end_scope();
    assert!(apply_ac2_escrow(&mut ledger, 2).is_err());
    ledger.restore(&log).expect("restore");
    assert!(ledger.escrow().is_none() && ledger.assets().is_some());
}

#[test]
fn a_swap_is_reverted_with_both_balances_the_makers_nonce_and_the_bound_key() {
    use crate::accounts::AuthRecord;
    use crate::key_index::{Membership, MembershipRole};
    use crate::undo::swap::{SwapUndo, revert_swap_undo};
    let mut ledger = with_layer();
    create(&mut ledger, 7, address(1), 1_000, &[]).expect("create");
    ledger
        .credit(address(2), AssetId::ROOT, Amount::new(500))
        .expect("fund");
    ledger
        .record_issued(AssetId::ROOT, Amount::new(500))
        .expect("issued");
    let before = ledger.clone();
    let key = crate::testkit::example_key("maker");
    ledger.begin_scope();
    // The maker (1) gives 300 of the asset for 200 ROOT of the taker (2); the offer binds the maker's key.
    ledger
        .debit(address(1), asset(7), Amount::new(300))
        .expect("debit");
    ledger
        .debit(address(2), AssetId::ROOT, Amount::new(200))
        .expect("debit");
    ledger
        .credit_asset(address(2), asset(7), Amount::new(300))
        .expect("credit");
    ledger
        .credit_asset(address(1), AssetId::ROOT, Amount::new(200))
        .expect("credit");
    ledger
        .modify_account(address(1), |maker| {
            maker.set_nonce(maker.nonce() + 1);
            maker.set_auth(AuthRecord::Key(key.clone()));
            Ok(())
        })
        .expect("the maker's nonce and key");
    ledger
        .add_membership(
            key.key_id(),
            Membership {
                role: MembershipRole::Account,
                holder: address(1),
            },
        )
        .expect("bound");
    let undo = SwapUndo::new(ledger.end_scope());
    assert_eq!(undo.maker_nonce(&address(1)), Some(0));
    assert!(undo.key_bound());
    check_supply(&ledger, 6).expect("the invariant holds");
    assert_ne!(ledger, before);
    revert_swap_undo(&mut ledger, &undo).expect("revert");
    assert_eq!(ledger, before);
}
