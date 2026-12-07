//! The supply part of the undo log: a scope keeps the counters it touched, and that is
//! the same as keeping a copy of the whole supply.
//!
//! The oracle is the log of the release before, written out here: the first touch in a scope takes a
//! copy of the whole supply, and a closed scope hands its copy to an enclosing scope that has none.
//! Random blocks of nested scopes run on a ledger with the asset layer and several assets, and the
//! per-counter log must (1) restore exactly the ledger the oracle restores, (2) be written in form 2
//! of the layer part and read back as the same log, and (3) revert, from the record, to the ledger
//! that a record of form 1 (the oracle's whole images, the release before's bytes) reverts to.

use heartwood_primitives::{Address, Amount, AssetId};

use super::asset_layer::{asset, create, record};
use super::{Rng, address};
use crate::ledger::Ledger;
use crate::supply::SupplyLedger;
use crate::undo::{BlockUndo, SupplyImage, UndoLog};

/// The release before's undo scopes: the whole supply at the first touch of each open scope.
#[derive(Default)]
struct Oracle {
    open: Vec<Option<SupplyLedger>>,
}

impl Oracle {
    fn begin(&mut self) {
        self.open.push(None);
    }

    fn end(&mut self) -> Option<SupplyLedger> {
        let closed = self.open.pop().flatten();
        if let Some(enclosing) = self.open.last_mut()
            && enclosing.is_none()
        {
            *enclosing = closed.clone();
        }
        closed
    }

    /// The scope's first touch, with the supply as it stood before the change.
    fn touch(&mut self, before: &SupplyLedger) {
        if let Some(scope) = self.open.last_mut() {
            scope.get_or_insert_with(|| before.clone());
        }
    }
}

const BASE_ASSETS: u8 = 4;
const NEW_ASSETS: u8 = 24;

fn a_ledger(rng: &mut Rng) -> Ledger {
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    for byte in 1..=BASE_ASSETS {
        create(&mut ledger, byte, address(byte), 1_000_000, &[]).expect("create");
    }
    for byte in 0..6 {
        ledger
            .credit(
                address(byte),
                AssetId::ROOT,
                Amount::new(1_000 + rng.below(9_000) as u128),
            )
            .expect("fund");
        ledger
            .record_issued(AssetId::ROOT, Amount::new(1_000))
            .expect("issued");
    }
    ledger
}

fn any_asset(rng: &mut Rng, ledger: &Ledger) -> AssetId {
    let all: Vec<AssetId> = ledger.supply().iter().map(|(id, _)| *id).collect();
    all[rng.index(all.len())]
}

/// One random change through the ledger's own calls, with the oracle told of it when the release
/// before touched the supply for it (every success below does: no amount is 0, no sum passes 128
/// bits, and every asset named is registered).
fn change(ledger: &mut Ledger, oracle: &mut Oracle, rng: &mut Rng) {
    let before = ledger.supply().clone();
    let who: Address = address(u8::try_from(rng.below(6)).expect("small"));
    let id = any_asset(rng, ledger);
    let amount = Amount::new(1 + u128::from(rng.below(500)));
    let done = match rng.below(8) {
        0 | 1 => ledger.credit_asset(who, id, amount).is_ok(),
        2 | 3 => ledger.debit(who, id, amount).is_ok(),
        4 => ledger.record_issued(id, amount).is_ok(),
        5 => ledger.record_burned(id, amount).is_ok(),
        6 if id != AssetId::ROOT => ledger.record_exited(id, amount).is_ok(),
        6 => ledger
            .record_block_subtotals(amount, Amount::new(1), Amount::new(0))
            .is_ok(),
        _ => {
            let byte =
                BASE_ASSETS + 1 + u8::try_from(rng.below(u64::from(NEW_ASSETS))).expect("small");
            ledger.register_native(record(byte, who)).is_ok()
        }
    };
    if done {
        oracle.touch(&before);
    }
}

/// A scope of a few changes, some nested scopes, and sometimes the restore of a nested one at once.
fn scope(
    ledger: &mut Ledger,
    oracle: &mut Oracle,
    rng: &mut Rng,
    depth: u8,
) -> (UndoLog, Option<SupplyLedger>) {
    ledger.begin_scope();
    oracle.begin();
    for _ in 0..(1 + rng.index(4)) {
        if depth < 2 && rng.chance(30) {
            let (inner, image) = scope(ledger, oracle, rng, depth + 1);
            if rng.chance(25) {
                ledger.restore(&inner).expect("restore the inner scope");
                if let Some(image) = image {
                    // The oracle's restore: the whole supply goes back.
                    assert_eq!(
                        ledger.supply(),
                        &image,
                        "the inner scope restored the supply"
                    );
                }
            }
        } else {
            change(ledger, oracle, rng);
        }
    }
    (ledger.end_scope(), oracle.end())
}

fn undo_of(logs: Vec<UndoLog>, round_start: Option<UndoLog>, payout: UndoLog) -> BlockUndo {
    BlockUndo {
        transactions: logs,
        payout,
        round_start,
        round: crate::round_state::RoundState::new(),
        missed: Vec::new(),
        tip: crate::machine::Tip {
            height: 4,
            id: heartwood_crypto::blocks::BlockId::from_bytes([1; 32]),
            timestamp: 3,
        },
        block: heartwood_crypto::blocks::BlockId::from_bytes([2; 32]),
        tally: None,
        rules: None,
        layers: true,
    }
}

#[test]
fn touched_counters_restore_rebuild_and_write_what_whole_images_do() {
    let mut touched_logs = 0_usize;
    let mut with_new_assets = 0_usize;
    for seed in 1..=400_u64 {
        let mut rng = Rng::new(seed);
        let mut ledger = a_ledger(&mut rng);
        let start = ledger.clone();
        let mut oracle = Oracle::default();
        // The block's own scope, then a few transactions, the payout, sometimes a round start.
        ledger.begin_scope();
        oracle.begin();
        let mut logs = Vec::new();
        let mut images = Vec::new();
        for _ in 0..(1 + rng.index(5)) {
            let (log, image) = scope(&mut ledger, &mut oracle, &mut rng, 0);
            logs.push(log);
            images.push(image);
        }
        let (payout, payout_image) = scope(&mut ledger, &mut oracle, &mut rng, 0);
        let round_start = rng
            .chance(40)
            .then(|| scope(&mut ledger, &mut oracle, &mut rng, 0));
        let block_log = ledger.end_scope();
        let block_image = oracle.end();
        let after = ledger.clone();
        with_new_assets += usize::from(after.supply().len() > start.supply().len());

        // (1) The revert of the block from its stored logs, and from the block's own log, is the
        // ledger before it; the oracle's whole images give the same ledger.
        let mut reverted = after.clone();
        let (round_log, round_image) = match round_start.clone() {
            Some((log, image)) => (Some(log), Some(image)),
            None => (None, None),
        };
        let all: Vec<&UndoLog> = logs
            .iter()
            .chain([&payout])
            .chain(round_log.as_ref())
            .collect();
        for log in all.iter().rev() {
            log.restore(&mut reverted).expect("restore");
        }
        assert_eq!(reverted.supply(), start.supply(), "seed {seed}: the logs");
        let mut by_block = after.clone();
        block_log.restore(&mut by_block).expect("restore the block");
        assert_eq!(
            by_block.supply(),
            start.supply(),
            "seed {seed}: the block's log"
        );
        if let Some(image) = &block_image {
            assert_eq!(
                image,
                start.supply(),
                "seed {seed}: the oracle's block image"
            );
        }

        // (2) The whole image of each log, which the release before wrote in the base record.
        let mut oracle_images: Vec<Option<SupplyLedger>> = images;
        oracle_images.push(payout_image);
        if let Some(image) = round_image {
            oracle_images.push(image);
        }
        touched_logs += oracle_images.iter().flatten().count();
        let old_logs: Vec<UndoLog> = all
            .iter()
            .zip(&oracle_images)
            .map(|(log, image)| {
                (*log).clone().with_supply_image(match image {
                    Some(image) => SupplyImage::Full(image.clone()),
                    None => SupplyImage::None,
                })
            })
            .collect();
        let count = logs.len();
        let old = undo_of(
            old_logs[..count].to_vec(),
            round_log.as_ref().map(|_| old_logs[count + 1].clone()),
            old_logs[count].clone(),
        );
        let undo = undo_of(logs.clone(), round_log.clone(), payout.clone());

        // (3) Form 2 reads back as the logs it was written from and writes the same bytes.
        let forms = layer_forms();
        let form2 = crate::persist::encode_block_undo(&undo).expect("form 2");
        assert_eq!(layer_form(&form2), 2, "seed {seed}");
        let read2 = crate::persist::decode_block_undo(&form2, 5, &forms).expect("read form 2");
        assert_eq!(read2, undo, "seed {seed}: form 2 reads back");
        assert_eq!(
            crate::persist::encode_block_undo(&read2).expect("again"),
            form2
        );

        // (4) Form 1, the record of the release before (the oracle's whole images): it reads, writes
        // back as the same bytes, and reverts to the same ledger as form 2 does.
        let form1 = crate::persist::encode_block_undo(&old).expect("form 1");
        assert_eq!(layer_form(&form1), 1, "seed {seed}");
        let read1 = crate::persist::decode_block_undo(&form1, 5, &forms).expect("read form 1");
        assert_eq!(read1, old, "seed {seed}: form 1 reads back");
        assert_eq!(
            crate::persist::encode_block_undo(&read1).expect("again"),
            form1
        );
        let revert = |read: &BlockUndo| {
            let mut now = after.clone();
            let logs = read
                .transactions
                .iter()
                .chain([&read.payout])
                .chain(read.round_start.as_ref());
            for log in logs.collect::<Vec<_>>().into_iter().rev() {
                log.restore(&mut now).expect("restore");
            }
            now
        };
        assert_eq!(
            revert(&read1),
            revert(&read2),
            "seed {seed}: both forms revert alike"
        );
        assert_eq!(revert(&read2).supply(), start.supply(), "seed {seed}");
        // Form 2 is not larger than form 1, and smaller when the supply holds assets.
        assert!(
            form2.len() <= form1.len() || start.supply().len() == 1,
            "seed {seed}"
        );
    }
    assert!(
        touched_logs > 400,
        "the property meets logs that touch the supply"
    );
    assert!(with_new_assets > 40, "and blocks that register assets");
    let _ = asset(1);
}

fn layer_forms() -> crate::persist::StoreForms {
    crate::persist::StoreForms {
        assets_from: Some(5),
        ..crate::persist::StoreForms::tally(None)
    }
}

/// The form byte of the layer part of a record (its length is the last four bytes).
fn layer_form(record: &[u8]) -> u8 {
    let (rest, tail) = record.split_last_chunk::<4>().expect("a suffix");
    let length = usize::try_from(u32::from_le_bytes(*tail)).expect("a length");
    rest[rest.len() - length]
}

/// A block of `transfers` ROOT transfers on a ledger of `assets` assets, as a stored record.
fn transfer_block(assets: usize, transfers: u32) -> BlockUndo {
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    let mut counters = vec![(
        AssetId::ROOT,
        crate::supply::SupplyCounters {
            root: Some(crate::supply::RootCounters::default()),
            ..crate::supply::SupplyCounters::default()
        },
    )];
    for n in 1..assets {
        let mut id = [0_u8; 32];
        id[..8].copy_from_slice(&u64::try_from(n).expect("small").to_le_bytes());
        counters.push((
            AssetId::from_bytes(id),
            crate::supply::SupplyCounters::default(),
        ));
    }
    *ledger.parts_mut().supply = SupplyLedger::from_counters(counters).expect("counters");
    for who in 0..8_u8 {
        ledger
            .credit(address(who), AssetId::ROOT, Amount::new(1_000_000_000))
            .expect("fund");
    }
    ledger.begin_scope();
    let mut logs = Vec::new();
    for t in 0..transfers {
        ledger.begin_scope();
        let from = address(u8::try_from(t % 4).expect("small"));
        let to = address(4 + u8::try_from(t % 4).expect("small"));
        ledger
            .debit(from, AssetId::ROOT, Amount::new(1_000 + 3))
            .expect("debit");
        ledger
            .credit(to, AssetId::ROOT, Amount::new(1_000))
            .expect("credit");
        logs.push(ledger.end_scope());
    }
    ledger.begin_scope();
    ledger
        .record_block_subtotals(Amount::new(5), Amount::new(1), Amount::new(0))
        .expect("subtotals");
    let payout = ledger.end_scope();
    let _ = ledger.end_scope();
    undo_of(logs, None, payout)
}

#[test]
fn the_stored_undo_of_a_block_of_transfers_does_not_grow_with_the_number_of_assets() {
    let one = crate::persist::encode_block_undo(&transfer_block(1, 100)).expect("encode");
    let hundred = crate::persist::encode_block_undo(&transfer_block(100, 100)).expect("encode");
    let thousand = crate::persist::encode_block_undo(&transfer_block(1_000, 100)).expect("encode");
    assert_eq!(one.len(), hundred.len());
    assert_eq!(one.len(), thousand.len());
    // About 2 KB per transaction here (two accounts and ROOT's counters), not 148 KB at 1,000 assets.
    assert!(thousand.len() < 100 * 3_000, "{} bytes", thousand.len());
    // The memory held by the logs does not grow either: the same weight at every size.
    assert_eq!(
        transfer_block(1, 100).approx_bytes(),
        transfer_block(1_000, 100).approx_bytes()
    );
}

/// The check of a reader that knows form 1 only, which is the rule of the builds before form 2 (the
/// form byte of the layer part is 1, else the record is refused as a form it does not know).
fn a_reader_of_form_1_only_refuses(record: &[u8]) -> bool {
    layer_form(record) != 1
}

#[test]
fn a_reader_that_knows_form_1_only_refuses_form_2_and_a_reader_of_both_refuses_what_is_not_either()
{
    let block = transfer_block(3, 4);
    let form2 = crate::persist::encode_block_undo(&block).expect("form 2");
    assert!(
        a_reader_of_form_1_only_refuses(&form2),
        "an older build meets form 2 and replays"
    );
    let forms = layer_forms();
    assert!(crate::persist::decode_block_undo(&form2, 5, &forms).is_ok());
    let length = usize::try_from(u32::from_le_bytes(
        form2[form2.len() - 4..].try_into().expect("four bytes"),
    ))
    .expect("a length");
    let form_at = form2.len() - 4 - length;
    // A form no reader knows.
    for unknown in [0_u8, 3, 255] {
        let mut changed = form2.clone();
        changed[form_at] = unknown;
        assert!(crate::persist::decode_block_undo(&changed, 5, &forms).is_err());
    }
    // A supply image under form 1's flags: form 1 has no flag 4.
    let mut as_form_1 = form2.clone();
    as_form_1[form_at] = 1;
    assert!(crate::persist::decode_block_undo(&as_form_1, 5, &forms).is_err());
    // A record of form 1 whose form byte says 2: its base record holds a supply image.
    let old = {
        let mut ledger = Ledger::new();
        ledger.activate_assets(1).expect("the layer");
        ledger.begin_scope();
        ledger
            .credit(address(1), AssetId::ROOT, Amount::new(5))
            .expect("credit");
        let log = ledger.end_scope();
        let whole = log
            .clone()
            .with_supply_image(SupplyImage::Full(ledger.supply().clone()));
        undo_of(vec![whole], None, UndoLog::new())
    };
    let form1 = crate::persist::encode_block_undo(&old).expect("form 1");
    assert!(crate::persist::decode_block_undo(&form1, 5, &forms).is_ok());
    let length = usize::try_from(u32::from_le_bytes(
        form1[form1.len() - 4..].try_into().expect("four bytes"),
    ))
    .expect("a length");
    let mut claims_2 = form1.clone();
    let at = form1.len() - 4 - length;
    claims_2[at] = 2;
    assert!(crate::persist::decode_block_undo(&claims_2, 5, &forms).is_err());
}

#[test]
fn the_supply_images_of_a_layer_part_are_checked_by_the_reader() {
    // One log that touched ROOT only, then an empty payout: the part is the form byte, the log's
    // image (flags 4, `u32 k`, ROOT's id, the flag, 7 amounts) and the payout's (flags 0).
    let mut ledger = Ledger::new();
    ledger.activate_assets(1).expect("the layer");
    ledger.begin_scope();
    ledger
        .credit(address(1), AssetId::ROOT, Amount::new(5))
        .expect("credit");
    let log = ledger.end_scope();
    let block = undo_of(vec![log], None, UndoLog::new());
    let bytes = crate::persist::encode_block_undo(&block).expect("encode");
    let forms = layer_forms();
    let part = 1 + (1 + 4 + 32 + 1 + 7 * 16) + 1;
    let start = bytes.len() - 4 - part;
    assert_eq!(bytes[start], 2);
    assert_eq!(bytes[start + 1], 4, "flags: supply images");
    let broken = |what: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut changed = bytes.clone();
        change(&mut changed);
        assert!(
            crate::persist::decode_block_undo(&changed, 5, &forms).is_err(),
            "{what}"
        );
    };
    broken("k of 0", &|b| {
        b[start + 2..start + 6].copy_from_slice(&0_u32.to_le_bytes())
    });
    broken("ROOT absent", &|b| b[start + 6 + 32] = 0);
    broken("a counters flag of 2", &|b| b[start + 6 + 32] = 2);
    broken("a flag above 7", &|b| b[start + 1] = 8);
    broken("bytes left over", &|b| {
        let at = b.len() - 4;
        b.insert(at, 0);
        let new = u32::try_from(part + 1).expect("small").to_le_bytes();
        let end = b.len();
        b[end - 4..].copy_from_slice(&new);
    });
    broken("a cut counters row", &|b| {
        let cut = b.len() - 4 - 20;
        b.drain(cut..cut + 16);
        let new = u32::try_from(part - 16).expect("small").to_le_bytes();
        let end = b.len();
        b[end - 4..].copy_from_slice(&new);
    });
    assert!(crate::persist::decode_block_undo(&bytes, 5, &forms).is_ok());
}
