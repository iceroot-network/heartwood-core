//! The rules of the asset operations (`docs/spec/assets.md` section 11) through the production
//! staged judgement: the creation, the metadata update, the four authority operations, the exit and
//! the asset rule of `TRANSFER` and `BURN`, in the order of the table of that section. Each test
//! builds its state through the rules themselves and names the stored record that pins the same
//! case where there is one (`vectors/ac-signed` `ac-rules`).

mod ac_world;

use ac_world::{Actor, BURN_MINIMUM, ONE_ROOT, ROOT, World, asset_of};
use heartwood_crypto::assets::{MetadataRef, MetadataUri};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::accounts::Account;
use heartwood_state::assets::record::AuthoritySlot;

const HEIGHT: u32 = 2;

fn metadata(tag: u8) -> MetadataRef {
    MetadataRef {
        uri: MetadataUri::parse(b"https://example.org/meta.json").expect("a URI"),
        content_hash: [tag; 32],
    }
}

/// A world with `who` funded and `who` having created an asset of `supply` units (no list); the id.
fn with_asset(who: &mut Actor, supply: u128) -> (World, AssetId) {
    let mut world = World::new();
    world.fund(who.address, 500 * ONE_ROOT);
    let id = asset_of(&who.address, who.next_nonce);
    world
        .send(HEIGHT, who, &|b| {
            b.asset_create("Gold", "GLD", 6, supply, None, &[])
                .expect("a creation")
        })
        .expect("the creation");
    (world, id)
}

fn slot_of(world: &World, id: &AssetId) -> AuthoritySlot {
    world
        .ledger
        .assets()
        .expect("the layer")
        .slot_of(id)
        .expect("registered")
}

fn counters(world: &World, id: &AssetId) -> (u128, u128, u128, u128) {
    let c = world.ledger.supply().get(id).expect("counters");
    (
        c.issued.units(),
        c.burned.units(),
        c.migrated_out.units(),
        c.hosted.units(),
    )
}

// ---- ASSET_CREATE ------------------------------------------------------------------------------

#[test]
fn a_creation_registers_the_record_credits_the_list_and_the_remainder_and_sets_the_counters() {
    let mut alice = Actor::new();
    let (bob, carol) = (Actor::new(), Actor::new());
    let mut world = World::new();
    world.fund(alice.address, 500 * ONE_ROOT);
    let id = asset_of(&alice.address, 1);
    let list = [(bob.address, 40), (carol.address, 25)];
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_create("Gold Coin", "GLD", 18, 100, Some(metadata(9)), &list)
                .expect("a creation")
        })
        .expect("the creation");
    let record = world.ledger.assets().unwrap().get(&id).expect("registered");
    assert_eq!(record.name.as_str(), "Gold Coin");
    assert_eq!(record.symbol.as_str(), "GLD");
    assert_eq!(record.metadata, Some(metadata(9)));
    assert_eq!(
        record.authorities.asset,
        AuthoritySlot::Held {
            holder: alice.address,
            pending: None
        }
    );
    // The list takes 65 units and the creator the remainder of 35 (`ac-rules` creation records).
    assert_eq!(world.balance(bob.address, id), 40);
    assert_eq!(world.balance(carol.address, id), 25);
    assert_eq!(world.balance(alice.address, id), 35);
    assert_eq!(counters(&world, &id), (100, 0, 0, 100));
    world.check(HEIGHT);
}

#[test]
fn a_creator_that_is_in_the_list_adds_to_its_remainder_and_a_full_list_leaves_it_nothing() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let mut world = World::new();
    world.fund(alice.address, 500 * ONE_ROOT);
    let id = asset_of(&alice.address, 1);
    let list = [(alice.address, 10), (bob.address, 90)];
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_create("Gold", "GLD", 0, 100, None, &list)
                .expect("a creation")
        })
        .expect("the creation");
    // The list takes the whole supply: no remainder is credited, and the creator holds its entry.
    assert_eq!(world.balance(alice.address, id), 10);
    assert_eq!(world.balance(bob.address, id), 90);
    assert_eq!(counters(&world, &id), (100, 0, 0, 100));
    world.check(HEIGHT);
}

#[test]
fn the_id_of_a_creation_depends_on_its_nonce_so_two_creations_make_two_assets() {
    let mut alice = Actor::new();
    let (mut world, first) = with_asset(&mut alice, 10);
    let second = asset_of(&alice.address, alice.next_nonce);
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_create("Gold", "GLD", 6, 10, None, &[])
                .expect("a creation")
        })
        .expect("the second creation");
    assert_ne!(first, second);
    assert_eq!(world.balance(alice.address, first), 10);
    assert_eq!(world.balance(alice.address, second), 10);
    world.check(HEIGHT);
}

#[test]
fn a_creation_pays_the_surcharge_of_the_release_in_root() {
    let mut alice = Actor::new();
    let mut world = World::new();
    world.fund(alice.address, 500 * ONE_ROOT);
    let before = world.balance(alice.address, ROOT);
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_create("Gold", "GLD", 6, 10, None, &[])
                .expect("a creation")
        })
        .expect("the creation");
    let paid = before - world.balance(alice.address, ROOT);
    // 75 ROOT of surcharge and a size term of about 0.0077 ROOT (`assets.md` section 8).
    assert!(paid > 75 * ONE_ROOT && paid < 76 * ONE_ROOT, "{paid}");
}

// ---- ASSET_METADATA_UPDATE ---------------------------------------------------------------------

#[test]
fn the_holder_replaces_the_metadata_and_an_equal_pair_or_none_against_none_is_unchanged() {
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10);
    // None against none (`ac-rules` metadata records).
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.asset_metadata_update(id, None).expect("an update")
    });
    assert_eq!(World::code(verdict), Some("metadata_unchanged"));
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_metadata_update(id, Some(metadata(1)))
                .expect("an update")
        })
        .expect("set");
    assert_eq!(
        world.ledger.assets().unwrap().get(&id).unwrap().metadata,
        Some(metadata(1))
    );
    let same = world.send(HEIGHT, &mut alice, &|b| {
        b.asset_metadata_update(id, Some(metadata(1)))
            .expect("an update")
    });
    assert_eq!(World::code(same), Some("metadata_unchanged"));
    // Another content hash under the same URI is another pair.
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_metadata_update(id, Some(metadata(2)))
                .expect("an update")
        })
        .expect("changed");
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_metadata_update(id, None).expect("an update")
        })
        .expect("cleared");
    assert_eq!(
        world.ledger.assets().unwrap().get(&id).unwrap().metadata,
        None
    );
    world.check(HEIGHT);
}

#[test]
fn a_metadata_update_is_judged_by_the_registry_then_the_slot_then_the_value() {
    let mut alice = Actor::new();
    let mut mallory = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10);
    world.fund(mallory.address, 10 * ONE_ROOT);
    let unknown = AssetId::from_bytes([0x77; 32]);
    let verdicts = [
        // The registry first, even with a nonce the sender never had (the first nonce is its own).
        (unknown, Some(metadata(1)), "asset_not_found"),
        // ROOT has no authority.
        (ROOT, Some(metadata(1)), "asset_has_no_authority"),
        // Not the holder.
        (id, Some(metadata(1)), "not_authority_holder"),
    ];
    for (asset, pointer, want) in verdicts {
        let verdict = world.send(HEIGHT, &mut mallory, &|b| {
            b.asset_metadata_update(asset, pointer.clone())
                .expect("an update")
        });
        assert_eq!(World::code(verdict), Some(want), "{asset:?}");
    }
    world.check(HEIGHT);
}

// ---- the authority operations ------------------------------------------------------------------

#[test]
fn a_proposal_is_accepted_by_the_proposed_account_and_the_creator_loses_the_role() {
    let mut alice = Actor::new();
    let mut bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10);
    world.fund(bob.address, 10 * ONE_ROOT);
    let to = bob.address;
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_propose(id, to).expect("a proposal")
        })
        .expect("proposed");
    assert_eq!(
        slot_of(&world, &id),
        AuthoritySlot::Held {
            holder: alice.address,
            pending: Some(bob.address)
        }
    );
    world
        .send(HEIGHT, &mut bob, &|b| {
            b.authority_accept(id).expect("an acceptance")
        })
        .expect("accepted");
    assert_eq!(
        slot_of(&world, &id),
        AuthoritySlot::Held {
            holder: bob.address,
            pending: None
        }
    );
    // The creator is not the holder any more.
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.asset_metadata_update(id, Some(metadata(1)))
            .expect("an update")
    });
    assert_eq!(World::code(verdict), Some("not_authority_holder"));
    world.check(HEIGHT);
}

#[test]
fn a_new_proposal_replaces_the_pending_one_and_the_holder_may_cancel_it() {
    let mut alice = Actor::new();
    let (bob, carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 10);
    for to in [bob.address, carol.address] {
        world
            .send(HEIGHT, &mut alice, &|b| {
                b.authority_propose(id, to).expect("a proposal")
            })
            .expect("proposed");
    }
    assert_eq!(
        slot_of(&world, &id),
        AuthoritySlot::Held {
            holder: alice.address,
            pending: Some(carol.address)
        }
    );
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_cancel(id).expect("a cancel")
        })
        .expect("cancelled");
    assert_eq!(
        slot_of(&world, &id),
        AuthoritySlot::Held {
            holder: alice.address,
            pending: None
        }
    );
    // Nothing is pending now.
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.authority_cancel(id).expect("a cancel")
    });
    assert_eq!(World::code(verdict), Some("no_pending_proposal"));
    world.check(HEIGHT);
}

#[test]
fn the_codes_of_the_authority_operations_in_the_order_of_the_slot_rule() {
    let mut alice = Actor::new();
    let (mut bob, mut carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 10);
    world.fund(bob.address, 10 * ONE_ROOT);
    world.fund(carol.address, 10 * ONE_ROOT);
    let to_self = alice.address;
    let to_bob = bob.address;
    // A proposal to the holder itself.
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.authority_propose(id, to_self).expect("p")
    });
    assert_eq!(World::code(verdict), Some("proposal_to_holder"));
    // Accept with nothing pending, then by a third account while a proposal is pending.
    let verdict = world.send(HEIGHT, &mut bob, &|b| b.authority_accept(id).expect("a"));
    assert_eq!(World::code(verdict), Some("not_pending_holder"));
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_propose(id, to_bob).expect("p")
        })
        .expect("proposed");
    let verdict = world.send(HEIGHT, &mut carol, &|b| b.authority_accept(id).expect("a"));
    assert_eq!(World::code(verdict), Some("not_pending_holder"));
    // Cancel and renounce by an account that is not the holder.
    let verdict = world.send(HEIGHT, &mut bob, &|b| b.authority_cancel(id).expect("c"));
    assert_eq!(World::code(verdict), Some("not_authority_holder"));
    let verdict = world.send(HEIGHT, &mut bob, &|b| b.authority_renounce(id).expect("r"));
    assert_eq!(World::code(verdict), Some("not_authority_holder"));
    // Every one of the five on ROOT.
    for code in [
        world.send(HEIGHT, &mut carol, &|b| {
            b.authority_accept(ROOT).expect("a")
        }),
        world.send(HEIGHT, &mut carol, &|b| {
            b.authority_cancel(ROOT).expect("c")
        }),
        world.send(HEIGHT, &mut carol, &|b| {
            b.authority_renounce(ROOT).expect("r")
        }),
        world.send(HEIGHT, &mut carol, &|b| {
            b.authority_propose(ROOT, to_bob).expect("p")
        }),
        world.send(HEIGHT, &mut carol, &|b| {
            b.asset_metadata_update(ROOT, None).expect("m")
        }),
    ] {
        assert_eq!(World::code(code), Some("asset_has_no_authority"));
    }
    world.check(HEIGHT);
}

#[test]
fn a_renounce_drops_the_pending_proposal_and_every_operation_answers_authority_renounced_after() {
    let mut alice = Actor::new();
    let mut bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10);
    world.fund(bob.address, 10 * ONE_ROOT);
    let to = bob.address;
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_propose(id, to).expect("p")
        })
        .expect("proposed");
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_renounce(id).expect("r")
        })
        .expect("renounced");
    assert_eq!(slot_of(&world, &id), AuthoritySlot::Renounced);
    let verdicts = [
        world.send(HEIGHT, &mut bob, &|b| b.authority_accept(id).expect("a")),
        world.send(HEIGHT, &mut alice, &|b| b.authority_cancel(id).expect("c")),
        world.send(HEIGHT, &mut alice, &|b| {
            b.authority_renounce(id).expect("r")
        }),
        world.send(HEIGHT, &mut alice, &|b| {
            b.authority_propose(id, to).expect("p")
        }),
        world.send(HEIGHT, &mut alice, &|b| {
            b.asset_metadata_update(id, None).expect("m")
        }),
    ];
    for verdict in verdicts {
        assert_eq!(World::code(verdict), Some("authority_renounced"));
    }
    assert_eq!(slot_of(&world, &id), AuthoritySlot::Renounced);
    world.check(HEIGHT);
}

// ---- ASSET_EXIT --------------------------------------------------------------------------------

#[test]
fn an_exit_debits_the_sender_and_moves_hosted_to_migrated_out_and_nothing_else() {
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 100);
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.clone()
                .with_memo("0xabc")
                .expect("a memo")
                .asset_exit(id, 30)
                .expect("an exit")
        })
        .expect("the exit");
    assert_eq!(world.balance(alice.address, id), 70);
    assert_eq!(counters(&world, &id), (100, 0, 30, 70));
    // The whole balance: the row leaves the map (canonical balances).
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_exit(id, 70).expect("an exit")
        })
        .expect("the rest");
    assert!(
        world
            .ledger
            .account(&alice.address)
            .is_some_and(|a: &Account| a.balance(id) == Amount::ZERO)
    );
    assert_eq!(counters(&world, &id), (100, 0, 100, 0));
    world.check(HEIGHT);
}

#[test]
fn an_exit_of_root_is_root_cannot_exit_whatever_its_nonce_and_fee() {
    let mut alice = Actor::new();
    let mut world = World::new();
    world.fund(alice.address, 500 * ONE_ROOT);
    // `ac-rules` exit records: the answer is the exit rule's, before the nonce and the fee floor.
    let tx = world.make(HEIGHT, &alice, 1, Some(0), &|b| {
        b.asset_exit(ROOT, 1).expect("an exit")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("root_cannot_exit")
    );
    let tx = world.make(HEIGHT, &alice, 1, None, &|b| {
        b.asset_exit(ROOT, 1).expect("an exit")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("root_cannot_exit")
    );
    alice.next_nonce = 1;
    world.check(HEIGHT);
}

#[test]
fn an_exit_is_judged_by_the_registry_then_the_holding_and_a_wrong_nonce_stays_insufficient() {
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 100);
    let unknown = AssetId::from_bytes([0x77; 32]);
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.asset_exit(unknown, 1).expect("e")
    });
    assert_eq!(World::code(verdict), Some("asset_not_found"));
    let verdict = world.send(HEIGHT, &mut alice, &|b| b.asset_exit(id, 101).expect("e"));
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    // A wrong nonce for an exit that its own checks refuse: the own check answers.
    let tx = world.make(HEIGHT, &alice, alice.next_nonce + 5, None, &|b| {
        b.asset_exit(id, 101).expect("e")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("insufficient_balance")
    );
    // And for an exit that they accept, the nonce is judged.
    let tx = world.make(HEIGHT, &alice, alice.next_nonce + 5, None, &|b| {
        b.asset_exit(id, 1).expect("e")
    });
    assert_eq!(World::code(world.apply(HEIGHT, &tx)), Some("bad_nonce"));
    world.check(HEIGHT);
}

// ---- TRANSFER and BURN of another asset --------------------------------------------------------

#[test]
fn a_transfer_of_another_asset_debits_the_sum_credits_each_line_and_costs_root_only_the_fee() {
    let mut alice = Actor::new();
    let (bob, carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 100);
    let root_before = world.balance(alice.address, ROOT);
    let lines = [
        (bob.address, Amount::new(30)),
        (carol.address, Amount::new(5)),
        (bob.address, Amount::new(1)),
    ];
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.transfer_asset(id, &lines).expect("a transfer")
        })
        .expect("the transfer");
    assert_eq!(world.balance(alice.address, id), 64);
    assert_eq!(world.balance(bob.address, id), 31);
    assert_eq!(world.balance(carol.address, id), 5);
    // ROOT moved by the fee only, far below one ROOT.
    let paid = root_before - world.balance(alice.address, ROOT);
    assert!(paid > 0 && paid < ONE_ROOT / 10, "{paid}");
    assert_eq!(counters(&world, &id), (100, 0, 0, 100));
    world.check(HEIGHT);
}

#[test]
fn a_transfer_of_another_asset_is_judged_by_the_registry_the_sum_and_the_holding_before_the_nonce()
{
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 100);
    let unknown = AssetId::from_bytes([0x77; 32]);
    let one = [(bob.address, Amount::new(1))];
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.transfer_asset(unknown, &one).expect("t")
    });
    assert_eq!(World::code(verdict), Some("asset_not_found"));
    // A sum past u128 is amount_overflow; the registry is judged before it.
    let wide = [
        (bob.address, Amount::new(u128::MAX)),
        (bob.address, Amount::new(2)),
    ];
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.transfer_asset(id, &wide).expect("t")
    });
    assert_eq!(World::code(verdict), Some("amount_overflow"));
    let over = [(bob.address, Amount::new(101))];
    let tx = world.make(HEIGHT, &alice, alice.next_nonce + 3, None, &|b| {
        b.transfer_asset(id, &over).expect("t")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("insufficient_balance")
    );
    world.check(HEIGHT);
}

#[test]
fn a_burn_of_another_asset_has_no_minimum_and_lowers_hosted_and_raises_burned() {
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 100);
    // One unit: far below the ROOT minimum, which does not apply to another asset.
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.burn_asset(id, Amount::new(1)).expect("a burn")
        })
        .expect("the burn");
    assert_eq!(world.balance(alice.address, id), 99);
    assert_eq!(counters(&world, &id), (100, 1, 0, 99));
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.burn_asset(id, Amount::new(100)).expect("b")
    });
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    let unknown = AssetId::from_bytes([0x77; 32]);
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.burn_asset(unknown, Amount::new(1)).expect("b")
    });
    assert_eq!(World::code(verdict), Some("asset_not_found"));
    world.check(HEIGHT);
}

#[test]
fn a_burn_of_another_asset_pays_the_size_term_of_the_floor_and_a_root_burn_nothing() {
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 100);
    let tx = world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
        b.burn_asset(id, Amount::new(1)).expect("a burn")
    });
    assert!(tx.unsigned().fee > 0);
    world.apply(HEIGHT, &tx).expect("accepted at its floor");
    alice.next_nonce += 1;
    // A ROOT burn at the minimum pays no fee at all.
    let tx = world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
        b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
    });
    assert_eq!(tx.unsigned().fee, 0);
    world.apply(HEIGHT, &tx).expect("accepted");
    world.check(HEIGHT);
}

// ---- the ROOT cover is a checked sum, for the operations of ROOT -------------------------------

#[test]
fn the_root_cover_is_the_fee_plus_the_amount_as_a_checked_sum() {
    let mut alice = Actor::new();
    let mut world = World::new();
    world.fund(alice.address, 500 * ONE_ROOT);
    // A fee and a ROOT burn amount whose sum passes u128: amount_overflow before the balance.
    let tx = world.make(HEIGHT, &alice, 1, Some(u128::MAX), &|b| {
        b.burn(Amount::new(BURN_MINIMUM)).expect("a burn")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("amount_overflow")
    );
    // A fee and an amount that fit but exceed the balance: insufficient_balance.
    let tx = world.make(HEIGHT, &alice, 1, Some(ONE_ROOT), &|b| {
        b.burn(Amount::new(600 * ONE_ROOT)).expect("a burn")
    });
    assert_eq!(
        World::code(world.apply(HEIGHT, &tx)),
        Some("insufficient_balance")
    );
    // A creation, an authority operation and an exit move no ROOT: their cover is the fee alone.
    let id = asset_of(&alice.address, 1);
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.asset_create("Gold", "GLD", 0, 5, None, &[]).expect("c")
        })
        .expect("created");
    world
        .send(HEIGHT, &mut alice, &|b| b.asset_exit(id, 1).expect("e"))
        .expect("exited");
    world.check(HEIGHT);
}

// ---- the guard and the pause -------------------------------------------------------------------

#[test]
fn with_the_switch_off_the_rule_answers_operation_not_active() {
    let mut alice = Actor::new();
    let mut on = World::new();
    on.fund(alice.address, 500 * ONE_ROOT);
    let tx = on.make(HEIGHT, &alice, 1, None, &|b| {
        b.asset_create("Gold", "GLD", 0, 5, None, &[])
            .expect("a creation")
    });
    // The bytes were made under rules that take the type; the judging chain's milestone has the
    // switch off, which no decoded transaction reaches: the guard answers.
    let mut off = World::switched_off();
    off.fund(alice.address, 500 * ONE_ROOT);
    assert_eq!(
        World::code(off.apply(HEIGHT, &tx)),
        Some("operation_not_active")
    );
    alice.next_nonce = 1;
}

#[test]
fn in_a_paused_block_each_operation_is_paused_and_an_exit_of_root_is_paused_not_root_cannot_exit() {
    use heartwood_state::finality::stall::Pause;
    let mut alice = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10);
    let bob = Actor::new();
    let to = bob.address;
    let one = [(bob.address, Amount::new(1))];
    let transactions = [
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.asset_create("A", "A", 0, 1, None, &[]).expect("c")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.asset_metadata_update(id, None).expect("m")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.authority_propose(id, to).expect("p")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.authority_accept(id).expect("a")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.authority_cancel(id).expect("c")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.authority_renounce(id).expect("r")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.asset_exit(id, 1).expect("e")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.asset_exit(ROOT, 1).expect("e")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.transfer_asset(id, &one).expect("t")
        }),
        world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
            b.burn_asset(id, Amount::new(1)).expect("b")
        }),
    ];
    for tx in &transactions {
        let verdict = world.apply_paused(HEIGHT, tx, Pause::Paused);
        assert_eq!(World::code(verdict), Some("paused"), "{}", tx.type_name());
    }
    world.check(HEIGHT);
}

#[test]
fn nobody_can_credit_an_unknown_address_so_an_unfunded_account_cannot_create() {
    // An account with no key and no balance sends only nonce 1, and the fee needs ROOT.
    let mut alice = Actor::new();
    let mut world = World::new();
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.asset_create("Gold", "GLD", 0, 5, None, &[])
            .expect("a creation")
    });
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    let _ = Address::from_bytes([0; 32]);
}
