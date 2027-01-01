//! Offline proposal and installation over a durable signed development chain.
use super::*;
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, IncomingBlock, ProcessContext,
    chain_state::round_rules, processor::header_fields::expected_set_hash,
};
use heartwood_crypto::genesis::devnet::{DevnetSeeds, address_of_seed};
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal};
use heartwood_primitives::{AnySecretKey, MlDsaSeed, SigningTag, sign};
use heartwood_state::{round_state::RewardRules, slot_rounds::reward_for_in};
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};
use zeroize::Zeroizing;

pub(crate) fn populate(files: &CryptoFiles, data: &Path) -> Vec<Refresh> {
    signed(files, data, 160).0
}

pub(crate) fn signed(
    files: &CryptoFiles,
    data: &Path,
    end: u32,
) -> (Vec<Refresh>, heartwood_state::State, u32) {
    let mut store = ChainStore::open_sealing(&Settings::in_data_dir(data), 1).unwrap();
    let result = signed_into(
        files,
        &mut store,
        end,
        &mut heartwood_blockchain::NoObserver,
    );
    assert_eq!(store.database().seal_cursor().unwrap(), Some(0));
    assert!(store.database().history_floor().unwrap() >= 5);
    result
}

pub(crate) fn signed_into(
    files: &CryptoFiles,
    store: &mut ChainStore,
    end: u32,
    observer: &mut impl heartwood_blockchain::CommitObserver,
) -> (Vec<Refresh>, heartwood_state::State, u32) {
    let (pin, genesis) = pinned_genesis(files).unwrap();
    let rules = NetworkRules::new(files, &pin);
    let mut state = restore::restore(store, &rules, &pin, &genesis)
        .unwrap()
        .state;
    observer.restarted(&state);
    let seeds = DevnetSeeds::parse(heartwood_cli::network::DEVNET_SEEDS).unwrap();
    let keys: BTreeMap<_, _> = seeds
        .validators
        .iter()
        .map(|v| {
            (
                address_of_seed(&v.account),
                AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(v.consensus))),
            )
        })
        .collect();
    let mut last = BTreeMap::new();
    let mut points = Vec::new();
    let mut chunk = store.begin().unwrap();
    let mut prior = 0;
    for height in 2..=end {
        if height == end {
            prior = state.finalized_height().unwrap();
        }
        let slot = height - 1;
        let rounds = round_rules(&files.milestones, height).unwrap();
        let number = rounds.round_of_block(height, slot).unwrap();
        let ctx = rules.block_context(height);
        let params = ctx.params;
        let opening;
        let round = if number > state.round().number() {
            opening = state.plan_opening(&rounds, number, params).unwrap().0;
            &opening
        } else {
            state.round()
        };
        let who = *round
            .scheduled_in(rounds.scheme(), u64::from(slot))
            .unwrap();
        let rewards = RewardRules::from_params_in(&rounds, params).unwrap();
        let facts = SlotFacts {
            height,
            timestamp: slot * u32::from(params.block_time.unwrap()),
            previous_block: *state.tip().id.as_bytes(),
            producer: *who.as_bytes(),
            reward: reward_for_in(&rounds, round, &who, &rewards)
                .unwrap()
                .units(),
            withheld: false,
        };
        let mut block = assemble(&facts, &BlockRules::from_params(params).unwrap(), &[]).unwrap();
        block.header.max_height_previously_forged = last.insert(who, height).unwrap_or(0);
        block.header.max_height_prevoted = state.tally().unwrap().expected_max_height_prevoted();
        block.header.validator_set_hash = expected_set_hash(
            &state,
            &rounds,
            params,
            (files.network.chain_id, &pin.genesis_hash),
            &block.header,
        )
        .unwrap();
        let message = ctx
            .scope
            .message(SigningTag::Block, block.id().unwrap().as_bytes());
        let signature = sign(&keys[&who], &message).unwrap();
        let bytes = seal(&block, signature.as_bytes()).unwrap().bytes;
        let lookup = |at| {
            chunk
                .producer_at(at)
                .map(|r| r.map(Into::into))
                .map_err(|e| e.to_string())
        };
        let context = ProcessContext::new(&rules, height, u32::MAX).with_chain(&lookup);
        let incoming = IncomingBlock { bytes };
        let applied = BlockProcessor
            .process(&mut state, &context, &incoming)
            .unwrap();
        chunk
            .write_applied(&applied.block, &state, &applied.applied)
            .unwrap();
        observer.applied(&state, &incoming.bytes, &applied.applied);
        if matches!(height, 2 | 5) {
            points.push(Refresh::at(&state).unwrap());
        }
    }
    chunk.commit().unwrap();
    (points, state, prior)
}

#[test]
fn two_offline_proposals_bind_finalized_replay_and_survive_restart() {
    let (dir, mut pins) = super::super::tests::fixture("offline-proposals");
    let root = dir.path();
    let files = crate::config::load_node_crypto("devnet", &root.join("node1/config")).unwrap();
    let data = root.join("node1/data");
    let expected = populate(&files, &data);
    let seeds = [(); 2].map(|_| MlDsaSeed::generate().unwrap());
    let public = seeds
        .each_ref()
        .map(|s| hex::encode(s.public_key().as_bytes()));
    pins["refresh_keys"] = serde_json::json!(public);
    let keys = seeds.map(AnySecretKey::MlDsa65);
    for path in [root.join("trust"), root.join("trust/node1")] {
        fs::create_dir(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let trust = Trust::from_pins(&pins, "node1", &files, 1).unwrap();
    let head = trust.directory.join("head");
    fs::write(&head, [0; 40]).unwrap();
    fs::set_permissions(&head, fs::Permissions::from_mode(0o600)).unwrap();
    let propose = |height| check(&trust, &files, &data, Some(height), &[]);
    let install = |bytes: &[u8]| check(&trust, &files, &data, None, bytes);
    let signed = |body: &[u8]| {
        let mut receipt = body.to_vec();
        for key in &keys {
            receipt.extend_from_slice(sign(key, &trust.message(body)).unwrap().as_bytes());
        }
        receipt
    };
    assert!(
        propose(160)
            .unwrap_err()
            .to_string()
            .contains("durable finality")
    );
    let mut digest = [0; 32];
    for (index, point) in expected.iter().enumerate() {
        // Reopen and replay the originals separately for each proposal.
        let body = propose(point.height).unwrap().unwrap();
        assert_eq!(propose(point.height).unwrap().unwrap(), body);
        assert_eq!(&body[BODY - 104..BODY - 72], &digest);
        let mut conflict = body.clone();
        conflict[BODY - 1] ^= 1;
        assert!(
            install(&signed(&conflict))
                .unwrap_err()
                .to_string()
                .contains("conflicts with replay")
        );
        assert_eq!(register::load(&trust.directory, None).unwrap().len(), index);
        let receipt = signed(&body);
        assert!(install(&receipt).unwrap().is_none());
        assert!(
            install(&receipt)
                .unwrap_err()
                .to_string()
                .contains("nonmonotonic")
        );
        digest = sha256(&body);
        assert_eq!(&fs::read(&head).unwrap()[8..], &digest);
    }
    let reopened = Trust::from_pins(&pins, "node1", &files, 1).unwrap();
    let records = register::load(&reopened.directory, None).unwrap();
    let (prior, points) = reopened.authenticate(&records).unwrap();
    assert_eq!(prior.number, 2);
    assert_eq!(prior.digest, digest);
    assert_eq!(points, expected);
    let (pin, genesis) = pinned_genesis(&files).unwrap();
    let mut rules = NetworkRules::new(&files, &pin);
    rules.refresh = points;
    let mut store = ChainStore::open_sealing(&Settings::in_data_dir(&data), 1).unwrap();
    let restored = restore::restore(&mut store, &rules, &pin, &genesis).unwrap();
    assert_eq!(restored.state.height(), 160);
    rules.refresh[0].context[0] ^= 1;
    assert!(restore::restore(&mut store, &rules, &pin, &genesis).is_err());
}
