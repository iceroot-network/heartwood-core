//! What the devnet tests share: the fake chain generator, with the seeds of 53 validators.

#![allow(dead_code)] // each test file uses some of it

use std::cell::RefCell;
use std::fs;
use std::sync::OnceLock;

use heartwood_cli::errors::NetworkError;
use heartwood_cli::seams::{ChainGenerator, GenerateOptions, Generated, GeneratedValidator};
use heartwood_kernel::Clock;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::keyid::node_id;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Hrp, SchemeId, hex};
use serde_json::json;
use zeroize::Zeroizing;

/// The epoch text of `network.json` for the time `ms`: whole seconds, `YYYY-MM-DDTHH:MM:SSZ`.
pub fn epoch(ms: i64) -> String {
    let text = heartwood_kernel::timestamp::UtcDateTime::from_unix_ms(ms)
        .unwrap()
        .to_iso_string();
    format!("{}Z", &text[..19])
}

/// One validator of the fake chain: its name, address and seeds, and the node id its node seed
/// makes (made once: the seeds do not change between chains).
pub struct Seeds {
    pub name: String,
    pub address: String,
    pub consensus: String,
    pub node: String,
    pub node_id: String,
}

pub fn seeds() -> &'static [Seeds] {
    static SEEDS: OnceLock<Vec<Seeds>> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let seed = |value: usize| format!("{value:064x}");
        let id_of = |seed: &str| {
            let bytes = Zeroizing::new(hex::decode_array::<32>(seed).unwrap());
            let key = MlDsaSeed::from_bytes(bytes).public_key();
            hex::encode(&node_id(SchemeId::MlDsa65, key.as_bytes()))
        };
        (1..=53_u8)
            .map(|i| Seeds {
                name: format!("genesis_{i}"),
                address: Address::from_bytes([i; 32]).to_text(Hrp::Tice),
                consensus: seed(usize::from(i)),
                node: seed(1_000 + usize::from(i)),
                node_id: id_of(&seed(1_000 + usize::from(i))),
            })
            .collect()
    })
}

/// A generator that writes four small crypto files, and the wallets of 53 validators.
pub struct FakeChain {
    name: &'static str,
    /// The `force` flag, the seed and the ceremony nonce of each call.
    pub calls: RefCell<Vec<(bool, String, Option<String>)>>,
    /// The donation validators of each call.
    pub donations: RefCell<Vec<Option<[u32; 2]>>>,
    /// Whether each call asked for rounds by slot.
    pub by_slot: RefCell<Vec<bool>>,
    /// Whether each call asked for the finality fields to be lifted.
    pub fields_from: RefCell<Vec<bool>>,
    /// The milestone settings of each call, as the texts `HEIGHT:KEY=VALUE`.
    pub entries: RefCell<Vec<Vec<String>>>,
}

impl FakeChain {
    pub fn new(name: &'static str) -> FakeChain {
        FakeChain {
            name,
            calls: RefCell::new(Vec::new()),
            donations: RefCell::new(Vec::new()),
            by_slot: RefCell::new(Vec::new()),
            fields_from: RefCell::new(Vec::new()),
            entries: RefCell::new(Vec::new()),
        }
    }
}

impl ChainGenerator for FakeChain {
    fn generate(
        &self,
        options: &GenerateOptions,
        _: &dyn Clock,
    ) -> Result<Generated, NetworkError> {
        assert_eq!(
            (options.network.as_str(), options.chain_only),
            ("devnet", true)
        );
        self.calls.borrow_mut().push((
            options.force,
            options.seed.clone(),
            options.ceremony_nonce.clone(),
        ));
        self.donations
            .borrow_mut()
            .push(options.donation_validators);
        self.by_slot.borrow_mut().push(options.rounds_by_slot);
        self.fields_from.borrow_mut().push(options.fields_from);
        let texts = options.milestone_entries.iter();
        let texts = texts.map(|e| format!("{}:{}={}", e.height, e.key, e.value));
        self.entries.borrow_mut().push(texts.collect());
        let dir = options.out.join("crypto");
        fs::create_dir_all(&dir).unwrap();
        let epoch = options.epoch.clone().unwrap();
        // The epoch is part of the genesis: the hash follows it.
        let nonce = options.ceremony_nonce.clone().unwrap();
        let hash = hex::encode(&sha256(format!("{nonce}/{epoch}").as_bytes()));
        let network = format!(
            "{{\n    \"name\": \"{}\",\n    \"chainId\": 27668,\n    \"hrp\": \"tice\",\n    \"genesisHash\": \"{hash}\",\n    \"epoch\": \"{epoch}\"\n}}\n",
            self.name
        );
        let milestones = "{\n    \"milestones\": [\n        {\n            \"height\": 1,\n            \"blockTime\": 8\n        }\n    ]\n}\n";
        fs::write(dir.join("network.json"), network).unwrap();
        fs::write(dir.join("milestones.json"), milestones).unwrap();
        fs::write(
            dir.join("genesisBlock.json"),
            format!("{{\n    \"id\": \"{hash}\"\n}}\n"),
        )
        .unwrap();
        // The real generator writes the exceptions file with the other three.
        fs::write(dir.join("exceptions.json"), "{}\n").unwrap();
        let entry = |seeds: &Seeds| {
            json!({ "name": seeds.name, "address": seeds.address,
                    "consensusSeed": seeds.consensus, "nodeSeed": seeds.node,
                    "nodeId": seeds.node_id })
        };
        let wallets = json!({ "warning": "DEVNET ONLY", "accounts": [],
                              "validators": seeds().iter().map(entry).collect::<Vec<_>>() });
        fs::write(options.out.join("wallets.json"), wallets.to_string()).unwrap();
        // The real generator records the build beside the crypto directory; the text follows the
        // genesis hash and the epoch, as the real record does.
        let record =
            json!({ "format": "test-genesis-manifest", "genesisHash": hash, "epoch": epoch });
        fs::write(
            options.out.join("genesis-manifest.json"),
            record.to_string(),
        )
        .unwrap();
        let validator = |seeds: &Seeds| GeneratedValidator {
            name: seeds.name.clone(),
            public_key: String::new(),
            secret_key: Zeroizing::new(seeds.consensus.clone()),
        };
        Ok(Generated {
            out: options.out.clone(),
            genesis_id: hash,
            epoch,
            validators: seeds().iter().map(validator).collect(),
            files: Vec::new(),
        })
    }
}
