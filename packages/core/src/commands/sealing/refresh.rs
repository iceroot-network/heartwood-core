//! Only an offline operation can extend the local trust chain. Network input
//! never reaches the register, keys or off-chain message parser.
use super::{BODY, RECEIPT, Result, build, field, private, register};
use crate::app::network::{NetworkRules, POLICY, pinned_genesis};
use heartwood_blockchain::{
    ChainStore, finality_anchor as anchor, restore,
    sealing::{Refresh, replay_history},
};
use heartwood_crypto::utils::bytes::{Reader, Writer};
use heartwood_database::{ChainRead, Settings};
use heartwood_kernel::config::crypto::CryptoFiles;
use heartwood_primitives::{
    AnyPublicKey, AnySignature, ChainIdentity, SchemeId, SigningContext, SigningMessage,
    hash::sha256,
    hex,
    mldsa::{InputKind, SIGNATURE_LEN},
    signing::offchain_message,
    verify,
};
use serde_json::Value;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

type Hash = [u8; 32];

struct Trust {
    chain: ChainIdentity,
    activation: u32,
    preset: Hash,
    files: [Hash; 3],
    keys: [AnyPublicKey; 2],
    directory: PathBuf,
}

impl Trust {
    fn from_pins(pins: &Value, token: &str, files: &CryptoFiles, activation: u32) -> Result<Self> {
        let (pin, _) = pinned_genesis(files)?;
        let root = Path::new(field(pins, "root")?);
        let dir = root.join("trust");
        let directory = dir.join(token);
        private(root)?;
        private(&dir)?;
        private(&directory)?;
        let chain = ChainIdentity {
            chain_id: files.network.chain_id,
            genesis_hash: pin.genesis_hash,
            hrp: files.network.hrp,
        };
        if field(pins, "genesis")? != hex::encode(&chain.genesis_hash)
            || pins.get("height").and_then(Value::as_u64) != Some(u64::from(activation))
            || pins.get("profiles").and_then(|p| p.get(token)).is_none()
        {
            return Err("wrong trust profile".into());
        }
        let keys = pins
            .get("refresh_keys")
            .and_then(Value::as_array)
            .ok_or("missing refresh keys")?;
        let [a, b] = keys.as_slice() else {
            return Err("expected two refresh keys".into());
        };
        let parse = |key: &Value| -> Result<AnyPublicKey> {
            let bytes = hex::decode(key.as_str().ok_or("invalid refresh key")?)?;
            Ok(AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)?)
        };
        let keys = [parse(a)?, parse(b)?];
        let [a, b] = &keys;
        if a == b {
            return Err("duplicate refresh key".into());
        }
        let sums = pins.get("files").ok_or("missing file pins")?;
        let digest = |name| -> Result<Hash> { Ok(hex::decode_array(field(sums, name)?)?) };
        Ok(Self {
            chain,
            activation,
            preset: heartwood_p2p_wire::codecs::history::preset(&files.milestones, activation),
            files: [
                digest("crypto/network.json")?,
                digest("crypto/milestones.json")?,
                digest("crypto/exceptions.json")?,
            ],
            keys,
            directory,
        })
    }

    fn body(&self, prior: &Prior, next: &Refresh) -> Result<Vec<u8>> {
        if next.height <= prior.point.0 {
            return Err("nonmonotonic history refresh".into());
        }
        let mut w = Writer::with_capacity(BODY);
        w.u8(1);
        w.u64_le(
            prior
                .number
                .checked_add(1)
                .ok_or("refresh number overflow")?,
        );
        w.u64_le(self.chain.chain_id);
        w.bytes(&self.chain.genesis_hash);
        w.u32_le(self.activation);
        w.bytes(&self.preset);
        for hash in &self.files {
            w.bytes(hash);
        }
        w.u32_le(prior.point.0);
        w.bytes(&prior.point.1);
        w.bytes(&prior.digest);
        w.u32_le(next.height);
        w.bytes(&next.id);
        w.u32_le(next.sequence);
        w.bytes(&next.context);
        Ok(w.into_vec())
    }

    fn message(&self, body: &[u8]) -> SigningMessage {
        offchain_message(
            &self.chain,
            SigningContext::Chain,
            &format!("heartwood/history/refresh/v1/{}", hex::encode(body)),
        )
    }

    fn successor(&self, prior: &mut Prior, receipt: &[u8]) -> Result<Refresh> {
        if receipt.len() != RECEIPT {
            return Err("invalid history refresh length".into());
        }
        let mut r = Reader::new(receipt);
        let body = r.bytes(BODY)?;
        let mut fields = Reader::new(body);
        fields.bytes(BODY - 72)?;
        let next = Refresh {
            height: fields.u32_le()?,
            id: fields.array()?,
            sequence: fields.u32_le()?,
            context: fields.array()?,
        };
        if body != self.body(prior, &next)? {
            return Err("wrong history refresh identity, predecessor or settings".into());
        }
        let message = self.message(body);
        for key in &self.keys {
            let signature = AnySignature::from_bytes(SchemeId::MlDsa65, r.bytes(SIGNATURE_LEN)?)?;
            if !verify(
                &POLICY,
                InputKind::ConsensusObject,
                key,
                &message,
                &signature,
            ) {
                return Err("invalid history refresh signature".into());
            }
        }
        prior.number = prior
            .number
            .checked_add(1)
            .ok_or("refresh number overflow")?;
        prior.point = (next.height, next.id);
        prior.digest = sha256(body);
        Ok(next)
    }

    fn authenticate(&self, records: &[Vec<u8>]) -> Result<(Prior, Vec<Refresh>)> {
        let mut prior = Prior {
            number: 0,
            point: (1, self.chain.genesis_hash),
            digest: [0; 32],
        };
        let points = records
            .iter()
            .map(|receipt| self.successor(&mut prior, receipt))
            .collect::<Result<_>>()?;
        Ok((prior, points))
    }
}

struct Prior {
    number: u64,
    point: (u32, Hash),
    digest: Hash,
}

pub(crate) fn accepted(files: &CryptoFiles, token: &str) -> Result<Vec<Refresh>> {
    let Some(activation) = super::SEALING_HEIGHT else {
        return Ok(Vec::new());
    };
    let trust = Trust::from_pins(&build()?, token, files, activation)?;
    let records = register::load(&trust.directory, None)?;
    Ok(trust.authenticate(&records)?.1)
}

pub(super) fn run(activation: u32, propose: bool, args: &[std::ffi::OsString]) -> Result<()> {
    let [first, second] = args else {
        return Err("expected history-propose TOKEN HEIGHT or history-refresh --yes TOKEN".into());
    };
    let (name, target) = if propose {
        (
            first,
            Some(second.to_str().ok_or("invalid height")?.parse::<u32>()?),
        )
    } else if first == "--yes" {
        (second, None)
    } else {
        return Err("history-refresh requires --yes TOKEN".into());
    };
    let token = name.to_str().ok_or("invalid token")?;
    let (pins, profile) = super::stopped_profile(activation, token)?;
    crate::selftest::at_start("history refresh")?;
    let _locks = crate::app::store_upgrade::stopped_locks(std::slice::from_ref(&profile))?;
    let files = crate::config::load_node_crypto("devnet", &profile.paths.config)?;
    let trust = Trust::from_pins(&pins, token, &files, activation)?;
    let mut receipt = Vec::new();
    if !propose {
        std::io::stdin()
            .lock()
            .take(RECEIPT as u64 + 1)
            .read_to_end(&mut receipt)?;
        if receipt.len() != RECEIPT {
            return Err("expected one complete receipt".into());
        }
    }
    let proposal = check(&trust, &files, &profile.paths.data, target, &receipt)?;
    if let Some(body) = proposal {
        std::io::stdout().lock().write_all(&body)?;
    }
    Ok(())
}

fn check(
    trust: &Trust,
    files: &CryptoFiles,
    data: &Path,
    target: Option<u32>,
    receipt: &[u8],
) -> Result<Option<Vec<u8>>> {
    let (pin, genesis) = pinned_genesis(files)?;
    let records = register::load(&trust.directory, target.is_none().then_some(receipt))?;
    let (mut prior, mut points) = trust.authenticate(&records)?;
    if target.is_none() {
        points.push(trust.successor(&mut prior, receipt)?);
    }
    let mut rules = NetworkRules::new(files, &pin);
    rules.refresh = points;
    let expected = target.unwrap_or(prior.point.0);
    let stores = crate::app::generation::selected(data)?;
    let settings = Settings::in_data_dir(&stores);
    if !settings.path.is_file() {
        return Err("history refresh requires an existing primary".into());
    }
    let store = ChainStore::open_sealing(&settings, trust.activation)?;
    let db = store.database();
    let floor = db.history_floor()?;
    if expected > floor || expected < 2 {
        return Err("refresh outside durable finality".into());
    }
    if let Some(a) = anchor::read(
        &anchor::path_in(data),
        trust.chain.chain_id,
        &pin.genesis_hash,
    )? && (a.height > floor || db.block_id_at(a.height)?.as_ref() != Some(a.block_id.as_bytes()))
    {
        return Err("primary conflicts with external finality anchor".into());
    }
    restore::check_before_clear(db, &rules, &pin, &genesis)?;
    let mut point = None;
    let mut finalized = None;
    replay_history(db, &rules, &pin, &genesis, |state, row, _, _| {
        if target.is_some() && row.sealed {
            return Err("an attestor needs all original signed blocks".into());
        }
        if state.height() == expected {
            point = Some(Refresh::at(state)?);
        }
        finalized = state.finalized_height();
        Ok(())
    })?;
    if finalized != Some(floor) {
        return Err("replayed finality must reach the durable anchor".into());
    }
    let point = point.ok_or("unreached refresh")?;
    if target.is_some() {
        return Ok(Some(trust.body(&prior, &point)?));
    }
    register::install(&trust.directory, &records, receipt)?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::{AnySecretKey, MlDsaSeed, sign};
    use std::{fs, os::unix::fs::PermissionsExt};

    fn pair() -> (Trust, [AnySecretKey; 2]) {
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let seeds = [(); 2].map(|_| MlDsaSeed::generate().unwrap());
        let keys = seeds.each_ref().map(MlDsaSeed::public_key);
        let chain = ChainIdentity {
            chain_id: 27668,
            genesis_hash: [7; 32],
            hrp: heartwood_primitives::Hrp::Tice,
        };
        let trust = Trust {
            chain,
            activation: 42,
            preset: [4; 32],
            files: [[1; 32], [2; 32], [3; 32]],
            keys,
            directory: PathBuf::new(),
        };
        (trust, seeds.map(AnySecretKey::MlDsa65))
    }

    fn signed(body: &[u8], keys: &[AnySecretKey; 2], message: &SigningMessage) -> Vec<u8> {
        let mut out = body.to_vec();
        for key in keys {
            out.extend_from_slice(sign(key, message).unwrap().as_bytes());
        }
        out
    }

    #[test]
    fn only_two_ordered_signatures_for_the_exact_successor_are_accepted() {
        let (trust, mut keys) = pair();
        let prior = trust.authenticate(&[]).unwrap().0;
        let mut point = Refresh {
            height: 22,
            id: [6; 32],
            sequence: 7,
            context: [8; 32],
        };
        let body = trust.body(&prior, &point).unwrap();
        assert_eq!(body.len(), 321);
        let message = trust.message(&body);
        let receipt = signed(&body, &keys, &message);
        assert_eq!(receipt.len(), 6939);
        let (next, points) = trust.authenticate(std::slice::from_ref(&receipt)).unwrap();
        assert_eq!(points, vec![point.clone()]);
        assert_eq!(next.point, (22, [6; 32]));
        assert_eq!(next.digest, sha256(&body));
        assert!(trust.body(&next, &point).is_err());
        point.height += 1;
        let successor = trust.body(&next, &point).unwrap();
        let second = signed(&successor, &keys, &trust.message(&successor));
        assert_eq!(
            trust
                .authenticate(&[receipt.clone(), second.clone()])
                .unwrap()
                .1
                .last(),
            Some(&point)
        );
        assert!(trust.authenticate(&[second]).is_err());
        assert!(
            trust
                .authenticate(&[receipt.clone(), receipt.clone()])
                .is_err()
        );
        let other = offchain_message(&trust.chain, SigningContext::Chain, &hex::encode(&body));
        assert!(trust.authenticate(&[signed(&body, &keys, &other)]).is_err());
        keys.swap(0, 1);
        assert!(
            trust
                .authenticate(&[signed(&body, &keys, &message)])
                .is_err()
        );
        keys.swap(0, 1);
        let mut duplicate = receipt.clone();
        duplicate.copy_within(BODY..BODY + SIGNATURE_LEN, BODY + SIGNATURE_LEN);
        assert!(trust.authenticate(&[duplicate]).is_err());
        assert!(
            trust
                .authenticate(&[receipt[..BODY + SIGNATURE_LEN].to_vec()])
                .is_err()
        );
        for offset in [
            0,
            1,
            9,
            17,
            49,
            53,
            85,
            117,
            149,
            181,
            185,
            217,
            249,
            253,
            285,
            289,
            BODY,
            RECEIPT - 1,
        ] {
            let mut changed = receipt.clone();
            changed[offset] ^= 1;
            assert!(
                trust.authenticate(std::slice::from_ref(&changed)).is_err(),
                "{offset}"
            );
            if offset < 249 {
                let altered = signed(&changed[..BODY], &keys, &trust.message(&changed[..BODY]));
                assert!(trust.authenticate(&[altered]).is_err());
            }
        }
        let mut extra = receipt;
        extra.push(0);
        assert!(trust.authenticate(&[extra]).is_err());
    }

    #[test]
    fn profile_requires_two_distinct_pins_and_a_provisioned_register() {
        let (dir, mut pins) = super::super::tests::fixture("refresh-pins");
        let root = dir.path();
        let path = root.join("trust/node1");
        let files = crate::config::load_node_crypto("devnet", &root.join("node1/config")).unwrap();
        let load = |pins: &Value| Trust::from_pins(pins, "node1", &files, 1);
        let (trust, _) = pair();
        let [a, b] = trust.keys.each_ref().map(|k| hex::encode(k.as_bytes()));
        pins["refresh_keys"] = serde_json::json!([a, b]);
        assert!(load(&pins).is_err());
        for p in [root.join("trust"), path.clone()] {
            fs::create_dir(&p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let trust = load(&pins).unwrap();
        assert!(register::load(&trust.directory, None).is_err());
        let head = path.join("head");
        fs::write(&head, [0; 40]).unwrap();
        fs::set_permissions(head, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(register::load(&trust.directory, None).unwrap().is_empty());
        for bad in [
            serde_json::json!([a, a]),
            serde_json::json!([b]),
            serde_json::json!(null),
            serde_json::json!(["ab", a]),
        ] {
            pins["refresh_keys"] = bad;
            assert!(load(&pins).is_err());
        }
    }
}

#[cfg(test)]
pub(crate) mod integration;
