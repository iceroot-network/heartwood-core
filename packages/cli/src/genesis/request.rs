//! `genesis ceremony`, `genesis request` and `genesis attach`: the files an operator makes for a
//! ceremony.
//!
//! A validator request draws a fresh consensus seed and a fresh node seed from the operating
//! system and writes each to its own file (64 hexadecimal digits, mode 0600, never replaced) in a
//! directory the caller names: the two keys may live on two hosts, so each file is moved to its
//! host. The request file holds the signed registration and nothing secret. The command never
//! prints a seed or a key and never reads a phrase.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use heartwood_crypto::genesis::distribution::{RequestContext, request_context};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::ProvenKey;
use heartwood_crypto::transactions::{
    Authentication, MemberKey, Transaction, Witness, public_key_of,
};
use heartwood_crypto::{Milestones, Network};
use heartwood_keystore::file::read_private;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::signing::AnySecretKey;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AnySignature, KeyRole, SchemeId, hex};
use nix::unistd::geteuid;
use zeroize::Zeroizing;

use super::GenesisCliError;
use super::files::{
    Ceremony, RequestFile, RequestKind, UnsignedFile, hex32, make_dirs, read_text, remove_made,
    write_new,
};

/// The longest seed or key file that is read.
const INPUT_LIMIT: u64 = 64 * 1024;

/// The ceremony, the network and the milestones of a ceremony, loaded and found to agree.
pub(crate) struct Loaded {
    pub(crate) network: Network,
    pub(crate) milestones: Milestones,
    pub(crate) ceremony: Ceremony,
    pub(crate) context: RequestContext,
}

/// Load `network.json`, `milestones.json` and `ceremony.json` and check that they agree.
pub(crate) fn load(
    network: &Path,
    milestones: &Path,
    ceremony: &Path,
) -> Result<Loaded, GenesisCliError> {
    load_texts(
        (network, &read_text(network)?),
        (milestones, &read_text(milestones)?),
        (ceremony, &read_text(ceremony)?),
    )
}

/// [`load`] from the texts of the three files, each read once: the texts that are judged are the
/// texts a caller hashes.
pub(crate) fn load_texts(
    network: (&Path, &str),
    milestones: (&Path, &str),
    ceremony: (&Path, &str),
) -> Result<Loaded, GenesisCliError> {
    let name = |path: &Path| path.display().to_string();
    let parsed = Network::load(network.1)
        .map_err(|error| GenesisCliError::input(name(network.0), error.to_string()))?;
    let loaded_milestones = Milestones::load_seedbed(milestones.1, parsed.hrp, parsed.chain_id)
        .map_err(|error| GenesisCliError::input(name(milestones.0), error.to_string()))?;
    let ceremony_name = name(ceremony.0);
    let loaded_ceremony = Ceremony::parse(ceremony.1, &ceremony_name)?;
    loaded_ceremony.check_network(&parsed, &ceremony_name)?;
    let context = request_context(&parsed, &loaded_milestones, loaded_ceremony.nonce)?;
    if context.ceremony != loaded_ceremony.id {
        return Err(GenesisCliError::input(
            ceremony_name,
            "the ceremony id is not the one the network and the nonce make",
        ));
    }
    Ok(Loaded {
        network: parsed,
        milestones: loaded_milestones,
        ceremony: loaded_ceremony,
        context,
    })
}

/// `genesis ceremony`: write `ceremony.json` for `network` to the new file `out`, with `nonce`
/// or, when none is given, 32 bytes from the operating system.
pub fn ceremony(
    network: &Path,
    out: &Path,
    nonce: Option<[u8; 32]>,
) -> Result<Ceremony, GenesisCliError> {
    let network_name = network.display().to_string();
    let parsed = Network::load(&read_text(network)?)
        .map_err(|error| GenesisCliError::input(network_name, error.to_string()))?;
    let nonce = match nonce {
        Some(nonce) => nonce,
        None => {
            let mut drawn = [0_u8; 32];
            getrandom::fill(&mut drawn).map_err(|error| {
                GenesisCliError::input("randomness", format!("the system gave none: {error}"))
            })?;
            drawn
        }
    };
    let made = Ceremony::new(&parsed, nonce)?;
    write_new(out, made.to_json()?.as_bytes(), 0o644)?;
    Ok(made)
}

/// Where the account's signature comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountSource {
    /// A 32-byte seed file on this machine (64 hexadecimal digits, mode 0600).
    SeedFile(PathBuf),
    /// The account's public key (hexadecimal); the wallet signs the registration later.
    PublicKeyFile(PathBuf),
}

/// What `genesis request` is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    /// `network.json` of the ceremony.
    pub network: PathBuf,
    /// `milestones.json` of the ceremony.
    pub milestones: PathBuf,
    /// `ceremony.json`.
    pub ceremony: PathBuf,
    /// The kind of request.
    pub kind: RequestKind,
    /// The account that sends the transaction.
    pub account: AccountSource,
    /// The transaction's nonce: 1, or 2 for a validator whose account registered a name first.
    pub nonce: u64,
    /// The validator's new name (nonce 1), or the name to register.
    pub name: Option<String>,
    /// The member key files of a conversion.
    pub members: Vec<PathBuf>,
    /// The conversion's threshold.
    pub threshold: u8,
    /// The directory the validator's two seed files are written to.
    pub seeds_dir: Option<PathBuf>,
    /// The new request file (or, with a wallet, the new unsigned file).
    pub out: PathBuf,
}

/// What `genesis request` and `genesis attach` made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requested {
    /// The file written.
    pub out: PathBuf,
    /// The sender's address, as 64 hexadecimal digits.
    pub sender: String,
    /// The seed files written, consensus then node.
    pub seeds: Vec<PathBuf>,
    /// Whether the file written still waits for the wallet's account signature.
    pub unsigned: bool,
}

fn seed_text(text: &str) -> Result<Zeroizing<[u8; 32]>, GenesisCliError> {
    let wrong = || GenesisCliError::input("seed file", "a seed is 64 hexadecimal digits");
    let trimmed = text.trim();
    let bytes = hex::decode_array::<32>(trimmed).map_err(|_| wrong())?;
    Ok(Zeroizing::new(bytes))
}

/// The seed in the private file at `path`.
fn read_seed(path: &Path) -> Result<MlDsaSeed, GenesisCliError> {
    let bytes = read_private(path, INPUT_LIMIT).map_err(|error| match error {
        heartwood_keystore::KeystoreError::Unsafe(_) => GenesisCliError::Unsafe(path.to_path_buf()),
        other => GenesisCliError::input(path.display().to_string(), other.to_string()),
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| GenesisCliError::input(path.display().to_string(), "not text"))?;
    Ok(MlDsaSeed::from_bytes(seed_text(text)?))
}

/// The public key (raw bytes in hexadecimal) in the file at `path`.
fn read_public_key(path: &Path) -> Result<AnyPublicKey, GenesisCliError> {
    let name = path.display().to_string();
    let text = read_text(path)?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| GenesisCliError::input(name.clone(), "a public key as hexadecimal digits"))?;
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)
        .map_err(|error| GenesisCliError::input(name, error.to_string()))
}

fn ready_verifier() -> Result<(), GenesisCliError> {
    if !heartwood_primitives::mldsa::self_test_has_passed() {
        selftest::run().map_err(|error| {
            GenesisCliError::input("verifier", format!("the self-test failed: {error:?}"))
        })?;
    }
    Ok(())
}

/// A fresh seed from the operating system: its bytes, to be written, and the key it makes.
fn fresh_seed() -> Result<Zeroizing<[u8; 32]>, GenesisCliError> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|error| {
        GenesisCliError::input("randomness", format!("the system gave none: {error}"))
    })?;
    Ok(bytes)
}

/// Check that the directory for the seed files, if it exists, is a directory of this user that
/// only this user can enter. Nothing is created here: a failure later leaves no directory behind.
fn check_seed_dir(dir: &Path) -> Result<(), GenesisCliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta)
            if meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == geteuid().as_raw() =>
        {
            Ok(())
        }
        Ok(meta) if meta.is_dir() => Err(GenesisCliError::Unsafe(dir.to_path_buf())),
        Ok(_) => Err(GenesisCliError::input(
            dir.display().to_string(),
            "not a directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(GenesisCliError::io(dir, &error)),
    }
}

/// The text of a seed file: 64 hexadecimal digits and a newline. The text is built in place with
/// its full capacity, so that no growth leaves an unwiped copy of the seed in freed memory.
fn seed_file(bytes: &[u8; 32]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(65));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 15] {
            text.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    text.push('\n');
    text
}

fn sign_with(
    unsigned: &heartwood_crypto::transactions::UnsignedTransaction<
        heartwood_crypto::transactions::types::Operation,
    >,
    builder: &Builder<'_>,
    secret: &AnySecretKey,
) -> Result<Vec<u8>, GenesisCliError> {
    let tx = builder
        .sign(unsigned, &[MemberKey { member: 0, secret }])
        .map_err(|error| GenesisCliError::input("signing", error.to_string()))?;
    Ok(tx.bytes().to_vec())
}

fn build_error(error: heartwood_crypto::transactions::builders::BuildError) -> GenesisCliError {
    GenesisCliError::input("request", error.to_string())
}

/// The name a validator registration carries: one at nonce 1, none after a name was registered
/// first. `request` and `attach` judge it alike.
fn registration_name(nonce: u64, name: Option<&str>) -> Result<Option<&str>, GenesisCliError> {
    match (nonce, name) {
        (1, Some(name)) => Ok(Some(name)),
        (1, None) => Err(GenesisCliError::input(
            "name",
            "a registration at nonce 1 takes a name",
        )),
        (_, None) => Ok(None),
        (_, Some(_)) => Err(GenesisCliError::input(
            "name",
            "an account that registered a name first registers without one",
        )),
    }
}

/// The seed files of a validator request: the directory, the two paths (consensus, node) and the
/// two seeds.
struct SeedFiles<'a> {
    dir: &'a Path,
    paths: &'a [PathBuf; 2],
    bytes: &'a [Zeroizing<[u8; 32]>; 2],
}

/// Write the seed files of a validator, then the request file. A failure removes every file and
/// directory this call made, so that a retry starts clean.
fn write_outputs(
    out: &Path,
    text: &str,
    seeds: Option<SeedFiles<'_>>,
) -> Result<Vec<PathBuf>, GenesisCliError> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut directories: Vec<PathBuf> = Vec::new();
    let result = (|| -> Result<(), GenesisCliError> {
        if let Some(SeedFiles { dir, paths, bytes }) = seeds {
            directories = make_dirs(dir, 0o700)?;
            for (path, seed) in paths.iter().zip(bytes) {
                write_new(path, seed_file(seed).as_bytes(), 0o600)?;
                files.push(path.clone());
            }
        }
        write_new(out, text.as_bytes(), 0o644)
    })();
    if let Err(error) = result {
        remove_made(&files, &directories);
        return Err(error);
    }
    Ok(files)
}

/// `genesis request`: make the signed request of `options`. Nothing is written until the request
/// is whole and signed.
pub fn request(options: &RequestOptions) -> Result<Requested, GenesisCliError> {
    if fs::symlink_metadata(&options.out).is_ok() {
        return Err(GenesisCliError::Exists(options.out.clone()));
    }
    let loaded = load(&options.network, &options.milestones, &options.ceremony)?;
    let (scope, rules) = (&loaded.context.scope, &loaded.context.rules);
    let wallet = matches!(options.account, AccountSource::PublicKeyFile(_));
    if wallet && options.kind != RequestKind::Validator {
        return Err(GenesisCliError::input(
            "account",
            "only a validator registration is signed by a wallet",
        ));
    }
    let (secret, account_key) = match &options.account {
        AccountSource::SeedFile(path) => {
            let secret = AnySecretKey::MlDsa65(read_seed(path)?);
            let key = public_key_of(&secret);
            (Some(secret), key)
        }
        AccountSource::PublicKeyFile(path) => (None, read_public_key(path)?),
    };
    let sender = Address::from_public_key(&account_key);
    let builder = Builder::new(sender, options.nonce, Amount::ZERO, scope, rules);
    let mut seed_dir = None;
    let unsigned = match options.kind {
        RequestKind::Validator => {
            let name = registration_name(options.nonce, options.name.as_deref())?;
            let dir = options.seeds_dir.as_deref().ok_or_else(|| {
                GenesisCliError::input("seeds", "the directory for the seed files is required")
            })?;
            check_seed_dir(dir)?;
            let paths = [dir.join("consensus.seed"), dir.join("node.seed")];
            if let Some(found) = paths.iter().find(|path| fs::symlink_metadata(path).is_ok()) {
                return Err(GenesisCliError::Exists(found.clone()));
            }
            let (consensus, node) = (fresh_seed()?, fresh_seed()?);
            let proof = |role: KeyRole, bytes: &[u8; 32]| -> Result<ProvenKey, GenesisCliError> {
                let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(*bytes)));
                builder.prove(role, &secret).map_err(build_error)
            };
            let unsigned = builder
                .validator_register(
                    name,
                    proof(KeyRole::Consensus, &consensus)?,
                    proof(KeyRole::Node, &node)?,
                )
                .map_err(build_error)?;
            // The request is made whole before any seed file is written.
            seed_dir = Some((dir, paths, [consensus, node]));
            unsigned
        }
        RequestKind::Conversion => {
            let keys = options
                .members
                .iter()
                .map(|path| read_public_key(path))
                .collect::<Result<Vec<_>, _>>()?;
            builder
                .multisig_register(options.threshold, &keys)
                .map_err(build_error)?
        }
        RequestKind::Name => {
            let name = options
                .name
                .as_deref()
                .ok_or_else(|| GenesisCliError::input("name", "a name is required"))?;
            builder.name_register(name).map_err(build_error)?
        }
    };
    let (text, file_unsigned) = match (&secret, &seed_dir) {
        (Some(secret), _) => {
            let bytes = sign_with(&unsigned, &builder, secret)?;
            let file = RequestFile {
                kind: options.kind,
                ceremony_id: loaded.ceremony.id,
                sender: *sender.as_bytes(),
                nonce: options.nonce,
                transaction: bytes,
            };
            (file.to_json()?, false)
        }
        (None, Some(_)) => {
            let message = unsigned
                .signing_message(scope)
                .map_err(|error| GenesisCliError::input("request", format!("{error:?}")))?;
            let operation = &unsigned.operation;
            let heartwood_crypto::transactions::types::Operation::ValidatorRegister(registration) =
                operation
            else {
                return Err(GenesisCliError::input("request", "not a registration"));
            };
            let file = UnsignedFile {
                ceremony_id: loaded.ceremony.id,
                account_key: account_key.as_bytes().to_vec(),
                nonce: options.nonce,
                name: registration.name.clone(),
                consensus: (
                    registration.consensus.key.as_bytes().to_vec(),
                    registration.consensus.proof.as_bytes().to_vec(),
                ),
                node: (
                    registration.node.key.as_bytes().to_vec(),
                    registration.node.proof.as_bytes().to_vec(),
                ),
                signing_message: message.as_bytes().to_vec(),
            };
            (file.to_json()?, true)
        }
        (None, None) => return Err(GenesisCliError::input("account", "no account to sign with")),
    };
    let seeds = write_outputs(
        &options.out,
        &text,
        seed_dir
            .as_ref()
            .map(|(dir, paths, bytes)| SeedFiles { dir, paths, bytes }),
    )?;
    Ok(Requested {
        out: options.out.clone(),
        sender: hex::encode(sender.as_bytes()),
        seeds,
        unsigned: file_unsigned,
    })
}

/// `genesis attach`: the wallet's signature, as hexadecimal in `signature`, added to the
/// unsigned registration in `unsigned`; the request is written to the new file `out` once the
/// signature is found to be the account's over the registration.
pub fn attach(
    network: &Path,
    milestones: &Path,
    ceremony: &Path,
    unsigned: &Path,
    signature: &Path,
    out: &Path,
) -> Result<Requested, GenesisCliError> {
    let loaded = load(network, milestones, ceremony)?;
    let (scope, rules) = (&loaded.context.scope, &loaded.context.rules);
    let name = unsigned.display().to_string();
    let file = UnsignedFile::parse(&read_text(unsigned)?, &name)?;
    if file.ceremony_id != loaded.ceremony.id {
        return Err(GenesisCliError::input(name, "made for another ceremony id"));
    }
    let wrong = |what: &str| GenesisCliError::input(name.clone(), what.to_owned());
    let account_key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &file.account_key)
        .map_err(|error| wrong(&error.to_string()))?;
    let proven = |pair: &(Vec<u8>, Vec<u8>)| -> Result<ProvenKey, GenesisCliError> {
        Ok(ProvenKey {
            key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &pair.0)
                .map_err(|error| wrong(&error.to_string()))?,
            proof: AnySignature::from_bytes(SchemeId::MlDsa65, &pair.1)
                .map_err(|error| wrong(&error.to_string()))?,
        })
    };
    let sender = Address::from_public_key(&account_key);
    let builder = Builder::new(sender, file.nonce, Amount::ZERO, scope, rules);
    let registered_name = registration_name(file.nonce, file.name.as_deref())?;
    let registration = builder
        .validator_register(
            registered_name,
            proven(&file.consensus)?,
            proven(&file.node)?,
        )
        .map_err(build_error)?;
    let message = registration
        .signing_message(scope)
        .map_err(|error| wrong(&format!("{error:?}")))?;
    if message.as_bytes() != file.signing_message.as_slice() {
        return Err(wrong("the message to sign is not the one of its members"));
    }
    let signature_name = signature.display().to_string();
    let signature_hex = read_text(signature)?;
    let signature_bytes = hex::decode(signature_hex.trim()).map_err(|_| {
        GenesisCliError::input(signature_name.clone(), "a signature as hexadecimal digits")
    })?;
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &signature_bytes)
        .map_err(|error| GenesisCliError::input(signature_name, error.to_string()))?;
    let witness = Witness {
        scheme: SchemeId::MlDsa65,
        member: 0,
        public_key: (file.nonce == 1).then(|| account_key.clone()),
        signature,
    };
    let tx = Transaction::from_parts(&registration, &[witness], rules)
        .map_err(|error| wrong(&format!("{error:?}")))?;
    ready_verifier()?;
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    };
    tx.verify_witness(&Authentication::Key(account_key), scope, &policy)
        .map_err(|_| {
            GenesisCliError::input(
                "signature",
                "not the account's signature over this registration for this ceremony",
            )
        })?;
    let request = RequestFile {
        kind: RequestKind::Validator,
        ceremony_id: loaded.ceremony.id,
        sender: *sender.as_bytes(),
        nonce: file.nonce,
        transaction: tx.bytes().to_vec(),
    };
    write_new(out, request.to_json()?.as_bytes(), 0o644)?;
    Ok(Requested {
        out: out.to_path_buf(),
        sender: hex::encode(sender.as_bytes()),
        seeds: Vec::new(),
        unsigned: false,
    })
}

/// The ceremony id as text, for the operator to compare with the published one.
pub fn ceremony_id_text(ceremony: &Ceremony) -> String {
    hex::encode(&ceremony.id)
}

/// Check a 64-digit ceremony nonce given on the command line.
pub fn parse_nonce(text: &str) -> Result<[u8; 32], GenesisCliError> {
    hex32(text.trim(), "ceremony nonce", "--ceremony-nonce")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_file_is_64_lowercase_digits_and_a_newline() {
        // A plain pattern, not a key: 0x00..0x1f and then 0xa0..0xbf.
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = if index < 16 {
                u8::try_from(index).unwrap_or(0)
            } else {
                0xa0 + u8::try_from(index - 16).unwrap_or(0)
            };
        }
        let text = seed_file(&bytes);
        assert_eq!(text.len(), 65);
        assert_eq!(text.as_str(), format!("{}\n", hex::encode(&bytes)));
        assert_eq!(text.capacity(), 65, "built in place, never grown");
    }

    #[test]
    fn a_registration_takes_a_name_at_nonce_1_and_none_after() {
        assert_eq!(registration_name(1, Some("namea")).unwrap(), Some("namea"));
        assert_eq!(registration_name(2, None).unwrap(), None);
        assert!(registration_name(1, None).is_err());
        assert!(registration_name(2, Some("namea")).is_err());
        assert!(registration_name(3, Some("namea")).is_err());
    }
}
