//! The TLS 1.3 CertificateVerify payload constructor (peer-to-peer transport).
//!
//! A TLS 1.3 handshake signs 64 bytes of `0x20`, a context string (`TLS 1.3, server
//! CertificateVerify` or `TLS 1.3, client CertificateVerify`), a zero byte and the 48-byte
//! transcript hash of `TLS13_AES_256_GCM_SHA384`: 146 bytes. Every signing message of this crate
//! starts with a tag length of at most 64 and then the letter `h`, so none of them is shaped as
//! such an input. [`tls13_certificate_verify`] is the one way to build a message in the
//! [`SigningDomain::Tls13CertificateVerify`] domain: it accepts bytes of that shape and refuses
//! everything else, so a key's TLS use stays apart from its signing roles, and a TLS signature
//! input can never be passed off as a transaction, a block or an attestation.
//!
//! [`sign`] signs only a message of that domain, for the role whose context string it carries. Verification is [`super::verify_outcome`] on the
//! same message type.

use crate::errors::SigError;
use crate::mldsa::{self, AnySignature, MlDsaSeed};
use crate::sig::SigningDomain;
use crate::signing::SigningMessage;

/// The count of `0x20` bytes that opens the input.
const SPACES: usize = 64;

/// The length of the transcript hash of `TLS13_AES_256_GCM_SHA384`.
pub const TRANSCRIPT_HASH_LEN: usize = 48;

/// The length of every CertificateVerify input of the profile: 64 + 33 + 1 + 48.
pub const INPUT_LEN: usize = SPACES + 33 + 1 + TRANSCRIPT_HASH_LEN;

/// The side of a connection a CertificateVerify signature is made by: its context string names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    /// The side that accepted the connection.
    Server,
    /// The side that dialled it.
    Client,
}

impl TlsRole {
    /// The 33-byte context string of this role's CertificateVerify input.
    pub const fn context(self) -> &'static [u8; 33] {
        match self {
            TlsRole::Server => b"TLS 1.3, server CertificateVerify",
            TlsRole::Client => b"TLS 1.3, client CertificateVerify",
        }
    }
}

/// The role whose context string `message` carries, if `message` is exactly a CertificateVerify
/// input of the profile: 64 bytes of `0x20`, one of the two context strings, a zero byte and a
/// 48-byte transcript hash. It allocates nothing; the other functions of this module judge by it.
pub fn tls13_role(message: &[u8]) -> Option<TlsRole> {
    if message.len() != INPUT_LEN {
        return None;
    }
    let (spaces, rest) = message.split_at_checked(SPACES)?;
    if !spaces.iter().all(|&byte| byte == 0x20) {
        return None;
    }
    let (context, rest) = rest.split_at_checked(33)?;
    // The zero byte, then the hash: its length is the rest of the fixed length.
    let (separator, _hash) = rest.split_first()?;
    if *separator != 0 {
        return None;
    }
    [TlsRole::Server, TlsRole::Client]
        .into_iter()
        .find(|role| role.context().as_slice() == context)
}

/// The message of a TLS 1.3 CertificateVerify signature over `message`, which must be exactly 64
/// bytes of `0x20`, one of the two context strings, a zero byte and a 48-byte transcript hash.
///
/// # Errors
///
/// [`SigError::SigningFailed`] for any other bytes: a signing message of the chain, a hash of
/// another length, another context string, a changed separator or spaces, a cut or longer input.
pub fn tls13_certificate_verify(message: &[u8]) -> Result<SigningMessage, SigError> {
    tls13_role(message).ok_or(SigError::SigningFailed)?;
    Ok(SigningMessage {
        domain: SigningDomain::Tls13CertificateVerify,
        bytes: message.to_vec(),
    })
}

/// [`tls13_certificate_verify`], also requiring that the context string is `role`'s: a key bound
/// to one side of a connection never signs the other side's input, and a verifier for one side's
/// signatures never judges the other's.
///
/// # Errors
///
/// [`SigError::SigningFailed`] as [`tls13_certificate_verify`], and for the other role's context.
pub fn tls13_certificate_verify_for(
    role: TlsRole,
    message: &[u8],
) -> Result<SigningMessage, SigError> {
    if tls13_role(message) != Some(role) {
        return Err(SigError::SigningFailed);
    }
    Ok(SigningMessage {
        domain: SigningDomain::Tls13CertificateVerify,
        bytes: message.to_vec(),
    })
}

/// The CertificateVerify input of `role` for `transcript_hash`, as RFC 8446 section 4.4.3 lays it
/// out: the message a handshake of this profile signs.
pub fn tls13_input(role: TlsRole, transcript_hash: &[u8; TRANSCRIPT_HASH_LEN]) -> SigningMessage {
    let mut bytes = Vec::with_capacity(INPUT_LEN);
    bytes.extend_from_slice(&[0x20; SPACES]);
    bytes.extend_from_slice(role.context());
    bytes.push(0);
    bytes.extend_from_slice(transcript_hash);
    SigningMessage {
        domain: SigningDomain::Tls13CertificateVerify,
        bytes,
    }
}

/// A hedged signature of `message` by `seed` for `role`, checked by the authoritative verifier
/// before it is returned. It signs a message of the TLS 1.3 CertificateVerify domain only, and the
/// bytes are judged again here (a message of that domain made by a test seam is not trusted), so
/// the shape and the role's context string are enforced in this one place.
///
/// # Errors
///
/// [`SigError::SigningFailed`] for a message of any other domain, for bytes that are not
/// `role`'s CertificateVerify input, and when the signature made does not verify.
pub fn sign(
    role: TlsRole,
    seed: &MlDsaSeed,
    message: &SigningMessage,
) -> Result<AnySignature, SigError> {
    if message.domain() != SigningDomain::Tls13CertificateVerify
        || tls13_role(message.as_bytes()) != Some(role)
    {
        return Err(SigError::SigningFailed);
    }
    mldsa::sign_hedged(seed, message.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Hrp;
    use crate::signing::{ChainIdentity, SigningContext, SigningScope, SigningTag};

    fn input(context: &[u8], hash_len: usize) -> Vec<u8> {
        let mut message = vec![0x20; 64];
        message.extend_from_slice(context);
        message.push(0);
        message.extend(std::iter::repeat_n(0x5a, hash_len));
        message
    }

    #[test]
    fn the_input_has_the_layout_of_the_wire_specification() {
        // 64 x 0x20, the 33-byte context string, 0x00, the 48-byte transcript hash: 146 bytes,
        // starting with 0x20.
        assert_eq!(INPUT_LEN, 146);
        for (role, text) in [
            (TlsRole::Server, "TLS 1.3, server CertificateVerify"),
            (TlsRole::Client, "TLS 1.3, client CertificateVerify"),
        ] {
            assert_eq!(role.context().as_slice(), text.as_bytes());
            assert_eq!(text.len(), 33);
            let hash: [u8; 48] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
            let message = tls13_input(role, &hash);
            let bytes = message.as_bytes();
            assert_eq!(bytes.len(), 146);
            assert_eq!(bytes.first(), Some(&0x20));
            assert_eq!(bytes.get(..64), Some([0x20u8; 64].as_slice()));
            assert_eq!(bytes.get(64..97), Some(text.as_bytes()));
            assert_eq!(bytes.get(97), Some(&0));
            assert_eq!(bytes.get(98..), Some(hash.as_slice()));
            assert_eq!(message.domain(), SigningDomain::Tls13CertificateVerify);
        }
    }

    #[test]
    fn both_contexts_are_accepted_and_the_message_keeps_the_bytes() {
        for role in [TlsRole::Server, TlsRole::Client] {
            let bytes = input(role.context(), 48);
            let message = tls13_certificate_verify(&bytes).expect("a CertificateVerify input");
            assert_eq!(message.as_bytes(), bytes.as_slice());
            assert_eq!(message.domain(), SigningDomain::Tls13CertificateVerify);
            let for_role = tls13_certificate_verify_for(role, &bytes).expect("its own role");
            assert_eq!(for_role, message);
            assert_eq!(tls13_input(role, &[0x5a; 48]), message);
        }
    }

    #[test]
    fn the_other_roles_context_is_refused_by_the_role_form_only() {
        let server = input(TlsRole::Server.context(), 48);
        let client = input(TlsRole::Client.context(), 48);
        assert!(tls13_certificate_verify_for(TlsRole::Client, &server).is_err());
        assert!(tls13_certificate_verify_for(TlsRole::Server, &client).is_err());
        assert!(tls13_certificate_verify(&server).is_ok());
        assert!(tls13_certificate_verify(&client).is_ok());
    }

    #[test]
    fn every_signing_message_of_the_chain_is_refused() {
        let chain = ChainIdentity {
            chain_id: 1,
            genesis_hash: [9; 32],
            hrp: Hrp::Tice,
        };
        for context in [SigningContext::Chain, SigningContext::Ceremony([3; 32])] {
            let scope = SigningScope { chain, context };
            for tag in SigningTag::ALL {
                for digest in [[0u8; 32], [0x20; 32], [0xff; 32]] {
                    let message = scope.message(tag, &digest);
                    assert_eq!(
                        tls13_certificate_verify(message.as_bytes()),
                        Err(SigError::SigningFailed),
                        "{tag:?}"
                    );
                    for role in [TlsRole::Server, TlsRole::Client] {
                        assert!(tls13_certificate_verify_for(role, message.as_bytes()).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn any_other_length_context_separator_or_spaces_is_refused() {
        let context = TlsRole::Server.context();
        for hash_len in [0, 1, 32, 47, 49, 64, 100] {
            assert!(tls13_certificate_verify(&input(context, hash_len)).is_err());
        }
        assert!(tls13_certificate_verify(&[]).is_err());
        assert!(tls13_certificate_verify(b"anything").is_err());
        assert!(tls13_certificate_verify(&[0x20; 146]).is_err());
        assert!(
            tls13_certificate_verify(&input(b"TLS 1.3, other CertificateVerify!!!", 48)).is_err()
        );
        assert!(tls13_certificate_verify(&input(b"TLS 1.3, other CertificateVerify", 48)).is_err());
        let good = input(context, 48);
        // Every single byte of the fixed part, changed, is refused; a hash byte changes nothing.
        for position in 0..98 {
            let mut changed = good.clone();
            if let Some(byte) = changed.get_mut(position) {
                *byte ^= 0x01;
            }
            assert!(
                tls13_certificate_verify(&changed).is_err(),
                "byte {position}"
            );
        }
        let mut other_hash = good.clone();
        if let Some(byte) = other_hash.get_mut(120) {
            *byte ^= 0xff;
        }
        assert!(tls13_certificate_verify(&other_hash).is_ok());
        // A cut and an extended input.
        assert!(tls13_certificate_verify(good.get(..145).unwrap_or_default()).is_err());
        let mut longer = good;
        longer.push(0);
        assert!(tls13_certificate_verify(&longer).is_err());
    }

    #[test]
    fn the_signer_signs_the_tls_domain_and_no_other() {
        use zeroize::Zeroizing;

        let seed = MlDsaSeed::from_bytes(Zeroizing::new([4; 32]));
        let tls = tls13_input(TlsRole::Client, &[7; 48]);
        let signature = sign(TlsRole::Client, &seed, &tls).expect("a signature");
        assert_eq!(signature.as_bytes().len(), 3309);
        // The other role's input is not signed for this role.
        assert_eq!(
            sign(TlsRole::Server, &seed, &tls),
            Err(SigError::SigningFailed)
        );
        // A message of the TLS domain whose bytes are not an input (a test seam builds one) is
        // refused by the signer, and so is a TLS-shaped input labelled with another domain.
        let disguised = crate::signing::raw(
            SigningDomain::Tls13CertificateVerify,
            b"heartwood/sign/tx/v1".to_vec(),
        );
        assert_eq!(
            sign(TlsRole::Client, &seed, &disguised),
            Err(SigError::SigningFailed)
        );
        let relabelled = crate::signing::raw(SigningDomain::Transaction, tls.as_bytes().to_vec());
        assert_eq!(
            sign(TlsRole::Client, &seed, &relabelled),
            Err(SigError::SigningFailed)
        );
        let chain = ChainIdentity {
            chain_id: 1,
            genesis_hash: [9; 32],
            hrp: Hrp::Tice,
        };
        for tag in SigningTag::ALL {
            let other = SigningMessage::new(tag, &chain, SigningContext::Chain, &[1; 32]);
            for role in [TlsRole::Server, TlsRole::Client] {
                assert_eq!(
                    sign(role, &seed, &other),
                    Err(SigError::SigningFailed),
                    "{tag:?}"
                );
            }
        }
    }
}
