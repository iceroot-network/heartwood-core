//! The web PKI side of the seed refresh: a TLS 1.3 client configuration of its own (the `aws-lc-rs`
//! provider with its stock algorithms, the root certificates bundled in the `webpki-roots` crate, no
//! client certificate, no session resumption) and the connection that carries it.
//!
//! This configuration is separate from the peer-to-peer one in every respect: the peer-to-peer
//! provider holds one verification algorithm (ML-DSA-65) and trusts no certificate authority, and
//! this one verifies web certificates and nothing else. It authenticates the site the list comes
//! from, not the nodes the list names: each hint is authenticated by its node key when a
//! connection is made. The bundled roots are a copy of a list that ages: each release takes the
//! crate's current version, and the path by which the roots are updated is reviewed with it.

use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{Connect, SeedRefreshError, Target, fetch_error};
use heartwood_p2p::transport::Stream;

/// The client configuration for `roots`: TLS 1.3 only, the `aws-lc-rs` provider, no client
/// authentication, no resumption.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, SeedRefreshError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(fetch_error)?;
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The certificate roots bundled in the `webpki-roots` crate: the web PKI trust anchors of this
/// release. The platform's own roots are never read.
pub fn bundled_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// A [`Connect`] that opens TCP to the target's host and port and runs the handshake of `config`
/// over it, the certificate checked against the host name.
pub fn connector(config: Arc<ClientConfig>) -> Connect {
    let tls = TlsConnector::from(config);
    Box::new(move |target: Target| {
        let tls = tls.clone();
        Box::pin(async move {
            let name = ServerName::try_from(target.host.clone())
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            let tcp = TcpStream::connect((target.host.as_str(), target.port)).await?;
            let stream = tls.connect(name, tcp).await?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

/// The node's connection for the refresh: the bundled roots under [`client_config`].
pub fn connect() -> Result<Connect, SeedRefreshError> {
    Ok(connector(Arc::new(client_config(bundled_roots())?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_configuration_is_tls_13_with_no_client_certificate_and_no_resumption() {
        let config = client_config(RootCertStore::empty()).unwrap();
        let provider = config.crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.version() == &rustls::version::TLS13),
            "only TLS 1.3 suites"
        );
        assert!(!config.client_auth_cert_resolver.has_certs());
        assert!(!config.enable_early_data);
        assert!(config.alpn_protocols.is_empty());
    }

    #[test]
    fn the_roots_are_the_bundled_list_and_not_empty() {
        let roots = bundled_roots();
        assert!(!roots.is_empty());
        assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len());
        assert!(connect().is_ok());
    }

    #[test]
    fn the_configuration_is_not_the_peer_to_peer_profile() {
        // The web client verifies with the provider's stock algorithms: it lists several, the
        // peer-to-peer profile holds one (ML-DSA-65).
        let config = client_config(RootCertStore::empty()).unwrap();
        let algorithms = &config.crypto_provider().signature_verification_algorithms;
        assert!(algorithms.all.len() > 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_that_is_not_a_tls_server_gives_a_fetch_error_and_no_hint() {
        // A listener that takes the connection and says nothing: the handshake waits for it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(stream);
        });
        let connect = connector(Arc::new(client_config(RootCertStore::empty()).unwrap()));
        let url = format!("https://localhost:{port}/seeds.json");
        let run = super::super::fetch_with(&connect, &url);
        let outcome = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .unwrap();
        held.abort();
        let error = outcome.unwrap_err();
        assert!(matches!(error, SeedRefreshError::Fetch(_)), "{error}");
    }
}
