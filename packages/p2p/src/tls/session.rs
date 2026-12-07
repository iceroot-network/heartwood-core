//! The handshake over a stream, with its time limit.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

use super::TlsError;
use super::identity::NodeId;
use super::negotiated::assert_negotiated;

/// How long a handshake may take from the first byte of the connection: a handshake that has not
/// finished by then is dropped.
pub const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);

/// The name the TLS library wants for a connection. It is never sent (the profile has no server
/// name) and never checked (a peer is named by its key).
const UNSENT_NAME: &str = "node.invalid";

/// Accept a connection on `stream`: the server handshake within `limit`, then the assertion of the
/// profile. Returns the stream and the id of the client's key.
pub async fn accept<S>(
    config: Arc<ServerConfig>,
    stream: S,
    limit: Duration,
) -> Result<(server::TlsStream<S>, NodeId), TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let accepted = timeout(limit, TlsAcceptor::from(config).accept(stream))
        .await
        .map_err(|_| TlsError::Timeout)?
        .map_err(|error| TlsError::Handshake(error.to_string()))?;
    let id = assert_negotiated(accepted.get_ref().1)?;
    Ok((accepted, id))
}

/// Connect on `stream`: the client handshake within `limit`, then the assertion of the profile.
/// Returns the stream and the id of the server's key.
pub async fn connect<S>(
    config: Arc<ClientConfig>,
    stream: S,
    limit: Duration,
) -> Result<(client::TlsStream<S>, NodeId), TlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(UNSENT_NAME)
        .map_err(|_| TlsError::Config("the connection name is not valid".into()))?;
    let connected = timeout(limit, TlsConnector::from(config).connect(name, stream))
        .await
        .map_err(|_| TlsError::Timeout)?
        .map_err(|error| TlsError::Handshake(error.to_string()))?;
    let id = assert_negotiated(connected.get_ref().1)?;
    Ok((connected, id))
}
