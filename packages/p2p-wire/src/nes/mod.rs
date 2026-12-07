//! nes frames: the binary framing of the reference's WebSocket protocol on the peer-to-peer port.
//!
//! A frame is a 14-byte header (version, type, id, status code, path length, socket length,
//! heartbeat interval and timeout), then the path, the socket id and the payload. The reference
//! parses frames without the extended types: only hello, ping, post and error are accepted. Its
//! parser rewrites a non-empty path with the WHATWG URL parser (`/` + path, relative to
//! `http://127.0.0.1`) and decodes the path and the socket id as lossy UTF-8.
//!
//! The sessions (hello and version check, heartbeats, request ids) are not part of the codec.

mod frame;
mod path;

use crate::errors::FrameError;
use crate::routes::RouteId;

#[cfg(test)]
mod tests;

/// The version byte of the client's hello: the nes protocol version the reference speaks.
const CLIENT_VERSION: u8 = 2;
/// The status code of a request and a response.
const OK_STATUS: u16 = 200;
/// The status code of a graceful error, which leaves the socket open.
const GRACEFUL_ERROR_STATUS: u16 = 499;

/// The kind of a frame: the frame types the peer-to-peer port accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Type byte 0: the client's hello and the server's reply to it.
    Hello,
    /// Type byte 1: the server's heartbeat and the client's reply.
    Ping,
    /// Type byte 3 (post): a request, or the response to one.
    Request,
    /// Type byte 9: an error.
    Error,
}

/// The heartbeat of a server's hello reply, in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Heartbeat {
    /// How often the server sends a ping.
    pub interval: u16,
    /// How long the server waits for the reply to a ping.
    pub timeout: u16,
}

/// A nes frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The kind.
    pub kind: Kind,
    /// The version byte: 2 in the client's hello, 0 elsewhere. The reference parses it as its
    /// decimal text.
    pub version: u8,
    /// The request id. [`Message::encode`] writes 1 for 0, as the reference's writer does.
    pub id: u32,
    /// The status code. [`Message::encode`] writes 200 for 0.
    pub status_code: u16,
    /// The path: a route id in a request, empty elsewhere. [`Message::parse`] returns it in the
    /// reference's normalised form (`/p2p.peer.getStatus`).
    pub path: String,
    /// The socket id, in the server's hello reply only.
    pub socket: String,
    /// The heartbeat, in the server's hello reply only (15000 and 5000); zero elsewhere.
    pub heartbeat: Heartbeat,
    /// The payload: the route codec's bytes in a request or response.
    pub payload: Vec<u8>,
}

impl Message {
    /// Parse a frame: the header rules of `docs/spec/wire.md` ("Framing and routes"), the path
    /// normalised, the rest of the frame the payload. Which version a frame may have in its place
    /// is [`Message::check_place`].
    pub fn parse(bytes: &[u8]) -> Result<Message, FrameError> {
        frame::parse(bytes)
    }

    /// Write the frame; a path or socket id above 255 bytes does not fit the length byte. Id 0 is
    /// written as 1 and status code 0 as 200.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        frame::encode(self)
    }

    /// Check the version byte against the frame's place (`bad_frame` otherwise): 2 in the dialer's
    /// hello (the first frame of a connection, as the accepting side reads it), 0 in every other
    /// frame, the accepting side's hello reply included. `dialer_hello` says the frame is that
    /// first frame.
    pub fn check_place(&self, dialer_hello: bool) -> Result<(), FrameError> {
        let required = if dialer_hello { CLIENT_VERSION } else { 0 };
        match self.version == required {
            true => Ok(()),
            false => Err(FrameError::WrongVersion(self.version)),
        }
    }

    /// The client's hello: version 2, id `id`, status 200, no path, socket or payload. The hello
    /// of the node (`crate::hello`) is its payload, which the caller sets.
    pub fn client_hello(id: u32) -> Message {
        Message {
            version: CLIENT_VERSION,
            ..Message::new(Kind::Hello, id, Vec::new())
        }
    }

    /// A request for `route`: version 0, id `id`, status 200, the route id as the path, and the
    /// route codec's bytes as the payload.
    pub fn request(id: u32, route: RouteId, payload: Vec<u8>) -> Message {
        Message {
            path: route.id().to_owned(),
            ..Message::new(Kind::Request, id, payload)
        }
    }

    /// The response to request `id`: version 0, status 200, no path, the route codec's bytes as
    /// the payload.
    pub fn response(id: u32, payload: Vec<u8>) -> Message {
        Message::new(Kind::Request, id, payload)
    }

    /// A ping with id `id`: the server's heartbeat, or the client's reply to it.
    pub fn ping(id: u32) -> Message {
        Message::new(Kind::Ping, id, Vec::new())
    }

    /// The server's reply to a hello with id `id`: its heartbeat and its socket id. The server's
    /// own hello (`crate::hello`) is its payload, which the caller sets.
    pub fn server_hello(id: u32, heartbeat: Heartbeat, socket: String) -> Message {
        Message {
            heartbeat,
            socket,
            ..Message::new(Kind::Hello, id, Vec::new())
        }
    }

    /// A graceful error answering request `id`: status 499 and the JSON `body` as the payload.
    pub fn graceful_error(id: u32, body: &[u8]) -> Message {
        Message {
            status_code: GRACEFUL_ERROR_STATUS,
            ..Message::new(Kind::Request, id, body.to_vec())
        }
    }

    /// A frame of `kind` with version 0, status 200 and no path, socket id or heartbeat.
    fn new(kind: Kind, id: u32, payload: Vec<u8>) -> Message {
        Message {
            kind,
            version: 0,
            id,
            status_code: OK_STATUS,
            path: String::new(),
            socket: String::new(),
            heartbeat: Heartbeat::default(),
            payload,
        }
    }
}
