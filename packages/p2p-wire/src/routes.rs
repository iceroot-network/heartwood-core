//! The routes of the peer-to-peer port: their ids, paths, payload limits and codecs.
//!
//! A nes request names its route by id (`p2p.peer.getStatus`). The seven public routes encode
//! their payloads with protobuf, in both directions ([`Codec`]); the five internal routes, which the
//! reference serves only to its own forger and to the addresses it allows, use JSON. Heartwood adds
//! four internal JSON routes that a reference relay never serves: the status attestations its
//! forger signs on request, the latest block of a validator and the finality view
//! ([`RouteId::is_reference`]).

use crate::limits::POST_REQUEST;

/// Declares [`RouteId`] with its list of every route and each route's id, path and payload limit.
macro_rules! routes {
    ($($(#[$doc:meta])* $variant:ident $group:literal $name:literal $max:expr;)*) => {
        /// A route of the peer-to-peer port.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum RouteId {
            $($(#[$doc])* $variant,)*
        }

        impl RouteId {
            /// Every route: the seven public ones, then the five internal ones of the reference, in
            /// the reference's order, then Heartwood's two attestation routes, its route for the
            /// latest block of a validator and its finality view route.
            pub const ALL: [RouteId; [$(RouteId::$variant),*].len()] = [$(RouteId::$variant),*];

            /// The route's id, path and payload limit.
            fn row(self) -> (&'static str, &'static str, Option<u32>) {
                match self {
                    $(RouteId::$variant => (
                        concat!("p2p.", $group, ".", $name),
                        concat!("/p2p/", $group, "/", $name),
                        $max,
                    ),)*
                }
            }
        }
    };
}

routes! {
    /// `p2p.peer.getPeers`: the peers a node knows.
    GetPeers "peer" "getPeers" Some(1024);
    /// `p2p.peer.getCommonBlocks`: the highest block of a list of ids that the node has.
    GetCommonBlocks "peer" "getCommonBlocks" Some(10 * 1024);
    /// `p2p.peer.getStatus`: the node's signed status.
    GetStatus "peer" "getStatus" Some(1024);
    /// `p2p.blocks.getBlocks`: blocks after a height.
    GetBlocks "blocks" "getBlocks" Some(1024);
    /// `p2p.blocks.postBlock`: a new block.
    PostBlock "blocks" "postBlock" Some(POST_REQUEST);
    /// `p2p.transactions.getUnconfirmedTransactions`: the pool's transactions, for a forger.
    GetUnconfirmedTransactions "transactions" "getUnconfirmedTransactions" Some(512 * 1024);
    /// `p2p.transactions.postTransactions`: transactions for the pool.
    PostTransactions "transactions" "postTransactions" Some(POST_REQUEST);
    /// `p2p.internal.emitEvent`: an event from the forger.
    EmitEvent "internal" "emitEvent" None;
    /// `p2p.internal.getCurrentRound`: the round, for the forger.
    GetCurrentRound "internal" "getCurrentRound" None;
    /// `p2p.internal.getSlotNumber`: the slot at a time, for the forger.
    GetSlotNumber "internal" "getSlotNumber" None;
    /// `p2p.internal.getNetworkState`: the network's view of the chain, for the forger.
    GetNetworkState "internal" "getNetworkState" None;
    /// `p2p.internal.syncBlockchain`: a request to download blocks.
    SyncBlockchain "internal" "syncBlockchain" None;
    /// `p2p.internal.getAttestationRequest`: the forger's long poll for the round to attest
    /// (Heartwood only).
    GetAttestationRequest "internal" "getAttestationRequest" None;
    /// `p2p.internal.postAttestation`: the forger's attestation object (Heartwood only).
    PostAttestation "internal" "postAttestation" None;
    /// `p2p.internal.getOwnLatest`: the height of a validator's latest block on the relay's
    /// current chain, for the forger's previous forged height (Heartwood only, finality release).
    GetOwnLatest "internal" "getOwnLatest" None;
    /// `p2p.internal.getFinalityView`: the relay's finality facts on its current chain and the
    /// latest block of each validator asked for, for the forger that fills a header's finality
    /// fields (Heartwood only, finality release).
    GetFinalityView "internal" "getFinalityView" None;
}

/// How a route's payloads are encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodecKind {
    /// Protobuf messages, with the post-processing of [`crate::codecs`].
    Protobuf,
    /// `JSON.stringify` and `JSON.parse` of the payload.
    Json,
}

impl RouteId {
    /// The route id, which a nes request carries as its path: `p2p.peer.getStatus`.
    pub fn id(self) -> &'static str {
        self.row().0
    }

    /// The HTTP path the reference registers the route under: `/p2p/peer/getStatus`.
    pub fn path(self) -> &'static str {
        self.row().1
    }

    /// The name of the route's codec in the reference, the last part of the id: `getStatus`.
    pub fn name(self) -> &'static str {
        let id = self.id();
        id.rsplit_once('.').map_or(id, |(_, name)| name)
    }

    /// The server's payload limit for requests of this route, in bytes; `None` where the route
    /// sets none (the internal routes) and only the socket's limit applies.
    pub fn max_bytes(self) -> Option<u32> {
        self.row().2
    }

    /// Whether the route is internal: the reference serves it only to its own forger and to the
    /// addresses it allows.
    pub fn is_internal(self) -> bool {
        self.max_bytes().is_none()
    }

    /// Whether a reference relay serves the route: every route but the two attestation routes, the
    /// route of a validator's latest block and the finality view route, which only a Heartwood
    /// relay serves to its forger.
    pub fn is_reference(self) -> bool {
        !matches!(
            self,
            RouteId::GetAttestationRequest
                | RouteId::PostAttestation
                | RouteId::GetOwnLatest
                | RouteId::GetFinalityView
        )
    }

    /// How the route's payloads are encoded.
    pub fn kind(self) -> CodecKind {
        if self.is_internal() {
            CodecKind::Json
        } else {
            CodecKind::Protobuf
        }
    }

    /// The route whose id is `id` (without a leading `/`).
    pub fn from_id(id: &str) -> Option<RouteId> {
        RouteId::ALL.into_iter().find(|route| route.id() == id)
    }
}

/// The direction of a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client to the server.
    Request,
    /// From the server back to the client.
    Response,
}

impl Direction {
    /// The reference's name of the direction in a codec: `request` or `response`.
    pub const fn name(self) -> &'static str {
        match self {
            Direction::Request => "request",
            Direction::Response => "response",
        }
    }
}

/// One direction of a public route's codec: the 14 protobuf payload formats of the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Codec {
    /// The getPeers request.
    GetPeersRequest,
    /// The getPeers response.
    GetPeersResponse,
    /// The getCommonBlocks request.
    GetCommonBlocksRequest,
    /// The getCommonBlocks response.
    GetCommonBlocksResponse,
    /// The getStatus request.
    GetStatusRequest,
    /// The getStatus response.
    GetStatusResponse,
    /// The getBlocks request.
    GetBlocksRequest,
    /// The getBlocks response.
    GetBlocksResponse,
    /// The postBlock request.
    PostBlockRequest,
    /// The postBlock response.
    PostBlockResponse,
    /// The getUnconfirmedTransactions request.
    GetUnconfirmedTransactionsRequest,
    /// The getUnconfirmedTransactions response.
    GetUnconfirmedTransactionsResponse,
    /// The postTransactions request.
    PostTransactionsRequest,
    /// The postTransactions response.
    PostTransactionsResponse,
}

impl Codec {
    /// Every codec, in route order with the request before the response, which is also the
    /// declaration order ([`Codec::route`] and [`Codec::direction`] read it). [`Codec::select`]
    /// picks from this list.
    pub const ALL: [Codec; 14] = [
        Codec::GetPeersRequest,
        Codec::GetPeersResponse,
        Codec::GetCommonBlocksRequest,
        Codec::GetCommonBlocksResponse,
        Codec::GetStatusRequest,
        Codec::GetStatusResponse,
        Codec::GetBlocksRequest,
        Codec::GetBlocksResponse,
        Codec::PostBlockRequest,
        Codec::PostBlockResponse,
        Codec::GetUnconfirmedTransactionsRequest,
        Codec::GetUnconfirmedTransactionsResponse,
        Codec::PostTransactionsRequest,
        Codec::PostTransactionsResponse,
    ];

    /// The route of this codec.
    pub fn route(self) -> RouteId {
        RouteId::ALL
            .get(self as usize / 2)
            .copied()
            .unwrap_or(RouteId::GetPeers)
    }

    /// The direction of this codec.
    pub fn direction(self) -> Direction {
        if (self as usize).is_multiple_of(2) {
            Direction::Request
        } else {
            Direction::Response
        }
    }

    /// The codec of `direction` of `route`; `None` for an internal route, which uses JSON.
    pub fn of(route: RouteId, direction: Direction) -> Option<Codec> {
        Codec::ALL
            .into_iter()
            .find(|codec| codec.route() == route && codec.direction() == direction)
    }

    /// The codec that a fuzz input's first byte selects: entry `byte % 14` of [`Codec::ALL`].
    pub fn select(byte: u8) -> Codec {
        Codec::ALL
            .into_iter()
            .cycle()
            .nth(usize::from(byte))
            .unwrap_or(Codec::GetPeersRequest)
    }
}

#[cfg(test)]
mod tests;
