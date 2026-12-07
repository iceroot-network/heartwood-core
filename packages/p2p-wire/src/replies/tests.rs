use super::*;
use crate::messages::peer::Common;

fn peer(ip: Option<&str>, port: Option<u32>) -> Peer {
    Peer {
        ip: ip.map(str::to_owned),
        port,
        ..Peer::default()
    }
}

#[test]
fn peer_addresses_follow_the_schema_formats() {
    for ip in [
        "1.2.3.4",
        "001.002.003.004",
        "255.255.255.255",
        "::",
        "::1",
        "1::",
        "fe80::1%eth0",
        "  ::1  ",
        "::ffff:1.2.3.4",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7::",
        "::2:3:4:5:6:7:8",
        "1:2:3:4:5:6:1.2.3.4",
        "1:2:3:4:5::1.2.3.4",
        "ABCD::EF01",
        "::1%a\n",
    ] {
        assert!(check_peers(&[peer(Some(ip), Some(4002))]).is_ok(), "{ip:?}");
    }
    for ip in [
        "",
        "1.2.3",
        "256.1.1.1",
        "1.2.3.4 ",
        "1.2.3.4.5",
        ":::",
        "1::2::3",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7:8::",
        "1:2:3:4:5:6::1.2.3.4",
        "::01.2.3.4",
        "12345::",
        "::1%",
        "::1%\n",
        "::1%a\nb",
        "1.2.3.4::",
    ] {
        assert_eq!(
            check_peers(&[peer(Some(ip), Some(4002))]),
            Err(ReplyRefused::Peer),
            "{ip:?}"
        );
    }
}

#[test]
fn peer_entries_read_their_defaults() {
    // A missing port is the message's default, 0; a missing address is the empty text.
    let checked = check_peers(&[peer(Some("1.2.3.4"), None)]).unwrap();
    assert_eq!(
        checked,
        [PeerAddress {
            ip: "1.2.3.4".into(),
            port: 0
        }]
    );
    assert_eq!(check_peers(&[peer(None, Some(1))]), Err(ReplyRefused::Peer));
    assert_eq!(
        check_peers(&[peer(Some("1.2.3.4"), Some(65_536))]),
        Err(ReplyRefused::Peer)
    );
    let many = vec![peer(Some("1.2.3.4"), Some(1)); MAX_PEERS];
    assert_eq!(check_peers(&many).unwrap().len(), MAX_PEERS);
    let too_many = vec![peer(Some("x"), Some(1)); MAX_PEERS + 1];
    assert_eq!(check_peers(&too_many), Err(ReplyRefused::Root));
}

#[test]
fn common_blocks_are_null_or_a_block() {
    assert_eq!(
        check_common_blocks(&GetCommonBlocksResponse::default()),
        Ok(None)
    );
    let reply = |height: Option<u32>, id: Option<&str>| GetCommonBlocksResponse {
        common: Some(Common {
            height,
            id: id.map(str::to_owned),
            ..Common::default()
        }),
        ..GetCommonBlocksResponse::default()
    };
    let id = "AB".repeat(32);
    assert_eq!(
        check_common_blocks(&reply(Some(7), Some(&id))),
        Ok(Some(CommonBlock {
            height: 7,
            id: id.clone()
        }))
    );
    for refused in [
        reply(Some(0), Some(&id)),
        reply(None, Some(&id)),
        reply(Some(7), None),
        reply(Some(7), Some(&id[1..])),
        reply(Some(1), Some("")),
    ] {
        assert_eq!(check_common_blocks(&refused), Err(ReplyRefused::Common));
    }
}

#[test]
fn listed_blocks_are_capped_and_none_is_empty() {
    let block = || ListedBlock {
        block: vec![1, 2, 3],
    };
    assert_eq!(check_blocks(&mut [block(), block()]), Ok(()));
    assert_eq!(
        check_blocks(&mut vec![block(); MAX_BLOCKS + 1]),
        Err(ReplyRefused::Root)
    );
    assert_eq!(
        check_blocks(&mut [block(), ListedBlock::default()]),
        Err(ReplyRefused::Header)
    );
}

#[test]
fn post_block_replies_need_a_height() {
    let reply = |status: Option<bool>, height: Option<u32>| PostBlockResponse {
        status,
        height,
        ..PostBlockResponse::default()
    };
    assert_eq!(check_post_block(&reply(Some(true), Some(9))), Ok(Some(9)));
    assert_eq!(check_post_block(&reply(None, Some(1))), Ok(Some(1)));
    for refused in [reply(Some(true), None), reply(Some(false), Some(0))] {
        assert_eq!(check_post_block(&refused), Err(ReplyRefused::PostBlock));
    }
}

#[test]
fn unconfirmed_replies_are_capped() {
    let reply = |count: usize| UnconfirmedReply {
        transactions: vec![vec![0xff]; count],
        ..UnconfirmedReply::default()
    };
    assert_eq!(check_unconfirmed(&reply(0), 150), Ok(()));
    assert_eq!(check_unconfirmed(&reply(150), 150), Ok(()));
    assert_eq!(
        check_unconfirmed(&reply(151), 150),
        Err(ReplyRefused::Unconfirmed)
    );
    assert_eq!(check_post_transactions(&["ab".into()]), Ok(()));
}

#[test]
fn the_selector_order_is_fixed() {
    assert_eq!(ROUTES[0], RouteId::GetPeers);
    assert_eq!(ROUTES[5], RouteId::PostTransactions);
}

fn listed(ip: &str, node_id: Option<Vec<u8>>) -> Peer {
    Peer {
        ip: Some(ip.to_owned()),
        port: Some(27_668),
        node_id,
        ..Peer::default()
    }
}

#[test]
fn a_peer_entry_carries_a_32_byte_node_id() {
    let good = [
        listed("1.2.3.4", Some(vec![7; 32])),
        listed("::1", Some(vec![8; 32])),
    ];
    let entries = check_peer_entries(&good).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].node_id, [7; 32]);
    assert_eq!(
        entries[0].address,
        PeerAddress {
            ip: "1.2.3.4".into(),
            port: 27_668
        }
    );
    // None, a short one and a long one are refused by the strict form.
    for id in [None, Some(vec![7; 31]), Some(vec![7; 33]), Some(Vec::new())] {
        assert_eq!(
            check_peer_entries(&[listed("1.2.3.4", id)]),
            Err(ReplyRefused::Peer)
        );
    }
    assert_eq!(check_peer_entries(&[]), Ok(Vec::new()));
}

#[test]
fn the_address_form_refuses_a_wrong_length_id_and_passes_none() {
    assert!(check_peers(&[listed("1.2.3.4", None)]).is_ok());
    assert!(check_peers(&[listed("1.2.3.4", Some(vec![7; 32]))]).is_ok());
    for id in [vec![7; 31], vec![7; 33], Vec::new()] {
        assert_eq!(
            check_peers(&[listed("1.2.3.4", Some(id))]),
            Err(ReplyRefused::Peer)
        );
    }
}

#[test]
fn two_thousand_peers_with_ids_fit_the_small_reply_limit() {
    use crate::codecs::peer::{get_peers_decode_response, get_peers_encode_response};
    let longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
    let peers: Vec<Peer> = (0..MAX_PEERS)
        .map(|_| listed(longest, Some(vec![255; 32])))
        .collect();
    let bytes = get_peers_encode_response(&peers);
    assert!(
        bytes.len() < crate::limits::SMALL_REPLY / 4,
        "{}",
        bytes.len()
    );
    let read = get_peers_decode_response(&bytes).unwrap();
    assert_eq!(check_peer_entries(&read).unwrap().len(), MAX_PEERS);
}
