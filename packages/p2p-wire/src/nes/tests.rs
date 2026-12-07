use super::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A frame with the given type byte, path, socket id and payload, id 1 and status 200.
fn frame(kind: u8, path: &[u8], socket: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, kind, 0, 0, 0, 1, 0, 200];
    bytes.extend([path.len() as u8, socket.len() as u8, 0, 0, 0, 0]);
    bytes.extend([path, socket, payload].concat());
    bytes
}

/// The frames as the reference's writer writes them (Node 18.20.8).
#[test]
fn constructors_write_the_reference_frames() {
    let heartbeat = Heartbeat {
        interval: 15000,
        timeout: 5000,
    };
    let body = br#"{"error":"Unknown","message":"null"}"#;
    let cases = [
        (Message::client_hello(1), "02000000000100c8000000000000"),
        (
            Message::request(2, RouteId::GetStatus, vec![0x0a, 0]),
            "00030000000200c81200000000007032702e706565722e6765745374617475730a00",
        ),
        (
            Message::server_hello(1, heartbeat, "s:1".into()),
            "00000000000100c800033a981388733a31",
        ),
        (
            Message::response(2, vec![0x0a, 0]),
            "00030000000200c80000000000000a00",
        ),
        (Message::ping(0), "00010000000100c8000000000000"),
        (
            Message::graceful_error(3, body),
            "00030000000301f3000000000000\
             7b226572726f72223a22556e6b6e6f776e222c226d657373616765223a226e756c6c227d",
        ),
    ];
    for (message, expected) in cases {
        let bytes = message.encode().unwrap();
        assert_eq!(hex(&bytes), expected, "{message:?}");
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(
            (parsed.kind, parsed.id, parsed.socket, parsed.payload),
            (
                message.kind,
                message.id.max(1),
                message.socket,
                message.payload
            )
        );
    }
}

#[test]
fn writer_defaults() {
    let message = Message {
        kind: Kind::Error,
        id: 0,
        status_code: 0,
        ..Message::ping(0)
    };
    assert_eq!(
        hex(&message.encode().unwrap()),
        "00090000000100c8000000000000"
    );
}

#[test]
fn a_socket_id_the_parser_refuses_is_written() {
    let message = Message::server_hello(1, Heartbeat::default(), "s".repeat(101));
    let bytes = message.encode().unwrap();
    assert_eq!(bytes[9], 101);
    assert_eq!(Message::parse(&bytes), Err(FrameError::InvalidSocketLength));
    let message = Message::server_hello(1, Heartbeat::default(), "s".repeat(256));
    assert_eq!(message.encode(), Err(FrameError::SocketTooLong(256)));
}

#[test]
fn a_255_byte_path_is_a_path_and_the_payload_stays_the_payload() {
    let path = [b'a'; 255];
    for kind in [0, 1, 3, 9] {
        let parsed = Message::parse(&frame(kind, &path, b"", b"b")).unwrap();
        assert_eq!(parsed.path.len(), 256);
        assert_eq!(parsed.payload, b"b");
    }
}

#[test]
fn a_path_above_255_bytes_is_not_written() {
    let long = Message {
        path: "a".repeat(256),
        ..Message::ping(1)
    };
    assert_eq!(long.encode(), Err(FrameError::PathTooLong(256)));
    let wide = Message {
        path: "\u{e9}".repeat(200),
        ..Message::ping(1)
    };
    assert_eq!(wide.encode(), Err(FrameError::PathTooLong(400)));
    let fits = Message {
        path: "a".repeat(255),
        ..Message::ping(1)
    };
    assert_eq!(fits.encode().unwrap()[8], 255);
}

#[test]
fn a_status_the_parser_refuses_is_not_written() {
    for status in [100, 199, 201, 399, 600] {
        let odd = Message {
            status_code: status,
            ..Message::ping(1)
        };
        assert_eq!(odd.encode(), Err(FrameError::InvalidStatus(status)));
    }
    for status in [0, 200, 400, 499, 599] {
        let fine = Message {
            status_code: status,
            ..Message::ping(1)
        };
        assert!(fine.encode().is_ok());
    }
}

#[test]
fn the_version_of_a_place() {
    let hello = Message::client_hello(1);
    assert_eq!(hello.check_place(true), Ok(()));
    assert_eq!(hello.check_place(false), Err(FrameError::WrongVersion(2)));
    let reply = Message::server_hello(1, Heartbeat::default(), "s".into());
    assert_eq!(reply.check_place(false), Ok(()));
    assert_eq!(reply.check_place(true), Err(FrameError::WrongVersion(0)));
    assert_eq!(Message::ping(1).check_place(false), Ok(()));
    let request = Message::request(2, RouteId::GetStatus, Vec::new());
    assert_eq!(request.check_place(false), Ok(()));
}

#[test]
fn header_fields_round_trip() {
    let bytes = unhex("ff09ffffffff02570000ffffffff0102");
    let parsed = Message::parse(&bytes).unwrap();
    assert_eq!(
        (parsed.version, parsed.id, parsed.status_code),
        (255, u32::MAX, 599)
    );
    assert_eq!(parsed.path, "");
    assert_eq!(
        parsed.heartbeat,
        Heartbeat {
            interval: u16::MAX,
            timeout: u16::MAX
        }
    );
    assert_eq!(parsed.payload, [1, 2]);
    assert_eq!(parsed.encode().unwrap(), bytes);
}
