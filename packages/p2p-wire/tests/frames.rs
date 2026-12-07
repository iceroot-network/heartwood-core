//! The nes frame records of vector class V13, both ways: every `nes.parse` record is parsed and
//! compared field by field with the reference's result or error class, every `nes.stringify`
//! record is written and compared byte for byte, and each frame the reference sends on the
//! peer-to-peer port (records named `sent: ...`) is also built with its constructor.
//!
//! The records are read as `common::records` says.
//!
//! The records come from the reference of the earlier release. The wire specification
//! (`docs/spec/wire.md`, "Framing and routes") refuses what that parser accepted in three ways, and
//! each record where the two differ is accepted here only for that reason, which is checked
//! against the record: an id of 0, a status that is neither 200
//! nor 400 to 599, and a path that is not ASCII are `bad_frame`; the payload of a frame is the
//! rest of the frame, not a continuation of a 255-byte path; and a path above 255 bytes is not
//! written (the reference cut it and moved the rest into the payload).

mod common;

use common::CLASS;
use heartwood_p2p_wire::FrameError;
use heartwood_p2p_wire::nes::{Heartbeat, Kind, Message};
use heartwood_p2p_wire::routes::RouteId;
use serde_json::{Value, json};

fn unhex(text: &Value) -> Vec<u8> {
    hex::decode(text.as_str().unwrap()).unwrap()
}

/// The reference's result for a record: its output, or its error class.
fn expected(record: &Value) -> Result<&Value, &str> {
    match record.get("error") {
        Some(error) => Err(error["class"].as_str().unwrap()),
        None => Ok(&record["output"]),
    }
}

/// A parsed frame in the oracle's shape.
fn frame_value(message: &Message) -> Value {
    let kind = match message.kind {
        Kind::Hello => "hello",
        Kind::Ping => "ping",
        Kind::Request => "request",
        Kind::Error => "error",
    };
    json!({
        "version": message.version.to_string(),
        "type": kind,
        "id": message.id,
        "method": "post",
        "statusCode": message.status_code,
        "path": message.path,
        "socket": message.socket,
        "heartbeat": { "interval": message.heartbeat.interval, "timeout": message.heartbeat.timeout },
        "payload": hex::encode(&message.payload),
    })
}

/// The [`Message`] of a `nes.stringify` input: absent fields as the reference's writer defaults
/// them.
fn message(value: &Value) -> Message {
    let number = |key: &str| value[key].as_u64().unwrap_or(0);
    let text = |key: &str| value[key].as_str().unwrap_or_default().to_owned();
    let kind = match value["type"].as_str().unwrap() {
        "hello" => Kind::Hello,
        "ping" => Kind::Ping,
        "request" => Kind::Request,
        "error" => Kind::Error,
        other => panic!("type {other}"),
    };
    let heartbeat = |key: &str| u16::try_from(value["heartbeat"][key].as_u64().unwrap_or(0));
    Message {
        kind,
        version: value["version"].as_str().map_or(0, |v| v.parse().unwrap()),
        id: u32::try_from(number("id")).unwrap(),
        status_code: u16::try_from(number("statusCode")).unwrap(),
        path: text("path"),
        socket: text("socket"),
        heartbeat: Heartbeat {
            interval: heartbeat("interval").unwrap(),
            timeout: heartbeat("timeout").unwrap(),
        },
        payload: value.get("payload").map(unhex).unwrap_or_default(),
    }
}

/// The frame a `sent: ...` record describes, built with the constructor for it.
fn constructed(name: &str, input: &Message) -> (&'static str, Message) {
    let payload = input.payload.clone();
    let what = name.trim_start_matches("sent: ");
    if what.starts_with("client hello") {
        ("client hello", Message::client_hello(input.id))
    } else if what.starts_with("request") {
        let route = RouteId::from_id(&input.path).expect("a route id");
        ("request", Message::request(input.id, route, payload))
    } else if what.starts_with("server hello") {
        let socket = input.socket.clone();
        (
            "server hello",
            Message::server_hello(input.id, input.heartbeat, socket),
        )
    } else if what.starts_with("response") {
        ("response", Message::response(input.id, payload))
    } else if what.contains("ping") {
        ("ping", Message::ping(input.id))
    } else if what.starts_with("graceful error") {
        (
            "graceful error",
            Message::graceful_error(input.id, &payload),
        )
    } else {
        panic!("no constructor for {name:?}")
    }
}

/// Whether the specification's parser refuses, or reads differently, the frame `input` that the
/// reference read as `output`, for one of the reasons in the header above.
fn parse_superseded(input: &[u8], output: &Value, actual: &Result<Message, FrameError>) -> bool {
    let path_len = usize::from(input[8]);
    match actual {
        Err(FrameError::ZeroId) => output["id"] == 0,
        Err(FrameError::InvalidStatus(status)) => output["statusCode"] == *status,
        Err(FrameError::NonAsciiPath) => !input[14..14 + path_len].is_ascii(),
        Ok(message) => {
            // A 255-byte path of a frame that is not a post took the payload for its rest; every
            // other member is the reference's.
            let rest = &input[14 + path_len + usize::from(input[9])..];
            let mut read = frame_value(message);
            read["path"] = output["path"].clone();
            read["payload"] = output["payload"].clone();
            path_len == 255 && input[1] != 3 && message.payload == rest && read == *output
        }
        Err(_) => false,
    }
}

/// Whether the specification's writer differs from the reference's on `message` because the path
/// is above 255 bytes (or 255 UTF-16 units, which the reference cut).
fn stringify_superseded(message: &Message, actual: &Result<Vec<u8>, FrameError>) -> bool {
    let units = message.path.encode_utf16().count();
    match actual {
        Err(FrameError::PathTooLong(length)) => *length == message.path.len() && *length > 255,
        Ok(_) => units > 255 && message.kind != Kind::Request,
        Err(_) => false,
    }
}

#[test]
fn frame_records_both_ways() {
    let records = common::records();
    let (mut parsed, mut written, mut sent) = (0, 0, std::collections::BTreeSet::new());
    let mut superseded = 0;
    for (index, record) in records.iter().enumerate() {
        let name = record["name"].as_str().unwrap_or_default();
        let label = format!("{CLASS}:{} {} {name:?}", index + 2, record["op"]);
        match record["op"].as_str().unwrap() {
            "nes.parse" => {
                let input = unhex(&record["input"]["hex"]);
                let actual = Message::parse(&input);
                match (expected(record), actual) {
                    (Ok(output), actual) if parse_superseded(&input, output, &actual) => {
                        superseded += 1;
                    }
                    (Ok(output), Ok(message)) => {
                        assert_eq!(&frame_value(&message), output, "{label}")
                    }
                    (Err(class), Err(error)) => assert_eq!(error.js_class(), class, "{label}"),
                    (expected, actual) => panic!("{label}: expected {expected:?}, got {actual:?}"),
                }
                parsed += 1;
            }
            "nes.stringify" => {
                let message = message(&record["input"]["message"]);
                let actual = message.encode();
                match (expected(record), &actual) {
                    (Ok(_), actual) if stringify_superseded(&message, actual) => {
                        superseded += 1;
                        written += 1;
                        continue;
                    }
                    (Ok(output), Ok(bytes)) => assert_eq!(bytes, &unhex(&output["hex"]), "{label}"),
                    (Err(class), Err(error)) => assert_eq!(error.js_class(), class, "{label}"),
                    (expected, actual) => panic!("{label}: expected {expected:?}, got {actual:?}"),
                }
                if name.starts_with("sent: ") {
                    let (frame, built) = constructed(name, &message);
                    assert_eq!(built.encode(), actual, "{label}: the {frame} constructor");
                    sent.insert(frame);
                }
                written += 1;
            }
            _ => {}
        }
    }
    assert!(parsed > 0 && written > 0, "{CLASS} has no nes records");
    assert_eq!(sent.len(), 6, "the frames the reference sends: {sent:?}");
    assert!(superseded > 0, "the records the specification supersedes");
}
