//! Unit tests moved out of src/ (layout: src source, tests tests).
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use serde_json::json;
use yaet_session::asciinema::*;

use yaet_session::*;

use std::cell::RefCell;
use std::rc::Rc;

struct Clock(Rc<RefCell<SystemTime>>);
impl Clock {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(
            UNIX_EPOCH + Duration::from_secs(1_000_000),
        )))
    }
    fn advance(&self, millis: u64) {
        *self.0.borrow_mut() += Duration::from_millis(millis);
    }
}

#[test]
fn records_output_input_resize_with_relative_timestamps() {
    let clock = Clock::new();
    let mut env = BTreeMap::new();
    env.insert("TERM".into(), "xterm-256color".into());
    let now = clock.0.clone();
    let mut rec = AsciinemaRecorder::new(120, 40, "web1", env, move || *now.borrow());
    rec.output("$ ls\r\n", None);
    clock.advance(500);
    rec.input("ls\r", None);
    clock.advance(250);
    rec.resize(100, 30, None);
    assert_eq!(rec.header.version, 2);
    assert_eq!(rec.header.width, 120);
    assert_eq!(rec.header.title.as_deref(), Some("web1"));
    assert_eq!(
        rec.events,
        vec![
            AsciinemaEvent {
                time: 0.0,
                kind: "o".into(),
                data: "$ ls\r\n".into()
            },
            AsciinemaEvent {
                time: 0.5,
                kind: "i".into(),
                data: "ls\r".into()
            },
            AsciinemaEvent {
                time: 0.75,
                kind: "r".into(),
                data: "100x30".into()
            },
        ]
    );
}

#[test]
fn empty_data_and_invalid_sizes_are_not_recorded() {
    let clock = Clock::new();
    let now = clock.0.clone();
    let mut rec = AsciinemaRecorder::new(80, 24, "", BTreeMap::new(), move || *now.borrow());
    assert!(!rec.output("", None));
    assert!(!rec.resize(0, 24, None));
    assert!(rec.events.is_empty());
}

#[test]
fn round_trips_utf8_escapes_and_partial_sequences() {
    let clock = Clock::new();
    let now = clock.0.clone();
    let mut rec = AsciinemaRecorder::new(80, 24, "", BTreeMap::new(), move || *now.borrow());
    let chunks = ["\x1b[1;31mred\x1b[0m ", "中文", "\u{fffd}", "\r\n\x07"];
    for chunk in chunks {
        rec.output(chunk, None);
        clock.advance(33);
    }
    let serialized = rec.serialize();
    let parsed = parse_asciinema(&serialized).unwrap();
    assert_eq!(parsed.skipped, 0);
    assert_eq!(parsed.header["version"], 2);
    assert_eq!(parsed.events, rec.events);
    assert_eq!(replay_output(&parsed.events), chunks.concat());
}

#[test]
fn parse_skips_malformed_lines_and_rejects_bad_header() {
    let text = [
        json!({"version": 2, "width": 80, "height": 24}).to_string(),
        "[0, \"o\", \"hi\"]".to_string(),
        "not json".to_string(),
        "[1, \"o\"]".to_string(),
        json!([2, "r", "90x30"]).to_string(),
    ]
    .join("\n");
    let parsed = parse_asciinema(&text).unwrap();
    assert_eq!(parsed.skipped, 2);
    assert_eq!(
        parsed.events,
        vec![
            AsciinemaEvent {
                time: 0.0,
                kind: "o".into(),
                data: "hi".into()
            },
            AsciinemaEvent {
                time: 2.0,
                kind: "r".into(),
                data: "90x30".into()
            },
        ]
    );
    assert_eq!(parse_asciinema("").unwrap_err(), "empty recording");
    assert_eq!(
        parse_asciinema("garbage").unwrap_err(),
        "invalid recording header"
    );
    assert_eq!(
        parse_asciinema(r#"{"version":1}"#).unwrap_err(),
        "unsupported asciinema version: 1"
    );
}

#[test]
fn replay_output_ignores_input_and_resize() {
    let events = vec![
        AsciinemaEvent {
            time: 0.0,
            kind: "o".into(),
            data: "a".into(),
        },
        AsciinemaEvent {
            time: 1.0,
            kind: "i".into(),
            data: "x".into(),
        },
        AsciinemaEvent {
            time: 2.0,
            kind: "r".into(),
            data: "80x24".into(),
        },
        AsciinemaEvent {
            time: 3.0,
            kind: "o".into(),
            data: "b".into(),
        },
    ];
    assert_eq!(replay_output(&events), "ab");
}
