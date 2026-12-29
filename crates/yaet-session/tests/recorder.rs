//! Unit tests moved out of src/ (layout: src source, tests tests).
use yaet_session::recorder::*;

use yaet_session::*;


#[test]
fn safe_id_sanitizes_and_defaults() {
    assert_eq!(safe_session_id("a/b c"), "a_b_c");
    assert_eq!(safe_session_id(""), "session");
    assert_eq!(safe_session_id(&"x".repeat(100)).len(), 80);
}

#[test]
fn records_events_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let registry = SessionRecorderRegistry::new(dir.path().join("recordings"));
    let file = registry.start("sess/1", 120, 40, "web1").unwrap();
    assert!(registry.is_recording("sess/1"));
    registry.output("sess/1", "$ ls\r\n");
    registry.input("sess/1", "ls\r");
    registry.resize("sess/1", 100, 30);
    let same = registry.start("sess/1", 80, 24, "").unwrap();
    assert_eq!(same, file);
    let stopped = registry.stop("sess/1").unwrap();
    assert_eq!(stopped, file);
    assert!(!registry.is_recording("sess/1"));
    let text = std::fs::read_to_string(&file).unwrap();
    let parsed = crate::parse_asciinema(&text).unwrap();
    assert_eq!(parsed.header["version"], 2);
    assert_eq!(parsed.header["width"], 120);
    assert_eq!(parsed.header["title"], "web1");
    assert_eq!(parsed.events.len(), 3);
    assert_eq!(parsed.events[0].kind, "o");
    assert_eq!(parsed.events[1].kind, "i");
    assert_eq!(parsed.events[2].data, "100x30");
}

#[test]
fn unique_files_for_same_id_after_stop() {
    let dir = tempfile::tempdir().unwrap();
    let registry = SessionRecorderRegistry::new(dir.path().join("recordings"));
    let first = registry.start("s", 80, 24, "").unwrap();
    registry.stop("s");
    let second = registry.start("s", 80, 24, "").unwrap();
    assert_ne!(first, second);
}
