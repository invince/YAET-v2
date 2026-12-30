use serde_json::json;
use std::sync::Arc;
use yaet_ops::file_explorer::{build_zip, normalize_remote_path};
use yaet_ops::tunnels::{self, TunnelSinks, TunnelState};

fn test_sinks(events: Arc<std::sync::Mutex<Vec<String>>>) -> TunnelSinks {
    let status_events = Arc::clone(&events);
    let approval_events = Arc::clone(&events);
    TunnelSinks {
        status: Arc::new(move |_list| {
            status_events.lock().unwrap().push("status".into());
        }),
        approval: Arc::new(move |payload| {
            approval_events
                .lock()
                .unwrap()
                .push(format!("approval:{}", payload["kind"]));
        }),
        spawn: Arc::new(|fut| {
            tokio::spawn(fut);
        }),
    }
}

#[test]
fn normalize_remote_path_handles_dots_and_slashes() {
    assert_eq!(normalize_remote_path(""), "/");
    assert_eq!(normalize_remote_path("/a/b/../c"), "/a/c");
    assert_eq!(normalize_remote_path("a/./b/"), "a/b");
    assert_eq!(normalize_remote_path("/../x"), "/x");
}

#[test]
fn build_zip_has_local_and_central_headers() {
    let zip = build_zip(&[("a.txt".into(), b"hello".to_vec())]);
    assert_eq!(&zip[0..4], &[0x50, 0x4b, 0x03, 0x04]);
    let eocd = zip.windows(4).position(|w| w == [0x50, 0x4b, 0x05, 0x06]).unwrap();
    assert_eq!(&zip[eocd + 10..eocd + 12], &[1, 0]);
}

#[test]
fn tunnel_list_and_approval_resolution_without_entries() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = TunnelState::new(test_sinks(Arc::clone(&events)));
    assert!(tunnels::list(&state).is_empty());
    // No pending approval with that id.
    assert!(!tunnels::resolve_approval(&state, "nope".into(), true, false));
    assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tunnel_stop_unknown_is_false_and_stop_all_is_true() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = TunnelState::new(test_sinks(events));
    assert!(!tunnels::stop(&state, "missing".into()).await);
    assert!(tunnels::stop_all(&state).await);
}

#[test]
fn json_payload_shape_is_serializable() {
    // Guards the snapshot struct staying Serialize for the Tauri event layer.
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let state = TunnelState::new(test_sinks(events));
    let list = serde_json::to_value(tunnels::list(&state)).unwrap();
    assert!(list.is_array());
    let _ = json!({"ok": true});
}
