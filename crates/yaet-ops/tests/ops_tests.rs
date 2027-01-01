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

#[test]
fn ssh_metrics_parser_handles_cpu_delta_mem_fallback_and_disk() {
    use yaet_ops::pty::parse_ssh_metrics_output;

    let sample = "\
cpu  100 20 30 850 40 0 0 0 0 0
MemTotal:       1000 kB
MemAvailable:    400 kB
MemFree:          100 kB
Buffers:           50 kB
Cached:           100 kB
/dev/sda1 1000 250 750 25% /
";
    let (first, raw) = parse_ssh_metrics_output(sample, None);
    assert_eq!(raw, Some((850 + 40, 100 + 20 + 30 + 850 + 40)));
    assert_eq!(first.cpu, None, "first sample has no delta");
    assert!((first.mem.unwrap() - 60.0).abs() < 0.001);
    assert!((first.disk.unwrap() - 25.0).abs() < 0.001);

    let next = "\
cpu  200 20 30 1700 50 0 0 0 0 0
MemTotal:       1000 kB
MemFree:          100 kB
Buffers:           50 kB
Cached:           250 kB
/dev/sda1 1000 500 500 50% /
";
    let (second, raw2) = parse_ssh_metrics_output(next, raw);
    assert_eq!(raw2, Some((1700 + 50, 200 + 20 + 30 + 1700 + 50)));
    assert!((second.mem.unwrap() - 60.0).abs() < 0.001);
    assert!((second.disk.unwrap() - 50.0).abs() < 0.001);
    assert!(second.cpu.is_some());
    let cpu = second.cpu.unwrap();
    assert!(cpu > 0.0 && cpu <= 100.0, "{cpu}");

    let (empty, raw3) = parse_ssh_metrics_output("garbage\n", None);
    assert_eq!((empty.cpu, empty.mem, empty.disk, raw3), (None, None, None, None));
    let (clamped, _) = parse_ssh_metrics_output(
        "cpu  1 1 1 1 1\nMemTotal: 100 kB\nMemAvailable: 200 kB\n/dev/sda1 100 200 0 200% /\n",
        None,
    );
    assert_eq!(clamped.mem, Some(0.0));
    assert_eq!(clamped.disk, Some(100.0));
}

#[tokio::test]
async fn ssh_metrics_missing_session_returns_error() {
    let state = yaet_ops::pty::PtyState::default();
    let err = yaet_ops::pty::ssh_metrics(&state, "nope").await.unwrap_err();
    assert!(err.contains("not found"), "{err}");
}

#[test]
fn winrm_term_text_normalizes_lf_without_doubling_crlf() {
    assert_eq!(yaet_ops::pty::winrm_term_text("a\nb\r\nc\n"), "a\r\nb\r\nc\r\n");
    assert_eq!(yaet_ops::pty::winrm_term_text("plain"), "plain");
}

#[tokio::test]
async fn winrm_pty_open_requires_a_profile_reference() {
    let state = yaet_ops::pty::PtyState::default();
    let recorder = Arc::new(yaet_session::SessionRecorderRegistry::new(
        std::env::temp_dir().join("yaet-winrm-pty-test"),
    ));
    let sink: yaet_ops::pty::EventSink = Arc::new(|_| {});
    let err = yaet_ops::pty::open_winrm(&state, &recorder, "winrm-test".into(), None, None, 80, 24, sink)
        .await
        .err()
        .expect("missing profile reference must fail");
    assert_eq!(err.code, "PROFILE_REQUIRED");
}
