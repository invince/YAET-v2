//! Serial profile resolution and `session_attach` over a real PTY pair.
#![cfg(unix)]

use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use yaet_cipher::encrypt_string;
use yaet_core::YaetEnv;
use yaet_tools::{resolve_serial_profile_by_ref, ToolContext, ToolRegistry};

fn seal(dir: &std::path::Path, name: &str, doc: Value) {
    let cipher = encrypt_string(&doc.to_string(), "test-master-key").unwrap();
    std::fs::write(dir.join(name), cipher).unwrap();
}

fn write_profiles(dir: &std::path::Path, profiles: Vec<Value>) {
    seal(
        dir,
        "profiles.json",
        json!({"revision": 1, "profiles": profiles, "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "secrets.json",
        json!({"revision": 1, "secrets": [], "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
    seal(
        dir,
        "proxies.json",
        json!({"revision": 1, "proxies": [], "version": "1", "compatibleVersion": "1", "schemaVersion": 1}),
    );
}

fn open_pty() -> (File, String) {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::ptsname_r(master, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    assert_eq!(rc, 0, "ptsname_r failed");
    let path = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) }
        .to_string_lossy()
        .into_owned();
    unsafe { libc::close(slave) };
    // Non-blocking master reads make the test timeout-safe.
    unsafe {
        let flags = libc::fcntl(master, libc::F_GETFL);
        libc::fcntl(master, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    (unsafe { File::from_raw_fd(master) }, path)
}

fn serial_profile(id: &str, name: &str, path: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "profileType": "SERIAL_TERMINAL",
        "profileData": {
            "SERIAL_TERMINAL": {
                "path": path,
                "baudRate": "115200",
                "dataBits": 7,
                "stopBits": 2,
                "parity": "even",
                "rtscts": false,
                "xon": true,
                "xoff": false
            }
        }
    })
}

#[test]
fn serial_profile_resolution_applies_v1_defaults_and_fields() {
    let dir = tempfile::tempdir().unwrap();
    write_profiles(
        dir.path(),
        vec![
            serial_profile("s1", "serial-one", "/dev/ttyUSB0"),
            json!({
                "id": "s2",
                "name": "minimal",
                "profileType": "SERIAL_TERMINAL",
                "profileData": {"SERIAL_TERMINAL": {"path": "/dev/ttyS1"}}
            }),
        ],
    );
    let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
    let resolved = resolve_serial_profile_by_ref("serial-one", &ctx).unwrap();
    assert_eq!(resolved.path, "/dev/ttyUSB0");
    assert_eq!(resolved.baud_rate, 115200);
    assert_eq!(resolved.data_bits, 7);
    assert_eq!(resolved.stop_bits, 2.0);
    assert_eq!(resolved.parity, "even");
    assert!(resolved.xon);
    assert!(!resolved.rtscts);

    let defaults = resolve_serial_profile_by_ref("s2", &ctx).unwrap();
    assert_eq!(defaults.baud_rate, 9600);
    assert_eq!(defaults.data_bits, 8);
    assert_eq!(defaults.stop_bits, 1.0);
    assert_eq!(defaults.parity, "none");
}

#[tokio::test]
async fn session_attach_serial_and_profile_targets_stream_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut master, slave_path) = open_pty();
    let profile = json!({
        "id": "s1",
        "name": "pty-serial",
        "profileType": "SERIAL_TERMINAL",
        "profileData": {"SERIAL_TERMINAL": {"path": slave_path, "baudRate": 115200}}
    });
    write_profiles(dir.path(), vec![profile]);
    for target in ["serial", "profile"] {
        let ctx = ToolContext::new(dir.path(), YaetEnv::Production).with_master_key("test-master-key");
        let registry = ToolRegistry::new(ctx);
        let attached = registry
            .call(
                "session_attach",
                json!({
                    "target": target,
                    "profileId": "s1",
                    "waitSeconds": 0.3,
                    "idleMs": 50
                }),
            )
            .await
            .unwrap();
        assert_eq!(attached["ok"], true, "{attached}");
        let id = attached["sessionId"].as_str().unwrap().to_string();
        assert!(id.starts_with(&format!("{target}-")), "{id}");

        master.write_all(b"line-from-device\r\n").unwrap();
        let sent = registry
            .call(
                "session_send",
                json!({
                    "sessionId": id,
                    "input": "ping",
                    "waitSeconds": 0.5,
                    "idleMs": 50
                }),
            )
            .await
            .unwrap();
        assert_eq!(sent["ok"], true, "{sent}");
        assert!(
            sent["stdout"].as_str().unwrap_or("").contains("line-from-device"),
            "{sent}"
        );

        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut buf = [0u8; 64];
        while Instant::now() < deadline && !String::from_utf8_lossy(&seen).contains("ping") {
            if let Ok(n) = master.read(&mut buf) {
                if n > 0 {
                    seen.extend_from_slice(&buf[..n]);
                }
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        assert!(String::from_utf8_lossy(&seen).contains("ping"), "{seen:?}");

        let closed = registry
            .call("session_close", json!({"sessionId": id}))
            .await
            .unwrap();
        assert_eq!(closed["ok"], true, "{closed}");
    }
}
