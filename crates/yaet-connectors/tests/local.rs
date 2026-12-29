//! Unit tests moved out of src/ (layout: src source, tests tests).

use yaet_connectors::*;

use std::io::Read;
use std::time::{Duration, Instant};

#[test]
fn spawns_shell_and_round_trips_input() {
    if cfg!(windows) {
        return;
    }
    let options = PtyOptions {
        exec: Some("/bin/sh".into()),
        cols: 80,
        rows: 24,
        ..Default::default()
    };
    let mut spawned = LocalPty::spawn(&options).expect("spawn pty");
    let mut reader = spawned.reader;
    let mut output = Vec::new();
    let read_thread = std::thread::spawn(move || {
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => output.extend_from_slice(&chunk[..n]),
            }
            if output.len() > 64 * 1024 {
                break;
            }
        }
        output
    });

    std::thread::sleep(Duration::from_millis(100));
    spawned
        .pty
        .write(b"printf 'yaet-pty-ok\\n'; exit 0\n")
        .expect("write input");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exit_code = None;
    while Instant::now() < deadline {
        if let Some(status) = spawned.child.try_wait().expect("try_wait") {
            exit_code = Some(status.exit_code());
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(exit_code, Some(0));

    let bytes = join_with_timeout(read_thread, Duration::from_secs(5));
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("yaet-pty-ok"), "unexpected output: {text:?}");
}

fn join_with_timeout<T>(handle: std::thread::JoinHandle<T>, timeout: Duration) -> T {
    let deadline = Instant::now() + timeout;
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    handle.join().expect("reader thread")
}

#[test]
fn resize_updates_pty_size() {
    if cfg!(windows) {
        return;
    }
    let options = PtyOptions {
        exec: Some("/bin/sh".into()),
        cols: 80,
        rows: 24,
        ..Default::default()
    };
    let mut spawned = LocalPty::spawn(&options).expect("spawn pty");
    spawned.pty.resize(120, 40).expect("resize");
    let (cols, rows) = spawned.pty.size().expect("get size");
    assert_eq!(cols, 120);
    assert_eq!(rows, 40);
    spawned.pty.kill();
}
