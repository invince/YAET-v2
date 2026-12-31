//! Serial connector tests using a real Unix PTY pair.
#![cfg(unix)]

use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::time::Duration;

use tokio::sync::mpsc;
use yaet_connectors::{SerialConfig, SerialEvent, SerialPty};

fn open_pty_pair() -> (File, String) {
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
    assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::ptsname_r(master, buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    assert_eq!(rc, 0, "ptsname_r failed");
    let path = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) }
        .to_string_lossy()
        .into_owned();
    unsafe { libc::close(slave) };
    (unsafe { File::from_raw_fd(master) }, path)
}

fn serial_config(path: String) -> SerialConfig {
    SerialConfig {
        path,
        baud_rate: 115200,
        data_bits: 8,
        stop_bits: 1.0,
        parity: "none".into(),
        rtscts: false,
        xon: false,
        xoff: false,
    }
}

#[tokio::test]
async fn serial_streams_raw_bytes_and_writes_input() {
    let (mut master, path) = open_pty_pair();
    let (tx, mut rx) = mpsc::unbounded_channel::<SerialEvent>();
    let pty = SerialPty::open(serial_config(path), tx).expect("open serial pty");

    // Device -> app raw bytes.
    master.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
    let event = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("serial read timeout")
        .expect("serial event");
    match event {
        SerialEvent::Data(data) => assert_eq!(data, vec![0xde, 0xad, 0xbe, 0xef]),
        other => panic!("unexpected event: {other:?}"),
    }

    // App -> device input.
    assert!(pty.write(b"hello".to_vec()));
    let mut buf = [0u8; 5];
    let mut read = 0;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while read < buf.len() && std::time::Instant::now() < deadline {
        match master.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    assert_eq!(&buf[..read], b"hello");

    pty.close();
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(event) = rx.recv().await {
            if matches!(event, SerialEvent::Disconnect { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(closed, "expected disconnect event after close");
}

#[test]
fn serial_rejects_missing_path_and_validates_settings() {
    let (tx, _rx) = mpsc::unbounded_channel::<SerialEvent>();
    let err = match SerialPty::open(SerialConfig::default(), tx) {
        Ok(_) => panic!("missing path must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code, "SERIAL_CONNECTION_ERROR");

    let (tx, _rx) = mpsc::unbounded_channel::<SerialEvent>();
    let mut config = serial_config("/dev/null".into());
    config.data_bits = 9;
    let err = match SerialPty::open(config, tx) {
        Ok(_) => panic!("invalid data bits must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code, "SERIAL_CONNECTION_ERROR");
}

#[test]
fn serial_list_ports_returns_shape() {
    // Enumeration may be empty in containers, but must never panic and every
    // entry carries the v1 fields.
    for port in yaet_connectors::list_serial_ports() {
        assert!(port.path.starts_with("/dev/"));
        assert!(!port.friendly_name.is_empty());
    }
}
