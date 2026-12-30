//! Telnet connector unit tests against in-process fake servers (no Docker).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use yaet_connectors::{SshProxyConfig, TelnetConfig, TelnetEvent, TelnetPty};

const IAC: u8 = 255;
const DO: u8 = 253;
const WILL: u8 = 251;

async fn read_until_contains(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    needle: &[u8],
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(pos) = buf
            .windows(needle.len())
            .position(|window| window == needle)
        {
            let end = pos + needle.len();
            let matched = buf[..end].to_vec();
            buf.drain(..end);
            return matched;
        }
        let mut chunk = [0u8; 1024];
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .expect("timed out waiting for needle")
            .expect("read failed");
        assert!(read > 0, "connection closed while waiting for {needle:?}");
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn wait_event(
    rx: &mut mpsc::UnboundedReceiver<TelnetEvent>,
    pred: impl Fn(&TelnetEvent) -> bool,
) -> TelnetEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let event = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("timed out waiting for telnet event")
            .expect("event channel closed");
        if pred(&event) {
            return event;
        }
    }
}

#[tokio::test]
async fn negotiates_prompts_logs_in_and_streams_output() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Server offers NAWS, WILL ECHO, and asks for terminal type.
        stream.write_all(&[IAC, DO, 31]).await.unwrap();
        stream.write_all(&[IAC, WILL, 1]).await.unwrap();
        // Client must answer WILL NAWS + NAWS subnegotiation and DO ECHO.
        let mut acc = Vec::new();
        let responses = read_until_contains(&mut stream, &mut acc, &[IAC, DO, 1]).await;
        assert!(
            responses.windows(3).any(|w| w == [IAC, WILL, 31]),
            "missing WILL NAWS in {responses:?}"
        );
        assert!(
            responses.windows(3).any(|w| w == [IAC, 250, 31]),
            "missing NAWS subnegotiation in {responses:?}"
        );
        // TTYPE: server sends IAC SB TTYPE SEND IAC SE; client replies IS xterm-256color.
        stream
            .write_all(&[IAC, 250, 24, 1, IAC, 240])
            .await
            .unwrap();
        let mut acc = Vec::new();
        let ttype = read_until_contains(&mut stream, &mut acc, b"xterm-256color").await;
        assert!(
            ttype.windows(3).any(|w| w == [IAC, 250, 24]),
            "missing TTYPE IS in {ttype:?}"
        );

        stream.write_all(b"Welcome to test\r\nlogin: ").await.unwrap();
        let mut acc = Vec::new();
        let got = read_until_contains(&mut stream, &mut acc, b"alice\n").await;
        assert!(String::from_utf8_lossy(&got).contains("alice"));

        stream.write_all(b"Password: ").await.unwrap();
        let mut acc = Vec::new();
        let got = read_until_contains(&mut stream, &mut acc, b"secret\n").await;
        assert!(String::from_utf8_lossy(&got).contains("secret"));

        stream.write_all(b"\r\n$ ").await.unwrap();
        let mut acc = Vec::new();
        read_until_contains(&mut stream, &mut acc, b"echo hi\r\n").await;
        stream.write_all(b"echo hi\r\nhi\r\n$ ").await.unwrap();
        let _ = stream.shutdown().await;
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    let pty = TelnetPty::connect(
        TelnetConfig {
            host: "127.0.0.1".into(),
            port: addr.port() as u32,
            username: Some("alice".into()),
            password: Some("secret".into()),
            proxy: None,
            cols: 120,
            rows: 40,
        },
        tx,
    )
    .await
    .unwrap();

    let mut seen = Vec::new();
    loop {
        let event = wait_event(&mut rx, |_| true).await;
        match event {
            TelnetEvent::Data(data) => {
                assert!(!data.contains(&IAC), "negotiation leaked into data: {data:?}");
                seen.extend_from_slice(&data);
                if String::from_utf8_lossy(&seen).contains("$ ") {
                    break;
                }
            }
            other => panic!("unexpected event before shell prompt: {other:?}"),
        }
    }
    let text = String::from_utf8_lossy(&seen);
    assert!(text.contains("Welcome to test"), "{text}");
    assert!(text.contains("login:"), "{text}");
    assert!(text.contains("Password:"), "{text}");

    assert!(pty.write(b"echo hi\r\n".to_vec()));
    let mut after = Vec::new();
    loop {
        let event = wait_event(&mut rx, |_| true).await;
        match event {
            TelnetEvent::Data(data) => {
                after.extend_from_slice(&data);
                if String::from_utf8_lossy(&after).contains("hi") {
                    break;
                }
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
    let disconnect = wait_event(&mut rx, |event| matches!(event, TelnetEvent::Disconnect { .. })).await;
    match disconnect {
        TelnetEvent::Disconnect { code, error } => {
            assert_eq!(code, "TELNET_CLOSED");
            assert!(error.is_none());
        }
        _ => unreachable!(),
    }
    server.await.unwrap();
}

#[tokio::test]
async fn proxy_failure_fails_closed_without_direct_connect() {
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct.local_addr().unwrap();
    // Grab a free port and drop it so the proxy connection is refused.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);

    let (tx, _rx) = mpsc::unbounded_channel();
    let err = TelnetPty::connect(
        TelnetConfig {
            host: direct_addr.ip().to_string(),
            port: direct_addr.port() as u32,
            username: None,
            password: None,
            proxy: Some(SshProxyConfig {
                kind: "SOCKS5".into(),
                host: "127.0.0.1".into(),
                port: dead_port as u32,
                username: None,
                password: None,
            }),
            cols: 80,
            rows: 24,
        },
        tx,
    )
    .await
    .err()
    .expect("proxy failure must fail the connection");
    assert_eq!(err.code, "PROXY_FAILED", "{err:?}");

    let direct_hit = tokio::time::timeout(Duration::from_millis(150), direct.accept()).await;
    assert!(direct_hit.is_err(), "connector must not fall back to a direct connection");
}

#[tokio::test]
async fn connects_through_http_proxy() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        stream.write_all(b"proxied-banner\r\n$ ").await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let proxied = Arc::new(AtomicBool::new(false));
    let proxied_bg = Arc::clone(&proxied);
    tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut chunk).await.unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let text = String::from_utf8_lossy(&buf);
        let target = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("");
        let (host, port) = target.rsplit_once(':').unwrap();
        let mut upstream_stream = TcpStream::connect((host, port.parse::<u16>().unwrap()))
            .await
            .unwrap();
        proxied_bg.store(true, Ordering::SeqCst);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await;
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    let pty = TelnetPty::connect(
        TelnetConfig {
            host: "127.0.0.1".into(),
            port: upstream_addr.port() as u32,
            username: None,
            password: None,
            proxy: Some(SshProxyConfig {
                kind: "HTTP".into(),
                host: "127.0.0.1".into(),
                port: proxy_addr.port() as u32,
                username: None,
                password: None,
            }),
            cols: 80,
            rows: 24,
        },
        tx,
    )
    .await
    .unwrap();

    let event = wait_event(&mut rx, |event| matches!(event, TelnetEvent::Data(_))).await;
    match event {
        TelnetEvent::Data(data) => {
            assert!(String::from_utf8_lossy(&data).contains("proxied-banner"));
        }
        _ => unreachable!(),
    }
    assert!(proxied.load(Ordering::SeqCst));
    pty.close();
    upstream_task.abort();
}

#[tokio::test]
async fn closed_socket_and_write_after_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"bye\r\n").await.unwrap();
        let _ = stream.shutdown().await;
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    let pty = TelnetPty::connect(
        TelnetConfig {
            host: "127.0.0.1".into(),
            port: addr.port() as u32,
            ..TelnetConfig::default()
        },
        tx,
    )
    .await
    .unwrap();
    let _ = wait_event(&mut rx, |event| matches!(event, TelnetEvent::Data(_))).await;
    let disconnect = wait_event(&mut rx, |event| matches!(event, TelnetEvent::Disconnect { .. })).await;
    match disconnect {
        TelnetEvent::Disconnect { code, .. } => assert_eq!(code, "TELNET_CLOSED"),
        _ => unreachable!(),
    }
    // The read loop marks the handle closed on disconnect.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(pty.is_closed());
    assert!(!pty.write(b"x".to_vec()));
    server.await.unwrap();
}

#[tokio::test]
async fn fragmented_negotiation_and_escaped_iac_are_parsed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // Split a negotiation across reads and include an escaped 0xFF byte.
        stream.write_all(&[b'a', IAC]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        stream.write_all(&[IAC, b'b']).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        stream.write_all(&[IAC, WILL, 3, b'c']).await.unwrap();
        let mut acc = Vec::new();
        read_until_contains(&mut stream, &mut acc, &[IAC, DO, 3]).await;
        let _ = stream.shutdown().await;
    });

    let (tx, mut rx) = mpsc::unbounded_channel();
    let _pty = TelnetPty::connect(
        TelnetConfig {
            host: "127.0.0.1".into(),
            port: addr.port() as u32,
            ..TelnetConfig::default()
        },
        tx,
    )
    .await
    .unwrap();

    let mut data = Vec::new();
    loop {
        match wait_event(&mut rx, |_| true).await {
            TelnetEvent::Data(chunk) => data.extend_from_slice(&chunk),
            TelnetEvent::Disconnect { .. } => break,
        }
    }
    assert_eq!(data, vec![b'a', IAC, b'b', b'c']);
    server.await.unwrap();
}
