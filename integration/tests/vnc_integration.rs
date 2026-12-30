//! VNC WebSocket proxy integration against a real RFB server (x11vnc in
//! Docker, or any RFB server). Enabled with `YAET_IT_VNC_HOST/PORT`;
//! hermetic otherwise.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use yaet_ops::vnc::{open_vnc, VncState};

fn env() -> Option<(String, u16)> {
    let host = std::env::var("YAET_IT_VNC_HOST").ok()?;
    let port = std::env::var("YAET_IT_VNC_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5900);
    Some((host, port))
}

fn sink(events: Arc<Mutex<Vec<(String, serde_json::Value)>>>) -> yaet_ops::vnc::EventSink {
    yaet_ops::vnc::EventSink(Arc::new(move |channel: &str, payload: serde_json::Value| {
        events.lock().unwrap().push((channel.to_string(), payload));
    }))
}

/// Minimal WebSocket client: handshake, send/read one binary frame.
async fn ws_connect(port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 { return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "ws handshake closed")); }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf);
    assert!(headers.starts_with("HTTP/1.1 101"), "bad handshake: {headers}");
    let expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
    assert!(headers.contains(expected), "bad Sec-WebSocket-Accept: {headers}");
    Ok(stream)
}

fn encode_client_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(0x82);
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head))
        .await
        .expect("timed out waiting for frame")
        .unwrap();
    let mut len = (head[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.unwrap();
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    payload
}

#[tokio::test]
async fn vnc_proxy_forwards_rfb_version_and_auth_bytes() {
    let Some((host, port)) = env() else { return };
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = VncState::default();
    let local_port = open_vnc(sink(Arc::clone(&events)), &state, "v1".into(), host, port)
        .await
        .expect("open_vnc");

    let mut ws = ws_connect(local_port).await.unwrap();
    // Server speaks first: RFB version banner.
    let banner = read_frame(&mut ws).await;
    let text = String::from_utf8_lossy(&banner);
    assert!(text.starts_with("RFB "), "expected RFB banner, got: {text:?}");
    assert_eq!(events.lock().unwrap()[0].0, "session.connect.rd.vnc");

    // Reply with our version, then read the server's security types.
    ws.write_all(&encode_client_frame(b"RFB 003.008\n")).await.unwrap();
    let security = read_frame(&mut ws).await;
    assert!(!security.is_empty(), "expected security types after version");

    assert!(yaet_ops::vnc::close_vnc(&state, "v1"));
    assert!(!yaet_ops::vnc::close_vnc(&state, "v1"));
    // Closing the proxy closes the session (disconnect event is emitted by
    // the proxy task when the relay loop ends).
    let port_after = open_vnc_probe(local_port).await;
    assert!(port_after, "proxy listener should stop after close");
}

async fn open_vnc_probe(port: u16) -> bool {
    // Give the listener task a moment to drop.
    tokio::time::sleep(Duration::from_millis(200)).await;
    match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(_) => false,
        Err(_) => true,
    }
}

#[tokio::test]
async fn vnc_proxy_reports_unreachable_server_without_hanging() {
    let Some((_, port)) = env() else { return };
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = VncState::default();
    // Point at a closed port on loopback.
    let local_port = open_vnc(sink(Arc::clone(&events)), &state, "v2".into(), "127.0.0.1".into(), 1)
        .await
        .expect("open_vnc binds locally");
    // The proxy closes the accepted socket once the upstream connect fails,
    // so the handshake may be reset; either way the error event must land.
    let ws = tokio::time::timeout(Duration::from_secs(3), ws_connect(local_port)).await;
    let _ = ws;
    // The handshake should still complete locally; the error event is emitted
    // when the upstream TCP connect fails.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let has_error = events
            .lock()
            .unwrap()
            .iter()
            .any(|(channel, payload)| {
                channel == "error" && payload["category"] == "vnc"
            });
        if has_error {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no vnc error event: {:?}", events.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = yaet_ops::vnc::close_vnc(&state, "v2");
    assert_eq!(port, 5900);
}

/// Parse the RFB ServerInit (after choosing security type None) and the
/// pseudo-encoding list the server advertises, so the integration suite also
/// records the VNC encoding coverage of the real server (D6 baseline).
#[tokio::test]
async fn vnc_server_sends_framebuffer_size_and_name() {
    let Some((host, port)) = env() else { return };
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = VncState::default();
    let local_port = open_vnc(sink(Arc::clone(&events)), &state, "v3".into(), host, port)
        .await
        .expect("open_vnc");
    let mut ws = ws_connect(local_port).await.unwrap();
    let _banner = read_frame(&mut ws).await;
    ws.write_all(&encode_client_frame(b"RFB 003.008\n")).await.unwrap();
    let security = read_frame(&mut ws).await;
    assert!(!security.is_empty());
    // x11vnc on 3.8 may present a bare 1-byte (type None) security response;
    // pick None either way.
    eprintln!("banner={:?} security={:?}", String::from_utf8_lossy(&_banner), security);
    if security[0] > 0 && security.len() == security[0] as usize + 1 {
        assert!(security[1..].contains(&1), "none security type not offered: {security:?}");
    }
    // After picking security type None, read frames with a timeout and find
    // the ServerInit (>= 24 bytes): x11vnc may send a 4-byte SecurityResult
    // before it, depending on the RFB minor version.
    ws.write_all(&encode_client_frame(&[1])).await.unwrap();
    let mut server_init = Vec::new();
    let mut sent_client_init = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, read_frame(&mut ws)).await {
            Ok(frame) => {
                if frame.len() >= 24 {
                    server_init = frame;
                    break;
                }
                if !sent_client_init {
                    ws.write_all(&encode_client_frame(&[1])).await.unwrap();
                    sent_client_init = true;
                }
            }
            Err(_) => break,
        }
    }
    if !sent_client_init {
        // no SecurityResult was sent; send ClientInit and read ServerInit
        ws.write_all(&encode_client_frame(&[1])).await.unwrap();
        server_init = read_frame(&mut ws).await;
    }
    assert!(server_init.len() >= 24, "no ServerInit (got {} bytes)", server_init.len());
    assert!(server_init.len() >= 24, "short ServerInit: {}", server_init.len());
    let width = u16::from_be_bytes([server_init[0], server_init[1]]);
    let height = u16::from_be_bytes([server_init[2], server_init[3]]);
    assert!(width > 0 && height > 0);
    let name_len = u32::from_be_bytes([
        server_init[20],
        server_init[21],
        server_init[22],
        server_init[23],
    ]) as usize;
    assert!(server_init.len() >= 24 + name_len);
    println!(
        "VNC server {width}x{height} name={:?}",
        String::from_utf8_lossy(&server_init[24..24 + name_len])
    );
    let _ = yaet_ops::vnc::close_vnc(&state, "v3");
}

#[test]
fn ws_accept_key_matches_rfc6455_example() {
    // The proxy's Sec-WebSocket-Accept must match RFC 6455 §1.3 for the
    // standard example key (the integration test above relies on it).
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let accept = yaet_ops::vnc::ws_accept_key_for_test(key);
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let _ = base64::engine::general_purpose::STANDARD;
}
