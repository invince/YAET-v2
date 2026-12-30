//! RDP RDCleanPath (WebSocket) proxy integration.
//!
//! Protocol-level tests (destination whitelist, TCP failure error PDU, error
//! DER shape) run hermetically against loopback. The full path against a real
//! xrdp (X.224 + TLS + TOFU pin) runs when `YAET_IT_RDP_HOST/PORT` is set
//! (Docker fixture).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use yaet_ops::rdp::{open_rdp, RdpState};

fn env() -> Option<(String, u16)> {
    let host = std::env::var("YAET_IT_RDP_HOST").ok()?;
    let port = std::env::var("YAET_IT_RDP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3389);
    Some((host, port))
}

fn sink(events: Arc<Mutex<Vec<(String, serde_json::Value)>>>) -> yaet_ops::rdp::EventSink {
    yaet_ops::rdp::EventSink(Arc::new(move |channel: &str, payload: serde_json::Value| {
        events.lock().unwrap().push((channel.to_string(), payload));
    }))
}

const VERSION_1: u32 = 3390;

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut t = len;
    while t > 0 {
        bytes.insert(0, (t & 0xff) as u8);
        t >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes);
    out
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_int(v: u32) -> Vec<u8> {
    if v == 0 {
        return der_wrap(0x02, &[0]);
    }
    let mut bytes = Vec::new();
    let mut t = v;
    while t > 0 {
        bytes.insert(0, (t & 0xff) as u8);
        t >>= 8;
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_wrap(0x02, &bytes)
}

fn der_utf8(s: &str) -> Vec<u8> {
    der_wrap(0x0c, s.as_bytes())
}

fn der_octet(b: &[u8]) -> Vec<u8> {
    der_wrap(0x04, b)
}

fn ctx(n: u8, content: &[u8]) -> Vec<u8> {
    der_wrap(0xa0 + n, content)
}

fn build_request(destination: &str) -> Vec<u8> {
    let x224 = vec![
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];
    let mut parts = Vec::new();
    parts.extend(ctx(0, &der_int(VERSION_1)));
    parts.extend(ctx(2, &der_utf8(destination)));
    parts.extend(ctx(6, &der_octet(&x224)));
    der_wrap(0x30, &parts)
}

fn read_tlv(buf: &[u8], offset: usize) -> (u8, &[u8], usize) {
    let tag = buf[offset];
    let first = buf[offset + 1];
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | buf[offset + 2 + i] as usize;
        }
        (len, 2 + n)
    };
    (
        tag,
        &buf[offset + header..offset + header + len],
        header + len,
    )
}

fn response_tags(buf: &[u8]) -> Vec<u8> {
    let (tag, value, _) = read_tlv(buf, 0);
    assert_eq!(tag, 0x30, "RDCleanPath response must be a DER SEQUENCE");
    let mut tags = Vec::new();
    let mut offset = 0;
    while offset < value.len() {
        let (tag, _, total) = read_tlv(value, offset);
        tags.push(tag & 0x1f);
        offset += total;
    }
    tags
}

async fn ws_connect(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 101"),
        "ws handshake failed"
    );
    stream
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
    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut head))
        .await
        .expect("timed out waiting for RDCleanPath frame")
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
async fn rdp_proxy_rejects_destination_mismatch_before_connecting() {
    // The proxy is opened for 127.0.0.1:1 but the request asks for another
    // destination: it must answer with an error PDU and never connect.
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = RdpState::default();
    let local_port = open_rdp(sink(Arc::clone(&events)), &state, "r1".into(), "127.0.0.1".into(), 1)
        .await
        .expect("open_rdp");
    let mut ws = ws_connect(local_port).await;
    ws.write_all(&encode_client_frame(&build_request("10.0.0.1:3389")))
        .await
        .unwrap();
    let frame = read_frame(&mut ws).await;
    let tags = response_tags(&frame);
    assert!(tags.contains(&1), "expected error variant (ctx 1), tags={tags:?}");
    assert!(!tags.contains(&6), "must not return an x224 response: {tags:?}");
    let _ = yaet_ops::rdp::close_rdp(&state, "r1");
}

#[tokio::test]
async fn rdp_proxy_returns_error_pdu_when_tcp_connect_fails() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = RdpState::default();
    // Closed port on loopback.
    let local_port = open_rdp(sink(Arc::clone(&events)), &state, "r2".into(), "127.0.0.1".into(), 1)
        .await
        .expect("open_rdp");
    let mut ws = ws_connect(local_port).await;
    ws.write_all(&encode_client_frame(&build_request("127.0.0.1:1")))
        .await
        .unwrap();
    let frame = read_frame(&mut ws).await;
    let tags = response_tags(&frame);
    assert!(tags.contains(&1), "expected error PDU tags={tags:?}");
    assert!(!tags.contains(&6));
    let _ = yaet_ops::rdp::close_rdp(&state, "r2");
}

#[tokio::test]
async fn rdp_proxy_handshakes_tls_against_real_xrdp_and_pins_certificate() {
    let Some((host, port)) = env() else { return };
    let events = Arc::new(Mutex::new(Vec::new()));
    let state = RdpState::default();
    let local_port = open_rdp(sink(Arc::clone(&events)), &state, "r3".into(), host.clone(), port)
        .await
        .expect("open_rdp");
    let mut ws = ws_connect(local_port).await;
    ws.write_all(&encode_client_frame(&build_request(&format!("{host}:{port}"))))
        .await
        .unwrap();
    let frame = read_frame(&mut ws).await;
    let tags = response_tags(&frame);
    assert!(
        tags.contains(&6) && tags.contains(&7) && tags.contains(&9),
        "expected success response with x224 + cert chain + server addr, tags={tags:?}"
    );
    // TOFU pin file should now contain an entry for host:port.
    let pins_path = yaet_core::app_config_path().join("rdp_known_hosts.json");
    let pins = std::fs::read_to_string(&pins_path).unwrap_or_default();
    assert!(
        pins.contains(&format!("{host}:{port}")),
        "expected TOFU pin for {host}:{port}, pins={pins}"
    );
    let _ = yaet_ops::rdp::close_rdp(&state, "r3");
}
