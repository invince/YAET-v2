//! VNC proxy latency benchmark against a real RFB server (D6 fallback data).
//!
//! Ignored by default; run with the Docker VNC fixture:
//!   YAET_IT_VNC_HOST=127.0.0.1 YAET_IT_VNC_PORT=5900 \
//!     cargo test -p yaet-integration-tests --test vnc_benchmark -- --ignored --nocapture
//!
//! Measures the Rust WebSocket proxy path only (WS handshake, RFB banner
//! first-byte, handshake round-trips). noVNC rendering/decoding happens in the
//! WebView and is not measured here; see docs/migration/m6-benchmark.md for what this
//! does and does not cover.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

async fn ws_connect(port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "too large"));
        }
    }
    Ok(stream)
}

async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.unwrap();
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

fn encode_client_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(0x82);
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | len as u8);
    } else {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

fn percentile(values: &mut [u128], p: f64) -> u128 {
    values.sort_unstable();
    let idx = ((values.len() as f64 - 1.0) * p).round() as usize;
    values[idx]
}

#[tokio::test]
#[ignore]
async fn vnc_proxy_latency_benchmark() {
    let Some((host, port)) = env() else {
        eprintln!("YAET_IT_VNC_HOST not set; skipping");
        return;
    };
    let state = VncState::default();
    let runs = 20usize;
    let mut ws_handshakes = Vec::new();
    let mut banner_latency = Vec::new();
    let mut version_roundtrip = Vec::new();
    let mut proxy_bind = Vec::new();
    for run in 0..runs {
        let id = format!("bench-{run}");
        let t_bind = Instant::now();
        let local_port = open_vnc(
            yaet_ops::vnc::EventSink(Arc::new(|_: &str, _: serde_json::Value| {})),
            &state,
            id.clone(),
            host.clone(),
            port,
        )
        .await
        .expect("open_vnc");
        proxy_bind.push(t_bind.elapsed().as_micros());
        let t0 = Instant::now();
        let mut ws = ws_connect(local_port).await.expect("ws_connect");
        ws_handshakes.push(t0.elapsed().as_micros());
        let t1 = Instant::now();
        let banner = read_frame(&mut ws).await;
        banner_latency.push(t1.elapsed().as_micros());
        assert!(String::from_utf8_lossy(&banner).starts_with("RFB "));
        let t2 = Instant::now();
        ws.write_all(&encode_client_frame(b"RFB 003.008\n")).await.unwrap();
        let _security = read_frame(&mut ws).await;
        version_roundtrip.push(t2.elapsed().as_micros());
        let _ = yaet_ops::vnc::close_vnc(&state, &id);
    }
    let _ = Mutex::new(());

    let ws_p50 = percentile(&mut ws_handshakes.clone(), 0.50);
    let ws_p95 = percentile(&mut ws_handshakes.clone(), 0.95);
    let banner_p50 = percentile(&mut banner_latency.clone(), 0.50);
    let banner_p95 = percentile(&mut banner_latency.clone(), 0.95);
    let rt_p50 = percentile(&mut version_roundtrip.clone(), 0.50);
    let rt_p95 = percentile(&mut version_roundtrip.clone(), 0.95);
    let bind_p50 = percentile(&mut proxy_bind.clone(), 0.50);
    println!("runs={runs}");
    println!("proxy_bind_us p50={bind_p50}");
    println!("ws_handshake_us p50={ws_p50} p95={ws_p95}");
    println!("rfb_banner_us p50={banner_p50} p95={banner_p95}");
    println!("rfb_version_roundtrip_us p50={rt_p50} p95={rt_p95}");
    assert!(banner_p95 < 500_000, "banner p95 too slow: {banner_p95}us");
    let _ = Duration::from_secs(1);
}
