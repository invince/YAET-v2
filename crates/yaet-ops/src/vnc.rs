use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub struct VncProxy {
    shutdown: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
pub struct VncState {
    proxies: Mutex<HashMap<String, VncProxy>>,
}

pub fn ws_accept_key_for_test(key: &str) -> String { return ws_accept_key(key); }

fn ws_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

async fn read_http_headers(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 { return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof reading ws handshake")); }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 { break; }
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) { return Some(v.trim().to_string()); }
        }
    }
    None
}

async fn ws_handshake(stream: &mut TcpStream) -> std::io::Result<()> {
    let headers = read_http_headers(stream).await?;
    let key = header_value(&headers, "Sec-WebSocket-Key")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing Sec-WebSocket-Key"))?;
    let accept = ws_accept_key(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await
}

fn encode_ws_binary_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x82); // FIN + binary
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

#[derive(Debug)]
enum WsMsg {
    Binary(Vec<u8>),
    Close,
    Ping(Vec<u8>),
    Pong,
}

async fn read_ws_msg<R: AsyncReadExt + Unpin>(stream: &mut R) -> std::io::Result<WsMsg> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let b0 = head[0];
    let b1 = head[1];
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let mut len: usize = (b1 & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked { stream.read_exact(&mut mask).await?; }
    let mut payload = vec![0u8; len];
    if len > 0 { stream.read_exact(&mut payload).await?; }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() { *b ^= mask[i % 4]; }
    }
    Ok(match opcode {
        0x2 => WsMsg::Binary(payload),
        0x8 => WsMsg::Close,
        0x9 => WsMsg::Ping(payload),
        0xA => WsMsg::Pong,
        0x1 => WsMsg::Binary(payload), // text treated as bytes (noVNC uses binary, but be tolerant)
        _ => WsMsg::Close,
    })
}

async fn write_ws_pong<W: AsyncWriteExt + Unpin>(stream: &mut W, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(0x8A);
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
    stream.write_all(&out).await
}

async fn proxy_one(mut ws: TcpStream, mut vnc: TcpStream, sink: EventSink, id: String) {
    let _ = (sink.0)("session.connect.rd.vnc", serde_json::json!({"id": id}));
    let (mut ws_r, mut ws_w) = ws.split();
    let (mut vnc_r, mut vnc_w) = vnc.split();
    let mut vnc_buf = [0u8; 16 * 1024];
    loop {
        tokio::select! {
            r = vnc_r.read(&mut vnc_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = encode_ws_binary_frame(&vnc_buf[..n]);
                        if ws_w.write_all(&frame).await.is_err() { break; }
                    }
                }
            }
            msg = read_ws_msg(&mut ws_r) => {
                match msg {
                    Ok(WsMsg::Binary(data)) => { if vnc_w.write_all(&data).await.is_err() { break; } }
                    Ok(WsMsg::Ping(data)) => { if write_ws_pong(&mut ws_w, &data).await.is_err() { break; } }
                    Ok(WsMsg::Pong) => {}
                    Ok(WsMsg::Close) | Err(_) => break,
                }
            }
        }
    }
    let _ = (sink.0)("session.disconnect.rd.vnc", serde_json::json!({"id": id}));
}

#[derive(Clone)]
pub struct EventSink(pub std::sync::Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>);
impl std::fmt::Debug for EventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("EventSink") }
}

pub async fn open_vnc(sink: EventSink, state: &VncState, id: String, host: String, port: u16) -> Result<u16, String> {
    if host.trim().is_empty() { return Err("VNC host is required".into()); }
    let listener = TcpListener::bind(("127.0.0.1", 0u16)).await.map_err(|e| format!("VNC proxy bind failed: {e}"))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (tx, mut rx) = oneshot::channel::<()>();

    {
        let mut map = state.proxies.lock().map_err(|_| "vnc state poisoned".to_string())?;
        if let Some(old) = map.remove(&id) {
            if let Some(s) = old.shutdown { let _ = s.send(()); }
        }
        map.insert(id.clone(), VncProxy { shutdown: Some(tx) });
    }

    let sink2 = sink.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => { break; }
                accepted = listener.accept() => {
                    let (mut ws_stream, _) = match accepted { Ok(v) => v, Err(_) => break };
                    let vnc_stream = match TcpStream::connect((host.as_str(), port)).await {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = (sink2.0)("error", serde_json::json!({"category":"vnc","id":id2,"error": format!("VNC connection failed: {err}")}));
                            break;
                        }
                    };
                    if let Err(err) = ws_handshake(&mut ws_stream).await {
                        let _ = (sink2.0)("error", serde_json::json!({"category":"vnc","id":id2,"error": format!("VNC websocket handshake failed: {err}")}));
                        break;
                    }
                    // Only one session per proxy: release the listener before
                    // relaying so close/stop cannot leave a stale port open.
                    drop(listener);
                    proxy_one(ws_stream, vnc_stream, sink2.clone(), id2.clone()).await;
                    // v1 kept server alive but per-session; one connection is enough
                    break;
                }
            }
        }
    });

    Ok(local_port)
}

pub fn close_vnc(state: &VncState, id: &str) -> bool {
    let mut map = match state.proxies.lock() { Ok(m) => m, Err(_) => return false };
    if let Some(mut proxy) = map.remove(id) {
        if let Some(tx) = proxy.shutdown.take() { let _ = tx.send(()); }
        true
    } else {
        false
    }
}
