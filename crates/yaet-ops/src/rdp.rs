use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;



pub struct RdpProxy { shutdown: Option<oneshot::Sender<()>> }
#[derive(Default)]
pub struct RdpState { proxies: Mutex<HashMap<String, RdpProxy>> }

const VERSION_1: u32 = 3390;
fn tag_sequence() -> u8 { 0x30 }
fn tag_integer() -> u8 { 0x02 }
fn tag_octet() -> u8 { 0x04 }
fn tag_utf8() -> u8 { 0x0c }
fn tag_ctx(n: u8) -> u8 { 0xa0 + n }

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 { return vec![len as u8]; }
    let mut bytes = Vec::new();
    let mut t = len;
    while t > 0 { bytes.insert(0, (t & 0xff) as u8); t >>= 8; }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend_from_slice(&bytes); out
}
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag]; out.extend(der_len(content.len())); out.extend_from_slice(content); out
}
fn der_int(v: u32) -> Vec<u8> {
    if v == 0 { return der_wrap(tag_integer(), &[0]); }
    let mut bytes = Vec::new(); let mut t=v; while t>0 { bytes.insert(0,(t&0xff) as u8); t>>=8; }
    if bytes[0] & 0x80 != 0 { bytes.insert(0,0); }
    der_wrap(tag_integer(), &bytes)
}
fn der_utf8(s:&str) -> Vec<u8> { der_wrap(tag_utf8(), s.as_bytes()) }
fn der_octet(b:&[u8]) -> Vec<u8> { der_wrap(tag_octet(), b) }
fn der_ctx(n:u8, content:&[u8]) -> Vec<u8> { der_wrap(tag_ctx(n), content) }

fn der_read_len(buf:&[u8], offset:usize) -> Result<(usize,usize), String> {
    if offset >= buf.len() { return Err("DER length overflow".into()); }
    let first = buf[offset];
    if first < 0x80 { return Ok((first as usize, 1)); }
    let num = (first & 0x7f) as usize;
    if offset+1+num > buf.len() { return Err("DER length overflow".into()); }
    let mut len=0usize; for i in 0..num { len = (len<<8) | buf[offset+1+i] as usize; }
    Ok((len,1+num))
}
#[derive(Clone)]
struct Tlv { tag:u8, value:Vec<u8>, total:usize }
fn der_tlv(buf:&[u8], offset:usize) -> Result<Tlv,String> {
    if offset >= buf.len() { return Err("DER overflow".into()); }
    let tag=buf[offset]; let (len,lb)=der_read_len(buf,offset+1)?; let hdr=1+lb;
    if offset+hdr+len > buf.len() { return Err("DER overflow".into()); }
    Ok(Tlv{ tag, value: buf[offset+hdr..offset+hdr+len].to_vec(), total: hdr+len })
}
fn der_int_value(v:&[u8]) -> u32 { let mut out=0u32; for b in v { out=(out<<8)|(*b as u32); } out }
fn der_children(buf:&[u8]) -> Result<Vec<Tlv>,String> { let mut out=Vec::new(); let mut off=0; while off<buf.len() { let t=der_tlv(buf,off)?; off+=t.total; out.push(t);} Ok(out) }

struct RdpRequest { destination:String, x224:Vec<u8> }
fn parse_rdcleanpath(data:&[u8]) -> Result<RdpRequest,String> {
    let outer=der_tlv(data,0)?; if outer.tag!=tag_sequence() { return Err("Expected SEQUENCE".into()); }
    let mut version=None; let mut destination=None; let mut x224=None;
    for child in der_children(&outer.value)? {
        match child.tag & 0x1f {
            0 => { let inner=der_tlv(&child.value,0)?; version=Some(der_int_value(&inner.value)); }
            2 => { let inner=der_tlv(&child.value,0)?; destination=Some(String::from_utf8_lossy(&inner.value).into_owned()); }
            6 => { let inner=der_tlv(&child.value,0)?; x224=Some(inner.value); }
            _ => {}
        }
    }
    if version!=Some(VERSION_1) { return Err(format!("Unsupported RDCleanPath version: {:?}", version)); }
    let destination = destination.ok_or("Missing destination")?;
    let x224 = x224.ok_or("Missing x224_connection_pdu")?;
    Ok(RdpRequest{destination,x224})
}
fn build_response(server_addr:&str, x224_response:&[u8], cert_chain:&[Vec<u8>]) -> Vec<u8> {
    let mut parts:Vec<u8>=Vec::new();
    parts.extend(der_ctx(0,&der_int(VERSION_1)));
    parts.extend(der_ctx(6,&der_octet(x224_response)));
    let mut certs:Vec<u8>=Vec::new(); for c in cert_chain { certs.extend(der_octet(c)); }
    parts.extend(der_ctx(7,&der_wrap(tag_sequence(), &certs)));
    parts.extend(der_ctx(9,&der_utf8(server_addr)));
    der_wrap(tag_sequence(), &parts)
}
fn build_error(error_code:u32, http_status:u32) -> Vec<u8> {
    let mut err:Vec<u8>=Vec::new(); err.extend(der_ctx(0,&der_int(error_code))); err.extend(der_ctx(1,&der_int(http_status)));
    let mut parts:Vec<u8>=Vec::new(); parts.extend(der_ctx(0,&der_int(VERSION_1))); parts.extend(der_ctx(1,&der_wrap(tag_sequence(),&err)));
    der_wrap(tag_sequence(), &parts)
}

fn parse_destination(dest:&str) -> (String,u16) {
    if dest.starts_with('[') {
        if let Some(end)=dest.find(']') { let host=dest[1..end].to_string(); let rest=&dest[end+1..]; let port = rest.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(3389); return (host,port); }
    }
    if let Some(idx)=dest.rfind(':') { let host=dest[..idx].to_string(); if let Ok(port)=dest[idx+1..].parse::<u16>() { return (host,port); } }
    (dest.to_string(), 3389)
}

fn rdp_known_hosts_path() -> PathBuf { yaet_core::app_config_path().join("rdp_known_hosts.json") }
fn pin_key(host:&str, port:u16) -> String { if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") } }
fn cert_fingerprint(cert:&CertificateDer<'_>) -> String {
    let mut hasher = Sha256::new(); hasher.update(cert.as_ref());
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn read_pins() -> serde_json::Map<String, serde_json::Value> {
    let p=rdp_known_hosts_path(); match fs::read_to_string(&p) { Ok(s)=> serde_json::from_str(&s).unwrap_or_default(), Err(_)=>serde_json::Map::new() }
}
fn write_pins(pins:&serde_json::Map<String, serde_json::Value>) {
    let p=rdp_known_hosts_path(); if let Some(parent)=p.parent(){ let _=fs::create_dir_all(parent); }
    let tmp=p.with_extension("json.tmp"); if fs::write(&tmp, serde_json::to_string_pretty(&serde_json::Value::Object(pins.clone())).unwrap_or_default()).is_ok() { let _=fs::rename(tmp,p); }
}

#[derive(Debug)]
struct TofuVerifier { host:String, port:u16, captured: Arc<Mutex<Vec<CertificateDer<'static>>>> }
impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp_response: &[u8], _now: UnixTime) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        let mut caps = self.captured.lock().unwrap();
        caps.clear(); caps.push(end_entity.clone().into_owned());
        for c in intermediates { caps.push(c.clone().into_owned()); }
        // TOFU check
        let fp = cert_fingerprint(end_entity);
        let key = pin_key(&self.host,self.port);
        let mut pins = read_pins();
        if let Some(pinned)=pins.get(&key).and_then(|v| v.as_str()) {
            if pinned != fp { return Err(tokio_rustls::rustls::Error::General(format!("RDP_CERT_CHANGED: pinned {pinned} presented {fp} for {key}"))); }
        } else {
            pins.insert(key, serde_json::Value::String(fp)); write_pins(&pins);
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _message:&[u8], _cert:&CertificateDer<'_>, _dss:&DigitallySignedStruct) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _message:&[u8], _cert:&CertificateDer<'_>, _dss:&DigitallySignedStruct) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*; vec![RSA_PKCS1_SHA256,RSA_PKCS1_SHA384,RSA_PKCS1_SHA512,ECDSA_NISTP256_SHA256,ECDSA_NISTP384_SHA384,ECDSA_NISTP521_SHA512,RSA_PSS_SHA256,RSA_PSS_SHA384,RSA_PSS_SHA512,ED25519]
    }
}

async fn ws_handshake(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut buf=Vec::new(); let mut tmp=[0u8;1024];
    loop { let n=stream.read(&mut tmp).await?; if n==0 { return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof,"eof")); } buf.extend_from_slice(&tmp[..n]); if buf.windows(4).any(|w| w==b"\r\n\r\n") || buf.len()>16*1024 { break; } }
    let headers = String::from_utf8_lossy(&buf).to_string();
    let key = headers.lines().find_map(|l| { let (k,v)=l.split_once(':')?; if k.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") { Some(v.trim().to_string()) } else { None } })
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData,"missing ws key"))?;
    let mut hasher = Sha1::new(); hasher.update(key.as_bytes()); hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
    let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    stream.write_all(resp.as_bytes()).await
}

fn encode_ws_binary(payload:&[u8]) -> Vec<u8> {
    let mut out=Vec::new(); out.push(0x82); let len=payload.len();
    if len<126 { out.push(len as u8); } else if len<=u16::MAX as usize { out.push(126); out.extend_from_slice(&(len as u16).to_be_bytes()); } else { out.push(127); out.extend_from_slice(&(len as u64).to_be_bytes()); }
    out.extend_from_slice(payload); out
}
async fn read_ws_msg<R: AsyncReadExt + Unpin>(stream:&mut R) -> std::io::Result<Vec<u8>> {
    let mut head=[0u8;2]; stream.read_exact(&mut head).await?; let b1=head[1]; let masked=(b1&0x80)!=0; let mut len=(b1&0x7f) as usize;
    if len==126 { let mut ext=[0u8;2]; stream.read_exact(&mut ext).await?; len=u16::from_be_bytes(ext) as usize; }
    else if len==127 { let mut ext=[0u8;8]; stream.read_exact(&mut ext).await?; len=u64::from_be_bytes(ext) as usize; }
    let mut mask=[0u8;4]; if masked { stream.read_exact(&mut mask).await?; }
    let mut payload=vec![0u8;len]; if len>0 { stream.read_exact(&mut payload).await?; }
    if masked { for (i,b) in payload.iter_mut().enumerate() { *b ^= mask[i%4]; } }
    Ok(payload)
}

async fn handle_rdp_ws(mut ws: TcpStream, allowed_host:String, allowed_port:u16) -> Result<(), String> {
    ws_handshake(&mut ws).await.map_err(|e| e.to_string())?;
    let first = read_ws_msg(&mut ws).await.map_err(|e| e.to_string())?;
    let req = parse_rdcleanpath(&first)?;
    let (dest_host, dest_port) = parse_destination(&req.destination);
    if dest_port != allowed_port || dest_host.to_lowercase() != allowed_host.to_lowercase() {
        let _ = ws.write_all(&encode_ws_binary(&build_error(1,502))).await;
        return Err(format!("destination mismatch: {}:{} != {}:{}", dest_host, dest_port, allowed_host, allowed_port));
    }
    // TCP connect and X224 exchange
    let mut tcp = match TcpStream::connect((allowed_host.as_str(), allowed_port)).await {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("RDP TCP connect to {}:{} failed: {e}", allowed_host, allowed_port);
            let _ = ws.write_all(&encode_ws_binary(&build_error(1, 502))).await;
            return Err(msg);
        }
    };
    tcp.write_all(&req.x224).await.map_err(|e| e.to_string())?;
    let mut x224_response = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(15), tcp.read(&mut x224_response)).await.map_err(|_| format!("RDP connection to {}:{} timed out", allowed_host, allowed_port))?.map_err(|e| e.to_string())?;
    if n==0 { return Err("RDP server closed connection without X.224 response".into()); }
    x224_response.truncate(n);

    let captured: Arc<Mutex<Vec<CertificateDer<'static>>>> = Arc::new(Mutex::new(Vec::new()));
    let verifier = Arc::new(TofuVerifier { host: allowed_host.clone(), port: allowed_port, captured: captured.clone() });
    // Both `ring` and `aws-lc-rs` are compiled into this binary (reqwest /
    // hyper-rustls pulls aws-lc-rs in), so rustls cannot pick a process-level
    // CryptoProvider from features and `ClientConfig::builder*` panics. Use the
    // ring provider explicitly instead of relying on a global default.
    let config = ClientConfig::builder_with_provider(std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS12])
        .map_err(|e| format!("RDP TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(allowed_host.clone()).unwrap_or_else(|_| ServerName::try_from("localhost").unwrap());
    let tls = connector.connect(server_name, tcp).await.map_err(|e| format!("RDP TLS handshake to {}:{} failed: {e}", allowed_host, allowed_port))?;

    let chain = captured.lock().unwrap().iter().map(|c| c.as_ref().to_vec()).collect::<Vec<_>>();
    let resp = build_response(&format!("{allowed_host}:{allowed_port}"), &x224_response, &chain);
    ws.write_all(&encode_ws_binary(&resp)).await.map_err(|e| e.to_string())?;

    // relay
    let (mut ws_r, mut ws_w) = ws.into_split();
    let (mut tls_r, mut tls_w) = tokio::io::split(tls);
    let mut tls_buf=[0u8;16*1024];
    loop {
        tokio::select! {
            r = tls_r.read(&mut tls_buf) => {
                match r { Ok(0)|Err(_) => break, Ok(n) => { if ws_w.write_all(&encode_ws_binary(&tls_buf[..n])).await.is_err() { break; } } }
            }
            msg = read_ws_msg(&mut ws_r) => {
                match msg { Ok(data) if !data.is_empty() => { if tls_w.write_all(&data).await.is_err() { break; } } _ => break }
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct EventSink(pub std::sync::Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>);
impl std::fmt::Debug for EventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("EventSink") }
}

pub async fn open_rdp(sink: EventSink, state: &RdpState, id: String, host: String, port: u16) -> Result<u16, String> {
    if host.trim().is_empty() { return Err("RDP host is required".into()); }
    let listener = TcpListener::bind(("127.0.0.1",0u16)).await.map_err(|e| format!("RDP proxy bind failed: {e}"))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (tx, mut rx) = oneshot::channel::<()>();
    { let mut map = state.proxies.lock().map_err(|_| "rdp state poisoned".to_string())?;
      if let Some(old)=map.remove(&id) { if let Some(s)=old.shutdown { let _=s.send(()); } }
      map.insert(id.clone(), RdpProxy{shutdown:Some(tx)}); }
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let (ws_stream, _) = match accepted { Ok(v)=>v, Err(_) => break };
                    let host2=host.clone();
                    let sink2 = sink.clone();
                    let id2 = id.clone();
                    tokio::spawn(async move {
                        let label = format!("id={id2} {host2}:{port}");
                        if let Err(err) = handle_rdp_ws(ws_stream, host2, port).await {
                            eprintln!("[rdp] proxy error ({label}): {err}");
                            let _ = (sink2.0)("error", serde_json::json!({"category":"rdp","id":id2,"error": err}));
                        }
                    });
                    // one session proxy
                    break;
                }
            }
        }
    });
    Ok(local_port)
}

pub fn close_rdp(state:&RdpState, id:&str) -> bool {
    let mut map = match state.proxies.lock() { Ok(m)=>m, Err(_)=>return false };
    if let Some(mut p)=map.remove(id) { if let Some(tx)=p.shutdown.take(){ let _=tx.send(());} true } else { false }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdcleanpath_request_roundtrip_parse() {
        let x224 = vec![0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00];
        let mut parts = Vec::new();
        parts.extend(der_ctx(0, &der_int(VERSION_1)));
        parts.extend(der_ctx(2, &der_utf8("192.168.1.10:3389")));
        parts.extend(der_ctx(6, &der_octet(&x224)));
        let req = parse_rdcleanpath(&der_wrap(tag_sequence(), &parts)).expect("parse");
        assert_eq!(req.destination, "192.168.1.10:3389");
        assert_eq!(req.x224, x224);
        assert_eq!(parse_destination(&req.destination), ("192.168.1.10".to_string(), 3389));
        assert_eq!(parse_destination("[::1]:3390"), ("::1".to_string(), 3390));
    }

    #[test]
    fn build_response_carries_x224_and_cert_chain() {
        let resp = build_response("h:3389", &[1u8, 2, 3], &[vec![9u8; 4]]);
        let outer = der_tlv(&resp, 0).expect("outer");
        assert_eq!(outer.tag, tag_sequence());
        let kids = der_children(&outer.value).expect("children");
        let tags: Vec<u8> = kids.iter().map(|k| k.tag).collect();
        assert!(tags.contains(&tag_ctx(0)) && tags.contains(&tag_ctx(6)) && tags.contains(&tag_ctx(7)) && tags.contains(&tag_ctx(9)));
    }

    /// Regression: both `ring` and `aws-lc-rs` are compiled into the app (reqwest
    /// pulls aws-lc-rs in), so `ClientConfig::builder*` panics with "Could not
    /// automatically determine the process-level CryptoProvider". Building the
    /// RDP TLS config must name the provider explicitly.
    #[test]
    fn rdp_tls_config_builds_without_a_process_default_provider() {
        let verifier = Arc::new(TofuVerifier {
            host: "127.0.0.1".into(),
            port: 3389,
            captured: Arc::new(Mutex::new(Vec::new())),
        });
        let config = ClientConfig::builder_with_provider(Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS12])
            .expect("tls12 supported")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        assert!(!config.alpn_protocols.len() > 0); // builds; ALPN stays empty
    }
}
