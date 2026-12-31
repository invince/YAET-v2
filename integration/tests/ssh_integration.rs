//! Real OpenSSH integration tests for the SSH connector.
//!
//! Enabled by pointing `YAET_IT_SSH_HOST/PORT/USER/PASSWORD` at an sshd (the v1
//! docker fixture). Without those variables the tests return early so the
//! normal unit suite stays hermetic.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use yaet_connectors::{
    SshClient, SshConfig, SshConnection, SshPool, SshProxyConfig, SshPtyEvent, SshPtyOptions,
    TrustedHostKey,
};
use yaet_core::{HostKeyStatus, KnownHosts};

fn env() -> Option<(String, u32, String, String)> {
    let host = std::env::var("YAET_IT_SSH_HOST").ok()?;
    let port: u32 = std::env::var("YAET_IT_SSH_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(22);
    let user = std::env::var("YAET_IT_SSH_USER").unwrap_or_else(|_| "tester".into());
    let password = std::env::var("YAET_IT_SSH_PASSWORD").unwrap_or_else(|_| "tester".into());
    Some((host, port, user, password))
}

fn config(host: &str, port: u32, user: &str, password: &str) -> SshConfig {
    SshConfig {
        profile_id: "it-profile".into(),
        host: host.into(),
        port,
        username: user.into(),
        password: Some(password.into()),
        private_key: None,
        passphrase: None,
        profile_label: Some("it-profile".into()),
        proxy: None,
        jumper: None,
    }
}

fn temp_known_hosts() -> (tempfile::TempDir, KnownHosts) {
    let dir = tempfile::tempdir().unwrap();
    let kh = KnownHosts::new(dir.path());
    (dir, kh)
}

async fn pinned_client() -> Option<(tempfile::TempDir, KnownHosts, SshClient)> {
    let (host, port, user, password) = env()?;
    let (dir, kh) = temp_known_hosts();
    let cfg = config(&host, port, &user, &password);
    let client = SshClient::new(cfg.clone(), kh.clone());
    let probe = client.probe_host_key().await.expect("probe must succeed");
    kh.add(&host, Some(port), &probe.key_type, &probe.base64, "it")
        .unwrap();
    Some((dir, kh.clone(), SshClient::new(cfg, kh)))
}

async fn connect() -> Option<(tempfile::TempDir, KnownHosts, SshConnection)> {
    let (dir, kh, client) = pinned_client().await?;
    let conn = client.connect().await.expect("connect must succeed");
    Some((dir, kh, conn))
}

#[tokio::test]
async fn unknown_changed_and_pinned_host_keys() {
    let Some((host, port, user, password)) = env() else {
        return;
    };
    let (_dir, kh) = temp_known_hosts();
    let cfg = config(&host, port, &user, &password);
    let client = SshClient::new(cfg.clone(), kh.clone());
    let err = client.connect().await.err().expect("unknown key must fail");
    assert_eq!(err.code, "HOST_KEY_UNKNOWN");
    assert!(err.message.contains("it-profile"), "{}", err.message);
    assert!(
        !err.message.contains(&host),
        "error must not name the address: {}",
        err.message
    );

    let probe = client.probe_host_key().await.unwrap();
    assert_eq!(probe.status, HostKeyStatus::Unknown);
    kh.add(&host, Some(port), &probe.key_type, &probe.base64, "")
        .unwrap();
    let cfg2 = {
        let mut c = cfg.clone();
        c.host = host.clone();
        c.port = port;
        c
    };
    let connected = SshClient::new(cfg2, kh.clone()).connect().await.unwrap();
    connected.close().await;

    let changed_dir = tempfile::tempdir().unwrap();
    let changed_kh = KnownHosts::new(changed_dir.path());
    changed_kh
        .add(&host, Some(port), &probe.key_type, "AAAA", "wrong")
        .unwrap();
    let err = SshClient::new(config(&host, port, &user, &password), changed_kh)
        .connect()
        .await
        .err()
        .expect("changed key must fail");
    assert_eq!(err.code, "HOST_KEY_CHANGED");
    assert!(err.message.contains("it-profile"));
}

#[tokio::test]
async fn exec_pty_and_sftp_round_trip() {
    let Some((_dir, _kh, conn)) = connect().await else {
        return;
    };
    let out = conn
        .exec("printf 'hello'; printf 'oops' >&2; exit 7")
        .await
        .unwrap();
    assert_eq!(out.exit_code, Some(7));
    assert_eq!(String::from_utf8_lossy(&out.stdout.data), "hello");
    assert_eq!(String::from_utf8_lossy(&out.stderr.data), "oops");

    let conn = Arc::new(conn);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let pty = conn
        .clone()
        .open_pty(SshPtyOptions::default(), tx)
        .await
        .unwrap();
    pty.write(b"printf 'PTY_READY_%s\\n' ok\n".to_vec());
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !seen.contains("PTY_READY_ok") {
        let event = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("pty output timeout")
            .expect("pty channel closed");
        match event {
            SshPtyEvent::Data(data) => seen.push_str(&String::from_utf8_lossy(&data)),
            SshPtyEvent::Exit { .. } => break,
        }
    }
    assert!(seen.contains("PTY_READY_ok"), "{seen:?}");
    pty.resize(100, 30);
    pty.close();

    let sftp = conn.open_sftp().await.unwrap();
    let base = format!("/tmp/yaet-v2-it-{}", std::process::id());
    let _ = sftp.remove_file(&format!("{base}.bin")).await;
    sftp.write_file(&format!("{base}.bin"), b"payload", false)
        .await
        .unwrap();
    let (data, offset) = sftp
        .read_range(&format!("{base}.bin"), 0, 1024)
        .await
        .unwrap();
    assert_eq!(offset, 0);
    assert_eq!(data, b"payload");
    assert!(sftp
        .write_file(&format!("{base}.bin"), b"again", false)
        .await
        .is_err());
    sftp.write_file(&format!("{base}.bin"), b"again", true)
        .await
        .unwrap();
    sftp.chmod(&format!("{base}.bin"), 0o600).await.unwrap();
    let meta = sftp.stat(&format!("{base}.bin")).await.unwrap();
    assert_eq!(meta.mode & 0o777, 0o600);
    sftp.rename(&format!("{base}.bin"), &format!("{base}.renamed"))
        .await
        .unwrap();
    let names: Vec<String> = sftp
        .list_dir("/tmp")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names
        .iter()
        .any(|n| n.contains(&format!("yaet-v2-it-{}", std::process::id()))));
    sftp.create_dir(&format!("{base}.dir")).await.unwrap();
    sftp.remove_file(&format!("{base}.renamed")).await.unwrap();
    sftp.close().await;
    conn.exec(&format!("rmdir {base}.dir")).await.unwrap();
}

#[tokio::test]
async fn pool_reuses_connections_and_executes() {
    let Some((_dir, _kh, _conn)) = connect().await else {
        return;
    };
    let (_d2, _kh2, client) = pinned_client().await.unwrap();
    let pool = Arc::new(SshPool::new(Duration::from_secs(30), 5, true));
    let lease1 = pool.acquire(&client).await.unwrap();
    let first = Arc::clone(&lease1.connection);
    assert!(lease1.is_pooled());
    pool.release(&lease1);
    let lease2 = pool.acquire(&client).await.unwrap();
    assert!(Arc::ptr_eq(&first, &lease2.connection));
    pool.release(&lease2);
    assert_eq!(pool.stats().entries, 1);
    let out = yaet_connectors::run_pooled(&pool, &client, |conn| async move {
        conn.exec("echo pooled-ok").await
    })
    .await
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout.data).trim(),
        "pooled-ok"
    );
    pool.close_all().await;
    assert_eq!(pool.stats().entries, 0);
}

#[tokio::test]
async fn local_forward_reaches_remote_sshd_banner() {
    let Some((_dir, _kh, conn)) = connect().await else {
        return;
    };
    let conn = Arc::new(conn);
    let forward = conn
        .forward_local("127.0.0.1", 0, "127.0.0.1", 22)
        .await
        .unwrap();
    let mut tcp = tokio::net::TcpStream::connect(forward.local_addr)
        .await
        .unwrap();
    let mut banner = [0u8; 8];
    tcp.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-");
    forward.close();
}

#[tokio::test]
async fn remote_forward_is_reachable_from_remote_host() {
    let Some((_dir, _kh, conn)) = connect().await else {
        return;
    };
    // The remote forward delivers to the client side, so use a local listener
    // that answers with a fixed banner instead of assuming a local service on
    // port 22 (the container test runner has none).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let _ = socket.write_all(b"SSH-2.0-").await;
            let _ = socket.shutdown().await;
        }
    });
    let conn = Arc::new(conn);
    let forward = conn
        .forward_remote("127.0.0.1", 0, "127.0.0.1", local_port)
        .await
        .unwrap();
    assert!(forward.bound_port > 0);
    let cmd = format!(
        "bash -c 'exec 3<>/dev/tcp/127.0.0.1/{}; head -c 8 <&3'",
        forward.bound_port
    );
    let out = conn.exec(&cmd).await.unwrap();
    assert_eq!(
        out.exit_code,
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr.data)
    );
    assert_eq!(&out.stdout.data, b"SSH-2.0-");
    conn.cancel_remote_forward("127.0.0.1", forward.bound_port)
        .await;
    server.abort();
}

async fn spawn_http_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = client.read(&mut chunk).await else {
                        return;
                    };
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
                let Some((host, port)) = target.rsplit_once(':') else {
                    return;
                };
                let Ok(port) = port.parse::<u16>() else {
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect((host, port)).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, task)
}

async fn spawn_socks5_proxy() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut name = vec![0u8; len[0] as usize];
                        if client.read_exact(&mut name).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    _ => return,
                };
                let mut port = [0u8; 2];
                if client.read_exact(&mut port).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port);
                let Ok(mut upstream) = tokio::net::TcpStream::connect((host.as_str(), port)).await
                else {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                if client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn http_and_socks5_proxies_carry_ssh() {
    let Some((host, port, user, password)) = env() else {
        return;
    };
    let (dir, kh) = temp_known_hosts();
    let base = config(&host, port, &user, &password);
    let probe = SshClient::new(base.clone(), kh.clone())
        .probe_host_key()
        .await
        .unwrap();
    kh.add(&host, Some(port), &probe.key_type, &probe.base64, "")
        .unwrap();

    let (http_addr, http_task) = spawn_http_proxy().await;
    let mut http_cfg = base.clone();
    http_cfg.proxy = Some(SshProxyConfig {
        kind: "HTTP".into(),
        host: http_addr.ip().to_string(),
        port: http_addr.port() as u32,
        username: None,
        password: None,
    });
    let conn = SshClient::new(http_cfg, kh.clone())
        .connect()
        .await
        .unwrap();
    let out = conn.exec("echo via-http").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout.data).trim(), "via-http");
    conn.close().await;
    http_task.abort();

    let (socks_addr, socks_task) = spawn_socks5_proxy().await;
    let mut socks_cfg = base;
    socks_cfg.proxy = Some(SshProxyConfig {
        kind: "SOCKS5".into(),
        host: socks_addr.ip().to_string(),
        port: socks_addr.port() as u32,
        username: None,
        password: None,
    });
    let conn = SshClient::new(socks_cfg, kh).connect().await.unwrap();
    let out = conn.exec("echo via-socks").await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout.data).trim(),
        "via-socks"
    );
    conn.close().await;
    socks_task.abort();
    drop(dir);
}

#[tokio::test]
async fn jumper_reaches_target_through_second_ssh() {
    let Some((host, port, user, password)) = env() else {
        return;
    };
    let Some(target_host) = std::env::var("YAET_IT_SSH_JUMPER_TARGET_HOST").ok() else {
        return;
    };
    let target_port: u32 = std::env::var("YAET_IT_SSH_JUMPER_TARGET_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(22);
    let (dir, kh) = temp_known_hosts();
    let mut target = config(&target_host, target_port, &user, &password);
    let mut jump = config(&host, port, &user, &password);
    let probe_target = SshClient::new(target.clone(), kh.clone())
        .probe_host_key()
        .await;
    if let Ok(probe) = probe_target {
        let _ = kh.add(
            &target_host,
            Some(target_port),
            &probe.key_type,
            &probe.base64,
            "",
        );
    } else if let Ok(line) = std::env::var("YAET_IT_SSH_JUMPER_TARGET_PUBKEY") {
        let mut parts = line.split_whitespace();
        let key_type = parts.next().expect("target key type");
        let base64 = parts.next().expect("target key base64");
        kh.add(&target_host, Some(target_port), key_type, base64, "")
            .unwrap();
    }
    let probe_jump = SshClient::new(jump.clone(), kh.clone())
        .probe_host_key()
        .await
        .unwrap();
    kh.add(
        &host,
        Some(port),
        &probe_jump.key_type,
        &probe_jump.base64,
        "",
    )
    .unwrap();
    jump.profile_id = "it-jumper".into();
    jump.profile_label = Some("it-jumper".into());
    target.jumper = Some(Box::new(jump));
    let conn = SshClient::new(target, kh).connect().await.unwrap();
    let out = conn.exec("echo through-jumper").await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout.data).trim(),
        "through-jumper"
    );
    conn.close().await;
    drop(dir);
}


#[tokio::test]
async fn trust_once_matches_exact_host_key_without_writing_known_hosts() {
    let Some((host, port, user, password)) = env() else {
        return;
    };
    let (dir, kh) = temp_known_hosts();
    let cfg = config(&host, port, &user, &password);
    let probe = SshClient::new(cfg.clone(), kh.clone())
        .probe_host_key()
        .await
        .unwrap();

    // Wrong key must still be refused: one-shot trust is exact-match only.
    let wrong = SshClient::new(cfg.clone(), kh.clone()).with_trust_once(TrustedHostKey {
        host: host.clone(),
        port,
        key_type: probe.key_type.clone(),
        base64: "AAAA".into(),
    });
    let err = wrong.connect().await.err().expect("wrong trustOnce must fail");
    assert_eq!(err.code, "HOST_KEY_UNKNOWN");

    // Exact key connects without adding anything to known_hosts.
    let trusted = SshClient::new(cfg.clone(), kh.clone()).with_trust_once(TrustedHostKey {
        host: host.clone(),
        port,
        key_type: probe.key_type.clone(),
        base64: probe.base64.clone(),
    });
    let conn = trusted.connect().await.expect("trustOnce connect must succeed");
    conn.close().await;
    assert_eq!(
        kh.verify(&host, Some(port), &probe.key_type, &probe.base64)
            .unwrap(),
        HostKeyStatus::Unknown
    );
    assert!(kh.list().unwrap().is_empty());
    drop(dir);
}


#[tokio::test]
async fn sftp_read_all_copy_recursive_delete_round_trip() {
    let Some((_dir, _kh, conn)) = connect().await else {
        return;
    };
    let conn = Arc::new(conn);
    let sftp = conn.open_sftp().await.unwrap();
    let base = format!("/home/{}/yaet-sftp-{}", std::env::var("YAET_IT_SSH_USER").unwrap_or_else(|_| "tester".into()), std::process::id());
    sftp.create_dir(&base).await.unwrap();
    let src = format!("{base}/src.txt");
    sftp.write_file(&src, b"hello sftp copy", true).await.unwrap();
    let bytes = sftp.read_all(&src, 1024).await.unwrap();
    assert_eq!(bytes, b"hello sftp copy");
    assert!(sftp.read_all(&src, 5).await.is_err(), "limit enforced");
    let dst = format!("{base}/dst.txt");
    sftp.copy_file(&src, &dst).await.unwrap();
    assert_eq!(sftp.read_all(&dst, 1024).await.unwrap(), b"hello sftp copy");
    sftp.create_dir(&format!("{base}/sub")).await.unwrap();
    sftp.write_file(&format!("{base}/sub/nested.txt"), b"nested", true).await.unwrap();
    sftp.remove_dir_recursive(&base).await.unwrap();
    assert!(sftp.stat(&base).await.is_err(), "recursive delete removes tree");
    sftp.close().await;
    conn.close().await;
}

#[tokio::test]
async fn socks5_forward_reaches_sshd_and_local_forward_counts_bytes() {
    let Some((host, port, user, password)) = env() else {
        return;
    };
    let (dir, kh) = temp_known_hosts();
    let client = SshClient::new(config(&host, port, &user, &password), kh.clone());
    let probe = client.probe_host_key().await.unwrap();
    kh.add(&host, Some(port), &probe.key_type, &probe.base64, "").unwrap();
    let conn = Arc::new(SshClient::new(config(&host, port, &user, &password), kh).connect().await.unwrap());
    // direct-tcpip runs on the SSH server: the docker fixture publishes sshd
    // on host 2222 but the container itself listens on 22.
    let target_port: u32 = if host == "127.0.0.1" { 22 } else { port };
    let socks = conn.start_socks5("127.0.0.1", 0).await.unwrap();
    let socks_port = socks.local_addr.port();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    // greeting: version 5, 1 method, no auth
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0u8; 2];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    // CONNECT to sshd via SOCKS5 (domain address type so host can be IP too)
    let host_bytes = host.as_bytes();
    let mut req = vec![5, 1, 0, 3, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&(target_port as u16).to_be_bytes());
    tcp.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 5);
    assert_eq!(head[1], 0, "SOCKS5 connect should succeed");
    let mut rest = vec![0u8; if head[3] == 1 { 6 } else if head[3] == 4 { 18 } else { 1 + tcp.read_exact(&mut [0u8;0]).await.map(|_|0).unwrap_or(0) }];
    // For IPv4 reply (ATYP=1) skip 4 addr + 2 port
    if head[3] == 1 {
        rest.resize(6, 0);
    } else if head[3] == 4 {
        rest.resize(18, 0);
    }
    if !rest.is_empty() {
        tcp.read_exact(&mut rest).await.unwrap();
    }
    let mut banner = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut banner)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&banner[..n]).contains("SSH-"));
    drop(tcp);
    socks.close();

    // local forward with byte accounting
    let forward = conn.forward_local("127.0.0.1", 0, &host, target_port).await.unwrap();
    let local_port = forward.local_addr.port();
    let mut local = tokio::net::TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
    let mut f_banner = [0u8; 64];
    let n2 = tokio::time::timeout(Duration::from_secs(5), local.read(&mut f_banner)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&f_banner[..n2]).contains("SSH-"));
    assert!(forward.bytes_down.load(std::sync::atomic::Ordering::Relaxed) > 0);
    forward.close();
    conn.close().await;
    drop(dir);
}

#[tokio::test]
async fn ssh_metrics_reports_cpu_mem_and_disk() {
    let Some((_dir, _kh, conn)) = connect().await else {
        return;
    };
    let (first, raw) = yaet_ops::pty::collect_ssh_metrics(&conn, None)
        .await
        .expect("metrics probe");
    assert!(first.cpu.is_none(), "first sample only primes the CPU delta");
    let mem = first.mem.expect("meminfo parsed");
    let disk = first.disk.expect("df parsed");
    assert!((0.0..=100.0).contains(&mem), "mem={mem}");
    assert!((0.0..=100.0).contains(&disk), "disk={disk}");
    let raw = raw.expect("raw cpu counters");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let (second, raw2) = yaet_ops::pty::collect_ssh_metrics(&conn, Some(raw))
        .await
        .expect("second metrics probe");
    assert!(raw2.is_some());
    let cpu = second.cpu.expect("second sample has cpu delta");
    assert!((0.0..=100.0).contains(&cpu), "cpu={cpu}");
    assert!(second.mem.is_some());
    assert!(second.disk.is_some());
}
