//! Short-lived SSH connection pool for agent exec calls.
//!
//! A pooled entry is reused for one idle TTL, invalidated when the resolved
//! credential/known_hosts identity changes, and retried once on transport
//! failures (never on host-key or sudo-password contract errors).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use crate::ssh::{SshClient, SshConfig, SshConnection, SshError};

const DEFAULT_TTL_MS: u64 = 60_000;
const DEFAULT_MAX_REUSES: u64 = 100;

fn env_positive_u64(name: &str, fallback: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.floor() as u64)
        .unwrap_or(fallback)
}

#[derive(Default)]
struct PoolState {
    entries: HashMap<String, Entry>,
    pending: HashMap<String, Arc<Notify>>,
    closed: bool,
}

struct Entry {
    connection: Arc<SshConnection>,
    config: SshConfig,
    known_hosts_stamp: Option<(SystemTime, u64)>,
    uses: u64,
    active: u64,
    last_used: Instant,
    closed: bool,
}

pub struct SshPool {
    state: Arc<Mutex<PoolState>>,
    ttl: Duration,
    max_reuses: u64,
    enabled: bool,
}

impl fmt::Debug for SshPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshPool")
            .field("ttl", &self.ttl)
            .field("max_reuses", &self.max_reuses)
            .field("enabled", &self.enabled)
            .finish()
    }
}

pub struct SshLease {
    pub connection: Arc<SshConnection>,
    pub key: String,
    pub pooled: bool,
    released: Mutex<bool>,
}

impl SshLease {
    pub fn is_pooled(&self) -> bool {
        self.pooled
    }
}

pub struct SshPoolStats {
    pub entries: usize,
    pub pending: usize,
}

fn known_hosts_stamp(client: &SshClient) -> Option<(SystemTime, u64)> {
    let path = client.known_hosts().file_path();
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

fn pool_key(config: &SshConfig) -> String {
    if !config.profile_id.is_empty() {
        format!("profile:{}", config.profile_id)
    } else {
        format!(
            "manual:{}:{}:{}",
            config.host,
            config.port.max(1),
            config.username
        )
    }
}

fn is_retryable(err: &SshError) -> bool {
    !matches!(
        err.code.as_str(),
        "HOST_KEY_UNKNOWN" | "HOST_KEY_CHANGED" | "SUDO_PASSWORD_MISSING" | "AUTHENTICATION_FAILED"
    )
}

impl SshPool {
    pub fn new(ttl: Duration, max_reuses: u64, enabled: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(PoolState::default())),
            ttl,
            max_reuses,
            enabled,
        }
    }

    pub fn from_env() -> Self {
        let enabled = std::env::var("YAET_MCP_SSH_POOL").ok().as_deref() != Some("0");
        let ttl_ms = env_positive_u64("YAET_MCP_SSH_POOL_TTL_MS", DEFAULT_TTL_MS);
        let max_reuses = env_positive_u64("YAET_MCP_SSH_POOL_MAX_REUSES", DEFAULT_MAX_REUSES);
        Self::new(Duration::from_millis(ttl_ms), max_reuses, enabled)
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn stats(&self) -> SshPoolStats {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        SshPoolStats {
            entries: guard.entries.len(),
            pending: guard.pending.len(),
        }
    }

    fn is_entry_usable(
        entry: &Entry,
        config: &SshConfig,
        stamp: &Option<(SystemTime, u64)>,
    ) -> bool {
        !entry.closed
            && entry.config == *config
            && entry.known_hosts_stamp == *stamp
            && entry.uses < u64::MAX
    }

    pub async fn acquire(self: &Arc<Self>, client: &SshClient) -> Result<SshLease, SshError> {
        if !self.enabled {
            let connection = Arc::new(client.connect().await?);
            return Ok(SshLease {
                connection,
                key: String::new(),
                pooled: false,
                released: Mutex::new(false),
            });
        }
        let config = client.config().clone();
        let stamp = known_hosts_stamp(client);
        let key = pool_key(&config);
        loop {
            let wait_for: Option<Arc<Notify>>;
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.closed {
                    drop(guard);
                    let connection = Arc::new(client.connect().await?);
                    return Ok(SshLease {
                        connection,
                        key: String::new(),
                        pooled: false,
                        released: Mutex::new(false),
                    });
                }
                let now = Instant::now();
                let expired: Vec<String> = guard
                    .entries
                    .iter()
                    .filter(|(_, entry)| {
                        entry.active == 0
                            && (entry.closed
                                || entry.uses >= self.max_reuses
                                || now.duration_since(entry.last_used) > self.ttl)
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for expired_key in expired {
                    if let Some(entry) = guard.entries.remove(&expired_key) {
                        let connection = entry.connection;
                        tokio::spawn(async move {
                            connection.close().await;
                        });
                    }
                }
                if let Some(entry) = guard.entries.get_mut(&key) {
                    if Self::is_entry_usable(entry, &config, &stamp)
                        && entry.uses < self.max_reuses
                        && (entry.active > 0 || now.duration_since(entry.last_used) <= self.ttl)
                        && entry.connection.is_alive()
                    {
                        entry.uses += 1;
                        entry.active += 1;
                        let connection = Arc::clone(&entry.connection);
                        drop(guard);
                        return Ok(SshLease {
                            connection,
                            key,
                            pooled: true,
                            released: Mutex::new(false),
                        });
                    }
                    if let Some(old) = guard.entries.remove(&key) {
                        tokio::spawn(async move {
                            old.connection.close().await;
                        });
                    }
                }
                if let Some(notify) = guard.pending.get(&key) {
                    wait_for = Some(Arc::clone(notify));
                } else {
                    let notify = Arc::new(Notify::new());
                    guard.pending.insert(key.clone(), Arc::clone(&notify));
                    wait_for = None;
                }
            }
            if let Some(notify) = wait_for {
                notify.notified().await;
                continue;
            }
            let result = client.connect().await;
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let notify = guard.pending.remove(&key);
            match result {
                Ok(connection) => {
                    let connection = Arc::new(connection);
                    guard.entries.insert(
                        key.clone(),
                        Entry {
                            connection: Arc::clone(&connection),
                            config,
                            known_hosts_stamp: stamp,
                            uses: 1,
                            active: 1,
                            last_used: Instant::now(),
                            closed: false,
                        },
                    );
                    drop(guard);
                    if let Some(notify) = notify {
                        notify.notify_waiters();
                    }
                    return Ok(SshLease {
                        connection,
                        key,
                        pooled: true,
                        released: Mutex::new(false),
                    });
                }
                Err(err) => {
                    drop(guard);
                    if let Some(notify) = notify {
                        notify.notify_waiters();
                    }
                    return Err(err);
                }
            }
        }
    }

    pub fn release(self: &Arc<Self>, lease: &SshLease) {
        if !lease.pooled {
            let mut released = lease.released.lock().unwrap_or_else(|e| e.into_inner());
            if !*released {
                *released = true;
            }
            return;
        }
        {
            let mut released = lease.released.lock().unwrap_or_else(|e| e.into_inner());
            if *released {
                return;
            }
            *released = true;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.get_mut(&lease.key) {
            if Arc::ptr_eq(&entry.connection, &lease.connection) {
                entry.active = entry.active.saturating_sub(1);
                if entry.active == 0 {
                    entry.last_used = Instant::now();
                }
            }
        }
        drop(guard);
        self.arm_reaper(lease.key.clone());
    }

    fn arm_reaper(self: &Arc<Self>, key: String) {
        if !self.enabled {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(pool.ttl).await;
            let mut close = None;
            {
                let mut guard = pool.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.entries.get(&key) {
                    if entry.active == 0
                        && (entry.closed
                            || entry.uses >= pool.max_reuses
                            || entry.last_used.elapsed() >= pool.ttl)
                    {
                        close = guard.entries.remove(&key);
                    }
                }
            }
            if let Some(entry) = close {
                entry.connection.close().await;
            }
        });
    }

    pub async fn invalidate(self: &Arc<Self>, lease: &SshLease) {
        if !lease.pooled {
            lease.connection.close().await;
            return;
        }
        let removed = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match guard.entries.get(&lease.key) {
                Some(entry) if Arc::ptr_eq(&entry.connection, &lease.connection) => {
                    guard.entries.remove(&lease.key)
                }
                _ => None,
            }
        };
        {
            let mut released = lease.released.lock().unwrap_or_else(|e| e.into_inner());
            *released = true;
        }
        if let Some(entry) = removed {
            entry.connection.close().await;
        }
    }

    pub async fn close_all(self: &Arc<Self>) {
        let entries = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            guard.pending.clear();
            std::mem::take(&mut guard.entries)
        };
        for (_, entry) in entries {
            entry.connection.close().await;
        }
    }
}

pub async fn run_pooled<T, F, Fut>(
    pool: &Arc<SshPool>,
    client: &SshClient,
    operation: F,
) -> Result<T, SshError>
where
    F: Fn(Arc<SshConnection>) -> Fut,
    Fut: std::future::Future<Output = Result<T, SshError>>,
{
    let lease = pool.acquire(client).await?;
    let first = operation(Arc::clone(&lease.connection)).await;
    match first {
        Ok(value) => {
            pool.release(&lease);
            Ok(value)
        }
        Err(err) if lease.pooled && is_retryable(&err) => {
            pool.invalidate(&lease).await;
            let retry = pool.acquire(client).await?;
            let result = operation(Arc::clone(&retry.connection)).await;
            if result.is_err() {
                pool.invalidate(&retry).await;
            } else {
                pool.release(&retry);
            }
            result
        }
        Err(err) => {
            if lease.pooled {
                pool.invalidate(&lease).await;
            }
            Err(err)
        }
    }
}

pub fn retryable_error(code: &str) -> bool {
    !matches!(
        code,
        "HOST_KEY_UNKNOWN" | "HOST_KEY_CHANGED" | "SUDO_PASSWORD_MISSING" | "AUTHENTICATION_FAILED"
    )
}

#[allow(dead_code)]
fn _unix_epoch_reference() -> Instant {
    let _ = UNIX_EPOCH;
    Instant::now()
}
