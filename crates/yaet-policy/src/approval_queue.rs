//! One approval queue for every "may I?" in the app.
//!
//! The queue owns the pending table, the timeout and the event model. It does
//! not know what an action means — policy decides `ask`, this carries the
//! request to a human and resolves it.
//!
//! Fail-closed is the default: no UI, a backgrounded view, a full queue, or an
//! already-aborted signal deny immediately. A headless caller must never sit on
//! a timeout it cannot answer.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::sync::{broadcast, oneshot, watch};

use crate::action::Action;
use crate::grants::GrantStore;

pub const DEFAULT_TIMEOUT_MS: u64 = 60 * 1000;
pub const DEFAULT_MAX_PENDING: usize = 20;

#[derive(Clone)]
pub struct AbortSignal {
    tx: Arc<watch::Sender<bool>>,
}

impl AbortSignal {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    pub fn abort(&self) {
        if !*self.tx.borrow() {
            self.tx.send_replace(true);
        }
    }

    pub fn is_aborted(&self) -> bool {
        *self.tx.borrow()
    }

    pub async fn cancelled(&self) {
        if self.is_aborted() {
            return;
        }
        let mut rx = self.tx.subscribe();
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl fmt::Debug for AbortSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbortSignal")
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl Default for AbortSignal {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalOutcome {
    pub approved: bool,
    pub reason: Option<String>,
    pub trust_source: bool,
    pub granted: bool,
    pub cancelled: bool,
}

impl ApprovalOutcome {
    fn immediate_deny(reason: impl Into<String>) -> Self {
        Self {
            approved: false,
            reason: Some(reason.into()),
            trust_source: false,
            granted: false,
            cancelled: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub action: Action,
    pub policy_id: Option<String>,
    pub ui_present: bool,
    pub foreground: bool,
    pub timeout_ms: Option<u64>,
    pub signal: Option<AbortSignal>,
    pub meta: Option<Map<String, Value>>,
    pub grant_scope: Option<String>,
    pub grant_key: Option<String>,
    pub grant_ttl_ms: Option<i64>,
}

impl ApprovalRequest {
    pub fn new(action: Action, policy_id: impl Into<String>) -> Self {
        Self {
            action,
            policy_id: Some(policy_id.into()),
            ui_present: true,
            foreground: true,
            timeout_ms: None,
            signal: None,
            meta: None,
            grant_scope: None,
            grant_key: None,
            grant_ttl_ms: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingView {
    pub request_id: String,
    pub action: Action,
    pub policy_id: Option<String>,
    pub created_at: i64,
    pub meta: Map<String, Value>,
}

impl PendingView {
    fn meta_get(&self, key: &str) -> Option<&Value> {
        self.meta.get(key)
    }
}

#[derive(Debug, Clone)]
pub enum ApprovalEvent {
    Pending(PendingView),
    Approved(PendingView, ApprovalOutcome),
    Rejected(PendingView, ApprovalOutcome),
}

pub struct ApprovalEventReceiver {
    rx: broadcast::Receiver<ApprovalEvent>,
}

impl ApprovalEventReceiver {
    pub async fn recv(&mut self) -> Result<ApprovalEvent, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

struct PendingEntry {
    request_id: String,
    action: Action,
    policy_id: Option<String>,
    created_at: i64,
    meta: Option<Map<String, Value>>,
    grant_scope: Option<String>,
    grant_ttl_ms: i64,
    tx: oneshot::Sender<ApprovalOutcome>,
}

impl PendingEntry {
    fn public(&self) -> PendingView {
        PendingView {
            request_id: self.request_id.clone(),
            action: self.action.clone(),
            policy_id: self.policy_id.clone(),
            created_at: self.created_at,
            meta: self.meta.clone().unwrap_or_default(),
        }
    }
}

struct QueueState {
    pending: HashMap<String, PendingEntry>,
    grants: HashMap<String, i64>,
    seq: u64,
}

pub struct ApprovalQueue {
    state: Arc<Mutex<QueueState>>,
    timeout_ms: u64,
    max_pending: usize,
    now: Clock,
    grant_store: Option<Arc<Mutex<GrantStore>>>,
    events: broadcast::Sender<ApprovalEvent>,
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalQueue {
    pub fn new() -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            state: Arc::new(Mutex::new(QueueState {
                pending: HashMap::new(),
                grants: HashMap::new(),
                seq: 0,
            })),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_pending: DEFAULT_MAX_PENDING,
            now: Arc::new(|| chrono::Utc::now().timestamp_millis()),
            grant_store: None,
            events,
        }
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    pub fn with_clock(mut self, now: Clock) -> Self {
        self.now = now;
        self
    }

    pub fn with_grant_store(mut self, store: Arc<Mutex<GrantStore>>) -> Self {
        self.grant_store = Some(store);
        self
    }

    pub fn subscribe(&self) -> ApprovalEventReceiver {
        ApprovalEventReceiver {
            rx: self.events.subscribe(),
        }
    }

    pub fn size(&self) -> usize {
        self.state.lock().unwrap().pending.len()
    }

    pub fn grants_count(&self) -> usize {
        self.state.lock().unwrap().grants.len()
    }

    pub fn pending(&self) -> Vec<PendingView> {
        let state = self.state.lock().unwrap();
        let mut out: Vec<PendingView> = state.pending.values().map(PendingEntry::public).collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }

    fn new_id(&self) -> String {
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        let seq = state.seq;
        let now_ms = (self.now)().max(0) as u64;
        format!("apr_{}_{}", to_base36(now_ms), to_base36(seq))
    }

    fn is_granted_in_memory(&self, scope: &str) -> bool {
        let mut state = self.state.lock().unwrap();
        let now = (self.now)();
        if let Some(expires_at) = state.grants.get(scope).copied() {
            if expires_at <= now {
                state.grants.remove(scope);
                return false;
            }
            return true;
        }
        false
    }

    fn granted_outcome() -> ApprovalOutcome {
        ApprovalOutcome {
            approved: true,
            reason: None,
            trust_source: true,
            granted: true,
            cancelled: false,
        }
    }

    pub async fn request(&self, mut req: ApprovalRequest) -> ApprovalOutcome {
        if !req.ui_present {
            return ApprovalOutcome::immediate_deny("No UI is available to approve this action.");
        }
        if !req.foreground {
            return ApprovalOutcome::immediate_deny(
                "The requesting view is not in the foreground.",
            );
        }
        let scope = req.grant_scope.clone().or_else(|| req.grant_key.clone());
        if let Some(scope) = &scope {
            if let Some(store) = &self.grant_store {
                if store.lock().unwrap().find_scope(scope).is_some() {
                    return Self::granted_outcome();
                }
            }
            if self.is_granted_in_memory(scope) {
                return Self::granted_outcome();
            }
        }
        {
            let state = self.state.lock().unwrap();
            if state.pending.len() >= self.max_pending {
                return ApprovalOutcome::immediate_deny("The approval queue is full.");
            }
        }
        if let Some(signal) = &req.signal {
            if signal.is_aborted() {
                return ApprovalOutcome::immediate_deny("The request was cancelled.");
            }
        }

        let request_id = self.new_id();
        let (tx, rx) = oneshot::channel();
        let entry = PendingEntry {
            request_id: request_id.clone(),
            action: req.action.clone(),
            policy_id: req.policy_id.clone(),
            created_at: (self.now)(),
            meta: req.meta.take(),
            grant_scope: scope.clone(),
            grant_ttl_ms: req.grant_ttl_ms.unwrap_or(0),
            tx,
        };
        let public = entry.public();
        self.state
            .lock()
            .unwrap()
            .pending
            .insert(request_id.clone(), entry);
        let _ = self.events.send(ApprovalEvent::Pending(public));

        let timeout_ms = req.timeout_ms.unwrap_or(self.timeout_ms);
        let signal = req.signal.clone();

        tokio::select! {
            res = rx => {
                res.unwrap_or_else(|_| ApprovalOutcome::immediate_deny("The request was cancelled."))
            }
            _ = tokio::time::sleep(Duration::from_millis(timeout_ms)), if timeout_ms > 0 => {
                let secs = ((timeout_ms as f64) / 1000.0).round() as i64;
                let reason = format!("Approval timed out after {secs}s.");
                self.cancel(&request_id, Some(reason.clone()));
                ApprovalOutcome {
                    approved: false,
                    reason: Some(reason),
                    trust_source: false,
                    granted: false,
                    cancelled: true,
                }
            }
            _ = async {
                match signal {
                    Some(s) => s.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let reason = "The request was cancelled.";
                self.cancel(&request_id, Some(reason.into()));
                ApprovalOutcome {
                    approved: false,
                    reason: Some(reason.into()),
                    trust_source: false,
                    granted: false,
                    cancelled: true,
                }
            }
        }
    }

    pub fn approve(&self, request_id: &str, trust_source: bool) -> bool {
        self.settle(
            request_id,
            ApprovalOutcome {
                approved: true,
                reason: None,
                trust_source,
                granted: false,
                cancelled: false,
            },
        )
    }

    pub fn reject(&self, request_id: &str, reason: Option<String>) -> bool {
        self.settle(
            request_id,
            ApprovalOutcome {
                approved: false,
                reason: Some(reason.unwrap_or_else(|| "Rejected by user".into())),
                trust_source: false,
                granted: false,
                cancelled: false,
            },
        )
    }

    pub fn cancel(&self, request_id: &str, reason: Option<String>) -> bool {
        self.settle(
            request_id,
            ApprovalOutcome {
                approved: false,
                reason: Some(reason.unwrap_or_else(|| "The request was cancelled.".into())),
                trust_source: false,
                granted: false,
                cancelled: true,
            },
        )
    }

    pub fn cancel_where<F>(&self, predicate: F, reason: Option<String>) -> usize
    where
        F: Fn(&PendingView) -> bool,
    {
        let ids: Vec<String> = {
            let state = self.state.lock().unwrap();
            state
                .pending
                .values()
                .filter(|entry| predicate(&entry.public()))
                .map(|entry| entry.request_id.clone())
                .collect()
        };
        let mut cancelled = 0;
        for id in ids {
            if self.cancel(&id, reason.clone()) {
                cancelled += 1;
            }
        }
        cancelled
    }

    pub fn clear_grants(&self, prefix: &str) -> usize {
        let mut cleared = 0;
        if let Some(store) = &self.grant_store {
            cleared += store.lock().unwrap().revoke_scope_prefix(prefix, false);
        }
        let mut state = self.state.lock().unwrap();
        let keys: Vec<String> = state
            .grants
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect();
        for key in keys {
            state.grants.remove(&key);
            cleared += 1;
        }
        cleared
    }

    fn settle(&self, request_id: &str, outcome: ApprovalOutcome) -> bool {
        let entry = {
            let mut state = self.state.lock().unwrap();
            let Some(entry) = state.pending.remove(request_id) else {
                return false;
            };
            if outcome.approved && outcome.trust_source {
                if let Some(scope) = &entry.grant_scope {
                    if entry.grant_ttl_ms > 0 {
                        if let Some(store) = &self.grant_store {
                            let _ = store.lock().unwrap().issue(
                                scope,
                                entry.policy_id.as_deref(),
                                Some(entry.grant_ttl_ms),
                                None,
                                Some(&entry.request_id),
                            );
                        } else {
                            state
                                .grants
                                .insert(scope.clone(), (self.now)() + entry.grant_ttl_ms);
                        }
                    }
                }
            }
            entry
        };
        let public = entry.public();
        let event = if outcome.approved {
            ApprovalEvent::Approved(public, outcome.clone())
        } else {
            ApprovalEvent::Rejected(public, outcome.clone())
        };
        let _ = self.events.send(event);
        let _ = entry.tx.send(outcome);
        true
    }

    #[allow(dead_code)]
    fn _meta_example(view: &PendingView) -> Option<&Value> {
        view.meta_get("kind")
    }
}

fn to_base36(mut value: u64) -> String {
    if value == 0 {
        return "0".into();
    }
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = Vec::new();
    while value > 0 {
        out.push(DIGITS[(value % 36) as usize] as char);
        value /= 36;
    }
    out.iter().rev().collect()
}
