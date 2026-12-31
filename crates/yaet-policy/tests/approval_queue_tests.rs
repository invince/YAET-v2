use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::time::{advance, pause};

async fn wait_pending(queue: &ApprovalQueue, n: usize) {
    for _ in 0..200 {
        if queue.size() == n {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("expected {n} pending requests, got {}", queue.size());
}
use yaet_policy::*;

fn action() -> Action {
    Action {
        tool: "local_execute".into(),
        verb: Verb::Exec,
        target: Some("local".into()),
        resource: Some("rm x".into()),
        effect: Effect::Exec,
        origin: Origin::new("ai"),
    }
}

fn req(policy_id: &str) -> ApprovalRequest {
    ApprovalRequest::new(action(), policy_id)
}

#[tokio::test]
async fn fail_closed_paths_deny_immediately() {
    let queue = ApprovalQueue::new().with_timeout_ms(0);
    let mut r = req("ask-x");
    r.ui_present = false;
    let outcome = queue.request(r).await;
    assert!(!outcome.approved);
    assert!(outcome.reason.unwrap().contains("No UI"));
    assert_eq!(queue.size(), 0);

    let mut r = req("ask-x");
    r.foreground = false;
    let outcome = queue.request(r).await;
    assert!(!outcome.approved);
    assert!(outcome.reason.unwrap().contains("foreground"));

    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(0).with_max_pending(1));
    let first = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(req("ask-1")).await })
    };
    wait_pending(&queue, 1).await;
    let second = queue.request(req("ask-2")).await;
    assert!(!second.approved);
    assert!(second.reason.unwrap().contains("full"));
    assert_eq!(queue.size(), 1);
    let id = queue.pending()[0].request_id.clone();
    assert!(queue.reject(&id, None));
    let first = first.await.unwrap();
    assert!(!first.approved);
    assert_eq!(first.reason.as_deref(), Some("Rejected by user"));

    let queue = ApprovalQueue::new().with_timeout_ms(0);
    let signal = AbortSignal::new();
    signal.abort();
    let mut r = req("ask-x");
    r.signal = Some(signal);
    let outcome = queue.request(r).await;
    assert!(!outcome.approved);
    assert!(outcome.reason.unwrap().contains("cancelled"));
    assert_eq!(queue.size(), 0);
}

#[tokio::test]
async fn approval_events_and_single_resolution() {
    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(0));
    let mut rx = queue.subscribe();
    let mut r = req("ask-x");
    r.meta =
        Some(serde_json::from_value(json!({"kind": "tool", "toolName": "local_execute"})).unwrap());
    let pending = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(r).await })
    };
    let event = rx.recv().await.unwrap();
    let ApprovalEvent::Pending(view) = event else {
        panic!("expected pending event");
    };
    assert_eq!(view.meta.get("kind"), Some(&json!("tool")));
    assert_eq!(view.meta.get("toolName"), Some(&json!("local_execute")));
    let id = view.request_id.clone();
    assert!(queue.approve(&id, true));
    assert!(!queue.approve(&id, false), "resolving twice is a no-op");
    let outcome = pending.await.unwrap();
    assert!(outcome.approved);
    assert!(outcome.trust_source);
    let event = rx.recv().await.unwrap();
    assert!(matches!(event, ApprovalEvent::Approved(_, _)));
    assert_eq!(queue.size(), 0);
}

#[tokio::test]
async fn cancel_on_abort_and_cancel_where() {
    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(0));
    let signal = AbortSignal::new();
    let mut r = req("ask-x");
    r.signal = Some(signal.clone());
    let pending = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(r).await })
    };
    wait_pending(&queue, 1).await;
    assert_eq!(queue.size(), 1);
    signal.abort();
    let outcome = pending.await.unwrap();
    assert!(!outcome.approved);
    assert!(outcome.cancelled);
    assert_eq!(queue.size(), 0);

    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(0));
    let mut a = req("a");
    a.meta = Some(serde_json::from_value(json!({"tunnelId": "t1"})).unwrap());
    let mut b = req("b");
    b.meta = Some(serde_json::from_value(json!({"tunnelId": "t2"})).unwrap());
    let a = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(a).await })
    };
    let b = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(b).await })
    };
    wait_pending(&queue, 2).await;
    let cancelled = queue.cancel_where(
        |entry| entry.meta.get("tunnelId") == Some(&json!("t1")),
        Some("stopped".into()),
    );
    assert_eq!(cancelled, 1);
    let a = a.await.unwrap();
    assert!(!a.approved);
    assert_eq!(a.reason.as_deref(), Some("stopped"));
    assert_eq!(queue.size(), 1);
    let id = queue.pending()[0].request_id.clone();
    queue.reject(&id, None);
    let _ = b.await.unwrap();
}

#[tokio::test]
async fn grants_are_reused_and_expire() {
    let now = Arc::new(AtomicI64::new(1000));
    let clock_now = now.clone();
    let queue = Arc::new(
        ApprovalQueue::new()
            .with_timeout_ms(0)
            .with_clock(Arc::new(move || clock_now.load(Ordering::SeqCst))),
    );
    let mut r = req("ask-x");
    r.grant_key = Some("t 1.2.3.4".into());
    r.grant_ttl_ms = Some(50);
    let pending = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(r).await })
    };
    wait_pending(&queue, 1).await;
    let id = queue.pending()[0].request_id.clone();
    assert!(queue.approve(&id, true));
    assert!(pending.await.unwrap().approved);
    assert_eq!(queue.grants_count(), 1);

    let mut r = req("ask-x");
    r.grant_key = Some("t 1.2.3.4".into());
    r.grant_ttl_ms = Some(50);
    let granted = queue.request(r).await;
    assert!(granted.approved);
    assert!(granted.granted);
    assert_eq!(queue.size(), 0);

    now.store(1051, Ordering::SeqCst);
    let mut r = req("ask-x");
    r.grant_key = Some("t 1.2.3.4".into());
    r.grant_ttl_ms = Some(50);
    let expired = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(r).await })
    };
    wait_pending(&queue, 1).await;
    let id = queue.pending()[0].request_id.clone();
    queue.reject(&id, None);
    assert!(!expired.await.unwrap().approved);
}

#[tokio::test]
async fn clear_grants_only_matching_prefix() {
    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(0));
    for key in ["t1 ip", "t2 ip"] {
        let mut r = req("ask");
        r.grant_key = Some(key.into());
        r.grant_ttl_ms = Some(1000);
        let pending = {
            let q = queue.clone();
            tokio::spawn(async move { q.request(r).await })
        };
        wait_pending(&queue, 1).await;
        let id = queue.pending()[0].request_id.clone();
        queue.approve(&id, true);
        assert!(pending.await.unwrap().approved);
    }
    assert_eq!(queue.grants_count(), 2);
    assert_eq!(queue.clear_grants("t1 "), 1);
    assert_eq!(queue.grants_count(), 1);
}

#[tokio::test]
async fn timeout_denies_fail_closed() {
    pause();
    let queue = Arc::new(ApprovalQueue::new().with_timeout_ms(50));
    let pending = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(req("ask-x")).await })
    };
    wait_pending(&queue, 1).await;
    assert_eq!(queue.size(), 1);
    advance(Duration::from_millis(50)).await;
    let outcome = pending.await.unwrap();
    assert!(!outcome.approved);
    assert!(outcome.reason.unwrap().contains("timed out"));
    assert_eq!(queue.size(), 0);
}

#[tokio::test]
async fn persistent_grant_store_is_used_by_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(POLICY_GRANTS_FILE);
    let now = Arc::new(AtomicI64::new(1_800_000_000_000));
    let clock_now = now.clone();
    let clock = Arc::new(move || clock_now.load(Ordering::SeqCst));
    let store = Arc::new(std::sync::Mutex::new(GrantStore::with_clock(&file, clock.clone())));
    let queue = Arc::new(
        ApprovalQueue::new()
            .with_timeout_ms(0)
            .with_clock(clock.clone())
            .with_grant_store(store.clone()),
    );
    let mut r = req("ask-tunnel");
    r.grant_scope = Some("tunnel:t1@1.2.3.4".into());
    r.grant_ttl_ms = Some(60_000);
    let pending = {
        let q = queue.clone();
        tokio::spawn(async move { q.request(r).await })
    };
    wait_pending(&queue, 1).await;
    let id = queue.pending()[0].request_id.clone();
    assert!(queue.approve(&id, true));
    assert!(pending.await.unwrap().approved);
    assert_eq!(store.lock().unwrap().grants().len(), 1);

    let mut reloaded = GrantStore::with_clock(&file, clock);
    assert_eq!(reloaded.load().len(), 1);
    let queue2 = Arc::new(
        ApprovalQueue::new()
            .with_timeout_ms(0)
            .with_grant_store(Arc::new(std::sync::Mutex::new(reloaded))),
    );
    let mut r = req("ask-tunnel");
    r.grant_scope = Some("tunnel:t1@1.2.3.4".into());
    r.grant_ttl_ms = Some(60_000);
    let granted = queue2.request(r).await;
    assert!(granted.approved);
    assert!(granted.granted);
    assert_eq!(queue2.size(), 0);
    assert_eq!(queue2.grants_count(), 0);
}
