use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use serde_json::json;
use yaet_policy::*;

#[test]
fn scope_matches_structured_and_path_scopes() {
    assert!(scope_matches(
        "profile:p1#exec",
        &json!({"profileId": "p1", "verb": "exec"})
    ));
    assert!(!scope_matches(
        "profile:p1#exec",
        &json!({"profileId": "p2", "verb": "exec"})
    ));
    assert!(scope_matches(
        "session:s1#session.send",
        &json!({"sessionId": "s1", "verb": "session.send"})
    ));
    assert!(scope_matches(
        "tunnel:t1@1.2.3.4",
        &json!({"tunnelId": "t1", "srcIP": "1.2.3.4"})
    ));
    assert!(!scope_matches(
        "tunnel:t1@1.2.3.4",
        &json!({"tunnelId": "t1", "srcIP": "5.6.7.8"})
    ));
    assert!(scope_matches(
        "path:/tmp/**",
        &json!({"path": "/tmp/a/b.txt"})
    ));
    assert!(scope_matches(
        "path:/tmp/*.txt",
        &json!({"path": "/tmp/a.txt"})
    ));
    assert!(!scope_matches(
        "path:/tmp/*.txt",
        &json!({"path": "/tmp/sub/a.txt"})
    ));
}

#[test]
fn grant_store_persists_reloads_expires_ttl_zero_revoke_corrupt_and_schema() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(POLICY_GRANTS_FILE);
    let now = Arc::new(AtomicI64::new(1_800_000_000_000));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };

    let mut store = GrantStore::with_clock(&file, clock.clone());
    let grant = store
        .issue(
            "tunnel:t1@1.2.3.4",
            Some("ask-tunnel"),
            Some(60_000),
            Some("user"),
            Some("req_1"),
        )
        .expect("grant issued");
    assert_eq!(store.find(&json!({"tunnelId": "t1", "srcIP": "1.2.3.4"})).unwrap().id, grant.id);

    let mut reloaded = GrantStore::with_clock(&file, clock.clone());
    assert_eq!(reloaded.load().len(), 1);
    let found = reloaded
        .find(&json!({"tunnelId": "t1", "srcIP": "1.2.3.4"}))
        .expect("grant reloads");
    assert_eq!(found.policy_id, "ask-tunnel");
    assert_eq!(found.request_id.as_deref(), Some("req_1"));
    assert_eq!(
        reloaded.find(&json!({"tunnelId": "t1", "srcIP": "5.6.7.8"})),
        None
    );

    now.fetch_add(60_001, Ordering::SeqCst);
    assert_eq!(
        reloaded.find(&json!({"tunnelId": "t1", "srcIP": "1.2.3.4"})),
        None
    );
    let mut pruned = GrantStore::with_clock(&file, clock.clone());
    assert!(pruned.load().is_empty());
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(on_disk["grants"], json!([]));

    // ttl 0 creates no grant and no file
    let zero_file = dir.path().join("zero.grants.json");
    let mut zero = GrantStore::with_clock(&zero_file, clock.clone());
    assert_eq!(zero.issue("tunnel:t1@1.2.3.4", None, Some(0), None, None), None);
    assert!(zero.list().is_empty());
    assert!(!zero_file.exists());

    // revoke updates memory and file immediately
    let revoke_file = dir.path().join("revoke.grants.json");
    let mut revoke = GrantStore::with_clock(&revoke_file, clock.clone());
    let grant = revoke
        .issue("tunnel:t1@1.2.3.4", None, Some(60_000), None, None)
        .unwrap();
    assert_eq!(revoke.list().len(), 1);
    assert!(revoke.revoke(&grant.id));
    assert!(!revoke.revoke(&grant.id));
    assert!(revoke.list().is_empty());
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&revoke_file).unwrap()).unwrap();
    assert_eq!(on_disk["grants"], json!([]));

    // corrupt file is ignored
    let corrupt_file = dir.path().join("corrupt.grants.json");
    std::fs::write(&corrupt_file, "{not json").unwrap();
    let mut corrupt = GrantStore::with_clock(&corrupt_file, clock.clone());
    assert!(corrupt.load().is_empty());

    // a newer schema version is ignored wholesale
    let newer_file = dir.path().join("newer.grants.json");
    std::fs::write(
        &newer_file,
        serde_json::to_string(&json!({
            "schemaVersion": 99,
            "grants": [{
                "id": "g",
                "scope": "tunnel:t1@x",
                "expiresAt": "2099-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut newer = GrantStore::with_clock(&newer_file, clock);
    assert!(newer.load().is_empty());
    assert_eq!(newer.pending_len(), 0);
}
