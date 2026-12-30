//! Detached background job lifecycle: spawn, paging, kill, limits (port of
//! v1 `execDetached.spec.js` against real shell commands).

use std::time::Duration;

use serde_json::{json, Value};
use yaet_tools::detached::DetachedJobs;

fn jobs_with(
    max_tracked: usize,
    max_running: usize,
    retention_ms: u64,
) -> (tempfile::TempDir, DetachedJobs) {
    let dir = tempfile::tempdir().unwrap();
    let jobs = DetachedJobs::new(
        max_tracked,
        max_running,
        Duration::from_millis(retention_ms),
        dir.path(),
    );
    (dir, jobs)
}

async fn wait_for_exit(jobs: &DetachedJobs, pid: u32) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let last = jobs.read(&json!({ "pid": pid }), 64 * 1024);
        if last["status"] == "exited" {
            return last;
        }
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for pid {pid}: {last}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn detach_validation() {
    let (_dir, jobs) = jobs_with(200, 50, 60_000);
    let missing = jobs.detach(&json!({}));
    assert_eq!(missing["code"], "COMMAND_REQUIRED");
    let bad_type = jobs.detach(&json!({ "command": 123 }));
    assert_eq!(bad_type["code"], "COMMAND_REQUIRED");

    let tmp = tempfile::tempdir().unwrap();
    let missing_cwd = jobs.detach(&json!({
        "command": "true",
        "cwd": tmp.path().join("nope").to_string_lossy()
    }));
    assert_eq!(missing_cwd["code"], "CWD_NOT_FOUND");
    let file = tmp.path().join("plain-file");
    std::fs::write(&file, "x").unwrap();
    let not_dir = jobs.detach(&json!({
        "command": "true",
        "cwd": file.to_string_lossy()
    }));
    assert_eq!(not_dir["code"], "CWD_NOT_DIRECTORY");

    let env_str = jobs.detach(&json!({ "command": "true", "env": "x" }));
    assert_eq!(env_str["code"], "ENV_INVALID");
    let env_arr = jobs.detach(&json!({ "command": "true", "env": [] }));
    assert_eq!(env_arr["code"], "ENV_INVALID");
}

#[tokio::test]
async fn detach_and_read_capture_streams_env_and_pages() {
    let (_dir, jobs) = jobs_with(200, 50, 60_000);

    let started = jobs.detach(&json!({ "command": "printf hello" }));
    assert_eq!(started["ok"], true, "{started}");
    let pid = started["pid"].as_u64().expect("pid") as u32;
    let done = wait_for_exit(&jobs, pid).await;
    assert_eq!(done["stdout"], "hello");
    assert_eq!(done["exitCode"], 0);
    assert_eq!(done["status"], "exited");

    let err = jobs.detach(&json!({ "command": "printf oops >&2" }));
    let pid_err = err["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&jobs, pid_err).await;
    let err_read = jobs.read(&json!({ "pid": pid_err, "stream": "stderr" }), 64 * 1024);
    assert_eq!(err_read["stderr"], "oops");
    assert_eq!(err_read["stdout"], "");

    let env = jobs.detach(&json!({ "command": "printf \"$FOO\"", "env": { "FOO": "bar" } }));
    let env_pid = env["pid"].as_u64().unwrap() as u32;
    let env_done = wait_for_exit(&jobs, env_pid).await;
    assert_eq!(env_done["stdout"], "bar");

    let paged = jobs.detach(&json!({ "command": "printf 0123456789" }));
    let paged_pid = paged["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&jobs, paged_pid).await;
    let first = jobs.read(&json!({ "pid": paged_pid, "offset": 0, "limitBytes": 4 }), 64 * 1024);
    assert_eq!(first["stdout"], "0123");
    assert_eq!(first["nextOffset"], 4);
    assert_eq!(first["eof"], false);
    assert_eq!(first["truncated"], true);
    assert_eq!(first["totalBytes"], 10);
    let second = jobs.read(
        &json!({ "pid": paged_pid, "offset": first["nextOffset"], "limitBytes": 4 }),
        64 * 1024,
    );
    assert_eq!(second["stdout"], "4567");
    let last = jobs.read(
        &json!({ "pid": paged_pid, "offset": 8, "limitBytes": 4 }),
        64 * 1024,
    );
    assert_eq!(last["stdout"], "89");
    assert_eq!(last["eof"], true);
    assert_eq!(last["truncated"], false);
    let past = jobs.read(&json!({ "pid": paged_pid, "offset": 100 }), 64 * 1024);
    assert_eq!(past["stdout"], "");
    assert_eq!(past["eof"], true);
}

#[tokio::test]
async fn read_validation() {
    let (_dir, jobs) = jobs_with(200, 50, 60_000);
    let no_pid = jobs.read(&json!({}), 64 * 1024);
    assert_eq!(no_pid["code"], "PID_REQUIRED");
    let missing = jobs.read(&json!({ "pid": 999_999 }), 64 * 1024);
    assert_eq!(missing["code"], "PID_NOT_TRACKED");

    let started = jobs.detach(&json!({ "command": "printf x" }));
    let pid = started["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&jobs, pid).await;
    assert_eq!(jobs.read(&json!({ "pid": pid, "stream": "bogus" }), 64 * 1024)["code"], "STREAM_INVALID");
    assert_eq!(jobs.read(&json!({ "pid": pid, "offset": -1 }), 64 * 1024)["code"], "OFFSET_INVALID");
    assert_eq!(jobs.read(&json!({ "pid": pid, "limitBytes": -1 }), 64 * 1024)["code"], "LIMIT_INVALID");
}

#[tokio::test]
async fn kill_validation_and_termination() {
    let (_dir, jobs) = jobs_with(200, 50, 60_000);
    let no_pid = jobs.kill(&json!({})).await;
    assert_eq!(no_pid["code"], "PID_REQUIRED");
    let missing = jobs.kill(&json!({ "pid": 999_999 })).await;
    assert_eq!(missing["code"], "PID_NOT_TRACKED");

    let done = jobs.detach(&json!({ "command": "printf done" }));
    let done_pid = done["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&jobs, done_pid).await;
    let already = jobs.kill(&json!({ "pid": done_pid })).await;
    assert_eq!(already["ok"], true);
    assert_eq!(already["status"], "exited");
    assert_eq!(already["killed"], false);

    let sleeper = jobs.detach(&json!({ "command": "sleep 30" }));
    let sleep_pid = sleeper["pid"].as_u64().unwrap() as u32;
    let killed = jobs.kill(&json!({ "pid": sleep_pid, "timeoutSeconds": 2 })).await;
    assert_eq!(killed["ok"], true, "{killed}");
    assert_eq!(killed["status"], "exited");
    assert_eq!(killed["killed"], true);
}

#[tokio::test]
async fn resource_limits_and_pruning() {
    let (_dir, jobs) = jobs_with(200, 1, 60_000);
    let first = jobs.detach(&json!({ "command": "sleep 30" }));
    assert_eq!(first["ok"], true);
    let first_pid = first["pid"].as_u64().unwrap() as u32;
    let second = jobs.detach(&json!({ "command": "sleep 30" }));
    assert_eq!(second["code"], "TOO_MANY_RUNNING");
    assert_eq!(second["maxRunningJobs"], 1);
    assert_eq!(second["running"], 1);
    jobs.kill(&json!({ "pid": first_pid, "timeoutSeconds": 2 })).await;

    let (_dir0, zero) = jobs_with(200, 0, 60_000);
    let res = zero.detach(&json!({ "command": "true" }));
    assert_eq!(res["code"], "TOO_MANY_RUNNING");
    assert_eq!(res["maxRunningJobs"], 0);

    let (_dir2, prune) = jobs_with(1, 50, 0);
    let p1 = prune.detach(&json!({ "command": "printf a" }));
    let pid1 = p1["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&prune, pid1).await;
    let p2 = prune.detach(&json!({ "command": "printf b" }));
    let pid2 = p2["pid"].as_u64().unwrap() as u32;
    wait_for_exit(&prune, pid2).await;
    // retention 0 + max_tracked 1: first job is evicted by the next detach/prune
    let p3 = prune.detach(&json!({ "command": "printf c" }));
    let pid3 = p3["pid"].as_u64().unwrap() as u32;
    assert_eq!(prune.read(&json!({ "pid": pid1 }), 64 * 1024)["code"], "PID_NOT_TRACKED");
    assert_eq!(prune.read(&json!({ "pid": pid2 }), 64 * 1024)["code"], "PID_NOT_TRACKED");
    let _ = pid3;
}
