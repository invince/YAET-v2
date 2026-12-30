//! Background process lifecycle for `exec_detach` / `exec_read(pid)` / `exec_kill`.
//!
//! Mirrors v1 `runtime/exec/execDetached.js`: children run in their own process
//! group with stdout/stderr captured to temp files, tracked by pid, paged by
//! byte offset, and limited by running/tracked counts and retention.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const MAX_TRACKED_JOBS: usize = 200;
const MAX_RUNNING_JOBS: usize = 50;
const DEFAULT_RETENTION_MS: u64 = 60 * 60 * 1000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn env_positive_u64(name: &str, fallback: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.floor() as u64)
        .unwrap_or(fallback)
}

fn shell_command(command: &str) -> tokio::process::Command {
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("cmd.exe");
        cmd.arg("/C").arg(command);
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg(command);
        cmd
    }
}

struct Job {
    pid: u32,
    command: String,
    cwd: String,
    child: Option<tokio::process::Child>,
    output_dir: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    started_at: u64,
    ended_at: Option<u64>,
    finished_at: u64,
    finished: bool,
    kill_requested: bool,
    spawn_error: Option<String>,
    exit_code: Option<i32>,
    signal: Option<String>,
    last_signal: Option<String>,
    killed_via: Option<String>,
}

impl Job {
    fn status(&self) -> &'static str {
        if self.spawn_error.is_some() {
            "failed"
        } else if self.finished {
            "exited"
        } else if self.kill_requested {
            "killing"
        } else {
            "running"
        }
    }

    fn public_fields(&self) -> Value {
        json!({
            "pid": self.pid,
            "command": self.command,
            "cwd": self.cwd,
            "status": self.status(),
            "exitCode": if self.finished { json!(self.exit_code) } else { Value::Null },
            "signal": if self.finished { json!(self.signal) } else { Value::Null },
            "startedAt": self.started_at,
            "endedAt": self.ended_at,
            "stdoutPath": self.stdout_path.to_string_lossy(),
            "stderrPath": self.stderr_path.to_string_lossy(),
        })
    }
}

#[cfg(unix)]
fn finish_status(job: &mut Job, status: std::process::ExitStatus) {
    use std::os::unix::process::ExitStatusExt;
    job.exit_code = status.code();
    job.signal = status.signal().map(signal_name);
}

#[cfg(not(unix))]
fn finish_status(job: &mut Job, status: std::process::ExitStatus) {
    job.exit_code = status.code();
    if job.exit_code.is_none() {
        job.signal = Some("SIGKILL".to_string());
    }
}

#[cfg(unix)]
fn signal_name(sig: i32) -> String {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        13 => "SIGPIPE",
        15 => "SIGTERM",
        _ => return format!("SIG{sig}"),
    }
    .to_string()
}

fn refresh_job(job: &mut Job) {
    if job.finished {
        return;
    }
    if let Some(child) = job.child.as_mut() {
        match child.try_wait() {
            Ok(Some(status)) => {
                finish_status(job, status);
                job.finished = true;
                job.finished_at = now_ms();
                job.ended_at = Some(job.finished_at);
            }
            Ok(None) => {}
            Err(err) => {
                job.spawn_error.get_or_insert_with(|| err.to_string());
            }
        }
    }
}

fn fail(code: &str, error: impl Into<String>, hint: Option<&str>) -> Value {
    let mut value = json!({
        "ok": false,
        "exitCode": Value::Null,
        "stdout": "",
        "stderr": "",
        "truncated": false,
        "totalBytes": 0,
        "code": code,
        "error": error.into(),
    });
    if let Some(hint) = hint {
        value["hint"] = json!(hint);
    }
    value
}

fn success(exit_code: Option<i32>) -> Value {
    json!({
        "ok": true,
        "exitCode": exit_code,
        "stdout": "",
        "stderr": "",
        "truncated": false,
        "totalBytes": 0,
    })
}

fn normalize_pid(value: Option<&Value>) -> Option<u32> {
    match value? {
        Value::Number(n) => {
            let v = n.as_f64()?;
            if !v.is_finite() || v <= 0.0 || v.fract() != 0.0 || v > u32::MAX as f64 {
                return None;
            }
            Some(v as u32)
        }
        Value::String(s) => {
            let n: u32 = s.trim().parse().ok()?;
            (n > 0).then_some(n)
        }
        _ => None,
    }
}

fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn decode_chunk(buffer: &[u8], has_more: bool) -> String {
    let mut text = String::from_utf8_lossy(buffer).into_owned();
    if has_more && text.ends_with('\u{FFFD}') {
        text.pop();
    }
    text
}

fn read_stream(job: &Job, stream: &str, offset: u64, limit: u64) -> std::io::Result<(String, u64, u64, bool, u64)> {
    let path = if stream == "stderr" { &job.stderr_path } else { &job.stdout_path };
    let total = file_size(path);
    let position = offset.min(total);
    if position >= total {
        return Ok((String::new(), position, position, true, total));
    }
    let read_len = limit.min(total - position);
    if read_len == 0 {
        return Ok((String::new(), position, position, false, total));
    }
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(position))?;
    let mut buffer = vec![0u8; read_len as usize];
    let mut filled = 0usize;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    buffer.truncate(filled);
    let next = position + filled as u64;
    let has_more = next < total;
    let text = decode_chunk(&buffer, has_more);
    Ok((text, position, next, !has_more, total))
}

fn parse_non_negative_u64(value: Option<&Value>, default: u64) -> Result<u64, ()> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => {
            let v = n.as_f64().ok_or(())?;
            if !v.is_finite() || v < 0.0 || v.fract() != 0.0 {
                return Err(());
            }
            Ok(v as u64)
        }
        _ => Err(()),
    }
}

#[cfg(unix)]
fn signal_job(job: &mut Job, sig: i32) -> Result<bool, String> {
    let pid = job.pid as i32;
    let rc = unsafe { libc::kill(-pid, sig) };
    if rc == 0 {
        job.killed_via = Some("process-group".to_string());
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(err.to_string())
}

#[cfg(not(unix))]
fn signal_job(job: &mut Job, _sig: i32) -> Result<bool, String> {
    if let Some(child) = job.child.as_mut() {
        return match child.start_kill() {
            Ok(()) => {
                job.killed_via = Some("child".to_string());
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.to_string()),
        };
    }
    Ok(false)
}

pub struct DetachedJobs {
    jobs: Mutex<HashMap<u32, Job>>,
    max_tracked: usize,
    max_running: usize,
    retention: Duration,
    base_dir: PathBuf,
}

impl DetachedJobs {
    pub fn new(
        max_tracked: usize,
        max_running: usize,
        retention: Duration,
        base_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            jobs: Mutex::new(HashMap::new()),
            max_tracked,
            max_running,
            retention,
            base_dir: base_dir.into(),
        }
    }

    pub fn from_env() -> Self {
        let max_running = env_positive_u64("YAET_MCP_EXEC_MAX_RUNNING", MAX_RUNNING_JOBS as u64)
            .max(1) as usize;
        Self::new(
            MAX_TRACKED_JOBS,
            max_running,
            Duration::from_millis(DEFAULT_RETENTION_MS),
            std::env::temp_dir().join("yaet-v2-detached"),
        )
    }

    fn prune_locked(&self, jobs: &mut HashMap<u32, Job>) -> usize {
        let mut removed = 0usize;
        let now = now_ms();
        for job in jobs.values_mut() {
            refresh_job(job);
        }
        let expired: Vec<u32> = jobs
            .iter()
            .filter(|(_, job)| {
                if !job.finished {
                    return false;
                }
                let finished = job.finished_at.max(job.started_at);
                let age = Duration::from_millis(now.saturating_sub(finished));
                age >= self.retention
            })
            .map(|(pid, _)| *pid)
            .collect();
        for pid in expired {
            if let Some(job) = jobs.remove(&pid) {
                let _ = std::fs::remove_dir_all(&job.output_dir);
                removed += 1;
            }
        }
        while jobs.len() > self.max_tracked {
            let oldest = jobs
                .iter()
                .filter(|(_, job)| job.finished)
                .min_by_key(|(_, job)| job.finished_at.max(job.started_at))
                .map(|(pid, _)| *pid);
            let Some(pid) = oldest else { break };
            if let Some(job) = jobs.remove(&pid) {
                let _ = std::fs::remove_dir_all(&job.output_dir);
                removed += 1;
            }
        }
        removed
    }

    pub fn detach(&self, args: &Value) -> Value {
        let command = match args.get("command").and_then(Value::as_str) {
            Some(cmd) if !cmd.is_empty() => cmd.to_string(),
            _ => return fail("COMMAND_REQUIRED", "Missing command", None),
        };

        let cwd_buf = match args.get("cwd").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let candidate = PathBuf::from(raw);
                let absolute = if candidate.is_absolute() {
                    candidate
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(candidate)
                };
                match std::fs::metadata(&absolute) {
                    Ok(meta) if meta.is_dir() => absolute,
                    Ok(_) => {
                        return fail(
                            "CWD_NOT_DIRECTORY",
                            format!("cwd is not a directory: {}", absolute.display()),
                            None,
                        )
                    }
                    Err(_) => {
                        return fail(
                            "CWD_NOT_FOUND",
                            format!("cwd does not exist: {}", absolute.display()),
                            None,
                        )
                    }
                }
            }
            None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };

        let env_map = match args.get("env") {
            None | Some(Value::Null) => None,
            Some(Value::Object(map)) => Some(map.clone()),
            Some(_) => {
                return fail(
                    "ENV_INVALID",
                    "env must be an object of string values",
                    None,
                )
            }
        };

        let mut jobs = match self.jobs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.prune_locked(&mut jobs);
        let running = jobs.values().filter(|job| !job.finished).count();
        if running >= self.max_running {
            let mut value = fail(
                "TOO_MANY_RUNNING",
                format!(
                    "Too many background jobs are still running (limit {})",
                    self.max_running
                ),
                Some("Wait for a job to exit or stop one with exec_kill, then retry."),
            );
            value["maxRunningJobs"] = json!(self.max_running);
            value["running"] = json!(running);
            return value;
        }

        let seq = now_ms();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let output_dir = self.base_dir.join(format!(
            "job-{}-{seq}-{nanos}",
            std::process::id()
        ));
        if let Err(err) = std::fs::create_dir_all(&output_dir) {
            return fail(
                "SPAWN_FAILED",
                err.to_string(),
                Some("Command could not be detached."),
            );
        }
        let stdout_path = output_dir.join("stdout.log");
        let stderr_path = output_dir.join("stderr.log");
        let stdout_file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&stdout_path)
        {
            Ok(file) => file,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&output_dir);
                return fail("SPAWN_FAILED", err.to_string(), Some("Command could not be detached."));
            }
        };
        let stderr_file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&stderr_path)
        {
            Ok(file) => file,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&output_dir);
                return fail("SPAWN_FAILED", err.to_string(), Some("Command could not be detached."));
            }
        };

        let mut cmd = shell_command(&command);
        cmd.current_dir(&cwd_buf)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file))
            .kill_on_drop(true);
        if let Some(map) = env_map {
            for (key, value) in map {
                match value {
                    Value::Null => {
                        cmd.env_remove(key);
                    }
                    other => {
                        let text = match other {
                            Value::String(s) => s,
                            other => other.to_string(),
                        };
                        cmd.env(key, text);
                    }
                }
            }
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&output_dir);
                return fail(
                    "SPAWN_FAILED",
                    err.to_string(),
                    Some("Command could not be detached."),
                );
            }
        };
        let Some(pid) = child.id() else {
            let _ = std::fs::remove_dir_all(&output_dir);
            return fail(
                "SPAWN_FAILED",
                "spawned process had no pid",
                Some("Command could not be detached."),
            );
        };
        let job = Job {
            pid,
            command,
            cwd: cwd_buf.to_string_lossy().into_owned(),
            child: Some(child),
            output_dir,
            stdout_path,
            stderr_path,
            started_at: now_ms(),
            ended_at: None,
            finished_at: 0,
            finished: false,
            kill_requested: false,
            spawn_error: None,
            exit_code: None,
            signal: None,
            last_signal: None,
            killed_via: None,
        };
        let mut result = success(None);
        if let Some(obj) = result.as_object_mut() {
            if let Some(fields) = job.public_fields().as_object() {
                for (k, v) in fields {
                    obj.insert(k.clone(), v.clone());
                }
            }
            obj.insert(
                "hint".into(),
                json!("Use exec_read({pid}) to stream output and exec_kill({pid}) to stop it. Only pids returned by this server can be killed."),
            );
        }
        jobs.insert(pid, job);
        result
    }

    pub fn read(&self, args: &Value, cap: usize) -> Value {
        let Some(pid) = normalize_pid(args.get("pid")) else {
            return fail("PID_REQUIRED", "pid is required", None);
        };
        let stream_raw = args
            .get("stream")
            .and_then(Value::as_str)
            .unwrap_or("stdout")
            .to_ascii_lowercase();
        let stream = if stream_raw == "stdout" || stream_raw == "stderr" {
            stream_raw
        } else {
            let mut value = fail(
                "STREAM_INVALID",
                "stream must be stdout or stderr",
                None,
            );
            value["pid"] = json!(pid);
            value["allowed"] = json!(["stdout", "stderr"]);
            return value;
        };
        let offset = match parse_non_negative_u64(args.get("offset"), 0) {
            Ok(v) => v,
            Err(()) => {
                let mut value = fail(
                    "OFFSET_INVALID",
                    "offset must be a non-negative integer",
                    None,
                );
                value["pid"] = json!(pid);
                return value;
            }
        };
        let requested_limit = match parse_non_negative_u64(args.get("limitBytes"), cap as u64) {
            Ok(v) => v,
            Err(()) => {
                let mut value = fail(
                    "LIMIT_INVALID",
                    "limitBytes must be a non-negative integer",
                    None,
                );
                value["pid"] = json!(pid);
                return value;
            }
        };
        let limit = requested_limit.min(cap as u64);

        let mut jobs = match self.jobs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(job) = jobs.get_mut(&pid) else {
            let mut value = fail(
                "PID_NOT_TRACKED",
                format!("pid {pid} was not spawned by this server"),
                Some("exec_read can only read processes started by exec_detach."),
            );
            value["pid"] = json!(pid);
            return value;
        };
        refresh_job(job);
        let read = match read_stream(job, &stream, offset, limit) {
            Ok(read) => read,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                (String::new(), offset, offset, true, 0u64)
            }
            Err(err) => {
                let mut value = fail("READ_FAILED", err.to_string(), None);
                value["pid"] = json!(pid);
                return value;
            }
        };
        let (content, position, next, eof, total) = read;
        let mut result = success(if job.finished { job.exit_code } else { None });
        if let Some(obj) = result.as_object_mut() {
            obj.insert("pid".into(), json!(pid));
            obj.insert("status".into(), json!(job.status()));
            obj.insert("stream".into(), json!(stream));
            obj.insert("offset".into(), json!(position));
            obj.insert("nextOffset".into(), json!(next));
            obj.insert("eof".into(), json!(eof));
            obj.insert("truncated".into(), json!(!eof));
            obj.insert("totalBytes".into(), json!(total));
            obj.insert("stdoutBytes".into(), json!(file_size(&job.stdout_path)));
            obj.insert("stderrBytes".into(), json!(file_size(&job.stderr_path)));
            obj.insert(
                "exitCode".into(),
                json!(if job.finished { job.exit_code } else { None }),
            );
            if stream == "stderr" {
                obj.insert("stderr".into(), json!(content));
            } else {
                obj.insert("stdout".into(), json!(content));
            }
            if !eof {
                obj.insert(
                    "hint".into(),
                    json!(format!(
                        "Continue with exec_read({{pid:{pid}, stream:\"{stream}\", offset:{next}}})."
                    )),
                );
            }
        }
        result
    }

    pub async fn kill(&self, args: &Value) -> Value {
        let Some(pid) = normalize_pid(args.get("pid")) else {
            return fail("PID_REQUIRED", "pid is required", None);
        };
        let timeout_ms = args
            .get("timeoutSeconds")
            .and_then(Value::as_f64)
            .and_then(|v| if v.is_finite() { Some(v) } else { None })
            .map(|v| (v.max(0.0) * 1000.0).floor() as u64)
            .unwrap_or(3000);

        let (already_finished, exit_code, signal) = {
            let mut jobs = match self.jobs.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(job) = jobs.get_mut(&pid) else {
                let mut value = fail(
                    "PID_NOT_TRACKED",
                    format!("pid {pid} was not spawned by this server"),
                    Some("exec_kill only accepts pids returned by exec_detach."),
                );
                value["pid"] = json!(pid);
                return value;
            };
            refresh_job(job);
            if job.finished {
                (true, job.exit_code, job.signal.clone())
            } else {
                job.kill_requested = true;
                (false, job.exit_code, job.signal.clone())
            }
        };
        if already_finished {
            let mut value = success(exit_code);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("pid".into(), json!(pid));
                obj.insert("status".into(), json!("exited"));
                obj.insert("exitCode".into(), json!(exit_code));
                obj.insert("signal".into(), json!(signal));
                obj.insert("killed".into(), json!(false));
                obj.insert("hint".into(), json!("Process already exited."));
            }
            return value;
        }

        let sent = {
            let mut jobs = match self.jobs.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(job) = jobs.get_mut(&pid) else {
                return fail("PID_NOT_TRACKED", format!("pid {pid} was not spawned by this server"), None);
            };
            let sent = match signal_job(job, 15) {
                Ok(sent) => sent,
                Err(err) => {
                    let mut value = fail("KILL_FAILED", err, None);
                    value["pid"] = json!(pid);
                    return value;
                }
            };
            if sent {
                job.last_signal = Some("SIGTERM".to_string());
            }
            sent
        };
        if !sent {
            let (status, exit_code, signal) = {
                let mut jobs = match self.jobs.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                match jobs.get_mut(&pid) {
                    Some(job) => {
                        refresh_job(job);
                        (job.status().to_string(), job.exit_code, job.signal.clone())
                    }
                    None => return fail("PID_NOT_TRACKED", format!("pid {pid} was not spawned by this server"), None),
                }
            };
            let mut value = success(exit_code);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("pid".into(), json!(pid));
                obj.insert("status".into(), json!(status));
                obj.insert("exitCode".into(), json!(exit_code));
                obj.insert("signal".into(), json!(signal.unwrap_or_else(|| "SIGTERM".into())));
                obj.insert("killed".into(), json!(true));
                obj.insert("hint".into(), json!("Process was already gone."));
            }
            return value;
        }

        let mut exited = self.wait_for_exit(pid, timeout_ms).await;
        let mut used_signal = "SIGTERM";
        if !exited {
            used_signal = "SIGKILL";
            let sent_kill = {
                let mut jobs = match self.jobs.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                match jobs.get_mut(&pid) {
                    Some(job) => match signal_job(job, 9) {
                        Ok(sent) => {
                            if sent {
                                job.last_signal = Some("SIGKILL".to_string());
                            }
                            sent
                        }
                        Err(err) => {
                            let mut value = fail("KILL_FAILED", err, None);
                            value["pid"] = json!(pid);
                            return value;
                        }
                    },
                    None => return fail("PID_NOT_TRACKED", format!("pid {pid} was not spawned by this server"), None),
                }
            };
            if sent_kill {
                let wait = timeout_ms.clamp(200, 1000);
                exited = self.wait_for_exit(pid, wait).await;
            } else {
                exited = true;
            }
        }

        let (status, exit_code, killed_via) = {
            let mut jobs = match self.jobs.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            match jobs.get_mut(&pid) {
                Some(job) => {
                    refresh_job(job);
                    (
                        job.status().to_string(),
                        job.exit_code,
                        job.killed_via.clone(),
                    )
                }
                None => return fail("PID_NOT_TRACKED", format!("pid {pid} was not spawned by this server"), None),
            }
        };
        let mut value = success(exit_code);
        if let Some(obj) = value.as_object_mut() {
            obj.insert("pid".into(), json!(pid));
            obj.insert("status".into(), json!(status));
            obj.insert("exitCode".into(), json!(exit_code));
            obj.insert("signal".into(), json!(used_signal));
            obj.insert("killedVia".into(), json!(killed_via));
            obj.insert("killed".into(), json!(exited && status == "exited"));
            obj.insert(
                "hint".into(),
                json!(if exited && status == "exited" {
                    format!("Process exited after {used_signal}.")
                } else {
                    format!("Process received {used_signal} but has not exited yet. Use exec_read({{pid:{pid}}}) to poll status.")
                }),
            );
        }
        value
    }

    async fn wait_for_exit(&self, pid: u32, timeout_ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            {
                let mut jobs = match self.jobs.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if let Some(job) = jobs.get_mut(&pid) {
                    refresh_job(job);
                    if job.finished {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

static GLOBAL_JOBS: LazyLock<DetachedJobs> = LazyLock::new(DetachedJobs::from_env);

pub fn global() -> &'static DetachedJobs {
    &GLOBAL_JOBS
}
