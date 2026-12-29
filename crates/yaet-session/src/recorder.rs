//! Live terminal recording registry. One asciinema v2 `.cast` per session
//! under `<config_dir>/recordings/`; every event is appended straight to the
//! file so a crash loses at most the last chunk.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::asciinema::AsciinemaEvent;

pub fn safe_session_id(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if cleaned.is_empty() {
        "session".to_string()
    } else {
        cleaned
    }
}

fn utc_stamp(now: SystemTime) -> String {
    let duration = now.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let total_secs = duration.as_secs() as i64;
    let millis = duration.subsec_millis();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}-{minute:02}-{second:02}-{millis:03}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

struct ActiveRecording {
    file: PathBuf,
    handle: File,
    events: Vec<AsciinemaEvent>,
    started: SystemTime,
}

impl ActiveRecording {
    fn elapsed(&self, now: SystemTime) -> f64 {
        let secs = now
            .duration_since(self.started)
            .unwrap_or(Duration::ZERO)
            .as_secs_f64();
        (secs * 1_000_000.0).round() / 1_000_000.0
    }

    fn write_event(&mut self, event: AsciinemaEvent) {
        let line = serde_json::to_string(&serde_json::json!([event.time, event.kind, event.data]))
            .unwrap_or_default();
        let _ = self.handle.write_all(line.as_bytes());
        let _ = self.handle.write_all(b"\n");
        let _ = self.handle.flush();
        self.events.push(event);
    }
}

pub struct SessionRecorderRegistry {
    dir: PathBuf,
    active: Mutex<HashMap<String, ActiveRecording>>,
}

impl SessionRecorderRegistry {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            active: Mutex::new(HashMap::new()),
        }
    }

    pub fn recordings_dir(&self) -> &Path {
        &self.dir
    }

    pub fn is_recording(&self, id: &str) -> bool {
        self.active
            .lock()
            .map(|map| map.contains_key(id))
            .unwrap_or(false)
    }

    pub fn start(&self, id: &str, cols: u32, rows: u32, title: &str) -> Result<PathBuf, String> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| "recorder state poisoned".to_string())?;
        if let Some(existing) = active.get(id) {
            return Ok(existing.file.clone());
        }
        fs::create_dir_all(&self.dir).map_err(|err| err.to_string())?;
        let now = SystemTime::now();
        let safe = safe_session_id(id);
        let mut file = self.dir.join(format!("{safe}-{}.cast", utc_stamp(now)));
        let mut suffix = 0u32;
        let handle = loop {
            match OpenOptions::new().write(true).create_new(true).open(&file) {
                Ok(handle) => break handle,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    suffix += 1;
                    file = self
                        .dir
                        .join(format!("{safe}-{}-{suffix}.cast", utc_stamp(now)));
                }
                Err(err) => return Err(err.to_string()),
            }
        };
        let timestamp = now
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64);
        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        let header = serde_json::json!({
            "version": 2,
            "width": cols.max(1),
            "height": rows.max(1),
            "timestamp": timestamp,
            "env": env,
            "title": title,
        });
        let mut header = header;
        if title.is_empty() {
            if let Some(obj) = header.as_object_mut() {
                obj.remove("title");
            }
        }
        let mut handle = handle;
        writeln!(handle, "{}", header).map_err(|err| err.to_string())?;
        let _ = handle.flush();
        active.insert(
            id.to_string(),
            ActiveRecording {
                file: file.clone(),
                handle,
                events: Vec::new(),
                started: now,
            },
        );
        Ok(file)
    }

    fn emit(&self, id: &str, kind: &str, data: &str) {
        if data.is_empty() {
            return;
        }
        let Ok(mut active) = self.active.lock() else {
            return;
        };
        let Some(entry) = active.get_mut(id) else {
            return;
        };
        let time = entry.elapsed(SystemTime::now());
        entry.write_event(AsciinemaEvent {
            time,
            kind: kind.to_string(),
            data: data.to_string(),
        });
    }

    pub fn output(&self, id: &str, data: &str) {
        self.emit(id, "o", data);
    }

    pub fn input(&self, id: &str, data: &str) {
        self.emit(id, "i", data);
    }

    pub fn resize(&self, id: &str, cols: u32, rows: u32) {
        if cols == 0 || rows == 0 {
            return;
        }
        self.emit(id, "r", &format!("{cols}x{rows}"));
    }

    pub fn stop(&self, id: &str) -> Option<PathBuf> {
        let mut active = self.active.lock().ok()?;
        active.remove(id).map(|entry| entry.file)
    }

    pub fn stop_all(&self) {
        if let Ok(mut active) = self.active.lock() {
            active.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_id_sanitizes_and_defaults() {
        assert_eq!(safe_session_id("a/b c"), "a_b_c");
        assert_eq!(safe_session_id(""), "session");
        assert_eq!(safe_session_id(&"x".repeat(100)).len(), 80);
    }

    #[test]
    fn records_events_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        let registry = SessionRecorderRegistry::new(dir.path().join("recordings"));
        let file = registry.start("sess/1", 120, 40, "web1").unwrap();
        assert!(registry.is_recording("sess/1"));
        registry.output("sess/1", "$ ls\r\n");
        registry.input("sess/1", "ls\r");
        registry.resize("sess/1", 100, 30);
        let same = registry.start("sess/1", 80, 24, "").unwrap();
        assert_eq!(same, file);
        let stopped = registry.stop("sess/1").unwrap();
        assert_eq!(stopped, file);
        assert!(!registry.is_recording("sess/1"));
        let text = std::fs::read_to_string(&file).unwrap();
        let parsed = crate::parse_asciinema(&text).unwrap();
        assert_eq!(parsed.header["version"], 2);
        assert_eq!(parsed.header["width"], 120);
        assert_eq!(parsed.header["title"], "web1");
        assert_eq!(parsed.events.len(), 3);
        assert_eq!(parsed.events[0].kind, "o");
        assert_eq!(parsed.events[1].kind, "i");
        assert_eq!(parsed.events[2].data, "100x30");
    }

    #[test]
    fn unique_files_for_same_id_after_stop() {
        let dir = tempfile::tempdir().unwrap();
        let registry = SessionRecorderRegistry::new(dir.path().join("recordings"));
        let first = registry.start("s", 80, 24, "").unwrap();
        registry.stop("s");
        let second = registry.start("s", 80, 24, "").unwrap();
        assert_ne!(first, second);
    }
}
