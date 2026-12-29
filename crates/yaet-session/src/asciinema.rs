//! asciinema v2 (.cast) recording format.
//!
//! A recording is JSONL: one header object, then `[time, type, data]` events
//! where time is seconds since the start, type is `o` (output), `i` (input) or
//! `r` (resize, data `COLSxROWS`). Output is kept byte-for-byte as the terminal
//! emitted it, so replaying output events reproduces exactly what was seen.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AsciinemaHeader {
    pub version: u32,
    pub width: u32,
    pub height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_time_limit: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AsciinemaEvent {
    pub time: f64,
    pub kind: String,
    pub data: String,
}

impl AsciinemaEvent {
    fn to_json(&self) -> Value {
        json!([self.time, self.kind, self.data])
    }
}

fn round_time(seconds: f64) -> f64 {
    (seconds * 1_000_000.0).round() / 1_000_000.0
}

pub struct AsciinemaRecorder<F: FnMut() -> SystemTime> {
    now: F,
    started_at: SystemTime,
    pub header: AsciinemaHeader,
    pub events: Vec<AsciinemaEvent>,
}

impl<F: FnMut() -> SystemTime> AsciinemaRecorder<F> {
    pub fn new(
        cols: u32,
        rows: u32,
        title: &str,
        env: BTreeMap<String, String>,
        mut now: F,
    ) -> Self {
        let started_at = now();
        let timestamp = started_at
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs() as i64);
        let header = AsciinemaHeader {
            version: 2,
            width: cols,
            height: rows,
            timestamp,
            duration: None,
            idle_time_limit: None,
            command: None,
            title: if title.is_empty() {
                None
            } else {
                Some(title.to_string())
            },
            env: if env.is_empty() { None } else { Some(env) },
        };
        Self {
            now,
            started_at,
            header,
            events: Vec::new(),
        }
    }

    pub fn at_default(
        cols: u32,
        rows: u32,
        title: &str,
    ) -> AsciinemaRecorder<impl FnMut() -> SystemTime> {
        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        AsciinemaRecorder::new(cols, rows, title, env, SystemTime::now)
    }

    pub fn elapsed_at(&mut self, at: Option<SystemTime>) -> f64 {
        let at = at.unwrap_or_else(|| (self.now)());
        let millis = at
            .duration_since(self.started_at)
            .unwrap_or(Duration::ZERO)
            .as_secs_f64();
        round_time(millis)
    }

    pub fn elapsed(&mut self) -> f64 {
        self.elapsed_at(None)
    }

    fn push(&mut self, kind: &str, data: &str, at: Option<SystemTime>) -> bool {
        if data.is_empty() {
            return false;
        }
        let time = self.elapsed_at(at);
        self.events.push(AsciinemaEvent {
            time,
            kind: kind.to_string(),
            data: data.to_string(),
        });
        true
    }

    pub fn output(&mut self, data: &str, at: Option<SystemTime>) -> bool {
        self.push("o", data, at)
    }

    pub fn input(&mut self, data: &str, at: Option<SystemTime>) -> bool {
        self.push("i", data, at)
    }

    pub fn resize(&mut self, cols: u32, rows: u32, at: Option<SystemTime>) -> bool {
        if cols == 0 || rows == 0 {
            return false;
        }
        let time = self.elapsed_at(at);
        self.events.push(AsciinemaEvent {
            time,
            kind: "r".to_string(),
            data: format!("{cols}x{rows}"),
        });
        true
    }

    pub fn header_json(&self) -> String {
        serde_json::to_string(&self.header).unwrap_or_else(|_| "{}".into())
    }

    pub fn serialize(&mut self) -> String {
        let mut out = self.header_json();
        out.push('\n');
        for event in &self.events {
            out.push_str(&serde_json::to_string(&event.to_json()).unwrap_or_default());
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRecording {
    pub header: Value,
    pub events: Vec<AsciinemaEvent>,
    pub skipped: usize,
}

pub fn parse_asciinema(text: &str) -> Result<ParsedRecording, String> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.is_empty() {
        return Err("empty recording".to_string());
    }
    let header: Value =
        serde_json::from_str(lines[0]).map_err(|_| "invalid recording header".to_string())?;
    let version = header.get("version").and_then(Value::as_u64);
    if version != Some(2) {
        return Err(format!(
            "unsupported asciinema version: {}",
            version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "undefined".into())
        ));
    }
    let mut events = Vec::new();
    let mut skipped = 0usize;
    for line in &lines[1..] {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            skipped += 1;
            continue;
        };
        let Some(arr) = value.as_array() else {
            skipped += 1;
            continue;
        };
        if arr.len() < 3 {
            skipped += 1;
            continue;
        }
        let (Some(time), Some(kind)) = (arr[0].as_f64(), arr[1].as_str()) else {
            skipped += 1;
            continue;
        };
        let data = match &arr[2] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        events.push(AsciinemaEvent {
            time,
            kind: kind.to_string(),
            data,
        });
    }
    Ok(ParsedRecording {
        header,
        events,
        skipped,
    })
}

pub fn replay_output(events: &[AsciinemaEvent]) -> String {
    events
        .iter()
        .filter(|event| event.kind == "o")
        .map(|event| event.data.as_str())
        .collect()
}
