//! Local PTY connector (replaces v1's node-pty local terminal).
//!
//! M0 scope: spawn a local shell in a PTY, stream bytes, accept input and
//! resize. Terminal lifecycle/recording/policy wiring arrives in later
//! milestones; this module only owns the OS-level PTY.

use std::env;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use portable_pty::{native_pty_system, Child, ChildKiller, CommandBuilder, MasterPty, PtySize};

#[derive(Debug)]
pub enum PtyError {
    Open(String),
    Spawn(String),
    Reader(String),
    Writer(String),
    Resize(String),
}

impl fmt::Display for PtyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(m) => write!(f, "failed to open PTY: {m}"),
            Self::Spawn(m) => write!(f, "failed to spawn shell: {m}"),
            Self::Reader(m) => write!(f, "failed to clone PTY reader: {m}"),
            Self::Writer(m) => write!(f, "failed to take PTY writer: {m}"),
            Self::Resize(m) => write!(f, "failed to resize PTY: {m}"),
        }
    }
}

impl std::error::Error for PtyError {}

impl From<PtyError> for String {
    fn from(value: PtyError) -> Self {
        value.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct PtyOptions {
    pub exec: Option<String>,
    pub cwd: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub env: Vec<(String, String)>,
}

impl Default for PtyOptions {
    fn default() -> Self {
        Self {
            exec: None,
            cwd: None,
            cols: 80,
            rows: 24,
            env: Vec::new(),
        }
    }
}

pub struct SpawnedPty {
    pub pty: LocalPty,
    pub reader: Box<dyn Read + Send>,
    pub child: Box<dyn Child + Send + Sync>,
}

pub struct LocalPty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    killer: Box<dyn ChildKiller + Send + Sync>,
}

impl LocalPty {
    pub fn spawn(options: &PtyOptions) -> Result<SpawnedPty, PtyError> {
        let pty_system = native_pty_system();
        let size = PtySize {
            rows: options.rows.max(1),
            cols: options.cols.max(1),
            pixel_width: 0,
            pixel_height: 0,
        };
        let pair = pty_system
            .openpty(size)
            .map_err(|e| PtyError::Open(e.to_string()))?;

        let (program, args) = resolve_shell(options.exec.as_deref());
        let mut cmd = CommandBuilder::new(&program);
        for arg in &args {
            cmd.arg(arg);
        }
        // Start from the host environment so PATH/HOME/auth vars survive.
        for (key, value) in env::vars() {
            cmd.env(key, value);
        }
        cmd.env("TERM", "xterm-256color");
        for (key, value) in &options.env {
            cmd.env(key, value);
        }
        if let Some(cwd) = &options.cwd {
            cmd.cwd(PathBuf::from(cwd));
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Spawn(e.to_string()))?;
        // Keep the slave on the child side only; dropping our copy lets the
        // master observe EOF when the shell exits.
        drop(pair.slave);

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Reader(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Writer(e.to_string()))?;
        let killer = child.clone_killer();

        Ok(SpawnedPty {
            pty: Self {
                master: pair.master,
                writer,
                killer,
            },
            reader,
            child,
        })
    }

    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.writer.write_all(data)?;
        self.writer.flush()
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        self.master
            .resize(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Resize(e.to_string()))
    }

    pub fn kill(&mut self) {
        let _ = self.killer.kill();
    }
}

fn resolve_shell(exec: Option<&str>) -> (String, Vec<String>) {
    if let Some(exec) = exec.map(str::trim).filter(|v| !v.is_empty()) {
        return (exec.to_string(), Vec::new());
    }

    if cfg!(windows) {
        return (
            env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string()),
            Vec::new(),
        );
    }

    if let Ok(shell) = env::var("SHELL") {
        if !shell.trim().is_empty() {
            return (shell, Vec::new());
        }
    }
    ("/bin/bash".to_string(), Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::{Duration, Instant};

    #[test]
    fn spawns_shell_and_round_trips_input() {
        if cfg!(windows) {
            return;
        }
        let options = PtyOptions {
            exec: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        };
        let mut spawned = LocalPty::spawn(&options).expect("spawn pty");
        let mut reader = spawned.reader;
        let mut output = Vec::new();
        let read_thread = std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => output.extend_from_slice(&chunk[..n]),
                }
                if output.len() > 64 * 1024 {
                    break;
                }
            }
            output
        });

        std::thread::sleep(Duration::from_millis(100));
        spawned
            .pty
            .write(b"printf 'yaet-pty-ok\\n'; exit 0\n")
            .expect("write input");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut exit_code = None;
        while Instant::now() < deadline {
            if let Some(status) = spawned.child.try_wait().expect("try_wait") {
                exit_code = Some(status.exit_code());
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(exit_code, Some(0));

        let bytes = join_with_timeout(read_thread, Duration::from_secs(5));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("yaet-pty-ok"), "unexpected output: {text:?}");
    }

    fn join_with_timeout<T>(handle: std::thread::JoinHandle<T>, timeout: Duration) -> T {
        let deadline = Instant::now() + timeout;
        while !handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        handle.join().expect("reader thread")
    }

    #[test]
    fn resize_updates_pty_size() {
        if cfg!(windows) {
            return;
        }
        let options = PtyOptions {
            exec: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        };
        let mut spawned = LocalPty::spawn(&options).expect("spawn pty");
        spawned.pty.resize(120, 40).expect("resize");
        let size = spawned.pty.master.get_size().expect("get size");
        assert_eq!(size.cols, 120);
        assert_eq!(size.rows, 40);
        spawned.pty.kill();
    }
}
