//! Session support shared by local and SSH terminals: asciinema v2 recording
//! (pure formatter + file registry) and the SSH connection pool.

pub mod asciinema;
pub mod recorder;

pub use asciinema::{
    parse_asciinema, replay_output, AsciinemaEvent, AsciinemaRecorder, ParsedRecording,
};
pub use recorder::{safe_session_id, SessionRecorderRegistry};
pub use yaet_connectors::{retryable_error, run_pooled, SshLease, SshPool, SshPoolStats};
