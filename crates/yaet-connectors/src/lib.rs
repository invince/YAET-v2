pub mod local;
pub mod pool;

pub use local::{LocalPty, PtyError, PtyOptions};
pub use pool::{retryable_error, run_pooled, SshLease, SshPool, SshPoolStats};

pub mod ssh;
pub mod telnet;

pub use telnet::{TelnetConfig, TelnetError, TelnetEvent, TelnetPty};

pub use ssh::{
    build_sudo_command, join_remote_path, shell_quote, ExecOutput, HostKeyProbe, LocalPortForward, RemoteEntry,
    RemoteMetadata, RemotePortForward, SftpClient, SshClient, SshConfig, SshConnection, SshError,
    SshProxyConfig, SshPty, SshPtyCommand, SshPtyEvent, SshPtyOptions, SshStream, Socks5Forward,
    StreamCapture, RemoteForwardApproval, RemoteForwardApprover, TrustedHostKey,
};
