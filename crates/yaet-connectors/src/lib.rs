pub mod local;
pub mod pool;

pub use local::{LocalPty, PtyError, PtyOptions};
pub use pool::{retryable_error, run_pooled, SshLease, SshPool, SshPoolStats};

pub mod ftp;
pub mod serial;
pub mod smb;
pub mod ssh;
pub mod telnet;
pub mod winrm;

pub use ftp::{FtpConfig, FtpEntry, FtpError, FtpSession};
pub use smb::{split_share_location, SmbConfig, SmbEntry, SmbError, SmbSession};
pub use serial::{list_ports as list_serial_ports, SerialConfig, SerialError, SerialEvent, SerialPortInfo, SerialPty};
pub use telnet::{TelnetConfig, TelnetError, TelnetEvent, TelnetPty};

pub use ssh::{
    build_sudo_command, join_remote_path, shell_quote, ExecOutput, HostKeyProbe, LocalPortForward, RemoteEntry,
    RemoteMetadata, RemotePortForward, SftpClient, SshClient, SshConfig, SshConnection, SshError,
    SshProxyConfig, SshPty, SshPtyCommand, SshPtyEvent, SshPtyOptions, SshStream, Socks5Forward,
    StreamCapture, RemoteForwardApproval, RemoteForwardApprover, TrustedHostKey,
};
