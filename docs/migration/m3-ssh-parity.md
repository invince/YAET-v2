# M3 — SSH connector parity checklist

Status: complete (2026-12-29).

| Capability | Rust location | GUI wiring | Verification |
|---|---|---|---|
| Connection, host-key verify, `trustOnce`, known_hosts pin | `crates/yaet-connectors/src/ssh.rs` | `ssh_pty_open`, host-key approval modal, known_hosts settings tab | `ssh_integration::unknown_changed_and_pinned_host_keys`, `trust_once_matches_exact_host_key...`; real profile `0 PVE Nuc` shell |
| Proxy (HTTP/SOCKS4/SOCKS5) | `ssh.rs` `connect_proxy_stream` | profile `proxyId` resolved in Rust | `http_and_socks5_proxies_carry_ssh` |
| Jumper / bastion | `ssh.rs` `connect_transport` | profile `jumperProfileId` resolved in Rust | `jumper_reaches_target_through_second_ssh` |
| PTY shell, resize, input, initPath/initCmd | `ssh.rs` `open_pty` | `session.open.terminal.ssh` → `ssh_pty_open`, `pty_write`/`pty_resize` | `exec_pty_and_sftp_round_trip`; live shell |
| Exec / sudo (agent tools) | `yaet-tools/src/remote.rs` | agent tool table | `yaet-tools/tests/remote_integration.rs` |
| SFTP list/stat/read/write/rename/mkdir/chmod/remove | `ssh.rs` `SftpClient` | `file_explorer_*` commands + Tauri file-explorer branch | `exec_pty_and_sftp_round_trip`, `sftp_read_all_copy_recursive_delete_round_trip` |
| SCP/SFTP file explorer UI (read/create/delete/rename/copy/move/upload/download zip) | `src-tauri/src/file_explorer.rs` | `FileSystemApiService` IPC branch for `/api/v1/scp|sftp/...` | `file-system-api.service.spec.ts` (IPC dispatch/download/upload/HTTP fallback) + file-list/file-ops specs + Rust unit tests (`stored_zip_contains_readable_entries`) + manual UI smoke |
| Local forwarding (`-L`) | `ssh.rs` `forward_local` | `tunnels_start` | `local_forward_reaches_remote_sshd_banner` + byte counters test |
| Remote forwarding (`-R`), public-bind approval | `ssh.rs` `forward_remote` + `RemoteForwardApprover` | `tunnels.rs` approval event + `tunnel-approval` dialog | `remote_forward_is_reachable_from_remote_host`, tunnel approval unit test |
| Dynamic SOCKS5 (`-D`) | `ssh.rs` `start_socks5` | `tunnels_start` | `socks5_forward_reaches_sshd_and_local_forward_counts_bytes` |
| Tunnel manager UI + reconnect supervisor | `src-tauri/src/tunnels.rs` | `tunnels.list/start/stop/stop-all`, `tunnels.status-changed` | `tunnel.service.spec.ts` (list/start/stop/stopAll/status push/loaded) + `tunnel-display.spec.ts` + Rust unit test + manual start/stop |
| Connection pool / retry | `yaet-connectors/src/pool.rs` | `ToolContext` pool for agent tools | `pool_reuses_connections_and_executes` |
| Session recording (asciinema v2) | `yaet-session` + `src-tauri/src/lib.rs` | `session.record.start/stop/status`, terminal toolbar button | `session.record` wiring, asciinema unit tests |
| SSH metrics (CPU/mem/disk) | `src-tauri/src/lib.rs` `ssh_metrics` | `session.metrics.ssh` | `yaet-ops` `parse_ssh_metrics_output` unit tests (CPU delta/mem fallback/disk/malformed), missing/non-SSH session errors, `ssh_integration::ssh_metrics_reports_cpu_mem_and_disk` (real sshd), `ssh-metrics.service.spec.ts` (polling/opt-in/in-flight/tab-race/error/opt-in), `bottom-toolbar.component.spec.ts` |
| known_hosts list/add/remove/import | `yaet-core/src/known_hosts.rs` | settings → known hosts; `known-hosts.import` native picker | unit tests + settings tab |

Integration tests: `YAET_IT_SSH_HOST=127.0.0.1 YAET_IT_SSH_PORT=2222 YAET_IT_SSH_USER=tester YAET_IT_SSH_PASSWORD=tester cargo test -p yaet-connectors --test ssh_integration -- --test-threads=1` (11 passed; single-threaded avoids sshd MaxStartups throttling with the parallel tests) and `cargo test -p yaet-tools --test remote_integration`.
