# M6 状态（2026-12-30）

> 对应计划 `tauri-v2-rewrite-plan.md` 的 M6 与 D6 例外记录。

## 当前实现

| 项 | 位置 | 说明 |
|---|---|---|
| VNC 代理 | `src-tauri/src/vnc.rs` | 本地随机端口 WebSocket ↔ VNC TCP 转发；无协议解码 |
| VNC 前端 | `front/plugins/vnc-remote-desktop` | noVNC 1.6.0（`@novnc/novnc`，带 v1 patch），canvas 渲染、缩放、剪贴板、键鼠 |
| RDP 代理 | `src-tauri/src/rdp.rs` | RDCleanPath 代理；rustls TLS 1.2 + TOFU 证书指纹（`rdp_known_hosts.json`） |
| RDP 前端 | `front/plugins/rdp-remote-desktop` | `ironrdp-wasm` 解码渲染、剪贴板、键鼠、resize；`SCANCODE_MAP` 覆盖常用键 |
| Tauri 命令 | `vnc_open/close`、`rdp_open/close` | 已接入 IPC 审计（`caller: ipc`，`session.open.rd.vnc/rdp`） |

## 已知缺口

- VNC/RDP 没有 Docker 集成测试（`integration/tests` 无对应文件，compose 无 vnc/rdp 服务）。
- 只有 `rdp.rs` 内 3 个 DER/RDCleanPath 协议单元测试，VNC 无自动化测试。
- 没有 VNC 编码覆盖清单与延迟/CPU/内存测量数据；D6 退路例外已写入计划，但阈值判断尚未进行。
- 与 D6 目标态的差异：Rust 后端不做解码，前端仍负责解码与渲染。

## 下一步验证清单

1. Docker 起 `tigervnc`/`x11vnc` 与 `xrdp`，补 `vnc_integration.rs` / `rdp_integration.rs`（WS 握手、RFB 版本/认证转发、TCP 失败返回 RDCleanPath error、TOFU pin、关闭释放端口）。
2. 建基准：连接耗时、首帧时间、输入往返延迟、5 分钟内存增量、CPU 占用；记录 VNC 服务器启用的编码类型。
3. 依据基准结果决定：保留前端解码退路（维持 D6 例外）或改为 Rust 解码 + Tauri channel 推送 + canvas 绘制。
