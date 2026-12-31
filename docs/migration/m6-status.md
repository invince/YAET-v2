# M6 状态（2026-12-31 更新）

> 对应计划 `tauri-v2-rewrite-plan.md` 的 M6 与 D6 例外记录。

## 当前实现

| 项 | 位置 | 说明 |
|---|---|---|
| VNC 代理 | `crates/yaet-ops/src/vnc.rs`（`src-tauri/src/vnc.rs` 薄适配） | 本地随机端口 WebSocket ↔ VNC TCP 转发；无协议解码 |
| VNC 前端 | `front/plugins/vnc-remote-desktop` | noVNC 1.6.0（`@novnc/novnc`，带 v1 patch），canvas 渲染、缩放、剪贴板、键鼠 |
| RDP 代理 | `crates/yaet-ops/src/rdp.rs`（`src-tauri/src/rdp.rs` 薄适配） | RDCleanPath 代理；rustls TLS 1.2 + TOFU 证书指纹（`rdp_known_hosts.json`） |
| RDP 前端 | `front/plugins/rdp-remote-desktop` | `ironrdp-wasm` 解码渲染、剪贴板、键鼠、resize；`SCANCODE_MAP` 覆盖常用键 |
| Tauri 命令 | `vnc_open/close`、`rdp_open/close` | 已接入 IPC 审计（`caller: ipc`，`session.open.rd.vnc/rdp`） |

## 已知缺口

- [x] VNC/RDP Docker 集成测试：`integration/tests/vnc_integration.rs`、`rdp_integration.rs`，compose 含 `vnc`/`rdp` 服务。
- [x] 代理层基准：`integration/tests/vnc_benchmark.rs`，数据见 `docs/migration/m6-benchmark.md`。
- [x] WebView 基准：`front/e2e/specs/remote-desktop-bench.e2e.ts`（noVNC / ironrdp-wasm 首帧、2s 刷新、5 分钟 RSS/CPU），数据见 `docs/migration/m6-benchmark.md`。
- [ ] 仍缺：输入往返延迟、多编码组合/动态画面帧率对比；D6 维持退路例外。
- 与 D6 目标态的差异：Rust 后端不做解码，前端仍负责解码与渲染。

## 下一步验证清单

1. ~~Docker 起 `x11vnc` 与 `xrdp`，补集成测试~~ — 已完成（见 `integration/tests/vnc_integration.rs`、`rdp_integration.rs`）。
2. ~~建 WebView 基准~~ — 已完成首帧/内存/CPU；剩余输入往返延迟与多编码组合。
3. 依据基准结果：当前数据支持保留前端解码退路（维持 D6 例外）。
