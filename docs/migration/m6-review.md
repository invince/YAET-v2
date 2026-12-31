# M6 / 架构偏差 review（YAET2）

> 日期：2026-12-30，对照 `5d99fc8`。本文是当时的历史快照；进度清单中的各项均已完成，后续状态见 `docs/milestones.md` / `https://github.com/invince/YAET-v2/wiki/Architecture`。
> 关联文档：`https://github.com/invince/YAET-v2/wiki/Architecture`、`https://github.com/invince/YAET-v2/wiki/Parity-Matrix`、`docs/tauri-v2-rewrite-plan.md`。

## A. 缺的部分

### A1. `parity-matrix.md` 里 VNC/RDP 验收状态未更新

- `https://github.com/invince/YAET-v2/wiki/Parity-Matrix` 第 3 节两行此前仍是旧状态；本次已改为 🟠：
  - VNC：Rust 侧只有 `src-tauri/vnc.rs` 的 WebSocket 代理；前端仍是 noVNC。
  - RDP：Rust 侧只有 `src-tauri/rdp.rs` 的 RDCleanPath 代理（TLS + TOFU 指纹）；前端仍是 `ironrdp-wasm`。
- 状态应保持 🟠，直到 M6 出口标准满足后再改为 ✅。

### A2. 没有 RDP/VNC 集成测试，也没有 Docker 服务

- `integration/tests/` 目前只有 `ftp_integration.rs`、`remote_integration.rs`、`samba_integration.rs`、`ssh_integration.rs`、`telnet_integration.rs`。
- `integration/docker/` 只有 `ftp`、`samba`、`sshd`、`telnetd` 的 Dockerfile/entrypoint。
- `integration/docker-compose*.yml` 没有 `vnc` / `rdp` 服务。
- RDP 只有 `src-tauri/src/rdp.rs` 内 3 个 DER/RDCleanPath 协议单元测试（`#[test]`），VNC 没有自动化测试。
- 需要：Docker 起真实 VNC 服务（如 `tigervnc`/`x11vnc`）和 RDP 服务（如 `xrdp`），加 `vnc_integration.rs` / `rdp_integration.rs`，至少覆盖：
  - VNC 代理 WS 握手 + RFB 版本/认证握手字节转发；
  - RDP 代理 TCP 失败返回 RDCleanPath error、证书 TOFU pin、TLS 握手；
  - 断连/关闭释放代理端口。

### A3. VNC 方案与计划 D6 不一致，未记录例外

- 计划 D6 要求：Rust 后端协议/解码，Tauri channel 推送图形更新，前端 canvas 只负责绘制。
- 现状：`src-tauri/vnc.rs` 只做 WebSocket ↔ TCP 转发；解码与渲染仍在 WebView 里的 `front/plugins/vnc-remote-desktop`（noVNC 1.6.0）。
- 计划写明“VNC 编码覆盖/延迟不达标时以 v1 前端方案作为退路（M0/M6 spike 验证）”，要**记录例外**。目前没有任何文档说明已经做过 spike、也未记录退路结论。
- 需要：要么补 spike 数据并在 plan/D6 下写明退路例外，要么改回 Rust 解码方案。

### A4. 没有 VNC 编码覆盖/延迟的验证记录

- 仓库里没有 VNC 编码支持清单（Raw / CopyRect / Hextile / Zlib / Tight / JPEG / Cursor / DesktopSize 等）。
- 没有延迟、CPU、内存的测量数据；`docs/migration/m0-spike.md` 的 M0 checklist 里 “noVNC / ironrdp-wasm 在 Tauri WebView 中的兼容性” 和 “Rust 后端 VNC/RDP 解码原型与编码/性能评估（D6 退路阈值）” 仍未勾选。
- 需要：一份最小 benchmark 记录（连接耗时、首帧时间、输入往返、5 分钟内存增量、CPU 占用），并给出 D6 阈值判断。

## B. 与 v1 架构的偏差（按严重度）

### B1. Tauri 人类操作路径没有审计（最大不一致）

- v1：`runtime/execution/entries/ipc.js` 在启动时统一包装 `ipcMain.handle` / `ipcMain.on`，所有 IPC 进 `humanExecution.run()`，写 `ingress → result`，`caller: ipc | plugin`。
- v2：`src-tauri/src/lib.rs` 52 个 `#[tauri::command]` + `ai_commands.rs` 8 个命令直接调用 `yaet-connectors` / `yaet-tools::resolve_*` / `yaet-core`；只有 `yaet-surfaces/cli.rs` 用了 `yaet_exec::run_human`。
- 影响：GUI 改了配置/凭据/远端状态（`config_save`、`masterkey_*`、`known_hosts_*`、`tunnels_*`、`file_explorer_*`、`*_pty_open`）不产生任何审计行；`yaet-exec::run_human` 实际上只有 CLI 走。
- 需要：仿 v1 在 Tauri 命令层加统一包装（hacer macro / 单个包装函数），对所有命令默认写 `ingress → result`；敏感通道（masterkey、crypto、secrets）不记录参数；特权操作在审计写不出时拒绝执行。

### B2. `src-tauri` 是胖 adapter，业务逻辑没有下沉

- `src-tauri/src/file_explorer.rs`（774 行）直接调 `yaet-connectors` 完成 SFTP/FTP/SMB 全部操作；
- `src-tauri/src/tunnels.rs`（651 行）自己管隧道生命周期、重连监督和公开绑定审批；
- `lib.rs` 里的 `ssh_pty_open` / `telnet_pty_open` / `serial_pty_open` 各自解析 profile/凭据/PTY。
- v1 中这些业务在 `runtime/ops/`，Electron IPC 只是薄壳。
- 需要：把业务下沉到 `yaet-tools`（或新建 `yaet-ops` crate），`src-tauri` 只留参数转换、事件转发、channel 管理。

### B3. AI chat loop 位于 `src-tauri/ai_commands.rs`

- `ai_commands.rs` 里实现了 function loop，调用 `yaet_surfaces::tools::dispatch`；
- `yaet-ai` 仅剩 OpenAI-compatible HTTP 客户端（chat/models/stream），没有 chat loop、工具白名单、用量统计；
- 后果：headless（CLI/MCP/ACP）无法复用 chat loop；与计划中 `yaet-ai` 的职责不符。
- 需要：把 chat loop 移到 `yaet-ai` 或 `yaet-surfaces`，`ai_commands.rs` 只保留 Tauri 事件桥和 approval channel 注入。

### B4. RDP/VNC 实际是 v1 方案 + `front/src.v1port` 残留

- `rdp.rs` / `vnc.rs` 只做代理，前端仍用 `ironrdp-wasm` / noVNC（同 A3）。
- `front/src.v1port/` 与 `front/src/` 并存且内容有差异，`angular.json` 的 `sourceRoot` 是 `src`，`src.v1port` 未被使用；容易误导后续维护。
- 需要：确认 `src.v1port` 是否只作参考快照；是则删除或移出源码树并标注，不是则说明为何两套并存。

## 进度清单（2026-12-30）

- [x] **B1 审计包装**：`src-tauri/src/audit.rs` 新增 `run_command` / `run_infallible`，50 个 `lib.rs` 命令 + 8 个 `ai_commands.rs` 命令全部经 `yaet_exec::run_human` 写 `ingress → result`（`caller: "ipc"`, `actor: user`）；`pty_write` / `pty_resize` 按 v1 的 noisy 规则不逐条审计；凭据类命令（`masterkey.*` / `crypto.*` / `get-api-token`）参数记为 `[REDACTED]`；`SshCommandError` 原有错误与 code 保留。3 个单元测试覆盖正常、脱敏、错误保留。策略表 `crates/yaet-policy/src/action.rs` 补了对应 entry verb。
- [x] **A1 验收状态**：`https://github.com/invince/YAET-v2/wiki/Parity-Matrix` VNC/RDP 行为 🟠。
- [x] **A3 D6 例外**：`docs/tauri-v2-rewrite-plan.md` 的 D6 下写了退路例外记录；新增 `docs/migration/m6-status.md`。
- [x] **YAET2 标题与主题**：应用显示名改为 YAET2（`tauri.conf.json`、`app_info`、完成通知）；默认主题改为 `purple-green`（深色）。
- [x] **A2 集成测试**：`integration/docker` 加 x11vnc/xrdp；`docker-compose*.yml` 加 `vnc`/`rdp` 服务（FTP 健康检查改用 `/proc/1/comm`，test 镜像 rust:1.97）；`vnc_integration.rs`（WS 握手、RFB banner/认证字节、ServerInit、不可达错误、关闭释放端口）+ `rdp_integration.rs`（目的地校验、TCP 失败 error PDU、真实 xrdp 的 X.224+TLS+TOFU pin）。dev 实测全过。
- [x] **A4 基准记录**：`integration/tests/vnc_benchmark.rs`（ignored）+ `front/e2e/specs/remote-desktop-bench.e2e.ts` + `docs/migration/m6-benchmark.md`；记录代理层与真实 WebView 的 noVNC/ironrdp-wasm 首帧、2s 刷新、5 分钟 RSS/CPU，D6 暂维持退路例外。
- [x] **B2 ops 下沉**：新增 `crates/yaet-ops`（`file_explorer` / `tunnels` / `pty` / `support`）；`src-tauri` 只保留参数适配、`Channel<PtyEvent>` 转发和事件 sink 注入；tunnels 不再依赖 Tauri（通过 `TunnelSinks` 回调）。5 个 `yaet-ops` 单元测试。
- [x] **B3 AI chat loop 迁移**：chat/loop/ACP prompt 桥移到 `crates/yaet-surfaces/src/ai_chat.rs`（`yaet-surfaces` 依赖 `yaet-ai`）；`src-tauri/ai_commands.rs` 只保留 provider 设置解析、Tauri approval channel 注入、事件发射（`ai.web-chunk`/`ai.tool-progress`/`acp.chunk`）与审计包装。5 个 `ai_chat` 测试。
- [x] **B4 清理 `front/src.v1port`**：已删除未使用的 v1 快照副本（`angular.json` 只指向 `src`）；RDP/VNC 的前端解码为已记录的 D6 例外。
- [x] **边界守卫测试**：`crates/yaet-exec/tests/boundary_tests.rs`，钉住 runtime crate 不依赖 Tauri、`yaet-tools` 不反向依赖、adapter 不直接调 audit writer、每个 Tauri 命令经 `audit.rs` 并注册到 `generate_handler!`、adapter 不直接调 `run_tool`。

## C. 建议的处理顺序

1. **B1（审计包装）** —— 安全语义硬指标，优先做。
2. **A1/A3/A4（M6 文档闭合）** —— 更新 parity-matrix，记录 D6 退路例外 + spike/benchmark 记录。
3. **A2（RDP/VNC 集成测试 + Docker 服务）**。
4. **B2/B3（下沉 ops、迁移 AI chat loop）**。
5. **B4（清理 `front/src.v1port`）** —— 已完成。
