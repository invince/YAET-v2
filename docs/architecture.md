# YAET v2 架构

> 状态：描述当前代码（2026-12-31，最新 `c4da8c9`），不是目标态。
> 目标态见 `tauri-v2-rewrite-plan.md`；v1 对照见 `AI-Integration.md`（v1 仓库）与本文 §4。

## 1. 一句话模型

> **Adapter 声明意图，Execution 拥有生命周期，Policy 决策，Approval 授权，Audit 记录，Ops 编排，Connector 执行。**

v1 与 v2 都是这个模型。不同的是：

- v1：Electron 主进程里跑 Node runtime，`adapter/`（ipc/ai/mcp/acp/cli）→ `runtime/execution` → `runtime/ops` → 插件（**每个插件独立子进程**）。
- v2：单一二进制，`src-tauri/` 的薄命令层和 `yaet-surfaces`（mcp/acp/ai_chat/cli）是 adapter，`yaet-exec` 是 execution，`yaet-ops` 是在 `human::run` 的 execute 闭包里执行的 ops 层（agent 路径则走 `yaet-tools`），`yaet-connectors` 是连接器，全部在**同一进程**里（tokio 任务），没有插件子进程。

## 2. 分层图

```mermaid
flowchart TB
    subgraph Frontend["front/ · Angular 22 (ported from v1)"]
        Bridge["app/bridge/tauri-bridge.ts<br/>window.electronAPI compat (invoke / on)"]
        PluginUI["plugins/* · 10 v1 plugin UIs<br/>most backends replaced by Rust commands"]
    end

    subgraph Adapters["Interfaces (adapters) — declare intent only"]
        subgraph Headless["Headless"]
            MCP["yaet-surfaces/mcp.rs<br/>stdio · 21 tools · dispatch → run_tool"]
            ACP["yaet-surfaces/acp.rs<br/>stdio · dispatch → run_tool"]
            CLI["yaet-surfaces/cli.rs<br/>mcp/acp/doctor/masterkey/<br/>known-hosts/profiles/replay/cloud"]
            AIChat["yaet-surfaces/ai_chat.rs<br/>chat loop · ACP prompt bridge"]
        end
        subgraph Tauri["src-tauri · thin adapter"]
            Cmds["lib.rs · Tauri commands<br/>+ cloud/backup/desktop commands"]
            AI["ai_commands.rs · thin adapter<br/>provider settings · approval · events"]
            AuditWrap["audit.rs · run_command / run_infallible<br/>every command → run_human (ingress→result)"]
            Bridge2["approval_bridge.rs<br/>TauriApprovalChannel (policy.approval-*)"]
            ProxyAdapters["vnc.rs · rdp.rs · thin adapters<br/>EventSink → Tauri emit"]
            Desktop["desktop.rs · M7<br/>tray · dev-only menu · shortcut · notify · updater"]
            CloudCmds["cloud.rs · backup bridge<br/>native picker · cloud/backup commands"]
        end
    end

    subgraph Exec["crates/yaet-exec · the one lifecycle"]
        RunTool["tool_runner::run_tool → agent::run<br/>ingress → decision → approval → result"]
        RunHuman["human::run<br/>ingress → result (no policy)<br/>executes the adapter's closure"]
        Approval["Arc&lt;dyn ApprovalChannel&gt;<br/>missing channel ⇒ ask fails closed"]
    end

    subgraph PolicyAudit["Policy / Audit (pure logic)"]
        Policy["yaet-policy<br/>action · decide · matcher · rules<br/>grants · approval_queue · policy_config"]
        Audit["yaet-audit<br/>JSONL · redaction · retention · truncation"]
    end

    subgraph Ops["crates/yaet-ops · operations run inside human::run's closure"]
        FileExp["file_explorer.rs<br/>SFTP / FTP / SMB sessions"]
        Tunnels["tunnels.rs<br/>start/stop · supervisor · approvals (TunnelSinks)"]
        Pty["pty.rs<br/>local/ssh/telnet/serial · recording · metrics"]
        ProxyCore["vnc.rs · rdp.rs<br/>WS ↔ RFB / RDCleanPath proxies (EventSink)"]
        Cloud["cloud.rs · backup.rs<br/>git sync · encrypted backup archive"]
    end

    subgraph Tools["crates/yaet-tools · 21 shared agent tools"]
        Registry["ToolRegistry · ToolContext<br/>profile-only credential guard"]
        ToolImpl["local · remote · detached · sessions<br/>ftp · samba · winrm"]
    end

    subgraph Connectors["crates/yaet-connectors · in-process modules (not plugins)"]
        Conn["local (portable-pty) · telnet · serial<br/>ssh/SFTP/forward/SOCKS5 (russh) · pool<br/>ftp (suppaftp) · smb (smb2) · winrm (winrm-rs)"]
    end

    subgraph Core["Core (config / crypto)"]
        CoreCrates["yaet-core: config store · models · known_hosts · v1 import<br/>yaet-cipher (v0/v1/v2) · yaet-keyring · yaet-session"]
    end

    PluginUI --> Bridge
    Bridge -->|"invoke / Channel / emit"| Cmds
    Bridge -->|"ai_* commands"| AI
    Bridge -->|"cloud / backup / desktop"| CloudCmds
    Desktop --> Cmds
    Cmds --> AuditWrap
    AI --> AuditWrap
    AuditWrap --> RunHuman

    MCP --> RunTool
    ACP --> RunTool
    AI --> AIChat
    AIChat --> RunTool
    CLI --> RunHuman

    RunTool --> Approval
    RunTool --> Policy
    RunTool --> Audit
    RunTool --> Registry
    RunHuman --> Audit
    RunHuman --> Ops
    RunHuman --> ProxyAdapters
    Bridge2 --> Approval
    Approval --> Bridge2

    Ops --> Conn
    Ops --> Tools
    Registry --> Conn
    ToolImpl --> Conn
    Conn --> CoreCrates
    Policy --> CoreCrates
    Audit --> CoreCrates
```

## 3. crate 依赖（真实 Cargo.toml）

```mermaid
flowchart BT
    cipher["yaet-cipher"]
    core["yaet-core"]
    audit["yaet-audit"]
    policy["yaet-policy"]
    keyring["yaet-keyring"]
    connectors["yaet-connectors"]
    exec["yaet-exec"]
    tools["yaet-tools"]
    session["yaet-session"]
    ops["yaet-ops"]
    ai["yaet-ai"]
    surfaces["yaet-surfaces"]
    tauri["src-tauri (yaet2)"]

    cipher --> core
    core --> audit
    core --> policy
    core --> keyring
    core --> connectors
    policy --> exec
    audit --> exec
    cipher --> tools
    core --> tools
    keyring --> tools
    connectors --> tools
    connectors --> session
    tools --> surfaces
    exec --> surfaces
    policy --> surfaces
    audit --> surfaces
    core --> surfaces
    cipher --> surfaces
    keyring --> surfaces
    connectors --> surfaces
    session --> surfaces
    ai --> surfaces
    surfaces --> tauri
    ai --> tauri
    exec --> tauri
    tools --> tauri
    policy --> tauri
    audit --> tauri
    core --> tauri
    cipher --> tauri
    keyring --> tauri
    connectors --> tauri
    session --> tauri
    ops --> tauri
    tools --> ops
    connectors --> ops
    core --> ops
    keyring --> ops
    session --> ops
```

`yaet-plugin` 是 M8 新增的插件运行时 crate（Rust，不依赖 Tauri）：manifest 哈希/完整性、`channels.rs` 三重门禁、`SidecarRuntime`（stdio 行 JSON-RPC，lazy 启动 + 空闲回收）、`PluginHost`（discover/enable/disable/merged manifest/frame tokens/frontend 校验）。`src-tauri/src/plugins.rs` 是薄适配（capability 注入、`yaet-plugin://` 协议、审计包装）；外部插件 UI 在沙箱 iframe 中，经 `plugins.rpc` 调用，见 `docs/plugin-sdk.md`。

## 4. 与 v1 的架构对照

| 维度 | v1 (Electron + Node) | v2 (Tauri + Rust) | 一致? |
|---|---|---|---|
| 分层 | adapter → runtime(execution/policy/audit/ops) → 插件 | adapter（tauri 命令 + yaet-surfaces）→ yaet-exec（agent 走 tools，human 走 ops）→ yaet-ops / yaet-tools → yaet-connectors | ✅ 概念一致 |
| 唯一生命周期 | `runTool` / `humanExecution`，adapters 不写 policy/audit | `yaet_exec::run_tool` / `run_human`，audit writers 只在 yaet-audit | ✅ |
| Agent 接口 credential-blind | profileId/profileName only，拒绝手工字段 | 同一套 `MANUAL_CREDENTIALS_FORBIDDEN` | ✅ |
| deny 地板 / fail-closed | `deny` 不可放宽，ask 无 UI 立即拒 | 同语义（`yaet-policy/policy_config.rs`、`agent.rs`） | ✅ |
| 唯一 approval queue | `runtime/policy/approvalQueue.js` | `yaet-policy/approval_queue.rs` + 唯一 UI 通道 approval_bridge.rs | ✅ |
| 人类路径审计 | IPC/CLI 都过 humanExecution（有审计，不过 policy） | CLI 走 `run_human`；Tauri 命令全部经 `audit.rs::run_command` → `run_human`（`caller: ipc`，凭据参数 `[REDACTED]`，`pty_write`/`pty_resize` 按 noisy 规则不逐条写） | ✅ |
| 连接器载体 | 全部是 plugin（Electron 插件，后端独立子进程） | 内置连接器编译进 `yaet-connectors` 同进程；外部插件 = 独立 sidecar 进程（`yaet-plugin`）+ 沙箱 iframe 前端 | 🔁 内置按 D3/D4 有意更换；外部运行时 M8 已实现 |
| 文件浏览器 / 隧道 / PTY | plugin `createRoutes` → IPC，业务在 `runtime/ops` | `yaet-ops/{file_explorer,tunnels,pty}` 承接业务；命令层只做参数适配；`tunnels` 用 `TunnelSinks` 回调 | ✅ 业务已下沉 |
| RDP/VNC | 插件后端只是 WS 代理；WebView 里 ironrdp-wasm / noVNC 解码渲染 | `yaet-ops/{rdp,vnc}` 代理（事件通过 `EventSink` 注入）；前端仍用 ironrdp-wasm / noVNC | 🔁 D6 退路例外已记录（见 `docs/migration/m6-status.md` / `docs/migration/m6-benchmark.md`） |
| AI chat | `adapter/ai/`（chat + functionLoop）在 runtime 进程内 | provider 在 `yaet-ai`，chat loop + 工具分发 + ACP prompt 桥在 `yaet-surfaces/ai_chat.rs`；`src-tauri/ai_commands.rs` 只做事件/审批适配 | ✅ 与 v1 对齐 |
| 前端 | Angular，`window.electronAPI` | Angular 原样复制 + `tauri-bridge.ts` 兼容层 | ✅ 按 D2 |
| 边界守卫测试 | `runtime/boundary.spec.js` 用测试钉死 import 边界 | `crates/yaet-exec/tests/boundary_tests.rs`（6 条：runtime crate 不依赖 tauri、yaet-tools 不反向依赖 policy/exec/audit、adapter 不直接调 audit writer、每个 Tauri 命令必须经审计包装并注册、adapter 不直接调 run_tool） | ✅ |

## 5. Review 结论：像不像 v1、哪里还不像

**像的部分**：分层模型、execution 生命周期是唯一入口、profile-only 凭据、policy/audit 是纯逻辑 crate、approval queue 唯一、人类路径（GUI/CLI）都有审计、ops 层独立（`yaet-ops`）、前端靠桥接层复用。crate 划分基本一一对应 v1 的 `runtime/{execution,policy,audit,tools,connectors,ops,services}`。

**已修**：

1. **Tauri 人类路径审计**（原最大不一致）：`src-tauri/src/audit.rs` 的 `run_command` / `run_infallible` 包住全部 58 个命令，走 `yaet_exec::run_human` 写 `ingress → result`，`caller: ipc`、`actor: user`；`masterkey.*` / `crypto.*` / `get-api-token` 参数记 `[REDACTED]`；`SshCommandError` 的原有错误与 code 保留。策略表补了对应 entry verb。
2. **`src-tauri` 胖 adapter**：业务下沉到 `crates/yaet-ops`（`file_explorer` / `tunnels` / `pty` / `vnc` / `rdp` / `support`），`tunnels`、`vnc`、`rdp` 通过 `TunnelSinks` / `EventSink` 回调注入事件，crate 本身不依赖 Tauri。
3. **AI chat loop 在 src-tauri**：function loop、消息规范化、context 文件读取、ACP in-process prompt 桥移到 `crates/yaet-surfaces/src/ai_chat.rs`。
4. **`front/src.v1port` 残留**：已删除（`angular.json` 只指向 `src`）。
5. **M6 文档闭合**：VNC/RDP 集成测试（`integration/tests/{vnc,rdp}_integration.rs` + Docker `vnc`/`rdp` 服务）、基准（`vnc_benchmark.rs` + `docs/migration/m6-benchmark.md`）、D6 例外记录（`tauri-v2-rewrite-plan.md`、`docs/migration/m6-status.md`）。

**仍存偏差**：

1. **RDP/VNC 采用 D6 退路**：Rust 只做代理，解码渲染仍在 WebView（ironrdp-wasm / noVNC）；例外已记录，`remote-desktop-bench.e2e.ts` 测得首帧 ~0.5 s、5 分钟 RSS 不变、空闲 CPU ≈0.3%，维持前端解码（见 `docs/migration/m6-benchmark.md`）。
2. **插件运行时**：M8 已实现外部插件 sidecar JSON-RPC 运行时与 SDK（`yaet-plugin` + WebDAV 示例，见 `docs/plugin-sdk.md`）；外部插件与内置连接器的 v1 能力集合仍有差异（无 express/terminal 代理能力）。
3. **WinRM 交互终端桥未接**（M5 缺口）：当前只有 WSMan 命令执行工具。
4. **AI chat 工具集较小**：只有 21 个共享工具，v1 chat 暴露 36 个。

## 6. 下一步

1. 验证 `yaet2-v8.3.0` 四平台 release 产物与自动更新。
2. M8：~~插件运行时/SDK~~ 已完成；跨平台 e2e CI、release 构建性能复测、安全回归补齐。
3. 补齐非阻塞缺口：WinRM 交互终端、VNC/RDP 输入往返/多编码对比基准、AI chat 工具集与多会话 e2e。
