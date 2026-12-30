# YAET v2 架构

> 状态：描述当前代码（2026-12-30，最新 `5d99fc8`），不是目标态。
> 目标态见 `tauri-v2-rewrite-plan.md`；v1 对照见 `AI-Integration.md`（v1 仓库）与本文 §4。

## 1. 一句话模型

> **Adapter 声明意图，Execution 拥有生命周期，Policy 决策，Approval 授权，Audit 记录，Connector 执行。**

v1 与 v2 都是这个模型。不同的是：

- v1：Electron 主进程里跑 Node runtime，`adapter/`（ipc/ai/mcp/acp/cli）→ `runtime/execution` → `runtime/ops` → 插件（**每个插件独立子进程**）。
- v2：单一二进制，`src-tauri/` 的命令 + 事件层和 `yaet-surfaces`（mcp/acp/cli）是 adapter，`yaet-exec` 是 execution，`yaet-connectors` 是连接器，全部在**同一进程**里（tokio 任务），没有插件子进程。

## 2. 分层图

```mermaid
flowchart TB
    subgraph Frontend["front/ · Angular 22 (ported from v1)"]
        Bridge["app/bridge/tauri-bridge.ts<br/>window.electronAPI compat (invoke / on)"]
        PluginUI["plugins/* · 10 v1 plugin UIs<br/>most backends replaced by Rust commands"]
    end

    subgraph Adapters["Interfaces (adapters)"]
        subgraph Headless["Headless"]
            MCP["yaet-surfaces/mcp.rs<br/>stdio · 21 tools · run_tool"]
            ACP["yaet-surfaces/acp.rs<br/>stdio · run_tool"]
            CLI["yaet-surfaces/cli.rs<br/>mcp/acp/doctor/masterkey/<br/>known-hosts/profiles/replay/cloud"]
            AIChat["yaet-surfaces/ai_chat.rs<br/>chat loop · ACP prompt bridge"]
        end
        subgraph Tauri["src-tauri (Tauri shell · thin adapter)"]
            Cmds["lib.rs · 52 commands<br/>ai_commands.rs · 8 commands"]
            AI["ai_commands.rs · thin adapter<br/>provider settings · approval · events"]
            Bridge2["approval_bridge.rs<br/>TauriApprovalChannel (policy.approval-*)"]
            Ops["yaet-ops (ops layer)<br/>file_explorer · tunnels · pty · support"]
            Direct["all commands wrapped by audit.rs<br/>run_command → run_human (ingress→result)"]
            Proxy["rdp.rs · vnc.rs<br/>RDCleanPath / WebSocket proxy only"]
        end
    end

    subgraph Exec["crates/yaet-exec · the one lifecycle"]
        RunTool["tool_runner::run_tool → agent::run<br/>ingress → decision → approval → result"]
        RunHuman["human::run<br/>ingress → result (no policy)"]
        Approval["Arc&lt;dyn ApprovalChannel&gt;<br/>missing channel ⇒ ask fails closed"]
    end

    subgraph Tools["crates/yaet-tools · 21 shared agent tools"]
        Registry["ToolRegistry · ToolContext<br/>profile-only credential guard"]
        ToolImpl["local · remote · detached · sessions<br/>ftp · samba · winrm"]
    end

    subgraph PolicyAudit["Policy / Audit (pure logic)"]
        Policy["yaet-policy<br/>action · decide · matcher · rules<br/>grants · approval_queue · policy_config"]
        Audit["yaet-audit<br/>JSONL · redaction · retention · truncation"]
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
    MCP --> RunTool
    ACP --> RunTool
    AI --> AIChat
    AIChat --> RunTool
    CLI --> RunHuman
    Direct --> Ops
    Direct --> RunHuman
    Ops --> Conn
    Ops --> Tools
    Proxy --> Conn

    RunTool --> Approval
    RunTool --> Policy
    RunTool --> Audit
    RunTool --> Registry
    RunHuman --> Audit
    RunHuman --> Registry
    Bridge2 --> Approval
    Approval --> Bridge2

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
    surfaces --> tauri
    ai --> surfaces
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

没有 `yaet-plugin` crate；v2 还没有插件运行时（parity-matrix 标 ⛔）。

## 4. 与 v1 的架构对照

| 维度 | v1 (Electron + Node) | v2 (Tauri + Rust) | 一致? |
|---|---|---|---|
| 分层 | adapter → runtime(execution/policy/audit/ops) → 插件 | adapter（tauri 命令 + yaet-surfaces）→ yaet-exec → yaet-tools → yaet-connectors | ✅ 概念一致 |
| 唯一生命周期 | `runTool` / `humanExecution`，adapters 不写 policy/audit | `yaet_exec::run_tool` / `run_human`，audit writers 只在 yaet-audit | ✅ |
| Agent 接口 credential-blind | profileId/profileName only，拒绝手工字段 | 同一套 `MANUAL_CREDENTIALS_FORBIDDEN` | ✅ |
| deny 地板 / fail-closed | `deny` 不可放宽，ask 无 UI 立即拒 | 同语义（`yaet-policy/policy_config.rs`、`agent.rs`） | ✅ |
| 唯一 approval queue | `runtime/policy/approvalQueue.js` | `yaet-policy/approval_queue.rs` + 唯一 UI 通道 approval_bridge.rs | ✅ |
| 人类路径审计 | IPC/CLI 都过 humanExecution（有审计，不过 policy） | 只有 CLI 走 `run_human`；**Tauri 命令层没有审计包装** | ❌ 见 §5 |
| 连接器载体 | 全部是 plugin（Electron 插件，后端独立子进程） | 编译进 `yaet-connectors` 的模块，同进程 | 🔁 按 D3/D4 有意更换；插件运行时未做 |
| 文件浏览器 | plugin `createRoutes` → IPC | `yaet-ops/file_explorer`（Tauri 命令只做参数适配；审计走 IPC wrapper） | ✅ 业务已下沉到 yaet-ops |
| RDP/VNC | 插件后端只是 WS 代理；WebView 里 ironrdp-wasm / noVNC 解码渲染 | `src-tauri/rdp.rs` / `vnc.rs` 仍是 WS 代理；前端仍用 ironrdp-wasm / noVNC | ❌ 与计划 D6（Rust 解码 + canvas）不一致，等同 v1 |
| AI chat | `adapter/ai/`（chat + functionLoop）在 runtime 进程内 | provider 在 `yaet-ai`，chat loop + 工具分发 + ACP prompt 桥在 `yaet-surfaces/ai_chat.rs`；`src-tauri/ai_commands.rs` 只做事件/审批适配 | ✅ 与 v1 对齐 |
| 前端 | Angular，`window.electronAPI` | Angular 原样复制 + `tauri-bridge.ts` 兼容层 | ✅ 按 D2 |
| 边界测试 | `runtime/boundary.spec.js` 用测试钉死 import 边界 | 没有对应守卫（crate 依赖本身保证大部分） | ❌ 见 §5 |

## 5. Review 结论：像不像 v1、哪里还不像

**像的部分**：分层模型、execution 生命周期是唯一入口、profile-only 凭据、policy/audit 是纯逻辑 crate、approval queue 唯一、CLI 人类路径有审计、前端靠桥接层复用。crate 划分基本一一对应 v1 的 `runtime/{execution,policy,audit,tools,connectors,services}`。

**偏差（按严重度）**：

1. **Tauri 人类路径没有审计**。v1 用 `execution/entries/ipc.js` 统一包住 `ipcMain`，每个 IPC 写 `ingress → result`。v2 的 52 个 `#[tauri::command]` 直接调 `yaet-connectors` / `yaet-tools::resolve_*` / `yaet-core`，没有过 `run_human`，也没有入口封装。这正是 v1 `AI-Integration.md` 强调“跳过 policy 是决定，跳过 trail 不是”。`yaet-exec::run_human` 目前只有 CLI 在用。这是 v2 与 v1 架构最大的不一致。
2. **~~`src-tauri` 是“胖 adapter”~~（已修）**：业务已下沉到 `crates/yaet-ops`（`file_explorer.rs` / `tunnels.rs` / `pty.rs` / `support.rs`），`tunnels` 通过 `TunnelSinks` 回调注入事件与 spawn，不再依赖 Tauri；`src-tauri` 的 `lib.rs` 只保留参数适配、`Channel<PtyEvent>` 转发和 service state 管理。
3. **~~AI chat loop 在 src-tauri~~（已修）**：function loop、消息规范化、context 文件读取、ACP in-process prompt 桥都移到 `crates/yaet-surfaces/src/ai_chat.rs`，`src-tauri/ai_commands.rs` 只保留 provider 设置解析、Tauri approval channel、事件发射和审计包装。
4. **RDP/VNC = v1 方案**，不是 D6。`src-tauri/rdp.rs` 是 RDCleanPath 代理 + 前端 ironrdp-wasm；`vnc.rs` 是 WS 代理 + noVNC。如果 M6 决定走 D6 退路，要补一个文档记录例外（目前没有），否则就还没实现 D6。
5. **没有边界守卫测试**。v1 用 `boundary.spec.js` 禁止 adapter 引 audit、runtime 引 electron。v2 靠 crate 依赖天然隔离了大半，但 `yaet-tools` 不该依赖 `yaet-policy` 这条目前是满足的；可以加一个测试检查 `src-tauri` 不是唯一生命周期入口，或者至少加一个“命令层必须经 run_human”的检查清单/测试。
6. **~~`front/` 有两个源码目录~~（已修）**：已删除未使用的 `front/src.v1port`（`angular.json` 只指向 `src`）。

## 6. 建议的最小收敛步骤

1. 给 Tauri 命令层加人类路径审计：仿 v1 `execution/entries/ipc.js`，一个宏/函数包住 `#[tauri::command]`，未分类命令默认拒绝或至少 `ingress → result`。优先给会改配置/凭据/远端状态的命令（`config_save`、`masterkey_*`、`known_hosts_*`、`tunnels_*`、`file_explorer_*`）。
2. 把 `file_explorer.rs` / `tunnels.rs` / `*_pty_open` 的业务部分搬到 `yaet-tools` 或新 `yaet-ops` crate，命令层变薄。
3. AI chat loop 搬到 `yaet-surfaces`（或 `yaet-ai`），`src-tauri/ai_commands.rs` 只做 Tauri 事件桥 + approval channel。
5. 写一份 M6 状态说明：RDP/VNC 现在走的是 v1 退路（前端解码渲染），记录 D6 例外或排期做 Rust 解码。
