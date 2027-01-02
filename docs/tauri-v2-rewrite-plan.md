# Yet Another Endpoint Toolkit（YAET）v2（Tauri）重写方案

> 状态：已实施至 M7，M8 进行中（插件运行时/SDK、性能基线/CI 门禁、三平台 e2e、首批安全回归与文档定稿已落地）；进度清单见 `docs/milestones.md`
> 仓库：`YAET-v2`（独立仓库，v1 代码在 `YAET`，当前分支 `develop-tauri` 仅作参考与试验）
> 命名：v2 全称 **Yet Another Endpoint Toolkit**（保留 `YAET` 缩写）；v1 仍是 Electron 应用，保留 **Yet Another Electron Terminal** 全称。
> 日期：2026-12-27（2026-12-31 更新）

## 1. 背景与目标

v1 是 Electron + Angular，后端是 Node 运行时。用户反馈的核心问题是 Electron 常驻内存高、启动和交互偏慢。

v2 选择**完全重做**：Rust 后端 + Tauri 2 壳，不再依赖 Node/Electron。不是因为换壳能立刻省下大量内存，而是为了：

- 单一二进制，无 Electron、无 Node sidecar，启动和内存基线最低。
- MCP / ACP / CLI 与 GUI 共享同一个 Rust runtime，原生实现、无须 `ELECTRON_RUN_AS_NODE` 之类的重执行技巧。
- 插件 / 连接器可以在强类型、可测试的架构里重新设计，摆脱 Node 权限模型与 JS 原生模块的长期负担。
- 为后续的平台支持（Linux/Windows/macOS、可能的 headless/移动）留下清晰边界。

### 1.1 非目标（v2 首个正式版不做）

- 兼容 v1 的 JS 外部插件（v1 的 `ext-plugins-example` 与 `~/.yaet/plugins` 下的 JS 插件不直接加载）。
- 保留 Electron 的进程模型或 `window.electronAPI` 语义（前端会有一个桥接适配层，但内部实现全新）。
- 重写所有 v1 文档/示例产物（仅在需要时迁移）。

### 1.2 成功指标（M8 实测，Linux/aarch64 Xvfb 软件渲染）

同机 v1 vs v2（release）实测，完整数据与可重复脚本见 `https://github.com/invince/YAET-v2/wiki/Perf-Baseline` /
`docs/perf-baseline.json`：

| 指标 | v1 | v2 | 预算门禁 |
|---|---|---|---|
| 冷启动到窗口（3 次中位） | 427 ms | 164 ms | +50% 或 +150 ms |
| 空载常驻内存（进程树 RSS） | 789.0 MB / 6 进程 | 463.3 MB / 3 进程 | +10% 或 +60 MB |
| 终端输入回显（本地 PTY，20 键中位） | 11.65 ms | 10.0 ms | +50% 或 +5 ms |
| 5 SSH + 1 SFTP + 1 VNC 内存增量 | +429.7 MB | +285.6 MB | +20% 或 +80 MB |
| 安装载体体积 | Electron 203.2 MB + renderer 8.8 MB | 单二进制 56.5 MB | +25% 或 +8 MB |

测量口径与命令见 `https://github.com/invince/YAET-v2/wiki/Perf-Baseline` §2；门禁 `scripts/bench/check.cjs`
（CI `perf-gate` job）。**待办**：真实桌面（GPU 合成）复测、Windows/macOS 冷启动与包体、
三平台功能清单覆盖率。

## 2. 关键决策

| # | 决策 | 状态 | 说明 |
|---|---|---|---|
| D1 | Rust 重写后端，Tauri 2 做壳 | 已定 | 完全重做路线 |
| D2 | 复用 v1 的 Angular 代码，通过桥接层接 Tauri IPC；不重写 UI | 已定 | 只做 IPC 桥接适配与必要的 WebView 兼容修复 |
| D3 | 内置连接器编译为 Rust crate + registry；外部插件走**独立进程**（sidecar，stdio JSON-RPC），后续可增 WASM 载体 | 已定 | 插件隔离模型保留，不做 in-process 插件 |
| D4 | 不提供 v1 JS 插件运行时兼容，不嵌 Node | 已定 | 提供 v2 插件 SDK 与迁移说明 |
| D5 | JSON 配置格式与 v1 保持一致；用户目录用 `~/.yaet2` | 已定 | 见 §5.1；迁移=从 `~/.yaet` 读取/复制 |
| D6 | RDP / VNC 协议在 Rust 后端实现，前端只渲染与输入 | 已定 | 详见 §3.2；VNC 编码覆盖/性能不达标时以 v1 前端方案作为退路（M0/M6 spike 验证） |
| D7 | 使用新的 appId / bundle identifier：`io.github.invince.yaet` | 已定并落地 | 与 v1 的 `io.github.invince` 区分，可并存安装；发布仓库 `invince/YAET-v2`，更新签名密钥见 release workflow secrets |

## 3. 目标架构

```
YAET-v2/
├─ Cargo.toml                  workspace
├─ src-tauri/                  Tauri 2 壳
│                               窗口/多窗口、托盘、菜单、快捷键、dialog、通知、
│                               剪贴板、单实例、deep-link、自定义协议、updater
├─ crates/
│  ├─ yaet-core/               领域模型、原子配置存储、profile/proxy/tunnel/known_hosts
│  ├─ yaet-cipher/             v0/v1/v2 密文兼容、master key 轮换（rewrap）
│  ├─ yaet-keyring/            OS keyring + 0600 文件回退，身份与 v1 keytar 一致
│  ├─ yaet-policy/             规则、匹配器、decide()、grants、approval queue
│  ├─ yaet-audit/              JSONL 审计、保留期、脱敏
│  ├─ yaet-exec/               执行生命周期：ingress → decision → approval → result
│  ├─ yaet-connectors/         连接器 registry 与各实现（按需拆子 crate）
│  ├─ yaet-tools/              agent 工具（共享表，当前 49 个）与 human ops
│  ├─ yaet-ai/                 provider、chat、工具白名单、用量统计
│  ├─ yaet-surfaces/           mcp / acp / cli（clap），复用同一二进制
│  ├─ yaet-plugin/             插件 SDK + 宿主 + 插件 RPC
│  └─ yaet-session/            会话、录制（asciinema）、池与回收
├─ front/                      Angular 前端（从 v1 迁移）+ Tauri IPC 桥
├─ plugins/                    v2 外部插件示例
├─ integration/                Docker 集成环境 + fixtures + 跨 crate 集成测试
├─ front/e2e/                 Tauri e2e (WebdriverIO + tauri-driver)
└─ docs/
```

### 3.1 运行时与并发

- 使用 tokio 异步运行时（Tauri 同为 tokio）。
- 长连接（SSH/串口/隧道/终端）为 tokio task；终端输出通过 `Channel` 或事件流直接推送给前端。
- 禁止在 async 线程里做阻塞 I/O；PTY 读取等用专用阻塞线程或 `spawn_blocking`。
- 前端与 Rust 的契约集中在 `src-tauri` 的 command 层 + 事件层，业务层不依赖 Tauri。

### 3.2 连接器选型（候选，M0/M3 验证）

| 连接器 | 候选实现 | 备注 |
|---|---|---|
| 本地终端 | `portable-pty` | 替代 node-pty；无 Electron sandbox/NoNewPrivs 约束 |
| SSH / exec / 隧道 | `russh`（或 `ssh2`/libssh2） | 需验证算法协商、agent、known_hosts、代理、2FA、重连 |
| SFTP / SCP | `russh-sftp` / 远端 exec | 与 v1 sftp/scp 行为对齐 |
| Telnet | tokio TCP + telnet 协商 | 代理支持 |
| 串口 | `serialport` | 枚举、权限、热插拔 |
| FTP | `suppaftp` | FTPS / proxy |
| Samba | `smb` crate（或 pavao） | 成熟度风险，需 spike |
| WinRM | WSMan + NTLM（reqwest 生态） | 风险最高，需 spike |
| VNC | Rust RFB 客户端（`vnc-rs` 或自实现）+ 前端 canvas 渲染 | 需验证编码覆盖（Raw/CopyRect/Hextile/Zlib/Tight/JPEG 等）与性能；不达标退路：v1 的 noVNC 前端路径 |
| RDP | `ironrdp`（IronRDP）后端 + 前端 canvas 渲染 | v1 的 `ironrdp-wasm` 即 IronRDP 编译为 wasm，原生 Rust 侧有同一套 crate（会话、图形更新、输入、剪贴板） |

D6 说明：v1 的 RDP/VNC 后端插件只是 WebSocket/协议代理，实际解码与渲染在 WebView 里用 `ironrdp-wasm` 与 `noVNC` 完成。v2 按已定方向把协议收进 Rust 后端：后端解码后通过 Tauri channel 向前端推送图形更新（矩形/patch 或帧），前端 canvas 只负责绘制，并把键鼠/剪贴板/尺寸变化回传。RDP 用成熟度较高的 IronRDP；VNC 的 Rust 生态较弱，编码支持与延迟在 M0 先做原型验证，M6 正式实现，若无法达到体验对等则退回前端渲染方案并在文档中记录例外。

**D6 例外记录（2026-12-30，M6）**：VNC 当前采用退路方案——`src-tauri/src/vnc.rs` 只做 WebSocket ↔ TCP 代理，解码与渲染仍在 WebView 里由 `front/plugins/vnc-remote-desktop` 的 noVNC 1.6.0 完成，前端 canvas 绘制、键鼠/剪贴板/缩放仍走 noVNC。RDP 同样是 `src-tauri/src/rdp.rs` 做 RDCleanPath 代理 + TLS/TOFU 指纹，前端 `ironrdp-wasm` 解码渲染。原因：Rust 侧 VNC 编码覆盖（Raw/CopyRect/Hextile/Zlib/Tight/JPEG 等）与延迟尚未验证；目前优先保证与 v1 体验对齐。**待办**：VNC 编码覆盖/延迟基准测试、Docker VNC/RDP 集成测试、按测得数据决定是否改回 Rust 解码。详见 `docs/migration/m6-status.md`。

### 3.3 插件模型

- 内置 11 类连接器以 Rust crate 实现，经 registry 注册（对应 v1 `runtime/connectors` 的概念）。
- 外部插件：v2 SDK + 独立进程（sidecar 可执行文件，stdio JSON-RPC；由宿主启动/回收），声明权限；插件前端继续用沙箱 iframe + 独立 origin。WASM 组件作为后续可选载体，首个正式版不做。
- 插件声明权限/依赖并在宿主侧校验；不可信插件不得直接访问宿主内存或未声明能力。宿主负责超时、空闲回收、崩溃重启与 `requestId` 转发。

## 4. 必须继承的安全语义（验收硬指标）

以下来自 v1 的边界/安全规则，v2 要用 Rust 测试逐条固定：

1. **执行层拥有生命周期**：适配器只声明意图；agent 调用走 `runTool`，人类操作走 `humanExecution`；适配器不能自行写审计或做策略决定。
2. **唯一 approval queue**：无 UI、窗口后台、队列满、请求中止 → 立即拒绝，不得退化成超时/警告。
3. **agent 接口只收 profile**：不得接受手工 `host/port/username/password/privateKey`，拒绝码 `MANUAL_CREDENTIALS_FORBIDDEN`；host-key 错误报 profile 而非地址。人类路径（GUI、CLI known-hosts）仍可手工字段。
4. **`deny` 是地板**：grants 只能把 `ask` 变成 `allow`；builtin 规则可调参不可删除；策略缺失/损坏回退严格表。
5. **审计 fail-closed**：特权操作写不出审计行就不执行。日志语义：allow=3 行（ingress→decision→result，同一 requestId）、deny=2 行（ingress→decision）、未知工具=2 行（ingress→result）。
6. **策略/授权文件本机化**：`policy.json`、`policy.grants.json` 不参与云同步。
7. **插件隔离**：后端独立进程/WASM，前端 iframe 独立 origin；插件 RPC 只放行声明通道。
8. **加密单一入口**：未知 `vN:` 前缀报 `CIPHER_VERSION_UNSUPPORTED`；master key 轮换只 rewrap DEK，不改写正文。

## 5. 数据与迁移

### 5.1 配置目录

- 已定（D5）：**JSON 文件格式/schema 与 v1 保持完全一致**，用户目录改为 `~/.yaet2`（与 v1 `~/.yaet` 并存，不互相覆盖）。
- 目录约定：
  - production：`~/.yaet2`
  - development：`~/.yaet2-debug`（与 v1 的 `.yaet-debug` 隔离规则一致）
  - e2e：`$YAET_HOME/.yaet2`（临时目录）
  - `YAET_HOME` 环境变量覆盖基础目录；MCP/ACP/CLI 与 GUI 读同一目录。
- 迁移：首次启动或显式 `import-v1` 从 `~/.yaet` 读取 v1 JSON（格式相同，直接解析/复制），写入 `~/.yaet2` 前备份；不修改 v1 目录。两版可并存，各写各的目录。

### 5.2 需导入/读取的 v1 内容

- `profiles.json`、`settings.json`、`policy.json`、`policy.grants.json`、`known_hosts`、`cloud.json`、`tunnels.json` 等（以 v1 `runtime/services/envConfig.js` 与各 service 为准）。
- 迁移器要有真实 v1 样本 fixture，并对原子写、损坏输入回退做测试。

### 5.3 凭据与密文兼容

- production 的 keyring 身份**复用 v1**：service `io.github.invince.YAET`、account `ac13ba1ac2f841d19a9f73bd8c335086`（见 v1 `runtime/services/envConfig.js` 的 `getKeytarIdentity()`），这样复制过来的密文无需重新输入 master key，v1/v2 也能读同一密钥。
- development 使用独立身份（`io.github.invince.YAET.v2.debug` / `local-v2-debug`），保证调试不会读写 production 密钥。
- 密文格式兼容 v1 `runtime/services/cipherFormat.js`：
  - v0/v1：CryptoJS AES-CBC（`Salted__` OpenSSL 格式）
  - v2：PBKDF2-HMAC-SHA256（600k，最低 100k）+ AES-256-GCM 的 DEK/KEK 信封
- 在 Rust 实现解密/加密/rewrap，并用 JS 与 Rust 双端生成的 golden vectors 锁定（含错 key、篡改、未知版本）。
- 没有系统 keyring 的环境保留 `~/.yaet2/.keyring.json`（0600）回退语义；从 v1 导入时可按需读取 `~/.yaet/.keyring.json` 作为凭据来源回退。

### 5.4 v1 外部插件与 MCP/ACP 客户端

- v1 JS 外部插件不兼容，发 v2 插件 SDK 与说明。
- MCP/ACP 客户端配置改为指向 v2 二进制；协议消息格式与行为保持兼容（初始化、工具列表、错误码、stdio 不夹带日志）。
- Agent 工具表与 policy verbs 逐一对齐（参考 v1 `runtime/tools/shared/` 与 `runtime/policy/action.js`；当前 49 个共享工具）。

## 6. 里程碑

| 阶段 | 内容 | 出口标准 |
|---|---|---|
| M0 | 仓库骨架、Cargo workspace、Tauri 窗口、Angular 桥接、打包与更新器探针、WebView 兼容 spike（xterm/noVNC/IME/剪贴板） | 三平台能构建并运行本地 PTY + xterm；spike 结论记录到 docs — **基本完成**（Windows/macOS 真机手测与干净环境基线待补） |
| M1 | `yaet-core`：原子配置存储、profile/proxy/tunnel/known_hosts、v1 导入器；`yaet-cipher` + `yaet-keyring` | 真实 v1 数据迁移通过；密文 golden vectors 全绿 — **已完成** |
| M2 | `yaet-exec` + `yaet-policy` + approval queue + `yaet-audit` + 核心 agent 工具 | 三行/两行审计、fail-closed、deny 地板、profile-only 测试全绿 — **已完成** |
| M3 | SSH 连接器闭环：PTY、exec、SFTP、SCP、端口转发、代理、known hosts、会话池/重连/录制 | **已完成**。SSH 功能对照表见 `docs/migration/m3-ssh-parity.md`；Docker 集成测试（sshd）通过 |
| M4 | `yaet-surfaces`：MCP / ACP / CLI 原生实现；AI chat 与 provider 接入 | v1 的 MCP/ACP 客户端可指向 v2；stdio 行为测试通过 — **已完成**（AI chat 多会话未 e2e） |
| M5 | Telnet、串口、FTP、Samba、WinRM + 文件浏览器组件 | 每类连接器有集成/演示路径；Samba/WinRM 风险已关闭 — **基本完成**（WinRM 行模式终端已接；Telnet 真机通过 2027-01-02；插件连接器 WebDAV/S3 真机通过；FTP/Samba 真机 DSM 通过；串口仅 PTY 模拟测试，无真机手测（不做）） |
| M6 | RDP、VNC 远程桌面：Rust 后端协议/解码 + 前端 canvas 渲染（连接/输入/剪贴板/缩放） | 与 v1 远程桌面体验对齐；VNC 编码覆盖与延迟达标（否则记录退回前端渲染的例外）— **已完成**（D6 退路例外已记录，剩余对比基准非阻塞；真机 VNC/RDP 均通过 2027-01-02） |
| M7 | 云同步（git）、设置备份、托盘/菜单/快捷键/通知、自动更新、v1→v2 迁移向导 | RC 构建、三平台安装包、迁移路径演练通过 — **代码与发布流水线完成**；首次 `yaet2-v8.3.0` 四平台产物发布验证收尾（macOS 公证 / Windows WebView2 检测待补） |
| M8 | Beta 发布、e2e 全平台回归、插件 SDK v2、性能复测 | 性能指标达标，文档更新，v1 进入维护模式 — **进行中**（插件运行时/SDK v2、同机性能基线与 CI 门禁、三平台 e2e——Linux/Windows 真壳 + macOS Playwright mock-shell——已落地；Beta 发布演练、真机手测清单、安全回归补齐待做） |

估算（参考，单人不确定度大）：Rust 后端 + 复用 Angular 约 5–8 个月；连 UI 一起重写 7–10 个月。2–3 人并行可在 3–5 个月推进到 M8，其中 M0–M3 是主链路不可并行压缩太多，M5/M6/前端适配/打包可并行。

## 7. 测试策略

- **单元/边界测试**：`cargo test`（或 nextest）。把 v1 的 `*.spec.js` 中的安全语义逐条翻译成 Rust 测试，作为对等验收；不要只靠手测。
- **密文/迁移 golden tests**：固定 fixture，禁止随实现改动而改期望值。
- **连接器集成测试**：复用 v1 `test/integration/docker-compose*.yml`（sshd、ftp、samba、telnetd、vnc、rdp、git-remote、cloud），Rust 侧跑集成用例。
- **e2e**：tauri-driver（Windows/Linux）驱动真实应用；macOS 无原生 WebDriver，需定方案（降级为前端 Playwright + mock shell，或人工清单）。
- **必测清单**：终端（本地/SSH/Telnet/串口）、中文输入法、剪贴板（含 native paste 语义）、拖拽上传、通知、托盘、全局快捷键、文件对话框、备份导入导出、插件安装与 iframe RPC、自动更新、MCP/ACP/CLI stdio。
- **性能基准**：把 §1.2 的指标做成可重复脚本并进 CI/发布检查。

## 8. 发布、更新与 v1 迁移

- 包格式：Windows NSIS、Linux AppImage + deb、macOS dmg + zip。
- `tauri-plugin-updater`：签名密钥 + GitHub release + `latest.json`；渠道保持 latest / prerelease。
- v2 使用新 appId/bundle identifier `io.github.invince.yaet`（v1 为 `io.github.invince`），二进制名 `yaet`（方便 GUI/CLI/MCP/ACP 同一入口），允许与 v1 并存安装；两版各写各的配置目录，无并发写冲突。应用显示名/更新签名密钥/发布仓库待定。
- macOS 签名与公证、Windows WebView2 运行时检测/静默安装、Linux WebKitGTK 依赖需在 M0/M7 验证。

### 8.1 v1 -> v2 迁移（摘要）

- v1 无法自动升级到 v2（更新器与包标识不同）：采用一次性安装 + 迁移向导。
- 配置目录：v1 `~/.yaet` / `~/.yaet-debug`，v2 `~/.yaet2` / `~/.yaet2-debug`（两版并存，互不覆盖）。
- 导入内容：profiles / secrets / tunnels / known_hosts / settings / cloud / ai 等 v1 JSON 数据（格式保持兼容，见 5.2）；从 `~/.yaet` 读取并写入 `~/.yaet2` 前备份，不修改 v1 目录。
- 密钥：keyring 复用 production 身份，正常情况下无需重新输入 master key；无系统 keyring 的环境保留 `~/.yaet2/.keyring.json`（0600）回退语义，必要时可从 `~/.yaet/.keyring.json` 读取作为导入来源。
- 插件：v1 JS 插件不直接兼容 v2（v2 使用 sidecar JSON-RPC + iframe 前端模型），需按 v2 插件 SDK 移植。

## 9. 风险与缓解

| 风险 | 影响 | 缓解 |
|---|---|---|
| WebKitGTK 与 xterm WebGL/noVNC/RDP/IME 的兼容性 | Linux 可能不可用 | M0 先做 spike；准备降级渲染方案（canvas/软件渲染、字体/输入法适配） |
| 连接器功能对等（ssh 算法、known_hosts、proxy、2FA、SFTP 细节；WinRM/SMB/Serial/RDP/VNC） | 最大工作量或功能缺失 | 先 M3 SSH 闭环；每个连接器有对照清单和集成环境；Samba/WinRM 提前 spike |
| 安全语义在重写中遗漏 | 安全回退 | 以 v1 的 spec 为验收翻译成 Rust 测试；边界测试进 CI |
| keyring/cipher 兼容出错 | 老用户密钥丢失 | golden vectors + 真实 fixture + 迁移演练；未知格式显式失败不猜 |
| v1 JS 插件生态断裂 | 用户迁移成本 | v2 SDK + 迁移文档；明确发布说明 |
| WebView 跨平台差异 | 行为不一致 | 三平台 CI + 必测清单；避免依赖 Chromium 专有 API |
| 重写期间同时维护 v1 | 人力分散 | v1 冻结新特性，只修 bug；v2 按里程碑推进 |
| 测试安全网不足 | 回归 | 同步重建测试体系；连接器集成环境复用 v1 docker |
| e2e 在 macOS 缺 WebDriver | 覆盖缺口 | 明确降级方案并在 M0 定 |

## 10. 开放问题（实施前需拍板）

1. 应用显示名已定：**Yet Another Endpoint Toolkit（YAET）**；发布仓库与更新签名密钥已定（`invince/YAET-v2` + release secrets），渠道规则为 tag 含 `-` 即 prerelease。
2. macOS e2e 策略与四平台（Linux x86_64/arm64、Windows x64、macOS arm64）CI 矩阵：**已定并落地（M8）**——Linux/Windows 真壳（tauri-driver + WebKitWebDriver/msedgedriver），macOS 无原生 WebDriver 采用 Playwright + mock shell 降级（计划 §7）；`e2e.yml` 跑三平台真壳/降级套件，`ci.yml` 的 `e2e-mock` 在 PR 上跑三平台渲染器回归。详见 `docs/migration/m8-e2e.md`。
3. v1 功能范围的"必须对等"清单，以及可延期项：插件运行时/SDK（M8）、WinRM 交互终端、VNC/RDP Rust 解码（D6 例外已定）。
4. D6 退路：已按实测决定维持前端 noVNC / ironrdp-wasm 解码（见 `docs/migration/m6-status.md` / `docs/migration/m6-benchmark.md`）；待补输入往返延迟与多编码/帧率对比。

## 11. v1 参考位置

- 入口与壳：`back/src/host/electron/electronMain.js`、`preload.js`、`adapter/ipc/*`、`adapter/protocol/pluginProtocol.js`
- 运行时：`back/src/runtime/{execution,policy,audit,tools,connectors,services,core,credentials,exec,session}`
- 协议入口：`back/src/adapter/{mcp,acp,cli}`
- 连接器实现：`plugins/*/backend`
- 安全语义与测试：`back/src/runtime/boundary.spec.js`、`runtime/policy/*.spec.js`、`runtime/execution/*.spec.js`、`runtime/core/plugin*.spec.js`
- 文档：`docs/execution-lifecycle.md`、`AI-Integration.md`、`docs/plugin-development.md`、`docs/headless-cli.md`、`AGENTS.md`
- 集成环境：`integration/docker-compose*.yml`
