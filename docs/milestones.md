# YAET v2 里程碑进度

> 更新时间：2026-12-31。对照 `docs/tauri-v2-rewrite-plan.md` §6。
> 图例：`[x]` 已完成；`[~]` 部分完成 / 有明确缺口；`[ ]` 未开始。

## M0 — 骨架、Angular 桥接与兼容性 Spike

- [x] Cargo workspace + `yaet-core` / `yaet-connectors` / `src-tauri` 骨架
- [x] D5 配置目录语义（`~/.yaet2` / `-debug` / e2e / `YAET_HOME`）
- [x] Tauri 2 窗口、PTY 命令、base64 Channel 流、capability
- [x] Angular 22 前端 + `tauri-bridge.ts`（`window.yaet` + `window.electronAPI` 兼容层）
- [x] 本地 PTY + xterm WebGL（Xvfb 下真实启动、输入回显验证）
- [x] Linux WebKitGTK / noVNC / ironrdp-wasm 在 Tauri WebView 的兼容性验证
- [x] 三平台 CI check + Ubuntu bundle-probe（deb）
- [x] `tauri-plugin-updater` 签名与发布流程（4 平台 release workflow）
- [~] Windows WebView2 / macOS WKWebView 真机验证：Windows 真壳 e2e 已自动化（`e2e.yml` `windows-real-shell`，tauri-driver + msedgedriver，固定 `windows-2022` WebView2 131）；macOS 仍为 Playwright mock shell；手动 IME/剪贴板/拖拽 见 M8
- [x] 干净环境复测 v1 性能基线（`docs/perf-baseline.json`，同机 v1 Electron 42 vs v2 release）

## M1 — 核心存储、密文、密钥环、v1 导入

- [x] `ConfigStore` 原子写 + `.bak` 轮转 + 损坏回退
- [x] profiles / secrets / proxies / tunnels 模型（保留未知字段）
- [x] `known_hosts` 解析、指纹、randomart、校验、导入
- [x] tunnel 规则校验（loopback 限制、公网绑定审批）
- [x] `yaet-cipher` v0/v1/v2 + rewrap + 错误码；JS/Rust golden vectors
- [x] `yaet-keyring` production 复用 v1 身份，dev/e2e 隔离，0600 文件回退
- [x] `import_v1` 白名单迁移 + `yaet-import-v1` CLI + fixtures
- [x] M7 中的 GUI 迁移向导（preview / confirm / result）

## M2 — 执行生命周期、策略、审计、Agent 工具

- [x] `yaet-exec` 统一 `run_tool` / `run_human` 生命周期
- [x] `yaet-policy` 规则、匹配器、grants、approval queue、policy config（deny 地板）
- [x] `yaet-audit` JSONL、脱敏、截断、保留期（allow 3 行 / deny 2 行 / 未知工具 2 行）
- [x] agent 接口 profile-only 凭据守卫（`MANUAL_CREDENTIALS_FORBIDDEN`）
- [x] 共享 agent 工具 + policy verbs 对齐（当前 49 个，`crates/yaet-tools/tests/tools_tests.rs` 断言数量）
- [x] 边界守卫测试 `crates/yaet-exec/tests/boundary_tests.rs`
- [x] Tauri 命令统一经 `audit.rs::run_command` 审计包装
- [x] 从 v1 `*.spec.js` 逐条翻译剩余安全回归测试（`grants_tests.rs`、策略 sanitize/default/未加载 fail-safe、跨 surface 绕过矩阵、显式 requestId、审计保留期 0、session 缓冲/上限、ops 边界守卫）

## M3 — SSH 连接器闭环

- [x] SSH 终端 PTY、host-key 校验 / trustOnce / known_hosts pin
- [x] 代理（HTTP/SOCKS4/SOCKS5）、jumper/bastion、initPath/initCmd
- [x] SSH exec / sudo agent 工具
- [x] SFTP / SCP 文件浏览器（含 zip 上传下载）
- [x] 端口转发 -L / -R（公网绑定审批）/ -D SOCKS5 + 隧道管理 + 重连
- [x] 连接池 / 重试、会话录制（asciinema v2）+ 回放
- [x] Docker sshd 集成测试（`ssh_integration` 10、`remote_integration` 5）
- [x] SSH 指标 UI 自动化测试（`parse_ssh_metrics_output` + 错误路径、真实 sshd `ssh_metrics_reports_cpu_mem_and_disk`、`SshMetricsService` 轮询/竞态、`BottomToolbar` 展示；file-explorer Tauri 分支 spec）

## M4 — Headless surfaces 与 AI

- [x] 单一 `yaet2` 二进制承载 GUI / CLI / MCP / ACP
- [x] MCP stdio（共享工具表、resources/prompts、错误码、不夹带日志）
- [x] ACP server（initialize / session / prompt / tools / model）
- [x] CLI 子命令（mcp / acp / doctor / masterkey / known-hosts / profiles / replay / cloud）
- [x] AI provider 客户端（OpenAI compatible、SSE、重试、取消、超时）
- [x] AI chat loop 移入 `yaet-surfaces/ai_chat.rs` + GUI 工具审批桥
- [x] 补齐 `session_*`、`exec_detach` / `exec_read(pid)` / `exec_kill`
- [x] AI chat 共享工具数量对齐（v2 现有 49 个，覆盖 v1 chat 暴露的 36 个名称，含 profile/file/session/SCP 别名）；此前文档写的「仅 21 个」已过时
- [ ] `chatSessionId` / `crossSessionAccess` / `useContext` / `activeTabId` 仅接收未生效
- [ ] AI 多会话历史 / ACP-in-app 无端到端测试
- [ ] CLI `cloud upload` 有意未提供（GUI 上传），按设计保持

## M5 — 其他连接器与文件浏览器

- [x] Telnet（协商、NAWS、TTYPE、登录、代理、录制）；真机 Win11 VM 验证（2027-01-02：MobaXterm 内嵌 telnet 服务端 `.179:23`，`Win11 Telnet` profile 登录后 `hostname` → `DESKTOP-PFBDL4N`）
- [x] 串口（端口枚举、波特率/数据位/停止位/校验/流控、会话）；crate 级 PTY 对测试通过（`yaet-connectors/tests/serial.rs` 3 + `yaet-tools/tests/serial_profile_tests.rs` 2，2027-01-02 复跑 5 passed）；无 Docker 集成测试、无真机手测（非高频功能，按决定不做）
- [x] FTP / FTPS 文件浏览器 + 10 个工具 + Docker ProFTPD 集成测试；真机验证 2027-01-02（profile `DSM FTP`，DSM `192.168.220.5`，list/mkdir/write/read/list/delete 全绿，残留清理干净；坑：ftp path 要带尾斜杠）
- [x] SMB/Samba 文件浏览器 + 10 个工具 + Docker Samba 集成测试；真机验证 2027-01-02（profile `DSM SMB`，`\\192.168.220.5\backup`，list/mkdir/write/read/list/delete 全绿，残留清理干净）
- [x] WinRM：WSMan/NTLM 命令执行工具 + profile 解析；行模式终端走 **PSRP 持久 runspace**（psrp-rs 5.1.1，cd/变量跨行保留）+ 表单「安全连接（HTTPS）」开关（useHttps，自动 5985↔5986）；docker mock 集成测试（HTTPS + NTLMv2 + 消息封包）+ 真机 Win11 验证
- [x] 插件提供的连接器（WebDAV / S3 示例）——插件运行时（sidecar）已打通；WebDAV（DSM vault 列目录）与 S3（MinIO 列对象）真机实测通过（2027-01-02，beta.19）

## M6 — 远程桌面（RDP / VNC）

- [x] VNC WebSocket↔TCP 代理 + noVNC 前端（画质、缩放、剪贴板、键鼠）；真机验证 2027-01-02（profile `xubuntu-remote vnc`，Xubuntu `192.168.220.72:5901`，noVNC 渲染 XFCE 桌面）
- [x] RDP RDCleanPath 代理（TLS 1.2 + TOFU 指纹）+ ironrdp-wasm 前端
- [x] Docker x11vnc / xrdp 集成测试（`vnc_integration`、`rdp_integration`；compose 已传 `YAET_IT_RDP_HOST/PORT`）+ 真机 Win11 Pro RDP 实测（ironrdp-wasm 渲染桌面）
- [x] 代理层基准 + 真实 WebView 首帧 / 5 分钟 RSS/CPU 基准
- [~] D6：保留前端解码退路例外（已记录于 plan / `docs/migration/m6-status.md` / `docs/migration/m6-benchmark.md`）
- [ ] 输入往返延迟、多 VNC 编码组合、高变化画面帧率对比
- [ ] Rust 后端 VNC/RDP 解码（目标态，当前明确豁免）

## M7 — 云同步、系统集成、自动更新、迁移、发布

- [x] Git 云同步（git CLI、askpass、plan/upload/download、备份、冲突决策）
- [x] 设置备份归档导出/导入（zip、路径穿越防护、恢复备份目录）
- [x] 系统托盘（Show/Hide/Quit、关闭到托盘）
- [x] 应用菜单 + DevTools 仅 dev 构建启用；生产无菜单栏
- [x] 全局快捷键（可选 `general.globalShortcut`）、系统通知 + webhook
- [x] 自动更新（`tauri-plugin-updater`，启动检查 + 手动检查 + channel 设置 + 事件）
- [x] v1→v2 迁移向导（设置页第 11 个 tab，preview/confirm/result）
- [x] 4 平台发布矩阵：Linux x86_64、Linux aarch64、Windows x64 NSIS、macOS arm64 app/dmg
- [x] 单仓库 release workflow（`yaet2-v*` tag、updater 产物、`.sig`、`latest.json`）
- [x] 首次发布 tag `yaet2-v8.3.0`（签名密钥轮换为无密码新 key 并更新 repo secrets）
- [x] 4 平台发布成功：Linux x86_64/arm64 AppImage+deb、Windows x64 NSIS、macOS arm64 dmg/app.tar.gz，均含 `.sig` 与 `latest.json`
- [ ] 实机安装 + 应用内自动更新检查演练
- [ ] macOS 代码签名 / 公证；Windows WebView2 运行时检测与静默安装
- [ ] 安装包体积/启动/内存等 Release 实测记录

## M8 — Beta 发布、全平台回归、插件 SDK、性能复测

- [ ] Beta 发布流程与渠道切换（prerelease tag 规则已预留）
- [x] 全平台 e2e 回归：Linux/Windows `e2e.yml` 真壳（tauri-driver + WebKitWebDriver/msedgedriver，smoke/local-terminal/masterkey + 可选 SSH），macOS 降级 Playwright + mock shell；`ci.yml` 的 `e2e-mock` 在 ubuntu/windows/macos PR 上跑渲染器回归（10 用例本地通过，`npm run test:e2e:mock`，含 tunnel public-bind 审批桥）。CI job 已配置入仓（`957b93a`），Windows/macOS runner 首次跑通待观察；见 `docs/migration/m8-e2e.md` / `front/e2e/README.md`
- [ ] 真机手测（中文 IME / 剪贴板 / 拖拽 / 托盘 / 文件对话框）在 macOS、Windows 上执行
- [x] 插件运行时（sidecar JSON-RPC + `yaet-plugin://` iframe 前端）与 v2 插件 SDK（`crates/yaet-plugin`：manifest hash/完整性、channel 双门禁 + crown jewels、sidecar stdio JSON-RPC、capability 过滤、lazy 启动/空闲回收、`plugins.*` Tauri 命令与前端桥接；10 个 bundled 插件元数据进入 merged manifest）
- [x] 10 个 v1 bundled 插件迁入 v2 架构（前端代码与 Rust 连接器/ops 已落地；插件元数据由 `yaet-plugin` 提供，manifest 哈希与 enabled 通道经 `plugins.list` / `plugins.getMergedManifest` 暴露）
- [x] 外部插件示例与文档：`ext-plugins-example/webdav-file-explorer`（Python sidecar + 沙箱前端）、`https://github.com/invince/YAET-v2/wiki/Plugin-SDK`、Docker WebDAV 集成测试（`webdav_integration`）
- [x] 性能复测（release 构建，同机 v1 vs v2：冷启动 427→164 ms、空载 RSS 789→463 MB、进程 6→3、会话增量 430→286 MB、包体 212→56.5 MB；见 `https://github.com/invince/YAET-v2/wiki/Perf-Baseline`）
- [x] 性能基准脚本进入 CI（`scripts/bench/{apps,sessions,terminal-v1,check}.cjs` + wdio bench spec，`.github/workflows/ci.yml` 的 `perf-gate`；预算超限失败）
- [ ] 真实桌面（GPU 合成）性能复测；Windows/macOS 冷启动与包体
- [x] 安全回归测试补齐（第一/二批）：插件 frame/前端仅对已启用外部插件签发与服务（`plugins_frame_session`/`serve_frontend` 启用态校验）；`boundary_tests` 新增 3 条守卫（frame token+启用态、`plugins.rpc` 先 channel gate 后启动 sidecar、cloud sync 永不同步 `policy.json`/`policy.grants.json`）；`yaet-plugin` 新增 4 条回归（`read_verified_frontend` 拒绝 bad-id/unknown、frame session token 绑定插件且有界、禁用插件不可达/不加载、enable 后 manifest 篡改会在 discover 时被跳过且 RPC 不可达）；GUI 审批桥 mock-shell e2e：tunnel public-bind 审批弹窗 deny/allow-once 均经 `policy.approval-pending` → UI → `tunnels_resolve_approval` 断言（`front/e2e/mock/ui.spec.ts`）；既有 policy/exec/audit/plugin/channel/manifest 覆盖保持通过
- [x] 文档定稿（M8 状态/证据链）：里程碑、parity matrix、plan、`docs/migration/m8-e2e.md` 与 e2e README 对齐
- [ ] v1 进入维护模式（暂不推进）

## M9 — 移动端（Android → iOS）

> 计划：`docs/m9-mobile-plan.md`（先 Android 后 iOS；同一 Rust 内核 + 同一 Angular 前端 + Tauri 2 mobile 壳）。

- [ ] M9.0 可移植性 spike：`tauri android init`、`cargo ndk` 交叉编译 crate 图、PTY/git/sidecar 三条结论 → `docs/migration/m9-spike.md`
- [ ] M9.1 Android MVP：沙箱配置目录 + FileKeyring、SSH 终端、SFTP/SCP、响应式 UI + 终端键盘条、APK 可构建
- [ ] M9.2 Android 完整功能：VNC/RDP（触控）、Telnet/FTP/SMB/WinRM、隧道（前台）、云同步（git2 或 HTTP）、通知/生物解锁
- [ ] M9.3 Android 发布：CI 出 APK、签名、版本渠道、adb 冒烟 + 真机手测清单
- [ ] M9.4 iOS MVP：macOS/Xcode、Keychain、WKWebView、Documents 导入、本地网络权限、SSH/SFTP + VNC/RDP
- [ ] M9.5 iOS 发布：CI 编译校验、签名/TestFlight、隐私清单与审核说明

移动端第一版不做：本地 PTY 终端（Android 沙箱限制）、外部插件 sidecar、串口、WinRM 交互终端、桌面托盘/菜单/快捷键、MCP/ACP/CLI headless。

## 当前结论

- **M0–M4 基本完成/已收尾**；M0 已收尾（性能基线在 `docs/perf-baseline.json`，Windows 真壳 e2e 自动化；macOS 真机手测留在 M8）。
- **M5 完成**：WinRM 行模式终端已接（winrm-rs 3.1.0 修 Create SOAP），WebDAV/S3 示例插件可安装并连接。
- **M6 完成并记录 D6 退路例外**，剩余的是非阻塞的对比基准。
- **M7 代码与发布完成**，`yaet2-v8.3.0` 四平台产物已发布；缺实机安装/更新演练、macOS 公证、Windows WebView2 检测。
- **M8 进行中**：插件运行时/SDK、同机性能基线与 CI 门禁、三平台 e2e（Linux/Windows 真壳 + macOS Playwright mock-shell）、首批安全回归/文档定稿已落地；Beta 发布演练、macOS/Windows 真机手测清单、GPU/跨平台性能复测仍待做；v1 维护模式暂不推进。
- **M9 计划中**：移动端 Android → iOS，见 `docs/m9-mobile-plan.md`。
