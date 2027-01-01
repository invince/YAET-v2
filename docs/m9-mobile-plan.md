# M9 — 移动端（Android → iOS）计划

> 状态：计划草案（2027-01-01）。前置：M0–M8（桌面版 v2，当前 stable 8.3.1）。
> 相关：`docs/milestones.md`、`docs/tauri-v2-rewrite-plan.md`、`docs/parity-matrix.md`。

## 0. 目标与原则

- **先 Android，后 iOS**。Android 全流程走通（交叉编译 → 功能 MVP → CI 出 APK → 真机冒烟）之后再启动 iOS（需要 macOS + Xcode + Apple 开发者账号）。
- **不新起仓库、不 fork 前端**：同一份 Rust 内核（`crates/yaet-*`）+ 同一份 Angular 前端 + Tauri 2 的 mobile 壳（`tauri android init` / `tauri ios init` 生成 `src-tauri/gen/{android,ios}`）。桌面端现有的 Tauri command / IPC 契约（`window.electronAPI` 兼容层）在移动端原样复用，UI 只做响应式与触控适配。
- 移动端第一版定位：**远程运维客户端** —— SSH 终端、SFTP/SCP 文件、VNC/RDP 远程桌面、以及能直接跑在网络层的连接器。平台明确做不到的东西（本地 PTY 终端、外部插件 sidecar、串口、桌面托盘类能力）第一版不做，写进「移动端差异」而不是硬塞。

## 1. 现状盘点（按代码判断可移植性）

| 能力 | 桌面实现 | 移动端结论 |
| --- | --- | --- |
| 配置存储 / 密文 / 密钥环 | `crates/yaet-core`、`yaet-cipher`、`yaet-keyring`（非桌面平台已有 `unsupported platform` 分支 → 落 `FileKeyring`） | ✅ 可用：主密钥文件放 app 私有沙箱；后续接 Android Keystore / iOS Keychain |
| 配置目录 | `crates/yaet-core/src/paths.rs` 用 `dirs::home_dir()` → `~/.yaet2`，`YAET_HOME` 可覆盖 | ⚠️ 需改动：移动壳启动时把 `YAET_HOME` 设为 app 数据目录（Android `filesDir`、iOS `Application Support`），或给 `paths.rs` 加 mobile 分支 |
| SSH 终端 / SFTP / SCP | `russh` + `russh-sftp` + `rustls(ring)` | ✅ 应有（需 `cargo ndk` 交叉编译验证 ring/aws-lc 之类 C 依赖） |
| 本地终端 PTY | `crates/yaet-connectors/src/local.rs`（`portable-pty` openpty/fork） | ❌ 大概率不可用：Android 应用沙箱 forkpty 受 SELinux 限制；M9.0 spike 定性，不行则移动端隐藏「本地终端」 |
| Telnet / FTP / SMB / WinRM | `telnet.rs`、`suppaftp`、`smb2`、`winrm-rs` | 🟡 纯网络协议，理论上可移植；`smb2` 需试编译；WinRM 只有命令执行（无交互终端） |
| 串口 | `serial2`（`/dev/tty*`） | ❌ 移动端第一版不做（Android 要走 USB OTG + UsbManager；iOS 无通用串口） |
| VNC / RDP | `crates/yaet-ops/src/{vnc,rdp}.rs` 代理 + noVNC / ironrdp-wasm 前端 | ✅ 代理是 tokio TCP/WS，能跑；前端要加触控手势 |
| 端口转发 / 隧道 | `yaet-ops` tunnels（policy 审批） | 🟡 可跑，但 Android 后台会被杀 → 第一版只支持前台运行（后续前台服务通知） |
| 云同步（git） | `crates/yaet-ops/src/cloud.rs` 直接调 `git` CLI（`Command::new("git")`） | ❌ 移动端没有 `git` 可执行文件 → 需换实现（`git2` 或 Gitea/GitHub HTTP API 重写 plan/upload/download）；第一版先不做 |
| 外部插件（sidecar） | `crates/yaet-plugin` 需要 spawn 外部可执行 | ❌ Android/iOS 禁止任意可执行 → 移动端禁用外部插件与「安装示例插件」，只保留 bundled 连接器 |
| 托盘 / 应用菜单 / 全局快捷键 | `src-tauri/src/desktop.rs`、`tauri-plugin-global-shortcut` | ❌ 桌面专属 → 用 `cfg` 门控，mobile 不编译 |
| 系统通知 | `tauri-plugin-notification` | ✅ 支持（Android 13+ 需 `POST_NOTIFICATIONS` 运行时权限） |
| 自动更新 | `tauri-plugin-updater` + `latest.json` | 🟡 移动端走各自渠道（APK 分发 / TestFlight / App Store）；桌面 updater 不参与 |
| MCP / ACP / CLI（headless） | `yaet-surfaces` | ❌ 移动端第一版不做（无 stdio 用户入口）；后续可选本地 HTTP MCP |

## 2. 关键改造点

1. **配置目录**：`paths.rs` 加「基础目录可由宿主注入」的入口（移动壳在 `setup` 里设置 `YAET_HOME` 指向 app 数据目录），`FileKeyring` 落在同一沙箱目录（保持 0600 语义，Android 用 `chmod 600` 需验证 app 沙箱内是否生效，必要时改为仅 app uid 可读的目录）。
2. **桌面专属功能门控**：`desktop.rs`（托盘/菜单/快捷键）、`tauri-plugin-global-shortcut`、`tauri-plugin-updater`、`window.close → 托盘` 等用 `#[cfg(desktop)]` / `cfg!(target_os = ...)` 包起来；`tauri.conf.json` 里 mobile 不支持的插件配置要拆到 desktop 专属配置块（Tauri 支持 `tauri.android.conf.json` / `tauri.ios.conf.json`）。
3. **前端响应式**：`front/src/app` 的侧栏改抽屉、底部 tab、安全区（notch/home indicator）、终端软键盘工具条（Esc/Ctrl/Tab/方向键/粘贴）、VNC/RDP 触控（单指拖=鼠标、双指滚动/缩放）、列表/表单触控目标 ≥44px；桌面宽屏布局不变。
4. **文件导入/导出**：SSH 私钥、`known_hosts`、v1 配置包改用移动文件选择器（Tauri dialog / Android SAF / iOS Documents），不再假设 `~/.ssh` 可读。
5. **明文协议要显式开**：Telnet/VNC/RDP/FTP/SMB 是明文或自签证书；Android 需 `network_security_config.xml` 允许 cleartext（针对用户填的 LAN 地址），iOS 需要本地网络权限（`NSLocalNetworkUsageDescription`，iOS 14+ 首次弹窗）。
6. **权限最小化**：只申请 `INTERNET`（+ 通知）。不申请存储权限（用 SAF/document picker）。

## 3. 分阶段

### M9.0 — 可移植性 spike（1 周量级）
- `tauri android init` 生成 `src-tauri/gen/android`，`tauri android dev` 起一个空壳页面。
- 用 `cargo ndk -t arm64-v8a` 把 workspace 里移动端需要的 crate（`yaet-core/cipher/keyring/policy/audit/exec/tools/ops/session/connectors/ai/surfaces`）全部编一遍，记录编不过的依赖（ring/smb2/serial2/portable-pty 等）。
- 判定三件事：**本地 PTY 能不能用**、**sidecar 插件在 Android 上是否彻底不可行**、**git CLI 方案如何处理**。
- 产出：`docs/migration/m9-spike.md`（结论 + 依赖清单 + CI 需要的工具链），决定 MVP 范围。

### M9.1 — Android MVP（远程运维客户端）
- 移动壳接入：`main.rs` 加 `#[cfg_attr(mobile, tauri::mobile_entry_point)]`，`YAET_HOME` → app 数据目录，密钥环走 `FileKeyring`（首次启动生成/导入主密钥）。
- 前端：响应式布局 + 触控终端工具条 + 首页（profiles 列表/搜索）。
- 能力：SSH 终端（含 host-key 确认、密钥认证、密码）、SFTP/SCP 文件浏览/上传/下载、本地 profile 增删改。
- 权限：`INTERNET`。
- 验收：真机（或模拟器）连上局域网 sshd，输入回显、文件浏览、断线重连；APK 能被 CI 构建出来。

### M9.2 — Android 完整功能
- VNC / RDP 远程桌面（代理 + noVNC/ironrdp-wasm + 触控）。
- Telnet / FTP / SMB（能编能跑就带上）；WinRM 命令执行。
- 隧道/端口转发（前台运行 + 通知；不做后台常驻）。
- 云同步：实现移动端可行的方案（`git2` 或 HTTP API），或明确标为「移动端暂不支持」。
- 生物识别解锁（可选，`androidx.biometric` 或 Tauri 插件）+ 通知。

### M9.3 — Android 发布
- CI：ubuntu runner + Android SDK/NDK，`tauri android build --apk` 产出 debug/release APK，签名走 GitHub Secrets。
- 版本/渠道：跟随 `yaet2-v*` tag 或单独 `yaet2-android-v*`；侧载分发（不走 Play 也可）。
- 冒烟：`adb` 脚本（安装、启动、截图、logcat 断言）；真机手测清单（键盘输入法、剪贴板、横竖屏、深色模式）。

### M9.4 — iOS MVP
- 前置：macOS runner + Xcode + Apple 开发者账号、Team/Provisioning、`tauri ios init`。
- 相同内核（`aarch64-apple-ios` 交叉编译）、Keychain 存主密钥、WKWebView 前端（同一套 Angular 构建）、Documents 导入。
- iOS 专项：`NSLocalNetworkUsageDescription`、WKWebView 软键盘与 xterm 适配、安全区、后台限制说明。
- 验收：iOS 模拟器 + TestFlight 内测，SSH 终端 + SFTP + VNC/RDP 可用。

### M9.5 — iOS 发布
- CI（macos runner）出无签名 archive 校验编译；签名/上传 TestFlight 手动或走 `fastlane`。
- App Store 隐私清单（`PrivacyInfo.xcprivacy`）、审核说明（远程运维工具）。
- 文档：移动端支持矩阵 / 限制说明。

## 4. 移动端差异（第一版明确不做）
- 本地 PTY 终端（Android 沙箱限制，spike 定性）。
- 外部插件（sidecar）与插件市场；只保留 bundled 连接器。
- 串口；WinRM 交互终端；桌面托盘/菜单/全局快捷键/自动更新。
- MCP/ACP/CLI headless 入口；v1 数据导入向导（移动端没有 `~/.yaet`）。

## 5. 风险与待定

| 风险 | 影响 | 应对 |
| --- | --- | --- |
| `ring`/`openssl` 类 C 依赖交叉编译失败 | 整个 crate 图编不过 | M9.0 先验证；必要时换 pure-Rust provider 或 `aws-lc-rs` |
| Android 沙箱不允许 forkpty | 本地终端无法提供 | 移动端隐藏该功能（已经是「差异」） |
| 明文协议 + 本地网络访问被系统阻断 | Telnet/VNC/RDP 在 LAN 不可用 | Android `network_security_config` + iOS 本地网络权限；文档写清 |
| iOS 需要 macOS + 开发者账号/审核 | 排期与成本 | 放在 Android 之后；先用模拟器/TestFlight 内测 |
| 前端 Angular 桌面布局在手机屏不可用 | 体验差 | M9.1 单独做移动布局与终端键盘条，不共用桌面导航 |
| `git2` 替换 `git` CLI 成本 | 云同步延期 | 云同步 M9.2 才做，可先标记不支持 |

## 6. 交付物
- `src-tauri/gen/android`（M9.0 起）、`src-tauri/gen/ios`（M9.4 起）
- `docs/migration/m9-spike.md`、本文档更新、`docs/milestones.md` M9 勾选项
- CI workflow（android / ios）与 `scripts/` 下的冒烟/打包脚本
- 真机手测清单（`docs/mobile-testing.md`）
