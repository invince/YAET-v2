# M0 — 骨架、Angular 桥接与兼容性 Spike

> 对应 issue #1（里程碑 M0）。本文件记录 M0 当前进度、环境验证结论与待完成 spike。
> 日期：2026-12-27（2026-12-31 更新）

## 已完成

### Rust workspace 与核心 crate

- `Cargo.toml` workspace：`crates/yaet-core`、`crates/yaet-connectors`、`src-tauri`
- `yaet-core`：D5 配置目录语义
  - production `~/.yaet2` / development `~/.yaet2-debug` / e2e `$YAET_HOME/.yaet2`，`YAET_HOME` 覆盖
  - 单测覆盖默认值、dev 隔离、e2e、非法 `YAET_ENV` 回退
- `yaet-connectors::local`：本地 PTY（`portable-pty` 0.9）
  - spawn 本地 shell、读/写、resize、kill
  - 单测：真实 `/bin/sh` 往返输出与退出码、resize 生效

### Tauri 壳（`src-tauri`）

- Tauri 2 配置：`identifier = io.github.invince.yaet`、`productName = YAET`、前端目录 `../front/dist/yaet/browser`
- 命令：`app_info`、`pty_open`、`pty_write`、`pty_resize`、`pty_close`
- PTY 输出通过 `tauri::ipc::Channel` 流式发送，数据以 base64 编码避免 JSON 数字数组开销
- 会话状态表 `PtyState`，会话退出时自动从表中清理
- capability：`core:default`；图标由 v1 资源生成
- `capabilities/default.json` 已建立，后续按需增加权限

### Angular 前端（`front`）

- Angular 22（与 v1 同版本线）+ zone.js，production build 通过
- `src/app/bridge/tauri-bridge.ts`
  - `window.yaet`：v2 类型化桥（`info`、`pty.open/write/resize/close`、事件）
  - `window.electronAPI`：v1 兼容形状（`platform`、`apiPort`、`apiBaseUrl`、`send/invoke/on/removeAllListeners/pluginRpc`）
  - 沿用 v1 preload 的 core channel 白名单；未移植的通道显式报 `... is not implemented` 而不是静默成功
  - 已实现本地终端相关通道转换：`session.open.terminal.local`、`session.close.terminal.local`、`terminal.input`、`terminal.resize`
- `TerminalComponent`：xterm.js + FitAddon + WebLinksAddon + WebGL（失败回退 DOM/canvas）、ResizeObserver 驱动 resize、输入→回显延迟展示
- 浏览器直接打开时显示 browser preview（提示需要 Tauri 运行时），不崩溃

### CI 骨架

- `.github/workflows/ci.yml`（当前）：
  - `frontend`：`npm ci && npm run build`（front）
  - `rust-test`：cipher JS golden + `cargo test`（core/cipher/keyring/connectors/policy/audit/exec/tools/session）
  - `tauri-check`：三平台矩阵（Linux/Windows/macOS）`cargo check -p yaet2`
  - `bundle-probe`：Ubuntu 上 `tauri build --debug --bundles deb`（关闭 updater 产物避免 CI 需要签名 key）
- `.github/workflows/release.yml`：`yaet2-v*` tag 触发四平台构建并发布 GitHub Release + `latest.json`

## 验证记录（本机，已安装系统开发包）

- `cargo test -p yaet-core -p yaet-connectors`：6 passed
- `npm --prefix front run build`：通过，initial bundle 约 558 kB raw / 124 kB transfer
- `npx tauri info`：`webkit2gtk-4.1 2.52.6`、`rsvg2 2.58.0` 均通过；tauri 2.13.1 / tauri-build 2.8.1 / wry 0.58.2
- `cargo check -p yaet`：通过（无警告）
- `npx tauri build --debug --bundles deb`：通过，产出 `YAET_0.1.0_arm64.deb`（41.54 MiB）（早期骨架版本；现版本 `8.3.0`）
- 在 Xvfb 1280x800 软件渲染下真实启动 `target/debug/yaet`：
  - 窗口标题 YAET v0.1.0（后续改为 YAET2），顶部 `linux (aarch64)`，configDir 为 `$YAET_HOME/.yaet2`
  - 本地 shell 自动连接（`status: connected`），WebGL renderer 可用
  - xdotool 输入 `echo hello-yaet-m0` 收到正确回显，界面显示 `echo 6.0 ms`
  - 进程树 RSS：yaet 主进程约 172 MB + WebKitWebProcess 约 323 MB + WebKitNetworkProcess 约 47 MB（debug 构建、Xvfb 软件渲染，含本地 shell）

## 仍需在真实环境完成的 Spike

- [x] Linux WebKitGTK 基本启动 + xterm WebGL + 本地 PTY 往返（Xvfb 下已验证）
- [ ] Windows WebView2 / macOS WKWebView 真机实测；中文 IME、剪贴板、拖拽
- [x] noVNC / ironrdp-wasm 在 Tauri WebView 中的兼容性（真实 WebView 首帧/内存/CPU，见 `docs/migration/m6-benchmark.md`）
- [x] Rust 后端 VNC(RFB) / RDP(IronRDP) 解码评估：决定采用 D6 退路（代理在 Rust，解码渲染在 WebView），例外已记录
- [x] 四平台打包与 `tauri-plugin-updater` 签名流程：release workflow 覆盖 Linux x86_64/arm64、Windows x64 NSIS、macOS arm64 app+dmg，tag `yaet2-v8.3.0` 验证中
- [x] v1 性能基线复测（干净环境，Xvfb release 构建）并填入方案 §1.2

## v1 基线（初步，待干净环境复测）

在一台 Ubuntu 24.04 ARM64、Xvfb 软件渲染环境上启动 v1 Electron（`NODE_ENV=e2e`、临时 `YAET_HOME`）8 秒后采样：

- 7 个 Electron/Chromium 进程，RSS 合计约 870 MB（main 约 323 MB、renderer 约 179 MB、GPU 约 147 MB、utility 约 71 MB、两个 zygote 约 53 MB、另一个主进程约 44 MB）
- 同一台机器 Xvfb 下 M0 Tauri（debug）进程树约 543 MB（yaet 172 + WebKitWebProcess 323 + WebKitNetworkProcess 47），少于 v1 的约 870 MB / 7 进程
- 两侧均受 Xvfb 软件渲染与同机负载影响，仅作数量级参考。
- **M8 已复测**（release 构建、同机、脚本可重复）：v1 790 MB / 6 进程，v2 463 MB / 3 进程；冷启动 427→164 ms，包体 212→56.5 MB，详见 `https://github.com/invince/YAET-v2/wiki/Perf-Baseline`。真实桌面（GPU 合成）与 Windows/macOS 仍待补。

## 下一步

M1：`yaet-cipher` / `yaet-keyring` 与 v1 密文兼容、`import-v1` 迁移器。
