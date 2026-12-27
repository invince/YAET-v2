# M0 — 骨架、Angular 桥接与兼容性 Spike

> 对应 issue #1（里程碑 M0）。本文件记录 M0 当前进度、环境验证结论与待完成 spike。
> 日期：2026-12-27

## 已完成

### Rust workspace 与核心 crate

- `Cargo.toml` workspace：`crates/yaet-core`、`crates/yaet-connectors`、`src-tauri`
- `yaet-core`：D5 配置目录语义
  - production `~/.yaet-v2` / development `~/.yaet-v2-debug` / e2e `$YAET_HOME/.yaet-v2`，`YAET_HOME` 覆盖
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

- `.github/workflows/ci.yml`：
  - `frontend`：`npm ci && npm run build`（front）
  - `rust-test`：`cargo test -p yaet-core -p yaet-connectors`
  - `tauri-check`：三平台矩阵，安装平台依赖后 `cargo check -p yaet`
  - `bundle-probe`：Ubuntu 上 `tauri build --debug --bundles deb` 打包探针

## 验证记录（本机）

- `cargo test -p yaet-core -p yaet-connectors`：6 passed
- `npm --prefix front run build`：通过，initial bundle 约 558 kB raw / 124 kB transfer
- `npx tauri info`：配置被 CLI 识别（tauri 2.13.1 / tauri-build 2.8.1 / wry 0.58.2），但本机缺少系统开发包：
  - `webkit2gtk-4.1: not installed`
  - `rsvg2: not installed`
  - 因此本机无法完成 `cargo check -p yaet` / 真实窗口启动，需在有 `libwebkit2gtk-4.1-dev` 的机器或 CI 上验证

## 仍需在真实环境完成的 Spike

- [ ] 三平台 WebView 实测：Linux WebKitGTK / Windows WebView2 / macOS WKWebView
  - xterm WebGL 渲染、中文 IME、剪贴板、拖拽
  - 本地 PTY 输入延迟（当前组件已显示 `echo X ms` 近似值）
- [ ] noVNC / ironrdp-wasm 在 Tauri WebView 中的兼容性
- [ ] Rust 后端 VNC(RFB) / RDP(IronRDP) 解码到前端 canvas 的原型与编码/性能评估（D6 退路阈值）
- [ ] 三平台打包实测：NSIS / AppImage+deb / dmg+zip；`tauri-plugin-updater` 签名流程
- [ ] v1 性能基线复测（干净环境）并填入方案 §1.2

## v1 基线（初步，待干净环境复测）

在一台 Ubuntu 24.04 ARM64、Xvfb 软件渲染环境上启动 v1 Electron（`NODE_ENV=e2e`、临时 `YAET_HOME`）8 秒后采样：

- 7 个 Electron/Chromium 进程，RSS 合计约 870 MB（main 约 323 MB、renderer 约 179 MB、GPU 约 147 MB、utility 约 71 MB、两个 zygote 约 53 MB、另一个主进程约 44 MB）
- 该采样受同机已有进程与 Xvfb 软件渲染影响，仅作数量级参考；后续在真实桌面环境的干净流程中复测

## 下一步

M1：`yaet-cipher` / `yaet-keyring` 与 v1 密文兼容、`import-v1` 迁移器。
