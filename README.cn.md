# Yet Another Endpoint Toolkit (YAET) v2

[English](./README.md) | 中文

Tauri 2 + Rust 重写版 YAET —— **Yet Another Endpoint Toolkit**（v1 保留原名 **Yet Another Electron Terminal**）。发布包不包含 Electron，也不依赖 Node 运行时。

## 状态

**Beta**

- 架构迁移：完成
- v1 功能迁移：基本完成
- MCP/ACP/CLI：可用
- 外置插件运行时：可用（capability-gated + process isolation + sandboxed frontend）
- 性能基线：已建立（见 [Perf Baseline](https://github.com/invince/YAET-v2/wiki/Perf-Baseline.zh-CN)）

已知限制：
- VNC/RDP 采用 D6 退路（Rust 代理 + WebView 解码/渲染）
- WinRM 交互终端桥未接通（命令执行已可用）
- AI chat 当前暴露 21 个共享工具（小于 v1 chat 工具面）
- 插件 sidecar 仍以同一 OS 用户运行且网络访问不限制（不是完整 OS sandbox）
- 跨平台 e2e/性能验证仍在补齐

- 里程碑进度与缺口：[`docs/milestones.md`](docs/milestones.md)
- 架构说明：[GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Architecture.zh-CN)
- 重写计划 / 迁移说明：[`docs/tauri-v2-rewrite-plan.md`](docs/tauri-v2-rewrite-plan.md)
- 插件 SDK：[GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Plugin-SDK.zh-CN)
- 快捷键：[GitHub Wiki](https://github.com/invince/YAET-v2/wiki/Keyboard-Shortcuts.zh-CN)

## 简介

YAET2 是一个桌面端远程运维/连接工具，把终端、文件传输、远程桌面、隧道、密钥管理、云同步、AI/MCP 工具和外置插件运行时整合到同一个应用里。技术栈为 Tauri 2 + Angular + Rust。

## 下载

预构建安装包通过本仓库 GitHub Releases 发布（tag 规则：`yaet2-v<semver>`）：

https://github.com/invince/YAET-v2/releases

| 平台 | 安装包 |
|---|---|
| Linux x86_64 | AppImage、deb |
| Linux aarch64 | AppImage、deb |
| Windows x64 | NSIS 安装包 |
| macOS arm64 | app、dmg |

### 一键安装

**Linux**（AppImage + desktop entry + `yaet2` CLI）：

```bash
curl -sSL https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.sh | bash
```

**Windows**（NSIS 静默安装 + `yaet2.cmd` 加入 PATH）：

```powershell
irm https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.ps1 | iex
```

两个脚本默认安装最新的**正式版**；加 `--beta`（Windows 上是 `-Beta`，用 `iex` 一行命令时设环境变量 `YAET2_CHANNEL=beta`）安装最新 beta/prerelease：

```bash
curl -sSL https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.sh | bash -s -- --beta
```

```powershell
$env:YAET2_CHANNEL = 'beta'; irm https://raw.githubusercontent.com/invince/YAET-v2/main/scripts/install.ps1 | iex
```

> Linux 说明：安装脚本会在生成的 desktop entry 中默认设置 `WEBKIT_DISABLE_DMABUF_RENDERER=1`，以避免部分 Linux/NVIDIA WebKitGTK 环境下窗口全黑。

## 主要功能

### 🖥️ 终端连接
- **SSH**：基于 Profile 的 SSH 会话，支持密码/密钥凭据、主机密钥校验、会话管理与重连。
- **SSH 端口转发**：支持本地 / 远程 / 动态（SOCKS5）隧道，可在应用内管理（状态、流量、在线时长、启停、自动重连），基于 SSH Profile。
- **Telnet**：支持传统 Telnet 协议。
- **Serial（串口）**：用于路由器、交换机、嵌入式板卡等设备的串口终端，可配置波特率、数据位、停止位、校验位、流控。
- **WinRM**：Windows Remote Management（PowerShell 会话）。
- **本地终端**：集成本地 Shell。

### 📁 远程文件管理
- **SCP/SFTP**：基于 SSH 的安全文件传输。
- **FTP**：标准 FTP 协议支持。
- **SMB/SAMBA**：Windows 文件共享协议。
- **WebDAV / S3（插件）**：提供 WebDAV 与 S3/S3 兼容存储（MinIO、R2 等）外置插件示例。

### 🖼️ 远程桌面
- **VNC**：VNC 远程桌面访问。
- **RDP**：Remote Desktop Protocol 支持。
- **SPICE（插件）**：面向 KVM/QEMU 环境的 SPICE 远程桌面插件示例。

### 🔐 密钥与凭据管理
- 配置文件加密存储（兼容 CryptoJS v0/v1/v2 格式，当前写入 v2）。
- Master key 通过系统 keyring 解析（必要时使用 0600 文件兜底）；master key 不暴露给前端/Agent 上下文。
- 凭据可在多个连接 Profile 间复用（登录密码、SSH 密钥、仅密码等）。
- 支持从 v1 配置/密钥材料导入到 v2 配置目录（见重写计划）。

### ☁️ 云同步与备份
- 通过你自己的 Git 仓库同步 Profile/设置（GitHub/GitLab/自建 Git 均可）。
- 支持备份/归档，便于本地恢复。

### 🤖 AI 助手
- 内置 AI 对话，支持 OpenAI 兼容接口配置。
- 可结合终端/会话上下文辅助排障与操作。
- Agent 动作统一走共享执行链路（策略判定 + 审批 + 审计），不是绕过策略的直接执行。

### 🔌 MCP / ACP / CLI
- 统一的 `yaet2` 入口提供无界面能力：CLI、MCP（stdio）、ACP（stdio），共享同一套运行时与工具注册表。
- Agent 工具覆盖 Profile 发现、本地执行、SSH 执行/sudo、SCP/SFTP 文件操作、后台执行、PTY 会话（基于 profile id）。
- 凭据边界：Agent 工具接受 `profileId`/`profileName`，不接受原始 host/user/password/private key 字段。

### 🛡️ 执行策略与审计
- 每次 Agent 工具调用遵循 `ingress -> decision -> approval? -> result`。
- 策略规则/授权/审批在共享运行时执行（不在适配层各自实现）。
- JSONL 审计记录 Agent 与人工操作；敏感信息会脱敏。

### 🧩 插件系统（v2）
- 通过 `crates/yaet-plugin` 提供 v2 外置插件运行时：**capability-gated plugin + process isolation + sandboxed frontend**（能力门禁 + 进程隔离 + 沙箱化前端）。
- **后端**：sidecar 可执行进程（stdio JSON-RPC 协议 v1），按需启动，空闲回收。
- **前端**：沙箱化 `yaet-plugin://` iframe UI，通过 `plugins.rpc` / `window.electronAPI` 桥接，并按 manifest 声明的通道做校验。
- **安全模型 / 威胁模型**：manifest hash 固定、前端代码 hash 固定、声明式 IPC 通道校验、crown-jewel/effect gate、进程隔离。sidecar 仍以同一 OS 用户运行，且网络访问不做限制，因此这**不是**完整的 OS 沙箱；安装/启用插件仍是信任决策。
- **示例**：`ext-plugins-example/webdav-file-explorer`、`ext-plugins-example/s3-file-explorer`、`ext-plugins-example/spice-remote-desktop`。

安装外置插件：把插件目录放到 `<configDir>/plugins/<plugin-id>/`，然后在应用里启用：

```text
~/.yaet2/plugins/<plugin-id>/        (生产)
~/.yaet2-debug/plugins/<plugin-id>/  (开发)
```

### 🖥️ 桌面体验
- 多会话标签页界面。
- 托盘/菜单集成、快捷键、桌面通知。
- 通过 Tauri updater 自动更新（`yaet2-v*` 发布 tag）。

## 目录结构

```text
Cargo.toml                workspace
crates/yaet-core/         配置存储、模型、known_hosts、隧道、v1 导入预览/导入
crates/yaet-cipher/       兼容 CryptoJS 的 v0/v1/v2 加解密 + rewrap
crates/yaet-keyring/      系统 keyring + 0600 文件兜底、master key 解析
crates/yaet-policy/       规则、匹配、授权、审批、策略配置
crates/yaet-audit/        JSONL 审计、脱敏、截断、保留策略
crates/yaet-exec/         ingress -> decision -> approval -> result 执行链路
crates/yaet-tools/        Agent 工具、profile-only 校验、本地/后台执行、PTY 会话
crates/yaet-connectors/   本地 PTY、SSH/SFTP/SOCKS5、Telnet、Serial、FTP、SMB、WinRM
crates/yaet-session/      asciinema v2 录制与会话注册表
crates/yaet-ops/          云同步、备份归档、文件浏览器、隧道、PTY、VNC/RDP 代理
crates/yaet-ai/           OpenAI 兼容 provider 客户端
crates/yaet-plugin/       插件 SDK + 宿主：manifest hash/gate、sidecar JSON-RPC、iframe 会话
crates/yaet-surfaces/     mcp / acp / cli / ai_chat（共享运行时）
ext-plugins-example/      外置插件示例（WebDAV/S3/SPICE）
src-tauri/                Tauri 壳：命令、审计包装、审批桥接、桌面集成
front/                    Angular 22 前端 + Tauri IPC bridge + xterm 终端
integration/              Docker fixtures 与 Rust 集成测试
docs/                     计划、里程碑、对等矩阵与验证记录
```

## 环境要求

- Rust stable
- Node 22+ 和 npm
- Tauri 2 平台依赖 —— Ubuntu/Debian：
  `sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev librsvg2-dev build-essential libssl-dev file libxdo-dev libayatana-appindicator3-dev`
  （见 https://v2.tauri.app/start/prerequisites/）

## 常用命令

```bash
npm install                 # 安装 Tauri CLI
npm --prefix front ci       # 安装 Angular 依赖

npm run dev                 # Angular dev server + Tauri shell
npm run build               # 生产构建 + 平台安装包
npm run front:build         # 仅构建 Angular
npm run check               # Rust check + Angular 生产构建

# 测试
npm run test:front          # Angular/Karma 单元测试（headless Chrome）
npm run test:rust           # cargo 单元 + 集成测试（hermetic）
npm run test:cipher-js      # cipher golden vectors 的 JS 侧
npm run test:integration:docker  # Docker 启动真实服务（integration/）
npm run test:integration:host    # host-mapped 端口 + Rust 集成测试
npm run test:e2e            # WebdriverIO + tauri-driver（基于 target/debug/yaet2）
```

## 环境与配置目录

配置目录规则（D5）：

| 环境 | 目录 |
|---|---|
| 生产 | `~/.yaet2` |
| 开发（debug build / `YAET_ENV=development`） | `~/.yaet2-debug` |
| e2e（`YAET_ENV=e2e`） | `$YAET_HOME/.yaet2` |

`YAET_HOME` 会覆盖所有环境的基础目录。

## 故障排查

### Linux：窗口打开后全黑（WebKitGTK + NVIDIA）

现象：窗口边框出现，但网页内容全黑；journal / stderr 反复出现：

```text
KMS: DRM_IOCTL_MODE_CREATE_DUMB failed: Permission denied
Failed to create GBM buffer of size 1200x800: Permission denied
```

原因：WebKitGTK 的 DMA-BUF 渲染器在 NVIDIA 专有驱动下无法创建 GBM buffer（aarch64 GB10 及其他 NVIDIA 环境都见过），导致内容无法绘制。这不是前端或打包问题。

临时解决：为 GUI 进程关闭 DMA-BUF 渲染器 —

```bash
env WEBKIT_DISABLE_DMABUF_RENDERER=1 yaet2          # deb / 裸二进制
env WEBKIT_DISABLE_DMABUF_RENDERER=1 ./YAET2_*.AppImage
```

如果是桌面图标启动，在 desktop entry 的 `Exec=` 前加环境变量（deb 安装在 `/usr/share/applications/yaet2.desktop`，或你自己的 `~/.local/share/applications/` 副本）：

```ini
Exec=env WEBKIT_DISABLE_DMABUF_RENDERER=1 yaet2
```

只需要 `WEBKIT_DISABLE_DMABUF_RENDERER=1`，不需要 `WEBKIT_DISABLE_COMPOSITING_MODE=1`。该问题只影响 GUI；无界面子命令（`yaet2 mcp`、`acp`、`doctor` 等）不打开 webview。

## 发布

发布产物来自本仓库（源码 tag + 二进制）。Tag 规则：`yaet2-v<semver>`（如 `yaet2-v8.3.0`、`yaet2-v8.4.0-beta.1`）；tag 含 `-` 时按 prerelease 发布。

更新检查端点：`https://github.com/invince/YAET-v2/releases/latest/download/latest.json`（未鉴权，因此仓库需为 public）。

发布 workflow（`.github/workflows/release.yml`）构建 4 个目标：

| Runner | Target | 产物 |
|---|---|---|
| `ubuntu-22.04` | `x86_64-unknown-linux-gnu` | AppImage、deb |
| `ubuntu-24.04-arm` | `aarch64-unknown-linux-gnu` | AppImage、deb |
| `windows-latest` | `x86_64-pc-windows-msvc` | NSIS |
| `macos-latest` | `aarch64-apple-darwin` | app、dmg |
