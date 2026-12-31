# M8 性能基线（v1 vs v2，同机）

> 日期：2026-12-31。机器：Linux aarch64（Intel/ARM64 开发机，18 核，Xvfb 1280×800 软件渲染，无 GPU 合成）。
> 口径来自 `docs/tauri-v2-rewrite-plan.md` §1.2。机器可读数据在 `docs/perf-baseline.json`，
> 由 `scripts/bench/*.cjs` 与两个 wdio bench spec 生成；`scripts/bench/check.cjs` 是 CI 门禁。
> **重要**：两侧都在 Xvfb 软件渲染下测量，不是真实桌面；绝对值只用于同机对比，不跨平台外推。

## 1. 结果总览

| 指标 | v1（Electron 42 + v1 dist） | v2（release yaet2） | 对比 |
|---|---|---|---|
| 冷启动到窗口（3 次中位） | 427 ms | **164 ms** | −62%（直接起窗 82–107 ms；差值来自 Xvfb/首帧波动） |
| 空载常驻内存（进程树 RSS 合计，3 次中位） | 789.0 MB | **463.3 MB** | −41% |
| 进程数（空载） | 6 | **3** | −50% |
| 终端输入回显（本地 PTY，页面内 keydown→xterm 首帧渲染，20 键中位） | 11.65 ms | **10.0 ms** | −14% |
| 5 SSH 终端增量 | +166.8 MB | +203.8 MB | v2 略高（每 tab 一个 WebView 连接） |
| 1 SFTP 浏览器增量 | +124.0 MB | **+27.5 MB** | −78% |
| 1 VNC 桌面增量 | +138.9 MB | **+54.3 MB** | −61% |
| 会话总增量（5 SSH + 1 SFTP + 1 VNC） | +429.7 MB | **+285.6 MB** | −34% |
| 空载 → 全会话 RSS 合计（v1 799→1229 / v2 334→620） | 1229 MB | **619.6 MB** | −50% |
| 安装载体体积 | Electron 203.2 MB + renderer 8.8 MB | **单个二进制 56.5 MB** | −73% |

结论：v2 在冷启动、空载内存、进程数、SFTP/VNC 会话增量和包体上明显优于 v1；
5 个 SSH 终端增量 v2 比 v1 高约 37 MB（合计仍少 144 MB），原因是每个 SSH 终端在 v2
使用独立的 WebKit 连接（与 v1 Node ssh2 的连接模型不同）。终端输入延迟两侧同量级
（软件渲染下 ~10 ms，差异在噪声内）。

## 2. 测量方法（可重复）

所有脚本用临时 `YAET_HOME`，绝不读写真实配置目录；v1 用 `NODE_ENV=e2e` +
`electronMain.e2e-pty.js`（真实本地 PTY）。

### 2.1 冷启动 / 空载 RSS / 包体

```bash
npm run bench:build          # front build + cargo build --release -p yaet2 --features tauri/custom-protocol
npm run bench:apps           # 默认 3 轮，v1 + v2 交替
# 可选：YAET_V1_REPO=/path/to/YAET node scripts/bench/apps.cjs --runs 3 --json /tmp/apps.json
```

- `scripts/bench/shells.cjs`：启动器（v1 Electron / v2 Tauri）。冷启动 = spawn 到
  X11 窗口标题出现（`xwininfo -root -tree` 匹配 `YetAnotherElectronTerm` / `YAET2`）；
  空载 RSS = 启动后 settle 1.5 s + 空闲 5 s 后进程树 RSS 合计（`ps` 按 PPID 递归）。
- 脚本自动起私有 Xvfb（`:91` 起找空闲号），不会复用开发桌面的 `DISPLAY`。
- 包体：`target/release/yaet2`（56.5 MB）；若存在 `target/release/bundle/deb`、
  `appimage` 会一并记录。v1 记录 `node_modules/electron/dist/electron`（203.2 MB）
  与 `dist/yet-another-electron-term/browser`（8.8 MB）。

### 2.2 终端输入延迟

- v2：`front/e2e/specs/terminal-latency-bench.e2e.ts`（wdio + tauri-driver）
  ```bash
  npm run bench:terminal
  ```
- v1：`scripts/bench/terminal-v1.cjs`（Playwright Electron，`cd ../YAET` 运行）
  ```bash
  cd ../YAET && DISPLAY=:99 YAET_E2E_BENCH_KEYS=20 node ../YAET-v2/scripts/bench/terminal-v1.cjs
  ```
- 口径相同：注入页面内探针，记录 `.xterm-helper-textarea` 的 `keydown` 时间戳和
  `.xterm-rows` 的 `MutationObserver` 首次变更时间戳，取中位数。
  v1 的 `window.electronAPI` 是冻结的 contextBridge 对象，无法挂钩 IPC；因此两侧都
  用 DOM 渲染事件，而不是 IPC 时间戳。

### 2.3 会话内存增量

依赖 Docker fixture（host 端口）：`sshd` 2223、`vnc` 5900。

```bash
docker compose -f integration/docker-compose.yml -f integration/docker-compose.host.yml up -d --wait sshd vnc
npm run bench:sessions        # v2：5 SSH + 1 SFTP + 1 VNC，输出 BENCH sessions SUMMARY
cd ../YAET && DISPLAY=:99 YAET_E2E_BENCH_SSH_COUNT=5 node ../YAET-v2/scripts/bench/sessions-v1.cjs
```

- 流程：空载 → 通过 Quick Connect 建 SSH profile → 连接并 clone 到 5 个终端 →
  建 SFTP profile 并连接 → 建 VNC profile 并连接；每步 settle 后采样进程树 RSS。
- v2 的 `PID` 取 `pgrep -n -f yaet2`（bench 进程运行在 wdio 内）；v1 用
  `electronApp.process().pid`。

## 3. 门禁（CI / 发布检查）

`scripts/bench/check.cjs` 读取 `docs/perf-baseline.json`（基线）和同格式的实测文件，
只对 **v2** 指标做预算判定（v1 只作参考）；平台字符串不同会跳过对应项。
预算：冷启动 +50% 或 +150 ms；空载 RSS +10% 或 +60 MB；终端回显 +50% 或 +5 ms；
会话总增量 +20% 或 +80 MB；release 二进制 +25% 或 +8 MB。

```bash
node scripts/bench/check.cjs                         # 默认基线 docs/perf-baseline.json
node scripts/bench/check.cjs --measured /tmp/bench.json
```

CI：`.github/workflows/ci.yml` 的 `perf-gate` job 在 Xvfb 下构建 release 二进制，
跑 `scripts/bench/apps.cjs --runs 1 --json /tmp/perf.json` 与 `check.cjs --measured`；
预算超限失败（仅 Linux 运行，跨平台基线自动跳过）。

## 4. 已知限制 / 待办

- **Xvfb 软件渲染**：不是真实桌面；WebKitGTK 合成、GPU 加速路径未覆盖。
  真实桌面复测需要在有显示器的机器上重跑 2.1–2.3 并更新 `perf-baseline.json`。
- **5 SSH 增量**：v2 每 tab 一个连接（~40 MB/tab），比 v1 高；如果后续想压低，
  需要共享 PTY 通道或延迟创建 WebView，当前不改。
- **未覆盖**：Windows/macOS 的冷启动与包体（CI `tauri-check` 只编译）；中文 IME、
  剪贴板、拖拽的真机手测（M0 遗留）。
- 脚本依赖 Linux 的 `xwininfo`/`ps`/`pgrep` 与 Xvfb；非 Linux 不适用。

## 5. 复测记录（2026-12-31）

| 轮次 | v1 冷启动 / RSS | v2 冷启动 / RSS | 说明 |
|---|---|---|---|
| 第 1 批（3 轮） | 484 ms / 790.1 MB | 111 ms / 462.7 MB | `apps.cjs --runs 3 --settle 1500 --idle 5000` |
| 第 2 批（3 轮，同脚本） | 427 ms / 789.0 MB | 164 ms / 463.3 MB | 直接起窗 82–107 ms，首帧等待抖动导致 111→164 ms |
| 终端回显 20 键 | 11.65 ms | 10.0 ms | 同一页面内探针 |
| 会话增量（5 SSH + 1 SFTP + 1 VNC） | +429.7 MB | +285.6 MB | `sessions-v1.cjs` / `session-memory-bench.e2e.ts` |

`docs/perf-baseline.json` 使用第 2 批（较保守）作为 v2 基线；两次采样都在预算内。
