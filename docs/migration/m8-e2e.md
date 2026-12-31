# M8 全平台 e2e 回归

> 日期：2026-12-31。对应计划 §7「e2e」与 §10 开放问题 2（macOS e2e 策略与四平台 CI 矩阵）。
> 运行说明见 `front/e2e/README.md`。

## 1. 策略

| 平台 | 套件 | 驱动 | 覆盖 |
|---|---|---|---|
| Linux | 真壳 `specs/*.e2e.ts` | tauri-driver + WebKitWebDriver + Xvfb | 启动/桥接、本地 PTY 输入回显、Settings/master key；可选 SSH 容器 spec；bench specs |
| Windows | 真壳 `specs/*.e2e.ts` | tauri-driver + msedgedriver（按本机 Edge 主版本下载） | 同 Linux（不含 Linux 专属的 X11/SSH 容器部分） |
| macOS | **降级方案**：Playwright + mock shell `mock/*.spec.ts` | Chromium + 本地静态服务器 | 真实构建产物渲染器的启动/桥接/菜单/设置/插件列表/终端/AI/主题持久化 |
| 三平台 PR CI | `mock/*.spec.ts` | Chromium | 同 macOS（`ci.yml` 的 `e2e-mock`） |

macOS 无 WKWebView 原生 WebDriver（tauri-driver 不支持 macOS），因此按计划 §7
的正案「降级为前端 Playwright + mock shell」；真实 macOS 壳层的 IME、剪贴板、拖拽
留在手动清单（§4）。

## 2. 真壳套件（Linux / Windows）

`.github/workflows/e2e.yml`：

- `linux-real-shell`（ubuntu-24.04）：安装 `webkit2gtk-driver` + `tauri-driver`，
  `tauri build --debug --no-bundle`，`xvfb-run` 跑
  `smoke` / `local-terminal` / `masterkey`；`workflow_dispatch` 的 `ssh=true` 时
  起 Docker `sshd` 再跑 `ssh.e2e.ts`；最后跑一遍 mock-shell。
- `windows-real-shell`（windows-latest）：安装 `tauri-driver`，用 PowerShell 读取
  本机 Edge 版本 → 下载对应主版本的 `msedgedriver.exe` → `MSEDGEDRIVER` 传给配置；
  debug 构建后跑同样三个 spec。
- 配置 `front/e2e/wdio.conf.ts` 已跨平台：二进制名带 `.exe`、driver 探测不走
  `bash /dev/tcp`（改为 Node `net` 探针）、无 `DISPLAY` 要求、超时放宽到 30s/180s。

说明：`tauri build --debug` 自带 `custom-protocol`，会把 `front/dist` 嵌进二进制；
手工跑时若用 `cargo build --debug` 需加 `--features tauri/custom-protocol`，否则窗口
拿不到渲染器（表现为标题为空 / `app-sidebar` 等待超时）。

## 3. Mock-shell 套件（三平台）

`front/e2e/mock/tauri-mock.js` 在应用 bundle 之前注入 `window.__TAURI_INTERNALS__`
（`invoke` / `transformCallback` / `runCallback` / `convertFileSrc` / `metadata`）和
事件插件内部接口，模拟渲染器实际调用的 Tauri 命令：

- `app_info`、`config_get`/`config_save`（settings 明文；profiles/secrets/proxies/
  tunnels/cloud 用 `mock-enc:` 包裹，与真实加密读写语义一致）、`crypto_encrypt`/
  `crypto_decrypt`、`masterkey_*`、`get_api_token`
- `plugins_*`（列表/合并 manifest/frameSession/rpc）、`ai_*`、`acp_*`
- `pty_open`/`pty_write`/`pty_resize`/`pty_close`：页面内迷你 shell 模拟器，通过
  Tauri `Channel` 回调（递增 `index`）回送 `echo`/`pwd` 输出；其余命令回
  `not mocked`
- 其他启动期会调用的只读命令（`known_hosts_list`、`tunnels_list`、`cipher_status`…）

未知命令返回拒绝（`MOCK_UNIMPLEMENTED`），避免新增启动命令被静默吞掉。
测试用例 `front/e2e/mock/ui.spec.ts`（9 个）：

1. `linux`/`darwin`/`win32` 三种平台标识下渲染器启动、`yaet.isTauri === true`、
   `electronAPI.platform` 正确、侧栏渲染（3 例）
2. 未声明的 invoke 通道被明确拒绝（白名单守卫）
3. Settings 每个 tab 打开无 `pageerror`，插件 tab 渲染空列表
4. 有 master key 时 Profiles 菜单打开；无 key 时提示先设置 master key
5. AI 面板打开并触发 `ai.send-chat`
6. 本地终端通过 mock PTY 输入 `echo MOCK_SHELL_OK` 并回显
7. 主题切换触发 `settings.save` 并持久化到 mock 配置

静态服务器 `front/e2e/mock/serve.cjs` 的原因：sandbox 化 snap Chromium 读不到
`/tmp`、`/workspace` 的 `file://`；CI 用 Playwright 自带 Chromium（`npx playwright
install chromium`），本地可用 `YAET_E2E_CHROMIUM=/home/invince/.local/bin/chromium`。

## 4. 本地验证

```bash
npm --prefix front run build
TMPDIR=/tmp YAET_E2E_CHROMIUM=/home/invince/.local/bin/chromium \
  npm run test:e2e:mock          # 9 passed (8.6s)

# 真壳（本机用 release 二进制 + custom-protocol 验证过 smoke）：
YAET_E2E_BINARY=$PWD/target/release/yaet2 \
  xvfb-run -a npx wdio run front/e2e/wdio.conf.ts --spec front/e2e/specs/smoke.e2e.ts
# 3 passing
```

## 5. 手动清单（真机）

macOS / Windows 上尚未自动化的真壳行为：

- [ ] 中文输入法在终端内的组合/候选（WKWebView / WebView2）
- [ ] 剪贴板复制粘贴（含原生粘贴语义、Ctrl/⌘+Shift+C/V）
- [ ] 文件拖拽到终端（路径输入）
- [ ] 托盘图标、关闭到托盘、全局快捷键、系统通知
- [ ] 原生文件对话框（备份导出/导入、示例插件安装）
- [ ] 自动更新检查（针对已发布的 `latest.json`）

## 6. 已知限制

- Windows 真壳套件依赖本机 Edge/WebView2 版本与 msedgedriver 版本匹配；CI 用
  Edge 主版本号动态下载。WebView2 运行时缺失时的静默安装仍是 M7 遗留项。
- macOS 全套仅为 mock-shell；真壳 PTY/SSH 行为只能在真机手动或未来用 AppleScript /
  AX 驱动补。
- 真壳 spec 目前覆盖 `smoke`、`local-terminal`、`masterkey`、`ssh`（Linux 容器）；
  插件/远程桌面/文件浏览器真壳路径仍主要依赖 Rust/前端单测与集成测试。
