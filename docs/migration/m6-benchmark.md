# M6 VNC 基准记录（D6 退路数据）

> 日期：2026-12-30。环境：本机 Docker（x11vnc 0.9.16 + Xvfb 1024x768，`-nopw`），
> 代理为 `crates/yaet-ops/src/vnc.rs`（Rust WebSocket ↔ TCP 转发），测试见
> `integration/tests/vnc_benchmark.rs`、`integration/tests/vnc_integration.rs`。
> D6 例外见 `docs/tauri-v2-rewrite-plan.md` 与 `docs/migration/m6-status.md`。

## 运行方式

```bash
docker compose -f integration/docker-compose.yml -f integration/docker-compose.host.yml up -d --build --wait vnc rdp
YAET_IT_VNC_HOST=127.0.0.1 YAET_IT_VNC_PORT=5900 \
  cargo test -p yaet-integration-tests --test vnc_benchmark -- --ignored --nocapture
YAET_IT_VNC_HOST=127.0.0.1 YAET_IT_VNC_PORT=5900 \
  cargo test -p yaet-integration-tests --test vnc_integration -- --test-threads=1
```

## 实测（20 次，本机 loopback，2026-12-30）

| 指标 | p50 | p95 | 说明 |
|---|---|---|---|
| 代理本地端口绑定 (`open_vnc`) | 66 µs | — | 纯本地 `TcpListener::bind` + 状态登记 |
| WebSocket 握手（客户端发起 → HTTP 101） | 413 µs | 472 µs | 含 WS 握手字节往返 |
| RFB banner 首字节（WS 连上 → 收到 `RFB 003.008`） | 358 659 µs (≈359 ms) | 359 516 µs | 主要耗时在 x11vnc 转型/首帧初始化，非代理；首次连接后 x11vnc 仍在初始化客户端 |
| RFB 版本交换往返（发版本 → 收到安全类型） | 629 µs | 61 101 µs | 含 x11vnc 处理抖动 |

服务器宣告：`RFB 003.008`，帧缓冲 `1024x768`，桌面名 `vnc:99`，安全类型 `[1, 1]`（None）。

日志输出示例：

```
runs=20
proxy_bind_us p50=66
ws_handshake_us p50=413 p95=472
rfb_banner_us p50=358659 p95=359516
rfb_version_roundtrip_us p50=629 p95=61101
```

## WebView 基准（真实 Tauri WebView，2026-12-31）

`front/e2e/specs/remote-desktop-bench.e2e.ts`（WebdriverIO + tauri-driver，
`xvfb-run`），对 Docker 里的 x11vnc / xrdp 实际连接、解码并采样 canvas 像素：

```bash
docker compose -f integration/docker-compose.yml -f integration/docker-compose.host.yml up -d --build --wait vnc rdp
YAET_E2E_DESKTOP_CONTAINERS=1 YAET_E2E_VNC_PORT=5900 YAET_E2E_RDP_PORT=3389 \
  xvfb-run -a npx wdio run front/e2e/wdio.conf.ts --spec front/e2e/specs/remote-desktop-bench.e2e.ts
# 5 分钟内存/CPU 长跑（选一个桌面）：
YAET_E2E_BENCH_LONG=1 YAET_E2E_BENCH_LONG_LABEL=vnc ...
```

实测（多次运行取代表值，Linux + Xvfb，软件渲染）：

| 指标 | VNC (noVNC) | RDP (ironrdp-wasm) |
|---|---|---|
| 连接 → 首帧（canvas 出现非背景像素） | ≈450–560 ms | ≈450–470 ms |
| 连接 → 证明（含 2s 复采） | ≈2.5 s | ≈2.5 s |
| canvas 尺寸 | 1024×768 | 1150×752 |
| 2s 内像素变化（画面在刷新） | 0（x11vnc 静态桌面） | +427 800（xrdp 会话初始化中） |
| 进程 RSS（连接后） | ≈192 MB | ≈196 MB |
| 5 分钟 RSS 增量 | −0.3 MB | −0.8 MB |
| 5 分钟 CPU ticks 增量（100 Hz） | 16（≈0.3% 单核） | 14（≈0.3% 单核） |
| 5 分钟后画面仍正常 | 是 | 是 |

## 覆盖与边界（重要）

- **已测**：Rust 代理层（绑定/WS 握手/RFB banner）与真实 WebView 内的 noVNC / ironrdp-wasm
  解码渲染首帧、2s 刷新、5 分钟 RSS/CPU 漂移。
- **未测**：输入往返延迟（键盘/鼠标事件到远端回显）、不同 VNC 编码组合
  （Tight/Zlib/Hextile/Raw，x11vnc 默认自适应）以及高分辨率/高变化画面下的帧率。
- **RDP**：已测真实 xrdp 的 X.224 + TLS + TOFU pin 与 WebView 解码首帧；未测持续视频级刷新帧率。

## D6 判定（当前）

- 代理层延迟可忽略（绑定 66 µs、握手 < 0.5 ms）；WebView 内 noVNC 与 ironrdp-wasm 首帧
  都在 ~0.5 s 内，5 分钟无内存增长（RSS 基本不变，CPU 空闲 ≈0.3% 单核）。
- 结论：**继续采用前端解码渲染（D6 退路）**；没有性能理由改为 Rust 解码。若以后要切
  目标态，需要先补“输入往返延迟”和“多编码组合/动态画面帧率”两组对比数据再决定。
