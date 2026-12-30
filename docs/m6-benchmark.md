# M6 VNC 基准记录（D6 退路数据）

> 日期：2026-12-30。环境：本机 Docker（x11vnc 0.9.16 + Xvfb 1024x768，`-nopw`），
> 代理为 `crates/yaet-ops/src/vnc.rs`（Rust WebSocket ↔ TCP 转发），测试见
> `integration/tests/vnc_benchmark.rs`、`integration/tests/vnc_integration.rs`。
> D6 例外见 `docs/tauri-v2-rewrite-plan.md` 与 `docs/m6-status.md`。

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

## 覆盖与边界（重要）

- **已测**：Rust 代理层的本地绑定、WS 握手、RFB 连接建立（banner/版本交换/ServerInit）。
- **未测**：noVNC 在 WebView 里的解码/渲染耗时、帧率、输入延迟、5 分钟内存增量与 CPU
  占用；这些需要真实 Tauri WebView + 桌面环境（`npm run dev` 或 e2e）测量。
- **编码覆盖**：x11vnc 的编码/伪编码列表走的是 framing 之后的独立帧（`set_encodings`
  交换后才完整），本测试未将其作为硬断言；前端 noVNC 的编码覆盖维持 v1 行为。
- **RDP**：`rdp.rs` 只测了协议 DER 与代理握手（TOFU pin、目的地校验、TCP 失败 error PDU），
  未测 IronRDP 解码帧率。

## D6 判定（当前）

- 代理本身延迟可忽略（绑定 66 µs、握手 < 0.5 ms）。
- 首帧 ≈ 359 ms 的耗时在 x11vnc 端初始化，属于真实 VNC 服务器行为；noVNC 侧的渲染
  与输入延迟未实测，因此**暂不切换**回 Rust 解码方案，维持 D6 退路例外。
- 若后续要改为 D6 目标态（Rust 解码 + canvas），需要补：真实 WebView 的 noVNC vs Rust
  解码对比基准（首帧、输入往返、编码覆盖、5 分钟内存/CPU），以及 Docker 里的编码类型
  强制组合（Tight/Zlib/Hextile/Raw）。
