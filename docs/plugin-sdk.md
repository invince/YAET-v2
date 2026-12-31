# YAET v2 插件 SDK

> 适用版本：`yaet2` 8.3.x（M8）。外部插件面向 v2 架构重写；v1 的 JS 插件
> （Electron / Node `createRoutes`）不直接兼容（D3/D4 决策：不嵌 Node）。
> 内置的 10 个连接器/桌面插件已迁入 v2（前端沿用 v1 Angular 代码，后端是
> Rust crate / ops）。

## 1. 模型

```
┌──────────────────────────── 主进程（单调二进制 yaet2） ────────────────────────────┐
│  yaet-plugin::PluginHost                                                         │
│   ├─ discover: <config>/plugins/  (external, 默认 disabled, enabled.json 显式启用) │
│   │   └─ manifest.json 哈希校验（启用时 pin，之后改动即拒绝）                       │
│   ├─ channel gate: manifest.ipc 声明 + crown jewels + policy effect（privilege 拒绝）│
│   ├─ sidecar: 每个启用的外部插件一个可执行进程，stdio 行 JSON-RPC                     │
│   │   └─ 首次调用才启动（lazy），空闲回收（general.pluginIdleReapSeconds，默认 300s）│
│   └─ capabilities: log.write / settings.get / platform.get / secrets.list|findOne  │
│                    （按 manifest.secretTypes 过滤）                                │
└───────────────────────────────────────────────────────────────────────────────────┘
          ▲ plugins.rpc / plugins.rpcSend（Tauri 命令，已审计）         │ events → emit
          │                                                             ▼
┌──── 前端（Angular） ────┐   plugin:call / plugin:event   ┌──── yaet-plugin://<id>/<token>/ ────┐
│ PluginFrameBridgeService │ ⇄ postMessage（带 token）     │ sandbox="allow-scripts allow-same-origin" │
│  ├─ 只接受帧 origin 的消息 │                              │ 前端 index.js（hash pin 校验后提供）       │
│  └─ 转发 plugins.rpc     │                              │ 只有 window.electronAPI.invoke/send/on    │
└──────────────────────────┘                              └──────────────────────────────────────────┘
```

安全语义（与 v1 `pluginChannels.js` / `pluginRpc.js` 对齐，Rust 测试钉死）：

1. **两个门禁**：插件 manifest 必须声明通道；声明的通道也不能是 crown jewel
   （`masterkey.*`、`crypto.*`、`cipher.*`、`policy.*`、`settings.*`、
   `get-api-token`、`local-file.open|save-temp`、`tunnels.*`、`ai.*`、
   `config*`、`plugins.readFrontend|reloadExternal|getMergedManifest`）。
2. **effect 兜底**：即便名字不在 crown-jewel 表里，policy verb 分类为
   `privilege` 的通道也拒绝（`PLUGIN_CHANNEL_FORBIDDEN`）。
3. **外部插件默认禁用**：未出现在 `plugins/enabled.json` 里的外部插件不会启动，
   `plugins.rpc` 返回 `PLUGIN_UNKNOWN`；启用时 pin 住 manifest hash 与 frontend
   code hash，篡改后 `plugins.readFrontend` 返回 `None`、自定义协议返回 404。
4. **前端唯一通道**：插件 UI 在 `yaet-plugin://` 独立 origin 的沙箱 iframe 中运行，
   没有 preload / 应用 DOM / 应用桥接；只能通过 `plugins.rpc` 调用自己声明的通道。
5. **sidecar 进程**：插件后端单独进程，去掉 `YAET_MASTER_KEY` / `YAET_MASTER_KEY_FILE`
   环境变量；能力请求只暴露 manifest 过滤后的 secrets 与只读 settings/platform。

## 2. 插件目录

外部插件安装在 `<config>/plugins/<id>/`（production `~/.yaet-v2/plugins/`，development
`~/.yaet-v2-debug/plugins/`，e2e `$YAET_HOME/.yaet-v2/plugins/`）。与内置插件 id
冲突的外部插件被跳过。示例位于仓库 `ext-plugins-example/`，在设置页 **Plugins →
Install Example Plugins** 里安装（复制到外部目录，仍需手动 Enable）。

```
<id>/
  manifest.json          必须：id / category / profileType / ipc / frontend / backend
  backend/sidecar        可执行文件（manifest.backend.entry 默认 ./backend/sidecar）
  frontend/index.js      单个 JS 文件，定义自定义元素并导出元数据
```

## 3. manifest.json

```json
{
  "id": "webdav-file-explorer",
  "name": "WebDAV File Explorer",
  "version": "2.0.0",
  "category": "FILE_EXPLORER",
  "profileType": "WEBDAV_FILE_EXPLORER",
  "icon": "cloud",
  "enabled": true,
  "secretTypes": ["LOGIN_PASSWORD"],
  "supportedAuthTypes": ["N/A", "login", "secret"],
  "backend": { "entry": "./backend/sidecar.py", "arguments": [] },
  "frontend": {
    "entry": "./frontend/index.js",
    "profileFormElement": "webdav-profile-form"
  },
  "ipc": {
    "send": [],
    "invoke": ["session.fe.webdav.register", "fe.list.webdav"],
    "on": []
  }
}
```

- `ipcChannels` 是 `ipc` 的别名（两种写法都接受）。
- 可选的 `frontend.sessionElement` 用于自带会话 UI 的插件（renderer 走 iframe）。
- manifest hash = SHA-256(确定性 JSON：递归按 key 排序、排除 `_hash`/`_hmac`)，
  与 v1 `manifestHash.js` 字节一致；启用时把 `enabled: true` 的 manifest 哈希写入
  `enabled.json`。

## 4. sidecar 协议（stdio，行分隔 JSON）

`yaet-plugin::SidecarRuntime` 在首次 `plugins.rpc` 时启动 sidecar 并发送：

```jsonc
// host -> sidecar
{"t":"init","protocolVersion":1,"pluginId":"...","manifest":{...},"configDir":"...","allowedCapabilities":["log.write","settings.get","platform.get","secrets.list","secrets.findOne","webContents.send"]}

// host -> sidecar（调用一个声明过的通道）
{"t":"call","id":"c1","kind":"invoke|send","channel":"...","data":{...}}

// host 对 capability 的应答
{"t":"cap.result","id":"...","ok":true,"value":{...}}
```

```jsonc
// sidecar -> host
{"t":"ready"}                                           // 10s 内必须到达，否则 PLUGIN_RUNTIME_TIMEOUT
{"t":"fatal","error":{"code":"...","message":"..."}}    // 启动失败
{"t":"log","level":"info","parts":["..."]}
{"t":"call.result","id":"c1","ok":true,"value":{...}}
{"t":"call.result","id":"c1","ok":false,"error":{"code":"...","message":"..."}}
{"t":"cap","id":"...","cap":"secrets.list","args":[]}   // 请求宿主能力
{"t":"event","channel":"...","data":{...}}              // 推给 renderer 的事件
```

- stdout 只用于协议；日志走 `log` 消息（stderr 被宿主截取末尾 4KB 作为启动诊断）。
- 调用超时 30s（`PLUGIN_CALL_TIMEOUT`）；sidecar 崩溃后，进行中的调用得到
  `PLUGIN_RUNTIME_EXITED`，下一次调用会重新拉起进程。
- 空闲回收：`general.pluginIdleReapSeconds`（默认 300，0 关闭）后停止 sidecar；
  `plugins.list` 的 `loaded` 会变回 `false`，下次调用透明重启。

### capability

| cap | 参数 | 返回 | 说明 |
|---|---|---|---|
| `log.write` | `level`, `parts` | `null` | 写入宿主日志 |
| `settings.get` | — | settings JSON | 只读 |
| `platform.get` | — | `{os, arch, platform}` | 只读 |
| `secrets.list` | — | `{secrets:[...]}` | 只返回 manifest.secretTypes 允许的类型 |
| `secrets.findOne` | `{id}` 或 `{name}` | `{secret}` | 同上过滤 |
| `webContents.send` | `channel`, `data` | `null` | 经宿主发给 renderer（`plugins.rpc` 调用后由宿主 flush） |

未知 capability 返回 `PLUGIN_CAPABILITY_UNKNOWN`；`findOne` 找不到返回 `null`。
宿主永远不会把 master key 或未声明的 secret 交给插件。

## 5. 前端（沙箱 iframe）

宿主按 `plugins.frameSession` 发一个随机 token，iframe 加载
`yaet-plugin://<id>/<token>/index.html`（WebKitGTK 上是 `yaet-plugin://localhost/<id>/<token>/...`），
页面内依次加载 `plugin.js`（`frontend/index.js`，hash 校验）和 `client.js`
（`front/src/app/plugin/frame-client.js`）。插件代码里只有：

```js
window.electronAPI.invoke(channel, data)   // Promise，仅限 manifest.ipc.invoke
window.electronAPI.send(channel, data)     // 仅限 manifest.ipc.send
window.electronAPI.on(channel, cb)         // 仅限 manifest.ipc.on
window.electronAPI.removeListener(channel, cb)
window.electronAPI.platform
```

- 前端只写一个经典脚本：`customElements.define('<profileFormElement>', class extends HTMLElement { setForm(v); getForm(); ... })`。
- form 模式：宿主发 `plugin:init` → `plugin:form-set` / `plugin:form-value`；元素
  `change` 事件触发宿主拉取 `getForm()`。
- session 模式：`plugin:init` 带 `sessionId` 与 `profileTypes`（纯数据），元素通过
  `setSession({id, profile:{getProfile(type)}})` 接收。
- `plugin:call` 先在宿主按 manifest 拒一次，再到主进程 `plugins.rpc` 再拒一次。

## 6. Rust 侧 API（`crates/yaet-plugin`）

```rust
let host = PluginHost::new(bundled_dir, external_dir)
    .with_host(capability_host)          // 实现 CapabilityHost
    .with_bundled_manifest(&merged_json) // 10 个内置插件的元数据
    .with_idle_reap(Some(300));
host.discover();
host.list();                              // Vec<PluginInfo>
host.rpc(plugin_id, kind, &channel, data); // 门禁 + sidecar 调用，返回 {ok, data|error}
host.enable(id) / host.disable(id);
host.read_verified_frontend(id);          // FrontendRead::Ok/Err
host.take_events(id);                     // sidecar 推来的事件
```

Tauri 命令（`src-tauri/src/plugins.rs`，全部经 `audit::run_command`）：
`plugins_list`、`plugins_get_merged_manifest`、`plugins_get_external_dir`、
`plugins_read_frontend`、`plugins_frame_session`、`plugins_reload_external`、
`plugins_enable`、`plugins_disable`、`plugins_list_examples`、`plugins_install_examples`、
`plugins_rpc`、`plugins_rpc_send`。拒绝会额外写 `record_plugin_deny`
（`caller: plugin:<id>`、`policyId: PLUGIN_CHANNEL_*`），审计参数只记路由元数据，
不记插件载荷。

## 7. 示例与测试

- `ext-plugins-example/webdav-file-explorer/`：Python sidecar（标准库 urllib 实现
  WebDAV PROPFIND/GET/PUT/DELETE/MOVE）+ 沙箱表单前端，覆盖 6 个 invoke 通道。
- 单元测试：`crates/yaet-plugin/tests/plugin_tests.rs`（sidecar 协议、capability
  过滤、crown-jewel/effect 门禁、启用/禁用 pin 哈希、前端篡改拒绝、lazy 启动与空闲
  回收、bundled 元数据、WebDAV 示例 round-trip），`src/channels.rs` 与
  `src/manifest.rs` 内的单元测试。
- 真实服务集成测试：`integration/tests/webdav_integration.rs`（Docker
  `wsgidav`，`YAET_IT_WEBDAV_URL=http://127.0.0.1:18787` 等环境变量启用）。

## 8. 与 v1 的差异

- v1 插件是 Node/Electron 模块：backend 在 `child_process.fork` 里 `require()`，
  能力通过 main 的 Node 对象代理；v2 插件是独立可执行文件，协议换成上面的
  行 JSON-RPC（`SidecarRuntime` 内），能力集合是 v1 `pluginRuntime/host.js` 的
  子集（无 express/terminal/session/connector/knownHosts 代理——内置连接器现在是
  Rust crate，不再需要这些）。
- v1 的 `ext-plugins-example` 其余示例（s3、spice）仍只有 v1 实现，v2 SDK 文档
  给出迁移路径：改 manifest 的 `backend.entry` 指向一个 sidecar，前端只需改
  `window.electronAPI` 调用，自定义元素契约不变。
