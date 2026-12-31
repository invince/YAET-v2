# v1 execution/* + tunnel* 语义对照表（v2）

日期：2026-01-01。目的：把 v1 `*.spec.js` 的安全语义逐条映射到 v2（Rust/Tauri）对应测试/守卫，标出等价、部分等价、架构差异。
 
## 结论
- **execution 核心生命周期**：v2 在 `yaet-exec` 统一覆盖（ingress/decision/result、requestId 链、fail-closed、approval、audit 不可写、特权动作、parentRequestId/嵌套）。语义等价，文件结构不 1:1。
- **entry（ipc/cli）**：v1 是 Electron/Node 包装器；v2 对应为 Tauri 命令审计 wrapper（`src-tauri/src/audit.rs` + `boundary_tests`）与 Rust CLI/MCP/ACP surfaces。语义等价但实现形态不同。
- **tunnelRules**：v2 `crates/yaet-core/tests/tunnel_rules.rs` 逐项覆盖 v1 规则。
- **tunnelService 运行时**：v2 有 SSH 集成测试覆盖转发/字节/远端可达；v1 的 reconnect/idempotent/EADDRINUSE/trust-approval/broadcast 等部分仅有代码路径/前端 spec，缺少同名单元回归（标 ⚠️）。

## execution/toolRunner.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| writes ingress/decision/result with one requestId and caller = source | `exec_tests::agent_allow_writes_three_phases` + `tool_runner_lifecycle_and_boundaries` | ✅ |
| policy deny writes ingress + decision and never calls execute | `exec_tests::agent_deny_writes_two_phases_and_skips_execute` | ✅ |
| custom rules override the default rule set | `exec_tests` 中 policy/rules 决策用例（`policy_bypass_matrix_agrees_across_sources`/policy tests） | ✅ 语义覆盖（规则来源不同：v2 policy config/rules） |
| records a thrown error as ok:false and rethrows it | `exec_tests::agent_errors_privilege_audit_and_fresh_chain` | ✅ |
| fails closed on a privilege tool when the audit trail cannot be written | `exec_tests::agent_errors_privilege_audit_and_fresh_chain` + `human_lifecycle_and_privilege_fail_closed` | ✅ |
| records the agent identity only when the caller passes one | `exec_tests::agent_allow_writes_three_phases`（caller/source 字段）/ surfaces 传 caller | ✅ |
| recordUnknownTool writes ingress + result with the source and error code | `surfaces`/dispatch 错误路径 + `exec_tests::tool_runner_lifecycle_and_boundaries`（边界） | 🟡 语义覆盖，非同名测试 |
| recordParseError keeps a single ingress entry (no result) | `audit.rs`/`yaet-exec` record 行为；无同名 test | ⚠️ 建议补 |
| leaves parentRequestId out of a top-level call | `exec_tests::context_ids_and_nesting` | ✅ |
| links an agent call to the human action that triggered it | `exec_tests::protocol_boundary_records_and_parent_correlation` | ✅ |
| agent and human result entries carry the same field set | `exec_tests::result_entries_match_between_runners` | ✅ |

## execution/agent.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| derives privilege effect for ssh_sudo_execute (single source of truth) | `policy_tests::effect_derivation_covers_every_verb_and_tool` | ✅ |
| maps unknown tools to verb/effect unknown | `policy_tests::effect_derivation_covers_every_verb_and_tool` / tools dispatch | ✅ |
| allow writes ingress/decision/result with one requestId and caller = source | `exec_tests::agent_allow_writes_three_phases` | ✅ |
| deny writes exactly ingress + decision and never calls execute | `exec_tests::agent_deny_writes_two_phases_and_skips_execute` | ✅ |
| ask with approval passes executes once and writes four entries | `exec_tests::agent_ask_approval_and_fail_closed_cases` | ✅ |
| ask without an approval channel fails closed | `exec_tests::agent_ask_without_channel_returns_clear_error_code` | ✅ |
| headless ask runs only with headless:"allow" AND acknowledgeRisk | `policy_tests`（ack/headless 规则）+ `exec_tests::policy_bypass_matrix_agrees_across_sources` | ✅ |
| ui:"allow" skips the approval prompt | `exec_tests::agent_ui_allow_skips_prompt_and_rejections_are_typed` | ✅ |
| ask with a rejecting approval fails closed | `exec_tests::agent_ui_allow_skips_prompt_and_rejections_are_typed` | ✅ |
| distinguishes expired and cancelled approvals from a denial | `exec_tests::agent_ui_allow_skips_prompt_and_rejections_are_typed` / approval queue tests | ✅ |
| a throwing approval channel fails closed as cancelled | `exec_tests::agent_ask_approval_and_fail_closed_cases` | ✅ |
| rethrows execute errors after writing a failed result | `exec_tests::agent_errors_privilege_audit_and_fresh_chain` | ✅ |
| fails closed on privilege when the audit trail cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed` / agent privilege fail-closed | ✅ |
| does not reuse a completed chain when the same args object is run twice | `exec_tests::agent_errors_privilege_audit_and_fresh_chain`（fresh chain） | ✅ |
| exposes the context requestId to execute via the async-local store | `exec_tests::context_ids_and_nesting`（v2 context/id propagation） | ✅ 语义等价（Rust async context，不是 Node ALS） |
| fails closed on a privilege tool even when the caller labels it as a read | `exec_tests::caller_cannot_relabel_privilege_action` | ✅ |
| records an in-band failure result as ok:false | `exec_tests::tool_runner_lifecycle_and_boundaries` / result handling | ✅ |

## execution/human.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| success writes ingress + result with no decision | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| rethrows execute errors after writing a failed result | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| fails closed on privilege when the audit trail cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| runs non-privilege actions even when the audit trail is unwritable | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| writes caller = "cli" when source is cli | `exec_tests::protocol_boundary_records_and_parent_correlation` / surfaces CLI caller | ✅ |

## execution/context.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| generates a requestId matching the audit format | `exec_tests::context_ids_and_nesting` + audit tests | ✅ |
| accepts an explicit requestId | `exec_tests::context_accepts_explicit_request_id` | ✅ |
| exposes the outer id as parentRequestId when contexts nest | `exec_tests::context_ids_and_nesting` | ✅ |
| restores currentRequestId() to null after exit | v2 无 Node ALS 全局；用显式 context 传递 | N/A（架构差异，等价风险由显式 context 消除） |

## execution/entries/ipc.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| audits an invoke handler as ingress + result sharing one requestId | `src-tauri/src/audit.rs` + `boundary_tests::every_tauri_command_goes_through_the_audit_wrapper` + audit tests | ✅ |
| records a thrown handler as ok:false and rethrows | `audit.rs::run_command` 行为（有测试覆盖 error 记录） | ✅ |
| never records credential-channel arguments | `audit.rs` redaction + `audit_tests` scrub/redact | ✅ |
| tags plugin channels with caller=plugin | `plugins.rs`/plugin deny 记录 caller=`plugin:*`（capability deny） | ✅ 语义等价 |
| refuses a privilege channel when the audit log cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed`（privilege fail-closed） | ✅ |
| still runs a non-privilege channel when the audit log cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| skips the noisy terminal/log channels but audits other listeners | `boundary_tests` noisy exception=`pty_write`,`pty_resize` | ✅（显式豁免） |
| is idempotent | N/A（v2 无 ipcMain wrapper 安装） | N/A |
| is installed before the first handler registration in electronMain | N/A（Tauri command 宏注册） | N/A |

## execution/entries/cli.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| writes ingress + result for a CLI command, caller=cli | `yaet-surfaces` CLI audited path + `exec_tests::protocol_boundary_records_and_parent_correlation` | ✅ |
| records a failing command with its exit code and rethrows | surfaces/exec result 记录 | 🟡 语义覆盖，缺同名单测 |
| refuses a privilege command when the audit log cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |
| closes the record when the command exits the process itself | Rust process exit 行为不同；无同名测试 | ⚠️ 低优先级 |
| still runs a non-privilege command when the audit log cannot be written | `exec_tests::human_lifecycle_and_privilege_fail_closed` | ✅ |

## execution/entries/coverage.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| exceptions are exactly the hard-coded noisy channels | `boundary_tests::every_tauri_command_goes_through_the_audit_wrapper`（noisy=["pty_write","pty_resize"]） | ✅ |
| channels that can weaken the policy are classified privilege | `policy_tests`/exec privilege 分类 + command 审计 | ✅ 语义覆盖（分类位置不同） |
| every registered core channel is in ENTRY_VERBS (or is a noisy listener) | `boundary_tests::every_tauri_command_is_registered_in_generate_handler` + wrapper guard | ✅（更强：要求 wrapper/注册） |
| prints plugin channels and allows them as a separate namespace | `channels.rs` 测试 + plugin manifest/channel gate | ✅ |
| all five CLI subcommands are in ENTRY_VERBS | v2 CLI 子命令不同（`yaet2` 子命令），surfaces 测试覆盖 | N/A（命令集不同） |

## services/tunnelRules.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| isValidPort accepts 1-65535 integers | `tunnel_rules::port_validation_matches_v1` | ✅ |
| isValidPort rejects out-of-range, zero, non-integers and non-numbers | `tunnel_rules::port_validation_matches_v1` | ✅ |
| isValidBindHost accepts loopback hosts and empty (default) | `tunnel_rules::bind_and_remote_host_validation` | ✅ |
| isValidBindHost rejects LAN/wildcard binds | `tunnel_rules::bind_and_remote_host_validation` | ✅ |
| isValidRemoteHost accepts hostnames and IPs | `tunnel_rules::bind_and_remote_host_validation` | ✅ |
| isValidRemoteHost rejects empty and whitespace-injected hosts | `tunnel_rules::bind_and_remote_host_validation` | ✅ |
| normalizes a valid local rule with defaults | `tunnel_rules::normalizes_local_rule_with_defaults` | ✅ |
| normalizes a remote rule without remoteHost | `tunnel_rules::normalizes_remote_rule_without_remote_host` | ✅ |
| normalizes a dynamic rule ignoring remote fields | `tunnel_rules::normalizes_dynamic_rule_ignoring_remote_fields` | ✅ |
| rejects unknown types | `tunnel_rules::rejects_invalid_rules` | ✅ |
| rejects non-object input without throwing | `tunnel_rules::rejects_invalid_rules` | ✅ |
| rejects bad local ports | `tunnel_rules::rejects_invalid_rules` | ✅ |
| rejects missing remoteHost for local rules | `tunnel_rules::rejects_invalid_rules` | ✅ |
| rejects non-loopback bindHost | `tunnel_rules::rejects_invalid_rules` | ✅ |
| rejects bad remotePort for remote rules | `tunnel_rules::rejects_invalid_rules` | ✅ |
| defaults remoteBind to loopback | `tunnel_rules::normalizes_remote_rule_without_remote_host` + `remote_bind_loopback_and_public_are_allowed` | ✅ |
| accepts 0.0.0.0 remoteBind for LAN exposure | `tunnel_rules::remote_bind_loopback_and_public_are_allowed` | ✅ |
| rejects arbitrary LAN IPs as remoteBind | `tunnel_rules::rejects_invalid_rules` | ✅ |

## services/tunnelService.spec.js

| v1 case | v2 对照 | 状态 |
|---|---|---|
| starts a local tunnel and reports it active | `integration/tests/ssh_integration.rs::local_forward_reaches_remote_sshd_banner`（真实 sshd） | 🟡 集成覆盖（非同名 unit） |
| pipes data through a local forward and counts bytes | `ssh_integration::socks5_forward_reaches_sshd_and_local_forward_counts_bytes` | ✅ 集成覆盖 |
| is idempotent while active | v2 tunnel manager 代码路径；无同名单测 | ⚠️ 缺口 |
| throws for unknown rules | v2 command/service 返回错误；无同名单测 | ⚠️ 缺口 |
| rejects rules that fail validation | `tunnel_rules` 单测 + 命令层校验 | ✅（规则层） |
| propagates connection failures as error status | 无同名单测 | ⚠️ 缺口 |
| reports EADDRINUSE with a clear message | 无同名单测 | ⚠️ 缺口 |
| reconnects after the connection drops | 无同名单测（有代码路径） | ⚠️ 缺口 |
| gives up after too many failed reconnects | 无同名单测 | ⚠️ 缺口 |
| stop cancels pending reconnects | 无同名单测 | ⚠️ 缺口 |
| starts a remote forward via forwardIn | `ssh_integration::remote_forward_is_reachable_from_remote_host` | ✅ 集成覆盖 |
| remote_bind 0.0.0.0 binds server-side listener on 0.0.0.0 | 代码/集成部分覆盖；无精确断言 | 🟡 |
| approved connections are piped to the local target | 无同名单测 | ⚠️ 缺口（GUI approval 已接线） |
| denied connections are rejected without accept | 无同名单测 | ⚠️ 缺口 |
| loopback tunnels never ask for approval | 前端/代码语义；无同名单测 | ⚠️ 缺口 |
| stopping cancels a pending approval (fail closed) | 无同名单测 | ⚠️ 缺口 |
| trusted sources skip the dialog for 10 minutes | 无同名单测 | ⚠️ 缺口 |
| trust expires and stop clears it | 无同名单测 | ⚠️ 缺口 |
| empty source IPs are never trusted | 无同名单测 | ⚠️ 缺口 |
| broadcasts status changes | 前端 `tunnel.service.spec.ts` / 状态事件；非同名后端单测 | 🟡 |

## 本轮新增（第二批）

- `src-tauri/src/plugins.rs`: frame session / frontend serving 仅允许 enabled external plugin。
- `crates/yaet-exec/tests/boundary_tests.rs`: +3 守卫（frame+启用态、rpc gate-before-runtime、cloud policy/grants 不同步）。
- `crates/yaet-plugin/tests/plugin_tests.rs`: +4 回归（bad-id/unknown frontend、frame token 绑定/有界、disabled 不可达、tampered manifest discover 跳过）。

## 建议的第三批（按缺口优先级）

1. `tunnelService` 等价回归：idempotent start / unknown rule / EADDRINUSE / reconnect+backoff+stop-cancel / public-bind approval（approve/deny/stop-cancel/trust TTL/empty-source-not-trusted）——需要 Rust 侧可测 harness（mock SSH forward 或抽出状态机）。
2. `recordParseError` / CLI failing command exit-code 的同名语义测试（surfaces 层）。
3. GUI 审批桥 e2e：tunnel public-bind + AI tool approval 在 WebView 中的自动断言。
