//! Layering / boundary guards, the v2 counterpart of v1 `runtime/boundary.spec.js`.
//!
//! These read the workspace sources and Cargo manifests directly so a new crate,
//! a new Tauri command or a shortcut import fails the normal test suite instead
//! of being caught only in review.

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn read(rel: &str) -> String {
    fs::read_to_string(workspace_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn crate_manifests() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(workspace_root().join("crates")).unwrap() {
        let dir = entry.unwrap().path();
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file() {
            out.push((
                dir.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read_to_string(manifest).unwrap(),
            ));
        }
    }
    out
}

fn dependency_block(manifest: &str, section: &str) -> String {
    let mut out = String::new();
    let mut in_section = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_section = trimmed == format!("[{section}]");
            continue;
        }
        if in_section {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn runtime_crates_never_depend_on_tauri() {
    let mut offenders = Vec::new();
    for (name, manifest) in crate_manifests() {
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if dependency_block(&manifest, section).contains("tauri") {
                offenders.push(format!("{name} [{section}]"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "runtime crates must stay Tauri-free: {offenders:?}"
    );
}

#[test]
fn tools_do_not_depend_back_on_policy_exec_or_audit() {
    let manifest = read("crates/yaet-tools/Cargo.toml");
    let deps = dependency_block(&manifest, "dependencies");
    for forbidden in ["yaet-policy", "yaet-exec", "yaet-audit", "tauri"] {
        assert!(
            !deps.contains(forbidden),
            "yaet-tools must not depend on {forbidden} (the lifecycle runs above it):\n{deps}"
        );
    }
}

#[test]
fn adapters_never_call_audit_writers_directly() {
    // Adapters declare intent; only yaet-exec calls the yaet-audit writers.
    let writers = [
        "record_ingress",
        "record_decision",
        "record_approval",
        "record_result",
        "record_capability_deny",
        "record_ingress_at",
    ];
    let mut offenders = Vec::new();
    for rel in [
        "src-tauri/src/lib.rs",
        "src-tauri/src/ai_commands.rs",
        "src-tauri/src/approval_bridge.rs",
        "src-tauri/src/audit.rs",
        "src-tauri/src/plugins.rs",
        "src-tauri/src/support.rs",
        "src-tauri/src/vnc.rs",
        "src-tauri/src/rdp.rs",
        "crates/yaet-surfaces/src/mcp.rs",
        "crates/yaet-surfaces/src/acp.rs",
        "crates/yaet-surfaces/src/cli.rs",
        "crates/yaet-surfaces/src/tools.rs",
        "crates/yaet-surfaces/src/ai_chat.rs",
        "crates/yaet-surfaces/src/ssh_config.rs",
        "crates/yaet-surfaces/src/profiles_import.rs",
    ] {
        let src = read(rel);
        // Strip line comments so doc comments mentioning a writer do not trip it.
        for (idx, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for writer in writers {
                if code.contains(writer) {
                    offenders.push(format!("{rel}:{}: {writer}", idx + 1));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "adapters must not call yaet-audit writers directly (use yaet-exec): {offenders:?}"
    );
}

fn command_bodies(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let marker = "#[tauri::command]";
    let mut search = 0usize;
    while let Some(pos) = src[search..].find(marker) {
        let start = search + pos + marker.len();
        // Skip attributes and whitespace up to the `fn name(`.
        let rest = &src[start..];
        let Some(fn_pos) = rest.find("fn ") else { break };
        let after_fn = &rest[fn_pos + 3..];
        let name: String = after_fn
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = src[start + fn_pos..].find('{') else { break };
        let body_start = start + fn_pos + open;
        let mut depth = 0usize;
        let mut end = None;
        for (i, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(body_start + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else { break };
        out.push((name, src[body_start..=end].to_string()));
        search = end + 1;
    }
    out
}

#[test]
fn every_tauri_command_goes_through_the_audit_wrapper() {
    // v1 wraps `ipcMain.handle`; v2 has no runtime wrapper hook, so the guard
    // is a test: a new command must call audit::run_command / run_infallible.
    // `pty_write` / `pty_resize` are the documented noisy exceptions (keystroke
    // and resize storms; v1 skips the same channels).
    let noisy = ["pty_write", "pty_resize"];
    let mut offenders = Vec::new();
    let mut total = 0usize;
    for rel in [
        "src-tauri/src/lib.rs",
        "src-tauri/src/ai_commands.rs",
        "src-tauri/src/plugins.rs",
    ] {
        let src = read(rel);
        for (name, body) in command_bodies(&src) {
            total += 1;
            let wrapped = body.contains("audit::run_command") || body.contains("audit::run_infallible");
            if !wrapped && !noisy.contains(&name.as_str()) {
                offenders.push(format!("{rel}: {name}"));
            }
        }
    }
    assert!(total >= 58, "expected the full command set, found {total}");
    assert!(
        offenders.is_empty(),
        "Tauri commands without the audit wrapper: {offenders:?}"
    );
}

#[test]
fn every_tauri_command_is_registered_in_generate_handler() {
    let lib = read("src-tauri/src/lib.rs");
    let ai = read("src-tauri/src/ai_commands.rs");
    let plugin_src = read("src-tauri/src/plugins.rs");
    let handler_start = lib.find("generate_handler![").expect("generate_handler!");
    let handler_end = lib[handler_start..].find(']').unwrap() + handler_start;
    let handler = &lib[handler_start..handler_end];

    let mut missing = Vec::new();
    for rel in ["src-tauri/src/lib.rs"] {
        for (name, _) in command_bodies(&read(rel)) {
            if !handler.contains(&name) {
                missing.push(format!("{rel}: {name}"));
            }
        }
    }
    for (source, rel) in [(&ai, "ai_commands.rs"), (&plugin_src, "plugins.rs")] {
        for (name, _) in command_bodies(source) {
            if !handler.contains(&name) && !name.starts_with("pub") {
                if !handler.contains(&name) {
                    missing.push(format!("{rel}: {name}"));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "commands not registered in generate_handler!: {missing:?}"
    );
}

#[test]
fn adapters_do_not_call_run_tool_directly() {
    // tools must reach the agent lifecycle from the agent surfaces
    // (mcp/acp/ai), never bypass it; surfaces::tools::dispatch wraps run_tool.
    for rel in [
        "src-tauri/src/lib.rs",
        "src-tauri/src/ai_commands.rs",
        "crates/yaet-surfaces/src/mcp.rs",
        "crates/yaet-surfaces/src/acp.rs",
        "crates/yaet-surfaces/src/cli.rs",
    ] {
        let src = read(rel);
        for (idx, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains("yaet_exec::run_tool("),
                "{rel}:{} calls run_tool directly; use yaet-surfaces tools::dispatch",
                idx + 1
            );
        }
    }
}

#[test]
fn ops_do_not_depend_on_execution_policy_or_audit() {
    // v1 runtime/ops guard: auditing lives at the dispatch point, so the ops
    // layer must stay below the execution lifecycle.
    let manifest = read("crates/yaet-ops/Cargo.toml");
    let deps = dependency_block(&manifest, "dependencies");
    for forbidden in ["yaet-policy", "yaet-exec", "yaet-audit", "tauri"] {
        assert!(
            !deps.contains(forbidden),
            "yaet-ops must not depend on {forbidden}:\n{deps}"
        );
    }
}

#[test]
fn surfaces_reach_tool_registry_only_through_dispatch() {
    // Only crates/yaet-surfaces/src/tools.rs may call registry.call directly;
    // every other surface has to go through dispatch -> run_tool.
    let mut offenders = Vec::new();
    for rel in [
        "src-tauri/src/lib.rs",
        "src-tauri/src/ai_commands.rs",
        "crates/yaet-surfaces/src/mcp.rs",
        "crates/yaet-surfaces/src/acp.rs",
        "crates/yaet-surfaces/src/cli.rs",
        "crates/yaet-surfaces/src/ai_chat.rs",
        "crates/yaet-surfaces/src/ssh_config.rs",
        "crates/yaet-surfaces/src/profiles_import.rs",
    ] {
        let src = read(rel);
        for (idx, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("registry.call(") || code.contains(".registry.call(") {
                offenders.push(format!("{rel}:{}", idx + 1));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "surfaces must dispatch through tools::dispatch: {offenders:?}"
    );
}

#[test]
fn plugin_frame_session_and_frontend_require_enabled_external_plugin() {
    // A disabled (or unknown/bundled) plugin must not receive a frame token or
    // have its frontend served: the iframe is a capability boundary, so serving
    // code for a plugin the user did not enable would expose its UI surface.
    let plugins = read("src-tauri/src/plugins.rs");
    assert!(
        plugins.contains("p.enabled"),
        "plugins_frame_session must require the plugin to be enabled"
    );
    assert!(
        plugins.contains("enabled_external"),
        "serve_frontend must gate on an enabled external plugin"
    );
    // The protocol handler must only serve when the issued token matches.
    let lib = read("src-tauri/src/lib.rs");
    assert!(
        lib.contains("state.frames.plugin_for(token, &plugin_id)"),
        "yaet-plugin protocol must validate the frame token before serving"
    );
}

#[test]
fn plugin_rpc_denies_before_starting_runtime() {
    // plugins.rpc must go through the manifest/channel gate (crown jewels +
    // undeclared channel) before it can start or reach a sidecar.
    let host = read("crates/yaet-plugin/src/host.rs");
    let check = host.find("check_channel(plugin_id, manifest, kind, channel)").expect("rpc must check channel");
    let ensure = host.find("ensure_runtime(plugin_id)").expect("rpc must start runtime");
    assert!(check < ensure, "channel gate must run before ensure_runtime");
    assert!(host.contains("\"PLUGIN_CHANNEL_FORBIDDEN\"") || read("crates/yaet-plugin/src/channels.rs").contains("PLUGIN_CHANNEL_FORBIDDEN"));
}

#[test]
fn cloud_sync_never_includes_policy_or_grants() {
    // policy.json lowers the floor and grants pre-approve on this machine;
    // neither may ever be synced/backed up by cloud (pinned in v1 and v2).
    let cloud = read("crates/yaet-ops/src/cloud.rs");
    for needle in ["policy.json", "policy.grants.json"] {
        assert!(cloud.contains(needle), "cloud.rs must mention {needle} in its deny/ignore list or test");
    }
    assert!(
        cloud.contains("files_for_items_ignores_policy_and_unknowns"),
        "cloud sync must pin the policy/grants exclusion regression test"
    );
}
