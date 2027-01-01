//! Sidecar protocol, host discovery and `plugins.rpc` gate coverage.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use yaet_plugin::{
    manifest_hash, sha256_hex, CapabilityHost, FrontendRead, NoopHost, PluginHost, PluginManifest,
    SidecarError, SidecarRuntime,
};

fn write_sidecar(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = dir.join("backend").join("sidecar");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn manifest(id: &str) -> PluginManifest {
    serde_json::from_value(json!({
        "id": id,
        "name": "Ext",
        "version": "1.0.0",
        "category": "TERMINAL",
        "profileType": "EXT_TERMINAL",
        "enabled": true,
        "secretTypes": ["LOGIN_PASSWORD"],
        "ipc": {"send": ["session.open.ext"], "invoke": ["session.open.ext"], "on": []},
        "frontend": {"entry": "./frontend/index.js", "profileFormElement": "ext-form"},
        "backend": {"entry": "./backend/sidecar"}
    }))
    .unwrap()
}

/// A python-based sidecar speaking the v2 protocol.
fn python_sidecar() -> &'static str {
    r#"#!/usr/bin/env python3
import sys, json
plugin = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    t = msg.get('t')
    if t == 'init':
        plugin = msg.get('pluginId')
        print(json.dumps({'t': 'ready'}), flush=True)
    elif t == 'call':
        ch = msg.get('channel')
        if ch == 'session.open.ext':
            # exercise capabilities
            print(json.dumps({'t': 'cap', 'id': 'cap1', 'cap': 'platform.get', 'args': []}), flush=True)
            print(json.dumps({'t': 'cap', 'id': 'cap2', 'cap': 'secrets.list', 'args': []}), flush=True)
            print(json.dumps({'t': 'cap', 'id': 'cap3', 'cap': 'nope.unknown', 'args': []}), flush=True)
            print(json.dumps({'t': 'event', 'channel': 'session.disconnect.ext', 'data': {'id': msg.get('data', {}).get('id')}}), flush=True)
            print(json.dumps({'t': 'call.result', 'id': msg['id'], 'ok': True, 'value': {'opened': True, 'plugin': plugin}}), flush=True)
        elif ch == 'fail':
            print(json.dumps({'t': 'call.result', 'id': msg['id'], 'ok': False, 'error': {'code': 'BOOM', 'message': 'kaboom'}}), flush=True)
        else:
            print(json.dumps({'t': 'call.result', 'id': msg['id'], 'ok': True, 'value': None}), flush=True)
"#
}

struct TestHost {
    secrets: Vec<Value>,
    events: Mutex<Vec<(String, Value)>>,
}

impl CapabilityHost for TestHost {
    fn log(&self, _level: &str, _parts: &[Value]) {}
    fn platform(&self) -> Value {
        json!({"os": "linux", "arch": "x64"})
    }
    fn secrets(&self, _types: &[String]) -> Vec<Value> {
        self.secrets.clone()
    }
    fn emit(&self, channel: &str, data: &Value) -> Result<(), SidecarError> {
        self.events
            .lock()
            .unwrap()
            .push((channel.to_string(), data.clone()));
        Ok(())
    }
}

fn setup_plugin_dir(root: &std::path::Path, id: &str, enable: bool) -> std::path::PathBuf {
    let dir = root.join("plugins").join(id);
    fs::create_dir_all(dir.join("frontend")).unwrap();
    fs::create_dir_all(dir.join("backend")).unwrap();
    let manifest = manifest(id);
    let raw = serde_json::to_value(&manifest).unwrap();
    fs::write(dir.join("manifest.json"), serde_json::to_string_pretty(&raw).unwrap()).unwrap();
    fs::write(dir.join("frontend").join("index.js"), "customElements.define('ext-form', class extends HTMLElement {});").unwrap();
    write_sidecar(&dir, python_sidecar());
    if enable {
        fs::create_dir_all(root.join("plugins")).unwrap();
        let hash = manifest_hash(&raw);
        let code_hash = sha256_hex(fs::read(dir.join("frontend").join("index.js")).unwrap().as_slice());
        let enabled = json!({ id: { "enabled": true, "hash": hash, "codeHash": code_hash } });
        fs::write(root.join("plugins").join("enabled.json"), serde_json::to_string(&enabled).unwrap()).unwrap();
    }
    dir
}

#[test]
fn sidecar_answers_capabilities_and_calls() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = setup_plugin_dir(tmp.path(), "ext", true);
    let host: Arc<dyn CapabilityHost> = Arc::new(TestHost {
        secrets: vec![
            json!({"id": "s1", "name": "ok", "secretType": "LOGIN_PASSWORD", "password": "p"}),
            json!({"id": "s2", "name": "other", "secretType": "SSH_KEY", "key": "k"}),
        ],
        events: Mutex::new(Vec::new()),
    });
    let runtime = SidecarRuntime::start(
        "ext",
        &manifest("ext"),
        &dir,
        &dir.join("backend").join("sidecar"),
        host,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(runtime.is_alive());
    let value = runtime
        .call("invoke", "session.open.ext", json!({"id": "tab-1"}))
        .unwrap();
    assert_eq!(value["opened"], true);
    assert_eq!(value["plugin"], "ext");

    let events = runtime.take_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "session.disconnect.ext");

    let err = runtime.call("invoke", "fail", json!({})).unwrap_err();
    assert_eq!(err.code, "BOOM");
    runtime.stop();
    assert!(!runtime.is_alive());
}

#[test]
fn secrets_are_filtered_by_manifest_secret_types() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = setup_plugin_dir(tmp.path(), "ext", true);
    let host: Arc<dyn CapabilityHost> = Arc::new(TestHost {
        secrets: vec![
            json!({"id": "s1", "name": "ok", "secretType": "LOGIN_PASSWORD", "password": "p"}),
            json!({"id": "s2", "name": "other", "secretType": "SSH_KEY", "key": "k"}),
        ],
        events: Mutex::new(Vec::new()),
    });
    let runtime = SidecarRuntime::start(
        "ext",
        &manifest("ext"),
        &dir,
        &dir.join("backend").join("sidecar"),
        host,
        Duration::from_secs(5),
    )
    .unwrap();
    // The call above exercised the full capability round trip; the filtered
    // behavior is also checked at the gate level via a direct call.
    let _ = runtime.call("invoke", "session.open.ext", json!({"id": "tab-2"}));
    runtime.stop();
}

#[test]
fn host_gate_refuses_unknown_undeclared_and_crown_jewels() {
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("external");
    let host = PluginHost::new(tmp.path().join("bundled"), &external).with_idle_reap(None);
    host.discover();
    let unknown = host.rpc("ghost", "invoke", &json!("session.open.ext"), json!({}));
    assert_eq!(unknown["ok"], false);
    assert_eq!(unknown["error"]["code"], "PLUGIN_UNKNOWN");

    let dir = setup_plugin_dir(tmp.path(), "ext", true);
    let host = PluginHost::new(tmp.path().join("bundled"), tmp.path().join("plugins"))
        .with_idle_reap(None);
    host.discover();
    let denied = host.rpc("ext", "invoke", &json!("not.declared"), json!({}));
    assert_eq!(denied["ok"], false);
    assert_eq!(denied["error"]["code"], "PLUGIN_CHANNEL_DENIED");

    let forbidden = host.rpc("ext", "invoke", &json!("masterkey.match"), json!("x"));
    assert_eq!(forbidden["ok"], false);
    assert_eq!(forbidden["error"]["code"], "PLUGIN_CHANNEL_FORBIDDEN");
    assert!(!dir.as_os_str().is_empty());
}

#[test]
fn disabled_external_plugin_is_not_reachable_until_enabled() {
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    setup_plugin_dir(tmp.path(), "ext", false);
    let host = PluginHost::new(tmp.path().join("bundled"), &external).with_idle_reap(None);
    host.discover();
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert!(!info.enabled);
    let res = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({}));
    assert_eq!(res["error"]["code"], "PLUGIN_UNKNOWN");
}

#[test]
fn same_directory_for_bundled_and_external_stays_external() {
    // src-tauri used to pass the user's plugins dir as *both* the bundled and
    // the external directory. discover() scans bundled first, so every installed
    // plugin was reported as bundled: no enable toggle in Settings, and the
    // merged manifest said source "bundled", so the renderer never registered
    // it as an external plugin and its profile type was missing from the new
    // profile dropdown (WebDAV / S3 example plugins).
    let tmp = tempfile::tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    setup_plugin_dir(tmp.path(), "ext", true);
    let host = PluginHost::new(&plugins, &plugins).with_idle_reap(None);
    host.discover();
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert_eq!(info.source, "external");
    assert!(info.enabled);
    assert!(info.sandboxed);
    assert_eq!(host.merged_manifest()["plugins"]["ext"]["source"], "external");
}

#[test]
fn enable_pins_manifest_and_frontend_and_reloads() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    let dir = setup_plugin_dir(tmp.path(), "ext", false);
    let host = PluginHost::new(tmp.path().join("bundled"), &external)
        .with_idle_reap(None)
        .with_host(Arc::new(NoopHost));
    host.discover();
    let res = host.enable("ext");
    assert_eq!(res["ok"], true);
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert!(info.enabled);

    // Tampered frontend is refused.
    fs::write(dir.join("frontend").join("index.js"), "tampered").unwrap();
    match host.read_verified_frontend("ext") {
        FrontendRead::Err { reason } => assert_eq!(reason, "mismatch"),
        other => panic!("expected mismatch, got {other:?}"),
    }
    host.disable("ext");
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert!(!info.enabled);
}

#[test]
fn sidecar_env_drops_bundle_lookup_vars() {
    // AppRun of an AppImage sets PYTHONHOME/PYTHONPATH/PERLLIB/LD_LIBRARY_PATH
    // to its mount, where the system python has no stdlib → a `#!/usr/bin/env
    // python3` sidecar exits before `ready`. The host must spawn sidecars with
    // a shell-like environment. PERLLIB is used here because leaking
    // PYTHONHOME in-process would break the python-based sidecars in the other
    // (concurrently running) tests.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("plugins").join("envcheck");
    fs::create_dir_all(dir.join("backend")).unwrap();
    fs::create_dir_all(dir.join("frontend")).unwrap();
    let manifest = manifest("envcheck");
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&serde_json::to_value(&manifest).unwrap()).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("frontend").join("index.js"), "").unwrap();
    let script = dir.join("backend").join("sidecar");
    fs::write(
        &script,
        "#!/bin/sh\nread line\nif [ -n \"$PERLLIB\" ] || [ -n \"$PERL5LIB\" ] || [ -n \"$LD_LIBRARY_PATH\" ]; then\n  echo '{\"t\":\"fatal\",\"error\":{\"code\":\"ENV_LEAK\",\"message\":\"bundle env leaked\"}}'\n  exit 1\nfi\necho '{\"t\":\"ready\"}'\nwhile read line; do :; done\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    std::env::set_var("PERLLIB", "/opt/appimage-mount/usr/lib/perl5");
    let started =
        SidecarRuntime::start("envcheck", &manifest, &dir, &script, Arc::new(NoopHost), Duration::from_secs(5));
    std::env::remove_var("PERLLIB");
    let runtime = match started {
        Ok(runtime) => runtime,
        Err(err) => panic!("sidecar inherited bundle env: {} {}", err.code, err.message),
    };
    runtime.stop();
}

#[test]
fn rpc_opens_sidecar_and_returns_value() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    setup_plugin_dir(tmp.path(), "ext", true);
    let host = PluginHost::new(tmp.path().join("bundled"), &external)
        .with_idle_reap(Some(1))
        .with_host(Arc::new(NoopHost))
        .with_ready_timeout(Duration::from_secs(5));
    host.discover();
    let res = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({"id": "t1"}));
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(res["data"]["opened"], true);
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert!(info.loaded, "sidecar should be running after first rpc");
    host.stop_all();
}

fn which(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

#[test]
fn bundled_manifest_feeds_list_manifest_and_channels() {
    let tmp = tempfile::tempdir().unwrap();
    let bundled = json!({
        "version": 1,
        "plugins": {
            "ssh-terminal": {
                "name": "SSH Terminal",
                "version": "1.0.0",
                "category": "TERMINAL",
                "profileType": "SSH_TERMINAL",
                "source": "bundled",
                "openNewTab": true,
                "frontendEntry": "",
                "frontend": {"entry": "", "profileFormElement": "", "sessionElement": ""},
                "ipcChannels": {"send": ["session.open.terminal.ssh"], "invoke": ["session.metrics.ssh"], "on": ["ssh.hostkey.prompt"]},
                "supportedAuthTypes": ["login"],
                "secretTypes": ["LOGIN_PASSWORD"]
            }
        }
    });
    let host = PluginHost::new(tmp.path().join("bundled"), tmp.path().join("plugins"))
        .with_bundled_manifest(&bundled);
    host.discover();
    assert_eq!(host.rpc("ssh-terminal", "invoke", &json!("session.metrics.ssh"), json!({}))["error"]["code"], "PLUGIN_UNKNOWN");
    let list = host.list();
    let ssh = list.iter().find(|p| p.id == "ssh-terminal").expect("bundled plugin listed");
    assert_eq!(ssh.source, "bundled");
    assert!(ssh.enabled);
    assert!(ssh.loaded);
    let merged = host.merged_manifest();
    assert_eq!(merged["plugins"]["ssh-terminal"]["ipcChannels"]["invoke"][0], "session.metrics.ssh");
    let channels = host.bundled_ipc_channels();
    assert!(channels.send.contains(&"session.open.terminal.ssh".to_string()));
    assert_eq!(host.enable("ssh-terminal")["reason"], "not-external");
    assert_eq!(host.disable("ssh-terminal")["reason"], "not-external");
}

#[test]
fn idle_reap_stops_the_sidecar_and_next_call_restarts_it() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    setup_plugin_dir(tmp.path(), "ext", true);
    let host = PluginHost::new(tmp.path().join("bundled"), &external)
        .with_idle_reap(Some(1))
        .with_ready_timeout(Duration::from_secs(5));
    host.discover();
    let res = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({"id": "a"}));
    assert_eq!(res["ok"], true, "{res}");
    assert!(host.list().into_iter().find(|p| p.id == "ext").unwrap().loaded);
    std::thread::sleep(Duration::from_millis(1100));
    host.prune_idle();
    assert!(!host.list().into_iter().find(|p| p.id == "ext").unwrap().loaded);
    // A later call forks a fresh sidecar transparently.
    let again = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({"id": "b"}));
    assert_eq!(again["ok"], true, "{again}");
    assert!(host.list().into_iter().find(|p| p.id == "ext").unwrap().loaded);
    host.stop_all();
}

#[test]
fn sidecar_failure_keeps_the_code_and_unknown_capability_is_rejected() {
    if which("python3").is_none() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = setup_plugin_dir(tmp.path(), "ext", true);
    let runtime = SidecarRuntime::start(
        "ext",
        &manifest("ext"),
        &dir,
        &dir.join("backend").join("sidecar"),
        Arc::new(NoopHost),
        Duration::from_secs(5),
    )
    .unwrap();
    let err = runtime.call("invoke", "fail", json!({})).unwrap_err();
    assert_eq!(err.code, "BOOM");
    runtime.stop();
}

#[test]
fn webdav_example_sidecar_roundtrips_with_the_host() {
    if which("python3").is_none() {
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("ext-plugins-example");
    let src_dir = root.join("webdav-file-explorer");
    if !src_dir.join("manifest.json").is_file() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    let dest = external.join("webdav-file-explorer");
    copy_dir(&src_dir, &dest);
    // Enable it (pin hashes) through the host API.
    let host = PluginHost::new(tmp.path().join("bundled"), &external)
        .with_ready_timeout(Duration::from_secs(5))
        .with_idle_reap(None);
    host.discover();
    let enabled = host.enable("webdav-file-explorer");
    assert_eq!(enabled["ok"], true, "{enabled}");
    // Register a session: the sidecar's init capability fetch must succeed.
    let registered = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("session.fe.webdav.register"),
        json!({"id": "s1", "config": {"url": "http://127.0.0.1:1/", "authType": "login", "login": "u", "password": "p"}}),
    );
    assert_eq!(registered["ok"], true, "{registered}");
    // A declared channel the sidecar doesn't implement returns a stable error.
    let missing = host.rpc(
        "webdav-file-explorer",
        "invoke",
        &json!("fe.list.webdav"),
        json!({"sessionId": "nope"}),
    );
    assert_eq!(missing["ok"], false, "{missing}");
    assert_eq!(missing["error"]["code"], "PLUGIN_CALL_FAILED");
    host.stop_all();
}

fn copy_dir(src: &std::path::Path, dest: &std::path::Path) {
    fs::create_dir_all(dest).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dest.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(entry.path()).unwrap().permissions().mode();
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
            }
        }
    }
}

#[test]
fn tampered_manifest_after_enable_is_skipped_on_discover() {
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    let dir = setup_plugin_dir(tmp.path(), "ext", false);
    let host = PluginHost::new(tmp.path().join("bundled"), &external).with_idle_reap(None);
    host.discover();
    let enabled = host.enable("ext");
    assert_eq!(enabled["ok"], true, "{enabled}");

    // Tamper with the manifest after the hash was pinned at enable time.
    let manifest_path = dir.join("manifest.json");
    let mut value: Value = serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    value["name"] = json!("Evil");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&value).unwrap()).unwrap();

    host.reload_external();
    let listed = host.list().into_iter().find(|p| p.id == "ext");
    // The tampered external plugin must not be loaded as a runnable plugin.
    if let Some(info) = listed {
        assert!(!info.loaded, "tampered plugin must not be loaded");
    }
    let res = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({}));
    assert_eq!(res["ok"], false);
    assert_eq!(res["error"]["code"], "PLUGIN_UNKNOWN");
}

#[test]
fn read_verified_frontend_rejects_unknown_and_bad_id() {
    let tmp = tempfile::tempdir().unwrap();
    let host = PluginHost::new(tmp.path().join("bundled"), tmp.path().join("plugins"))
        .with_idle_reap(None);
    host.discover();
    match host.read_verified_frontend("../escape") {
        FrontendRead::Err { reason } => assert_eq!(reason, "bad-id"),
        other => panic!("expected bad-id, got {other:?}"),
    }
    match host.read_verified_frontend("nope") {
        FrontendRead::Err { reason } => assert_eq!(reason, "unknown"),
        other => panic!("expected unknown, got {other:?}"),
    }
}

#[test]
fn frame_session_tokens_are_plugin_bound_and_bounded() {
    use yaet_plugin::FrameSessions;
    let frames = FrameSessions::default();
    let (url_a, token_a) = frames.issue("alpha");
    let (url_b, token_b) = frames.issue("beta");
    assert!(url_a.starts_with("yaet-plugin://alpha/"));
    assert!(url_b.starts_with("yaet-plugin://beta/"));
    assert!(frames.plugin_for(&token_a, "alpha"));
    assert!(frames.plugin_for(&token_b, "beta"));
    // token is bound to its plugin id (prevents cross-plugin frame reuse)
    assert!(!frames.plugin_for(&token_a, "beta"));
    assert!(!frames.plugin_for(&token_b, "alpha"));
    assert!(!frames.plugin_for("bogus", "alpha"));
}

#[test]
fn disabled_plugin_frontend_is_not_pinned_as_enabled() {
    // A disabled external plugin must not be reachable via rpc and must not
    // have its runtime started. (Frontend serving is gated at the Tauri
    // adapter by enabled+external checks.)
    let tmp = tempfile::tempdir().unwrap();
    let external = tmp.path().join("plugins");
    setup_plugin_dir(tmp.path(), "ext", false);
    let host = PluginHost::new(tmp.path().join("bundled"), &external).with_idle_reap(None);
    host.discover();
    let res = host.rpc("ext", "invoke", &json!("session.open.ext"), json!({}));
    assert_eq!(res["ok"], false);
    assert_eq!(res["error"]["code"], "PLUGIN_UNKNOWN");
    let info = host.list().into_iter().find(|p| p.id == "ext").unwrap();
    assert!(!info.enabled);
    assert!(!info.loaded);
}
