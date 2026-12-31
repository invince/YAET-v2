//! Action model and tool/entry classification tables.
//!
//! The `effect` is derived from the verb; callers cannot supply it. The
//! tool-name -> verb table is the single source of truth for what an agent
//! tool does.

use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("Execution policy: origin is required (caller/uiPresent/chatSessionId)")]
    OriginRequired,
    #[error("Execution policy: origin.caller is required")]
    CallerRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verb {
    Exec,
    Privilege,
    ExecDetach,
    ExecRead,
    ExecKill,
    FilesList,
    FilesRead,
    FilesStat,
    FilesSearch,
    FilesWrite,
    FilesDelete,
    FilesRename,
    FilesCopy,
    FilesMove,
    FilesMkdir,
    FilesChmod,
    FilesDownload,
    SessionAttach,
    SessionSend,
    SessionRead,
    SessionClose,
    SessionList,
    ProfileList,
    KnownHostsManage,
    Unknown,
}

impl Verb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Privilege => "privilege",
            Self::ExecDetach => "exec.detach",
            Self::ExecRead => "exec.read",
            Self::ExecKill => "exec.kill",
            Self::FilesList => "files.list",
            Self::FilesRead => "files.read",
            Self::FilesStat => "files.stat",
            Self::FilesSearch => "files.search",
            Self::FilesWrite => "files.write",
            Self::FilesDelete => "files.delete",
            Self::FilesRename => "files.rename",
            Self::FilesCopy => "files.copy",
            Self::FilesMove => "files.move",
            Self::FilesMkdir => "files.mkdir",
            Self::FilesChmod => "files.chmod",
            Self::FilesDownload => "files.download",
            Self::SessionAttach => "session.attach",
            Self::SessionSend => "session.send",
            Self::SessionRead => "session.read",
            Self::SessionClose => "session.close",
            Self::SessionList => "session.list",
            Self::ProfileList => "profile.list",
            Self::KnownHostsManage => "knownHosts.manage",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "exec" => Self::Exec,
            "privilege" => Self::Privilege,
            "exec.detach" => Self::ExecDetach,
            "exec.read" => Self::ExecRead,
            "exec.kill" => Self::ExecKill,
            "files.list" => Self::FilesList,
            "files.read" => Self::FilesRead,
            "files.stat" => Self::FilesStat,
            "files.search" => Self::FilesSearch,
            "files.write" => Self::FilesWrite,
            "files.delete" => Self::FilesDelete,
            "files.rename" => Self::FilesRename,
            "files.copy" => Self::FilesCopy,
            "files.move" => Self::FilesMove,
            "files.mkdir" => Self::FilesMkdir,
            "files.chmod" => Self::FilesChmod,
            "files.download" => Self::FilesDownload,
            "session.attach" => Self::SessionAttach,
            "session.send" => Self::SessionSend,
            "session.read" => Self::SessionRead,
            "session.close" => Self::SessionClose,
            "session.list" => Self::SessionList,
            "profile.list" => Self::ProfileList,
            "knownHosts.manage" => Self::KnownHostsManage,
            _ => Self::Unknown,
        }
    }

    pub const ALL: [Verb; 25] = [
        Self::Exec,
        Self::Privilege,
        Self::ExecDetach,
        Self::ExecRead,
        Self::ExecKill,
        Self::FilesList,
        Self::FilesRead,
        Self::FilesStat,
        Self::FilesSearch,
        Self::FilesWrite,
        Self::FilesDelete,
        Self::FilesRename,
        Self::FilesCopy,
        Self::FilesMove,
        Self::FilesMkdir,
        Self::FilesChmod,
        Self::FilesDownload,
        Self::SessionAttach,
        Self::SessionSend,
        Self::SessionRead,
        Self::SessionClose,
        Self::SessionList,
        Self::ProfileList,
        Self::KnownHostsManage,
        Self::Unknown,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Exec,
    Privilege,
    Read,
    Write,
    Destructive,
    Session,
    Unknown,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Privilege => "privilege",
            Self::Read => "read",
            Self::Write => "write",
            Self::Destructive => "destructive",
            Self::Session => "session",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "exec" => Self::Exec,
            "privilege" => Self::Privilege,
            "read" => Self::Read,
            "write" => Self::Write,
            "destructive" => Self::Destructive,
            "session" => Self::Session,
            _ => Self::Unknown,
        }
    }
}

pub const TOOL_VERBS: &[(&str, Verb)] = &[
    ("ssh_execute", Verb::Exec),
    ("ssh_sudo_execute", Verb::Privilege),
    ("yaet_profiles", Verb::ProfileList),
    ("yaet_known_hosts", Verb::KnownHostsManage),
    ("scp_list_files", Verb::FilesList),
    ("scp_read_file", Verb::FilesRead),
    ("scp_write_file", Verb::FilesWrite),
    ("scp_delete_file", Verb::FilesDelete),
    ("scp_stat", Verb::FilesStat),
    ("scp_rename", Verb::FilesRename),
    ("scp_mkdir", Verb::FilesMkdir),
    ("scp_chmod", Verb::FilesChmod),
    ("local_execute", Verb::Exec),
    ("exec_detach", Verb::ExecDetach),
    ("exec_read", Verb::ExecRead),
    ("exec_kill", Verb::ExecKill),
    ("session_attach", Verb::SessionAttach),
    ("session_send", Verb::SessionSend),
    ("session_read", Verb::SessionRead),
    ("session_close", Verb::SessionClose),
    ("session_list", Verb::SessionList),
    // builtin-AI file aliases (scp/ftp/samba)
    ("scp_delete_files", Verb::FilesDelete),
    ("scp_rename_file", Verb::FilesRename),
    ("scp_copy_files", Verb::FilesCopy),
    ("scp_move_files", Verb::FilesMove),
    ("scp_create_folder", Verb::FilesMkdir),
    ("scp_search_files", Verb::FilesSearch),
    ("scp_download_file", Verb::FilesDownload),
    ("ftp_list_files", Verb::FilesList),
    ("ftp_read_file", Verb::FilesRead),
    ("ftp_write_file", Verb::FilesWrite),
    ("ftp_delete_files", Verb::FilesDelete),
    ("ftp_rename_file", Verb::FilesRename),
    ("ftp_copy_files", Verb::FilesCopy),
    ("ftp_move_files", Verb::FilesMove),
    ("ftp_create_folder", Verb::FilesMkdir),
    ("ftp_download_file", Verb::FilesDownload),
    ("ftp_search_files", Verb::FilesSearch),
    ("samba_list_files", Verb::FilesList),
    ("samba_read_file", Verb::FilesRead),
    ("samba_write_file", Verb::FilesWrite),
    ("samba_delete_files", Verb::FilesDelete),
    ("samba_rename_file", Verb::FilesRename),
    ("samba_copy_files", Verb::FilesCopy),
    ("samba_move_files", Verb::FilesMove),
    ("samba_create_folder", Verb::FilesMkdir),
    ("samba_download_file", Verb::FilesDownload),
    ("samba_search_files", Verb::FilesSearch),
    ("winrm_execute", Verb::Exec),
];

pub fn entry_verb(tool: &str) -> Option<Verb> {
    use Verb::*;
    Some(match tool {
        "masterkey.save" | "masterkey.delete" | "masterkey.change" | "masterkey.match" => Privilege,
        "plugins.rpc" | "plugins.rpcSend" => Exec,
        "cipher.status" => FilesRead,
        "cipher.upgrade" => FilesWrite,
        "crypto.encrypt" | "crypto.decrypt" | "get-api-token" => Privilege,
        "known-hosts.add" | "known-hosts.import" | "known-hosts.remove" => Privilege,
        "known-hosts.list" | "policy.get" => FilesRead,
        "policy.set-builtin-decision" => Privilege,
        "policy.revoke-grant" | "policy.revoke-grant-prefix" => FilesWrite,
        "masterkey.exists" => FilesRead,
        "secrets.save"
        | "proxies.save"
        | "profiles.save"
        | "settings.save"
        | "setting.backup"
        | "setting.backup.restore"
        | "cloud.save"
        | "cloud.upload"
        | "cloud.download"
        | "plugins.reloadExternal"
        | "plugins.installExamples"
        | "plugins.enable"
        | "plugins.disable"
        | "tunnels.save"
        | "cloud.plan"
        | "local-file.save-temp" => FilesWrite,
        "secrets.reload"
        | "proxies.reload"
        | "settings.reload"
        | "cloud.reload"
        | "profiles.reload"
        | "tunnels.reload"
        | "plugins.list"
        | "plugins.listExamples"
        | "plugins.getExternalDir"
        | "plugins.getMergedManifest"
        | "plugins.getMergedManifestSync"
        | "plugins.readFrontend"
        | "tunnels.list"
        | "ai.fetch-models"
        | "ai.read-context-file"
        | "acp.fetch-models"
        | "check-for-updates"
        | "local-file.read"
        | "local-file.watch"
        | "local-file.unwatch" => FilesRead,
        "tunnels.start"
        | "tunnels.stop"
        | "tunnels.stop-all"
        | "policy.approval-approved"
        | "policy.approval-rejected"
        | "ai.send-chat"
        | "ai.send-chat-stream"
        | "ai.send-with-tools"
        | "acp.send"
        | "open-url"
        | "trigger-native-clipboard-paste"
        | "local-file.open" => Exec,
        "ai.cancel-chat" => SessionSend,
        "acp.close" => SessionClose,
        "session.open.custom"
        | "session.open.terminal.local"
        | "session.open.terminal.telnet"
        | "session.open.terminal.serial"
        | "session.open.terminal.winrm" => SessionAttach,
        "session.close.custom"
        | "session.close.terminal.local"
        | "session.close.terminal.telnet"
        | "session.close.terminal.serial"
        | "session.close.terminal.winrm" => SessionClose,
        "app.info" | "profiles.list-ssh" | "serial.list-ports" | "session.record.status"
        | "config.get" => FilesRead,
        "config.save" | "session.record.start" | "session.record.stop"
        | "file-explorer.upload" | "file-explorer.op" => FilesWrite,
        "terminal.open" | "terminal.close" | "open-devtools"
        | "ssh.metrics" | "file-explorer.register" | "file-explorer.register-ftp"
        | "file-explorer.register-samba" | "file-explorer.download" | "tunnels.resolve-approval"
        | "session.open.rd.vnc" | "session.open.rd.rdp" | "known-hosts.import-picked" => Exec,
        "session.close.rd.vnc" | "session.close.rd.rdp" | "file-explorer.close" => SessionClose,
        "session.open.terminal.ssh" => SessionAttach,
        "cli:masterkey" | "cli:known-hosts" => Privilege,
        "cli:cloud" => FilesWrite,
        "cli:doctor" => FilesRead,
        "cli:upgrade" => Exec,
        _ => return None,
    })
}

pub fn verb_for_tool(tool: &str) -> Verb {
    if let Some((_, verb)) = TOOL_VERBS.iter().find(|(name, _)| *name == tool) {
        return *verb;
    }
    entry_verb(tool).unwrap_or(Verb::Unknown)
}

pub fn effect_for_verb(verb: Verb) -> Effect {
    match verb {
        Verb::Exec | Verb::ExecDetach | Verb::ExecKill => Effect::Exec,
        Verb::Privilege | Verb::KnownHostsManage => Effect::Privilege,
        Verb::ExecRead
        | Verb::FilesList
        | Verb::FilesRead
        | Verb::FilesStat
        | Verb::FilesSearch
        | Verb::SessionRead
        | Verb::SessionList
        | Verb::ProfileList => Effect::Read,
        Verb::FilesWrite
        | Verb::FilesRename
        | Verb::FilesCopy
        | Verb::FilesMove
        | Verb::FilesMkdir
        | Verb::FilesChmod
        | Verb::FilesDownload => Effect::Write,
        Verb::FilesDelete => Effect::Destructive,
        Verb::SessionAttach | Verb::SessionSend | Verb::SessionClose => Effect::Session,
        Verb::Unknown => Effect::Unknown,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub caller: String,
    pub ui_present: Option<bool>,
    pub chat_session_id: Option<String>,
}

impl Origin {
    pub fn new(caller: impl Into<String>) -> Self {
        Self {
            caller: caller.into(),
            ui_present: None,
            chat_session_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub tool: String,
    pub verb: Verb,
    pub target: Option<String>,
    pub resource: Option<String>,
    pub effect: Effect,
    pub origin: Origin,
}

fn as_object(args: &Value) -> Option<&serde_json::Map<String, Value>> {
    args.as_object()
}

fn first_string(args: &Value, keys: &[&str]) -> Option<String> {
    let obj = as_object(args)?;
    for key in keys {
        if let Some(Value::String(s)) = obj.get(*key) {
            if !s.is_empty() {
                return Some(s.clone());
            }
        }
    }
    None
}

fn truthy(args: &Value, key: &str) -> bool {
    let Some(obj) = as_object(args) else {
        return false;
    };
    match obj.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|v| v != 0.0).unwrap_or(false),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

fn session_target(args: &Value) -> String {
    let explicit = match args.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.to_lowercase()),
        Some(other) => Some(other.to_string().to_lowercase()),
    };
    if explicit.as_deref() == Some("profile") {
        let typ = args
            .get("profileType")
            .and_then(Value::as_str)
            .or_else(|| args.get("connectorType").and_then(Value::as_str));
        if let Some(t) = typ {
            if matches!(
                t,
                "SSH_TERMINAL"
                    | "TELNET_TERMINAL"
                    | "WIN_RM_TERMINAL"
                    | "SERIAL_TERMINAL"
                    | "LOCAL_TERMINAL"
            ) {
                return "profile".into();
            }
            return "non-terminal".into();
        }
        return "profile".into();
    }
    if let Some(explicit) = explicit {
        if matches!(explicit.as_str(), "ssh" | "local" | "telnet" | "serial") {
            return explicit;
        }
    }
    if [
        "profileId",
        "profileName",
        "host",
        "username",
        "password",
        "privateKey",
    ]
    .iter()
    .any(|k| truthy(args, k))
    {
        return "ssh".into();
    }
    "local".into()
}

fn derive_target(tool: &str, args: &Value) -> Option<String> {
    if entry_verb(tool).is_some() {
        if let Some(named) = first_string(args, &["profileId", "profileName", "profile", "host"]) {
            return Some(named);
        }
        if let Some(pathish) = first_string(args, &["path", "filePath", "remotePath", "localPath"])
        {
            return Some(pathish);
        }
        if let Value::String(s) = args {
            if !s.is_empty() && s.len() <= 512 {
                return Some(s.clone());
            }
        }
        return Some("local".into());
    }

    let verb = verb_for_tool(tool);
    match verb {
        Verb::SessionAttach => Some(session_target(args)),
        Verb::SessionSend | Verb::SessionRead | Verb::SessionClose => Some("session".into()),
        Verb::FilesDownload => Some(if truthy(args, "localPath") {
            "local".into()
        } else {
            "remote".into()
        }),
        Verb::FilesList
        | Verb::FilesRead
        | Verb::FilesStat
        | Verb::FilesSearch
        | Verb::FilesWrite
        | Verb::FilesDelete
        | Verb::FilesRename
        | Verb::FilesCopy
        | Verb::FilesMove
        | Verb::FilesMkdir
        | Verb::FilesChmod => Some("remote".into()),
        Verb::Exec | Verb::ExecDetach | Verb::ExecKill => Some(
            if truthy(args, "profileId") || truthy(args, "profileName") || truthy(args, "host") {
                "remote".into()
            } else {
                "local".into()
            },
        ),
        Verb::Privilege => Some("remote".into()),
        _ => None,
    }
}

fn derive_resource(tool: &str, args: &Value) -> Option<String> {
    match verb_for_tool(tool) {
        Verb::Exec | Verb::Privilege | Verb::ExecDetach => {
            first_string(args, &["command", "input", "cmd"])
        }
        Verb::FilesDownload => first_string(args, &["localPath", "path"]),
        Verb::FilesList
        | Verb::FilesRead
        | Verb::FilesStat
        | Verb::FilesSearch
        | Verb::FilesWrite
        | Verb::FilesDelete
        | Verb::FilesMkdir
        | Verb::FilesChmod => first_string(args, &["path", "localPath"]),
        Verb::FilesRename | Verb::FilesCopy | Verb::FilesMove => {
            first_string(args, &["source", "path", "targetPath"])
        }
        Verb::SessionAttach => first_string(args, &["profileId", "profileName"]),
        Verb::SessionSend | Verb::SessionRead | Verb::SessionClose => {
            first_string(args, &["sessionId", "id"])
        }
        Verb::KnownHostsManage => first_string(args, &["host", "profileId", "profileName"]),
        _ => None,
    }
}

pub fn assert_origin(origin: Option<&Origin>) -> Result<(), PolicyError> {
    let Some(origin) = origin else {
        return Err(PolicyError::OriginRequired);
    };
    if origin.caller.is_empty() {
        return Err(PolicyError::CallerRequired);
    }
    Ok(())
}

pub fn create_action(
    tool: &str,
    args: &Value,
    origin: Option<&Origin>,
) -> Result<Action, PolicyError> {
    assert_origin(origin)?;
    let empty = Value::Object(Default::default());
    let args = if args.is_object() || args.is_string() {
        args
    } else {
        &empty
    };
    let verb = verb_for_tool(tool);
    Ok(Action {
        tool: tool.to_string(),
        verb,
        target: derive_target(tool, args),
        resource: derive_resource(tool, args),
        effect: effect_for_verb(verb),
        origin: origin.cloned().unwrap_or(Origin::new("unknown")),
    })
}
