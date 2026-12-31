use serde_json::{json, Map, Value};

use crate::context::{
    assert_profile_connection_args, list_ssh_profiles, resolve_agent_profile_config, ToolContext,
};
use crate::error::ToolError;
use crate::local;
use crate::remote;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    SshExecute,
    SshSudoExecute,
    YaetProfiles,
    ScpListFiles,
    ScpReadFile,
    ScpWriteFile,
    ScpDeleteFile,
    ScpDeleteFiles,
    ScpStat,
    ScpRename,
    ScpRenameFile,
    ScpMkdir,
    ScpCreateFolder,
    ScpChmod,
    ScpCopyFiles,
    ScpMoveFiles,
    ScpDownloadFile,
    ScpSearchFiles,
    LocalExecute,
    ExecDetach,
    ExecRead,
    ExecKill,
    SessionAttach,
    SessionSend,
    SessionRead,
    SessionClose,
    SessionList,
    YaetKnownHosts,
    FtpListFiles,
    FtpReadFile,
    FtpWriteFile,
    FtpDeleteFiles,
    FtpRenameFile,
    FtpCopyFiles,
    FtpMoveFiles,
    FtpCreateFolder,
    FtpDownloadFile,
    FtpSearchFiles,
    SambaListFiles,
    SambaReadFile,
    SambaWriteFile,
    SambaDeleteFiles,
    SambaRenameFile,
    SambaCopyFiles,
    SambaMoveFiles,
    SambaCreateFolder,
    SambaDownloadFile,
    SambaSearchFiles,
    WinrmExecute,
}

#[derive(Debug, Clone)]
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub kind: ToolKind,
}

impl Tool {
    pub fn properties(&self) -> Vec<String> {
        self.input_schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct ToolRegistry {
    context: ToolContext,
    tools: Vec<Tool>,
}

impl ToolRegistry {
    pub fn new(context: ToolContext) -> Self {
        Self {
            context,
            tools: shared_tool_definitions(),
        }
    }

    pub fn context(&self) -> &ToolContext {
        &self.context
    }

    pub fn tools(&self) -> &[Tool] {
        &self.tools
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn find(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.name == name)
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.tools.iter().map(|t| t.name).collect()
    }

    pub async fn call(&self, name: &str, args: Value) -> Result<Value, ToolError> {
        let tool = self
            .find(name)
            .ok_or_else(|| ToolError::new("UNKNOWN_TOOL", format!("Unknown tool '{name}'")))?;
        dispatch(tool.kind, &self.context, args).await
    }
}

fn profile_properties() -> Value {
    json!({
        "profileId": {
            "type": "string",
            "description": "YAET profile id (from yaet_profiles). Preferred stable identifier; overrides profileName."
        },
        "profileName": {
            "type": "string",
            "description": "YAET profile name. Resolves credentials from the encrypted YAET store. Ignored if profileId is given."
        }
    })
}

fn object_schema(extra: Value, required: &[&str], additional_properties: Option<bool>) -> Value {
    let mut props = Map::new();
    if let Some(obj) = profile_properties().as_object() {
        for (k, v) in obj {
            props.insert(k.clone(), v.clone());
        }
    }
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            props.insert(k.clone(), v.clone());
        }
    }
    let mut schema = json!({
        "type": "object",
        "properties": props,
        "required": required,
    });
    if let Some(additional) = additional_properties {
        schema["additionalProperties"] = json!(additional);
    }
    schema
}

fn plain_schema(props: Value, required: &[&str], additional_properties: Option<bool>) -> Value {
    let mut schema = json!({
        "type": "object",
        "properties": props,
        "required": required,
    });
    if let Some(additional) = additional_properties {
        schema["additionalProperties"] = json!(additional);
    }
    schema
}

fn exec_schema(description: &str) -> Value {
    object_schema(
        json!({
            "command": { "type": "string", "description": description },
            "timeoutSeconds": { "type": "number", "description": "Seconds to wait before timing out (default: 30).", "default": 30 },
            "capture": { "type": "string", "enum": ["truncate", "disk"], "description": "truncate (default) keeps the first max bytes; disk also spills full output and returns outputId.", "default": "truncate" }
        }),
        &["command"],
        None,
    )
}

fn scp_schema(extra: Value, required: &[&str]) -> Value {
    object_schema(extra, required, None)
}

pub fn shared_tool_definitions() -> Vec<Tool> {
    vec![
        Tool {
            name: "ssh_execute",
            description: "Execute a command on a remote server via SSH. Requires profileId or profileName; credentials never pass through the agent.",
            input_schema: exec_schema("Command to execute on the remote server"),
            kind: ToolKind::SshExecute,
        },
        Tool {
            name: "ssh_sudo_execute",
            description: "Execute a sudo command on a remote server via SSH. Reuses the resolved profile password for sudo; requires profileId or profileName.",
            input_schema: exec_schema("Sudo command to execute"),
            kind: ToolKind::SshSudoExecute,
        },
        Tool {
            name: "yaet_profiles",
            description: "List available SSH/SFTP profiles stored in YAET. Prefer the returned id with profileId on ssh_/scp_ tools; profileName is also accepted.",
            input_schema: plain_schema(json!({}), &[], None),
            kind: ToolKind::YaetProfiles,
        },
        Tool {
            name: "scp_list_files",
            description: "List files in a remote directory via SFTP/SCP. Prefer profileId from yaet_profiles, or use profileName.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote directory path (default: /).", "default": "/" },
                    "limit": { "type": "number", "description": "Max entries to return (default: 200).", "default": 200 },
                    "offset": { "type": "number", "description": "Entries to skip (default: 0).", "default": 0 },
                    "sort": { "type": "string", "enum": ["name", "size", "mtime"], "default": "name" }
                }),
                &[],
            ),
            kind: ToolKind::ScpListFiles,
        },
        Tool {
            name: "scp_read_file",
            description: "Read a remote file content via SFTP/SCP. Prefer profileId from yaet_profiles, or use profileName.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute path starting with /" },
                    "offset": { "type": "number", "description": "Byte offset to start reading from (default: 0)", "default": 0 },
                    "maxBytes": { "type": "number", "description": "Maximum bytes to return (default 64 KiB)", "default": 65536 },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"], "description": "Text encoding (default utf8)", "default": "utf8" }
                }),
                &["path"],
            ),
            kind: ToolKind::ScpReadFile,
        },
        Tool {
            name: "scp_write_file",
            description: "Write content to a remote file via SFTP/SCP. Existing files fail atomically with FILE_EXISTS unless overwrite:true is passed.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute path starting with /" },
                    "content": { "type": "string", "description": "File content to write" },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"], "description": "Text encoding (default utf8)", "default": "utf8" },
                    "overwrite": { "type": "boolean", "description": "Replace an existing file (default false)", "default": false },
                    "mode": { "type": "string", "description": "Optional safe octal mode" }
                }),
                &["path", "content"],
            ),
            kind: ToolKind::ScpWriteFile,
        },
        Tool {
            name: "scp_delete_file",
            description: "Delete a remote file via SFTP/SCP. Prefer profileId from yaet_profiles, or use profileName.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute file path starting with /" }
                }),
                &["path"],
            ),
            kind: ToolKind::ScpDeleteFile,
        },
        Tool {
            name: "scp_stat",
            description: "Read remote file or directory metadata via SFTP/SCP. Prefer profileId from yaet_profiles, or use profileName.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute path starting with /" }
                }),
                &["path"],
            ),
            kind: ToolKind::ScpStat,
        },
        Tool {
            name: "scp_rename",
            description: "Rename or move a remote file/directory via SFTP/SCP. Provide absolute target (or v1 alias newPath) OR newName in the same directory. v1 aliases oldPath/newPath are accepted.",
            input_schema: scp_schema(
                json!({
                    "source": { "type": "string", "description": "Existing remote absolute path starting with /. (v1 alias: oldPath)" },
                    "oldPath": { "type": "string", "description": "v1 alias for source." },
                    "target": { "type": "string", "description": "Optional absolute destination path. Takes precedence over newName. (v1 alias: newPath)" },
                    "newPath": { "type": "string", "description": "v1 alias for target." },
                    "newName": { "type": "string", "description": "Optional new name inside the source directory." }
                }),
                &[],
            ),
            kind: ToolKind::ScpRename,
        },
        Tool {
            name: "scp_mkdir",
            description: "Create a remote directory via SFTP/SCP. Idempotent when recursive and directory already exists.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute directory path starting with /." },
                    "recursive": { "type": "boolean", "description": "Create missing parent directories (default: true).", "default": true }
                }),
                &["path"],
            ),
            kind: ToolKind::ScpMkdir,
        },
        Tool {
            name: "scp_chmod",
            description: "Set remote file or directory permissions via SFTP/SCP using a safe mode whitelist.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote absolute path starting with /." },
                    "mode": { "type": "string", "description": "Safe octal mode such as '644' or '0755'." }
                }),
                &["path", "mode"],
            ),
            kind: ToolKind::ScpChmod,
        },
        Tool {
            name: "scp_delete_files",
            description: "Delete files or folders on a remote server via SFTP/SCP using a saved profile (v1 AI-compatible batch form).",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Parent directory path" },
                    "items": {
                        "type": "array",
                        "description": "Items to delete, each with name and type (file/folder)",
                        "items": { "type": "object", "properties": {
                            "name": { "type": "string" },
                            "type": { "type": "string", "enum": ["file", "folder"] }
                        }, "required": ["name"] }
                    }
                }),
                &["path", "items"],
            ),
            kind: ToolKind::ScpDeleteFiles,
        },
        Tool {
            name: "scp_rename_file",
            description: "Rename a file or folder on a remote server via SFTP/SCP using a saved profile (v1 AI-compatible form).",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Parent directory path" },
                    "name": { "type": "string", "description": "Current file/folder name" },
                    "newName": { "type": "string", "description": "New file/folder name" }
                }),
                &["path", "name", "newName"],
            ),
            kind: ToolKind::ScpRenameFile,
        },
        Tool {
            name: "scp_create_folder",
            description: "Create a new folder on a remote server via SFTP/SCP using a saved profile (v1 AI-compatible form).",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Parent directory path" },
                    "name": { "type": "string", "description": "New folder name" }
                }),
                &["path", "name"],
            ),
            kind: ToolKind::ScpCreateFolder,
        },
        Tool {
            name: "scp_copy_files",
            description: "Copy files or folders on a remote server via SFTP using a saved profile.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Source directory path" },
                    "names": { "type": "array", "items": { "type": "string" }, "description": "File/folder names to copy" },
                    "targetPath": { "type": "string", "description": "Target directory path" }
                }),
                &["path", "names", "targetPath"],
            ),
            kind: ToolKind::ScpCopyFiles,
        },
        Tool {
            name: "scp_move_files",
            description: "Move files or folders on a remote server via SFTP using a saved profile.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Source directory path" },
                    "names": { "type": "array", "items": { "type": "string" }, "description": "File/folder names to move" },
                    "targetPath": { "type": "string", "description": "Target directory path" }
                }),
                &["path", "names", "targetPath"],
            ),
            kind: ToolKind::ScpMoveFiles,
        },
        Tool {
            name: "scp_download_file",
            description: "Download a remote file via SFTP and return it as base64 content.",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Remote file path" },
                    "localPath": { "type": "string", "description": "Optional local path (not written in v2 agent mode; content is returned as base64)." }
                }),
                &["path"],
            ),
            kind: ToolKind::ScpDownloadFile,
        },
        Tool {
            name: "scp_search_files",
            description: "Search for files on a remote server via SFTP using a saved profile (wildcard * supported).",
            input_schema: scp_schema(
                json!({
                    "path": { "type": "string", "description": "Directory path to search in", "default": "/" },
                    "searchString": { "type": "string", "description": "Search pattern (supports * wildcard)" },
                    "caseSensitive": { "type": "boolean", "description": "Case-sensitive match (default false)", "default": false },
                    "showHiddenItems": { "type": "boolean", "description": "Include hidden files (default false)", "default": false }
                }),
                &["path", "searchString"],
            ),
            kind: ToolKind::ScpSearchFiles,
        },
        Tool {
            name: "local_execute",
            description: "Execute a command on the local machine. Returns {ok, exitCode, stdout, stderr, truncated, totalBytes}; a nonzero exit code is NOT an error (ok stays true).",
            input_schema: plain_schema(
                json!({
                    "command": { "type": "string", "description": "Command to execute" },
                    "cwd": { "type": "string", "description": "Working directory (default: process cwd)" },
                    "timeoutSeconds": { "type": "number", "description": "Seconds to wait before timing out (default: 30).", "default": 30 },
                    "capture": { "type": "string", "enum": ["truncate", "disk"], "description": "truncate (default) or disk spill.", "default": "truncate" }
                }),
                &["command"],
                None,
            ),
            kind: ToolKind::LocalExecute,
        },
        Tool {
            name: "exec_detach",
            description: "Start a local command in the background and return its tracked pid. Use exec_read and exec_kill with the pid.",
            input_schema: plain_schema(
                json!({
                    "command": { "type": "string", "description": "Command to run with the local shell" },
                    "cwd": { "type": "string", "description": "Working directory for the command" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional environment variables" }
                }),
                &["command"],
                Some(false),
            ),
            kind: ToolKind::ExecDetach,
        },
        Tool {
            name: "exec_read",
            description: "Page through captured output for a pid from exec_detach or outputId from a capture:\"disk\" exec result.",
            input_schema: plain_schema(
                json!({
                    "pid": { "type": "integer", "description": "pid returned by exec_detach" },
                    "outputId": { "type": "string", "description": "outputId returned by a capture:\"disk\" exec result" },
                    "stream": { "type": "string", "enum": ["stdout", "stderr"], "default": "stdout" },
                    "offset": { "type": "integer", "default": 0 },
                    "limitBytes": { "type": "integer", "description": "Maximum bytes to return (default 64 KiB)" }
                }),
                &[],
                Some(false),
            ),
            kind: ToolKind::ExecRead,
        },
        Tool {
            name: "exec_kill",
            description: "Terminate a local pid returned by exec_detach. Refuses pids this process did not spawn.",
            input_schema: plain_schema(
                json!({
                    "pid": { "type": "integer", "description": "pid returned by exec_detach" },
                    "timeoutSeconds": { "type": "number", "description": "Seconds to wait for SIGTERM before SIGKILL (default 3)", "default": 3 }
                }),
                &["pid"],
                Some(false),
            ),
            kind: ToolKind::ExecKill,
        },
        Tool {
            name: "session_attach",
            description: "Open a stateful interactive PTY session and return the first captured output. Prefer profileId/profileName for SSH/Telnet/Serial; use target \"profile\" to open by profile type.",
            input_schema: plain_schema(
                json!({
                    "target": { "type": "string", "enum": ["ssh", "local", "telnet", "serial", "profile"], "description": "Terminal target. Default: ssh when a profile is given, local otherwise. Use \"profile\" with profileId/profileName to open SSH, Telnet or Serial by profile type." },
                    "profileId": { "type": "string", "description": "YAET profile id from yaet_profiles." },
                    "profileName": { "type": "string", "description": "YAET profile name for SSH, Telnet or Serial." },
                    "rows": { "type": "number", "default": 24 },
                    "cols": { "type": "number", "default": 80 },
                    "cwd": { "type": "string", "description": "Local terminal working directory." },
                    "terminalExec": { "type": "string", "description": "Local shell executable." },
                    "initCmd": { "type": "string", "description": "Optional shell command sent immediately after opening." },
                    "command": { "type": "string", "description": "Optional first command to send." },
                    "waitSeconds": { "type": "number", "default": 1 },
                    "idleMs": { "type": "number", "default": 400 }
                }),
                &[],
                Some(false),
            ),
            kind: ToolKind::SessionAttach,
        },
        Tool {
            name: "session_send",
            description: "Send input to an open MCP PTY session, wait briefly for output to settle, and return the captured stdout delta since the previous send/read. Set raw:true to write control characters without appending Enter.",
            input_schema: plain_schema(
                json!({
                    "sessionId": { "type": "string", "description": "Session id returned by session_attach." },
                    "input": { "type": "string", "description": "Input text. A newline is appended unless raw is true." },
                    "raw": { "type": "boolean", "description": "Send input exactly as provided without appending a newline.", "default": false },
                    "waitSeconds": { "type": "number", "description": "Seconds to wait for output to settle after writing (default: 1).", "default": 1 },
                    "idleMs": { "type": "number", "description": "Milliseconds of quiet output considered idle (default: 400).", "default": 400 }
                }),
                &["sessionId", "input"],
                Some(false),
            ),
            kind: ToolKind::SessionSend,
        },
        Tool {
            name: "session_read",
            description: "Read PTY output from an open MCP session. By default reads the delta since the previous read/send; use offset for byte-exact paging. Can optionally wait for output to settle.",
            input_schema: plain_schema(
                json!({
                    "sessionId": { "type": "string", "description": "Session id returned by session_attach." },
                    "offset": { "type": "number", "description": "Byte offset to read from. Default: last offset returned for this session." },
                    "lastN": { "type": "number", "description": "Return only the last N output lines instead of a byte delta." },
                    "limitBytes": { "type": "number", "description": "Maximum bytes to return (default 64 KiB)." },
                    "waitSeconds": { "type": "number", "description": "Seconds to wait for new output to settle (default: 0).", "default": 0 },
                    "idleMs": { "type": "number", "description": "Milliseconds of quiet output considered idle (default: 400).", "default": 400 }
                }),
                &["sessionId"],
                Some(false),
            ),
            kind: ToolKind::SessionRead,
        },
        Tool {
            name: "session_close",
            description: "Close an attached PTY session.",
            input_schema: plain_schema(
                json!({
                    "sessionId": { "type": "string", "description": "Session id to close" }
                }),
                &["sessionId"],
                Some(false),
            ),
            kind: ToolKind::SessionClose,
        },
        Tool {
            name: "session_list",
            description: "List open PTY sessions you can access.",
            input_schema: plain_schema(json!({}), &[], Some(false)),
            kind: ToolKind::SessionList,
        },
        Tool {
            name: "yaet_known_hosts",
            description: "Inspect or pin SSH host keys. action=list shows pinned keys; action=probe connects once and returns the presented key; action=pin stores the key only if the supplied SHA256 matches.",
            input_schema: plain_schema(
                json!({
                    "action": { "type": "string", "enum": ["list", "probe", "pin"], "description": "list pinned keys, probe the server, or pin a confirmed fingerprint" },
                    "profileId": { "type": "string", "description": "YAET profile id (from yaet_profiles)." },
                    "profileName": { "type": "string", "description": "YAET profile name. Ignored if profileId is given." },
                    "fingerprint": { "type": "string", "description": "Required for action:\"pin\". The SHA256:<base64> fingerprint confirmed out of band." },
                    "comment": { "type": "string", "description": "Optional comment stored with a pinned key." }
                }),
                &["action"],
                None,
            ),
            kind: ToolKind::YaetKnownHosts,
        },
        Tool {
            name: "ftp_list_files",
            description: "List files in a remote directory via FTP/FTPS. Use profileId/profileName from yaet_profiles.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Remote directory path (default: /)", "default": "/" } }), &[], None),
            kind: ToolKind::FtpListFiles,
        },
        Tool {
            name: "ftp_read_file",
            description: "Read a remote file via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Remote file path" }, "maxBytes": { "type": "number", "description": "Max bytes to return (default 256 KiB)" } }), &["path"], None),
            kind: ToolKind::FtpReadFile,
        },
        Tool {
            name: "ftp_write_file",
            description: "Write content to a remote file via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string" }, "content": { "type": "string" }, "overwrite": { "type": "boolean", "default": true } }), &["path", "content"], None),
            kind: ToolKind::FtpWriteFile,
        },
        Tool {
            name: "ftp_delete_files",
            description: "Delete remote files/folders via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Parent directory path" }, "items": { "type": "array", "items": { "type": "object" }, "description": "Items with name and type (file|folder)" } }), &["path", "items"], None),
            kind: ToolKind::FtpDeleteFiles,
        },
        Tool {
            name: "ftp_rename_file",
            description: "Rename a remote file/folder via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Parent directory path" }, "name": { "type": "string" }, "newName": { "type": "string" } }), &["path", "name", "newName"], None),
            kind: ToolKind::FtpRenameFile,
        },
        Tool {
            name: "ftp_copy_files",
            description: "Copy remote files via FTP/FTPS (download then upload).",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Source directory" }, "names": { "type": "array", "items": { "type": "string" } }, "targetPath": { "type": "string" } }), &["path", "names", "targetPath"], None),
            kind: ToolKind::FtpCopyFiles,
        },
        Tool {
            name: "ftp_move_files",
            description: "Move remote files via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Source directory" }, "names": { "type": "array", "items": { "type": "string" } }, "targetPath": { "type": "string" } }), &["path", "names", "targetPath"], None),
            kind: ToolKind::FtpMoveFiles,
        },
        Tool {
            name: "ftp_create_folder",
            description: "Create a remote folder via FTP/FTPS.",
            input_schema: object_schema(json!({ "path": { "type": "string", "description": "Parent directory path" }, "name": { "type": "string" } }), &["path", "name"], None),
            kind: ToolKind::FtpCreateFolder,
        },
        Tool {
            name: "ftp_download_file",
            description: "Download a remote file via FTP/FTPS (returns base64).",
            input_schema: object_schema(json!({ "path": { "type": "string" } }), &["path"], None),
            kind: ToolKind::FtpDownloadFile,
        },
        Tool {
            name: "ftp_search_files",
            description: "Search files in a remote FTP/FTPS directory (wildcard * supported).",
            input_schema: object_schema(json!({ "path": { "type": "string", "default": "/" }, "searchString": { "type": "string" }, "caseSensitive": { "type": "boolean", "default": false }, "showHiddenItems": { "type": "boolean", "default": false } }), &["path", "searchString"], None),
            kind: ToolKind::FtpSearchFiles,
        },
        Tool { name: "samba_list_files", description: "List files in a remote Samba/SMB share. Use profileId/profileName.", input_schema: object_schema(json!({ "path": { "type": "string", "default": "" } }), &[], None), kind: ToolKind::SambaListFiles },
        Tool { name: "samba_read_file", description: "Read a remote file from a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "maxBytes": { "type": "number" } }), &["path"], None), kind: ToolKind::SambaReadFile },
        Tool { name: "samba_write_file", description: "Write content to a remote Samba/SMB file.", input_schema: object_schema(json!({ "path": { "type": "string" }, "content": { "type": "string" }, "overwrite": { "type": "boolean", "default": true } }), &["path", "content"], None), kind: ToolKind::SambaWriteFile },
        Tool { name: "samba_delete_files", description: "Delete files/folders on a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "items": { "type": "array", "items": { "type": "object" } } }), &["path", "items"], None), kind: ToolKind::SambaDeleteFiles },
        Tool { name: "samba_rename_file", description: "Rename a file/folder on a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "name": { "type": "string" }, "newName": { "type": "string" } }), &["path", "name", "newName"], None), kind: ToolKind::SambaRenameFile },
        Tool { name: "samba_copy_files", description: "Copy files/folders on a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "names": { "type": "array", "items": { "type": "string" } }, "targetPath": { "type": "string" } }), &["path", "names", "targetPath"], None), kind: ToolKind::SambaCopyFiles },
        Tool { name: "samba_move_files", description: "Move files/folders on a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "names": { "type": "array", "items": { "type": "string" } }, "targetPath": { "type": "string" } }), &["path", "names", "targetPath"], None), kind: ToolKind::SambaMoveFiles },
        Tool { name: "samba_create_folder", description: "Create a folder on a Samba/SMB share.", input_schema: object_schema(json!({ "path": { "type": "string" }, "name": { "type": "string" } }), &["path", "name"], None), kind: ToolKind::SambaCreateFolder },
        Tool { name: "samba_download_file", description: "Download a file from a Samba/SMB share (base64).", input_schema: object_schema(json!({ "path": { "type": "string" } }), &["path"], None), kind: ToolKind::SambaDownloadFile },
        Tool { name: "samba_search_files", description: "Search files in a Samba/SMB share (wildcard * supported).", input_schema: object_schema(json!({ "path": { "type": "string", "default": "" }, "searchString": { "type": "string" }, "caseSensitive": { "type": "boolean", "default": false }, "showHiddenItems": { "type": "boolean", "default": false } }), &["path", "searchString"], None), kind: ToolKind::SambaSearchFiles },
        Tool { name: "winrm_execute", description: "Execute a PowerShell command on a remote Windows host via WinRM (WSMan). Uses profileId/profileName only.", input_schema: exec_schema("PowerShell command to execute on the remote Windows host"), kind: ToolKind::WinrmExecute },
    ]
}

async fn dispatch(kind: ToolKind, ctx: &ToolContext, args: Value) -> Result<Value, ToolError> {
    match kind {
        ToolKind::LocalExecute => local::local_execute(ctx, &args).await,
        ToolKind::YaetProfiles => {
            let profiles = list_ssh_profiles(ctx)?;
            Ok(json!({ "profiles": profiles }))
        }
        ToolKind::YaetKnownHosts => known_hosts(ctx, &args).await,
        ToolKind::SshExecute
        | ToolKind::SshSudoExecute
        | ToolKind::ScpListFiles
        | ToolKind::ScpReadFile
        | ToolKind::ScpWriteFile
        | ToolKind::ScpDeleteFile
        | ToolKind::ScpDeleteFiles
        | ToolKind::ScpStat
        | ToolKind::ScpRename
        | ToolKind::ScpRenameFile
        | ToolKind::ScpMkdir
        | ToolKind::ScpCreateFolder
        | ToolKind::ScpChmod
        | ToolKind::ScpCopyFiles
        | ToolKind::ScpMoveFiles
        | ToolKind::ScpDownloadFile
        | ToolKind::ScpSearchFiles => {
            assert_profile_connection_args(&args)?;
            let config = resolve_agent_profile_config(&args, ctx)?;
            match kind {
                ToolKind::SshExecute => remote::ssh_execute(ctx, &config, &args).await,
                ToolKind::SshSudoExecute => remote::ssh_sudo_execute(ctx, &config, &args).await,
                ToolKind::ScpListFiles => Ok(remote::scp_list_files(ctx, &config, &args).await),
                ToolKind::ScpReadFile => Ok(remote::scp_read_file(ctx, &config, &args).await),
                ToolKind::ScpWriteFile => Ok(remote::scp_write_file(ctx, &config, &args).await),
                ToolKind::ScpDeleteFile => Ok(remote::scp_delete_file(ctx, &config, &args).await),
                ToolKind::ScpDeleteFiles => Ok(remote::scp_delete_files(ctx, &config, &args).await),
                ToolKind::ScpStat => Ok(remote::scp_stat(ctx, &config, &args).await),
                ToolKind::ScpRename => Ok(remote::scp_rename(ctx, &config, &args).await),
                ToolKind::ScpRenameFile => Ok(remote::scp_rename_file(ctx, &config, &args).await),
                ToolKind::ScpMkdir => Ok(remote::scp_mkdir(ctx, &config, &args).await),
                ToolKind::ScpCreateFolder => Ok(remote::scp_create_folder(ctx, &config, &args).await),
                ToolKind::ScpChmod => Ok(remote::scp_chmod(ctx, &config, &args).await),
                ToolKind::ScpCopyFiles => Ok(remote::scp_copy_files(ctx, &config, &args).await),
                ToolKind::ScpMoveFiles => Ok(remote::scp_move_files(ctx, &config, &args).await),
                ToolKind::ScpDownloadFile => Ok(remote::scp_download_file(ctx, &config, &args).await),
                ToolKind::ScpSearchFiles => Ok(remote::scp_search_files(ctx, &config, &args).await),
                _ => unreachable!(),
            }
        }
        ToolKind::SessionAttach => {
            assert_profile_connection_args(&args)?;
            crate::sessions::global().attach(ctx, &args).await
        }
        ToolKind::ExecRead => local::exec_read_output(ctx, &args),
        ToolKind::SessionList => Ok(crate::sessions::global().list()),
        ToolKind::ExecDetach => Ok(crate::detached::global().detach(&args)),
        ToolKind::ExecKill => Ok(crate::detached::global().kill(&args).await),
        ToolKind::SessionSend => crate::sessions::global().send(ctx, &args).await,
        ToolKind::SessionRead => crate::sessions::global().read(ctx, &args).await,
        ToolKind::SessionClose => crate::sessions::global().close(ctx, &args).await,
        ToolKind::FtpListFiles => crate::ftp::ftp_list_files(ctx, &args).await,
        ToolKind::FtpReadFile => crate::ftp::ftp_read_file(ctx, &args).await,
        ToolKind::FtpWriteFile => crate::ftp::ftp_write_file(ctx, &args).await,
        ToolKind::FtpDeleteFiles => crate::ftp::ftp_delete_files(ctx, &args).await,
        ToolKind::FtpRenameFile => crate::ftp::ftp_rename_file(ctx, &args).await,
        ToolKind::FtpCopyFiles => crate::ftp::ftp_copy_files(ctx, &args).await,
        ToolKind::FtpMoveFiles => crate::ftp::ftp_move_files(ctx, &args).await,
        ToolKind::FtpCreateFolder => crate::ftp::ftp_create_folder(ctx, &args).await,
        ToolKind::FtpDownloadFile => crate::ftp::ftp_download_file(ctx, &args).await,
        ToolKind::FtpSearchFiles => crate::ftp::ftp_search_files(ctx, &args).await,
        ToolKind::SambaListFiles => crate::samba::samba_list_files(ctx, &args).await,
        ToolKind::SambaReadFile => crate::samba::samba_read_file(ctx, &args).await,
        ToolKind::SambaWriteFile => crate::samba::samba_write_file(ctx, &args).await,
        ToolKind::SambaDeleteFiles => crate::samba::samba_delete_files(ctx, &args).await,
        ToolKind::SambaRenameFile => crate::samba::samba_rename_file(ctx, &args).await,
        ToolKind::SambaCopyFiles => crate::samba::samba_copy_files(ctx, &args).await,
        ToolKind::SambaMoveFiles => crate::samba::samba_move_files(ctx, &args).await,
        ToolKind::SambaCreateFolder => crate::samba::samba_create_folder(ctx, &args).await,
        ToolKind::SambaDownloadFile => crate::samba::samba_download_file(ctx, &args).await,
        ToolKind::SambaSearchFiles => crate::samba::samba_search_files(ctx, &args).await,
        ToolKind::WinrmExecute => {
            assert_profile_connection_args(&args)?;
            crate::winrm::winrm_execute(ctx, &args).await
        }
    }
}

fn normalize_fingerprint(raw: &str) -> Result<Option<String>, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut bare = trimmed;
    if bare.len() >= 7 && bare[..7].eq_ignore_ascii_case("sha256:") {
        bare = &bare[7..];
    }
    let bare = bare.trim_end_matches('=');
    let valid_len = (40..=50).contains(&bare.len());
    let valid_chars = bare
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/');
    if !valid_len || !valid_chars {
        return Err(ToolError::default_code(format!(
            "Fingerprint must be in SHA256:<base64> form — got '{raw}'"
        )));
    }
    Ok(Some(bare.to_string()))
}

async fn known_hosts(ctx: &ToolContext, args: &Value) -> Result<Value, ToolError> {
    assert_profile_connection_args(args)?;
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    if action == "list" {
        let store = yaet_core::KnownHosts::new(&ctx.config_dir);
        let entries: Vec<Value> = store
            .list()
            .map_err(|err| ToolError::new("KNOWN_HOSTS_READ_FAILED", err.to_string()))?
            .into_iter()
            .map(|e| {
                json!({
                    "host": e.host,
                    "port": e.port,
                    "keyType": e.key_type,
                    "sha256": e.sha256,
                    "md5": e.md5,
                })
            })
            .collect();
        return Ok(json!({
            "ok": true,
            "entries": entries,
            "total": entries.len(),
        }));
    }
    if action != "probe" && action != "pin" {
        return Ok(json!({
            "ok": false,
            "code": "UNKNOWN_ACTION",
            "error": format!("Unknown action '{action}'. Use list, probe or pin."),
        }));
    }
    let mut normalized_fingerprint: Option<String> = None;
    if action == "pin" {
        match normalize_fingerprint(
            args.get("fingerprint")
                .and_then(Value::as_str)
                .unwrap_or(""),
        ) {
            Err(err) => {
                return Ok(json!({
                    "ok": false,
                    "code": "FINGERPRINT_INVALID",
                    "error": err.message,
                }));
            }
            Ok(None) => {
                return Ok(json!({
                    "ok": false,
                    "code": "FINGERPRINT_REQUIRED",
                    "error": "action:\"pin\" requires fingerprint SHA256:<base64>",
                }));
            }
            Ok(Some(value)) => normalized_fingerprint = Some(value),
        }
    }
    let config = match resolve_agent_profile_config(args, ctx) {
        Ok(config) => config,
        Err(err) => {
            return Ok(json!({
                "ok": false,
                "code": err.code,
                "error": err.message,
            }));
        }
    };
    if action == "probe" {
        return Ok(remote::known_hosts_probe(ctx, &config).await);
    }
    let comment = args.get("comment").and_then(Value::as_str).unwrap_or("");
    Ok(remote::known_hosts_pin(
        ctx,
        &config,
        normalized_fingerprint.as_deref().unwrap_or(""),
        comment,
    )
    .await)
}
