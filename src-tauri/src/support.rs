/// Tauri event names may only contain alphanumerics, '-', '/', ':' and '_'.
/// v1 channel names contain dots, so map them to a safe `yaet://` namespace and
/// keep the mapping identical on the renderer side.
pub(crate) fn event_name(channel: &str) -> String {
    format!("yaet://{}", channel.replace('.', "_"))
}
