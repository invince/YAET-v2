//! Small helper types for `yaet profiles import-ssh-config`.

#[derive(Debug, Default)]
pub struct ImportReport {
    pub imported: Vec<String>,
    pub skipped: Vec<String>,
    pub overwritten: Vec<String>,
    pub unresolved_jumps: Vec<(String, String)>,
}
