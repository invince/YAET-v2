use std::path::PathBuf;

use yaet_core::{
    base_dir, import_v1, resolve_config_dir, resolve_v1_config_dir, ImportStatus, YaetEnv,
};

fn usage() -> &'static str {
    "usage: yaet-import-v1 [--from <v1-config-dir>] [--to <v2-config-dir>] [--env production|development|e2e]"
}

fn main() {
    let mut from: Option<PathBuf> = None;
    let mut to: Option<PathBuf> = None;
    let mut env: Option<YaetEnv> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--from" => from = args.next().map(PathBuf::from),
            "--to" => to = args.next().map(PathBuf::from),
            "--env" => {
                env = args.next().and_then(|value| match value.as_str() {
                    "production" | "prod" => Some(YaetEnv::Production),
                    "development" | "dev" => Some(YaetEnv::Development),
                    "e2e" | "test" => Some(YaetEnv::E2e),
                    _ => None,
                });
            }
            "--help" | "-h" => {
                println!("{}", usage());
                return;
            }
            other => {
                eprintln!("unknown argument: {other}\n{}", usage());
                std::process::exit(2);
            }
        }
    }
    if args.next().is_some() {
        eprintln!("{}", usage());
        std::process::exit(2);
    }

    let env = env.unwrap_or_else(YaetEnv::detect);
    let base = base_dir();
    let from = from.unwrap_or_else(|| resolve_v1_config_dir(&base, env));
    let to = to.unwrap_or_else(|| resolve_config_dir(&base, env));

    let report = import_v1(&from, &to);
    if !report.source_exists {
        eprintln!("v1 config directory not found: {}", report.from.display());
        std::process::exit(1);
    }
    println!(
        "importing {} -> {}",
        report.from.display(),
        report.to.display()
    );
    for item in &report.items {
        match &item.status {
            ImportStatus::Imported { bytes, backed_up } => {
                println!(
                    "  imported {} ({} bytes{})",
                    item.file,
                    bytes,
                    if *backed_up {
                        ", backed up existing"
                    } else {
                        ""
                    }
                );
            }
            ImportStatus::Missing => {}
            ImportStatus::Invalid(reason) => eprintln!("  invalid {}: {}", item.file, reason),
            ImportStatus::Failed(reason) => eprintln!("  failed {}: {}", item.file, reason),
        }
    }
    let failures = report.failures().len();
    println!(
        "done: {} file(s) imported, {} skipped/failed",
        report.imported_count(),
        failures
    );
    if failures > 0 {
        std::process::exit(1);
    }
}
