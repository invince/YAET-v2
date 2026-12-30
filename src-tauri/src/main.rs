// Prevents an extra console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![recursion_limit = "256"]

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if yaet_lib::is_cli_subcommand(&args) {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        return rt.block_on(yaet_surfaces::cli::run(args));
    }
    yaet_lib::run();
    std::process::ExitCode::SUCCESS
}
