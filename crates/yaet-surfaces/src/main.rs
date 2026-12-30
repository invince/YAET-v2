#![recursion_limit = "512"]
//! Binary entry for the headless CLI (mcp | acp | masterkey | doctor | ...).

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    yaet_surfaces::cli::run(args).await
}
