//! Entrypoint for `ida-cli`: routes internal daemon/job modes or user CLI.

mod cli;
mod daemon;
mod fingerprint;
mod format;
mod job;
mod pool;
mod state;
mod win;
mod worker;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("_daemon") => daemon::run_daemon(),
        Some("_job") => job::run_job_cli(&args[1..]),
        _ => cli::run(&args),
    };
    std::process::exit(code);
}
