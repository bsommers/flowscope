mod cli;
mod contracts;
mod engine;
mod ir;
pub mod report;
mod rules;
mod sarif;

fn main() -> std::process::ExitCode {
    cli::run()
}
