mod cli;
mod contracts;
mod engine;
mod ir;
mod rules;
mod sarif;

fn main() -> std::process::ExitCode {
    cli::run()
}
