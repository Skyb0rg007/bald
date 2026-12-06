//! Python and uv for tests, as the repository pins them.
use std::ffi::OsStr;
use std::io;
use std::process::{Command, Output};

/// The oldest uv the repository's uv.toml accepts, through `uvx`, so tests
/// run the same uv whichever newer one is installed.
pub fn uv() -> Command {
    let pin = include_str!("../../../uv.toml")
        .lines()
        .find_map(|line| line.strip_prefix("required-version = \">=")?.strip_suffix('"'))
        .expect("uv.toml gives the oldest supported uv");
    let mut command = Command::new("uvx");
    command.arg(format!("uv@{pin}"));
    command
}

pub fn command() -> Command {
    let mut command = uv();
    command.args(["run", "--managed-python", "--python", "3.13"]);
    command.args(["--no-project", "python"]);
    command
}

pub fn available() -> bool {
    command().arg("--version").output().is_ok_and(|output| output.status.success())
}

pub fn run(script: &str, arguments: &[&OsStr]) -> io::Result<Output> {
    command().arg("-c").arg(script).args(arguments).output()
}
