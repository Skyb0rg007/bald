use std::ffi::OsStr;
use std::io;
use std::process::{Command, Output};

pub fn command() -> Command {
    let mut command = Command::new("uv");
    command.args(["run", "--managed-python", "--python", "3.13"]);
    command.args(["--no-project", "python"]);
    command
}

pub fn available() -> bool {
    command()
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

pub fn run(script: &str, arguments: &[&OsStr]) -> io::Result<Output> {
    command().arg("-c").arg(script).args(arguments).output()
}
