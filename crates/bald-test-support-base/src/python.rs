use std::ffi::OsStr;
use std::io;
use std::process::{Command, Output};

pub fn available() -> bool {
    Command::new("uv")
        .args(["run", "--managed-python", "--no-project", "python"])
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

pub fn run(script: &str, arguments: &[&OsStr]) -> io::Result<Output> {
    Command::new("uv")
        .args(["run", "--managed-python", "--no-project", "python"])
        .arg("-c")
        .arg(script)
        .args(arguments)
        .output()
}
