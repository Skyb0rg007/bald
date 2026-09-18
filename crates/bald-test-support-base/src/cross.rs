use std::path::PathBuf;
use std::process::Command;

/// Find a GNU cross compiler and one of the matching QEMU user emulators.
pub fn gnu_and_qemu(
    gcc: &'static str,
    qemu_candidates: &[&'static str],
) -> Option<(&'static str, &'static str)> {
    let available = |program: &str| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    };
    let qemu = qemu_candidates
        .iter()
        .copied()
        .find(|candidate| available(candidate))?;
    available(gcc).then_some((gcc, qemu))
}

/// Ask a cross GCC where it keeps one of its runtime files.
pub fn gcc_file(gcc: &str, name: &str) -> PathBuf {
    let output = Command::new(gcc)
        .arg(format!("-print-file-name={name}"))
        .output()
        .unwrap();
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}
