//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

pub(crate) fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

pub(crate) fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

pub(crate) fn ok(command: &mut Command, what: &str) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what}: {}", String::from_utf8_lossy(&output.stderr));
}

pub(crate) fn run(dir: &Path, program: &Path, args: &[&str]) -> String {
    let out = Command::new(program).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {}: {}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `(type, symbol)` of every record in `.rela.text`.
pub(crate) fn text_records(image: &Path) -> Vec<(String, String)> {
    let dump = readelf_stdout(&["-rW"], image);
    let mut in_text = false;
    let mut records = Vec::new();
    for line in dump.lines() {
        if line.starts_with("Relocation section") {
            in_text = line.contains("'.rela.text'");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if in_text && fields.len() >= 3 && fields[2].starts_with("R_") {
            let symbol = fields.get(4).copied().unwrap_or("").to_string();
            records.push((fields[2].to_string(), symbol));
        }
    }
    records
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}
