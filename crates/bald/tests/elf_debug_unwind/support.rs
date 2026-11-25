//! Helpers shared by this binary's modules.

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

/// The part of an `objdump --ctf` dump for the child of `unit` (e.g. `b.c`).
pub(crate) fn child_part<'a>(dump: &'a str, unit: &str) -> &'a str {
    dump.split("CTF archive member:")
        .skip(1)
        .find(|part| part.lines().next().is_some_and(|line| line.trim_end().ends_with(&format!("/{unit}:"))))
        .unwrap_or("")
}

pub(crate) fn have(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

pub(crate) fn have_all(tools: &[&str]) -> bool {
    let ok = tools.iter().all(|t| available(t));
    if !ok {
        eprintln!("skipping: one of {tools:?} is missing");
    }
    ok
}

/// The shared parent dictionary's part of an `objdump --ctf` dump.
pub(crate) fn parent_part(dump: &str) -> &str {
    dump.split("CTF archive member:").next().unwrap_or("")
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

pub(crate) fn run_ok_uncached(cmd: &mut Command, what: &str) {
    let out = cmd.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub(crate) fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

pub(crate) fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

pub(crate) fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

pub(crate) fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

/// Compile each `(name, source)` with `gcc -gctf -c`; false when unsupported.
pub(crate) fn compile(dir: &Path, opt: &str, sources: &[(&str, &str)]) -> bool {
    if !have("gcc", "--version") || !have("objdump", "--version") {
        eprintln!("skipping: gcc/objdump not available");
        return false;
    }
    for (name, source) in sources {
        std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
        let out = run(Command::new("gcc")
            .args(["-gctf", opt, "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .current_dir(dir));
        if !out.status.success() {
            eprintln!("skipping: gcc -gctf unsupported:\n{}", show(&out));
            return false;
        }
    }
    true
}

pub(crate) fn bald_relocatable(dir: &Path, inputs: &[&str], out: &str) -> Option<String> {
    let ld = bald_as(dir, "ld");
    let result = run(Command::new(&ld).arg("-r").args(inputs).args(["-o", out]).current_dir(dir));
    assert!(result.status.success(), "bald -r failed:\n{}", show(&result));
    let dump = run(Command::new("objdump").args(["--ctf=.ctf", out]).current_dir(dir));
    let text = String::from_utf8_lossy(&dump.stdout).into_owned();
    if !text.contains("Types:") {
        eprintln!("skipping: objdump cannot read CTF");
        return None;
    }
    Some(text)
}

/// `objdump --ctf` of `file`, or None when objdump cannot read CTF.
pub(crate) fn ctf_dump(dir: &Path, file: &str) -> Option<String> {
    let out = run(Command::new("objdump").args(["--ctf=.ctf", file]).current_dir(dir));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.contains("Types:").then_some(text)
}
