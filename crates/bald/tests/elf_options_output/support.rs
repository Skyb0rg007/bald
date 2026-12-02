//! Helpers shared by this binary's modules.
// Most of this binary's modules run only on Linux; elsewhere their
// helpers here go unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

pub(crate) fn bald_as(dir: &Path, name: &str) -> Command {
    let link = bald_test_support_base::bald_as(dir, if name == "ld" || name == "bald" { "ld.bfd" } else { name });
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(dir);
    command
}

pub(crate) fn have(tool: &str) -> bool {
    let found = available(tool);
    if !found {
        eprintln!("skipping: {tool} missing");
    }
    found
}

pub(crate) fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

pub(crate) fn run(cmd: &mut Command) -> Output {
    cmd.env("BALD_CACHE", "0").output().expect("spawn")
}

pub(crate) fn runs(tool: &str, probe: &str) -> bool {
    Command::new(tool).arg(probe).output().is_ok_and(|o| o.status.success())
}

pub(crate) fn show(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

pub(crate) fn tool(name: &str, args: &[&str], image: &Path) -> String {
    let out = Command::new(name).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

pub(crate) fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

pub(crate) fn x86_64(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}

pub(crate) fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld { bald_test_support_base::bald_as(t.dir.path(), "ld.lld") } else { bald_bfd_executable() };
    Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}
