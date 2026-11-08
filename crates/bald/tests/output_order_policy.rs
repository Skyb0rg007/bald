//! `docs/output-order-policy.md`: outputs no longer follow lld's symbol
//! insertion order where nothing observes it, and must stay deterministic.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run(command: &mut Command) -> Output {
    let out = command.output().unwrap_or_else(|err| panic!("spawn {command:?}: {err}"));
    assert!(
        out.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// A directory whose `ld.lld` is bald, for `gcc -B<dir>/ -fuse-ld=lld`.
fn bald_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bald-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).unwrap();
    }
    bin
}

/// Sources spread over objects, an archive and a shared library, with
/// exports, imports and PLT calls: the tables whose order changed.
fn build_inputs(dir: &Path) {
    let sources: &[(&str, &str)] = &[
        (
            "main",
            "#include <stdio.h>\n#include <string.h>\nint lib_value(void);\nint arch_a(void);\n\
             int arch_b(void);\nint exported_counter = 3;\n\
             int main(void) { printf(\"%d %d %d %zu\\n\", lib_value(), arch_a(), arch_b(), strlen(\"bald\")); return 0; }\n",
        ),
        ("lib", "extern int exported_counter;\nint lib_value(void) { return exported_counter * 7; }\n"),
        ("a", "int arch_b(void);\nint arch_a(void) { return arch_b() + 1; }\n"),
        ("b", "#include <stdlib.h>\nint arch_b(void) { return abs(-40); }\n"),
    ];
    for (name, text) in sources {
        std::fs::write(dir.join(format!("{name}.c")), text).unwrap();
        run(Command::new("gcc").current_dir(dir).args(["-O2", "-fPIC", "-c", &format!("{name}.c")]));
    }
    run(Command::new("ar").current_dir(dir).args(["rcs", "libarch.a", "a.o", "b.o"]));
    run(Command::new("gcc").current_dir(dir).args(["-shared", "lib.o", "-o", "libdep.so"]));
}

fn link(dir: &Path, threads: Option<usize>, out: &str) -> Vec<u8> {
    let mut command = Command::new("gcc");
    command.current_dir(dir).env("BALD_CACHE", "0");
    command.arg(format!("-B{}/", bald_dir(dir).display())).arg("-fuse-ld=lld").arg("-rdynamic");
    if let Some(threads) = threads {
        command.arg(format!("-Wl,--threads={threads}"));
    }
    run(command.args(["main.o", "-L.", "-ldep", "-larch", "-Wl,-rpath,.", "-o", out]));
    std::fs::read(dir.join(out)).unwrap()
}

/// Severity: reproducibility. Without an ifunc, bald ld.lld no longer
/// replays lld's insertion ranks; its tables follow input order, which
/// any thread count must reproduce byte for byte.
#[test]
fn ld_lld_output_is_identical_at_every_thread_count() {
    if !cfg!(target_arch = "x86_64") || !have("gcc") || !have("ar") {
        eprintln!("skipping: needs an x86-64 host with gcc and ar");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    build_inputs(dir);
    let default = link(dir, None, "default");
    for threads in [1, 3] {
        assert!(link(dir, Some(threads), &format!("t{threads}")) == default, "--threads={threads} changed the output");
    }
    let out = run(Command::new(dir.join("default")).current_dir(dir));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "21 41 40 4\n");
}
