use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::elf_core::{TestDir, output_ok};
use crate::elf_libc::bald_as_ld;
use crate::elf_tools::readelf;

/// Assert that `out` succeeded, showing its stderr otherwise; returns that
/// stderr.
#[track_caller]
pub fn assert_success(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    stderr
}

/// A compiler driver (`gcc`, `g++`, ...) that links with bald.
pub fn with_bald(driver: &str, t: &TestDir) -> Command {
    let mut command = Command::new(driver);
    command.arg(format!("-B{}", bald_as_ld(t).display()));
    command
}

/// Run `driver -B<bald> <args>` inside the test directory, asserting success.
pub fn with_bald_in_dir(t: &TestDir, driver: &str, args: &[&str]) -> Output {
    output_ok(
        with_bald(driver, t).args(args).current_dir(t.dir.path()),
        driver,
    )
}

/// Write `source` to `name` and compile it with `compiler <flags> -c`,
/// returning the object beside it.
pub fn compile_with(
    t: &TestDir,
    compiler: &str,
    flags: &[&str],
    name: &str,
    source: &str,
) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    output_ok(
        Command::new(compiler)
            .args(flags)
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        &format!("{compiler} {name}"),
    );
    obj
}

/// Run `exe` with `dir` as its `LD_LIBRARY_PATH`.
pub fn run_with_library_path(exe: &Path, dir: impl AsRef<OsStr>) -> Output {
    Command::new(exe)
        .env("LD_LIBRARY_PATH", dir)
        .output()
        .expect("run linked executable")
}

/// The standard output of `readelf <args> <image>`, asserting that readelf
/// accepted the file.
#[track_caller]
pub fn readelf_ok(args: &[&str], image: &Path) -> String {
    let out = Command::new(readelf())
        .args(args)
        .arg(image)
        .output()
        .expect("run readelf");
    assert!(
        out.status.success(),
        "readelf {args:?} {} failed:\n{}",
        image.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Does `readelf --dyn-syms -W` output define (rather than import) `name`?
pub fn dynsym_defines(dynsyms: &str, name: &str) -> bool {
    dynsyms.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() >= 8 && fields[7] == name && fields[6] != "UND"
    })
}
