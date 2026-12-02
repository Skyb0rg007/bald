use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use crate::elf_core::{TestDir, elf_x86_64_host, output_ok};
use crate::elf_fixtures::PLAIN;
use crate::elf_libc::bald_as_ld;
use crate::elf_tools::readelf;
use bald_test_support_base::bald_bfd_executable;

/// [`elf_x86_64_host`], announcing the skip when the host cannot.
pub fn x86_64_host() -> bool {
    let host = elf_x86_64_host();
    if !host {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
    }
    host
}

/// [`PLAIN`] followed by `extra`.
pub fn plain_with(extra: &[&'static str]) -> Vec<&'static str> {
    PLAIN.iter().chain(extra).copied().collect()
}

pub fn write_file(t: &TestDir, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, contents).unwrap();
    path
}

/// A compiler driver (`gcc`, `g++`, `cc`) that links with bald as its `ld`.
pub fn driver(t: &TestDir, program: &str) -> Command {
    let mut command = Command::new(program);
    command.arg(format!("-B{}", bald_as_ld(t).display())).arg("-fuse-ld=bfd");
    command
}

/// Link `t`'s objects into `name` with `args` and environment `envs`,
/// returning the image's bytes.
pub fn link_image(t: &TestDir, name: &str, args: &[&str], envs: &[(&str, &str)]) -> Vec<u8> {
    let image = t.path(name);
    output_ok(
        Command::new(bald_bfd_executable())
            .envs(envs.iter().copied())
            .args(args)
            .arg("-o")
            .arg(&image)
            .args(&t.objects),
        "bald",
    );
    std::fs::read(image).unwrap()
}

/// Assert that a finished command succeeded, showing its stderr if not.
#[track_caller]
pub fn assert_success(out: &Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// The standard output of `readelf <args> <image>`, which must succeed.
#[track_caller]
pub fn readelf_ok(args: &[&str], image: &Path) -> String {
    let out = Command::new(readelf()).args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf {args:?} {}: {}", image.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Give `path` an mtime in the future, so a same-second rewrite still reads
/// as changed.
pub fn touch_future(path: &Path) {
    std::fs::File::open(path).unwrap().set_modified(SystemTime::now() + Duration::from_secs(2)).unwrap();
}

/// Select the LLD ELF frontend before any output or input arguments.
pub fn link_lld(t: &TestDir, arguments: &[&str]) -> (PathBuf, Output) {
    let image = t.path("out");
    let result = Command::new(bald_bfd_executable())
        .args(["-flavor", "gnu", "--no-fork", "-o"])
        .arg(&image)
        .args(arguments)
        .args(&t.objects)
        .output()
        .unwrap();
    (image, result)
}
pub fn link_lld_ok(t: &TestDir, arguments: &[&str]) -> PathBuf {
    let (image, result) = link_lld(t, arguments);
    assert!(result.status.success(), "LLD ELF link failed: {}", String::from_utf8_lossy(&result.stderr));
    image
}
