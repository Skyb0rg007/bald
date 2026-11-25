//! Helpers shared by this binary's modules.

use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

pub(crate) fn assert_clean(failures: &[String]) {
    let failures: Vec<_> = failures.iter().filter(|f| !f.is_empty()).collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Link `args` with `gcc -B<dir>/<linker>` into `<linker>.out`; on success
/// return the program's output.
pub(crate) fn gcc_link_and_run(dir: &Path, linker: &str, args: &[&str]) -> Result<String, String> {
    let out = format!("{linker}.out");
    let link = Command::new("gcc")
        .arg(format!("-B{}", dir.join(linker).display()))
        .args(args)
        .args(["-o", &out])
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return Err(String::from_utf8_lossy(&link.stderr).into_owned());
    }
    let run = Command::new(dir.join(&out)).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "{linker} program failed: {}", String::from_utf8_lossy(&run.stderr));
    Ok(String::from_utf8_lossy(&run.stdout).into_owned())
}

pub(crate) fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

pub(crate) fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// GCC's LTO plugin, which `gcc -flto` hands to the linker.
pub(crate) fn have_gcc_lto() -> bool {
    let output = Command::new("gcc").arg("-print-prog-name=liblto_plugin.so").output();
    let found = output.is_ok_and(|output| {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Path::new(&path).is_file()
            || Command::new("gcc")
                .arg("-print-file-name=liblto_plugin.so")
                .output()
                .is_ok_and(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).is_file())
    });
    if !found {
        eprintln!("skipping: GCC LTO plugin missing");
    }
    found
}

/// A directory holding `ld`, for `gcc -B<dir>`.
pub(crate) fn linker_dir(root: &Path, name: &str, target: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("linker dir");
    std::os::unix::fs::symlink(target, dir.join("ld")).expect("symlink ld");
    dir
}

/// The `DT_NEEDED` entries of `path`, without `libc.so.6`, from `readelf -d`.
pub(crate) fn needed(path: &Path) -> Vec<String> {
    let Ok(out) = Command::new("readelf").arg("-d").arg(path).output() else {
        return vec!["<readelf missing>".to_owned()];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).and_then(|rest| rest.split(']').next()))
        .filter(|name| *name != "libc.so.6")
        .map(str::to_owned)
        .collect()
}

pub(crate) fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

pub(crate) fn reference_gnu_ld() -> Option<PathBuf> {
    let path = PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld");
    path.exists().then_some(path)
}

pub(crate) fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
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

pub(crate) fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}
