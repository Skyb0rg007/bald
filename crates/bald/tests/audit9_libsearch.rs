#![cfg(target_os = "linux")]
//! Round-9 audit: library search and input-file probing (`-l`, `-l:`,
//! library scripts, sysroot prefixes) where bald differs from GNU ld 2.44 or
//! the pinned LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// bald run as `name` (a symlink in `dir`), with the cache off.
fn bald_as(dir: &Path, name: &str) -> Command {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(dir);
    command
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

fn needed(path: &Path) -> Vec<String> {
    let output = ok(Command::new("readelf").arg("-dW").arg(path), "readelf");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| Some(line.split_once('[')?.1.trim_end_matches(']').to_string()))
        .collect()
}

/// Severity: runtime. Input: compiler-generated.
///
/// LLD records a shared object found through `-l` (including `-l:file`)
/// under its file name: without a DT_SONAME, `-l:sub/libbar.so` becomes
/// `DT_NEEDED libbar.so` (`withLOption` in `SharedFile`). bald's ld.lld
/// personality keeps GNU ld's spelling, `DT_NEEDED sub/libbar.so`. A NEEDED
/// entry with a slash is opened relative to the process's working directory
/// and never searched in DT_RUNPATH, so the program only starts from the
/// build directory. Seen with a build that links an in-tree helper library
/// without a SONAME as `-L$builddir -l:plugins/libhelper.so`. The same
/// identity rule (`searched_library` in bald-input-expansion-group) also
/// misnames a clang `#pragma comment(lib, "sub/libq.so")` `.deplibs` request
/// found on the search path, which bald resolves as `-l:sub/libq.so`.
#[test]
fn lld_exact_library_with_directory_is_needed_by_file_name() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    write(dir, "bar.c", "int bar(void) { return 1; }\n");
    write(dir, "main.c", "int bar(void);\nvoid _start(void) { bar(); }\n");
    std::fs::create_dir_all(dir.join("lib/sub")).unwrap();
    ok(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-nostdlib", "bar.c", "-o", "lib/sub/libbar.so"])
            .current_dir(dir),
        "gcc -shared",
    );
    ok(Command::new("gcc").args(["-c", "-fPIC", "main.c"]).current_dir(dir), "gcc -c");
    let args = ["main.o", "-Llib", "-l:sub/libbar.so"];
    ok(Command::new(reference_lld_path(Flavor::LdLld)).args(args).args(["-o", "ref"]).current_dir(dir), "ld.lld");
    ok(bald_as(dir, "ld.lld").args(args).args(["-o", "out"]), "bald ld.lld");
    assert_eq!(needed(&dir.join("ref")), ["libbar.so"], "LLD 23 names the found file");
    assert_eq!(needed(&dir.join("out")), needed(&dir.join("ref")), "bald's DT_NEEDED differs from LLD 23");
}
