#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use crate::support::success;
use bald_test_support_base::bald_executable;
use bald_test_support_incremental::{checked, compile};
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Command, Output};

fn invoke(binary: &Path, cwd: &Path, output: &Path, cache: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(binary);
    command.current_dir(cwd).args(["--no-fork", "--threads=1", "--stats"]).args(args).arg("-o").arg(output);
    command.env("BALD_CACHE", cache);
    // These tests run copies of the linker they have just written. Another
    // test thread's child holds such a copy open for writing from its fork
    // until its exec, and executing the copy meanwhile fails with ETXTBSY.
    let mut attempts = 0;
    loop {
        match command.output() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => break result.unwrap(),
        }
    }
}

#[test]
fn changed_directory_rechecks_origin_dependencies() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let a = dir.join("a");
    let b = dir.join("b");
    for path in [&a, &b] {
        std::fs::create_dir(path).unwrap();
    }
    let binary = bald_test_support_base::bald_bfd_executable();
    let assemble = |cwd: &Path, name, source: &str| {
        compile(cwd, "x86_64-linux-gnu", name, source, false);
    };
    assemble(&a, "dep", ".text\n.globl dep\ndep: ret\n");
    assemble(&a, "root", ".text\n.globl root\nroot: jmp dep@PLT\n");
    assemble(&a, "entry", ".text\n.globl _start\n_start: call root@PLT\n");
    for (cwd, source) in [(&a, "dep"), (&b, "other")] {
        if source == "other" {
            assemble(cwd, "dep", ".text\n.globl other\nother: ret\n");
        }
        checked(
            Command::new(&binary)
                .current_dir(cwd)
                .args(["--no-fork", "-shared", "-soname", "libdep.so", "dep.o", "-o", "libdep.so"])
                .env("BALD_CACHE", "0"),
        );
    }
    checked(
        Command::new(&binary)
            .current_dir(&a)
            .args([
                "--no-fork",
                "-shared",
                "-soname",
                "libroot.so",
                "root.o",
                "--no-as-needed",
                "libdep.so",
                "-rpath",
                "$ORIGIN",
                "-o",
                "libroot.so",
            ])
            .env("BALD_CACHE", "0"),
    );
    for name in ["entry.o", "libroot.so"] {
        std::fs::copy(a.join(name), b.join(name)).unwrap();
    }
    let output = dir.join("out");
    let cache = dir.join("cache");
    let args = ["entry.o", "libroot.so"];
    success(invoke(&binary, &a, &output, &cache, &args));
    assert!(success(invoke(&binary, &a, &output, &cache, &args)).contains("null-link:"));
    // The old absolute dependency remains intact. Only the current directory
    // changes which libdep.so $ORIGIN should find.
    for cache in [&cache, Path::new("0")] {
        let result = invoke(&binary, &b, &output, cache, &args);
        assert!(!result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stderr).contains("undefined reference to `dep'"));
    }
}

/// The linker knows itself by its build ID where it has one: a hard link to
/// it (`perf` makes one of each program it records) or a copy of it, as a
/// restored build cache is, runs the same code and relinks from the cache.
#[test]
fn a_linked_or_copied_linker_keeps_its_cache() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let binary = dir.join("bald");
    std::fs::copy(bald_executable(), &binary).unwrap();
    let has_id = Command::new("readelf").arg("-n").arg(&binary).output().unwrap();
    if !String::from_utf8_lossy(&has_id.stdout).contains("NT_GNU_BUILD_ID") {
        return;
    }
    compile(dir, "x86_64-linux-gnu", "entry", ".text\n.globl _start\n_start: mov $60,%eax; syscall\n", false);
    let (output, cache) = (dir.join("out"), dir.join("cache"));
    success(invoke(&binary, dir, &output, &cache, &["entry.o"]));
    std::fs::hard_link(&binary, dir.join("linked")).unwrap();
    assert!(success(invoke(&binary, dir, &output, &cache, &["entry.o"])).contains("null-link:"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    let copied = dir.join("copied");
    std::fs::copy(&binary, &copied).unwrap();
    assert!(success(invoke(&copied, dir, &output, &cache, &["entry.o"])).contains("null-link:"));
}

#[test]
fn in_place_linker_upgrade_cannot_reuse_its_old_output() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let binary = dir.join("bald");
    std::fs::copy(bald_executable(), &binary).unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl _start,_entry\n\
        _start: mov $7,%edi; jmp exit\n_entry: mov $9,%edi\n\
        exit: mov $60,%eax; syscall\n",
        false,
    );
    let output = dir.join("out");
    let cache = dir.join("cache");
    let link = |cache: &Path| invoke(&binary, dir, &output, cache, &["entry.o"]);
    success(link(&cache));
    assert!(success(link(&cache)).contains("null-link:"));
    assert_eq!(Command::new(&output).status().unwrap().code(), Some(7));

    let metadata = std::fs::metadata(&binary).unwrap();
    let mut bytes = std::fs::read(&binary).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let constants: Vec<_> = (0..view.section_count())
        .filter_map(|i| view.section(i))
        .filter(|&s| matches!(view.section_name(s), Some(b".text" | b".rodata")))
        .map(|s| s.file_range(bytes.len()).unwrap())
        .collect();
    // Simulate a same-size linker revision changing entry-point constants.
    // Patch constants only; preserve this executable's inode and mtime.
    let mut replaced = 0;
    // Optimizers may materialize the string with an immediate instruction.
    for range in constants {
        for at in range.start..range.end.saturating_sub(5) {
            // Preserve suffixes of other symbols such as __bss_start: changing
            // those too can make the simulated linker revision invalid itself.
            let embedded = at > range.start && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
            if !embedded && &bytes[at..at + 6] == b"_start" {
                bytes[at..at + 6].copy_from_slice(b"_entry");
                replaced += 1;
            }
        }
    }
    assert!(replaced > 0);
    // A revision is another build: where the linker knows itself by its
    // build ID, that differs too.
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let noted = (0..view.section_count()).filter_map(|i| view.section(i));
    let noted = noted.filter(|&s| view.section_name(s) == Some(b".note.gnu.build-id".as_slice()));
    if let Some(id) = noted.filter_map(|s| s.file_range(bytes.len())).next_back() {
        bytes[id.end - 1] ^= 1;
    }
    let mut file = std::fs::OpenOptions::new().write(true).open(&binary).unwrap();
    file.write_all(&bytes).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(metadata.modified().unwrap())).unwrap();
    drop(file);
    let upgraded = std::fs::metadata(&binary).unwrap();
    assert_eq!(upgraded.ino(), metadata.ino());
    assert_eq!(upgraded.len(), metadata.len());
    assert_eq!(upgraded.modified().unwrap(), metadata.modified().unwrap());
    let log = success(link(&cache));
    assert!(!log.contains("null-link:"), "{log}");
    let cached_exit = Command::new(&output).status().unwrap().code();
    let cached = std::fs::read(&output).unwrap();
    success(link(Path::new("0")));
    assert_eq!(cached_exit, Command::new(&output).status().unwrap().code());
    assert_eq!(cached, std::fs::read(&output).unwrap());
}
