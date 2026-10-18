//! Patch inputs must belong to the current image and filesystem namespace.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::have_arm64_clang;
use std::path::Path;
use std::process::Command;

fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, output: &Path, source: &str) {
    std::fs::write(dir.join("source.s"), source).unwrap();
    checked(
        Command::new("clang")
            .current_dir(dir)
            .args(["-target", "arm64-apple-macos11", "-c", "source.s", "-o"])
            .arg(output),
    );
}
fn link(dir: &Path, objects: &[&Path], flags: &[String], fresh: bool) -> String {
    let mut command = Command::new(bald_executable());
    command
        .current_dir(dir)
        .args([
            "--no-fork",
            "--threads=1",
            "--stats",
            "--incremental",
            "-dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-install_name",
            "/test/generations.dylib",
            "-o",
            if fresh { "fresh/out" } else { "out" },
        ])
        .args(flags)
        .args(objects)
        .env(
            "BALD_CACHE",
            if fresh {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
    checked(&mut command)
}
fn instruction(image: &Path, name: &str) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let symbol = symbol_table(&bytes)
        .into_iter()
        .find(|s| s.name == name)
        .unwrap();
    u32::from_le_bytes(
        read_at_vmaddr(&bytes, symbol.n_value, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}
fn archive(dir: &Path) {
    checked(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["rcs", "libvalue.a", "value.o"]),
    );
}
fn value(value: u32) -> String {
    format!(".text\n.globl _value\n_value: mov w0,#{value}\nret\n")
}
#[test]
fn a_stale_archive_snapshot_cannot_skip_a_reverted_member() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("fresh")).unwrap();
    compile(
        dir,
        Path::new("entry.o"),
        ".text\n.globl _entry\n_entry: b _value\n",
    );
    compile(dir, Path::new("value.o"), &value(42));
    archive(dir);
    let objects = [Path::new("entry.o"), Path::new("libvalue.a")];
    link(dir, &objects, &[], false);
    let snapshot = dir.join("cache.macho-patch");
    let previous = std::fs::read(&snapshot).unwrap();
    compile(dir, Path::new("value.o"), &value(43));
    archive(dir);
    let log = link(dir, &objects, &[], false);
    assert!(log.contains("patch-link:"), "{log}");
    // Model an interrupted publication: current image/cache/state, old snapshot.
    std::fs::write(&snapshot, previous).unwrap();
    compile(dir, Path::new("value.o"), &value(42));
    archive(dir);
    let log = link(dir, &objects, &[], false);
    link(dir, &objects, &[], true);
    assert_eq!(
        instruction(&dir.join("out"), "_value"),
        instruction(&dir.join("fresh/out"), "_value"),
        "{log}"
    );
    assert!(
        log.contains("patch snapshot describes another image"),
        "{log}"
    );
    // Freshly published generations must still support consecutive patches.
    for n in [44, 45] {
        compile(dir, Path::new("value.o"), &value(n));
        archive(dir);
        let log = link(dir, &objects, &[], false);
        assert!(log.contains("patch-link:"), "{log}");
        assert_eq!(
            instruction(&dir.join("out"), "_value"),
            0x5280_0000 | (n << 5)
        );
    }
}
#[test]
fn revived_objects_and_archive_members_are_read_through_chroot() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    for archived in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let root = dir.join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(dir.join("fresh")).unwrap();
        let host = dir.join("helper.o");
        let rooted = root.join(host.strip_prefix("/").unwrap());
        std::fs::create_dir_all(rooted.parent().unwrap()).unwrap();
        let helper = |n| {
            format!(".text\n.globl _needed\n.private_extern _needed\n_needed: mov w0,#{n}\nret\n")
        };
        compile(dir, &host, &helper(99));
        compile(dir, &rooted, &helper(42));
        let input = if archived {
            // Whole-archive loading records the stripped definer for later revival.
            let archive = dir.join("helper.a");
            checked(
                Command::new("llvm-ar")
                    .args(["rcs"])
                    .arg(&archive)
                    .arg(&host),
            );
            let rooted_archive = root.join(archive.strip_prefix("/").unwrap());
            checked(
                Command::new("llvm-ar")
                    .args(["rcs"])
                    .arg(&rooted_archive)
                    .arg(&rooted),
            );
            archive
        } else {
            host
        };
        let flags = vec![
            format!("--chroot={}", root.display()),
            "-dead_strip".into(),
            "-all_load".into(),
        ];
        let objects = [Path::new("/entry.o"), input.as_path()];
        compile(
            dir,
            &root.join("entry.o"),
            ".text\n.globl _entry\n_entry: mov w0,#1\nret\n",
        );
        link(dir, &objects, &flags, false);
        compile(
            dir,
            &root.join("entry.o"),
            ".text\n.globl _entry\n_entry: b _needed\n",
        );
        let log = link(dir, &objects, &flags, false);
        assert!(log.contains("patch-link:"), "{log}");
        link(dir, &objects, &flags, true);
        // Relative outputs remain under the working directory with --chroot.
        assert_eq!(
            instruction(&dir.join("out"), "_needed"),
            instruction(&dir.join("fresh/out"), "_needed"),
            "archived={archived}: {log}"
        );
        assert_eq!(instruction(&dir.join("out"), "_needed"), 0x5280_0540);
    }
}
