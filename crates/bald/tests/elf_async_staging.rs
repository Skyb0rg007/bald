//! Background startup must finish before output changes and error cleanup.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::Command;

fn existing(path: &Path, prefix: &[u8]) -> u64 {
    fs::write(path, prefix).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(128 << 20)
        .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    fs::metadata(path).unwrap().ino()
}

fn intact(path: &Path, inode: u64, prefix: &[u8]) {
    assert_eq!(fs::metadata(path).unwrap().ino(), inode);
    let bytes = fs::read(path).unwrap();
    assert_eq!(bytes.len(), 128 << 20);
    assert_eq!(&bytes[..prefix.len()], prefix);
    assert!(bytes[prefix.len()..].iter().all(|&byte| byte == 0));
}

#[test]
fn implicit_script_output_change_restores_the_unused_output() {
    let mut t = TestDir::new();
    let object = t.obj(
        "start.s",
        ".text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n",
        &[],
    );
    let directory = object.parent().unwrap();
    let old = directory.join("a.out");
    let prefix = b"previous output";
    let inode = existing(&old, prefix);
    let script = directory.join("output.ld");
    fs::write(&script, "OUTPUT(new-output)\n").unwrap();
    output_ok(
        Command::new(bald_executable())
            .current_dir(directory)
            .env("BALD_CACHE", "0")
            .args(["--threads=8", "--no-fork"])
            .arg(&object)
            .arg(&script),
        "link with script output change",
    );
    assert_eq!(run(&directory.join("new-output")).status.code(), Some(0));
    intact(&old, inode, prefix);
}

#[test]
fn input_failures_and_output_aliases_preserve_the_previous_output() {
    for alias in [false, true] {
        let mut t = TestDir::new();
        let object = t.obj("start.s", ".text\n.globl _start\n_start: ret\n", &[]);
        let directory = object.parent().unwrap();
        let old = directory.join("a.out");
        let prefix = if alias {
            fs::read(&object).unwrap()
        } else {
            b"previous output".to_vec()
        };
        let inode = existing(&old, &prefix);
        let input = directory.join("input.o");
        if alias {
            std::os::unix::fs::symlink(&old, &input).unwrap();
        } else {
            fs::write(&input, b"\x7fELF\x02").unwrap();
        }
        let output = Command::new(bald_executable())
            .current_dir(directory)
            .env("BALD_CACHE", "0")
            .args(["--threads=8", "--no-fork", "-o"])
            .arg(&old)
            .arg(&input)
            .output()
            .unwrap();
        assert!(!output.status.success(), "alias={alias}: {output:?}");
        intact(&old, inode, &prefix);
        for entry in fs::read_dir(directory).unwrap() {
            assert!(
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".bald-")
            );
        }
    }
}

#[test]
fn hardlinked_input_remains_unchanged_when_the_output_is_replaced() {
    let mut t = TestDir::new();
    let object = t.obj(
        "start.s",
        ".text\n.globl _start\n_start: mov $60,%eax\nxor %edi,%edi\nsyscall\n",
        &[],
    );
    let directory = object.parent().unwrap();
    let prefix = fs::read(&object).unwrap();
    let old = directory.join("a.out");
    let inode = existing(&old, &prefix);
    let input = directory.join("input.o");
    fs::hard_link(&old, &input).unwrap();
    output_ok(
        Command::new(bald_executable())
            .current_dir(directory)
            .env("BALD_CACHE", "0")
            .args(["--threads=8", "--no-fork", "-o"])
            .arg(&old)
            .arg(&input),
        "link hardlinked input",
    );
    assert_eq!(run(&old).status.code(), Some(0));
    assert_ne!(fs::metadata(&old).unwrap().ino(), inode);
    intact(&input, inode, &prefix);
}
