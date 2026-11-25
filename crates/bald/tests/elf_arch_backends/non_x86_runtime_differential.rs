#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str], objs: &[&Path], out: &Path) -> Output {
    Command::new(driver(dir, flavor)).env("BALD_CACHE", "0").args(args).args(objs).arg("-o").arg(out).output().unwrap()
}

/// The address of `name` in `image`'s symbol table.
fn symbol(image: &Path, name: &str) -> u64 {
    let out = Command::new("llvm-nm").arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.ends_with(&format!(" {name}"))).unwrap_or_else(|| panic!("no {name}: {text}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Links `obj` with both personalities and checks that `al`, the first
/// symbol of a 64-byte-aligned input section placed after a range-extension
/// thunk group, keeps its alignment.
fn check_alignment_after_thunks(triple: &str, source: &str) {
    if !have("llvm-mc") || !have("llvm-nm") {
        eprintln!("skip: llvm-mc or llvm-nm unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(dir.path(), triple, "far", source);
    for flavor in ["ld.lld", "ld"] {
        let out = dir.path().join(format!("far-{flavor}"));
        let result = link(dir.path(), flavor, &["-static", "-e", "_start"], &[&obj], &out);
        assert!(result.status.success(), "{flavor}: {}", String::from_utf8_lossy(&result.stderr));
        let al = symbol(&out, "al");
        assert_eq!(al % 64, 0, "{flavor}: `.text.al` (sh_addralign 64) placed at {al:#x}, after the thunk group");
        std::fs::remove_file(&out).unwrap();
    }
}

/// Every linker places each input section at an address that is a
/// multiple of its `sh_addralign` (gABI). LLD 23 inserts thunk sections as
/// ordinary input sections and reassigns addresses, so later sections stay
/// aligned; GNU ld sizes stub sections and re-lays out. Both put `al` below
/// at a multiple of 64.
#[test]
fn ppc64_sections_after_long_branch_stubs_keep_their_alignment() {
    check_alignment_after_thunks(
        "powerpc64le-linux-gnu",
        ".abiversion 2\n.text\n.globl _start\n_start:\n bl al\n nop\n blr\n\
         .section .text.pad,\"ax\",@progbits\n.space 0x2000000\n\
         .section .text.al,\"ax\",@progbits\n.p2align 6\n.globl al\nal: blr\n",
    );
}

#[test]
fn arm_sections_after_veneers_keep_their_alignment() {
    check_alignment_after_thunks(
        "thumbv7a-linux-gnueabi",
        ".syntax unified\n.thumb\n.text\n.globl _start\n.type _start,%function\n.thumb_func\n_start:\n bl al\n bx lr\n\
         .section .text.pad,\"ax\",%progbits\n.space 0x1100000\n\
         .section .text.al,\"ax\",%progbits\n.p2align 6\n.globl al\n.type al,%function\n.thumb_func\nal: bx lr\n",
    );
}
