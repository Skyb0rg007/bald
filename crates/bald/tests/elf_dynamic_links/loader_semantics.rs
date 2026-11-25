#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_tools::available;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const X86_LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
const A64_LOADER: &str = "/lib/ld-linux-aarch64.so.1";
const A64_SYSROOT: &str = "/usr/aarch64-linux-gnu";

fn aarch64_runtime() -> Option<(&'static str, PathBuf)> {
    let sysroot = sysroot_path(A64_SYSROOT);
    let qemu = ["qemu-aarch64-static", "qemu-aarch64"].into_iter().find(|name| available(name));
    if let Some(qemu) = qemu
        && sysroot.join(A64_LOADER.trim_start_matches('/')).is_file()
    {
        return Some((qemu, sysroot));
    }
    eprintln!("skipping: AArch64 loader tests require qemu-aarch64 and an AArch64 glibc sysroot");
    None
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-loadersem-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld` or `ld.lld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(dir.join(format!("{name}.o")))
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out: Output =
        Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Runs `image` (natively, or under qemu-aarch64 with the cross sysroot)
/// with `LD_LIBRARY_PATH=dir`; returns the exit code (`None` on a signal).
fn run(dir: &Path, image: &str, emulator: Option<(&str, &Path)>) -> Option<i32> {
    let mut command = if let Some((qemu, sysroot)) = emulator {
        let mut command = Command::new(qemu);
        command.arg("-L").arg(sysroot).args(["-E", &format!("LD_LIBRARY_PATH={}", dir.display())]);
        command.arg(dir.join(image));
        command
    } else {
        let mut command = Command::new(dir.join(image));
        command.env("LD_LIBRARY_PATH", dir);
        command
    };
    command.current_dir(dir).output().unwrap().status.code()
}

const X86_IFUNC: &str = ".text\n.type two,@function\ntwo: mov $2, %eax\n ret\n.type rx,@function\nrx: lea two(%rip), %rax\n ret\n.type xf,@gnu_indirect_function\n.set xf, rx\n";

#[test]
fn a34_loadersem_01_irelative_written_without_jump_slots() {
    let dir = scratch("irel");
    assemble(&dir, "x86_64-linux-gnu", "o", ".globl other\n.type other,@function\nother: ret\n");
    for personality in ["ld", "ld.lld"] {
        linked(&dir, personality, &["-shared", "o.o", "-soname", "libo.so", "-o", "libo.so"]);
        for binding in [".globl xf", ".local xf"] {
            assemble(
                &dir,
                "x86_64-linux-gnu",
                "a",
                &format!(
                    "{X86_IFUNC}{binding}\n.globl _start\n_start: call xf\n mov other@GOTPCREL(%rip), %rcx\n mov %eax, %edi\n mov $60, %eax\n syscall\n"
                ),
            );
            for mode in ["-no-pie", "-pie"] {
                linked(&dir, personality, &[mode, "a.o", "libo.so", "-dynamic-linker", X86_LOADER, "-o", "a.out"]);
                assert_eq!(run(&dir, "a.out", None), Some(2), "{personality} {mode} {binding}: resolver not applied");
            }
        }
        // A library whose only PLT entry is its own local IFUNC.
        assemble(
            &dir,
            "x86_64-linux-gnu",
            "k",
            &format!("{X86_IFUNC}.globl kf\n.type kf,@function\nkf: call xf\n ret\n"),
        );
        linked(&dir, personality, &["-shared", "k.o", "-soname", "libk.so", "-o", "libk.so"]);
        assemble(
            &dir,
            "x86_64-linux-gnu",
            "m",
            ".globl _start\n_start: call kf@PLT\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        );
        linked(&dir, personality, &["m.o", "libk.so", "-dynamic-linker", X86_LOADER, "-o", "m.out"]);
        assert_eq!(run(&dir, "m.out", None), Some(2), "{personality} -shared: library IFUNC not applied");
    }
    let Some((qemu, sysroot)) = aarch64_runtime() else { return };
    // AArch64, same shape.
    assemble(&dir, "aarch64-linux-gnu", "ao", ".globl other\n.type other,%function\nother: ret\n");
    assemble(
        &dir,
        "aarch64-linux-gnu",
        "aa",
        ".text\n.type two,%function\ntwo: mov w0, #2\n ret\n.type rx,%function\nrx: adrp x0, two\n add x0, x0, :lo12:two\n ret\n.globl xf\n.type xf,%gnu_indirect_function\n.set xf, rx\n.globl _start\n.type _start,%function\n_start: bl xf\n adrp x1, :got:other\n ldr x1, [x1, :got_lo12:other]\n mov x8, #93\n svc #0\n",
    );
    for personality in ["ld", "ld.lld"] {
        linked(&dir, personality, &["-m", "aarch64linux", "-shared", "ao.o", "-soname", "libao.so", "-o", "libao.so"]);
        for mode in ["-no-pie", "-pie"] {
            linked(
                &dir,
                personality,
                &["-m", "aarch64linux", mode, "aa.o", "libao.so", "-dynamic-linker", A64_LOADER, "-o", "aa.out"],
            );
            assert_eq!(
                run(&dir, "aa.out", Some((qemu, &sysroot))),
                Some(2),
                "aarch64 {personality} {mode}: resolver not applied"
            );
        }
    }
}

#[test]
fn a34_loadersem_02_aarch64_ignores_nodynamic_undefined_weak() {
    let Some((qemu, sysroot)) = aarch64_runtime() else { return };
    let dir = scratch("nodynweak");
    assemble(&dir, "aarch64-linux-gnu", "o", ".globl other\n.type other,%function\nother: ret\n");
    assemble(&dir, "aarch64-linux-gnu", "p", ".globl wk\n.type wk,%function\nwk: mov w0, #5\n ret\n");
    assemble(
        &dir,
        "aarch64-linux-gnu",
        "a",
        ".weak wk\n.globl _start\n.type _start,%function\n_start: adrp x1, :got:other\n ldr x1, [x1, :got_lo12:other]\n mov w0, #1\n adrp x2, :got:wk\n ldr x2, [x2, :got_lo12:wk]\n cbz x2, 1f\n blr x2\n1: mov x8, #93\n svc #0\n",
    );
    linked(&dir, "ld", &["-m", "aarch64linux", "-shared", "o.o", "-soname", "libo.so", "-o", "libo.so"]);
    linked(&dir, "ld", &["-m", "aarch64linux", "-shared", "p.o", "-soname", "libp.so", "-o", "libp.so"]);
    linked(
        &dir,
        "ld",
        &[
            "-m",
            "aarch64linux",
            "-z",
            "nodynamic-undefined-weak",
            "a.o",
            "libo.so",
            "-dynamic-linker",
            A64_LOADER,
            "-o",
            "a.out",
        ],
    );
    let out = Command::new(qemu)
        .arg("-L")
        .arg(sysroot)
        .args(["-E", &format!("LD_LIBRARY_PATH={}", dir.display()), "-E", "LD_PRELOAD=libp.so"])
        .arg(dir.join("a.out"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5), "preloaded wk not bound: {}", String::from_utf8_lossy(&out.stderr));
}
