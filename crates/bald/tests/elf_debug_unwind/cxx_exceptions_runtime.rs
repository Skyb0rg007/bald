#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-ehrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Assembles x86-64 `source` with the host `as`.
fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, name: &str, tag: &str, args: &[&str]) -> Result<PathBuf, String> {
    let exe = dir.join(format!("{name}-{tag}.out"));
    let out = Command::new(bald_bin(dir).join(name))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    if out.status.success() { Ok(exe) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
}

fn exit_code(exe: &Path) -> Option<i32> {
    Command::new(exe).output().unwrap().status.code()
}

/// GNU ld 2.42 links a static executable whose `INSERT` script names
/// `.eh_frame_hdr` (`SECTIONS { .eh_frame_hdr : { *(.eh_frame_hdr) } } INSERT
/// AFTER .rodata;`) even when no header table is built (no `--eh-frame-hdr`, as
/// for every `gcc -static` link): the statement stays empty and is removed, and
/// the program runs (exit 42).
#[test]
fn a34_ehrun_01_gnu_static_insert_of_an_empty_eh_frame_hdr_links_and_runs() {
    if !have("as") {
        println!("skipping: no host `as`");
        return;
    }
    let dir = scratch("01");
    let mut ran = 0;
    for (tag, extra) in [
        ("tdata", ".section .tdata,\"awT\",@progbits\n.long 3\n"),
        ("relro", ".section .data.rel.ro,\"aw\"\n.quad 4\n"),
    ] {
        let obj = assemble(
            &dir,
            tag,
            &format!(
                ".globl _start\n_start:\n.cfi_startproc\n  mov $60, %eax\n  mov $42, %edi\n  syscall\n.cfi_endproc\n\
                 .section .rodata\n.long 1\n{extra}"
            ),
        );
        std::fs::write(dir.join("ins.ld"), "SECTIONS { .eh_frame_hdr : { *(.eh_frame_hdr) } } INSERT AFTER .rodata;\n")
            .unwrap();
        for (mode, header) in [
            ("-static", "--no-eh-frame-hdr"),
            ("-no-pie", "--no-eh-frame-hdr"),
            ("-static", "--eh-frame-hdr"),
            ("-no-pie", "--eh-frame-hdr"),
        ] {
            let args = [mode, header, obj.to_str().unwrap(), "-T", "ins.ld"];
            let exe = link(&dir, "ld", &format!("{tag}{mode}"), &args)
                .unwrap_or_else(|e| panic!("{tag} {mode}: GNU ld 2.42 links this and the program exits 42; bald: {e}"));
            assert_eq!(exit_code(&exe), Some(42), "{tag} {mode}");
            ran += 1;
        }
    }
    assert_eq!(ran, 8);
}
