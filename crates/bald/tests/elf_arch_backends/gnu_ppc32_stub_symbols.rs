#![cfg(target_os = "linux")]
//! GNU ld 2.44's ppc32 `emit_stub_syms` defaults to `--emit-relocs` or PIC
//! output (`ppc32elf.em`): a non-PIE executable's PLT call stubs carry no
//! marks. The marks are untyped and unsized, and a non-PIC one is named
//! `00000000.plt_call32.<callee>`.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_ppc32_stub_symbols_follow_emit_stub_syms() {
    let dir = std::env::temp_dir().join(format!("bald-ppc32-stub-syms-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |program: &str, args: &[&str]| {
        let out = Command::new(program).current_dir(&dir).env("BALD_CACHE", "0").args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::write(dir.join("l.s"), ".globl f\n.type f,@function\nf: blr\n").unwrap();
    std::fs::write(dir.join("m.s"), ".globl _start\n_start: bl f@plt\nblr\n").unwrap();
    std::fs::write(dir.join("s.s"), ".globl g\ng: bl f@plt+32768\nblr\n.section .got2,\"aw\"\n.long 0\n").unwrap();
    for name in ["l", "m", "s"] {
        run(
            "llvm-mc",
            &["-triple=powerpc-linux-gnu", "-filetype=obj", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    let bald = bald_bfd_executable();
    let bald = bald.to_str().unwrap();
    run(bald, &["-flavor", "ld.bfd", "-shared", "l.o", "-o", "libl.so"]);
    let marks = |args: &[&str], out: &str| {
        let mut command = vec!["-flavor", "ld.bfd"];
        command.extend_from_slice(args);
        command.extend_from_slice(&["-o", out]);
        run(bald, &command);
        let symbols = run("readelf", &["-sW", out]);
        symbols.lines().filter(|line| line.contains(".plt_")).map(str::to_string).collect::<Vec<_>>()
    };
    assert!(marks(&["m.o", "./libl.so"], "exe").is_empty());
    let emitted = marks(&["--emit-relocs", "m.o", "./libl.so"], "emit");
    assert!(
        emitted.len() == 1 && emitted[0].contains("0 NOTYPE  LOCAL") && emitted[0].ends_with("00000000.plt_call32.f"),
        "{emitted:?}"
    );
    let shared = marks(&["-shared", "s.o", "./libl.so"], "s.so");
    assert!(shared.len() == 1 && shared[0].ends_with("00008000.got2.plt_pic32.f"), "{shared:?}");
}
