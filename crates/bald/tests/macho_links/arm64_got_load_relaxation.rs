#![cfg(target_os = "linux")]
//! An arm64 GOT load of a symbol the image defines needs no `__got` slot:
//! ld64.lld relaxes `ldr xN, [xN, sym@GOTPAGEOFF]` to an `add`, and with
//! linker optimization hints relaxes further. bald kept an unread slot (and
//! with it `__DATA_CONST`, a page and its rebases).

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn macho_arm64_got_load_of_local_definition_needs_no_slot() {
    let dir = std::env::temp_dir().join(format!("bald-macho-local-got-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("m.s"),
        ".text\n.globl _main\n.p2align 2\n_main:\n  adrp x7, _d1@GOTPAGE\n  ldr x7, [x7, _d1@GOTPAGEOFF]\n  ldr w0, [x7]\n  ret\n\
         .data\n.globl _d1\n_d1: .long 7\n",
    )
    .unwrap();
    let mc = Command::new("llvm-mc")
        .current_dir(&dir)
        .args(["-triple=arm64-apple-macos13", "-filetype=obj", "m.s", "-o", "m.o"])
        .status()
        .unwrap();
    assert!(mc.success());
    let out = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args([
            "-flavor",
            "darwin",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "13",
            "13",
            "-static",
            "-e",
            "_main",
        ])
        .args(["m.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let run = |args: &[&str]| {
        String::from_utf8(Command::new("llvm-objdump").current_dir(&dir).args(args).output().unwrap().stdout).unwrap()
    };
    assert!(!run(&["--macho", "--section-headers", "out"]).contains("__got"));
    let code = run(&["-d", "--macho", "out"]);
    let main: Vec<&str> = code.lines().skip_while(|line| !line.starts_with("_main:")).skip(1).take(2).collect();
    assert!(main[0].contains("adrp\tx7") && main[1].contains("add\tx7, x7"), "{code}");
}
