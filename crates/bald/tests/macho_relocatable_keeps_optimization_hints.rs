#![cfg(target_os = "linux")]
//! Mach-O `-r` keeps the inputs' linker optimization hints, at their
//! instructions' new addresses, as ld64 does: a final link of the partial
//! object can then relax the code as a direct link would.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn macho_relocatable_keeps_optimization_hints() {
    let dir = std::env::temp_dir().join(format!("bald-macho-r-loh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.s"), ".text\n.globl _first\n.p2align 2\n_first:\n  nop\n  ret\n").unwrap();
    std::fs::write(
        dir.join("b.s"),
        ".text\n.globl _main\n.p2align 2\n_main:\nLloh0:\n  adrp x8, _y@GOTPAGE\nLloh1:\n  ldr x8, [x8, _y@GOTPAGEOFF]\n\
         Lloh2:\n  ldr w0, [x8]\n  ret\n.loh AdrpLdrGotLdr Lloh0, Lloh1, Lloh2\n.data\n.globl _y\n_y: .long 3\n",
    )
    .unwrap();
    for name in ["a", "b"] {
        let mc = Command::new("llvm-mc")
            .current_dir(&dir)
            .args(["-triple=arm64-apple-macos13", "-filetype=obj", &format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(mc.success());
    }
    let out = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13", "13", "-r", "a.o", "b.o"])
        .args(["-o", "r.o"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let hints =
        Command::new("llvm-objdump").current_dir(&dir).args(["--macho", "--link-opt-hints", "r.o"]).output().unwrap();
    let hints = String::from_utf8(hints.stdout).unwrap();
    // _main follows a.o's 8 bytes of code.
    assert!(hints.contains("AdrpLdrGotLdr"), "{hints}");
    let values: Vec<&str> = hints.lines().filter_map(|line| line.trim().strip_prefix("value ")).collect();
    assert_eq!(values, ["0x8", "0xc", "0x10"], "{hints}");
}
