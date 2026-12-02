#![cfg(target_os = "linux")]
//! GNU ld reports every reference that only a dropped `--as-needed` library
//! listed before its referrers could satisfy, not just the first.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_dropped_as_needed_undefined_lists_every_symbol() {
    let dir = std::env::temp_dir().join(format!("bald-asneeded-undef-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let assemble = |name: &str, source: &str| {
        std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
        let status = Command::new("as")
            .current_dir(&dir)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    };
    assemble(
        "lib",
        ".globl lx, z\n.type lx,@function\n.type z,@function\nlx: ret\nz: ret\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    assemble("m", ".globl _start\n_start: call lx@PLT\ncall z@PLT\n.section .note.GNU-stack,\"\",@progbits\n");
    let link = |args: &[&str]| {
        Command::new(bald_bfd_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", "ld.bfd"])
            .args(args)
            .output()
            .unwrap()
    };
    assert!(link(&["-shared", "lib.o", "-o", "lib.so"]).status.success());
    let out = link(&["--as-needed", "./lib.so", "m.o", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("`lx'") && stderr.contains("`z'"), "{stderr}");
    let out = link(&["--as-needed", "./lib.so", "m.o", "--warn-unresolved-symbols", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("`lx'") && stderr.contains("`z'"), "{stderr}");
}
