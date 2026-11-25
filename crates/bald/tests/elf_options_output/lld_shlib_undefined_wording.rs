#![cfg(target_os = "linux")]
//! A shared library's undefined reference an executable link refuses is
//! worded as each reference linker words it: lld's "undefined reference:
//! NAME / >>> referenced by LIB (disallowed by --no-allow-shlib-undefined)",
//! GNU ld's "LIB: undefined reference to `NAME'".

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn shlib_undefined_is_worded_per_personality() {
    let dir = std::env::temp_dir().join(format!("bald-shlib-undefined-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("l.s"), ".globl lf\nlf: call missing1@PLT\nret\n").unwrap();
    std::fs::write(dir.join("m.s"), ".globl _start\n_start: call lf@PLT\n").unwrap();
    for name in ["l", "m"] {
        let status = Command::new("as")
            .current_dir(&dir)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let link = |personality: &str, args: &[&str]| {
        Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .arg(personality)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(link("--personality=lld", &["-shared", "l.o", "-o", "libl.so"]).status.success());
    let out = link("--personality=lld", &["m.o", "./libl.so", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "undefined reference: missing1\n>>> referenced by ./libl.so (disallowed by --no-allow-shlib-undefined)"
        ),
        "{stderr}"
    );
    let out = link("--personality=gnu", &["m.o", "./libl.so", "-o", "out"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("./libl.so: undefined reference to `missing1'"));
}
