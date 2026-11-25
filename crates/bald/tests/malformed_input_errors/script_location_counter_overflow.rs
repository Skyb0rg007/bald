#![cfg(target_os = "linux")]
//! A script that moves `.` back inside an unallocated output section gives
//! it a wrapped size: a clean error ("unable to place section"), as lld
//! gives, not an arithmetic overflow panic. Neither may a location counter
//! near 2^64 overflow the offsets of linker-made sections.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn script_location_counter_overflow_is_an_error_not_a_panic() {
    let dir = std::env::temp_dir().join(format!("bald-dot-overflow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.s"), ".text\nret\n.data\n.long 1\n.section .comment,\"MS\",@progbits,1\n.asciz \"x\"\n")
        .unwrap();
    std::fs::write(dir.join("t.s"), ".text\nret\n.section .tdata,\"awT\",@progbits\n.long 1\n").unwrap();
    std::fs::write(
        dir.join("a.ld"),
        "SECTIONS { .text : { *(.text*) } .comment 0 : { *(.comment) . = . - 0x1000; } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("g.ld"),
        "SECTIONS { .tdata : { . = 0xffffffffffff0000; *(.tdata .tdata.*) } .got.plt : { *(.got.plt) } }\n",
    )
    .unwrap();
    for name in ["p", "t"] {
        assert!(
            Command::new("as")
                .current_dir(&dir)
                .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
                .status()
                .unwrap()
                .success()
        );
    }
    let link = |personality: &str, script: &str, object: &str| {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .env("RUST_BACKTRACE", "0")
            .args([personality, "-e", "0", "-T", script, object, "-o", "out"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    for personality in ["--personality=gnu", "--personality=lld"] {
        let stderr = link(personality, "a.ld", "p.o");
        assert!(stderr.contains("unable to place section .comment") && !stderr.contains("panicked"), "{stderr}");
        let stderr = link(personality, "g.ld", "t.o");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
}
