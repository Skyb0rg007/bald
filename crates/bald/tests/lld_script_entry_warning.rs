#![cfg(target_os = "linux")]
//! LLD warns that it cannot find `_start` in any executable link, a
//! SECTIONS script or not. bald's LLD personality applied GNU ld's rule,
//! which skips the default entry under a replacing script.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn a_scripted_executable_without_start_warns() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".data\n.quad 1\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let script = t.path("t.lds");
    std::fs::write(&script, "SECTIONS { .data 0x10000 : { *(.data) } }").unwrap();
    for (extra, warns) in [(None, true), (Some("-shared"), false)] {
        let mut args = vec!["--personality=lld", "-T", script.to_str().unwrap()];
        args.extend(extra);
        let (_, output) = t.link(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(stderr.contains("cannot find entry symbol _start"), warns, "{extra:?}: {stderr}");
    }
}
