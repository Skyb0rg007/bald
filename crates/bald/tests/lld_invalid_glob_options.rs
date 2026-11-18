#![cfg(target_os = "linux")]
//! LLD rejects a malformed glob in every option that takes one. bald
//! validated only symbol patterns and took the rest literally, so a typo
//! such as `--why-live=[` linked silently. A non-numeric
//! `--compress-sections` level is an error in LLD too, not a warning.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn malformed_globs_fail_the_link() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for option in [
        "--shuffle-sections=[=1",
        "--remap-inputs=[=x",
        "-zdead-reloc-in-nonalloc=[=0",
        "--undefined-glob=[",
        "--warn-backrefs-exclude=[",
        "--compress-sections=[=zlib",
        "--why-live=[",
    ] {
        let (_, output) = t.link(&["--personality=lld", option]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{option}");
        assert!(stderr.contains("invalid glob pattern, unmatched '['"), "{option}: {stderr}");
    }
    let (_, output) = t.link(&["--personality=lld", "--compress-sections=.debug_*=zlib:x"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("non-negative integer compression level"));
    t.link_ok(&["--personality=lld", "--shuffle-sections=.text*=1", "--why-live=[a-z]*"]);
}
