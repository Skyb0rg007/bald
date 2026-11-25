#![cfg(target_os = "linux")]
//! lld reads `-z max-page-size`, `-z common-page-size` and `-z stack-size`
//! as `key=value` even without the `=`, so the bare keyword fails with
//! "invalid max-page-size: ". LLD-mode bald warned that it was ignored;
//! GNU ld does warn, and GNU mode still does.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn bare_size_keys_fail_in_lld_mode() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for key in ["max-page-size", "common-page-size", "stack-size"] {
        let (_, output) = t.link(&["--personality=lld", "-z", key]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{key}");
        assert!(stderr.contains(&format!("invalid {key}: ")), "{key}: {stderr}");
        let (_, output) = t.link(&["--personality=gnu", "-z", key]);
        assert!(output.status.success(), "{key}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("-z {key} ignored")));
    }
}
