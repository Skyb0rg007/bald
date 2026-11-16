#![cfg(target_os = "linux")]
//! GNU ld matches `--compress-debug-sections` modes ignoring case and
//! accepts `zlib-gnu`. bald refused `ZLIB`, `Zstd` and `zlib-gnu`; it now
//! takes them, writing zlib-gabi sections for `zlib-gnu` with a warning.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn gnu_compression_modes_ignore_case() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("m.c", "int main(void) { return 0; }\n", &["-g"]);
    for mode in ["ZLIB", "Zstd", "zlib-gnu"] {
        let option = format!("--compress-debug-sections={mode}");
        let (_, output) = t.link(&["--personality=gnu", "-e", "main", &option]);
        assert!(output.status.success(), "{mode}: {}", String::from_utf8_lossy(&output.stderr));
    }
}
