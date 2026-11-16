#![cfg(target_os = "linux")]
//! LLD warns about an `--image-base` that is not a multiple of the maximum
//! page size, so `--fatal-warnings` fails the link. bald was silent.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::process::Command;

#[test]
fn an_unaligned_image_base_warns_as_in_lld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("a.s", ".globl _start\n_start: ret\n", &[]);
    for (args, warns) in [
        (&["--image-base=0x123"][..], true),
        (&["--image-base=0x1000", "-z", "max-page-size=0x10000"], true),
        (&["--image-base=0x200000"], false),
    ] {
        let output = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(["--personality=lld", "--fatal-warnings"])
            .args(args)
            .arg(&object)
            .arg("-o")
            .arg(t.path("out"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.contains("--image-base: address isn't multiple of page size"), warns, "{args:?}: {stderr}");
        assert_eq!(output.status.success(), !warns, "{args:?}: {stderr}");
    }
}
