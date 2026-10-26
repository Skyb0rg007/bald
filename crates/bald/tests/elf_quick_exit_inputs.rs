//! Large read-only mappings, including partial final pages, survive link work.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use std::process::Command;

#[test]
fn large_inputs_produce_the_same_image_across_exit_paths() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let first = t.obj("first.s", ".text\n.globl _start\n_start: call other\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .debug_padding,\"\",@progbits\n.zero 157286405\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let second = t.obj("second.s", ".text\n.globl other\nother: mov $42,%eax\nret\n.section .debug_padding,\"\",@progbits\n.zero 157286409\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    assert!(
        std::fs::metadata(&first).unwrap().len() + std::fs::metadata(&second).unwrap().len()
            > 256 << 20
    );
    let mut expected = None;
    for threads in ["--threads=1", "--threads=8"] {
        for exit in ["--quick-exit", "--no-quick-exit"] {
            let image = t.path("image");
            output_ok(
                Command::new(bald_executable())
                    .env("BALD_CACHE", "off")
                    .args([
                        "--no-fork",
                        "--strip-debug",
                        "--build-id=none",
                        threads,
                        exit,
                        "-o",
                    ])
                    .arg(&image)
                    .arg(&first)
                    .arg(&second),
                "link large inputs",
            );
            let bytes = std::fs::read(&image).unwrap();
            if let Some(expected) = &expected {
                assert_eq!(&bytes, expected, "{threads}, {exit}");
            } else {
                expected = Some(bytes);
            }
            assert_eq!(run(&image).status.code(), Some(42));
        }
    }
}
