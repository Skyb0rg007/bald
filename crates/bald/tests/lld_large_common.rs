#![cfg(target_os = "linux")]
//! An x86-64 large COMMON (`SHN_X86_64_LCOMMON`, from `-mcmodel=medium
//! -fcommon`) is storage in `.lbss` under either personality. LLD 23
//! defines it as an absolute symbol at its alignment, and the program
//! faults on its first access; bald does not imitate that.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn large_common_is_lbss_storage_in_both_personalities() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // Store 7 in the block, read it back and exit with it.
    let object = t.obj(
        "large.s",
        ".text\n.globl _start\n_start:\n  movabs $big, %rax\n  movl $7, 12(%rax)\n  movl 12(%rax), %edi\n\
         \x20 mov $60, %eax\n  syscall\n.largecomm big, 16, 16\n",
        &[],
    );
    for personality in ["ld", "ld.lld"] {
        let driver = t.path(personality);
        if !driver.exists() {
            std::os::unix::fs::symlink(bald_executable(), &driver).unwrap();
        }
        let image = t.path(&format!("{personality}.out"));
        output_ok(Command::new(&driver).env("BALD_CACHE", "0").arg(&object).arg("-o").arg(&image), personality);
        let symbols = readelf_stdout(&["-sW"], &image);
        let big = symbols.lines().find(|line| line.ends_with(" big")).unwrap_or_else(|| panic!("{symbols}"));
        assert!(!big.contains(" ABS "), "{personality}: {big}");
        let sections = readelf_stdout(&["-SW"], &image);
        assert!(sections.contains(".lbss"), "{personality}:\n{sections}");
        let status = Command::new(&image).status().unwrap();
        assert_eq!(status.code(), Some(7), "{personality}: the program reads its large COMMON");
    }
}
