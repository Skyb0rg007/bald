#![cfg(target_os = "linux")]
//! lld stores a string that ends another as its tail only at `-O2`; GNU ld
//! always does for script-placed strings. bald run as ld.lld under a `-T`
//! script follows lld.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn lld_script_tail_merge_needs_o2() {
    let dir = std::env::temp_dir().join(format!("bald-lld-script-tails-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("t.s"),
        ".globl _start\n_start: ret\n.section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"xyzabc\"\n.asciz \"abc\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("t.ld"), "SECTIONS { .text : { *(.text) } .rodata : { *(.rodata*) } }\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["t.s", "-o", "t.o"]).status().unwrap().success());
    let size = |personality: &str, level: &str| {
        let out = Command::new(bald_bfd_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([
                "-flavor",
                bald_test_support_drivers::elf_flavor(personality),
                level,
                "-T",
                "t.ld",
                "t.o",
                "-o",
                "out",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let sections = Command::new("readelf").current_dir(&dir).args(["-SW", "out"]).output().unwrap();
        let text = String::from_utf8(sections.stdout).unwrap();
        let line = text.lines().find(|line| line.contains(" .rodata ")).expect(&text).replace("[ ", "[");
        u64::from_str_radix(line.split_whitespace().nth(5).unwrap(), 16).unwrap()
    };
    assert_eq!(size("lld", "-O1"), 11);
    assert_eq!(size("lld", "-O2"), 7);
    assert_eq!(size("gnu", "-O1"), 7);
}
