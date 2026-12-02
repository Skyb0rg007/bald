#![cfg(target_os = "linux")]
//! `--optimize-bb-jumps` deletes basic blocks' trailing jumps and remaps
//! addends into the shrunk sections. A PIC jump table's entry
//! (`.long .LBB - .LJTI`) is a PC32 against the block's section symbol whose
//! addend is the entry's place in the table, not an offset into the block;
//! bald remapped it and sent `case 3` into case 2's block.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn jump_tables_survive_bb_jump_optimization() {
    if !elf_x86_64_host() || !available("clang") {
        eprintln!("skipping: Linux x86-64 and clang required");
        return;
    }
    let t = TestDir::new();
    let driver = t.path("driver");
    std::fs::create_dir(&driver).unwrap();
    make_file_link(bald_bfd_executable(), driver.join("ld.lld")).unwrap();
    std::fs::write(
        t.path("s.c"),
        "int sw(int x) { switch (x) { case 0: return 1; case 1: return 2; case 2: return 4; case 4: return -1; default: return 0; } }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("t.c"),
        "#include <stdio.h>\nint sw(int);\nint main(void) { for (int i = 0; i < 6; i++) printf(\"%d \", sw(i)); return 0; }\n",
    )
    .unwrap();
    let cc = |args: &[&str]| {
        output_ok(Command::new("clang").current_dir(t.dir.path()).env("BALD_CACHE", "0").args(args), "clang")
    };
    cc(&["-O0", "-fbasic-block-sections=all", "-c", "s.c", "-o", "s.o"]);
    cc(&["-O0", "-c", "t.c", "-o", "t.o"]);
    let b = format!("-B{}", driver.display());
    cc(&["-fuse-ld=lld", &b, "t.o", "s.o", "-Wl,--optimize-bb-jumps", "-o", "out"]);
    let output = output_ok(&mut Command::new(t.path("out")), "out");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1 2 4 0 -1 0");
}
