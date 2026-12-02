#![cfg(target_os = "linux")]
//! ld.lld 23's AArch64 synthetic sections: `.got` has no header word (GNU
//! ld's keeps `_DYNAMIC` there), `.plt` is SHF_AARCH64_PURECODE, and a
//! range thunk for a section-symbol target takes that symbol's empty name.
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

const SHF_AARCH64_PURECODE: u64 = 0x2000_0000;

fn link(t: &TestDir, args: &[&str]) {
    output_ok(Command::new(bald_bfd_executable()).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args), "bald");
}

/// Each section's (name, address, size, flags), from the raw headers.
fn sections(t: &TestDir, image: &str) -> Vec<(String, u64, u64, u64)> {
    let bytes = std::fs::read(t.path(image)).unwrap();
    let u = |at: usize, n: usize| bytes[at..at + n].iter().rev().fold(0u64, |v, &b| (v << 8) | u64::from(b));
    let (shoff, shentsize, shnum, shstrndx) = (u(0x28, 8) as usize, u(0x3a, 2) as usize, u(0x3c, 2), u(0x3e, 2));
    let header = |index: u64| shoff + index as usize * shentsize;
    let strtab = u(header(shstrndx) + 0x18, 8) as usize;
    (0..shnum)
        .map(|index| {
            let at = header(index);
            let name = strtab + u(at, 4) as usize;
            let end = bytes[name..].iter().position(|&b| b == 0).unwrap();
            let name = String::from_utf8_lossy(&bytes[name..name + end]).into_owned();
            (name, u(at + 0x10, 8), u(at + 0x20, 8), u(at + 8, 8))
        })
        .collect()
}

#[test]
fn lld_aarch64_got_has_no_header_and_plt_is_purecode() {
    if !available("aarch64-linux-gnu-as") {
        eprintln!("skipping: aarch64 assembler missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("lib.s"), ".globl g\n.data\ng: .quad 1\n.text\n.globl f\nf: ret\n").unwrap();
    std::fs::write(t.path("m.s"), ".globl _start\n_start: adrp x0, :got:g\nldr x0, [x0, :got_lo12:g]\nbl f\nret\n")
        .unwrap();
    for name in ["lib", "m"] {
        output_ok(
            Command::new("aarch64-linux-gnu-as")
                .current_dir(t.dir.path())
                .args([&format!("{name}.s"), "-o"])
                .arg(format!("{name}.o")),
            "as",
        );
    }
    link(&t, &["-flavor", "ld.lld", "-shared", "lib.o", "-o", "libg.so"]);
    for (personality, got_size, purecode) in [("lld", 8, true), ("gnu", 16, false)] {
        link(
            &t,
            &["-flavor", bald_test_support_drivers::elf_flavor(personality), "-pie", "m.o", "libg.so", "-o", "out"],
        );
        let sections = sections(&t, "out");
        let find = |wanted: &str| sections.iter().find(|(name, ..)| name == wanted).cloned().unwrap();
        assert_eq!(find(".got").2, got_size, "{personality}: .got size");
        assert_eq!(find(".plt").3 & SHF_AARCH64_PURECODE != 0, purecode, "{personality}: .plt flags");
    }
}

#[test]
fn lld_aarch64_thunk_for_a_section_symbol_has_an_empty_name() {
    if !available("aarch64-linux-gnu-as") {
        eprintln!("skipping: aarch64 assembler missing");
        return;
    }
    let t = TestDir::new();
    // `far` is local: the branch is against `.far`'s section symbol.
    std::fs::write(
        t.path("a.s"),
        ".globl _start\n.text\n_start: bl far\nret\n.section .far,\"ax\",@progbits\nfar: ret\n",
    )
    .unwrap();
    output_ok(Command::new("aarch64-linux-gnu-as").current_dir(t.dir.path()).args(["a.s", "-o", "a.o"]), "as");
    link(
        &t,
        &["-flavor", "ld.lld", "--section-start=.text=0x400000", "--section-start=.far=0x20000000", "a.o", "-o", "out"],
    );
    let symbols = Command::new("readelf").current_dir(t.dir.path()).args(["-sW", "out"]).output().unwrap();
    let text = String::from_utf8(symbols.stdout).unwrap();
    let thunks: Vec<&str> =
        text.lines().filter_map(|line| line.split_whitespace().nth(7)).filter(|name| name.contains("Thunk")).collect();
    assert_eq!(thunks, ["__AArch64AbsLongThunk_"], "{text}");
}
