#![cfg(target_os = "linux")]
//! Round-34 audit: static ELF output layout and section-level
//! transformations without user scripts, checked against GNU ld 2.42 and
//! ld.lld 23 (expected values are theirs).

use std::path::PathBuf;
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn assemble(&self, name: &str, source: &str) {
        std::fs::write(self.dir.join(format!("{name}.s")), source).unwrap();
        let out = Command::new("as")
            .args([format!("{name}.s"), "-o".into(), format!("{name}.o")])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Run bald as `linker` with `args`, writing `out`.
    fn run(&self, linker: &str, args: &[&str]) -> Output {
        Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }

    fn link(&self, linker: &str, args: &[&str]) {
        let out = self.run(linker, args);
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `readelf -SW out` rows for the section `name`: (sh_offset, sh_addralign).
    fn section(&self, name: &str) -> (u64, u64) {
        let out = Command::new("readelf").args(["-SW", "out"]).current_dir(&self.dir).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let row = text
            .lines()
            .find(|line| line.split_whitespace().any(|field| field == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        // `[Nr] Name Type Address Off Size ES Flg Lk Inf Al`; the bracket may
        // hold a space (`[ 9]`), so read the fields after the name.
        let fields: Vec<&str> = row.split_whitespace().skip_while(|field| *field != name).collect();
        let offset = u64::from_str_radix(fields[3], 16).unwrap();
        let align = fields.last().unwrap().parse().unwrap();
        (offset, align)
    }
}

const START: &str = ".globl _start\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n\
.section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n.bss\n.zero 16\n\
.section .foo,\"aw\"\n.quad 3\n.section .bar,\"ax\"\nret\n";

/// Severity: crash.
/// Rule: a section address placed so close to the top of the address space
/// that the rest of the image wraps past 2^64 is a user error: ld.lld 23
/// reports "section '.rodata' address (0x9) is smaller than image base"
/// for every wrapped section and exits 1 (GNU ld 2.42 lays the wrapped image
/// out). bald run as ld.lld panics instead ("attempt to add with overflow")
/// while placing the next LOAD segment one page above the previous one.
/// Repro: `ld.lld -Ttext=0xfffffffffffff000 a.o` (also `--section-start=
/// .foo=0xfffffffffffff000`, `--image-base=0xfffffffffffff000 -z
/// noseparate-code`, and GNU mode with `-z noseparate-code`).
/// Offender: `crates/bald-layout-user-placement/src/lib.rs`
/// `next_segment_start` (`vaddr + page` unchecked).
#[test]
fn a_layout_wrapping_past_the_address_space_is_an_error_not_a_panic() {
    let case = Case::new();
    case.assemble("a", START);
    for (linker, args) in [
        ("ld.lld", &["a.o", "-Ttext=0xfffffffffffff000"][..]),
        ("ld.lld", &["a.o", "--section-start=.foo=0xfffffffffffff000"]),
        ("ld", &["a.o", "-z", "noseparate-code", "-Ttext=0xfffffffffffff000"]),
    ] {
        let out = case.run(linker, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{linker} {args:?} panicked:\n{stderr}");
        assert!(out.status.code().is_some_and(|code| code <= 1), "{linker} {args:?}: {:?}\n{stderr}", out.status);
    }
}

/// Severity: crash.
/// Rule: as above, ld.lld 23 rejects a TLS section placed at the top of the
/// address space ("section '.text' address (0x8) is smaller than image
/// base") and exits 1. bald as ld.lld panics with "attempt to subtract with
/// overflow": the RELRO run's end is rounded up to a page, wrapping to 0,
/// and the segment's memsz is then `vaddr - seg_vaddr`.
/// Repro: `ld.lld --section-start=.tdata=0xfffffffffffff000 td.o` (also
/// with `-static`).
/// Offender: `crates/bald-layout-builtin-segments/src/lib.rs` (segment
/// planning loop: `*vaddr = align_up(*vaddr, page)` after a RELRO section,
/// then `seg.memsz = *vaddr - seg_vaddr`).
#[test]
fn a_tls_section_at_the_top_of_the_address_space_is_an_error_not_a_panic() {
    let case = Case::new();
    case.assemble("td", ".globl _start\n_start: ret\n.section .tdata,\"awT\"\n.quad 1\n");
    let args = ["td.o", "--section-start=.tdata=0xfffffffffffff000"];
    let out = case.run("ld.lld", &args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "ld.lld {args:?} panicked:\n{stderr}");
    assert_eq!(out.status.code(), Some(1), "ld.lld {args:?}: {stderr}");
}

/// Severity: crash.
/// Rule: as above; GNU ld 2.42 lays out (or rejects with "VMA wraps around
/// address space") an `-n` image whose RELRO run would start past 2^64, but
/// never crashes. bald's GNU personality panics with "attempt to subtract
/// with overflow" while backing the RELRO sections down from the page-rounded
/// end of the text, which wrapped to 0.
/// Repro: `ld -n -Ttext=0xffffffffffffe000 rr.o` where `rr.o` has a
/// `.data.rel.ro` and a `.data` (also `--section-start=.rodata=...`).
/// Offender: `crates/bald-layout-builtin-segments/src/lib.rs` (RELRO start
/// placement: `align_up(end, page)` then `desired - size(section)` in the
/// `relro.iter().rev().fold`).
#[test]
fn an_nmagic_relro_run_past_the_address_space_is_an_error_not_a_panic() {
    let case = Case::new();
    case.assemble("rr", ".globl _start\n_start: ret\n.section .data.rel.ro,\"aw\"\n.quad 1\n.data\n.quad 2\n");
    let args = ["rr.o", "-n", "-Ttext=0xffffffffffffe000"];
    let out = case.run("ld", &args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "ld {args:?} panicked:\n{stderr}");
    assert!(out.status.code().is_some_and(|code| code <= 1), "ld {args:?}: {:?}\n{stderr}", out.status);
}

/// Severity: wrong-output (low).
/// Rule: GNU ld writes a `--compress-debug-sections` output section with
/// `sh_addralign` equal to the compression header's alignment (8 for
/// ELFCLASS64, 4 for ELFCLASS32) and places it at an offset so aligned,
/// so the `Elf64_Chdr` can be read in place (gas and clang `-gz` objects
/// also say 8). ld.lld uses 1. bald's GNU personality copies lld: the
/// compressed `.debug_info` has alignment 1 at an odd file offset.
/// Repro: `ld --compress-debug-sections=zlib g.o` with a `-g` object;
/// `readelf -SW` -> GNU ld 2.42 `.debug_info ... C 0 0 8` at an 8-aligned
/// offset; bald `... C 0 0 1`.
/// Offender: `crates/bald-output-build/src/lib.rs` `compress_sections` /
/// `apply_compressed_sections` (keep `osec.align`, the uncompressed
/// alignment, as the compressed section's alignment in GNU mode).
#[test]
fn gnu_compressed_debug_sections_align_their_compression_header() {
    let case = Case::new();
    // A debug section large enough to compress, behind a 3-byte one that
    // stays uncompressed (GNU ld lays `.debug_aranges` out first).
    let mut source = String::from(START);
    source.push_str(".section .debug_aranges,\"\",@progbits\n.byte 1,2,3\n");
    source.push_str(".section .debug_info,\"\",@progbits\n");
    for i in 0..256 {
        source.push_str(&format!(".quad {i}\n"));
    }
    case.assemble("a", &source);
    case.link("ld", &["a.o", "--compress-debug-sections=zlib"]);
    let (offset, align) = case.section(".debug_info");
    assert_eq!(align, 8, "GNU ld gives a compressed section the Elf64_Chdr alignment");
    assert_eq!(offset % 8, 0, "the Elf64_Chdr must sit at an 8-aligned offset (0x{offset:x})");
}
