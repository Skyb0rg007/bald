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

/// An `.eh_frame` whose CIE and two FDEs are followed by a zero terminator
/// and a second CIE with three more FDEs (what concatenating a terminated
/// table with another produces, e.g. hand-written start files or older
/// partial links).
const MID_TERMINATOR: &str = ".text\n.globl main\nmain: ret\nf1: ret\nf2: ret\nf3: ret\nf4: ret\n\
.section .eh_frame,\"a\",@unwind\n\
cie1: .long cie1e-cie1-4\n .long 0\n .byte 1\n .asciz \"zR\"\n .uleb128 1\n .sleb128 -8\n .uleb128 16\n\
 .uleb128 1\n .byte 0x1b\n .byte 0x0c,7,8,0x90,1\n .p2align 2\ncie1e:\n\
fa: .long fae-fa-4\n .long fa+4-cie1\n .long main-.\n .long 1\n .uleb128 0\n .p2align 2\nfae:\n\
fb: .long fbe-fb-4\n .long fb+4-cie1\n .long f1-.\n .long 1\n .uleb128 0\n .p2align 2\nfbe:\n\
 .long 0\n\
cie2: .long cie2e-cie2-4\n .long 0\n .byte 1\n .asciz \"zR\"\n .uleb128 1\n .sleb128 -8\n .uleb128 16\n\
 .uleb128 1\n .byte 0x1b\n .byte 0x0c,7,8,0x90,1,0\n .p2align 2\ncie2e:\n\
fc: .long fce-fc-4\n .long fc+4-cie2\n .long f2-.\n .long 1\n .uleb128 0\n .p2align 2\nfce:\n\
fd: .long fde-fd-4\n .long fd+4-cie2\n .long f3-.\n .long 1\n .uleb128 0\n .p2align 2\nfde:\n\
fe: .long fee-fe-4\n .long fe+4-cie2\n .long f4-.\n .long 1\n .uleb128 0\n .p2align 2\nfee:\n";

/// Severity: crash.
/// Rule: GNU ld 2.42 and ld.lld 23 both accept an input `.eh_frame` that
/// holds a zero terminator in the middle, followed by more records, under
/// `-r` (GNU reports "error in et.o(.eh_frame)" but writes the object;
/// both keep the table up to the terminator). bald's GNU personality
/// deletes the bytes from the terminator on (`partial_deletions`), then
/// rewrites the CIE pointers of the FDEs that follow it anyway: their
/// remapped offsets lie past the shortened section and the copy panics
/// ("range start index ... out of range for slice of length ...").
/// Repro: `ld -r et.o` with `MID_TERMINATOR` assembled (found by mutating
/// the length of a g++ FDE so that a relocated zero reads as a terminator).
/// Offender: `crates/bald-output-rel-metadata/src/unwind.rs` `bytes`
/// (skips only FDEs whose record start is exactly a deletion start —
/// `Deletions::deleted_at` — not those inside a deleted range).
#[test]
fn gnu_partial_link_survives_a_mid_section_eh_frame_terminator() {
    let case = Case::new();
    case.assemble("et", MID_TERMINATOR);
    for linker in ["ld", "ld.lld"] {
        let out = case.run(linker, &["-r", "et.o"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{linker} -r panicked:\n{stderr}");
        assert!(out.status.success(), "{linker} -r: {:?}\n{stderr}", out.status);
    }
}

/// `nm` value of `name` in `out`.
fn symbol(case: &Case, name: &str) -> u64 {
    let out = Command::new("nm").arg("out").current_dir(&case.dir).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("no {name}:\n{text}"))
}

/// Severity: wrong-output (low).
/// Rule: ld.lld gives every COMMON symbol its own input section of `.bss`,
/// and `--symbol-ordering-file` ranks those sections together with the
/// ordinary `.bss` inputs: listing `bb2` (in `.bss.b2`) before the common
/// `cm2` puts `bb2` first (ld.lld 23: `bb2` 0x2011a8, `cm2` 0x2011b0).
/// bald as ld.lld lays all commons out as one block ahead of the other
/// `.bss` inputs and applies the ordering file only within that block, so
/// `cm2` still precedes `bb2`, against the file's order.
/// Repro: `ld.lld --symbol-ordering-file=o.txt so.o` with o.txt =
/// `bb2\ncm2` and so.o defining `bb2` in `.bss.b2` and `.comm cm2,8,8`.
/// Offender: `crates/bald-layout-bin-order/src/lib.rs` `sort_commons` and
/// the common block in `crates/bald-layout-bin/src/lib.rs`
/// (`allocate_block`), which keep commons apart from the ranked inputs.
#[test]
fn lld_symbol_ordering_ranks_commons_with_other_bss_sections() {
    let case = Case::new();
    case.assemble(
        "so",
        ".globl _start\n_start: ret\n.section .bss.b2,\"aw\",@nobits\n.globl bb2\nbb2: .zero 8\n.comm cm2,8,8\n",
    );
    std::fs::write(case.dir.join("o.txt"), "bb2\ncm2\n").unwrap();
    case.link("ld.lld", &["so.o", "--symbol-ordering-file=o.txt"]);
    let (bb2, cm2) = (symbol(&case, "bb2"), symbol(&case, "cm2"));
    assert!(bb2 < cm2, "ordering file lists bb2 first: bb2 {bb2:#x}, cm2 {cm2:#x}");
}

/// Severity: wrong-output (low).
/// Rule: in a GNU `-r --gc-sections` link the roots come from the
/// relocatable script (`ld -r --verbose`), which KEEPs only `.init`,
/// `.fini`, `.eh_frame`, `.jcr` and `.gnu.attributes`, plus sections BFD
/// types as notes or init/fini/preinit arrays. `.ctors`, `.ctors.N`,
/// `.dtors` and `.dtors.N` are ordinary PROGBITS there and are collected when
/// nothing references them: GNU ld 2.42 drops them and the functions they
/// point at. bald applies its final-link KEEP list (where the default
/// script does `KEEP (*(.ctors))`) to partial links too and keeps all four.
/// Repro: `ld -r -e _start --gc-sections c.o` where c.o has `.ctors`,
/// `.ctors.65000`, `.dtors`, `.dtors.9` entries pointing at k1..k4 ->
/// GNU ld: no k1..k4 (and no .ctors/.dtors sections); bald keeps them.
/// Offender: `crates/bald-section-class/src/lib.rs` `is_pinned` /
/// `is_pinned_for` (the `.ctors`/`.dtors` arms take no account of `-r`).
#[test]
fn gnu_partial_gc_collects_unreferenced_ctors_and_dtors() {
    let case = Case::new();
    let mut source = String::from(".globl _start\n_start: ret\n");
    for (i, name) in [".ctors", ".ctors.65000", ".dtors", ".dtors.9"].iter().enumerate() {
        source.push_str(&format!(
            ".section .text.k{i},\"ax\"\n.globl k{i}\nk{i}: ret\n.section {name},\"aw\"\n.quad k{i}\n"
        ));
    }
    // `.jcr` stays: the relocatable script KEEPs it.
    source.push_str(".section .text.kj,\"ax\"\n.globl kj\nkj: ret\n.section .jcr,\"aw\"\n.quad kj\n");
    case.assemble("c", &source);
    case.link("ld", &["-r", "-e", "_start", "--gc-sections", "c.o"]);
    let out = Command::new("nm").arg("out").current_dir(&case.dir).output().unwrap();
    let symbols = String::from_utf8(out.stdout).unwrap();
    let kept: Vec<&str> = symbols
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter(|name| name.starts_with('k'))
        .collect();
    assert_eq!(kept, ["kj"], "GNU ld -r --gc-sections keeps only kj:\n{symbols}");
}

/// Severity: wrong-output (low).
/// Rule: `__start_SEC`/`__stop_SEC` are linker-defined only in a final
/// link; in `-r` they stay undefined, so a reference to one is not an edge
/// to `SEC` and `--gc-sections` collects an otherwise unreferenced `SEC`.
/// GNU ld 2.42 and ld.lld 23 both drop `foo` (and its symbol `kf`) from
/// `ld -r -e _start --gc-sections` when `_start` only takes `__start_foo`.
/// bald's GNU personality keeps `foo` (its ld.lld personality drops it).
/// Repro: `_start: lea __start_foo(%rip),%rax` plus `.section foo,"aw"`
/// `kf: .quad 1` -> `nm` of the partial: GNU ld/LLD no `kf`; bald `kf`.
/// Offender: the GNU start/stop GC edges (`crates/bald-gc-start-stop`,
/// `StartStop`), which treat the undefined markers of a partial link as
/// the linker's own.
#[test]
fn gnu_partial_gc_does_not_keep_start_stop_sections() {
    let case = Case::new();
    case.assemble(
        "ss",
        ".globl _start\n_start: lea __start_foo(%rip),%rax\n ret\n.section foo,\"aw\"\n.globl kf\nkf: .quad 1\n",
    );
    for linker in ["ld", "ld.lld"] {
        case.link(linker, &["-r", "-e", "_start", "--gc-sections", "ss.o"]);
        let out = Command::new("nm").arg("out").current_dir(&case.dir).output().unwrap();
        let symbols = String::from_utf8(out.stdout).unwrap();
        assert!(!symbols.lines().any(|line| line.ends_with(" kf")), "{linker}: `foo` must be collected:\n{symbols}");
    }
}

/// Severity: crash.
/// Rule: as for `gnu_partial_link_survives_a_mid_section_eh_frame_terminator`,
/// GNU ld 2.42 and ld.lld 23 link `-r --gc-sections -e main` of an object
/// whose `.eh_frame` has a zero terminator mid-section. bald's GNU
/// personality panics "invalid relaxation deletion ranges": the GC pass has
/// already recorded deletions for the dead functions' FDEs, and
/// `partial_deletions` appends the range from the terminator to the end of
/// the section on top of them, so the ranges overlap.
/// Repro: `MID_TERMINATOR` with each function in its own section; `ld -r
/// --gc-sections -e main et.o`.
/// Offender: `crates/bald-eh-frame-policy/src/lib.rs` `partial_deletions`
/// (pushes `(terminator, rest)` without merging it with the existing
/// ranges), panicking in `crates/bald-layout-placement/src/lib.rs`
/// `SectionDels::with_rebase`.
#[test]
fn gnu_partial_gc_survives_a_mid_section_eh_frame_terminator() {
    let case = Case::new();
    let source = MID_TERMINATOR.replace(
        "main: ret\nf1: ret\nf2: ret\nf3: ret\nf4: ret\n",
        "main: ret\n.section .text.f1,\"ax\"\nf1: ret\n.section .text.f2,\"ax\"\nf2: ret\n\
         .section .text.f3,\"ax\"\nf3: ret\n.section .text.f4,\"ax\"\nf4: ret\n",
    );
    assert_ne!(source, MID_TERMINATOR);
    case.assemble("et", &source);
    for linker in ["ld", "ld.lld"] {
        let out = case.run(linker, &["-r", "--gc-sections", "-e", "main", "et.o"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{linker} -r --gc-sections panicked:\n{stderr}");
        assert!(out.status.success(), "{linker} -r --gc-sections: {:?}\n{stderr}", out.status);
    }
}
