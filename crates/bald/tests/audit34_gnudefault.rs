#![cfg(target_os = "linux")]
//! Round-34 GNUDEFAULT audit: bald's emulation of GNU ld's built-in
//! default linker scripts (no `-T`), checked against GNU ld 2.44 (Ubuntu
//! `binutils-*-linux-gnu` 2.44-3ubuntu1.3) for the same inputs. Expected
//! values are GNU ld's.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

/// One `readelf -SW` row.
#[derive(Debug, Clone)]
struct Section {
    name: String,
    addr: u64,
    offset: u64,
    size: u64,
    flags: String,
    align: u64,
}

/// One `readelf -lW` program header.
#[derive(Debug, Clone)]
struct Phdr {
    kind: String,
    offset: u64,
    vaddr: u64,
    memsz: u64,
}

fn hex(field: &str) -> u64 {
    u64::from_str_radix(field.trim_start_matches("0x"), 16).unwrap()
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.dir.join(format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald run as GNU `ld`.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(self.dir.join("ld")).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn ld(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(out.status.success(), "ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn sections(&self, image: &str) -> Vec<Section> {
        self.tool("readelf", &["-SW", image])
            .lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let (index, rest) = rest.split_once(']')?;
                index.trim().parse::<u32>().ok()?;
                let f: Vec<&str> = rest.split_whitespace().collect();
                // Name Type Address Off Size ES [Flg] Lk Inf Al
                if f.len() < 9 {
                    return None;
                }
                let flags = if f.len() >= 10 { f[6].to_string() } else { String::new() };
                Some(Section {
                    name: f[0].to_string(),
                    addr: hex(f[2]),
                    offset: hex(f[3]),
                    size: hex(f[4]),
                    flags,
                    align: f[f.len() - 1].parse().unwrap(),
                })
            })
            .collect()
    }

    fn section(&self, image: &str, name: &str) -> Section {
        let all = self.sections(image);
        all.iter().find(|s| s.name == name).cloned().unwrap_or_else(|| panic!("no {name} in {all:#?}"))
    }

    fn phdrs(&self, image: &str) -> Vec<Phdr> {
        self.tool("readelf", &["-lW", image])
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() >= 7 && f[1].starts_with("0x") && f[0].chars().all(|c| c.is_ascii_uppercase() || c == '_'))
                    .then(|| Phdr { kind: f[0].to_string(), offset: hex(f[1]), vaddr: hex(f[2]), memsz: hex(f[5]) })
            })
            .collect()
    }

    fn symbol(&self, image: &str, name: &str) -> Option<u64> {
        self.tool("nm", &[image]).lines().find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| hex(f[0]))
        })
    }
}

/// Severity: wrong-output (low).
///
/// GNU ld's `-N` (`--omagic`) clears `config.text_read_only`, and
/// `lang_process` then drops SEC_READONLY from the output section named
/// `.text`, so its header carries SHF_WRITE (`WAX`); `.init`/`.fini` stay
/// `AX`. This holds for every ELF emulation (checked on x86-64, i386,
/// AArch64, RISC-V, ARM, ppc32/64, s390x, SPARC, m68k, SH-4, LoongArch).
///
/// Repro: `ld -N a.o` with a `.text` input. bald keeps `.text` `AX`
/// (the built-in layout never adds SHF_WRITE for `-N`; only the segment
/// flags become RWX, in `bald-layout-script-segments`).
#[test]
fn omagic_makes_the_text_section_writable() {
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "a", ".text\n.globl _start\n_start: nop\n.data\n.long 1\n");
    case.ld(&["-N", &obj, "-o", "out"]);
    let text = case.section("out", ".text");
    assert!(text.flags.contains('W'), "GNU ld -N gives .text WAX: {text:?}");
}

/// Severity: wrong-output (low).
///
/// GNU ld (and LLD) align `.got` to the target's word: 4 on i386, ARM,
/// RISC-V 32, ppc32, m68k and SH-4. bald gives every `.got` an
/// `sh_addralign` of 8 (`configure_got_section` in
/// `crates/bald-layout-dyn-got/src/lib.rs`: `let payload_alignment = 8;`),
/// padding the section start on 32-bit targets.
///
/// Repro: i386 `-shared` object loading `x@GOT(%ebx)`.
#[test]
fn got_alignment_is_the_word_size_on_32_bit_targets() {
    let case = Case::new();
    let obj = case.asm(
        "i386-linux-gnu",
        "a",
        ".text\n.globl f\nf: movl x@GOT(%ebx), %eax\n ret\n.data\n.globl x\nx: .long 1\n",
    );
    case.ld(&["-m", "elf_i386", "-shared", &obj, "-o", "out"]);
    assert_eq!(case.section("out", ".got").align, 4);
}

/// Severity: wrong-decision (a link GNU ld accepts fails).
///
/// GNU ld's ppc32 backend (`ppc_elf_set_sdata_syms`) defines
/// `_SDA2_BASE_` at `.sdata2` + 0x8000 (as `_SDA_BASE_` at `.sdata` +
/// 0x8000) for elf32ppclinux too. bald defines `_SDA_BASE_` but not
/// `_SDA2_BASE_`, so a reference is an "undefined symbol" error.
///
/// Repro: `.sdata2` input plus `.long _SDA2_BASE_`, `ld -m elf32ppclinux`.
#[test]
fn ppc32_defines_sda2_base_at_sdata2_plus_0x8000() {
    let case = Case::new();
    let obj = case.asm(
        "powerpc-linux-gnu",
        "a",
        ".section .sdata2,\"a\",@progbits\n.long 4\n.text\n.globl _start\n_start: nop\n.data\n.long _SDA2_BASE_\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let sdata2 = case.section("out", ".sdata2");
    assert_eq!(case.symbol("out", "_SDA2_BASE_"), Some(sdata2.addr + 0x8000));
}

/// Severity: wrong-output (low).
///
/// GNU ld's default script places `.rodata` first in the read-only data,
/// then `.rodata1`, `.sdata2`, `.sbss2`, `.ARM.extab`, `.ARM.exidx`, ...;
/// a read-only orphan goes right after `.rodata` (`ldelf_place_orphan`'s
/// `.rodata` anchor), so for inputs `.foo`, `.rodata1`, `.rodata` (in that
/// order) GNU ld lays out `.rodata .foo .rodata1`. bald gives `.rodata`,
/// `.rodata1`, `.sdata2`, ARM's unwind tables and read-only orphans one
/// rank (27, `section_rank` in `crates/bald-layout-script-order/src/rank.rs`;
/// `key` in `crates/bald-layout-builtin-order` breaks the tie by input
/// order), so it lays out `.foo .rodata1 .rodata`. The TLS bucket has
/// the same tie: a TLS orphan read before `.tdata` lands ahead of it
/// (GNU: after `.tdata`). Same on ppc32
/// (`.sdata2` ahead of `.rodata`) and ARM (`.ARM.extab .ARM.exidx`
/// ahead of `.rodata`) whenever those inputs come first.
#[test]
fn rodata_precedes_rodata1_and_read_only_orphans() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n\
         .section .foo,\"a\",@progbits\n.byte 1\n\
         .section .rodata1,\"a\",@progbits\n.byte 2\n\
         .section .rodata,\"a\",@progbits\n.byte 3\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let rodata = case.section("out", ".rodata").addr;
    let foo = case.section("out", ".foo").addr;
    let rodata1 = case.section("out", ".rodata1").addr;
    assert!(rodata < foo && foo < rodata1, ".rodata {rodata:#x} .foo {foo:#x} .rodata1 {rodata1:#x}");
}

fn copy_case() -> Case {
    let case = Case::new();
    let lib = case.asm(
        "x86_64-linux-gnu",
        "lib",
        ".data\n.globl v\n.type v,@object\n.size v,4\nv: .long 1\n\
         .section .rodata,\"a\",@progbits\n.globl rv\n.type rv,@object\n.size rv,8\n.p2align 3\nrv: .quad 7\n",
    );
    case.ld(&["-shared", "-soname", "libt.so", &lib, "-o", "libt.so"]);
    let exe = case.asm(
        "x86_64-linux-gnu",
        "exe",
        ".text\n.globl _start\n_start: movl v(%rip), %eax\n movl rv(%rip), %eax\n\
         .bss\n.zero 32\n.section .data.rel.ro,\"aw\",@progbits\n.p2align 3\n.quad 0, 0\n",
    );
    case.ld(&[&exe, "libt.so", "-o", "out"]);
    case
}

/// Severity: wrong-output (low).
///
/// GNU ld's script starts `.bss` with `*(.dynbss)`, so the storage of
/// COPY-relocated variables comes before the inputs' `.bss`
/// (`v` at `.bss`+0 below). bald appends the COPY slots after the input
/// `.bss` (`v` at `.bss`+0x20): `allocate` in
/// `crates/bald-layout-dyn-copies/src/lib.rs`.
#[test]
fn copy_relocated_storage_leads_bss() {
    let case = copy_case();
    assert_eq!(case.symbol("out", "v"), Some(case.section("out", ".bss").addr));
}

/// Severity: wrong-output (low).
///
/// The read-only half of the same rule: GNU ld's `-z relro` COPY storage
/// for a read-only object is its `.data.rel.ro` input section from the
/// linker's own bfd, which `*(.data.rel.ro ...)` takes after the program's
/// inputs (`rv` at `.data.rel.ro`+0x10 below). bald puts the slot first
/// (`.data.rel.ro`+0): `allocate` in `crates/bald-layout-dyn-copies`.
#[test]
fn read_only_copy_storage_follows_data_rel_ro_inputs() {
    let case = copy_case();
    assert_eq!(case.symbol("out", "rv"), Some(case.section("out", ".data.rel.ro").addr + 0x10));
}

/// Severity: wrong-output (low).
///
/// For a TLS template of only `.tbss`, GNU ld (and LLD) set PT_TLS's
/// `p_offset` to the section's file offset (0x2000 below). bald writes 0,
/// in both personalities, although the section header says 0x2000.
#[test]
fn tbss_only_pt_tls_has_the_section_file_offset() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.section .tbss,\"awT\",@nobits\n.zero 4\n.data\n.long 1\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let tbss = case.section("out", ".tbss");
    let tls = case.phdrs("out").into_iter().find(|p| p.kind == "TLS").expect("PT_TLS");
    assert_eq!((tls.offset, tls.vaddr, tls.memsz), (tbss.offset, tbss.addr, 4));
}

/// Severity: wrong-output (low).
///
/// GNU ld's `_bfd_elf_map_sections_to_segments` starts a new PT_LOAD when
/// a section begins at least a page past where the previous one ends
/// (here `.data`, `.p2align 16`, after a RELRO `.init_array`), so the
/// gap costs no file space. bald keeps one RW LOAD and pads the file by
/// ~56 KiB to reach the over-aligned section.
#[test]
fn page_gap_before_an_over_aligned_section_starts_a_new_load() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.section .init_array,\"aw\",@init_array\n.quad 0\n\
         .section .data.big,\"aw\",@progbits\n.p2align 16\n.long 1\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let data = case.section("out", ".data");
    let loads: Vec<Phdr> = case.phdrs("out").into_iter().filter(|p| p.kind == "LOAD").collect();
    assert!(loads.iter().any(|p| p.vaddr == data.addr), "no LOAD starts at .data {:#x}: {loads:#?}", data.addr);
    // Header growth must also move code when it immediately follows the table.
    case.ld(&[&obj, "-z", "noseparate-code", "-o", "compact"]);
    let headers = case.phdrs("compact");
    let text = case.section("compact", ".text");
    let data = case.section("compact", ".data");
    assert_eq!(text.offset, 64 + headers.len() as u64 * 56);
    assert!(headers.iter().any(|p| p.kind == "LOAD" && p.vaddr == data.addr));
}

/// Severity: wrong-decision (a link GNU ld accepts fails).
///
/// GNU ld's elf64ppc script keeps `.tocbss` (`ALIGN(8)`) with the TOC,
/// after `.sdata` and before `.sbss`, `.data` and `.bss`, so `@toc`
/// references to it stay within r2 ± 32 KiB. bald ranks `.tocbss` as
/// ordinary NOBITS data and, when `.bss` comes first in the input, places
/// it after `.bss`; with a 64 KiB `.bss` the `R_PPC64_TOC16_DS` is then
/// reported out of range. Rank: `section_rank`/`small_rank`
/// (`crates/bald-layout-script-order/src/rank.rs`,
/// `crates/bald-layout-default-names/src/lib.rs`).
#[test]
fn ppc64_tocbss_stays_ahead_of_bss_within_toc_reach() {
    let case = Case::new();
    let obj = case.asm(
        "powerpc64le-linux-gnu",
        "a",
        ".abiversion 2\n.bss\n.zero 0x10000\n.text\n.globl _start\n_start:\n\
         0: addis 2,12,.TOC.-0b@ha\n addi 2,2,.TOC.-0b@l\n ld 3,tb@toc(2)\n blr\n\
         .section .tocbss,\"aw\",@nobits\n.p2align 3\ntb: .zero 8\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let got = case.section("out", ".got");
    assert_eq!(got.align, 256, "GNU elf64ppc aligns the TOC anchor to 256 bytes");
    assert_eq!(got.offset % got.align, 0, "GOT file offset must honor its alignment");
    assert!(case.section("out", ".tocbss").addr < case.section("out", ".bss").addr);
}

/// Severity: wrong-output (hardening).
///
/// GNU ld's elf64ppc script puts ELFv1 function descriptors (`.opd`,
/// `ALIGN(8)`) and `.toc1` in the RELRO region ahead of `.got`, so the
/// descriptors are read-only once relocated (elf32ppclinux likewise
/// names `.got1` ahead of `.got2` in RELRO; bald puts it after `.data`). bald ranks `.opd` and `.toc1`
/// as ordinary writable data: they land after `.data`, outside
/// PT_GNU_RELRO (and `.toc1` gets alignment 1).
#[test]
fn ppc64_elfv1_opd_is_relro_ahead_of_the_got() {
    let case = Case::new();
    let obj = case.asm(
        "powerpc64-linux-gnu",
        "a",
        ".abiversion 1\n.section .opd,\"aw\",@progbits\n.p2align 3\n.globl _start\n\
         _start: .quad .L_start, .TOC.@tocbase, 0\n.text\n.L_start:\n ld 3,tv@toc(2)\n blr\n\
         .section .toc,\"aw\",@progbits\ntv: .quad x\n.data\n.globl x\nx: .long 3\n",
    );
    case.ld(&["-m", "elf64ppc", &obj, "-o", "out"]);
    let opd = case.section("out", ".opd");
    let got = case.section("out", ".got");
    let relro = case.phdrs("out").into_iter().find(|p| p.kind == "GNU_RELRO").expect("PT_GNU_RELRO");
    assert!(opd.addr < got.addr, ".opd {:#x} after .got {:#x}", opd.addr, got.addr);
    assert!(
        relro.vaddr <= opd.addr && opd.addr + opd.size <= relro.vaddr + relro.memsz,
        ".opd {opd:?} outside {relro:?}"
    );
}

/// Severity: wrong-output (low).
///
/// GNU ld's `.plt` has `sh_addralign` 4 on ARM, s390x, m68k and SH-4.
/// bald gives every target's `.plt` 16 (`let payload_alignment = 16;` in
/// `crates/bald-layout-dyn-plt/src/lib.rs`), LLD's value, in the GNU
/// personality too.
///
/// Repro: `bl f` to a shared library's `f`, `ld -m armelf_linux_eabi`.
#[test]
fn arm_plt_is_word_aligned() {
    let case = Case::new();
    let lib = case.asm("armv7-linux-gnueabihf", "lib", ".text\n.globl f\n.type f,%function\nf: bx lr\n");
    case.ld(&["-shared", "-soname", "libt.so", &lib, "-o", "libt.so"]);
    let exe = case.asm("armv7-linux-gnueabihf", "exe", ".text\n.globl _start\n_start: bl f\n");
    case.ld(&[&exe, "libt.so", "-o", "out"]);
    assert_eq!(case.section("out", ".plt").align, 4);
}

/// Severity: wrong-output (low).
///
/// GNU ld's RISC-V backend makes `.got.plt` only for PLT entries. bald
/// adds an empty-PLT `.got.plt` (two reserved words) to every RISC-V PIE
/// and shared library, even with no PLT.
#[test]
fn riscv_pie_without_plt_has_no_got_plt() {
    let case = Case::new();
    let obj = case.asm("riscv64-linux-gnu", "a", ".text\n.globl _start\n_start: nop\n.data\n.globl d\nd: .quad d\n");
    case.ld(&["-pie", &obj, "-o", "out"]);
    let names: Vec<String> = case.sections("out").into_iter().map(|s| s.name).collect();
    assert!(!names.iter().any(|n| n == ".got.plt"), "{names:?}");
}

/// Severity: wrong-output (low).
///
/// On targets whose GNU script names `.sdata` after `.data`/`.data1`
/// (elf32ppclinux, elf64loongarch, shlelf_linux), a writable orphan goes
/// after `.data` (`ldelf_place_orphan`'s `.data` anchor) and so before
/// `.sdata`: inputs `.sdata`, `.wfoo`, `.data` give `.data .wfoo .sdata`.
/// bald's `small_rank` (`crates/bald-layout-default-names/src/lib.rs`)
/// gives `.sdata` the rank of an ordinary writable orphan on these
/// targets, so input order decides: `.data .sdata .wfoo`.
#[test]
fn writable_orphan_goes_between_data_and_sdata() {
    let case = Case::new();
    let obj = case.asm(
        "powerpc-linux-gnu",
        "a",
        ".section .sdata,\"aw\",@progbits\n.byte 2\n.section .wfoo,\"aw\",@progbits\n.byte 9\n\
         .text\n.globl _start\n_start: nop\n.data\n.byte 4\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let wfoo = case.section("out", ".wfoo").addr;
    let sdata = case.section("out", ".sdata").addr;
    assert!(wfoo < sdata, ".wfoo {wfoo:#x} .sdata {sdata:#x}");
}

/// Severity: wrong-output (low).
///
/// `ldelf_place_orphan` sends every orphan without SEC_LOAD (any
/// SHT_NOBITS section, writable or not) to the `.bss` anchor, so a
/// read-only NOBITS orphan `.rbss` lands after `.bss` in the RW segment.
/// bald places it with the read-only data, ahead of `.data`/`.bss`.
#[test]
fn read_only_nobits_orphan_follows_bss() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".section .rbss,\"a\",@nobits\n.zero 16\n.text\n.globl _start\n_start: nop\n\
         .data\n.byte 2\n.bss\n.zero 4\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let rbss = case.section("out", ".rbss").addr;
    let bss = case.section("out", ".bss").addr;
    assert!(rbss > bss, ".rbss {rbss:#x} .bss {bss:#x}");
}

/// Severity: wrong-output (low).
///
/// GNU ld's script lists `.preinit_array`, `.init_array`, `.fini_array`,
/// then `.ctors`, `.dtors`, `.jcr`. The `.ctors`/`.dtors` that stay
/// output sections (crtbegin/crtend's, which `EXCLUDE_FILE` keeps out of
/// the arrays) therefore follow `.fini_array`. bald ranks `.fini_array`,
/// `.ctors`, `.dtors` and `.jcr` equally (33, `section_rank` in
/// `crates/bald-layout-script-order/src/rank.rs`), so with crtbegin.o
/// first it lays out `.init_array .ctors .dtors .fini_array`.
#[test]
fn crtbegin_ctors_and_dtors_follow_fini_array() {
    let case = Case::new();
    let begin = case.asm(
        "x86_64-linux-gnu",
        "crtbegin",
        ".section .ctors,\"aw\",@progbits\n.quad -1\n.section .dtors,\"aw\",@progbits\n.quad -1\n",
    );
    let main = case.asm(
        "x86_64-linux-gnu",
        "m",
        ".text\n.globl _start\n_start: nop\n.section .init_array,\"aw\",@init_array\n.quad 1\n\
         .section .fini_array,\"aw\",@fini_array\n.quad 2\n",
    );
    case.ld(&[&begin, &main, "-o", "out"]);
    let fini = case.section("out", ".fini_array").addr;
    let ctors = case.section("out", ".ctors").addr;
    let dtors = case.section("out", ".dtors").addr;
    assert!(fini < ctors && ctors < dtors, ".fini_array {fini:#x} .ctors {ctors:#x} .dtors {dtors:#x}");
}

/// Severity: wrong-output (low).
///
/// With no `.preinit_array`/`.init_array`/`.fini_array`/`.tdata` input,
/// GNU ld still evaluates `__init_array_start = .` (and the other bounds)
/// where those statements stand: at the `DATA_SEGMENT_ALIGN` result,
/// before the next section's own alignment (AArch64 below: `.rodata` ends
/// at 0x4000b5, so 0x4100b5, while the 16-aligned `.data` starts at
/// 0x4100c0). bald's `array_fallback` (`init_array_bounds` in
/// `crates/bald-layout-assign-values/src/lib.rs`) gives the next
/// section's start instead. Same layout, different symbol values.
#[test]
fn empty_init_array_bounds_sit_at_the_data_segment_dot() {
    let case = Case::new();
    let obj = case.asm(
        "aarch64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.section .rodata,\"a\",@progbits\n.byte 1\n\
         .data\n.p2align 4\n.quad __init_array_start, __init_array_end\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let rodata = case.section("out", ".rodata");
    let dot = rodata.addr + rodata.size + 0x10000;
    assert!(case.section("out", ".data").addr > dot, "layout changed");
    assert_eq!(case.symbol("out", "__init_array_start"), Some(dot));
    assert_eq!(case.symbol("out", "__init_array_end"), Some(dot));
}

/// Severity: wrong-output (low).
///
/// GNU ld's ARM script defines `__exidx_start`/`__exidx_end` inside the
/// `.ARM.exidx` statement, so without unwind tables both are the address
/// where it would stand (here right after `.rodata`), relative to the
/// image. bald's `bounds` (`crates/bald-layout-assign-values/src/lib.rs`)
/// returns absolute 0 for a missing section; the same holds for
/// `__rel[a]_iplt_start`/`_end` without IRELATIVE records.
#[test]
fn arm_exidx_bounds_without_unwind_tables_are_not_zero() {
    let case = Case::new();
    let obj = case.asm(
        "armv7-linux-gnueabihf",
        "a",
        ".text\n.globl _start\n_start: bx lr\n.section .rodata,\"a\",%progbits\n.byte 1\n\
         .data\n.long __exidx_start, __exidx_end\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let rodata = case.section("out", ".rodata");
    assert_eq!(case.symbol("out", "__exidx_start"), Some(rodata.addr + rodata.size));
    assert_eq!(case.symbol("out", "__exidx_end"), Some(rodata.addr + rodata.size));
}

/// Severity: wrong-output (low).
///
/// In GNU ld a `.tbss` output section takes no space, but its start is
/// still aligned and the location counter keeps that aligned start, so the
/// next section begins at `.tbss`'s address (`.tdata` 1 byte at 0x402000,
/// `.tbss` aligned 64 at 0x402040, then `.data` at 0x402040 with
/// `-z norelro`). bald continues from the end of `.tdata` (`.data` at
/// 0x402001), dropping the alignment padding from the location counter.
#[test]
fn section_after_tbss_starts_at_the_aligned_tbss_address() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: nop\n.section .tdata,\"awT\",@progbits\n.byte 1\n\
         .section .tbss,\"awT\",@nobits\n.p2align 6\n.zero 4\n.data\n.byte 8\n",
    );
    case.ld(&["-z", "norelro", &obj, "-o", "out"]);
    assert_eq!(case.section("out", ".data").addr, case.section("out", ".tbss").addr);
}

/// Severity: wrong-output (low).
///
/// A writable and executable orphan (`"awx"`) is placed by GNU ld after
/// `.data` (the `.data` anchor) and mapped into the one RW segment, whose
/// flags become RWX: `LOAD .data .wxfoo .bss`. bald gives the section a
/// PT_LOAD of its own and then starts yet another for `.bss`, three RW
/// LOADs instead of one.
#[test]
fn writable_code_orphan_shares_the_data_segment() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".section .wxfoo,\"awx\",@progbits\nnop\n.text\n.globl _start\n_start: nop\n\
         .data\n.byte 5\n.bss\n.zero 6\n",
    );
    case.ld(&[&obj, "-o", "out"]);
    let writable: Vec<Phdr> = case
        .phdrs("out")
        .into_iter()
        .filter(|p| p.kind == "LOAD" && p.vaddr >= case.section("out", ".data").addr)
        .collect();
    assert_eq!(writable.len(), 1, "{writable:#?}");
}

/// Severity: wrong-output (low).
///
/// In a shared library GNU ld anchors an orphan note at `.rodata` and,
/// as for every orphan, appends it after the orphans already placed
/// there: inputs `.strs` (orphan), `.mynote`, `.rodata` give
/// `.rodata .strs .mynote`. bald's `position` for `Place::AfterRodata`
/// (`crates/bald-layout-gnu-notes/src/lib.rs`) inserts the note directly
/// after `.rodata`: `.rodata .mynote .strs`.
#[test]
fn shared_orphan_note_follows_earlier_rodata_orphans() {
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".section .strs,\"aMS\",@progbits,1\n.asciz \"hi\"\n.section .mynote,\"a\",@note\n.long 0,0,0\n\
         .text\n.globl f\nf: ret\n.section .rodata,\"a\",@progbits\n.byte 4\n",
    );
    case.ld(&["-shared", &obj, "-o", "out"]);
    let strs = case.section("out", ".strs").addr;
    let note = case.section("out", ".mynote").addr;
    assert!(strs < note, ".strs {strs:#x} .mynote {note:#x}");
}

/// Severity: wrong-output (low).
///
/// GNU ld picks its default script by testing `-N` (`.xbn`) and `-n`
/// (`.xn`) before `-pie`/`-shared` (`gld${EMULATION}_get_script` in
/// `ld/emultempl/elf.em`), so `-n -shared` (or `-N -shared`) lays the
/// library out with the executable script: `SEGMENT_START("text-segment",
/// 0x400000)`, so the image starts at 0x4000b0 on x86-64. bald keeps the
/// shared-library base 0.
#[test]
fn nmagic_shared_library_uses_the_executable_text_segment_start() {
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "a", ".text\n.globl f\nf: ret\n.data\n.long 1\n");
    for magic in ["-n", "-N"] {
        case.ld(&[magic, "-shared", &obj, "-o", "out"]);
        let first = case.phdrs("out").into_iter().find(|p| p.kind == "LOAD").expect("PT_LOAD");
        assert!(first.vaddr >= 0x40_0000, "{magic}: {first:?}");
    }
    case.ld(&["-shared", &obj, "-o", "out"]);
    let first = case.phdrs("out").into_iter().find(|p| p.kind == "LOAD").expect("PT_LOAD");
    assert_eq!(first.vaddr, 0, "ordinary shared libraries keep their zero base");
}

#[test]
fn harness_sanity() {
    let case = Case::new();
    let obj = case.asm("x86_64-linux-gnu", "a", ".text\n.globl _start\n_start: nop\n");
    case.ld(&[&obj, "-o", "out"]);
    assert!(Path::new(&case.dir.join("out")).exists());
}
