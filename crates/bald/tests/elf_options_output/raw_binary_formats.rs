#![cfg(target_os = "linux")]
//! Round-34 audit (RAWFMT): raw `binary`/`ihex`/`srec` output, `-b binary`
//! inputs and embedded-style (`-N`, script-placed) links, checked against
//! GNU ld 2.42/2.44 and ld.lld 23 (expected values are theirs).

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

    fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.dir.join(name), bytes).unwrap();
    }

    fn assemble(&self, name: &str, source: &str) {
        self.write(&format!("{name}.s"), source.as_bytes());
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

    fn link(&self, linker: &str, args: &[&str]) -> String {
        let out = self.run(linker, args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{linker} {args:?}: {stderr}");
        stderr
    }

    fn out(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("out")).unwrap()
    }

    /// `sh_addr` of the section `name` in `out`, from `readelf -SW`.
    fn addr(&self, name: &str) -> u64 {
        let out = Command::new("readelf").args(["-SW", "out"]).current_dir(&self.dir).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let row = text
            .lines()
            .find(|line| line.split_whitespace().any(|field| field == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = row.split_whitespace().skip_while(|field| *field != name).collect();
        u64::from_str_radix(fields[2], 16).unwrap()
    }
}

/// Severity: wrong-output (high for raw images: the image no longer starts
/// with the code).
/// Rule: GNU ld's `-N` script (`elf_x86_64.xbn`, every ELF emulation) keeps
/// the ordinary section order — `.text`, then `.rodata`, then `.data` — and
/// only makes `.text` writable (WAX). GNU ld 2.42/2.44 `ld -N t.o` gives
/// `.text` 0x400078, `.data` 0x40007c, and `ld -N --oformat binary t.o`
/// writes `90 01 00 00 00` (code first), the boot-sector idiom.
/// bald sorts the now-writable `.text` with the data: `.data` 0x400078,
/// `.text` 0x40007c, raw image `01 00 00 00 90` (same on AArch64; with
/// `-N -Ttext=0x7c00` `.rodata`/`.data` stay at 0x4000b0 below the code).
/// Regression from the A34-GNUDEFAULT-01 repair (3d692d441e), which sets
/// SHF_WRITE on `.text` before the sections are ordered.
/// Offender: crates/bald-layout-assign-sections/src/lib.rs `prepare` (the
/// OMagic `output.flags |= SHF_WRITE` runs before `order_sections`).
#[test]
fn omagic_keeps_text_ahead_of_data() {
    let case = Case::new();
    case.assemble("t", ".text\n.globl _start\n_start: nop\n.data\n.long 1\n");
    case.link("ld", &["-N", "t.o"]);
    assert!(case.addr(".text") < case.addr(".data"), "GNU ld -N: .text 0x400078, .data 0x40007c");
    case.link("ld", &["-N", "--oformat", "binary", "t.o"]);
    assert_eq!(case.out(), [0x90, 1, 0, 0, 0], "GNU ld -N --oformat binary: code first");
}

/// Severity: wrong-output (spurious diagnostic, low).
/// Rule: GNU ld's "has a LOAD segment with RWX permissions" warning is about
/// ELF program headers; a raw `binary`/`ihex`/`srec` image has none, so
/// GNU ld 2.42/2.44 and ld.lld 23 print nothing for
/// `ld -N --oformat binary t.o` (they do warn for the ELF output).
/// bald warns "out: LOAD segment at 0x400000 has RWX permissions" for the
/// raw image.
/// Offender: the RWX-segment warning in the ELF writer runs on the staged
/// ELF image before it is converted to the raw format.
#[test]
fn raw_output_does_not_warn_about_rwx_segments() {
    let case = Case::new();
    case.assemble("t", ".text\n.globl _start\n_start: nop\n.data\n.long 1\n");
    for format in ["binary", "ihex", "srec"] {
        let stderr = case.link("ld", &["-N", "--oformat", format, "t.o"]);
        assert!(!stderr.contains("RWX"), "--oformat {format}: {stderr}");
    }
}

/// Severity: wrong-output (low).
/// Rule: GNU ld's default script assigns the location counter in its
/// alignment statements whether or not `.text` has inputs: on x86-64
/// (`-z separate-code`) the `ALIGN(CONSTANT (MAXPAGESIZE))` before the
/// code and after it put the first data at 0x401000; on AArch64/RISC-V
/// `DATA_SEGMENT_ALIGN` moves it to the next max page (0x410078 /
/// 0x11078). GNU ld 2.42 `ld -b binary blob` (no ELF objects, so no
/// `.text` input section at all) gives `.data` 0x401000;
/// `aarch64-linux-gnu-ld -b binary blob` 0x410078. The same holds for any
/// object without a `.text` section (`objcopy -R .text`).
/// bald puts `.data` right after the headers (0x400078 on both, in the
/// header page), although with an empty `.text` input section present it
/// matches GNU.
/// Offender: built-in layout (bald-layout-builtin-segments): the first
/// segment is never page-separated when no code segment exists.
#[test]
fn link_without_text_section_aligns_the_first_data_like_gnu() {
    let case = Case::new();
    case.write("blob", b"AB");
    case.link("ld", &["-m", "elf_x86_64", "-b", "binary", "blob"]);
    assert_eq!(case.addr(".data"), 0x401000, "GNU ld 2.42 x86-64");
    case.link("ld", &["-m", "aarch64linux", "-b", "binary", "blob"]);
    assert_eq!(case.addr(".data"), 0x410078, "GNU ld 2.42 aarch64");
}

/// Severity: accepts-invalid (low).
/// Rule: ld.lld infers the target from the first ELF input; a `-b binary`
/// file has no machine, so with only binary inputs and no `-m` LLD 23
/// stops: "target emulation unknown: -m or at least one .o file required"
/// (exit 1). Repro: `ld.lld -b binary blob` (also with `-r`).
/// bald, run as ld.lld, links an x86-64 executable.
/// Offender: ld.lld-mode target selection (no check that some input or
/// `-m` determined the machine).
#[test]
fn lld_binary_only_inputs_need_an_emulation() {
    let case = Case::new();
    case.write("blob", b"AB");
    for args in [&["-b", "binary", "blob"][..], &["-r", "-b", "binary", "blob"]] {
        let out = case.run("ld.lld", args);
        assert_eq!(out.status.code(), Some(1), "ld.lld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// Severity: wrong-output.
/// Rule: in GNU ld an output-section description whose inputs are all
/// empty is removed, but its address expression is still evaluated and
/// sets `.` — exactly as when no input matches at all (which bald gets
/// right). GNU ld 2.42 with `.s0 0x5000 : { *(.s0) } .s1 . + 0x30 : {...}`
/// and an object holding an empty `.s0` gives `.s1` 0x5030 (`.s1
/// ALIGN(16)` 0x5000; ld.lld 23 keeps `.s0` and agrees).
/// bald ignores the removed section's address: `.s1` 0x1031 (0x1010),
/// following `.text`. Raw images and their symbols move accordingly.
/// Offender: GNU-mode script walk for a description emptied of zero-size
/// inputs (bald-layout-script-*: the removed description does not set `.`).
#[test]
fn removed_description_with_empty_inputs_still_sets_dot() {
    let case = Case::new();
    case.assemble("e", ".globl _start\n_start: nop\n.section .s0,\"a\"\n.section .s1,\"aw\"\n.long 7\n");
    case.write("a.ld", b"SECTIONS { .text 0x1000 : { *(.text) } .s0 0x5000 : { *(.s0) } .s1 . + 0x30 : { *(.s1) } }");
    case.write("b.ld", b"SECTIONS { .text 0x1000 : { *(.text) } .s0 0x5000 : { *(.s0) } .s1 ALIGN(16) : { *(.s1) } }");
    case.link("ld", &["-T", "a.ld", "e.o"]);
    assert_eq!(case.addr(".s1"), 0x5030, "GNU ld 2.42");
    case.link("ld", &["-T", "b.ld", "e.o"]);
    assert_eq!(case.addr(".s1"), 0x5000, "GNU ld 2.42");
}

/// Severity: wrong-output.
/// Rule: in a raw (`--oformat binary/ihex/srec`) GNU link a `(NOLOAD)`
/// section is not allocated, so it never moves the default region's
/// cursor; an address-less section after it starts after the last loaded
/// section (F1366), whether or not a NOLOAD section in between has an
/// address. GNU ld 2.42/2.44, script `.text 0x1000 : {...} .s0 : {...}
/// .s1 (NOLOAD) : {0x100 bytes} .s2 0x8000 (NOLOAD) : {...} .s3 : {...}`:
/// `.s3` at 0x1005 and a 9-byte image.
/// bald puts `.s3` after `.s1` (0x1105) and writes 265 bytes. Without the
/// address on `.s2`, or without `.s1`, bald matches.
/// Offender: GNU raw-output cursor after NOLOAD sections
/// (crates/bald-layout-script-output/src/pass.rs `finish_empty_load` and
/// the region cursor it feeds).
#[test]
fn raw_cursor_ignores_addressed_noload_after_noload() {
    let case = Case::new();
    case.assemble(
        "n",
        ".globl _start\n.text\n_start: .byte 0x90\n.section .s0,\"a\"\n.long 0x11111111\n\
         .section .s1,\"aw\",@nobits\n.zero 0x100\n.section .s2,\"aw\",@nobits\n.zero 8\n\
         .section .s3,\"a\"\n.long 0x33333333\n",
    );
    case.write(
        "n.ld",
        b"SECTIONS { .text 0x1000 : { *(.text) } .s0 : { *(.s0) } .s1 (NOLOAD) : { *(.s1) } \
          .s2 0x8000 (NOLOAD) : { *(.s2) } .s3 : { *(.s3) } }",
    );
    case.link("ld", &["-T", "n.ld", "n.o", "--oformat", "binary"]);
    assert_eq!(case.out(), [0x90, 0x11, 0x11, 0x11, 0x11, 0x33, 0x33, 0x33, 0x33], "GNU ld 2.42/2.44");
}

/// Severity: wrong-output.
/// Rule: GNU ld's raw-output layout keeps the default script's RELRO step
/// (`DATA_SEGMENT_RELRO_END` puts `.data` on the page after the RELRO
/// sections) also when a RELRO section is moved with `--section-start`.
/// GNU ld 2.42/2.44 `ld ia.o --section-start=.init_array=0x700000
/// --oformat binary` (`.init_array` 8 bytes, `.data` 4 bytes): `.data` at
/// 0x701000, image 0x301004 bytes; bald's own ELF output agrees (0x701000).
/// bald's raw image puts `.data` right after `.init_array` (0x700008, image
/// 0x30000c bytes). The same happens without `--section-start` whenever the
/// RELRO block cannot end on the page boundary: a 16-byte-aligned 1-byte
/// `.init_array` sits at 0x401ff0 in both linkers, and GNU puts `.data` at
/// 0x402000, bald at 0x401ff1. (Same for `--section-start=.tdata=`.)
/// Offender: GNU raw-output (headerless) layout of a `--section-start`
/// restart: the RELRO page bump is not applied.
#[test]
fn raw_output_keeps_relro_page_after_a_moved_relro_section() {
    let case = Case::new();
    case.assemble("ia", ".globl _start\n.text\n_start: nop\n.section .init_array,\"aw\"\n.quad 0\n.data\n.long 5\n");
    case.link("ld", &["ia.o", "--section-start=.init_array=0x700000", "--oformat", "binary"]);
    let image = case.out();
    assert_eq!(image.len(), 0x301004, "GNU ld 2.42/2.44: .data at 0x701000");
    assert_eq!(image[0x301000..], [5, 0, 0, 0]);
    case.assemble(
        "ib",
        ".globl _start\n.text\n_start: nop\n.section .init_array,\"aw\"\n.balign 16\n.byte 9\n.data\n.byte 5\n",
    );
    case.link("ld", &["ib.o", "--oformat", "binary"]);
    let image = case.out();
    assert_eq!(image.len(), 0x2001, "GNU ld 2.42/2.44: .init_array 0x401ff0, .data 0x402000");
    assert_eq!((image[0x1ff0], image[0x2000]), (9, 5));
}

/// Severity: wrong-output.
/// Rule: GNU's `DATA_SEGMENT_RELRO_END` places the RELRO block so that its
/// end — after `.tdata`, then `.tbss` aligned (a `.tbss` takes no space in
/// the location counter) — falls on a page boundary; `.tdata` itself only
/// needs its own alignment. GNU ld 2.42/2.44 `ld --oformat binary` with an
/// 8-byte `.tdata` and a 64-byte-aligned `.tbss`: `.tdata` 0x401ff8,
/// `.tbss` 0x402000 (raw image 0x2000 bytes, the `.tdata` word at offset
/// 0x1ff8); with a 100-byte 64-aligned `.tdata` and a 4096-aligned `.tbss`:
/// `.tdata` 0x401f80.
/// bald rounds the block start down to the `.tbss` alignment: `.tdata`
/// 0x401fc0 (0x401000 in the second case), so the image and every TLS
/// offset differ.
/// Offender: GNU raw-output RELRO placement in the built-in layout
/// (bald-layout-builtin-reuse `gaps::layout` relro start).
#[test]
fn raw_output_relro_start_ignores_tbss_alignment() {
    let case = Case::new();
    case.assemble(
        "tt",
        ".globl _start\n.text\n_start: nop\n.section .tdata,\"awT\"\n.quad 0x7777777777777777\n\
         .section .tbss,\"awT\",@nobits\n.balign 64\n.zero 100\n.data\n.byte 5\n",
    );
    case.link("ld", &["tt.o", "--oformat", "binary"]);
    let image = case.out();
    assert_eq!(image.len(), 0x2001, "GNU ld 2.42/2.44");
    assert_eq!(image[0x1ff8..0x2000], [0x77; 8], "GNU ld 2.42/2.44: .tdata at 0x401ff8");
}

/// Severity: rejects-valid (low).
/// Rule: "TLS sections are not adjacent" is GNU ld's PT_TLS check, made
/// while mapping sections to ELF segments; a raw image has no segments and
/// GNU ld 2.42/2.44 write it: `ld tl.o --section-start=.tbss=0x700000
/// --oformat binary` (`.tdata`, `.tbss`, `.data` inputs) exits 0 (the ELF
/// output of the same link is GNU's error).
/// bald refuses the raw link: "TLS sections are not adjacent: non-TLS
/// section .data lies between .tdata and .tbss in memory".
/// Offender: the TLS-adjacency check in the layout is not skipped for raw
/// (`binary`/`ihex`/`srec`) output.
#[test]
fn raw_output_does_not_require_adjacent_tls_sections() {
    let case = Case::new();
    case.assemble(
        "tl",
        ".globl _start\n.text\n_start: nop\n.section .tdata,\"awT\"\n.long 7\n\
         .section .tbss,\"awT\",@nobits\n.zero 16\n.data\n.long 5\n",
    );
    case.link("ld", &["tl.o", "--section-start=.tbss=0x700000", "--oformat", "binary"]);
}

/// Severity: wrong-output.
/// Rule: `--section-start=SEC=ADDR` gives the default script's `SEC`
/// statement an address expression; when no input feeds `SEC` the section
/// is removed, but GNU ld still evaluates the address and the sections
/// after it continue from there. GNU ld 2.42/2.44 `ld s.o
/// --section-start=.init_array=0x500100` (no `.init_array` input): `.data`
/// 0x500100, ELF and `--oformat binary` alike; also for `.tdata`, `.tbss`,
/// `.got`, `.data.rel.ro` (0x500100) and `.eh_frame` (0x501100).
/// bald ignores the option for these names: `.data` stays at 0x402000
/// (raw: 0x401000). Only `.text`, `.rodata` and `.data` are handled.
/// Offender: crates/bald-layout-builtin-segments/src/lib.rs
/// `empty_starts_with_cursor` (fixed list `.text`/`.rodata`/`.data`).
#[test]
fn section_start_of_an_absent_default_section_moves_the_layout() {
    let case = Case::new();
    case.assemble("s", ".globl _start\n.text\n_start: nop\n.data\n.long 5\n");
    for name in [".init_array", ".tdata", ".got", ".data.rel.ro"] {
        let option = format!("--section-start={name}=0x500100");
        case.link("ld", &["s.o", &option]);
        assert_eq!(case.addr(".data"), 0x500100, "GNU ld 2.42/2.44 {option}");
    }
}

/// Severity: wrong-output.
/// Rule: after an empty `.rodata` given an address with `--section-start`,
/// GNU's `DATA_SEGMENT_ALIGN` still starts the data segment on the next
/// page at the same page offset: GNU ld 2.42/2.44 `ld s.o
/// --section-start=.rodata=0x500100 --oformat binary`: `.data` 0x501100
/// (the ELF output too, and bald's ELF output agrees). bald's raw image
/// puts `.data` at 0x500100.
/// Offender: GNU raw-output (headerless) handling of an inherited empty
/// `.rodata` start (crates/bald-layout-builtin-segments/src/lib.rs
/// `empty_starts_with_cursor` / `empty_rodata_start_ignored`, which
/// returns false for headerless output).
#[test]
fn raw_output_keeps_data_segment_align_after_an_empty_rodata_start() {
    let case = Case::new();
    case.assemble("s", ".globl _start\n.text\n_start: nop\n.data\n.long 5\n");
    case.link("ld", &["s.o", "--section-start=.rodata=0x500100", "--oformat", "binary"]);
    let image = case.out();
    assert_eq!(image.len(), 0x101104, "GNU ld 2.42/2.44: .text 0x400000, .data 0x501100");
    assert_eq!(image[0x101100..], [5, 0, 0, 0]);
}

/// Severity: wrong-output.
/// Rule: GNU ld's `DATA_SEGMENT_ALIGN(MAXPAGESIZE, COMMONPAGESIZE)` first
/// keeps `.`'s page offset (`ALIGN(max) + (. & (max - 1))`), then
/// `lang_size_segment` re-sizes with the page-saving form
/// `ALIGN(max) + ((. + common - 1) & (max - common))` when the data
/// segment would straddle one page more than needed. GNU ld 2.42/2.44
/// `ld --oformat binary` with 0x100 bytes of `.rodata` (0x401000) and a
/// 4096-aligned `.data`: `.data` 0x402000, 0x2004-byte image.
/// bald keeps the first form (0x402100, aligned up to 0x403000): 0x3004
/// bytes, `.data` and all its symbols one page higher.
/// Offender: GNU raw-output (headerless) built-in layout: no
/// `lang_size_segment` adjustment of the data-segment start.
#[test]
fn raw_output_data_segment_align_saves_a_page_like_gnu() {
    let case = Case::new();
    case.assemble(
        "ds",
        ".globl _start\n_start: nop\n.section .rodata,\"a\"\n.fill 0x100,1,0x22\n.data\n.balign 4096\n.long 0x33333333\n",
    );
    case.link("ld", &["ds.o", "--oformat", "binary"]);
    let image = case.out();
    assert_eq!(image.len(), 0x2004, "GNU ld 2.42/2.44: .data at 0x402000");
}

/// `st_value` of the symbol `name` in `out`, from `nm`.
fn symbol(case: &Case, name: &str) -> u64 {
    let out = Command::new("nm").arg("out").current_dir(&case.dir).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name))
        .unwrap_or_else(|| panic!("no {name}:\n{text}"));
    u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap()
}

/// Severity: wrong-output (misaligned code and data).
/// Rule: GNU ld keeps a `-T<sec>`/`--section-start` address as the output
/// section's VMA verbatim (F1845), but the input sections inside are still
/// placed at their own alignment, so the output section begins with
/// padding. GNU ld 2.42/2.44 with a 16-aligned `.text` input (`_start`) and
/// an 8-aligned `.data` input (`d`): `-Ttext=0x400008` → `.text` 0x400008,
/// `_start` 0x400010; `-Tdata=0x600004` → `d` 0x600008; a 4096-aligned
/// `.text` input under `-Ttext=0x7c00` (raw boot images) starts at 0x8000.
/// bald puts the inputs at the requested address itself (`_start`
/// 0x400008, `d` 0x600004, the page-aligned input at 0x7c00), violating
/// their `sh_addralign` (ELF and `--oformat binary` alike).
/// Offender: the F1845 repair in the GNU built-in layout
/// (crates/bald-layout-builtin-segments) moves the section start without
/// re-placing its inputs at their alignment.
#[test]
fn section_start_keeps_input_alignment_inside_the_section() {
    let case = Case::new();
    case.assemble(
        "al",
        ".globl _start\n.text\n.p2align 4\n_start: mov $60,%eax\nsyscall\n.data\n.p2align 3\nd: .quad 1\n",
    );
    case.link("ld", &["-Ttext=0x400008", "al.o"]);
    assert_eq!(symbol(&case, "_start"), 0x400010, "GNU ld 2.42/2.44 -Ttext=0x400008");
    case.link("ld", &["-Tdata=0x600004", "al.o"]);
    assert_eq!(symbol(&case, "d"), 0x600008, "GNU ld 2.42/2.44 -Tdata=0x600004");
}

/// Severity: wrong-output.
/// Rule: an orphan placed below the image with `--section-start` gets a
/// LOAD of its own in GNU ld, and the rest of the image stays where it
/// would be without it (docs/compatibility.md says the same). GNU ld
/// 2.42/2.44 x86-64 `ld n.o -z max-page-size=0x200000
/// --section-start=.foo=0x7c00` (a `.note.x` SHT_NOTE, `.text`, `.data`):
/// `.note.x` 0x400158, `.text` 0x600000, `.data` 0x800000 — as without the
/// option. AArch64 shows it with the default 64 KiB max page:
/// `aarch64-linux-gnu-ld a.o --section-start=.foo=0x7c00` keeps `.note.x`
/// 0x400120 / `.text` 0x400134.
/// bald moves the note to the next max page and the whole image after it:
/// `.note.x` 0x600000, `.text` 0x800000, `.data` 0xa00000 (AArch64:
/// 0x410120 / 0x410134). With a 4 KiB max page, or without a leading note,
/// it matches.
/// Offender: GNU built-in layout for a below-image orphan that takes the
/// headers' LOAD (bald-layout-builtin-segments): the leading note segment
/// is re-aligned to the max page size.
#[test]
fn orphan_below_the_image_keeps_a_leading_note_in_place() {
    let case = Case::new();
    case.assemble(
        "n",
        ".globl _start\n.text\n_start: nop\n.section .note.x,\"a\",@note\n.long 4,4,1\n.ascii \"abc\\0\"\n\
         .long 7\n.section .foo,\"a\"\n.long 9\n.data\n.byte 1\n",
    );
    case.link("ld", &["n.o", "-z", "max-page-size=0x200000", "--section-start=.foo=0x7c00"]);
    assert_eq!(case.addr(".text"), 0x600000, "GNU ld 2.42/2.44");
    assert_eq!(case.addr(".note.x"), 0x400158, "GNU ld 2.42/2.44");
}

/// Severity: wrong-output (record layout only, low).
/// Rule: GNU ld hands BFD's ihex/srec writer one write per input section,
/// per data statement (`BYTE`/`SHORT`/`LONG`/`QUAD`) and per fill run, and
/// each write starts new records (docs/compatibility.md: "The records
/// break where ld's do"). GNU ld 2.42/2.44 `-T z.ld` with
/// `.text 0x1000 : { *(.text) BYTE(1) SHORT(2) }` and `--oformat ihex`:
/// `:01100000905F`, `:0110010001ED`, `:021002000200EA`, ...
/// bald merges consecutive data statements and fills into one record
/// (`:03100100010200E9`; also `LONG(5) LONG(6)`, `. = ALIGN(4); LONG(5)`).
/// Offender: crates/bald-output-records/src/lib.rs `pieces` (splits only
/// at input sections; everything else is one padding run).
#[test]
fn ihex_records_break_at_each_data_statement() {
    let case = Case::new();
    case.assemble("z", ".globl _start\n.text\n_start: nop\n");
    case.write("z.ld", b"SECTIONS { .text 0x1000 : { *(.text) BYTE(1) SHORT(2) } }");
    case.link("ld", &["-T", "z.ld", "z.o", "--oformat", "ihex"]);
    assert_eq!(
        String::from_utf8(case.out()).unwrap(),
        ":01100000905F\r\n:0110010001ED\r\n:021002000200EA\r\n:0400000300001000E9\r\n:00000001FF\r\n",
        "GNU ld 2.42/2.44"
    );
}
