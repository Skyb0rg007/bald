#![cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_bfd_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new(source: &str, script: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("a.s"), source).unwrap();
        std::fs::write(dir.join("t.ld"), script).unwrap();
        let out = Command::new("as").args(["a.s", "-o", "a.o"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
        for name in ["ld", "ld.lld"] {
            bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    /// Link `a.o` with `-T t.ld` and `args`, run as `linker`.
    fn link(&self, linker: &str, args: &[&str]) {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .args(["a.o", "-T", "t.ld"])
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, flag: &str) -> String {
        let out = Command::new("readelf").args([flag, "out"]).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    /// (offset, vaddr, paddr, filesz, memsz) of every PT_LOAD.
    fn loads(&self) -> Vec<[u64; 5]> {
        self.readelf("-lW")
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD"))
            .map(|line| {
                let fields: Vec<u64> = line
                    .split_whitespace()
                    .skip(1)
                    .take(5)
                    .map(|f| u64::from_str_radix(f.trim_start_matches("0x"), 16).unwrap())
                    .collect();
                fields.try_into().unwrap()
            })
            .collect()
    }

    /// The file offset of output section `name`.
    fn section_offset(&self, name: &str) -> u64 {
        let text = self.readelf("-SW");
        let line = text
            .lines()
            .find(|line| line.split_whitespace().any(|f| f == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
        u64::from_str_radix(fields[3], 16).unwrap()
    }
    /// The address of output section `name`.
    fn section_address(&self, name: &str) -> u64 {
        let text = self.readelf("-SW");
        let line = text
            .lines()
            .find(|line| line.split_whitespace().any(|f| f == name))
            .unwrap_or_else(|| panic!("no {name}:\n{text}"));
        let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
        u64::from_str_radix(fields[2], 16).unwrap()
    }
}

/// Rule (ld.lld 23, `Writer::assignFileOffsets`): with `-z separate-code` (or
/// `-z separate-loadable-segments`) the file offset after the last section of
/// the last executable PT_LOAD is rounded up to the max page size, also under a
/// SECTIONS script, so the pages the R+X LOAD maps from the file hold no
/// non-code bytes. GNU mode (one RWE LOAD here, as GNU ld) is unaffected.
#[test]
fn lld_separate_code_pads_the_file_after_the_code_under_a_script() {
    let case = Case::new(
        ".text\n.globl _start\n_start: nop\n.section .rodata,\"a\"\n.quad 1\n.data\n.quad 2\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } }\n",
    );
    for flag in ["separate-code", "separate-loadable-segments"] {
        case.link("ld.lld", &["-z", flag]);
        assert_eq!(case.section_offset(".rodata"), 0x2001, "-z {flag}");
        assert_eq!(case.section_offset(".data"), 0x2009, "-z {flag}");
    }
    // Control: LLD's default (noseparate-code) packs them.
    case.link("ld.lld", &[]);
    assert_eq!(case.section_offset(".rodata"), 0x1001);
}

/// Rule (GNU ld 2.42 and ld.lld 23, x86-64): a static executable whose only
/// GOT-flavoured references are TLS ones that become local-exec (`x@gottpoff`
/// relaxed to `mov $x@tpoff`, or a plain `x@tpoff`) needs no GOT: GNU ld
/// creates neither `.got` nor `.got.plt` (nor `_GLOBAL_OFFSET_TABLE_`); LLD
/// removes its empty `.got` before orphan placement, so it does not align `.`.
/// GNU mode emits a 24-byte `.got.plt` and `_GLOBAL_OFFSET_TABLE_` (also
/// without a script). A GOTPCRELX reference, for which LLD does keep the empty
/// `.got`, agrees.
#[test]
fn static_tls_le_references_create_no_got() {
    let case = Case::new(
        ".text\n.globl _start\n_start: movq x@gottpoff(%rip), %rax\n\
         .section .tdata,\"awT\",@progbits\nx: .long 5\n.data\n.quad 3\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .tdata : { *(.tdata) } .data : { *(.data) } }\n",
    );
    case.link("ld.lld", &[]);
    assert_eq!(case.section_offset(".data"), 0x100b, "{}", case.readelf("-SW"));
    case.link("ld", &[]);
    let sections = case.readelf("-SW");
    assert!(!sections.contains(".got"), "GNU ld creates no GOT here:\n{sections}");
}

/// LLD retains its GOT alignment for an address load relaxed to LEA. This
/// differs from TLS accesses that never need an address GOT entry.
#[test]
fn lld_relaxed_address_load_retains_empty_got_alignment() {
    let case = Case::new(
        ".text\n.globl _start\n_start: movq x@GOTPCREL(%rip), %rax\n\
         .section .tdata,\"awT\",@progbits\n.long 5\n.data\nx: .quad 3\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .tdata : { *(.tdata) } .data : { *(.data) } }\n",
    );
    case.link("ld.lld", &[]);
    assert_eq!(case.section_offset(".data"), 0x1010, "{}", case.readelf("-SW"));
}

/// i386's GOTOFF relocation uses the GOT base even without any GOT slots.
#[test]
fn i386_gotoff_retains_its_got_base() {
    let case = Case::new(
        ".text\n.globl _start\n_start: ret\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }\n",
    );
    std::fs::write(
        case.dir.join("a.s"),
        ".text\n.globl _start\n_start: movl x@GOTOFF(%ebx), %eax\n.data\nx: .long 3\n",
    )
    .unwrap();
    let out = Command::new("as").args(["--32", "a.s", "-o", "a.o"]).current_dir(&case.dir).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for linker in ["ld", "ld.lld"] {
        case.link(linker, &[]);
        let sections = case.readelf("-SW");
        assert!(sections.contains(".got.plt"), "{linker} lost the referenced GOT base:\n{sections}");
    }
}

/// Rule (ld.lld 23, `LinkerScript::addOrphanSections`): an OVERWRITE_SECTIONS
/// description that no SECTIONS command places is created as the orphan output
/// section of its name, when its first input section is met, and orphans of
/// equal rank keep that creation (input) order.
#[test]
fn lld_overwrite_descriptions_keep_input_order_among_equal_rank_orphans() {
    let case = Case::new(
        ".text\n.globl _start\n_start: nop\n.section .a,\"ax\"\n.byte 0xaa\n\
         .data\n.quad 0\n.section .b,\"aw\"\n.quad 0xbb\n",
        "OVERWRITE_SECTIONS { .a : { *(.a) } .b : ALIGN(32) { *(.b) } }\n",
    );
    let out = Command::new(case.dir.join("ld.lld"))
        .args(["--no-fork", "a.o", "t.ld", "-o", "out"])
        .current_dir(&case.dir)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(case.section_address(".text") < case.section_address(".a"), "{}", case.readelf("-SW"));
    assert!(case.section_address(".data") < case.section_address(".b"), "{}", case.readelf("-SW"));
}

const BASE: &str = ".text\n.globl _start\n_start: nop\n.section .a,\"ax\"\n.byte 0xaa\n\
                    .section .b,\"aw\"\n.p2align 3\n.quad 0xbb\n.section .c,\"a\"\n.byte 0xcc\n.bss\n.zero 16\n";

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

/// Rule (GNU ld 2.42, ldexp.c/ldlang.c): a symbol assigned later in the
/// script is "not yet valid" while earlier statements are sized; an
/// assignment to `.` that reads it is skipped in those passes, the sizing
/// passes repeat, and diagnostics such as "cannot move location counter
/// backwards" are only given in the final phase. The layout settles at the
/// fixpoint. Repros (`ld -T t.ld a.o`):
/// - `. = end_sym - 0x20; .a : {..} .b : {..} end_sym = 0x3000;` → GNU `.a`
///   at 0x2fe0; bald: "cannot move location counter backwards: section
///   `.bss' at 0xfffffffffffffff0 ... runs past the end of the address space"
///   (it evaluated `end_sym` as 0).
/// - `.a : { *(.a) . = end_sym - 0x30; }` → GNU links; bald: "`.` moved
///   backwards, from 0x1002 to 0xfd1".
/// - `.a : { *(.a) . += end_sym > 0x1000 ? (end_sym - 0x1000) / 2 : 0; } .b :
///   {..} end_sym = .;` → GNU end_sym 0x1018 (self-consistent: `.a` is 0xd
///   bytes); bald end_sym 0x1010 with `.a` 1 byte (the first-pass value).
///
/// ld.lld mode matches LLD 23 for all three.
#[test]
fn gnu_dot_assignments_reading_later_symbols_settle_like_gnu() {
    let case = Case::new(
        BASE,
        "SECTIONS { . = 0x1000; .text : { *(.text) } . = end_sym - 0x20; .a : { *(.a) } .b : { *(.b) } end_sym = 0x3000; }\n",
    );
    case.link("ld", &[]);
    assert_eq!(case.section_address(".a"), 0x2fe0);

    let case = Case::new(
        BASE,
        "SECTIONS { . = 0x1000; .text : { *(.text) } .a : { *(.a) . = end_sym - 0x30; } .b : { *(.b) } end_sym = 0x3000; }\n",
    );
    case.link("ld", &[]);

    let case = Case::new(
        BASE,
        "SECTIONS { . = 0x1000; .text : { *(.text) } .a : { *(.a) . += end_sym > 0x1000 ? (end_sym - 0x1000) / 2 : 0; } \
         .b : { *(.b) } end_sym = .; }\n",
    );
    case.link("ld", &[]);
    assert_eq!(symbol(&case, "end_sym"), 0x1018);
}

/// `SUBALIGN(n)` sets both input placement and output header alignment to
/// `n`, even when an input has a larger natural alignment. GNU ld 2.44 and
/// LLD agree: the eight-byte `.b` input is packed after the one-byte `.a`
/// input without raising the output section's alignment back to eight.
#[test]
fn subalign_overrides_input_and_output_section_alignment() {
    let case = Case::new(
        BASE,
        "SECTIONS { . = 0x1001; .text : { *(.text) } .a : SUBALIGN(1) { *(.a) *(.b) } .c : { *(.c) } }\n",
    );
    for linker in ["ld", "ld.lld"] {
        case.link(linker, &[]);
        assert_eq!(case.section_address(".a"), 0x1002, "{linker}: {}", case.readelf("-SW"));
        assert_eq!(case.section_address(".c"), 0x100b, "{linker}");
        let sections = case.readelf("-SW");
        let row = sections.lines().find(|line| line.split_whitespace().any(|field| field == ".a")).unwrap();
        assert_eq!(row.split_whitespace().last(), Some("1"), "{linker}: {row}");
    }
}

/// Rule (ld.lld 23, `LinkerScript::assignOffsets`): `state->lmaOffset` is reset
/// to 0 for a section with neither `AT()` nor `AT>` when the previous section
/// had an `AT>` region (`!prevLMARegionIsDefault`), and that includes the
/// zero-size `.data`/`.bss` orphans `as` always emits; a PT_LOAD's first
/// section then fixes the offset for the sections after it. Repro (ld.lld -T):
/// `MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10000 ram (rw) : ORIGIN =
/// 0x80000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text) } > rom .o1 : {
/// *(.b) } > ram AT> rom .o2 : { *(.c) } > ram l2 = LOADADDR(.o2); }` with `.b`
/// "aw" (8 bytes) and `.c` "awx": the empty `.data`/`.bss` orphans land between
/// `.o1` and `.o2`, and LLD gives `LOADADDR(.o2)` = 0x80008 (= VMA; p_paddr
/// likewise). With `.data`/`.bss` named in `.o1` both agree (0x80018 shape), as
/// does `.c` "aw" (orphans then follow `.o2`).
#[test]
fn lld_empty_orphans_reset_the_inherited_load_offset() {
    let case = Case::new(
        ".text\n.globl _start\n_start: nop\n.section .b,\"aw\"\n.quad 0xbb\n.section .c,\"awx\"\n.byte 0xcc\n",
        "MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10000  ram (rw) : ORIGIN = 0x80000, LENGTH = 0x10000 }\n\
         SECTIONS { .text : { *(.text) } > rom .o1 : { *(.b) } > ram AT> rom .o2 : { *(.c) } > ram l2 = LOADADDR(.o2); }\n",
    );
    case.link("ld.lld", &[]);
    assert_eq!(symbol(&case, "l2"), 0x80008);
    assert!(case.loads().iter().any(|load| load[1] == 0x80008 && load[2] == 0x80008), "{:x?}", case.loads());
}

/// Rule (ld.lld 23, `LinkerScript::processSectionCommands`): an
/// `ONLY_IF_RO`/`ONLY_IF_RW` description whose inputs do not qualify is handled
/// "as if it wasn't present": its command list is cleared, so `.` assignments
/// in its body are never evaluated and the inputs become orphans. Also `. +=
/// 0x10;` and `ONLY_IF_RW` with a read-only input.
#[test]
fn lld_dropped_only_if_descriptions_ignore_their_dot_assignments() {
    for script in [
        "SECTIONS { . = 0x1000; .text : { *(.text) } .x : ONLY_IF_RO { *(.b) . = ALIGN(0x20); } .c : { *(.c) } }\n",
        "SECTIONS { . = 0x1000; .text : { *(.text) } .x : ONLY_IF_RW { *(.c) . += 0x10; } .c : { *(.c) } }\n",
    ] {
        let case = Case::new(BASE, script);
        case.link("ld.lld", &[]);
        assert_eq!(case.section_address(".c"), 0x1002, "{script}");
    }
}

#[test]
fn gnu_dropped_only_if_sections_are_undefined_in_expressions() {
    for function in ["SIZEOF", "ADDR", "LOADADDR", "ALIGNOF"] {
        let case = Case::new(
            BASE,
            &format!(
                "SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} .o1 : ONLY_IF_RW {{ *(.c) }} v = {function}(.o1); }}\n"
            ),
        );
        let out = Command::new(case.dir.join("ld"))
            .args(["--no-fork", "a.o", "-T", "t.ld", "-o", "out"])
            .current_dir(&case.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{function}(.o1) of a dropped description must be refused");
    }
}

/// Rule (GNU ld 2.42, ldlang.c `lang_leave_output_section_statement`): a
/// description with neither `AT` nor `AT>` whose VMA region equals the
/// previous description's inherits that one's LMA region *when the script
/// is parsed*, before `ONLY_IF_RO`/`ONLY_IF_RW` constraints are checked, so
/// it also inherits from a description that is later dropped. Repro (`ld -T
/// t.ld a.o`): `MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10000 ram
/// (rw) : ORIGIN = 0x80000, LENGTH = 0x10000 } SECTIONS { .text : { *(.text)
/// *(.a) } > rom .o2 : ONLY_IF_RW { *(.c) } > ram AT> rom .o3 : { *(.b) } >
/// ram .bss : { *(.bss) } > ram l3 = LOADADDR(.o3); }` with a read-only `.c`
/// (so `.o2` is dropped): GNU gives `l3` = 0x10003 (in rom, p_paddr too);
/// bald gives 0x80000. ld.lld mode matches LLD (0x80000).
#[test]
fn gnu_lma_region_is_inherited_from_a_dropped_only_if_description() {
    let case = Case::new(
        BASE,
        "MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10000  ram (rw) : ORIGIN = 0x80000, LENGTH = 0x10000 }\n\
         SECTIONS { .text : { *(.text) *(.a) } > rom .o2 : ONLY_IF_RW { *(.c) } > ram AT> rom \
         .o3 : { *(.b) } > ram .bss : { *(.bss) } > ram l3 = LOADADDR(.o3); }\n",
    );
    case.link("ld.lld", &[]);
    assert_eq!(symbol(&case, "l3"), 0x80000, "ld.lld control");
    case.link("ld", &[]);
    assert_eq!(symbol(&case, "l3"), 0x10003);
}

/// Rule (GNU ld 2.42, `ldelf_place_orphan` /
/// `lang_output_section_find_by_flags`): a read-only data orphan is placed by
/// the flags its candidate output sections have from their inputs when orphans
/// are placed; a `(READONLY)` output section type does not make a section of
/// writable inputs a read-only-data anchor there.
#[test]
fn gnu_readonly_type_does_not_anchor_read_only_orphans() {
    let case = Case::new(
        ".text\n.globl _start\n_start: nop\n.section .w,\"aw\"\n.quad 1\n.section .x,\"ax\"\n.byte 0x90\n\
         .section .r,\"a\"\n.byte 0x11\n.section .r2,\"a\"\n.byte 0x12\n",
        "SECTIONS { . = 0x1000; .text : { *(.text) } .o1 (READONLY) : { *(.w) } .o2 : { *(.x) } }\n",
    );
    case.link("ld", &[]);
    assert_eq!(case.section_address(".o2"), 0x1009, "{}", case.readelf("-SW"));
    assert_eq!(case.section_address(".r"), 0x100a);
}
