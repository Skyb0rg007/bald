#![cfg(target_os = "linux")]
//! Linker-script layouts (round 3) where bald's GNU or ld.lld personality
//! diverges from GNU ld 2.44 or LLD 23.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Link `objects` with `script` using bald under `personality` (`ld` or
/// `ld.lld`), returning the output path.
fn link(t: &TestDir, personality: &str, script: &str, objects: &[&Path], args: &[&str]) -> PathBuf {
    let linker = t.path(personality);
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    let script_path = t.path("script.ld");
    std::fs::write(&script_path, script).unwrap();
    let image = t.path("image");
    let _ = std::fs::remove_file(&image);
    output_ok(
        Command::new(&linker)
            .env("BALD_CACHE", "0")
            .args(args)
            .arg("-T")
            .arg(&script_path)
            .args(objects)
            .arg("-o")
            .arg(&image),
        personality,
    );
    image
}

/// `(type, address, size)` of output section `name`.
fn section(image: &Path, name: &str) -> (String, u64, u64) {
    let table = readelf_stdout(&["-SW"], image);
    let row = table
        .lines()
        .filter_map(|line| line.split_once(']').map(|(_, rest)| rest))
        .find(|rest| rest.split_whitespace().next() == Some(name))
        .unwrap_or_else(|| panic!("no {name}:\n{table}"));
    let fields: Vec<&str> = row.split_whitespace().collect();
    let hex = |text: &str| u64::from_str_radix(text, 16).unwrap();
    (fields[1].to_string(), hex(fields[2]), hex(fields[4]))
}

/// `(vaddr, paddr, filesz, memsz)` of every program header of type `kind`.
fn phdrs(image: &Path, kind: &str) -> Vec<(u64, u64, u64, u64)> {
    let hex = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
    readelf_stdout(&["-lW"], image)
        .lines()
        .map(str::split_whitespace)
        .map(Iterator::collect::<Vec<_>>)
        .filter(|fields| fields.first() == Some(&kind))
        .map(|fields| (hex(fields[2]), hex(fields[3]), hex(fields[4]), hex(fields[5])))
        .collect()
}

const NOTE: &str = ".section .note.ABI-tag,\"a\",@note\n.balign 4\n.long 4,16,1\n.asciz \"GNU\"\n.long 0,3,2,0\n";

/// Severity: wrong-output.
/// GNU ld places orphans as `ldelf_place_orphan` does: with a script that
/// names only `.text`/`.data`/`.bss`, an orphan `.rodata` goes right after
/// `.text`, ahead of an orphan `SHT_NOTE` section that an earlier input
/// file (crt1.o's `.note.ABI-tag`, here a separate object linked first)
/// already put there: GNU ld 2.44 lays out `.text .rodata .note.ABI-tag
/// .data` on x86-64, i386, AArch64 and RISC-V. bald classifies the note as
/// a code orphan unless a `.rodata` orphan was placed *before* it, so it
/// writes `.text .note.ABI-tag .rodata .data`: every read-only datum (and
/// the note) moves. Incomplete repair of ac6f233ae ("Preserve generated
/// orphan ranks and GNU script insertion order"), which covered only a
/// `.rodata` orphan seen before the note.
#[test]
fn gnu_orphan_rodata_goes_ahead_of_an_earlier_orphan_note() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let note = t.obj("note.s", NOTE, &[]);
    let main = t.obj(
        "main.s",
        ".text\n.globl _start\n_start: lea msg(%rip), %rdi\n mov $60, %eax\n syscall\n\
         .section .rodata,\"a\"\nmsg: .asciz \"hi\"\n.data\n.long 3\n",
        &[],
    );
    let script = "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }\n";
    let image = link(&t, "ld", script, &[&note, &main], &[]);
    let sections = readelf_stdout(&["-SW"], &image);
    // GNU ld 2.44: .text 0x10000, .rodata 0x1000e, .note.ABI-tag 0x10014.
    assert_eq!(section(&image, ".rodata").1, 0x1000e, "{sections}");
    assert_eq!(section(&image, ".note.ABI-tag").1, 0x10014, "{sections}");
    assert_eq!(sym_addr(&image, "msg"), 0x1000e);
}

/// Severity: wrong-output.
/// GNU ld gives a script output section the ELF type of its first input
/// (F1119's rule), and `.eh_frame` is no exception: an `SHT_X86_64_UNWIND`
/// `.eh_frame` input (what clang emits on x86-64) yields an
/// `SHT_X86_64_UNWIND` output `.eh_frame`, whether a description
/// (`.eh_frame : { *(.eh_frame) }`) or orphan placement puts it there.
/// bald rebuilds `.eh_frame` and always types it `SHT_PROGBITS`, so section
/// headers differ from GNU ld 2.44's for every clang-built program linked
/// in the GNU personality. (LLD writes PROGBITS, as bald does under
/// ld.lld.) Incomplete repair of F1119.
#[test]
fn gnu_script_eh_frame_keeps_its_unwind_section_type() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object =
        t.obj("unwind.s", ".text\n.globl _start\n_start: ret\n.section .eh_frame,\"a\",@unwind\n.long 0\n", &[]);
    for script in [
        "SECTIONS { . = 0x10000; .text : { *(.text) } .eh_frame : { *(.eh_frame) } .data : { *(.data) } }\n",
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }\n",
    ] {
        let image = link(&t, "ld", script, &[&object], &[]);
        assert_eq!(section(&image, ".eh_frame").0, "X86_64_UNWIND", "{script}");
    }
}

/// Severity: wrong-output.
/// LLD's `isRelroSection` puts an output section in PT_GNU_RELRO when it
/// holds the synthetic GOT (`sec == in.got->getParent()`), whatever the
/// script names it: with `.mygot : { *(.got) }` (or a `.relro : {
/// *(.data.rel.ro) *(.got) }` that gathers it) LLD 23 starts PT_GNU_RELRO
/// at that section, in `-pie` and `-shared` output alike. Run as `ld.lld`,
/// bald decides RELRO by output-section name only, so the renamed GOT stays
/// writable after relocation: ld.so never write-protects the GOT, the very
/// table RELRO exists to protect.
#[test]
fn lld_relro_covers_a_renamed_got() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "got.s",
        ".text\n.globl _start\n_start: movq ext@GOTPCREL(%rip), %rax\n ret\n\
         .data\n.globl ext\next: .quad 1\n.section .data.rel.ro,\"aw\"\n.quad ext\n",
        &[],
    );
    let script = "SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } . = ALIGN(0x1000);\n\
                  .mygot : { *(.got) } .dynamic : { *(.dynamic) } . = ALIGN(0x1000); .data : { *(.data) } }\n";
    for kind in ["-pie", "-shared"] {
        let image = link(&t, "ld.lld", script, &[&object], &[kind, "--no-relax"]);
        let (_, got, size) = section(&image, ".mygot");
        assert_ne!(size, 0);
        let relro = phdrs(&image, "GNU_RELRO");
        assert!(
            relro.iter().any(|&(start, _, _, memsz)| start <= got && got < start + memsz),
            "{kind}: PT_GNU_RELRO must cover .mygot at {got:#x}:\n{}",
            readelf_stdout(&["-lSW"], &image)
        );
    }
}

/// Severity: wrong-output.
/// LLD's `createPhdrs` walks every output section it keeps, empty ones
/// included, and opens a new PT_LOAD at each change of flags before
/// `removeEmptyPTLoad` drops the LOADs that hold no bytes. So an empty
/// description with other permissions (`.mydata : { x = .; }`, flags `A`)
/// between `.text` at 0x10000 and `.far` at 0x110000 ends `.text`'s LOAD,
/// and `.far` gets a LOAD of its own: LLD 23 writes two `R E` LOADs and a
/// 9 KiB file. Run as `ld.lld`, bald ignores the empty section when it
/// groups segments and writes one `R E` LOAD that spans the 1 MiB gap
/// (filesz 0x100001), padding the file with a megabyte of zeros; with
/// `.far` 256 MiB away the output is 256 MiB.
#[test]
fn lld_empty_section_with_other_flags_ends_the_load() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "far.s",
        ".text\n.globl _start\n_start: call far\n ret\n.section .far,\"ax\"\n.globl far\nfar: ret\n",
        &[],
    );
    for gap in [".mydata : { x = .; }", ".data : { *(.data) }"] {
        let script = format!("SECTIONS {{ .text 0x10000 : {{ *(.text) }} {gap} .far 0x110000 : {{ *(.far) }} }}\n");
        let image = link(&t, "ld.lld", &script, &[&object], &[]);
        let loads = phdrs(&image, "LOAD");
        assert!(
            loads.iter().any(|&(vaddr, _, _, _)| vaddr == 0x110000)
                && loads.iter().all(|&(_, _, filesz, _)| filesz < 0x1000),
            "{gap}: .far needs its own LOAD:\n{}",
            readelf_stdout(&["-lW"], &image)
        );
    }
}

/// Severity: wrong-output.
/// GNU ld's `ldelf_place_orphan` seeds its `hold[]` anchors by name and
/// copies the hold flags into a named statement that has none, so any
/// empty hold-named description (`.text`, `.interp`, as well as the
/// `.rodata`/`.sdata` F1736's repair handles) becomes the anchor GNU's
/// NOBITS orphan search picks. With `.interp : { *(.interp) }` (or an empty
/// `.text : { *(.nothing) }`) after the code, GNU ld 2.44 puts the orphan
/// `.bss` at 0x400001 and `.data` at 0x400009 (x86-64; AArch64 likewise).
/// bald keeps `.data` first and `.bss` after it, so both swap addresses.
/// Incomplete repair of F1736 (its checklist names "other hold-named"
/// descriptions too).
#[test]
fn gnu_empty_hold_named_statement_anchors_orphan_bss() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("bss.s", ".text\n.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n", &[]);
    for empty in [".interp : { *(.interp) }", ".text : { *(.nothing) }"] {
        let script = format!("SECTIONS {{ . = 0x400000; .text2 : {{ *(.text) }} {empty} .x : {{ *(.x) }} }}\n");
        let image = link(&t, "ld", &script, &[&object], &[]);
        let sections = readelf_stdout(&["-SW"], &image);
        assert_eq!(section(&image, ".bss").1, 0x400001, "{empty}:\n{sections}");
        assert_eq!(section(&image, ".data").1, 0x400009, "{empty}:\n{sections}");
    }
}

/// Severity: wrong-output.
/// LLD keeps the LMA offset an `AT(...)` sets (`state->lmaOffset`) until a
/// later `AT`, `AT>` or region change replaces it; an empty output section
/// does not reset it. So after `.data 0x2000 : AT(0x4000)`, a `.data2`
/// following an empty `.gap` (`{ gap = .; }`, `{ *(.gap) }` or one with no
/// inputs) still loads at 0x4008 in LLD 23 (`LOADADDR(.data2)` = 0x4008,
/// p_paddr 0x4008), as with no `.gap` at all and as in GNU ld. Run as
/// `ld.lld`, bald clears its load tracking at every empty section (the
/// exception 370da03d4 carved out covers only overlay members), so
/// `.data2` loads at its VMA 0x2008: a ROM image built from p_paddr lacks
/// it and a startup copy loop reading `LOADADDR(.data2)` copies the wrong
/// bytes. On AArch64 the same script makes bald fail with "internal error:
/// planned and emitted real program-header counts differ". Incomplete
/// repair of 370da03d4.
#[test]
fn lld_empty_section_keeps_the_at_load_offset() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let source = ".text\n.globl _start\n_start: ret\n.data\n.quad 1\n.section .gap,\"aw\"\n\
                  .section .data2,\"aw\"\n.quad 2\n";
    let object = t.obj("lma.s", source, &[]);
    for gap in [".gap : { gap = .; }", ".gap : { *(.gap) }", ".gap : { *(.nothing) }"] {
        let script = format!(
            "SECTIONS {{ .text 0x1000 : {{ *(.text) }} .data 0x2000 : AT(0x4000) {{ *(.data) }} {gap}\n\
             .data2 : {{ *(.data2) }} lma2 = LOADADDR(.data2); }}\n"
        );
        let image = link(&t, "ld.lld", &script, &[&object], &[]);
        assert_eq!(sym_addr(&image, "lma2"), 0x4008, "{gap}");
        assert!(
            phdrs(&image, "LOAD").iter().all(|&(vaddr, paddr, _, _)| vaddr < 0x2000 || paddr >= 0x4000),
            "{gap}: every data LOAD loads from ROM:\n{}",
            readelf_stdout(&["-lW"], &image)
        );
    }
    if !available("aarch64-linux-gnu-as") {
        eprintln!("skipping the AArch64 case: no aarch64-linux-gnu-as");
        return;
    }
    let object = t.path("lma-a64.o");
    let source_path = t.path("lma-a64.s");
    std::fs::write(&source_path, source).unwrap();
    output_ok(Command::new("aarch64-linux-gnu-as").arg("-o").arg(&object).arg(&source_path), "aarch64-linux-gnu-as");
    let script = "SECTIONS { .text 0x1000 : { *(.text) } .data 0x2000 : AT(0x4000) { *(.data) } .gap : { gap = .; }\n\
                  .data2 : { *(.data2) } lma2 = LOADADDR(.data2); }\n";
    let image = link(&t, "ld.lld", script, &[&object], &[]);
    assert_eq!(sym_addr(&image, "lma2"), 0x4008);
}

/// Severity: rejection (internal error on a valid script).
/// Run as `ld.lld`, bald sizes the program-header table from the LOADs it
/// predicts the way lld counts them (by section flags). A script that puts
/// `.bss` below `.text` with an orphan `.data` between them splits the RW
/// sections into two LOADs, one more than predicted, and bald failed with
/// "internal error: planned and emitted real program-header counts differ":
/// the reserved table (sized for one entry less than the image has) no
/// longer held PT_PHDR. The table is now sized for every header the image
/// gets.
#[test]
fn lld_script_with_more_loads_than_predicted_sizes_the_header_table() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let source = ".section .text,\"ax\",@progbits\n.fill 16,1,0x90\n.section .data,\"aw\",@progbits\n.quad 1\n\
                  .section .bss,\"aw\",@nobits\n.zero 85\n";
    let object = t.obj("split.s", source, &[]);
    let script = "SECTIONS { . = 0x1000; .text : { *(.text) } .bss 0x300 : { *(.bss) } }\n";
    let image = link(&t, "ld.lld", script, &[&object], &["-e", "0"]);
    let loads = phdrs(&image, "LOAD");
    let table = phdrs(&image, "PHDR");
    let headers = readelf_stdout(&["-lW"], &image);
    let count: u64 = readelf_stdout(&["-hW"], &image)
        .lines()
        .find_map(|line| line.trim().strip_prefix("Number of program headers:"))
        .and_then(|value| value.trim().parse().ok())
        .expect("e_phnum");
    assert_eq!(table.len(), 1, "{headers}");
    let (_, _, filesz, _) = table[0];
    assert_eq!(filesz, count * 56, "PT_PHDR spans the whole table:\n{headers}");
    let (header_vaddr, _, header_filesz, _) = loads[0];
    assert!(header_vaddr == 0 && header_filesz >= 64 + filesz, "the first LOAD maps the table:\n{headers}");
    assert!(loads.iter().any(|&(vaddr, _, _, memsz)| vaddr == 0x300 && memsz == 85), "{headers}");
}

/// `(name, value, section index)` of `.symtab` symbols named in `names`.
fn symtab_entries(image: &Path, names: &[&str]) -> Vec<(String, u64, String)> {
    let mut found: Vec<(String, u64, String)> = readelf_stdout(&["-sW"], image)
        .lines()
        .map(str::split_whitespace)
        .map(Iterator::collect::<Vec<_>>)
        .filter(|fields| fields.len() >= 8 && names.contains(&fields[7]))
        .map(|fields| (fields[7].to_string(), u64::from_str_radix(fields[1], 16).unwrap(), fields[6].to_string()))
        .collect();
    found.sort();
    found
}

/// Severity: wrong-output (a symbol's value is off by a whole section base).
/// GNU ld keeps a symbol assigned from `.` outside every output section
/// absolute while it evaluates the script (`update_definedness` records the
/// section `ldexp_finalize_syms` moves it into only for the symbol table),
/// so inside a later output section, where absolute symbols read as
/// numbers, `s = s1;` is `.foo + s1`: GNU ld 2.42 gives `s` 0x400108 and
/// `MAX(s1, .)` 0x400108, with `s1` itself in `.data` (0x200008). bald gave
/// `s1` its final section while still evaluating, so `s` was 0x200008.
/// Found by differential fuzzing of random `SECTIONS` scripts.
#[test]
fn gnu_top_level_dot_symbol_reads_as_a_number_inside_a_later_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("dotsym.s", ".data\n.quad 1\n.section .foo,\"aw\"\n.quad 2\n", &[]);
    let script = "SECTIONS { . = 0x200000; .data : { *(.data) } s1 = .; . = ALIGN(0x100);\n\
                  .foo : { *(.foo) s = s1; e = MAX(s1, .); } after = s1 + 4; }\n";
    let image = link(&t, "ld", script, &[&object], &["-e", "0"]);
    let (data, foo) = (section(&image, ".data"), section(&image, ".foo"));
    assert_eq!((data.1, foo.1), (0x200000, 0x200100));
    let entries = symtab_entries(&image, &["after", "e", "s", "s1"]);
    let values: Vec<(&str, u64)> = entries.iter().map(|(name, value, _)| (name.as_str(), *value)).collect();
    assert_eq!(values, [("after", 0x20000c), ("e", 0x400108), ("s", 0x400108), ("s1", 0x200008)]);
    let sections: Vec<&str> = entries.iter().map(|(_, _, ndx)| ndx.as_str()).collect();
    assert_eq!(sections, ["ABS", "2", "2", "1"], "{entries:?}");
}

/// Severity: wrong-output (layout).
/// An output section left empty but for symbol assignments is removed, and
/// GNU ld starts the next output section where the removed one began even
/// when its `: ALIGN(n)` moved `.` for those assignments (a top-level
/// statement in between sees the moved `.`), as bald already did for an
/// addressed one. GNU ld 2.42: `a` = 0x8008, `.tail` at 0x8001; with
/// `after = .;` in between, `after` = `.tail` = 0x8008. bald put `.tail` at
/// 0x8008 in both. Found by differential fuzzing of random `SECTIONS`
/// scripts.
#[test]
fn gnu_removed_aligned_empty_section_does_not_move_the_next_section() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("emptyalign.s", ".text\n.globl _start\n_start: ret\n.section .tl,\"aw\"\n.byte 2\n", &[]);
    for (between, tail) in [("", 0x8001), ("after = .;", 0x8008)] {
        let script = format!(
            "SECTIONS {{ .text 0x8000 : {{ *(.text) }} .empty : ALIGN(8) {{ a = .; }} {between}\n\
             .tail : {{ t = ABSOLUTE(.); *(.tl) }} /DISCARD/ : {{ *(.data .bss) }} }}\n"
        );
        let image = link(&t, "ld", &script, &[&object], &[]);
        assert_eq!(sym_addr(&image, "a"), 0x8008, "{between}");
        assert_eq!(sym_addr(&image, "t"), tail, "{between}");
        assert_eq!(section(&image, ".tail").1, tail, "{between}");
    }
}

/// Severity: hang (the link never finishes).
/// A guarded read (`DEFINED(s3) ? s5 : (s5 - s3)`) of a symbol a
/// `PROVIDE` defines made archive-extraction planning loop forever: each
/// pass dropped the read before crediting the provider and restored it
/// after, so the fixed point always saw a change. GNU ld 2.42 reports the
/// undefined `s4` in the address expression at once. Found by
/// `scripts/fuzz-script-exact.py` (seed 12379).
#[test]
fn gnu_guarded_read_of_a_provided_symbol_settles() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("guarded.s", ".section .text.a,\"ax\"\n.globl _start\n_start: ret\n", &[]);
    let script = t.path("script.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n.text : ALIGN(0x1000) { *(.text.a) s2 = DEFINED(nosuch) ? (s1) : MAX(ALIGN(0x1000), ALIGN(2)); }\n\
         PROVIDE(s3 = s2);\n\
         .bss (s4 << 1) : { PROVIDE_HIDDEN(s6 = MIN(s5, DEFINED(s3) ? s5 : (s5 - s3))); *(.bss.z) s7 = s6; }\n}\n",
    )
    .unwrap();
    let linker = t.path("ld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let mut child = Command::new(&linker)
        .env("BALD_CACHE", "0")
        .arg("-T")
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(t.path("image"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let status = bald_test_support_base::wait_child(&mut child, std::time::Duration::from_secs(60));
    let status = status.expect("bald hangs planning the script's symbol reads");
    let mut stderr = String::new();
    std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(!status.success() && stderr.contains("`s4`"), "GNU ld reports the undefined s4: {stderr}");
}

/// Static symbol records must retain the versioned spelling until version
/// script localization finishes. LLD keeps this default-version alias local.
#[test]
fn lld_static_default_version_is_localized_before_its_name_is_trimmed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "version.s",
        ".text\n.globl _start\n_start: ret\n.globl real\n.type real,@function\nreal: ret\n\
         .symver real,foo@@V2\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let version_script = t.path("versions.map");
    std::fs::write(&version_script, "V1 {global: foo;}; V2 {local: foo;};").unwrap();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(linker)
            .env("BALD_CACHE", "0")
            .arg("--no-fork")
            .arg("--version-script")
            .arg(version_script)
            .arg(object)
            .arg("-o")
            .arg(&image),
        "static LLD version localization",
    );
    let symbols = readelf_stdout(&["-sW"], &image);
    let aliases: Vec<Vec<&str>> = symbols
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|fields| matches!(fields.last(), Some(&"foo" | &"foo@@V2")))
        .collect();
    assert_eq!(aliases.len(), 1, "{symbols}");
    assert_eq!(aliases[0][4], "LOCAL", "{symbols}");
}
